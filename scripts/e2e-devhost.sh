#!/usr/bin/env bash
# End-to-end check of hosting on a real Docker host (bindings ADR-0083, scale to zero ADR-0085).
#
# Installs a minimal opngw on a disposable Docker host with install.sh and the repository's
# docker-compose.yml (control, gateway, runner, bindings proxy, storage and database node, internal
# registry; no consoles, no BuildKit), deploys two test applications and checks:
#   - bindings in real per-environment networks: SDK RPC v1 against SQLite and a bucket, a
#     standalone PostgreSQL database through the proxy's pooling (20 clients, at most 10 server
#     connections), and what the environment's network can reach (scripts/e2e-devhost/app);
#   - nothing listens on the host's public addresses except the gateway (80, 443, 8445) and the
#     sync API (8444), checked with `ss` on the host and by connecting from this machine;
#   - scale to zero: `hello` sleeps after the idle period, a request is held by the gateway, the
#     environment wakes and the request is answered; the cold start is timed E2E_RUNS times
#     (p50/p95 of the client's wait and of the control plane's `last_cold_start_ms`); afterwards
#     the bindings of the sleeping-and-woken `sdk` application are checked again.
#
# Nothing is compiled on the Docker host: x86_64 Linux binaries are cross-compiled here with
# cargo-zigbuild (brew install zig; cargo install cargo-zigbuild; rustup target add
# x86_64-unknown-linux-gnu) for glibc 2.36 (the distroless Debian 12 runtime image), and the images
# are assembled on the host from them (scripts/e2e-devhost/node/Dockerfile).
#
#   E2E_HOST=opngw-dev scripts/e2e-devhost.sh            # everything, then clean up
#   E2E_HOST=opngw-dev E2E_KEEP=1 scripts/e2e-devhost.sh # leave the installation running
#   E2E_HOST=opngw-dev scripts/e2e-devhost.sh down       # clean up a kept installation
#   steps: build prepare images up test coldstart down (default: all of them in this order);
#   `reset` removes the installation but keeps the images (then `up test` again)
#
# Settings (environment):
#   E2E_HOST            ssh destination of the Docker host (root, or sudo without a password);
#                       required. The host is changed: opngw-firewall.service is installed while
#                       the test runs and removed by `down`.
#   E2E_DOCKER_CONTEXT  docker context of that host (default: E2E_HOST)
#   E2E_PUBLIC_ADDRESS  the host's address this machine connects to (default: first of hostname -I)
#   E2E_DIR             installation directory on the host (default: /root/opngw-e2e; removed by down)
#   E2E_DOMAIN          made-up base domain of the installation (default: e2e.test)
#   E2E_RUNS            cold starts to time (default: 10)
#   E2E_IDLE            idle period of the test environments (default: 1m, the minimum)
#   E2E_TARGET_DIR      cargo target directory of the cross build (default: target/e2e-devhost)
#   E2E_OPNGW_SRC       opngw sources to build (default: this checkout)
#   OPNGW_AGENT_DIR     opngw-agent sources to build (default: ../opngw-agent)
#   E2E_KEEP=1          skip `down` at the end of a full run
#
# `down` removes the compose project, containers, networks and volumes the runner created
# (label com.opngw.managed), every image that was not on the host before `prepare`, the build
# cache, the firewall unit and ~/.docker (each unless it existed before) and E2E_DIR. Nothing else
# is touched.
# No secret is stored in the repository: install.sh generates the keys on the host, the driver's
# passkey and session live in E2E_DIR.
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT=$(pwd)

host=${E2E_HOST:?set E2E_HOST to the ssh destination of the Docker host}
context=${E2E_DOCKER_CONTEXT:-$host}
dir=${E2E_DIR:-/root/opngw-e2e}
domain=${E2E_DOMAIN:-e2e.test}
runs=${E2E_RUNS:-10}
idle=${E2E_IDLE:-1m}
target_dir=${E2E_TARGET_DIR:-$ROOT/target/e2e-devhost}
opngw_src=${E2E_OPNGW_SRC:-$ROOT}
agent_src=${OPNGW_AGENT_DIR:-$ROOT/../opngw-agent}
triple=x86_64-unknown-linux-gnu
registry=opngw-e2e
results=${E2E_RESULTS:-$target_dir/results}

remote() { ssh -o BatchMode=yes "$host" "$@"; }
dk() { docker --context "$context" "$@"; }
say() { printf '\n== %s\n' "$*" >&2; }
public_address() {
  [[ -n "${E2E_PUBLIC_ADDRESS:-}" ]] || E2E_PUBLIC_ADDRESS=$(remote "hostname -I | awk '{print \$1}'")
  echo "$E2E_PUBLIC_ADDRESS"
}
compose() { remote "cd '$dir' && docker compose $*"; }

step_build() {
  say "cross-compiling x86_64 Linux binaries (cargo zigbuild, target $triple.2.36)"
  export CARGO_TARGET_DIR="$target_dir" CARGO_PROFILE_RELEASE_LTO=false CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16
  (cd "$opngw_src" && cargo zigbuild --release --locked --target "$triple.2.36" -p opngw-control -p opngw-gateway)
  (cd "$agent_src" && cargo zigbuild --release --locked --target "$triple.2.36" -p opngw-agent)
}

step_prepare() {
  say "preparing $dir on $host"
  remote "set -e; if [ -e '$dir' ]; then echo '$dir exists: run down first' >&2; exit 1; fi
    mkdir -p '$dir/.e2e/driver'
    docker images -aq --no-trunc | sort -u > '$dir/.e2e/images-before'
    [ -e /etc/systemd/system/opngw-firewall.service ] && touch '$dir/.e2e/firewall-was-installed' || true
    [ -e \$HOME/.docker ] && touch '$dir/.e2e/docker-config-existed' || true"
  # install.sh needs the compose file and deploy/ (firewall, systemd unit, Dockerfile check).
  COPYFILE_DISABLE=1 tar --no-xattrs --no-mac-metadata -C "$ROOT" -cf - install.sh docker-compose.yml deploy \
    | remote "tar --no-same-owner -xf - -C '$dir'"
}

step_images() {
  local bin="$target_dir/$triple/release" ctx
  ctx=$(mktemp -d)
  trap 'rm -rf "$ctx"' RETURN
  cp "$ROOT/scripts/e2e-devhost/node/Dockerfile" "$bin/opngw-control" "$bin/opngw-gateway" "$bin/opngw-agent" "$ctx/"
  for name in control gateway agent; do
    say "image $registry/$name:local"
    dk build -q --target "$name" -t "$registry/$name:local" "$ctx" >/dev/null
  done
  say "test application image"
  dk build -q -t e2e/app:local "$ROOT/scripts/e2e-devhost/app" >/dev/null
}

step_up() {
  local address
  address=$(public_address)
  say "install.sh --configure-only (domain $domain, sync host $address)"
  remote "cd '$dir' && ./install.sh --non-interactive --configure-only --domain '$domain' \
    --no-console-letsencrypt --no-platform-letsencrypt --acme-staging \
    --registry '$registry' --tag local --sync-host '$address'" >&2
  say "starting control, registry, storage, database, gateway, bindings, runner"
  compose up -d --no-deps control registry storage database gateway bindings runner >&2
  for _ in $(seq 1 60); do
    remote "curl -fsS http://127.0.0.1:9090/readyz" >/dev/null 2>&1 && break
    sleep 2
  done
  remote "curl -fsS http://127.0.0.1:9090/readyz" >/dev/null || { compose logs --tail 50 >&2; exit 1; }
  # The test application goes into the internal registry, from where the runner pulls it.
  say "pushing the test application to the internal registry"
  remote "set -e; cd '$dir'; pw=\$(sed -n 's/^OPNGW_REGISTRY_PASSWORD=//p' .env)
    printf '%s' \"\$pw\" | docker --config '$dir/.e2e/docker' login -u opngw --password-stdin localhost:5000 >/dev/null 2>&1
    docker tag e2e/app:local localhost:5000/e2e/app:1
    docker --config '$dir/.e2e/docker' push -q localhost:5000/e2e/app:1 >/dev/null
    chown -R 65532:65532 '$dir/.e2e/driver'"
}

control_container() { remote "cd '$dir' && docker compose ps -q control"; }

driver() { # step args...
  local token image address control
  address=$(public_address)
  control=$(control_container)
  token=$(compose logs control 2>/dev/null | grep -oE 'setup_token[^,}]*' | grep -oE '[A-Za-z0-9_-]{20,}' | tail -n 1 || true)
  # The digest the registry gave the pushed image (RepoDigests also lists the local tag's).
  image=$(remote "docker image inspect --format '{{range .RepoDigests}}{{println .}}{{end}}' localhost:5000/e2e/app:1" \
    | grep -m 1 '^localhost:5000/e2e/app@')
  remote "docker run --rm --network container:$control -v '$dir/.e2e/driver:/state' \
    -e E2E_SETUP_TOKEN='$token' -e E2E_APP_IMAGE='$image' -e E2E_PUBLIC_ADDRESS='$address' \
    -e E2E_DOMAIN='$domain' -e E2E_IDLE='$idle' -e E2E_PROBE='${E2E_PROBE:-}' \
    e2e/app:local python /app/driver.py $*"
}

ip_of() { # compose service
  remote "docker inspect --format '{{(index .NetworkSettings.Networks \"opngw\").IPAddress}}' \$(cd '$dir' && docker compose ps -q $1)"
}

step_test() {
  local address out
  address=$(public_address)
  mkdir -p "$results"
  say "first user with a software passkey"
  driver setup | tail -n 1 | tee "$results/setup.json"
  say "standalone PostgreSQL, applications hello and sdk"
  driver deploy | tail -n 1 | tee "$results/deploy.json"
  jq -e .ok "$results/deploy.json" >/dev/null || { compose logs --tail 80 runner control >&2; exit 1; }

  say "bindings through the proxy in the environment's network"
  local hello_port
  hello_port=$(remote "docker ps --filter label=com.opngw.application --filter label=com.opngw.component=web --format '{{.Ports}}'" \
    | grep -oE '10\.233\.0\.1:[0-9]+' | head -n 1 || true)
  E2E_PROBE="opngw-bindings:80,$(ip_of gateway):7443,$(ip_of gateway):8443,$(ip_of storage):9000,$(ip_of database):9100,$(ip_of control):8444,10.233.0.1:5000${hello_port:+,$hello_port},$address:22,$address:443" \
    driver sdk | tail -n 1 | tee "$results/sdk.json"

  say "listeners on the host (not loopback)"
  remote "ss -ltnH" | awk '{print $4}' | grep -vE '^(127\.|\[::1\]|\[::ffff:127\.)' | sort -u | tee "$results/listeners.txt"
  say "ports reachable from here on $address"
  out=""
  for port in 22 80 443 3000 3001 5000 5080 5432 7443 8080 8081 8082 8444 8445 9000 9090 9100; do
    if nc -z -w 2 "$address" "$port" 2>/dev/null; then out+="$port open"$'\n'; else out+="$port closed"$'\n'; fi
  done
  printf '%s' "$out" | tee "$results/ports.txt"
}

step_coldstart() {
  mkdir -p "$results"
  say "cold starts of hello ($runs runs, idle $idle)"
  driver coldstart "$runs" | tail -n 1 | tee "$results/coldstart.json"
  say "bindings of sdk after sleeping and waking"
  E2E_PROBE="" driver sdk | tail -n 1 | tee "$results/sdk-after-wake.json"
  say "memory on the host"
  remote "free -m; docker stats --no-stream --format '{{.Name}} {{.MemUsage}}'" | tee "$results/memory.txt"
}

# The installation's containers, networks and volumes, and the runner's (images stay).
uninstall() {
  remote "set -u
    if [ -f '$dir/docker-compose.yml' ]; then (cd '$dir' && docker compose down -v --remove-orphans --timeout 5) || true; fi
    ids=\$(docker ps -aq --filter label=com.opngw.managed=true); [ -z \"\$ids\" ] || docker rm -f \$ids >/dev/null
    ids=\$(docker network ls -q --filter label=com.opngw.managed=true); [ -z \"\$ids\" ] || docker network rm \$ids >/dev/null
    ids=\$(docker volume ls -q --filter label=com.opngw.managed=true); [ -z \"\$ids\" ] || docker volume rm \$ids >/dev/null
    rm -rf '$dir/.e2e/driver'/* '$dir/.e2e/docker' '$dir/.opngw' '$dir/.env'"
}

# A fresh installation on the same host and images: uninstall, then `up` again.
step_reset() {
  say "removing the installation on $host (images stay)"
  uninstall
}

step_down() {
  say "cleaning up $host"
  uninstall
  remote "set -u
    if [ -f '$dir/.e2e/images-before' ]; then
      for id in \$(docker images -aq --no-trunc | sort -u); do
        grep -qx \"\$id\" '$dir/.e2e/images-before' || docker rmi -f \"\$id\" >/dev/null 2>&1 || true
      done
    fi
    docker builder prune -af >/dev/null 2>&1 || true
    if [ -d '$dir/.e2e' ] && [ ! -f '$dir/.e2e/firewall-was-installed' ] && [ -f /etc/systemd/system/opngw-firewall.service ]; then
      systemctl disable --now opngw-firewall.service >/dev/null 2>&1 || true
      rm -f /etc/systemd/system/opngw-firewall.service /usr/local/sbin/opngw-firewall /etc/opngw/firewall.env
      rmdir /etc/opngw 2>/dev/null || true
      systemctl daemon-reload
    fi
    # Docker's command line keeps buildx state in ~/.docker once compose or a build ran.
    if [ -d '$dir/.e2e' ] && [ ! -f '$dir/.e2e/docker-config-existed' ]; then rm -rf \$HOME/.docker; fi
    rm -rf '$dir'"
}

steps=("$@")
if [[ ${#steps[@]} -eq 0 ]]; then
  steps=(build prepare images up test coldstart)
  # A full run cleans up after itself, also when a step fails (E2E_KEEP=1 keeps everything).
  if [[ "${E2E_KEEP:-0}" != 1 ]]; then trap step_down EXIT; fi
fi
for s in "${steps[@]}"; do
  case "$s" in
    build | prepare | images | up | test | coldstart | reset | down) "step_$s" ;;
    *) echo "unknown step: $s" >&2; exit 1 ;;
  esac
done
say "results in $results"
