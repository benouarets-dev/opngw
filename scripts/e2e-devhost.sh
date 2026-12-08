#!/usr/bin/env bash
# End-to-end check of hosting on a real Docker host (bindings ADR-0083, scale to zero ADR-0085,
# isolates ADR-0086).
#
# Installs a minimal opngw on a disposable Docker host with install.sh and the repository's
# docker-compose.yml (control, gateway, runner, bindings proxy, storage and database node, internal
# registry; no consoles, no BuildKit), deploys three test applications and checks:
#   - bindings in real per-environment networks: SDK RPC v1 against SQLite and a bucket, a
#     standalone PostgreSQL database through the proxy's pooling (20 clients, at most 10 server
#     connections), and what the environment's network can reach (scripts/e2e-devhost/app);
#   - nothing listens on the host's public addresses except the gateway (E2E_HTTP_PORT 18080,
#     E2E_HTTPS_PORT 18443 — the host's 80/443 belong to the dev servers' Caddy — and 8445) and the
#     sync API (8444), checked with `ss` on the host and by connecting from this machine;
#   - scale to zero: `hello` sleeps after the idle period, a request is held by the gateway, the
#     environment wakes and the request is answered; the cold start is timed E2E_RUNS times
#     (p50/p95 of the client's wait and of the control plane's `last_cold_start_ms`); afterwards
#     the bindings of the sleeping-and-woken `sdk` application are checked again;
#   - isolates: `edge` (kind: isolate, scripts/e2e-devhost/isolate) is deployed into a workerd host,
#     routed through the gateway, uses env.db (D1-like) and env.files (R2-like) through the bindings
#     proxy's socket, and sleeps and wakes like `hello` (timed E2E_RUNS times as well);
#   - KV and queues (ADR-0090): `sdk` uses a KV namespace and a queue through the RPC; the isolate
#     `jobs` uses env.config and env.jobs, consumes its queue, and is woken from sleep by messages
#     sent through the management API (step kvq);
#   - Durable Objects and workflows from code (ADR-0091): the isolate `rooms` keeps a counter per
#     object in SQLite storage, sets alarms (one fires while the environment sleeps), keeps its
#     storage across a redeployment of its object host, and starts, pauses, resumes and completes
#     an instance of its workflow `checkout` through a workflow binding (step objects);
#   - the binding matrix of ADR-0121 (step matrix): one application with Durable Object classes in
#     Go, Python, Rust and TypeScript on Node (class hosts of container components) and JavaScript
#     (an isolate), built from scripts/e2e-devhost/matrix against the opngw-sdk checkout; every
#     runtime calls every class by name (RPC and fetch), one object counts the calls of all of
#     them, classes call the classes of the next language, key-value and SQL storage agree, an
#     alarm fires in each runtime, a WebSocket per runtime survives its object's eviction
#     (hibernation), the isolate queries PostgreSQL with a driver through the proxy's pool, and a
#     backup of the environment is restored over later writes;
#   - database branches of previews (ADR-0120, step branches): `shopbranch` (SQLite, a `copy` and
#     a `schema` branch) and `pgbranch` (PostgreSQL, `copy` through pg_dump/pg_restore) each get a
#     preview opened through the API; the branches hold the base's rows (the schema branch only
#     its migration history), rows written in the preview leave the base alone, and closing the
#     preview deletes the SQLite branches' files on the database node and drops the PostgreSQL
#     branch from the preview instance's volume;
#   - previews of an application with buckets, a sign-in resource and a volume (ADR-0120 addendum,
#     step previews): `filesauth` gets a preview opened through the API; its `copy` bucket holds
#     the base's objects (server-side copies), its `empty` bucket nothing, both with their own keys,
#     and it has its own user directory whose client redirects to the preview's host; writes in the
#     preview leave the base alone; after the preview is closed no bucket, key, directory, blob or
#     volume of it is left (the runner removes the retired volume), and the PostgreSQL branch's
#     volume of step branches goes once its backups are deleted;
#   - SQLite read replicas (ADR-0125, step replicas): a second database node joins with a setup
#     key (container `opngw-e2e-database2`, alias `database2`); a database with read replication
#     takes a write on the primary node, the replica answers a session's read at the write's
#     bookmark itself (`served_by_primary: false`), forwards a write to the primary and reads it
#     right after, and reports its lag (in sync after a burst of 200 commits); without a session
#     the primary answers; the node and the database are removed again;
#   - highly available control plane (ADR-0151, step ha): deploy/compose/ha with two control
#     plane instances on PostgreSQL; control-1 stops, control-2 takes the jobs lease over and the
#     gateway stays ready;
#   - mail (ADR-0157 §4, step mail): the installation runs with --mail-hostname and Mailpit as its
#     relay; a lab resolver (dnsmasq) answers the made-up zone mail.<domain> for the control plane
#     and the gateway. The domain is onboarded (sending and routing), its DNS plan written into the
#     lab resolver and verified; the isolate `mailer` sends with its email binding (the message
#     reaches Mailpit and its DKIM signature verifies), mail sent into the gateway's SMTP listener
#     (STARTTLS, host port E2E_SMTP_PORT) reaches its email() handler, which replies; unknown
#     recipients get 550 and setReject() a 5xx;
#   - Stream (ADR-0131 and its addendum of 2026-12-06, step stream): the installation runs with
#     --stream-host stream.<domain>; a 4 s test video (made with the transcoder image's ffmpeg) is
#     a direct creator upload through the gateway onto the Stream host's own listener, an
#     opngw-transcoder container on the runner transcodes it (it reaches the job API on the
#     bridge's gateway address, job_url), HLS plays through the gateway (manifest, rendition,
#     init and media segment), then only with a signed URL (unsigned and tampered tokens refused);
#     the video is deleted;
#   - a monorepo deployed by one push (ROADMAP M18 outcome, step monorepo): scripts/e2e-devhost/monorepo
#     (`shop`: a Node.js UI with the public route, a Go API without a route, `mtls: optional`,
#     `callers`, SQLite, a workflow binding and a service binding; a Go workflow; `billing`: a Go
#     gRPC service) is committed to a lab Git server and pushed. The real push path runs: the
#     stand-in for GitHub (scripts/e2e-devhost/ghstub: Git over HTTPS as github.com with a lab CA
#     BuildKit trusts, and the REST calls of ADR-0058/0059) is the control plane's github_api;
#     the GitHub App comes from its manifest conversion, the installation is bound to the
#     organization, both applications are imported with automatic deployment, and a signed push
#     event reaches /api/v1/github/webhook. Checked: one deployment per application with a build
#     per component, all ready; an order end to end (web → api with a caller token over mTLS →
#     SQLite and the workflow → api → payments over the service binding with gRPC); api has no
#     public host; a caller token of billing is refused by the shop's api; web never answers an
#     internal name; a second push changing api only deploys the whole application while
#     requests through web keep succeeding; whether a deployment tells rebuilt from reused
#     components (a NOTE when it does not); a rollback to the first shop deployment (redeploy)
#     makes api answer as in the first commit again, with the deployment's commit_sha and the
#     api's OpenAPI document of that commit (a NOTE while deployments do not pin their commit).
#     The runner's image has buildctl and the installation
#     runs BuildKit for this step;
#   - backups of Durable Objects and restores (ADR-0092, step restore, after the cold starts: it
#     replaces the runner): counters written and backed up on request, one more write after the
#     backup; two restores on the same runner (the first over namespace directories as workerd
#     made them under agent 0.1.5, user 65534 and 0755) put the backup's counters back and the
#     status reports them applied; a restore while the backup bucket is unreachable fails its
#     deployment at once and `rooms` serves the data it had; then the runner, its state volume and
#     its objects volume are removed and its node deleted (deployments of `rooms` fail with
#     object_storage_unavailable); a new runner joins with an empty disk, the restore moves
#     `rooms` there, and the counters are the backup's.
#
# Nothing heavy is built on this machine: the sources are staged here (git archives, small) and
# built on the Docker host with devbuild (~/.local/bin/devbuild: /srv/build/<E2E_BUILD_NAME>,
# behind one of its heavy-build slots), natively for the host (Debian 13, hence the distroless
# Debian 13 runtime images); the images are built there from the binaries in a free heavy-build
# slot (scripts/e2e-devhost/slot.sh; scripts/e2e-devhost/node/Dockerfile). The binaries are built from
# committed sources (E2E_OPNGW_REF, E2E_AGENT_REF; other sessions' uncommitted changes stay out);
# this script, install.sh, the compose file and the test applications come from the checkout. The
# workerd image is built on the host from the agent's Dockerfile (it downloads the pinned release
# binary). `devbuild --clean <E2E_BUILD_NAME>` removes the host's build directory afterwards.
#
#   E2E_HOST=opngw-dev scripts/e2e-devhost.sh            # everything, then clean up
#   E2E_HOST=opngw-dev E2E_KEEP=1 scripts/e2e-devhost.sh # leave the installation running
#   E2E_HOST=opngw-dev scripts/e2e-devhost.sh down       # clean up a kept installation
#   (`sleep` alone reruns the sleeping class host check of step matrix on a kept installation)
#   E2E_HOST=local E2E_KEEP=1 scripts/e2e-devhost.sh build prepare images up setup monorepo
#                                                        # on this machine (see E2E_HOST)
#   steps: build prepare images up test kvq objects matrix workers branches replicas previews mail stream ha monorepo coldstart restore down (default:
#   all of them in this order);
#   `reset` removes the installation but keeps the images (then `up test` again); `setup` creates
#   only the first user (for `up setup workers`)
#
# Settings (environment):
#   E2E_HOST            ssh destination of the Docker host (root, or sudo without a password);
#                       required. The host is changed: opngw-firewall.service is installed while
#                       the test runs and removed by `down`. `local`: a privileged Docker-in-Docker
#                       container on this machine is the host (E2E_LOCAL_CONTAINER, default
#                       opngw-e2e-host, at most E2E_LOCAL_MEMORY, default 14g); the binaries are
#                       built here (through opngw-slot, again only for other commits) in E2E_STAGE
#                       (default ~/.cache/opngw-e2e/<E2E_BUILD_NAME>), BuildKit runs privileged,
#                       there is no host firewall (no systemd), and `down` removes the container
#                       and its volume only.
#   E2E_DOCKER_CONTEXT  docker context of that host (default: E2E_HOST)
#   E2E_PUBLIC_ADDRESS  the host's address this machine connects to (default: first of hostname -I)
#   E2E_DIR             installation directory on the host (default: /root/opngw-e2e; removed by down)
#   E2E_DOMAIN          made-up base domain of the installation (default: e2e.test)
#   E2E_HTTP_PORT       host port of the gateway's HTTP listener (default: 18080; 80 is Caddy's)
#   E2E_HTTPS_PORT      host port of the gateway's HTTPS listener (default: 18443; 443 is Caddy's)
#   E2E_SMTP_PORT       host port of the gateway's SMTP listener (default: 2525; 25 stays free)
#   E2E_RUNS            cold starts to time per application (default: 10)
#   E2E_COLDSTART_APPS  applications to time (default: "hello edge")
#   E2E_IDLE            idle period of the test environments (default: 1m, the minimum)
#   E2E_CLASS_HOST_IDLE the runner's OPNGW_CLASS_HOST_IDLE (default: 10s; step matrix waits for
#                       class hosts of a sleeping environment to stop)
#   E2E_BUILD_NAME      devbuild name of the build on the host (default: e2e; /srv/build/<name>)
#   E2E_STAGE           local staging directory of the sources and results, outside any Git
#                       checkout (default: $TMPDIR/opngw-e2e)
#   E2E_OPNGW_REF       commit of this repository to build (default: HEAD)
#   OPNGW_AGENT_DIR     opngw-agent repository (default: ../opngw-agent)
#   E2E_AGENT_REF       its commit to build (default: HEAD)
#   OPNGW_DATABASE_DIR  an opngw-database checkout the agent is built against instead of its
#                       pinned tag (for an engine not tagged yet; the agent is then built without
#                       --locked)
#   E2E_DATABASE_REF    its commit (default: HEAD)
#   OPNGW_SDK_DIR       opngw-sdk repository for the matrix applications (default: ../opngw-sdk)
#   E2E_SDK_REF         its commit to build (default: HEAD)
#   E2E_AGENT_VERSION   version the built agent reports, for an unreleased one (the control plane
#                       places isolates only on runners from agent 0.1.5 on), e.g. 0.1.6-dev
#   E2E_TEMPLATES_REF   commit of github.com/cloudflare/templates for step workers
#   E2E_C3_VERSION      create-cloudflare version that creates the step's examples and framework apps
#   E2E_WORKERS         projects of step workers (default: all; names as in workers_projects)
#   E2E_KEEP=1          skip `down` at the end of a full run
#   E2E_REGISTRY        name of the locally built images (default opngw-e2e)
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
http_port=${E2E_HTTP_PORT:-18080}
https_port=${E2E_HTTPS_PORT:-18443}
smtp_port=${E2E_SMTP_PORT:-2525}
runs=${E2E_RUNS:-10}
idle=${E2E_IDLE:-1m}
stage=${E2E_STAGE:-${TMPDIR:-/tmp}/opngw-e2e}
stage=${stage%/}
build_name=${E2E_BUILD_NAME:-e2e}
devbuild=${DEVBUILD:-$HOME/.local/bin/devbuild}
agent_repo=${OPNGW_AGENT_DIR:-$ROOT/../opngw-agent}
sdk_repo=${OPNGW_SDK_DIR:-$ROOT/../opngw-sdk}
matrix_apps=(go py rs ts edge)
src="$stage/e2e-src"
# Where devbuild puts the staged sources and the binaries on the host.
remote_src=/srv/build/$build_name/e2e-src
remote_bin=/srv/build/$build_name/target/e2e-src/release
registry=${E2E_REGISTRY:-opngw-e2e}
results=${E2E_RESULTS:-$stage/results}

remote() { ssh -o BatchMode=yes "$host" "$@"; }
dk() { docker --context "$context" "$@"; }
# E2E_HOST=local: the Docker host is a privileged Docker-in-Docker container on this machine
# (scripts/e2e-devhost/host), the sources are built here (opngw-slot when it exists, sccache as
# configured) and mounted into it; nothing else of the local Docker Engine is touched.
local_host=${E2E_LOCAL_CONTAINER:-opngw-e2e-host}
if [[ $host == local ]]; then
  [[ -n "${E2E_STAGE:-}" ]] || stage=$HOME/.cache/opngw-e2e/$build_name
  src="$stage/e2e-src"
  results=${E2E_RESULTS:-$stage/results}
  remote_src=/srv/build/$build_name/e2e-src
  remote_bin=$remote_src/bin
  heavy=""
  remote() { docker exec -i "$local_host" bash -c "$*"; }
  dk() { docker exec -i "$local_host" docker "$@"; }
fi
say() { printf '\n== %s\n' "$*" >&2; }
public_address() {
  # (The local host is Alpine, whose hostname has no -I.)
  [[ -n "${E2E_PUBLIC_ADDRESS:-}" ]] || E2E_PUBLIC_ADDRESS=$(remote "ip -4 -o addr show scope global | awk '{sub(\"/.*\", \"\", \$4); print \$4; exit}'")
  echo "$E2E_PUBLIC_ADDRESS"
}
compose() { remote "cd '$dir' && docker compose $*"; }

step_build() {
  say "sources: opngw ${E2E_OPNGW_REF:-HEAD}, opngw-agent ${E2E_AGENT_REF:-HEAD} (staged in $src)"
  if [[ $host == local ]]; then
    # The Cargo target directories stay (dependencies are not built again); everything else is
    # staged anew, with the extraction time as modification time so Cargo rebuilds what changed.
    mkdir -p "$src"
    find "$src" -mindepth 1 -maxdepth 1 ! -name opngw ! -name agent ! -name bin -exec rm -rf {} +
    find "$src/opngw" "$src/agent" -mindepth 1 -maxdepth 1 ! -name target -exec rm -rf {} + 2>/dev/null || true
  else
    rm -rf "$src"
  fi
  mkdir -p "$src/opngw" "$src/agent" "$src/e2e"
  git -C "$ROOT" archive "${E2E_OPNGW_REF:-HEAD}" | tar -x -m -C "$src/opngw"
  git -C "$agent_repo" archive "${E2E_AGENT_REF:-HEAD}" | tar -x -m -C "$src/agent"
  local agent_locked=--locked
  if [[ -n "${OPNGW_DATABASE_DIR:-}" ]]; then
    mkdir -p "$src/database"
    git -C "$OPNGW_DATABASE_DIR" archive "${E2E_DATABASE_REF:-HEAD}" | tar -x -C "$src/database"
    printf '\n[patch."https://github.com/benouarets-dev/opngw-database"]\nopngw-database = { path = "../database/crates/opngw-database" }\n' \
      >>"$src/agent/Cargo.toml"
    agent_locked=
  fi
  if [[ -n "${E2E_AGENT_VERSION:-}" ]]; then
    # The workspace version and, in Cargo.lock (--locked), the entry of every member crate that
    # inherits it (opngw-agent, opngw-workerd, …).
    sed -i.bak "s/^version = \".*\"/version = \"$E2E_AGENT_VERSION\"/" "$src/agent/Cargo.toml"
    local members
    members=$(grep -l '^version.workspace = true' "$src"/agent/crates/*/Cargo.toml \
      | xargs sed -n 's/^name = "\(.*\)"$/\1/p' | paste -sd' ' -)
    awk -v v="$E2E_AGENT_VERSION" -v members="$members" \
      'BEGIN {n = split(members, m, " "); for (i = 1; i <= n; i++) inherit["name = \"" m[i] "\""] = 1}
       ($0 in inherit) {print; getline; print "version = \"" v "\""; next} {print}' \
      "$src/agent/Cargo.lock" >"$src/agent/Cargo.lock.new" && mv "$src/agent/Cargo.lock.new" "$src/agent/Cargo.lock"
  fi
  # The image contexts of this checkout (the node Dockerfile and the test applications).
  cp -R "$ROOT/scripts/e2e-devhost/node" "$ROOT/scripts/e2e-devhost/app" "$ROOT/scripts/e2e-devhost/isolate" "$src/e2e/"
  local script='set -e
    export CARGO_PROFILE_RELEASE_LTO=false CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16
    (cd opngw && cargo build -q --release --locked -p opngw-control -p opngw-gateway)
    (cd agent && cargo build -q --release '"$agent_locked"' -p opngw-agent)'
  # Locally the binaries of the same commits (and settings) are not built again.
  local refs=""
  if [[ $host == local ]]; then
    # (opngw: the last commit that changed more than scripts and documentation.)
    refs="$(git -C "$ROOT" log -1 --format=%H "${E2E_OPNGW_REF:-HEAD}" -- . ':!scripts' ':!docs' ':!*.md') $(git -C "$agent_repo" rev-parse "${E2E_AGENT_REF:-HEAD}") ${OPNGW_DATABASE_DIR:+$(git -C "$OPNGW_DATABASE_DIR" rev-parse "${E2E_DATABASE_REF:-HEAD}")} ${E2E_AGENT_VERSION:-}"
    if [[ -f "$src/bin/.refs" && "$(cat "$src/bin/.refs")" == "$refs" ]]; then
      say "binaries of these commits are in $src/bin already"
      script='set -e'
    fi
  fi
  if [[ $with_matrix == 1 || $with_monorepo == 1 ]]; then
    stage_sdk
    script+='
    (cd sdk/js && pnpm install --frozen-lockfile --silent && cd sdk && pnpm -s build)'
  fi
  if [[ $with_monorepo == 1 ]]; then
    stage_monorepo
    script+='
    for app in shop billing; do mkdir -p monorepo/apps/$app/sdk-go && cp sdk/go.mod sdk/*.go monorepo/apps/$app/sdk-go/ \
      && rm -f monorepo/apps/$app/sdk-go/*_test.go; done
    mkdir -p monorepo/apps/shop/web/node_modules/@opngw/sdk
    cp -R sdk/js/sdk/dist sdk/js/sdk/package.json monorepo/apps/shop/web/node_modules/@opngw/sdk/'
  fi
  if [[ $with_matrix == 1 ]]; then
    stage_matrix
    script+='
    mkdir -p matrix/ts/node_modules/@opngw/sdk
    cp -R sdk/js/sdk/dist sdk/js/sdk/package.json matrix/ts/node_modules/@opngw/sdk/
    rm -rf matrix/py/opngw && cp -R sdk/python/src/opngw matrix/py/opngw
    sdk=$PWD/sdk
    (cd matrix/go && go mod edit -replace "github.com/benouarets-dev/opngw-sdk=$sdk" \
      -replace "github.com/benouarets-dev/opngw-sdk/objects=$sdk/objects" \
      && GOFLAGS=-mod=mod CGO_ENABLED=0 go build -trimpath -o matrix-go .)
    (cd matrix/rs && sed -i "s#__SDK__#$sdk/rust#" Cargo.toml && cargo build -q --release)
    cp "${CARGO_TARGET_DIR:-matrix/rs/target}/release/matrix-rs" matrix/rs/matrix-rs
    (cd matrix/edge && npm install --silent --no-audit --no-fund \
      && npx esbuild index.js --bundle --format=esm --platform=neutral --conditions=workerd,worker \
        "--external:cloudflare:*" "--external:node:*" --outfile=dist/index.js --log-level=warning)'
  fi
  if [[ $host == local ]]; then
    say "building here in $src (opngw-slot when it exists)"
    local slot=""
    command -v opngw-slot >/dev/null && slot=opngw-slot
    (cd "$src" && $slot bash -c "$script")
    if [[ ! -f "$src/bin/.refs" || "$(cat "$src/bin/.refs")" != "$refs" ]]; then
      mkdir -p "$src/bin"
      cp "$src/opngw/target/release/opngw-control" "$src/opngw/target/release/opngw-gateway" \
        "$src/agent/target/release/opngw-agent" "$src/bin/"
      echo "$refs" >"$src/bin/.refs"
    fi
    return
  fi
  say "building on $host with devbuild ($remote_src, behind the host's build lock)"
  "$devbuild" -n "$build_name" "$src" -- "$script"
}

# The matrix applications (ADR-0121) against the SDK's committed sources, staged for the host's
# build: Go and Rust are compiled there, the SDK's TypeScript build and Python package go into
# their images, the isolate is bundled with esbuild.
stage_matrix() {
  say "matrix applications against opngw-sdk ${E2E_SDK_REF:-HEAD}"
  cp -R "$ROOT/scripts/e2e-devhost/matrix" "$src/matrix"
}

# The SDK's committed sources (steps matrix and monorepo).
stage_sdk() {
  [[ -d "$src/sdk" ]] && return
  mkdir -p "$src/sdk"
  git -C "$sdk_repo" archive "${E2E_SDK_REF:-HEAD}" | tar -x -C "$src/sdk"
}

# The monorepo of step monorepo (scripts/e2e-devhost/monorepo) with the SDK's Go package and
# TypeScript build staged next to its applications, and the stand-in for GitHub.
stage_monorepo() {
  say "monorepo applications against opngw-sdk ${E2E_SDK_REF:-HEAD}"
  cp -R "$ROOT/scripts/e2e-devhost/monorepo" "$src/monorepo"
  cp -R "$ROOT/scripts/e2e-devhost/ghstub" "$src/e2e/ghstub"
}

# E2E_HOST=local: the Docker-in-Docker host, with the staged sources and binaries mounted
# read-only where devbuild would have left them, and this machine's two heavy-build slots
# (opngw-slot's locks) as the host's slots of slot.sh.
local_host_up() {
  if docker inspect "$local_host" >/dev/null 2>&1; then return; fi
  say "local Docker host $local_host (Docker in Docker)"
  docker build -q -t e2e/host:local "$ROOT/scripts/e2e-devhost/host" >/dev/null
  local locks=() i=1 lock
  for lock in "$HOME/.cache/opngw-heavy.lock" "$HOME/.cache/opngw-heavy-2.lock"; do
    touch "$lock"
    locks+=(-v "$lock:/srv/build/.heavy.$i.lock")
    i=$((i + 1))
  done
  docker run -d --name "$local_host" --hostname "$local_host" --privileged --memory "${E2E_LOCAL_MEMORY:-14g}" \
    -e DOCKER_TLS_CERTDIR= -v "$local_host-docker:/var/lib/docker" -v "$src:$remote_src:ro" "${locks[@]}" \
    e2e/host:local >/dev/null
  for _ in $(seq 1 60); do
    remote "docker info" >/dev/null 2>&1 && return
    sleep 1
  done
  echo "the Docker engine in $local_host did not start" >&2
  docker logs --tail 30 "$local_host" >&2
  exit 1
}

step_prepare() {
  [[ $host != local ]] || local_host_up
  say "preparing $dir on $host"
  remote "set -e; if [ -e '$dir' ]; then echo '$dir exists: run down first' >&2; exit 1; fi
    mkdir -p '$dir/.e2e/driver'
    docker images -aq --no-trunc | sort -u > '$dir/.e2e/images-before'
    [ -e /etc/systemd/system/opngw-firewall.service ] && touch '$dir/.e2e/firewall-was-installed' || true
    [ -e \$HOME/.docker ] && touch '$dir/.e2e/docker-config-existed' || true"
  # install.sh needs the compose file, deploy/ (firewall, systemd unit, Dockerfile check) and
  # Cargo.toml (the checkout's version names the images unless a release is given).
  COPYFILE_DISABLE=1 tar --no-xattrs $(tar --version | grep -q GNU || echo --no-mac-metadata) -C "$ROOT" -cf - install.sh docker-compose.yml deploy Cargo.toml \
    | remote "tar --no-same-owner -xf - -C '$dir'"
  # The heavy-build slot helper of steps images and workers.
  remote "mkdir -p '$dir/.e2e'"
  COPYFILE_DISABLE=1 tar --no-xattrs -C "$ROOT/scripts/e2e-devhost" -cf - slot.sh \
    | remote "tar --no-same-owner -xf - -C '$dir/.e2e'"
}

step_images() {
  # Built on the host from what step build left there, one build at a time with other agents'.
  say "images $registry/{control,gateway,agent,workerd}:local and the test applications (on $host)"
  remote "$heavy$(heavy_cpus) sh '$dir/.e2e/slot.sh' bash -c '
    set -e; cd $remote_src
    ctx=\$(mktemp -d) workerd=\$(mktemp -d)
    cp e2e/node/Dockerfile $remote_bin/opngw-control $remote_bin/opngw-gateway $remote_bin/opngw-agent \$ctx/
    for name in control gateway agent; do
      docker build -q --target \$name -t $registry/\$name:local \$ctx >/dev/null
    done
    # workerd (ADR-0086): the agent Dockerfile needs only itself and the NOTICE for this target.
    cp agent/Dockerfile agent/NOTICE.workerd \$workerd/
    docker build -q --target workerd -t $registry/workerd:local \$workerd >/dev/null
    docker build -q -t $registry/opngw-transcoder:local opngw/deploy/transcoder >/dev/null
    docker build -q -t e2e/app:local e2e/app >/dev/null
    docker build -q -t e2e/isolate:local e2e/isolate >/dev/null
    if [ $with_monorepo = 1 ]; then docker build -q -t e2e/ghstub:local e2e/ghstub >/dev/null; fi
    if [ $with_matrix = 1 ]; then
      for app in ${matrix_apps[*]}; do docker build -q -t e2e/matrix-\$app:local matrix/\$app >/dev/null; done
    fi
    rm -rf \$ctx \$workerd'"
}

step_up() {
  local address
  address=$(public_address)
  say "install.sh --configure-only (domain $domain, sync host $address)"
  remote "cd '$dir' && OPNGW_WORKERD_IMAGE='$registry/workerd:local' \
    ./install.sh --non-interactive --configure-only --domain '$domain' \
    --no-console-letsencrypt --no-platform-letsencrypt --acme-staging \
    --registry '$registry' --tag local --sync-host '$address' \
    --mail-hostname 'mx.$domain' --email-relay mailpit:1025 --email-relay-tls none \
    --smtp-bind '0.0.0.0:$smtp_port' --stream-host 'stream.$domain' \
    $([[ $host != local ]] || echo --buildkit privileged)" >&2
  # Stream's transcoders run on Docker's default bridge and would reach the job API through the
  # gateway with a certificate of the made-up domain; here they reach the Stream host's listener
  # directly on the bridge's gateway address (published only there).
  local bridge
  bridge=$(remote "docker network inspect bridge --format '{{(index .IPAM.Config 0).Gateway}}'")
  remote "set -e; cd '$dir'
    printf 'services:\n  control:\n    ports:\n      - \"%s:18448:8448\"\n' '$bridge' > docker-compose.override.yml
    sed -i 's|^listen = \"0.0.0.0:8448\"\$|&\njob_url = \"http://$bridge:18448/api/v1/stream\"|' .opngw/config/control.toml
    grep -q '^job_url = ' .opngw/config/control.toml" >&2
  # The driver's passkey is the only factor: no app approves its sign-ins (ADR-0163 §5, a lab).
  remote "set -e; toml='$dir/.opngw/config/control.toml'
    sed -i 's/^required_for_admins = true\$/required_for_admins = false/' \$toml
    grep -q '^\[mfa\]' \$toml || printf '\n[mfa]\nrequired_for_admins = false\n' >> \$toml
    grep -q '^required_for_admins = false\$' \$toml"
  # Class hosts of sleeping environments stop soon, so step matrix sees them stop and start.
  remote "printf 'OPNGW_CLASS_HOST_IDLE=%s\n' '${E2E_CLASS_HOST_IDLE:-10s}' >> '$dir/.env'"
  # The host's 80 and 443 belong to the dev servers (Caddy): the gateway publishes elsewhere.
  remote "sed -i -e 's/^GATEWAY_HTTP_BIND=.*/GATEWAY_HTTP_BIND=0.0.0.0:$http_port/' \
    -e 's/^GATEWAY_HTTPS_BIND=.*/GATEWAY_HTTPS_BIND=0.0.0.0:$https_port/' '$dir/.env'
    grep -q '^GATEWAY_HTTPS_BIND=0.0.0.0:$https_port\$' '$dir/.env'"
  say "starting control, registry, storage, database, gateway, bindings, runner"
  compose up -d --no-deps control registry storage database gateway bindings runner >&2
  for _ in $(seq 1 60); do
    remote "curl -fsS http://127.0.0.1:9090/readyz" >/dev/null 2>&1 && break
    sleep 2
  done
  remote "curl -fsS http://127.0.0.1:9090/readyz" >/dev/null || { compose logs --tail 50 >&2; exit 1; }
  # The test application and the bundle go into the internal registry; the runner pulls them.
  say "pushing the test application and the isolate bundle to the internal registry"
  remote "set -e; cd '$dir'; pw=\$(sed -n 's/^OPNGW_REGISTRY_PASSWORD=//p' .env)
    printf '%s' \"\$pw\" | docker --config '$dir/.e2e/docker' login -u opngw --password-stdin localhost:5000 >/dev/null 2>&1
    docker tag e2e/app:local localhost:5000/e2e/app:1
    docker --config '$dir/.e2e/docker' push -q localhost:5000/e2e/app:1 >/dev/null
    docker tag e2e/isolate:local localhost:5000/e2e/isolate:1
    docker --config '$dir/.e2e/docker' push -q localhost:5000/e2e/isolate:1 >/dev/null
    for app in ${matrix_apps[*]}; do
      docker image inspect e2e/matrix-\$app:local >/dev/null 2>&1 || continue
      docker tag e2e/matrix-\$app:local localhost:5000/e2e/matrix-\$app:1
      docker --config '$dir/.e2e/docker' push -q localhost:5000/e2e/matrix-\$app:1 >/dev/null
    done
    chown -R 65532:65532 '$dir/.e2e/driver'"
}

control_container() { remote "cd '$dir' && docker compose ps -q control"; }

pushed() { # name
  remote "docker image inspect --format '{{range .RepoDigests}}{{println .}}{{end}}' localhost:5000/e2e/$1:1" \
    | grep -m 1 "^localhost:5000/e2e/$1@"
}

driver() { # step args...
  local token image isolate address control
  address=$(public_address)
  control=$(control_container)
  # The control plane logs a setup token only once (ADR addendum in ab71212); rotate for a fresh one.
  token=$(compose exec -T control opngw-control setup-token --rotate 2>/dev/null | grep -oE '[A-Za-z0-9_-]{20,}' | tail -n 1 || true)
  # The digests the registry gave the pushed images (RepoDigests also lists the local tags').
  image=$(pushed app)
  isolate=$(pushed isolate)
  local matrix="{" app sep=""
  for app in "${matrix_apps[@]}"; do
    matrix+="$sep\"$app\":\"$(pushed "matrix-$app" 2>/dev/null || true)\""
    sep=","
  done
  matrix+="}"
  remote "docker run --rm --network container:$control -v '$dir/.e2e/driver:/state' \
    -e E2E_SETUP_TOKEN='$token' -e E2E_APP_IMAGE='$image' -e E2E_ISOLATE_IMAGE='$isolate' \
    -e E2E_MATRIX_IMAGES='$matrix' -v '$dir/.e2e/workers/src:/workers:ro' \
    -e E2E_PUBLIC_ADDRESS='$address' -e E2E_HTTPS_PORT='$https_port' -e E2E_SMTP_PORT='$smtp_port' \
    -e E2E_DOMAIN='$domain' -e E2E_IDLE='$idle' -e E2E_PROBE='${E2E_PROBE:-}' -e E2E_PUSH_SHA='${E2E_PUSH_SHA:-}' \
    e2e/app:local python /app/driver.py $*"
}

# Workers projects (ADR-0122), unchanged: Cloudflare's templates (cloudflare/templates at a pinned
# commit), C3's Worker examples (one per binding kind) and one app per framework created by
# create-cloudflare with the framework's own create tool and Cloudflare adapter. Each is translated
# through the dry-run endpoint, built with the generated Dockerfile (what a runner's BuildKit
# build runs), pushed, deployed with the translated manifest and asked through the gateway.
templates_ref=${E2E_TEMPLATES_REF:-9674298a122ac464f8d4d8d2b38c3491d6b35d18}
c3_version=${E2E_C3_VERSION:-2.75.4}
workers_templates=(d1-template to-do-list-kv-template r2-explorer-template vite-react-template
  durable-chat-template email-routing-template workflows-starter-template)
workers_types=(hello-world hello-world-with-assets hello-world-durable-object hello-world-workflows
  scheduled queues openapi)
workers_frameworks=(analog angular astro docusaurus gatsby hono next next-opennext nuxt qwik react
  react-router redwood solid svelte tanstack-start vike vue waku)

# create-cloudflare's own arguments per framework (its e2e test-config.ts, workers platform):
# C3 options, then `--` and the framework tool's.
c3_args() { # framework
  case "$1" in
    analog) echo "-- --skipTailwind" ;;
    angular) echo "-- --style sass" ;;
    astro) echo "-- --skip-houston --no-install --no-git --template blog --typescript strict" ;;
    docusaurus) echo "-- --package-manager npm" ;;
    next) echo "--variant vinext" ;;
    next-opennext) echo "--variant opennext" ;;
    # nuxi's own flags for what C3's e2e answers at the prompt (no official modules).
    nuxt) echo "-- --template minimal --no-modules" ;;
    react-router) echo "-- --no-install --no-git-init" ;;
    solid) echo "-- --ts --v2 --template basic" ;;
    svelte) echo "-- --no-install --no-add-ons --template minimal --types ts" ;;
    vue) echo "--ts" ;;
  esac
}

# The package manager C3 runs under, as C3's e2e runs each framework (Nuxt's creation fails
# under npm: "Cannot read properties of null (reading 'edgesOut')").
c3_pm() { # framework
  case "$1" in
    nuxt) echo pnpm ;;
    *) echo npm ;;
  esac
}

# Host-side heavy work stays off cores 0-1 (the dev UI servers): a systemd scope for the
# processes, --cpuset-cpus for the containers whose CPU time lands in dockerd's cgroup. The
# cores are the host's online ones but 0 and 1 (some cores of the dev host are offline, so a
# fixed range such as 2-11 names cores that are not there): the host's build-cpus, which devbuild
# uses too, else derived from the online cores.
heavy_cpus() {
  [[ $host != local ]] || return 0
  [ -n "${heavy_cpu_list:-}" ] || heavy_cpu_list=$(remote "command -v build-cpus >/dev/null && build-cpus" || true)
  [ -n "${heavy_cpu_list:-}" ] || heavy_cpu_list=$(remote "cat /sys/devices/system/cpu/online" | tr ',' '\n' \
    | while IFS=- read -r a b; do for ((i = a; i <= ${b:-$a}; i++)); do [ "$i" -gt 1 ] && echo "$i"; done; done \
    | paste -sd, -)
  echo "$heavy_cpu_list"
}
# The local host (E2E_HOST=local) has no systemd: its heavy work queues on the slots only.
[[ $host == local ]] || heavy="systemd-run --scope -q -p CPUWeight=50 -p IOWeight=50 -p AllowedCPUs="

workers_projects() {
  local p
  for p in "${workers_templates[@]}"; do echo "$p"; done
  for p in "${workers_types[@]}"; do echo "c3-$p"; done
  for p in "${workers_frameworks[@]}"; do echo "fw-$p"; done
}

step_workers() {
  mkdir -p "$results/workers"
  local w="$dir/.e2e/workers/src" p projects failed=0 started
  local c3_flags="--no-deploy --no-git --no-agents --no-open --no-auto-update -y"
  read -r -a projects <<<"${E2E_WORKERS:-$(workers_projects | tr '\n' ' ')}"
  say "Workers projects (ADR-0122): ${#projects[@]} projects, templates @${templates_ref:0:12}, C3 $c3_version"
  remote "set -e; mkdir -p '$w'; cd '$dir/.e2e/workers'
    if [ ! -d templates ]; then git init -q templates; git -C templates remote add origin https://github.com/cloudflare/templates
      git -C templates fetch -q --depth 1 origin $templates_ref; git -C templates checkout -q FETCH_HEAD; fi"
  COPYFILE_DISABLE=1 tar --no-xattrs -C "$ROOT/scripts/e2e-devhost/workers" -cf - create.sh \
    | remote "tar --no-same-owner -xf - -C '$dir/.e2e/workers'"
  for p in "${projects[@]}"; do
    started=$(date +%s)
    local create=""
    case "$p" in
      c3-*) create="--type=${p#c3-} --lang=ts $c3_flags" ;;
      fw-*) create="--framework=$(echo "${p#fw-}" | sed 's/-opennext$//') --platform=workers $c3_flags $(c3_args "${p#fw-}")" ;;
      *) remote "[ -d '$w/$p' ] || cp -R '$dir/.e2e/workers/templates/$p' '$w/$p'" ;;
    esac
    if [ -n "$create" ]; then
      remote "[ -d '$w/$p' ] || $heavy$(heavy_cpus) sh '$dir/.e2e/slot.sh' docker run --rm --cpuset-cpus $(heavy_cpus) -v '$w:/w' \\
        -v '$dir/.e2e/workers/create.sh:/create.sh:ro' -w /w -e CI=1 -e C3_VERSION=$c3_version \\
        -e ANSWER=$( [ "$p" = fw-gatsby ] && echo n ) -e C3_PM=$(c3_pm "${p#fw-}") \\
        node:24-bookworm sh /create.sh $p $create" >"$results/workers/$p-create.log" 2>&1 \
        || { echo "{\"project\":\"$p\",\"ok\":false,\"stage\":\"create\"}" >"$results/workers/$p.json"; failed=1; continue; }
    fi
    remote "rm -f '$dir/.e2e/driver/workers/$p/build.log'"
    driver workers-translate "$p" | tail -n 1 >"$results/workers/$p.translate" \
      || { echo "{\"project\":\"$p\",\"ok\":false,\"stage\":\"translate\"}" >"$results/workers/$p.json"; failed=1; continue; }
    if ! jq -e .ok "$results/workers/$p.translate" >/dev/null; then
      jq -c '{project, ok: false, stage: "translate", errors}' "$results/workers/$p.translate" >"$results/workers/$p.json"
      failed=1; continue
    fi
    if ! remote "set -eo pipefail; cd '$dir'; $heavy$(heavy_cpus) sh '$dir/.e2e/slot.sh' docker build --progress=plain --cpuset-cpus $(heavy_cpus) \
        -f '$dir/.e2e/driver/workers/$p/Dockerfile' --build-arg OPNGW_ENVIRONMENT=production \
        -t localhost:5000/e2e/w-$p:1 '$w/$p' 2>&1 | grep -v '^#[0-9]* .*echo .Ly8g'
      docker --config '$dir/.e2e/docker' push -q localhost:5000/e2e/w-$p:1 >/dev/null" \
        >"$results/workers/$p-build.log" 2>&1; then
      echo "{\"project\":\"$p\",\"ok\":false,\"stage\":\"build\"}" >"$results/workers/$p.json"
      grep -E 'opngw: |ERR|rror' "$results/workers/$p-build.log" | tail -n 15 >&2; failed=1; continue
    fi
    # A cf CLI project (cloudflare.config.ts): translated again from the configuration its build
    # wrote, as a deployment does (ADR-0122 addendum 2026-12-05).
    if jq -e .deferred "$results/workers/$p.translate" >/dev/null; then
      grep -a 'opngw:config' "$results/workers/$p-build.log" | remote "cat > '$dir/.e2e/driver/workers/$p/build.log'"
      driver workers-translate "$p" | tail -n 1 >"$results/workers/$p.translate" \
        || { echo "{\"project\":\"$p\",\"ok\":false,\"stage\":\"translate-built\"}" >"$results/workers/$p.json"; failed=1; continue; }
      if ! jq -e .ok "$results/workers/$p.translate" >/dev/null; then
        jq -c '{project, ok: false, stage: "translate-built", errors}' "$results/workers/$p.translate" >"$results/workers/$p.json"
        failed=1; continue
      fi
    fi
    remote "echo '$(pushed "w-$p")' > '$dir/.e2e/driver/workers/$p/image'"
    driver workers-deploy "$p" | tail -n 1 | jq -c --argjson s "$(( $(date +%s) - started ))" '. + {seconds: $s}' \
      | tee "$results/workers/$p.json" >&2 || { failed=1; continue; }
    jq -e .ok "$results/workers/$p.json" >/dev/null || failed=1
  done
  jq -s '{ok: all(.ok), projects: map({project, ok, stage, deployment, checks, seconds})}' \
    "$results"/workers/*.json >"$results/workers.json" || true
  jq -c '.projects[] | [.project, .ok, (.stage // .deployment)]' "$results/workers.json" >&2 || true
  [ "$failed" = 0 ] || { compose logs --tail 80 runner control >&2; exit 1; }
}

ip_of() { # compose service
  remote "docker inspect --format '{{(index .NetworkSettings.Networks \"opngw\").IPAddress}}' \$(cd '$dir' && docker compose ps -q $1)"
}

# The first user alone, for runs of single steps (e.g. `up setup workers`); `test` does it too.
step_setup() {
  mkdir -p "$results"
  say "first user with a software passkey"
  driver setup | tail -n 1 | tee "$results/setup.json"
}

step_test() {
  local address out
  address=$(public_address)
  mkdir -p "$results"
  say "first user with a software passkey"
  driver setup | tail -n 1 | tee "$results/setup.json"
  say "standalone PostgreSQL, applications hello and sdk, isolate edge"
  driver deploy | tail -n 1 | tee "$results/deploy.json"
  jq -e .ok "$results/deploy.json" >/dev/null || { compose logs --tail 80 runner control >&2; exit 1; }

  say "bindings through the proxy in the environment's network"
  local hello_port
  hello_port=$(remote "docker ps --filter label=com.opngw.application --filter label=com.opngw.component=web --format '{{.Ports}}'" \
    | grep -oE '10\.233\.0\.1:[0-9]+' | head -n 1 || true)
  E2E_PROBE="opngw-bindings:80,$(ip_of gateway):7443,$(ip_of gateway):8443,$(ip_of storage):9000,$(ip_of database):9100,$(ip_of control):8444,10.233.0.1:5000${hello_port:+,$hello_port},$address:22,$address:$https_port" \
    driver sdk | tail -n 1 | tee "$results/sdk.json"
  say "isolate edge: routed through the gateway, bindings in env"
  driver isolate | tail -n 1 | tee "$results/isolate.json"

  say "listeners on the host (not loopback)"
  remote "ss -ltnH" | awk '{print $4}' | grep -vE '^(127\.|\[::1\]|\[::ffff:127\.)' | sort -u | tee "$results/listeners.txt"
  say "ports reachable from here on $address"
  out=""
  for port in 22 $http_port $https_port 3000 3001 5000 5080 5432 7443 8080 8081 8082 8444 8445 9000 9090 9100; do
    if nc -z -w 2 "$address" "$port" 2>/dev/null; then out+="$port open"$'\n'; else out+="$port closed"$'\n'; fi
  done
  printf '%s' "$out" | tee "$results/ports.txt"
}

step_kvq() {
  mkdir -p "$results"
  say "KV and queues: isolate jobs, producer awake, consumer woken from sleep"
  driver kvq | tail -n 1 | tee "$results/kvq.json"
  jq -e .ok "$results/kvq.json" >/dev/null || { compose logs --tail 80 runner control >&2; exit 1; }
}

step_objects() {
  mkdir -p "$results"
  say "Durable Objects and a workflow started from code: isolate rooms"
  driver objects | tail -n 1 | tee "$results/objects.json"
  jq -e .ok "$results/objects.json" >/dev/null || { compose logs --tail 80 runner control >&2; exit 1; }
}

step_matrix() {
  mkdir -p "$results"
  say "the binding matrix (ADR-0121): Durable Objects in Go, Python, Rust, TypeScript and JavaScript"
  driver matrix | tail -n 1 | tee "$results/matrix.json"
  remote "docker ps --filter label=com.opngw.class-host --format '{{.Names}} {{.Status}}'" \
    | tee "$results/matrix-class-hosts.txt" >&2
  jq -e .ok "$results/matrix.json" >/dev/null || { compose logs --tail 120 runner bindings control >&2; exit 1; }
  step_sleep
}

# Class hosts of a sleeping environment (part of step matrix; alone on a kept installation after
# `build images`, the runner and the bindings proxy then run the new agent image).
step_sleep() {
  mkdir -p "$results"
  compose up -d --no-deps runner bindings >&2
  say "class hosts of a sleeping environment (ADR-0121 §2): idle stop, an alarm, a request"
  driver matrix-sleep | tail -n 1 | tee "$results/matrix-sleep.json"
  # Cold starts of class hosts as the runner logged them (created → classes registered).
  compose logs --no-log-prefix runner 2>/dev/null | grep -E 'class host ready|class host of a sleeping|idle while its environment sleeps' \
    | jq -c '{t: .timestamp, msg: .message, workload, reason, cold_start_ms}' 2>/dev/null \
    | tee "$results/matrix-class-host-starts.txt" | tail -n 8 >&2 || true
  jq -e .ok "$results/matrix-sleep.json" >/dev/null || { compose logs --tail 120 runner bindings control >&2; exit 1; }
}

step_branches() {
  mkdir -p "$results"
  say "database branches of previews (ADR-0120): SQLite and PostgreSQL"
  driver branches | tail -n 1 | tee "$results/branches.json"
  compose logs --no-log-prefix database 2>/dev/null | grep -E 'branch' \
    | tail -n 5 | tee "$results/branches-database.log" >&2 || true
  jq -e .ok "$results/branches.json" >/dev/null || { compose logs --tail 80 database control >&2; exit 1; }
  say "the SQLite branches' files are gone from the database node"
  local id left instance volume
  for id in $(jq -r '.sqlite.branch_ids[]' "$results/branches.json" | tr -d '-'); do
    left=$(remote "docker run --rm -u 0 --network none -v opngw_database-data:/d --entrypoint sh e2e/app:local -c 'find /d -name \"$id*\"'")
    echo "$id: ${left:-no files}" | tee -a "$results/branches-files.txt" >&2
    [[ -z "$left" ]] || { echo "files of a removed branch are left" >&2; exit 1; }
  done
  say "the PostgreSQL branch is dropped from the preview instance's volume"
  instance=$(jq -r '.pg.instance' "$results/branches.json")
  volume="opngw-${instance%-db}-data"
  remote "docker run --rm -u 0 --network none -v $volume:/v --entrypoint sh e2e/app:local -c 'ls /v/pgdata/base | wc -l; du -sm /v | cut -f1'" \
    | tee "$results/branches-volume.txt" >&2
  # template0, template1 and postgres: the branch's own database is gone.
  [[ $(head -n 1 "$results/branches-volume.txt") == 3 ]] || { echo "the branch's database is still in $volume" >&2; exit 1; }
}

# The storage node's metadata against its blob files: `<objects of the buckets named in $1>
# <blob files no object, version or part refers to> <blob files>`.
storage_check() { # comma-separated bucket names
  local volume
  volume=$(remote "docker volume ls -q" | grep -E 'storage-data$' | head -n 1)
  remote "docker run --rm -u 0 --network none -v $volume:/s -e BUCKETS='$1' --entrypoint python e2e/app:local -c '
import glob, json, os, sqlite3
meta = glob.glob(\"/s/**/meta.db\", recursive=True)[0]
db = sqlite3.connect(\"file:\" + meta + \"?mode=ro\", uri=True)
names = [b for b in os.environ[\"BUCKETS\"].split(\",\") if b]
rows = sum(db.execute(\"SELECT count(*) FROM objects WHERE bucket = ?\", (b,)).fetchone()[0] for b in names)
used = set()
for (blobs,) in db.execute(\"SELECT blobs FROM objects UNION ALL SELECT blobs FROM versions\"):
    used.update(i.replace(\"-\", \"\") for i, _ in json.loads(blobs))
used.update(b.replace(\"-\", \"\") for (b,) in db.execute(\"SELECT blob FROM parts\"))
files = [os.path.basename(f) for f in glob.glob(os.path.dirname(meta) + \"/blobs/*/*\")]
print(rows, len([f for f in files if f not in used]), len(files))
'"
}

# Waits until no managed volume's name matches $1; prints the seconds it took.
volume_gone() { # pattern limit
  local started=$SECONDS
  while (( SECONDS - started < $2 )); do
    if ! remote "docker volume ls -q --filter label=com.opngw.managed=true" | grep -qE -- "$1"; then
      echo $(( SECONDS - started )); return 0
    fi
    sleep 5
  done
  return 1
}

step_replicas() {
  mkdir -p "$results"
  say "SQLite read replicas (ADR-0125): a second database node, sessions, forwarded writes, lag"
  local key image network
  key=$(driver replicas-key | tail -n 1 | jq -r .)
  image=$(remote "docker inspect --format '{{.Config.Image}}' \$(docker ps -qf label=com.docker.compose.service=database | head -n 1)")
  network=$(remote "docker inspect --format '{{range \$k, \$v := .NetworkSettings.Networks}}{{\$k}} {{end}}' \$(docker ps -qf label=com.docker.compose.service=database | head -n 1)" | awk '{print $1}')
  remote "docker rm -f opngw-e2e-database2 >/dev/null 2>&1 || true
    docker run -d --name opngw-e2e-database2 --label com.opngw.managed=true --network $network \
      --network-alias database2 --read-only --tmpfs /tmp --cap-drop ALL \
      --security-opt no-new-privileges:true -v opngw_shared:/shared:ro \
      -e OPNGW_ENDPOINT=https://control:8444 -e OPNGW_CA=/shared/sync-ca.pem \
      -e OPNGW_SETUP_KEY='$key' -e OPNGW_NODE_NAME=database-2 -e OPNGW_STATE_DIR=/tmp/database \
      -e OPNGW_LISTEN=0.0.0.0:9100 -e OPNGW_ADVERTISE_URL=http://database2:9100 \
      $image database >/dev/null"
  local ok=0
  driver replicas | tail -n 1 | tee "$results/replicas.json"
  jq -e .ok "$results/replicas.json" >/dev/null && ok=1
  remote "docker logs opngw-e2e-database2 2>&1" | grep -E 'replica|snapshot|primary' | tail -n 8 \
    | tee "$results/replicas-node2.log" >&2 || true
  driver replicas-cleanup | tail -n 1 >&2 || true
  remote "docker rm -f opngw-e2e-database2 >/dev/null 2>&1 || true"
  [[ $ok == 1 ]] || { compose logs --tail 60 database control >&2; exit 1; }
}

step_previews() {
  mkdir -p "$results"
  local check env seconds instance volume buckets
  say "previews with buckets, sign-in and a volume (ADR-0120 addendum)"
  driver previews | tail -n 1 | tee "$results/previews.json"
  jq -e .ok "$results/previews.json" >/dev/null || { compose logs --tail 80 control storage runner >&2; exit 1; }
  env=$(jq -r .removed.environment "$results/previews.json")
  say "the runner removes the preview's retired volume"
  seconds=$(volume_gone "-$env-" 120) || { remote "docker volume ls" >&2; compose logs --tail 40 runner >&2; exit 1; }
  echo "volume of $env gone after ${seconds}s" | tee "$results/previews-volume.txt" >&2
  say "the storage node deleted the preview buckets' objects and blobs"
  buckets=$(jq -r '.isolation.preview_buckets | join(",")' "$results/previews.json")
  for _ in $(seq 1 24); do
    check=$(storage_check "$buckets")
    [[ "${check% *}" == "0 0" ]] && break
    sleep 5
  done
  echo "objects of $buckets, orphaned blobs, blob files: $check" | tee "$results/previews-blobs.txt" >&2
  [[ "${check% *}" == "0 0" ]] || { echo "objects or blobs of the removed preview are left" >&2; exit 1; }
  if [[ -f "$results/branches.json" ]]; then
    say "the PostgreSQL branch's volume (step branches) goes once its backups are deleted"
    instance=$(jq -r '.pg.instance' "$results/branches.json")
    volume="${instance%-db}-data"
    seconds=$(volume_gone "^opngw-$volume\$" 420) || { echo "opngw-$volume is still there" >&2; exit 1; }
    echo "opngw-$volume gone ${seconds}s after this check began" | tee -a "$results/previews-volume.txt" >&2
  fi
}

step_coldstart() {
  mkdir -p "$results"
  local app
  for app in ${E2E_COLDSTART_APPS:-hello edge}; do
    say "cold starts of $app ($runs runs, idle $idle)"
    driver coldstart "$app" "$runs" | tail -n 1 | tee "$results/coldstart-$app.json"
  done
  say "bindings of sdk and edge after sleeping and waking"
  E2E_PROBE="" driver sdk | tail -n 1 | tee "$results/sdk-after-wake.json"
  driver isolate | tail -n 1 | tee "$results/isolate-after-wake.json"
  say "memory on the host"
  remote "free -m; docker stats --no-stream --format '{{.Name}} {{.MemUsage}}'" | tee "$results/memory.txt"
}

step_restore() {
  mkdir -p "$results"
  say "Durable Object backups (ADR-0092): counters in rooms, a backup on request"
  driver objects-backup | tail -n 1 | tee "$results/objects-backup.json"
  jq -e .ok "$results/objects-backup.json" >/dev/null || { compose logs --tail 80 runner control >&2; exit 1; }
  compose logs --no-log-prefix runner 2>/dev/null | grep -E 'Durable Objects backed up|object backup failed' \
    | tail -n 5 | tee "$results/objects-backup-runner.log" >&2 || true
  say "same runner: namespace directories as workerd made them (agent 0.1.5), then a restore in place"
  objects_volume "for d in /o/*/*/*/*/; do chown 65534:65534 \"\$d\"; chmod 0755 \"\$d\"; done" >/dev/null
  driver objects-restore-here | tail -n 1 | tee "$results/objects-restore-here.json"
  objects_volume "ls -lan /o/*/*/*/" | tee "$results/objects-restore-here-dirs.txt" >&2
  jq -e .ok "$results/objects-restore-here.json" >/dev/null || { compose logs --tail 80 runner control >&2; exit 1; }
  say "same runner again: what the first restore replaced cannot be removed and is moved aside"
  driver objects-restore-here | tail -n 1 | tee "$results/objects-restore-again.json"
  objects_volume "ls -lan /o/*/*/*/" | tee "$results/objects-restore-again-dirs.txt" >&2
  jq -e .ok "$results/objects-restore-again.json" >/dev/null || { compose logs --tail 80 runner control >&2; exit 1; }
  say "a restore while the backup bucket is unreachable fails its deployment at once"
  compose stop storage >&2
  driver objects-restore-fails | tail -n 1 | tee "$results/objects-restore-fails.json" || true
  compose start storage >&2
  compose logs --no-log-prefix runner 2>/dev/null | grep -E 'Durable Objects restored|restore of Durable Objects' \
    | tail -n 5 | tee "$results/objects-restore-here-runner.log" >&2 || true
  jq -e .ok "$results/objects-restore-fails.json" >/dev/null || { compose logs --tail 80 runner control >&2; exit 1; }
  say "runner loss: the runner, its state and its objects volume are gone, its node is removed"
  compose stop runner >&2
  compose rm -f runner >&2
  remote "ids=\$(docker ps -aq --filter label=com.opngw.isolate-host); [ -z \"\$ids\" ] || docker rm -f \$ids >/dev/null
    docker volume rm opngw_runner-data opngw_objects >/dev/null"
  driver objects-runner-gone | tail -n 1 | tee "$results/objects-runner-gone.json"
  jq -e .ok "$results/objects-runner-gone.json" >/dev/null || { compose logs --tail 80 control >&2; exit 1; }
  say "a new runner joins with an empty disk; the restore moves rooms there"
  compose up -d --no-deps runner >&2
  driver objects-restore | tail -n 1 | tee "$results/objects-restore.json"
  compose logs --no-log-prefix runner 2>/dev/null | grep -E 'Durable Objects (restored|backed up)|restore of Durable Objects' \
    | tail -n 5 | tee "$results/objects-restore-runner.log" >&2 || true
  jq -e .ok "$results/objects-restore.json" >/dev/null || { compose logs --tail 80 runner control >&2; exit 1; }
}

# Runs a shell command as root over the runner's objects volume (mounted at /o), with the test
# application's image (it has a shell; the runner's has none).
objects_volume() { # command
  remote "docker run --rm -u 0 --network none -v opngw_objects:/o --entrypoint sh e2e/app:local -c '$1'"
}

# The installation's containers, networks and volumes, and the runner's (images stay).
uninstall() {
  remote "set -u
    if [ -f '$dir/docker-compose.yml' ]; then (cd '$dir' && docker compose down -v --remove-orphans --timeout 5) || true; fi
    ids=\$(docker ps -aq --filter label=com.opngw.managed=true); [ -z \"\$ids\" ] || docker rm -f \$ids >/dev/null
    ids=\$(docker ps -aq --filter label=com.opngw.isolate-host); [ -z \"\$ids\" ] || docker rm -f \$ids >/dev/null
    ids=\$(docker ps -aq --filter label=com.opngw.class-host); [ -z \"\$ids\" ] || docker rm -f \$ids >/dev/null
    ids=\$(docker ps -aq --filter label=com.opngw.bundle); [ -z \"\$ids\" ] || docker rm -f \$ids >/dev/null
    docker network rm opngw-isolates >/dev/null 2>&1 || true
    ids=\$(docker network ls -q --filter label=com.opngw.managed=true); [ -z \"\$ids\" ] || docker network rm \$ids >/dev/null
    ids=\$(docker volume ls -q --filter label=com.opngw.managed=true); [ -z \"\$ids\" ] || docker volume rm \$ids >/dev/null
    # Volumes the isolate hosts still mounted when compose went down (bindings, objects).
    ids=\$(docker volume ls -q --filter label=com.docker.compose.project=opngw); [ -z \"\$ids\" ] || docker volume rm \$ids >/dev/null
    rm -rf '$dir/.e2e/driver'/* '$dir/.e2e/docker' '$dir/.opngw' '$dir/.env'"
}

# A fresh installation on the same host and images: uninstall, then `up` again.
# Mail (ADR-0157 §4): Mailpit as the relay and a lab resolver for mail.<domain>, added to the
# installation by a compose file of the step; the control plane and the gateway use the resolver.
mail_lab_up() { # dnsmasq options file on the host
  local subnet dns_ip
  subnet=$(remote "sed -n 's/^OPNGW_SUBNET=//p' '$dir/.env'")
  dns_ip="${subnet%.*/*}.253"
  remote "set -e; cd '$dir'
    docker build -q -t e2e/maildns:local - >/dev/null <<'DOCKERFILE'
FROM alpine:3.22
RUN apk add --no-cache dnsmasq
DOCKERFILE
    cat > mail-lab.yml <<YAML
# Generated by scripts/e2e-devhost.sh step mail (ADR-0157 §4).
services:
  mailpit:
    image: axllent/mailpit:v1.33.1
    restart: unless-stopped
    networks: [opngw]
  maildns:
    image: e2e/maildns:local
    restart: unless-stopped
    networks:
      opngw: { ipv4_address: $dns_ip }
    volumes: ['./.e2e/maildns.conf:/etc/dnsmasq.d/lab.conf:ro']
    command: [dnsmasq, -k, --log-facility=-, --conf-dir=/etc/dnsmasq.d]
  control:
    dns: [$dns_ip]
  gateway:
    dns: [$dns_ip]
YAML
    touch .e2e/maildns.conf
    files=\$(sed -n 's/^COMPOSE_FILE=//p' .env)
    case \":\$files:\" in *:mail-lab.yml:*) ;; *)
      sed -i '/^COMPOSE_FILE=/d' .env
      echo \"COMPOSE_FILE=\${files:-docker-compose.yml}:mail-lab.yml\" >> .env ;;
    esac
    docker compose up -d mailpit maildns control gateway >/dev/null 2>&1"
  for _ in $(seq 1 60); do
    remote "curl -fsS http://127.0.0.1:9090/readyz" >/dev/null 2>&1 && break
    sleep 2
  done
}

# The DNS plan of the onboarded domain (driver mail-onboard) as dnsmasq records, plus the lab's
# sender domain (SPF for the bridge the test mail comes from) and the mail host.
mail_lab_records() { # plan JSON file
  local address
  address=$(public_address)
  jq -r --arg domain "$domain" --arg address "$address" '
    def chunks: [range(0; length; 250) as $i | .[$i:$i+250]] | map("\"" + . + "\"") | join(",");
    (.records[] |
      if .type == "TXT" then "txt-record=\(.name),\(.value | chunks)"
      elif .type == "MX" then "mx-host=\(.name),\(.value),\(.priority // 10)"
      elif .type == "CNAME" then "cname=\(.name),\(.value)"
      else empty end),
    "txt-record=sender.\($domain),\"v=spf1 ip4:10.0.0.0/8 ip4:172.16.0.0/12 ip4:192.168.0.0/16 -all\"",
    "address=/mx.\($domain)/\($address)",
    "log-queries"' "$1"
}

step_mail() {
  mkdir -p "$results"
  say "mail (ADR-0157): Mailpit relay and lab resolver"
  mail_lab_up
  say "mail: onboarding mail.$domain, its DNS plan into the lab resolver"
  driver mail-onboard | tail -n 1 | tee "$results/mail-onboard.json"
  jq -e .ok "$results/mail-onboard.json" >/dev/null || { compose logs --tail 80 control >&2; exit 1; }
  mail_lab_records "$results/mail-onboard.json" > "$results/maildns.conf"
  remote "cat > '$dir/.e2e/maildns.conf'" < "$results/maildns.conf"
  compose restart maildns >&2
  say "mail: a Worker sends (binding → Mailpit, DKIM) and receives (SMTP → email() → reply)"
  driver mail | tail -n 1 | tee "$results/mail.json"
  jq -e .ok "$results/mail.json" >/dev/null || { compose logs --tail 120 control gateway runner >&2; exit 1; }
}

# Highly available control plane (ADR-0151): deploy/compose/ha from the staged sources with the
# images of step images; both instances healthy (`opngw-control ready`), control-1 holds the jobs
# lease, the gateway syncs; control-1 stops, control-2 takes the lease over and the gateway keeps
# its readiness through control-2. Independent of the installation of step up.
step_ha() {
  local ha="$dir/ha" project=opngw-e2e-ha
  say "ha (ADR-0151): two control plane instances on PostgreSQL (deploy/compose/ha)"
  remote "set -e; rm -rf '$ha'; mkdir -p '$ha'
    cp -r $remote_src/opngw/deploy/compose/ha $remote_src/opngw/deploy/compose/cluster '$ha/'
    openssl rand -hex 32 > '$ha/setup-key'; openssl rand -hex 24 > '$ha/pg-password'"
  local dc="cd '$ha/ha' && OPNGW_REGISTRY=$registry OPNGW_TAG=local OPNGW_HTTPS_PORT=$((https_port + 100)) OPNGW_SETUP_KEY=\$(cat ../setup-key) POSTGRES_PASSWORD=\$(cat ../pg-password) docker compose -p $project"
  ha_down() { remote "$dc down -v --remove-orphans >/dev/null 2>&1 || true; rm -rf '$ha'"; }
  ha_fail() { remote "$dc logs --tail 60 control-1 control-2 gateway" >&2 || true; ha_down; exit 1; }
  remote "$dc up -d --wait --wait-timeout 240" >&2 || ha_fail
  gateway_ready() {
    remote "docker run --rm --network ${project}_default busybox:1.37 wget -qO- -T 3 http://gateway:9090/readyz" >/dev/null 2>&1
  }
  lease_taken() { remote "$dc logs $1 2>&1 | grep -q 'jobs lease taken'"; }
  local i
  for i in $(seq 1 30); do gateway_ready && break; sleep 2; done
  gateway_ready || { echo "ha: the gateway did not become ready" >&2; ha_fail; }
  lease_taken control-1 || { echo "ha: control-1 does not hold the jobs lease" >&2; ha_fail; }
  if lease_taken control-2; then echo "ha: both instances claim the jobs lease" >&2; ha_fail; fi
  say "ha: stopping control-1"
  local stopped=$SECONDS
  remote "$dc stop control-1" >&2
  for i in $(seq 1 30); do lease_taken control-2 && break; sleep 2; done
  lease_taken control-2 || { echo "ha: control-2 did not take the jobs lease over" >&2; ha_fail; }
  say "ha: control-2 runs the jobs after $((SECONDS - stopped)) s"
  remote "$dc ps --format '{{.Service}} {{.Health}}' | grep -qx 'control-2 healthy'" || { echo "ha: control-2 is not healthy" >&2; ha_fail; }
  sleep 10
  gateway_ready || { echo "ha: the gateway lost its readiness without control-1" >&2; ha_fail; }
  say "ha: ok (failover through the database lease, gateway ready on control-2)"
  ha_down
}

# Stream (ADR-0131 and its addendum of 2026-12-06): a 4 s test video made with the transcoder
# image's ffmpeg, uploaded as a direct creator upload through the gateway onto the Stream host's
# listener, transcoded by an opngw-transcoder container on the runner, played as HLS through the
# gateway, then only with a signed URL; deleted afterwards.
step_stream() {
  mkdir -p "$results"
  say "stream: test video, upload, transcode, HLS playback, signed URLs"
  remote "set -e; docker run --rm --user 0 --entrypoint ffmpeg -v '$dir/.e2e/driver:/out' $registry/opngw-transcoder:local \
      -loglevel error -y -f lavfi -i testsrc=duration=4:size=320x240:rate=25 -f lavfi -i sine=duration=4 \
      -c:v libx264 -pix_fmt yuv420p -c:a aac -shortest /out/stream.mp4
    chown 65532:65532 '$dir/.e2e/driver/stream.mp4'"
  driver stream | tail -n 1 | tee "$results/stream.json"
  jq -e .ok "$results/stream.json" >/dev/null || { compose logs --tail 80 control runner >&2; exit 1; }
}

# The monorepo lab of step monorepo: the stand-in for GitHub (scripts/e2e-devhost/ghstub) as the
# compose service `ghstub` at a fixed address of the installation's network, serving Git over
# HTTPS as github.com with a certificate of a lab CA; BuildKit resolves github.com to it and trusts
# that CA; the control plane's github_api and github_web point at it. The webhook secret and the
# lab CA's key stay in E2E_DIR/.e2e (the driver reads the secret from its state directory).
monorepo_lab_up() {
  local subnet ip build_ip image lab="$dir/.e2e/monorepo"
  subnet=$(remote "sed -n 's/^OPNGW_SUBNET=//p' '$dir/.env'")
  ip="${subnet%.*/*}.252"
  # BuildKit is only on the build network (opngw-build): the stand-in joins it too.
  subnet=$(remote "sed -n 's/^OPNGW_BUILD_SUBNET=//p' '$dir/.env'")
  subnet=${subnet:-10.234.255.0/24}
  build_ip="${subnet%.*/*}.252"
  image=$(remote "cd '$dir' && docker compose config --format json" | jq -r .services.buildkit.image)
  remote "bash -s" >&2 <<SH
set -e
mkdir -p '$lab/tls'; cd '$lab'
if [ ! -f tls/tls.crt ]; then
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 7 \
    -subj '/CN=opngw e2e lab CA' -keyout ca.key -out ca.crt 2>/dev/null
  openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /CN=github.com \
    -keyout tls/tls.key -out tls.csr 2>/dev/null
  printf 'subjectAltName=DNS:github.com\nextendedKeyUsage=serverAuth\n' > tls.ext
  openssl x509 -req -in tls.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 7 -extfile tls.ext \
    -out tls/tls.crt 2>/dev/null
  chmod 644 tls/tls.key
fi
secret='$dir/.e2e/driver/github-webhook-secret'
[ -f "\$secret" ] || openssl rand -hex 32 > "\$secret"
chown 65532:65532 "\$secret"; chmod 600 "\$secret"
docker run --rm --entrypoint cat '$image' /etc/ssl/certs/ca-certificates.crt > ca-bundle.crt
cat ca.crt >> ca-bundle.crt
cat > '$dir/monorepo-lab.yml' <<YAML
# Generated by scripts/e2e-devhost.sh step monorepo (ROADMAP M18 outcome).
services:
  ghstub:
    image: e2e/ghstub:local
    restart: unless-stopped
    networks:
      opngw: { ipv4_address: $ip }
      build: { ipv4_address: $build_ip }
    environment:
      GHSTUB_TLS_DIR: /tls
      GHSTUB_WEBHOOK_SECRET_FILE: /run/e2e/webhook-secret
    volumes:
      - ./.e2e/monorepo/tls:/tls:ro
      - ./.e2e/driver/github-webhook-secret:/run/e2e/webhook-secret:ro
      - ghstub-git:/srv/git
  buildkit:
    extra_hosts: ['github.com:$build_ip']
    volumes:
      - ./.e2e/monorepo/ca-bundle.crt:/etc/ssl/certs/ca-certificates.crt:ro
volumes:
  ghstub-git: {}
YAML
cd '$dir'
files=\$(sed -n 's/^COMPOSE_FILE=//p' .env)
case ":\$files:" in *:monorepo-lab.yml:*) ;; *)
  sed -i '/^COMPOSE_FILE=/d' .env
  echo "COMPOSE_FILE=\${files:-docker-compose.yml}:monorepo-lab.yml" >> .env ;;
esac
toml=.opngw/config/control.toml
grep -q '^github_api = ' \$toml \
  || sed -i 's|^\[hosting\]\$|&\ngithub_api = "http://ghstub:8080"\ngithub_web = "http://ghstub:8080"|' \$toml
grep -q '^github_api = "http://ghstub:8080"\$' \$toml
docker compose up -d ghstub buildkit control runner >/dev/null 2>&1
# control.toml is a mounted file: compose does not recreate control for it.
docker compose restart control >/dev/null 2>&1
SH
  for _ in $(seq 1 60); do
    remote "curl -fsS http://127.0.0.1:9090/readyz" >/dev/null 2>&1 && break
    sleep 2
  done
  echo "$ip"
}

# Commits the work tree of the monorepo and pushes it to the lab Git server; prints the commit.
monorepo_commit() { # ghstub address, message
  remote "set -e; cd '$dir/.e2e/monorepo/work'
    git add -A >/dev/null
    git -c user.name=e2e -c user.email=e2e@$domain commit -q -m '$2' >/dev/null
    git push -q -f http://$1:8080/e2e/monorepo.git HEAD:main >/dev/null 2>&1
    git rev-parse HEAD"
}

step_monorepo() {
  mkdir -p "$results"
  local ip sha out failed=0
  say "monorepo (ROADMAP M18): lab Git server and GitHub stand-in, BuildKit trusts it as github.com"
  ip=$(monorepo_lab_up)
  remote "set -e; rm -rf '$dir/.e2e/monorepo/work'; cp -R $remote_src/monorepo '$dir/.e2e/monorepo/work'
    cd '$dir/.e2e/monorepo/work'; sed -i 's/__DOMAIN__/$domain/g' apps/*/opngw.yaml
    git init -q -b main ."
  sha=$(monorepo_commit "$ip" "shop and billing")
  say "monorepo: GitHub App, installation and the applications imported from github.com/e2e/monorepo@${sha:0:12}"
  driver monorepo-setup | tail -n 1 | tee "$results/monorepo-setup.json"
  jq -e .ok "$results/monorepo-setup.json" >/dev/null || { compose logs --tail 60 control ghstub >&2; exit 1; }

  say "monorepo 1: one push deploys both applications, every component built from the repository"
  remote "cd '$dir/.e2e/monorepo/work' && echo 'Release 1.' >> README.md"
  sha=$(monorepo_commit "$ip" "release 1")
  E2E_PUSH_SHA=$sha driver monorepo-push first | tail -n 1 | tee "$results/monorepo-push.json"
  jq -e .ok "$results/monorepo-push.json" >/dev/null || failed=1

  say "monorepo 2-5: an order end to end, api private, a foreign caller refused, no internal names"
  driver monorepo-check | tail -n 1 | tee "$results/monorepo-check.json"
  jq -e .ok "$results/monorepo-check.json" >/dev/null || failed=1

  say "monorepo 6-7: a change to api only, pushed while requests go through web"
  remote "cd '$dir/.e2e/monorepo/work' && sed -i 's/^const version = \"v1\"/const version = \"v2\"/' apps/shop/api/main.go \
    && sed -i 's/^  version: v1\$/  version: v2/' apps/shop/api/openapi.yaml \
    && grep -q 'const version = \"v2\"' apps/shop/api/main.go && grep -q '^  version: v2' apps/shop/api/openapi.yaml"
  sha=$(monorepo_commit "$ip" "api v2")
  E2E_PUSH_SHA=$sha driver monorepo-switch second | tail -n 1 | tee "$results/monorepo-switch.json"
  jq -e .ok "$results/monorepo-switch.json" >/dev/null || failed=1

  say "monorepo 8: rollback to the first shop deployment (redeploy) while requests go through web"
  driver monorepo-rollback | tail -n 1 | tee "$results/monorepo-rollback.json"
  jq -e .ok "$results/monorepo-rollback.json" >/dev/null || failed=1

  out=$(remote "curl -fsS http://$ip:8080/_e2e/requests" || echo '{}')
  echo "$out" | tee "$results/monorepo-ghstub.json" >&2
  monorepo_summary
  [[ $failed == 0 ]] || { compose logs --tail 80 control runner buildkit ghstub >&2; exit 1; }
}

# One line per check of step monorepo.
monorepo_summary() {
  local r="$results"
  jq -r '"check 1 (one push, one deployment per application, all built and ready): " + (if .ok then "ok" else "FAILED" end)
    + " — " + ([.apps | to_entries[] | "\(.key): \(.value.new_deployments) new, \(.value.status), built \([.value.builds[]?.component] | join("+")), ready \(.value.ready | join("+")), \(.value.seconds)s"] | join("; "))' "$r/monorepo-push.json" >&2
  jq -r '"check 2 (order end to end): " + (if .order_ok then "ok" else "FAILED" end) + " — \(.order.last)",
    "check 3 (api has no public host): " + (if .api_public_ok then "ok" else "FAILED" end) + " — routes \([.api_public.routes[].host]), probes \(.api_public.probes)",
    "check 4 (billing'"'"'s caller token refused by the shop'"'"'s api): " + (if .foreign_caller_ok then "ok" else "FAILED" end) + " — \(.foreign_caller[1].status // .foreign_caller)",
    "check 5 (no internal names in web'"'"'s answers): " + (if .internal_names_ok then "ok" else "FAILED" end) + " — \(.internal_names.answers) answers, \(.internal_names.leaks | length) leaks"' "$r/monorepo-check.json" >&2
  jq -r '"check 6 (api-only change while web serves): " + (if .ok then "ok" else "FAILED" end)
    + " — \(.requests) requests, \(.failed | length) failed, versions \(.versions), web routed min \(.web_routed_min), shop deployments \(.push.apps.shop.new_deployments)",
    if .rebuilt_vs_reused_in_api then "check 7: the deployment says per component whether it was rebuilt: \(.builds)"
    else "NOTE check 7: the deployment API lists a build per component (\(.builds | keys | join(", "))) but has no rebuilt/reused field; every push builds every component (same digest as before: \([.builds | to_entries[] | select(.value.same_digest) | .key] | join(", ")))" end' "$r/monorepo-switch.json" >&2
  jq -r '"check 8 (rollback to the first shop deployment): " + (if .ok then "ok" else "FAILED" end)
    + " — \(.status), api versions \(.versions), \(.requests) requests, \(.failed | length) failed, \(.seconds)s",
    if .commit_ok == null then "NOTE check 8: pending commit pinning — the deployment has no commit_sha; OpenAPI after the rollback: \(.openapi_version) (first commit: v1)"
    else "check 8 commit pinning: commit_sha " + (if .commit_ok then "= first commit" else "\(.commit.redeployed) != \(.commit.expected)" end)
      + ", OpenAPI " + (if .openapi_ok then "v1 (first commit)" else "\(.openapi_version) (expected v1)" end) end' "$r/monorepo-rollback.json" >&2
}

step_reset() {
  say "removing the installation on $host (images stay)"
  uninstall
}

step_down() {
  if [[ $host == local ]]; then
    say "removing the local Docker host $local_host"
    docker rm -f "$local_host" >/dev/null 2>&1 || true
    docker volume rm "$local_host-docker" >/dev/null 2>&1 || true
    docker image rm e2e/host:local >/dev/null 2>&1 || true
    return
  fi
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
# The matrix applications are built only for a run that has the step `matrix`.
with_matrix=0
if [[ ${#steps[@]} -eq 0 || " ${steps[*]} " == *" matrix "* ]]; then with_matrix=1; fi
# The same for the monorepo (its SDK staging and the stand-in for GitHub).
with_monorepo=0
if [[ ${#steps[@]} -eq 0 || " ${steps[*]} " == *" monorepo "* ]]; then with_monorepo=1; fi
if [[ ${#steps[@]} -eq 0 ]]; then
  steps=(build prepare images up test kvq objects matrix workers branches replicas previews mail stream ha monorepo coldstart restore)
  # A full run cleans up after itself, also when a step fails (E2E_KEEP=1 keeps everything).
  if [[ "${E2E_KEEP:-0}" != 1 ]]; then trap step_down EXIT; fi
fi
for s in "${steps[@]}"; do
  case "$s" in
    build | prepare | images | up | setup | test | kvq | objects | matrix | sleep | workers | branches | replicas | previews | mail | stream | ha | monorepo | coldstart | restore | reset | down) "step_$s" ;;
    *) echo "unknown step: $s" >&2; exit 1 ;;
  esac
done
say "results in $results"
