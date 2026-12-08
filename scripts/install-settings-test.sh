#!/usr/bin/env bash
# install.sh keeps [mfa] required_for_admins (ADR-0163 §5) and [organizations] self_service and
# max_per_user (ADR-0165) across updates: the flag wins, then the environment, then .env, then a
# hand-edited control.toml, then the default (true, false and no limit).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

setup() { # fresh copy of the script next to the files that mark a checkout
  rm -rf "$work/i" && mkdir -p "$work/i/deploy/docker" "$work/i/.opngw/config"
  cp "$ROOT/install.sh" "$work/i/install.sh"
  : >"$work/i/docker-compose.yml"
  : >"$work/i/deploy/docker/Dockerfile"
}
setting() { # name args… → the value install.sh would render for that setting
  local name="$1"
  shift
  (cd "$work/i" && env -u MFA_REQUIRED_FOR_ADMINS -u ORG_SELF_SERVICE -u ORG_MAX_PER_USER \
    OPNGW_INSTALL_PRINT_SETTINGS=1 bash ./install.sh "$@") | sed -n "s/^${name}=//p"
}
resolved() { setting MFA_REQUIRED_FOR_ADMINS "$@"; }
org() { setting ORG_SELF_SERVICE "$@"; }
limit() { setting ORG_MAX_PER_USER "$@"; }
expect() { # name expected actual
  if [[ "$2" != "$3" ]]; then
    echo "FAIL: $1: expected '$2', got '$3'" >&2
    exit 1
  fi
  echo "ok: $1"
}

setup
expect "fresh install defaults to true" true "$(resolved)"
expect "the flag sets false" false "$(resolved --mfa-required-for-admins false)"

echo "MFA_REQUIRED_FOR_ADMINS=false" >"$work/i/.env"
expect "--update keeps false from .env" false "$(resolved --update)"
expect "the flag overrides .env" true "$(resolved --update --mfa-required-for-admins true)"

setup
printf '[mfa]\nrequired_for_admins = false\n' >"$work/i/.opngw/config/control.toml"
expect "a hand-edited control.toml survives an update" false "$(resolved --update)"

setup
if (cd "$work/i" && OPNGW_INSTALL_PRINT_SETTINGS=1 bash ./install.sh --mfa-required-for-admins yes) >/dev/null 2>&1; then
  echo "FAIL: an invalid value was accepted" >&2
  exit 1
fi
echo "ok: invalid values are refused"

# gVisor (ADR-0169): --sandbox and --sandbox-policy are kept in .env; off/available by default.
sandbox() { # name args… → the value install.sh would render
  local name="$1"
  shift
  (cd "$work/i" && env -u SANDBOX -u SANDBOX_POLICY OPNGW_INSTALL_PRINT_SETTINGS=1 bash ./install.sh "$@") |
    sed -n "s/^${name}=//p"
}
setup
expect "sandbox defaults to off" off "$(sandbox SANDBOX)"
expect "sandbox policy defaults to available" available "$(sandbox SANDBOX_POLICY)"
expect "--sandbox gvisor" gvisor "$(sandbox SANDBOX --sandbox gvisor)"
printf 'SANDBOX=gvisor\nSANDBOX_POLICY=required\n' >"$work/i/.env"
expect "--update keeps gvisor" gvisor "$(sandbox SANDBOX --update)"
expect "--update keeps the policy" required "$(sandbox SANDBOX_POLICY --update)"
expect "the flag overrides .env" preferred "$(sandbox SANDBOX_POLICY --update --sandbox-policy preferred)"
for bad in "--sandbox kata" "--sandbox-policy always"; do
  # shellcheck disable=SC2086
  if (cd "$work/i" && OPNGW_INSTALL_PRINT_SETTINGS=1 bash ./install.sh $bad) >/dev/null 2>&1; then
    echo "FAIL: $bad was accepted" >&2
    exit 1
  fi
done
echo "ok: invalid sandbox values are refused"

# Self-service organizations (ADR-0165).
setup
expect "self-service is off on a fresh install" false "$(org)"
expect "no limit on a fresh install" "" "$(limit)"
expect "the flag turns self-service on" true "$(org --org-self-service true)"
expect "the flag sets a limit" 3 "$(limit --org-max-per-user 3)"
expect "the environment turns it on" true "$(cd "$work/i" && ORG_SELF_SERVICE=true OPNGW_INSTALL_PRINT_SETTINGS=1 bash ./install.sh | sed -n 's/^ORG_SELF_SERVICE=//p')"

printf 'ORG_SELF_SERVICE=true\nORG_MAX_PER_USER=5\n' >"$work/i/.env"
expect "--update keeps self-service from .env" true "$(org --update)"
expect "--update keeps the limit from .env" 5 "$(limit --update)"
expect "the flag overrides .env" false "$(org --update --org-self-service false)"

setup
printf '[organizations]\nself_service = true\nmax_per_user = 2\n' >"$work/i/.opngw/config/control.toml"
expect "a hand-edited self_service survives an update" true "$(org --update)"
expect "a hand-edited max_per_user survives an update" 2 "$(limit --update)"

setup
for bad in "--org-self-service yes" "--org-max-per-user 0" "--org-max-per-user many"; do
  # shellcheck disable=SC2086 # the flag and its value are two words
  if (cd "$work/i" && OPNGW_INSTALL_PRINT_SETTINGS=1 bash ./install.sh $bad) >/dev/null 2>&1; then
    echo "FAIL: $bad was accepted" >&2
    exit 1
  fi
done
echo "ok: invalid organization settings are refused"

# deploy/host/install-runner.sh (containerd runners, ADR-0169 addendum B2): the flag wins, then
# the environment, then /etc/opngw/runner.env (here a temporary directory), then the default.
runner() { # name args… → the value install-runner.sh would use
  local name="$1"
  shift
  env -u OPNGW_ENGINE -u OPNGW_ENDPOINT -u OPNGW_NODE_NAME -u OPNGW_PUBLISH_ADDRESS \
    -u OPNGW_ALLOW_REGISTRIES -u OPNGW_TENANT_SUBNETS -u OPNGW_STATE_DIR -u OPNGW_SANDBOX \
    OPNGW_RUNNER_ETC_DIR="$work/etc" OPNGW_INSTALL_PRINT_SETTINGS=1 \
    bash "$ROOT/deploy/host/install-runner.sh" "$@" | sed -n "s/^${name}=//p"
}
rm -rf "${work:?}/etc" && mkdir -p "$work/etc"
expect "runner: publish address defaults to 127.0.0.1" 127.0.0.1 "$(runner PUBLISH_ADDRESS --engine containerd)"
expect "runner: sandbox defaults to off" off "$(runner SANDBOX --engine containerd)"
expect "runner: repeated --allow-registry" "ghcr.io/acme,docker.io/library/postgres" \
  "$(runner ALLOW_REGISTRIES --engine containerd --allow-registry ghcr.io/acme --allow-registry docker.io/library/postgres)"
cat >"$work/etc/runner.env" <<'ENV'
OPNGW_ENGINE=containerd
OPNGW_ENDPOINT=https://control.example.com:8444
OPNGW_PUBLISH_ADDRESS=10.0.0.5
OPNGW_ALLOW_REGISTRIES=ghcr.io/acme
OPNGW_TENANT_SUBNETS=10.240.0.0/16
OPNGW_STATE_DIR=/srv/opngw-agent
OPNGW_SANDBOX=gvisor
OPNGW_NODE_NAME=runner-1
ENV
for kept in ENGINE=containerd ENDPOINT=https://control.example.com:8444 PUBLISH_ADDRESS=10.0.0.5 \
  ALLOW_REGISTRIES=ghcr.io/acme TENANT_SUBNETS=10.240.0.0/16 STATE_DIR=/srv/opngw-agent \
  SANDBOX=gvisor NODE_NAME=runner-1; do
  expect "runner: --update keeps ${kept%%=*}" "${kept#*=}" "$(runner "${kept%%=*}" --update)"
done
expect "runner: the flag overrides the kept setting" off "$(runner SANDBOX --update --sandbox off)"
expect "runner: the environment overrides the kept setting" 10.0.0.9 \
  "$(OPNGW_PUBLISH_ADDRESS=10.0.0.9 OPNGW_RUNNER_ETC_DIR="$work/etc" OPNGW_INSTALL_PRINT_SETTINGS=1 \
    bash "$ROOT/deploy/host/install-runner.sh" --update | sed -n 's/^PUBLISH_ADDRESS=//p')"
rm -rf "${work:?}/etc" && mkdir -p "$work/etc"
for bad in "" "--engine docker" "--engine podman" "--engine containerd --sandbox kata" \
  "--engine containerd --publish-address 0.0.0.0" "--engine containerd --tenant-subnets wide" \
  "--engine containerd --state-dir relative" "--purge"; do
  # shellcheck disable=SC2086 # the flag and its value are two words
  if OPNGW_RUNNER_ETC_DIR="$work/etc" OPNGW_INSTALL_PRINT_SETTINGS=1 \
    bash "$ROOT/deploy/host/install-runner.sh" $bad >/dev/null 2>&1; then
    echo "FAIL: install-runner.sh accepted '$bad'" >&2
    exit 1
  fi
done
echo "ok: install-runner.sh refuses invalid settings"

# Its units: a restart of the agent leaves containerd, the shims and the workloads running.
units="$(OPNGW_RUNNER_ETC_DIR="$work/etc" OPNGW_INSTALL_PRINT_UNITS=1 \
  bash "$ROOT/deploy/host/install-runner.sh" --engine containerd)"
unit() { printf '%s\n' "$units" | sed -n "/^### $1\$/,/^### /p" | sed '/^### /d'; }
has() { # unit line
  if ! grep -qx "$2" <<<"$(unit "$1")"; then
    echo "FAIL: the $1 unit lacks '$2'" >&2
    exit 1
  fi
  echo "ok: the $1 unit has $2"
}
lacks() { # unit pattern description
  if grep -Eq "$2" <<<"$(unit "$1")"; then
    echo "FAIL: the $1 unit has $3" >&2
    exit 1
  fi
  echo "ok: the $1 unit has no $3"
}
has containerd "KillMode=process"
has containerd "Delegate=yes"
has containerd "ExecStart=/usr/local/bin/containerd"
lacks containerd "^(PartOf|BindsTo)=" "PartOf= or BindsTo="
has agent "KillMode=control-group"
has agent "ExecStart=/usr/local/bin/opngw-agent run --engine containerd"
lacks agent "^(PartOf|BindsTo)=" "PartOf= or BindsTo="
lacks agent "^Exec[A-Za-z]*=-?[^ ]*containerd|^Exec[A-Za-z]*=.*/containerd( |$)" "command that starts containerd"
lacks agent "^Exec(Start|Stop)(Pre|Post)?=.*systemctl" "systemctl call"

# Its pins and opngw-runsc are copies of opngw-agent's (scripts/containerd-pins.sh,
# scripts/opngw-runsc), compared with opngw-agent's origin/main (fetched first), never with that
# checkout's working tree, so the result does not depend on the state of another worktree.
# A pin bump therefore merges in opngw-agent first, then here in opngw.
AGENT_DIR="$ROOT/../opngw-agent"
agent_file() { git -C "$AGENT_DIR" show "origin/main:scripts/$1" 2>/dev/null; }
if git -C "$AGENT_DIR" rev-parse --git-dir >/dev/null 2>&1; then
  git -C "$AGENT_DIR" fetch -q origin main 2>/dev/null || true
fi
if agent_pins="$(agent_file containerd-pins.sh)" && [[ -n "$agent_pins" ]] &&
  agent_runsc="$(agent_file opngw-runsc)"; then
  pinned() { sed -n "s/^$1=\"\([^\"]*\)\".*/\1/p" | head -n 1; }
  for name in CONTAINERD_VERSION CONTAINERD_SHA256_AMD64 CONTAINERD_SHA256_ARM64 RUNC_VERSION \
    RUNC_SHA256_AMD64 RUNC_SHA256_ARM64 CNI_PLUGINS_VERSION CNI_PLUGINS_SHA256_AMD64 \
    CNI_PLUGINS_SHA256_ARM64 TINI_VERSION TINI_SHA256_AMD64 TINI_SHA256_ARM64 GVISOR_RELEASE \
    GVISOR_SHA256_AMD64 GVISOR_SHA256_ARM64; do
    expect "runner pin $name matches opngw-agent origin/main" "$(pinned "$name" <<<"$agent_pins")" \
      "$(pinned "$name" <"$ROOT/deploy/host/install-runner.sh")"
  done
  embedded="$(sed -n "/^  cat <<'RUNSC'$/,/^RUNSC$/p" "$ROOT/deploy/host/install-runner.sh" | sed '1d;$d')"
  expect "runner: opngw-runsc matches opngw-agent origin/main" "$agent_runsc" "$embedded"
else
  echo "skip: no opngw-agent git checkout with origin/main next to this one; pins not compared"
fi

# --role builder (ADR-0167): a builder host needs the sync API, its CA and a setup key; the key is
# never printed.
builder() { # args… → install.sh's settings of a builder, or nothing when it refuses
  (cd "$work/i" && env -u OPNGW_SETUP_KEY OPNGW_INSTALL_PRINT_SETTINGS=1 bash ./install.sh --role builder "$@") 2>/dev/null
}
setup
echo "-----BEGIN CERTIFICATE-----" >"$work/ca.pem"
echo "opngw_sk_builder_secret" >"$work/key"
expect "a builder needs --join" "" "$(builder --join-ca "$work/ca.pem" --setup-key-file "$work/key" || true)"
expect "a builder needs an https endpoint" "" \
  "$(builder --join http://control:8444 --join-ca "$work/ca.pem" --setup-key-file "$work/key" || true)"
expect "a builder needs a setup key" "" \
  "$(builder --join https://control.example.com:8444 --join-ca "$work/ca.pem" || true)"
printed="$(builder --join https://control.example.com:8444 --join-ca "$work/ca.pem" \
  --setup-key-file "$work/key" --node-name build-1)"
expect "a builder is set up" "builder" "$(sed -n 's/^NODE_ROLE=//p' <<<"$printed")"
expect "the builder's name" "build-1" "$(sed -n 's/^NODE_NAME=//p' <<<"$printed")"
if grep -q "opngw_sk_builder_secret" <<<"$printed"; then
  echo "FAIL: the setup key was printed" >&2
  exit 1
fi
echo "ok: the setup key is not printed"
if (cd "$work/i" && OPNGW_INSTALL_PRINT_SETTINGS=1 bash ./install.sh --role runner) >/dev/null 2>&1; then
  echo "FAIL: --role runner was accepted" >&2
  exit 1
fi
echo "ok: other roles are refused"
