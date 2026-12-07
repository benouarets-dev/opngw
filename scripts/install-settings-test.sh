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
