#!/usr/bin/env bash
# install.sh keeps [mfa] required_for_admins across updates (ADR-0163 §5): the flag wins, then the
# environment, then .env, then a hand-edited control.toml; true only when none says otherwise.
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
resolved() { # args… → the value install.sh would render
  (cd "$work/i" && env -u MFA_REQUIRED_FOR_ADMINS OPNGW_INSTALL_PRINT_SETTINGS=1 bash ./install.sh "$@") |
    sed -n 's/^MFA_REQUIRED_FOR_ADMINS=//p'
}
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
