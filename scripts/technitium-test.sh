#!/usr/bin/env bash
# Runs the Technitium DNS provider tests (ADR-0116) against a real, throwaway Technitium DNS Server.
#
#   scripts/technitium-test.sh                 # the default tests below
#   scripts/technitium-test.sh <command...>    # any command, with the server's variables set
#
# Starts technitium/dns-server in a container with a unique name on the default Docker daemon,
# bound to 127.0.0.1 only (web service and DNS on free ports), creates the zones `tech.test` and
# `opngw.test`, a user `opngw` with View/Modify/Delete on exactly those zones and a non-expiring
# API token of that user – the setup the providers guide describes – and runs the command with
#   OPNGW_TECHNITIUM_URL    base URL of the web service
#   OPNGW_TECHNITIUM_TOKEN  the user's API token
#   OPNGW_TECHNITIUM_DNS    127.0.0.1:<port> of its DNS service (resolver of the ACME directory test)
# The container is removed afterwards, also on failure. It never talks to another DNS server.
set -euo pipefail

IMAGE=${TECHNITIUM_IMAGE:-technitium/dns-server:15.6.2}
NAME=opngw-technitium-test-$$-$RANDOM
ADMIN_PASS=$(head -c 18 /dev/urandom | base64 | tr -dc 'A-Za-z0-9')
USER_PASS=$(head -c 18 /dev/urandom | base64 | tr -dc 'A-Za-z0-9')

free_port() { python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])'; }
WEB_PORT=$(free_port)
DNS_PORT=$(free_port)

cleanup() { docker rm -f "$NAME" >/dev/null 2>&1 || true; }
trap cleanup EXIT

docker run -d --name "$NAME" \
  -p "127.0.0.1:$WEB_PORT:5380/tcp" \
  -p "127.0.0.1:$DNS_PORT:53/udp" -p "127.0.0.1:$DNS_PORT:53/tcp" \
  -e DNS_SERVER_ADMIN_PASSWORD="$ADMIN_PASS" \
  -e DNS_SERVER_DOMAIN=technitium.test \
  -e DNS_SERVER_RECURSION=Deny \
  "$IMAGE" >/dev/null

BASE=http://127.0.0.1:$WEB_PORT
# api <path> <form fields...>: POSTs and prints the JSON answer; fails unless status is ok.
api() {
  local path=$1; shift
  local args=()
  for field in "$@"; do args+=(--data-urlencode "$field"); done
  local out
  out=$(curl -sS --max-time 10 -X POST "$BASE/api/$path" "${args[@]}")
  if ! printf '%s' "$out" | python3 -c 'import json,sys; sys.exit(json.load(sys.stdin).get("status") != "ok")'; then
    echo "technitium $path failed: $(printf '%s' "$out" | head -c 300)" >&2
    return 1
  fi
  printf '%s' "$out"
}
field() { python3 -c "import json,sys; print(json.load(sys.stdin)$1)"; }

for _ in $(seq 1 60); do
  if ADMIN=$({ api user/login user=admin "pass=$ADMIN_PASS" | field '["token"]'; } 2>/dev/null); then
    break
  fi
  sleep 1
done
[[ -n ${ADMIN:-} ]] || { echo "Technitium did not start" >&2; docker logs "$NAME" 2>&1 | tail -20 >&2; exit 1; }

api admin/users/create "token=$ADMIN" user=opngw "pass=$USER_PASS" >/dev/null
for zone in tech.test opngw.test; do
  api zones/create "token=$ADMIN" "zone=$zone" type=Primary >/dev/null
  api zones/permissions/set "token=$ADMIN" "zone=$zone" 'userPermissions=opngw|true|true|true' >/dev/null
done
TOKEN=$(api user/createToken user=opngw "pass=$USER_PASS" tokenName=opngw-tests | field '["token"]')
api user/logout "token=$ADMIN" >/dev/null || true

export OPNGW_TECHNITIUM_URL=$BASE
export OPNGW_TECHNITIUM_TOKEN=$TOKEN
export OPNGW_TECHNITIUM_DNS=127.0.0.1:$DNS_PORT

if [[ $# -eq 0 ]]; then
  set -- bash -c 'cargo test -p opngw-control --test technitium -- --test-threads 1 &&
    cargo test -p opngw-gateway --test sync platform_acme_directory_dns01_through_technitium'
fi
"$@"
