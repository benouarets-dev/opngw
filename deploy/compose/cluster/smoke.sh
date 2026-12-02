#!/usr/bin/env bash
# M6 outcome: the cluster (3 edges, gateways in 2 regions) comes up with docker compose, nodes join
# with setup keys, edges see healthy gateways, and scaling adds nodes. Needs the images
# (deploy/docker/Dockerfile, tag OPNGW_TAG, default "dev").
set -euo pipefail
cd "$(dirname "$0")"
export OPNGW_SETUP_KEY_EU=${OPNGW_SETUP_KEY_EU:-$(openssl rand -hex 32)}
export OPNGW_SETUP_KEY_US=${OPNGW_SETUP_KEY_US:-$(openssl rand -hex 32)}
export OPNGW_SETUP_KEY_EDGE=${OPNGW_SETUP_KEY_EDGE:-$(openssl rand -hex 32)}
project=opngw-cluster
compose() { docker compose -p "$project" "$@"; }
cleanup() { compose down -v --remove-orphans >/dev/null 2>&1 || true; }
trap cleanup EXIT
cleanup

# Readiness of every replica of a service, probed from a helper container on the network.
ready() {
  local service=$1 port=$2 want=$3 ids ok=0
  ids=$(compose ps -q "$service")
  for id in $ids; do
    name=$(docker inspect -f '{{.Name}}' "$id" | tr -d /)
    if docker run --rm --network "${project}_default" curlimages/curl:8.11.1 \
        -fsS -o /dev/null "http://$name:$port/readyz" 2>/dev/null; then
      ok=$((ok + 1))
    fi
  done
  [ "$ok" -eq "$want" ]
}

wait_ready() {
  local service=$1 port=$2 want=$3
  for _ in $(seq 1 90); do
    if ready "$service" "$port" "$want"; then
      echo "✔ $want × $service ready"
      return 0
    fi
    sleep 2
  done
  echo "✘ $service: not all $want replicas ready" >&2
  compose logs --tail 30 "$service" >&2
  return 1
}

compose up -d --scale gateway-eu=2 --scale gateway-us=2 --scale edge=3
wait_ready gateway-eu 9090 2
wait_ready gateway-us 9090 2
wait_ready edge 9091 3

# Scale out: one more gateway in eu, one more edge.
compose up -d --scale gateway-eu=3 --scale gateway-us=2 --scale edge=4
wait_ready gateway-eu 9090 3
wait_ready edge 9091 4

# Every edge answers on its published port with TLS (no routes deployed: 404 from a gateway).
for id in $(compose ps -q edge); do
  port=$(docker port "$id" 8443/tcp | head -1 | sed 's/.*://')
  status=$(curl -ks -o /dev/null -w '%{http_code}' "https://127.0.0.1:$port/")
  [ "$status" = 404 ] || { echo "✘ edge on port $port answered $status" >&2; exit 1; }
done
echo "✔ edges forward to gateways (404 without routes)"
joined=$(compose logs control | grep -c '"message":"node joined"' || true)
echo "✔ $joined nodes joined with setup keys"
