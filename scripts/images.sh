#!/usr/bin/env bash
# Release images (ADR-0026): multi-arch, SBOM and provenance attestations, pushed and signed.
# Control, gateway and edge; the agent and the web apps are released from their own repositories.
#
#   OPNGW_REGISTRY=ghcr.io/benouarets-dev OPNGW_TAG=0.1.0 scripts/images.sh
#   COSIGN_KEY=cosign.key ... scripts/images.sh      # sign with a key (otherwise keyless if
#                                                    # COSIGN_KEYLESS=1, or unsigned with a warning)
#
# Needs docker buildx with a builder that supports multi-platform builds and attestations
# (docker buildx create --use). Local single-arch images for testing:
#   docker build -f deploy/docker/Dockerfile --target gateway -t opngw/gateway:dev .
set -euo pipefail
cd "$(dirname "$0")/.."

registry=${OPNGW_REGISTRY:?set OPNGW_REGISTRY, e.g. ghcr.io/benouarets-dev}
tag=${OPNGW_TAG:?set OPNGW_TAG, e.g. 0.1.0}
platforms=${OPNGW_PLATFORMS:-linux/amd64,linux/arm64}

build() { # name dockerfile [args...]
  local name=$1 file=$2
  shift 2
  docker buildx build --platform "$platforms" -f "$file" "$@" \
    --sbom=true --provenance=mode=max \
    --label "org.opencontainers.image.source=https://github.com/benouarets-dev/opngw" \
    --label "org.opencontainers.image.licenses=AGPL-3.0-only" \
    --label "org.opencontainers.image.version=$tag" \
    --metadata-file "target/image-$name.json" \
    -t "$registry/$name:$tag" --push .
}

mkdir -p target
for component in control gateway edge; do
  build "$component" deploy/docker/Dockerfile --target "$component"
done

for name in control gateway edge; do
  digest=$(sed -n 's/.*"containerimage.digest": *"\([^"]*\)".*/\1/p' "target/image-$name.json")
  ref="$registry/$name@$digest"
  if [ -n "${COSIGN_KEY:-}" ]; then
    cosign sign --yes --key "$COSIGN_KEY" "$ref"
  elif [ "${COSIGN_KEYLESS:-0}" = 1 ]; then
    cosign sign --yes "$ref"
  else
    echo "warning: $ref is not signed (set COSIGN_KEY or COSIGN_KEYLESS=1)" >&2
  fi
  echo "$ref"
done
