#!/usr/bin/env bash
# Publishes an opngw release from this machine (ADR-0075): Linux binaries for amd64 and arm64,
# multi-arch images of every component and a GitHub release with the binaries and their SHA-256
# sums. Normally a pushed tag v<version> does this in GitHub Actions (.github/workflows/release.yml);
# this script is the fallback.
#
#   scripts/publish.sh            # version from Cargo.toml; tags v<version> if it is not tagged
#
# A version X.Y.Z is a final release (images also tagged `latest`); X.Y.Z-beta.N (any prerelease
# suffix) a beta: a GitHub prerelease, images also tagged `beta` (ADR-0079).
#   OPNGW_PUBLISH_DRY_RUN=1 scripts/publish.sh   # build everything, push nothing
#   OPNGW_PUBLISH_IMAGES_ONLY=1 scripts/publish.sh   # push the images of the release built last
#
# The binaries are cross-compiled on this machine (cargo zigbuild, glibc 2.36 like the runtime
# image) and the web apps built once (plain JavaScript), so the images only copy files and build
# for every platform without emulation. Control, gateway and edge come from this checkout (HEAD,
# committed state only); the agent, the consoles and the sign-in pages from the refs that
# docker-compose.yml builds (OPNGW_*_REF).
#
# Needs: zig, cargo-zigbuild, the targets x86_64/aarch64-unknown-linux-gnu, protoc, pnpm, git,
# docker buildx, and gh signed in with the write:packages scope.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
export PATH="/opt/homebrew/opt/rustup/bin:$HOME/.cargo/bin:$PATH"

REGISTRY="${OPNGW_PUBLISH_REGISTRY:-ghcr.io/benouarets-dev/opngw}"
GITHUB="https://github.com/benouarets-dev"
DRY_RUN="${OPNGW_PUBLISH_DRY_RUN:-0}"
IMAGES_ONLY="${OPNGW_PUBLISH_IMAGES_ONLY:-0}"
ARCHES=(amd64 arm64)
GLIBC=2.36

step() { printf '\n\033[1;34m==> %s\033[0m\n' "$*"; }
require() { command -v "$1" >/dev/null 2>&1 || { echo "missing: $1" >&2; exit 1; }; }
for tool in zig cargo-zigbuild protoc pnpm git docker gh; do require "$tool"; done

version="$(sed -n 's/^version = "\(.*\)"$/\1/p' Cargo.toml | head -n 1)"
tag="v${version}"
if [[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  channel_tag=latest prerelease=()
elif [[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+-[0-9A-Za-z.-]+$ ]]; then
  channel_tag=beta prerelease=(--prerelease)
else
  echo "version $version is neither X.Y.Z nor X.Y.Z-beta.N" >&2
  exit 1
fi
if [[ "$DRY_RUN" != 1 ]]; then
  [[ -z "$(git status --porcelain --untracked-files=no)" ]] || { echo "commit your changes first" >&2; exit 1; }
  gh auth status 2>&1 | grep -q "write:packages" || {
    echo "gh needs the write:packages scope: gh auth refresh -h github.com -s write:packages" >&2
    exit 1
  }
  if [[ "$IMAGES_ONLY" != 1 ]] && gh release view "$tag" -R benouarets-dev/opngw >/dev/null 2>&1; then
    echo "release $tag exists; raise the version in Cargo.toml" >&2
    exit 1
  fi
fi
ref() { sed -n "s/.*OPNGW_$1_REF:-\(v[0-9][^}]*\)}.*/\1/p" docker-compose.yml | head -n 1; }
# Bash 3 (macOS): no associative arrays.
REF_agent="$(ref AGENT)" REF_console="$(ref CONSOLE)" REF_platform="$(ref PLATFORM)"
REF_login="$(ref LOGIN)"
ref_of() { local var="REF_$1"; echo "${!var}"; }

WORK="$ROOT/target/publish/$version"
if [[ "$IMAGES_ONLY" == 1 ]]; then
  [[ -d "$WORK/stage/bin" ]] || { echo "no release built in $WORK" >&2; exit 1; }
else
rm -rf "$WORK"
mkdir -p "$WORK/src" "$WORK/stage/rootfs" "$WORK/dist"
step "opngw ${version}: sources (agent ${REF_agent}, console ${REF_console}, platform ${REF_platform}, login ${REF_login})"
mkdir -p "$WORK/src/opngw"
git archive HEAD | tar -x -C "$WORK/src/opngw"
for repo in agent console platform login; do
  git clone -q --depth 1 --branch "$(ref_of "$repo")" "$GITHUB/opngw-$repo.git" "$WORK/src/$repo"
done

step "Binaries for ${ARCHES[*]} (glibc ${GLIBC})"
target_of() { [[ "$1" == amd64 ]] && echo x86_64-unknown-linux-gnu || echo aarch64-unknown-linux-gnu; }
for arch in "${ARCHES[@]}"; do
  target="$(target_of "$arch")"
  bin="$WORK/stage/bin/$arch"
  mkdir -p "$bin"
  # Build directories outside the (fresh) sources, so a second run compiles only what changed.
  (cd "$WORK/src/opngw" && CARGO_TARGET_DIR="$ROOT/target/publish/cargo-opngw" \
    cargo zigbuild -q --release --locked --target "$target.$GLIBC" \
    -p opngw-control -p opngw-gateway -p opngw-edge)
  for name in opngw-control opngw-gateway opngw-edge; do
    cp "$ROOT/target/publish/cargo-opngw/$target/release/$name" "$bin/"
  done
  (cd "$WORK/src/agent" && CARGO_TARGET_DIR="$ROOT/target/publish/cargo-agent" \
    cargo zigbuild -q --release --locked --target "$target.$GLIBC" -p opngw-agent)
  cp "$ROOT/target/publish/cargo-agent/$target/release/opngw-agent" "$bin/"
done
# The bindings and objects directories as well: their volumes take the owner from the image.
for dir in var/lib/opngw shared var/lib/opngw-agent var/lib/opngw-storage var/lib/opngw-database \
  var/lib/opngw-bindings var/lib/opngw-objects; do
  mkdir -p "$WORK/stage/rootfs/$dir"
done

step "Web apps (Next.js standalone)"
for app in console platform login; do
  src="$WORK/src/$app"
  (cd "$src" && pnpm install -s --frozen-lockfile && NEXT_OUTPUT=standalone NEXT_TELEMETRY_DISABLED=1 pnpm -s build >/dev/null)
  out="$WORK/stage/web/$app"
  mkdir -p "$out"
  cp -R "$src/.next/standalone/." "$out/"
  mkdir -p "$out/.next" && cp -R "$src/.next/static" "$out/.next/static"
  [[ -d "$src/public" ]] && cp -R "$src/public" "$out/public"
  # Next traces sharp (image optimization) although the apps use no next/image; its native build
  # is for this machine, so it is left out.
  find "$out/node_modules" -maxdepth 3 \( -name 'sharp' -o -name '@img' -o -name 'sharp@*' \
    -o -name '@img+*' \) -prune -exec rm -rf {} +
  # One build serves every platform only without native modules.
  if find "$out" -name '*.node' | grep -q .; then
    echo "$app: the standalone build contains native modules:" >&2
    find "$out" -name '*.node' >&2
    exit 1
  fi
done

step "Release archives"
for arch in "${ARCHES[@]}"; do
  name="opngw-$version-linux-$arch"
  pkg="$WORK/pkg/$name"
  mkdir -p "$pkg/bin" "$pkg/systemd" "$pkg/examples"
  cp "$WORK/stage/bin/$arch"/* "$pkg/bin/"
  cp deploy/systemd/* "$pkg/systemd/"
  cp deploy/config/*.example.toml "$pkg/examples/"
  cp LICENSE README.md "$pkg/"
  tar -C "$WORK/pkg" -czf "$WORK/dist/$name.tar.gz" "$name"
done
(cd "$WORK/dist" && shasum -a 256 ./*.tar.gz | sed 's# \./# #' >"SHA256SUMS-$version")
fi

step "Images ${REGISTRY}/<component>:${version}"
docker buildx inspect opngw-release >/dev/null 2>&1 \
  || docker buildx create --name opngw-release --driver docker-container >/dev/null
push=(--push)
[[ "$DRY_RUN" == 1 ]] && push=()
image() { # name dockerfile context repository [args…]
  local name=$1 file=$2 context=$3 source=$4
  shift 4
  # GitHub links a multi-arch package to its repository by the annotation on the index; the label
  # is set in the Dockerfiles as well.
  docker buildx build --builder opngw-release --platform linux/amd64,linux/arm64 -f "$file" "$@" \
    --annotation "index,manifest:org.opencontainers.image.source=$GITHUB/$source" \
    --annotation "index,manifest:org.opencontainers.image.licenses=AGPL-3.0-only" \
    --label "org.opencontainers.image.source=$GITHUB/$source" \
    --label "org.opencontainers.image.licenses=AGPL-3.0-only" \
    --label "org.opencontainers.image.version=$version" \
    -t "$REGISTRY/$name:$version" -t "$REGISTRY/$name:$channel_tag" ${push[@]+"${push[@]}"} "$context"
}
if [[ "$DRY_RUN" != 1 ]]; then
  gh auth token | docker login ghcr.io -u "$(gh api user --jq .login)" --password-stdin >/dev/null
fi
for component in control gateway edge agent; do
  source=opngw
  [[ "$component" == agent ]] && source=opngw-agent
  image "$component" deploy/docker/release.Dockerfile "$WORK/stage" "$source" --target "$component"
done
for app in console platform login; do
  image "$app" deploy/docker/web-release.Dockerfile "$WORK/stage/web/$app" "opngw-$app" \
    --build-arg "SOURCE_REPOSITORY=opngw-$app"
done
# The updater installs packages: the other platform builds under emulation.
image updater deploy/updater/Dockerfile deploy/updater opngw
# Stream's transcoder (ADR-0131 §5): installs ffmpeg, so the other platform builds under emulation.
image opngw-transcoder deploy/transcoder/Dockerfile deploy/transcoder opngw
# opngw's PostgreSQL image per major version (ADR-0126 §1), compiled under emulation for the other
# platform as well.
for major in 16 17 18; do
  docker buildx build --builder opngw-release --platform linux/amd64,linux/arm64 \
    -f deploy/postgres/Dockerfile --build-arg "PG_MAJOR=$major" \
    --annotation "index,manifest:org.opencontainers.image.source=$GITHUB/opngw" \
    --annotation "index,manifest:org.opencontainers.image.licenses=PostgreSQL" \
    --label "org.opencontainers.image.source=$GITHUB/opngw" \
    --label "org.opencontainers.image.version=$major-$version" \
    -t "$REGISTRY/postgres:$major-$version" -t "$REGISTRY/postgres:$major" \
    ${push[@]+"${push[@]}"} deploy/postgres
done

if [[ "$IMAGES_ONLY" == 1 ]]; then
  step "Pushed the images of opngw $version"
  exit 0
fi
if [[ "$DRY_RUN" == 1 ]]; then
  step "Dry run: nothing pushed; archives in $WORK/dist"
  exit 0
fi

step "GitHub release ${tag}"
git rev-parse -q --verify "refs/tags/$tag" >/dev/null || git tag -a "$tag" -m "opngw $version"
git push -q origin "$tag"
notes="Images: \`${REGISTRY}/{control,gateway,edge,agent,console,platform,login,updater}:${version}\` (linux/amd64, linux/arm64).
Built from opngw ${tag}, opngw-agent ${REF_agent}, opngw-console ${REF_console}, opngw-platform ${REF_platform}, opngw-login ${REF_login}.

Install or update on a server:
\`\`\`
curl -fsSL https://raw.githubusercontent.com/benouarets-dev/opngw/main/install.sh | bash -s -- --domain example.com --acme-email ops@example.com
curl -fsSL https://raw.githubusercontent.com/benouarets-dev/opngw/main/install.sh | bash -s -- --update --version ${tag}
\`\`\`
Or from the platform console (updates of the installation)."
if [[ ${#prerelease[@]} -gt 0 ]]; then
  notes="Beta (prerelease): offered to installations on the beta channel only.

$notes"
fi
gh release create "$tag" -R benouarets-dev/opngw --title "opngw $version" --notes "$notes" \
  ${prerelease[@]+"${prerelease[@]}"} \
  "$WORK/dist"/*.tar.gz "$WORK/dist/SHA256SUMS-$version"
step "Published opngw $version"
