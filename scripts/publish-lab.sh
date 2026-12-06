#!/usr/bin/env bash
# Publishes a lab build of opngw to the lab release channel (no GitHub, no ghcr.io): the committed
# `main` of opngw, opngw-agent, opngw-console, opngw-platform and opngw-login, built on the dev
# host as version <next>-dev.<UTC timestamp>, images pushed to the lab registry, the commit tagged
# v<version> in the lab Git mirror and the release added to the lab release feed (GitHub releases
# API format). Installations that follow the feed on channel `dev` (ADR-0079 addendum) update
# themselves when they have automatic updates on.
#
# On the workstation (the repositories next to this checkout are the source of truth):
#
#   scripts/publish-lab.sh                 # after the gates of main are green
#   scripts/publish-lab.sh --gate          # run scripts/check.sh on main first (devbuild), then publish
#   scripts/publish-lab.sh --force         # publish even if the sources did not change
#   scripts/publish-lab.sh --break console # a deliberately broken build (tests health gate + rollback)
#   scripts/publish-lab.sh --priority      # urgent fix (installation down): devbuild's priority slot
#
# It pushes every local branch of the five repositories to bare repositories on the dev host
# (/srv/lab/src/<repo>.git; only committed state, never the working tree) and runs
# /srv/lab/bin/on-green-main.sh there, which runs this script from the pushed opngw main with
# --host. Everything heavy happens on the dev host and takes every devbuild slot while it runs.
#
# Settings (environment): OPNGW_LAB_HOST (ssh name of the dev host, default opngw-dev),
# OPNGW_LAB_REPOS (directory with the checkouts, default: the parent of this checkout).
# On the host, /srv/lab/lab.env may set LAB_REGISTRY, LAB_FEED, LAB_FEED_URL, LAB_MIRROR,
# LAB_AGENT_MERGE (branches of opngw-agent merged into its main, e.g. live-build-logs).
set -euo pipefail

REPOS=(opngw opngw-agent opngw-console opngw-platform opngw-login)
HOST="${OPNGW_LAB_HOST:-opngw-dev}"
SRC=/srv/lab/src

say() { printf '==> %s\n' "$*"; }

# --- Workstation ---------------------------------------------------------------------------------
workstation() {
  local root parent gate=0 args=() repo
  root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
  parent="${OPNGW_LAB_REPOS:-$(dirname "$root")}"
  while [[ $# -gt 0 ]]; do
    case $1 in
      --gate) gate=1; shift ;;
      --force) args+=(--force); shift ;;
      --priority) args+=(--priority); shift ;;
      --break) args+=(--break "${2:?--break <component>}"); shift 2 ;;
      -h|--help) sed -n '2,26p' "${BASH_SOURCE[0]}"; exit 0 ;;
      *) echo "unknown option: $1" >&2; exit 2 ;;
    esac
  done
  for repo in "${REPOS[@]}"; do
    git -C "$parent/$repo" rev-parse -q --verify refs/heads/main >/dev/null \
      || { echo "no main branch in $parent/$repo" >&2; exit 1; }
  done
  if [[ $gate == 1 ]]; then
    # The gate of exactly the commit that is published: a clean worktree of main named `opngw`
    # (check.sh reads ../opngw-skills, which devbuild puts next to it).
    local tmp
    tmp="$(mktemp -d)"
    trap 'git -C "$parent/opngw" worktree remove --force "$tmp/opngw" >/dev/null 2>&1 || true; rm -rf "$tmp"' EXIT
    git -C "$parent/opngw" worktree add -q --detach "$tmp/opngw" main
    say "gate: scripts/check.sh on opngw main $(git -C "$parent/opngw" rev-parse --short main)"
    [[ ! -d "$parent/opngw-skills" ]] || "$HOME/.local/bin/devbuild" -n lab-gate "$parent/opngw-skills" -- true >/dev/null
    "$HOME/.local/bin/devbuild" -n lab-gate "$tmp/opngw" -- 'bash scripts/check.sh' \
      || { echo "the gate failed: nothing published" >&2; exit 1; }
  fi
  say "pushing the branches of ${REPOS[*]} to $HOST:$SRC"
  for repo in "${REPOS[@]}"; do
    ssh -o BatchMode=yes "$HOST" "test -d $SRC/$repo.git || git init -q --bare $SRC/$repo.git"
    git -C "$parent/$repo" push -q --force --prune "$HOST:$SRC/$repo.git" 'refs/heads/*:refs/heads/*'
  done
  ssh -o BatchMode=yes "$HOST" /srv/lab/bin/on-green-main.sh ${args[@]+"${args[@]}"}
}

# --- Dev host ------------------------------------------------------------------------------------
host() {
  local force=0 broken="" priority=0
  while [[ $# -gt 0 ]]; do
    case $1 in
      --force) force=1; shift ;;
      --priority) priority=1; shift ;;
      --break) broken="${2:?--break <component>}"; shift 2 ;;
      *) echo "unknown option: $1" >&2; exit 2 ;;
    esac
  done
  case "$broken" in ""|control|gateway|console|platform|login) ;; *)
    echo "--break: control, gateway, console, platform or login" >&2; exit 2 ;;
  esac
  # shellcheck disable=SC1091
  [[ ! -f /srv/lab/lab.env ]] || source /srv/lab/lab.env
  local registry="${LAB_REGISTRY:-10.0.0.49:5006/opngw}"
  local feed="${LAB_FEED:-/srv/lab/feed/api/releases}"
  local feed_url="${LAB_FEED_URL:-http://10.0.0.49:5007}"
  local mirror="${LAB_MIRROR:-/srv/lab/git/opngw.git}"
  local merge="${LAB_AGENT_MERGE:-}"
  local docker_config="${LAB_DOCKER_CONFIG:-/srv/lab/.docker-publish}"
  local work=/srv/build/lab
  local lab="$work/lab-src"
  export PATH="/opt/node/bin:$HOME/.cargo/bin:$HOME/.local/bin:$PATH"
  export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-3}" CI=1 NEXT_TELEMETRY_DISABLED=1

  # One publish at a time.
  exec 8>/srv/lab/.publish.lock
  # (The waits for a build slot below close it: a waiter orphaned by a killed publish must not keep
  # this lock.)
  flock -w 7200 8

  local sha_opngw sha_agent sha_console sha_platform sha_login sources
  sha_opngw="$(git --git-dir="$SRC/opngw.git" rev-parse main)"
  sha_agent="$(git --git-dir="$SRC/opngw-agent.git" rev-parse main)"
  sha_console="$(git --git-dir="$SRC/opngw-console.git" rev-parse main)"
  sha_platform="$(git --git-dir="$SRC/opngw-platform.git" rev-parse main)"
  sha_login="$(git --git-dir="$SRC/opngw-login.git" rev-parse main)"
  local merged=""
  for branch in $merge; do
    merged+=" +$branch@$(git --git-dir="$SRC/opngw-agent.git" rev-parse --short "refs/heads/$branch")"
  done
  sources="opngw ${sha_opngw:0:7}, opngw-agent ${sha_agent:0:7}${merged}, opngw-console ${sha_console:0:7}, opngw-platform ${sha_platform:0:7}, opngw-login ${sha_login:0:7}"
  if [[ $force == 0 && -z "$broken" && -f /srv/lab/last-sources && "$(cat /srv/lab/last-sources)" == "$sources" ]]; then
    say "nothing new since the last lab release ($sources)"
    return 0
  fi

  # Version: the next release of Cargo.toml's version, as a dev prerelease.
  local cargo base version
  cargo="$(git --git-dir="$SRC/opngw.git" show main:Cargo.toml | sed -n 's/^version = "\(.*\)"$/\1/p' | head -n 1)"
  if [[ "$cargo" == *-* ]]; then
    base="${cargo%%-*}"
  else
    IFS=. read -r major minor _ <<<"$cargo"
    base="$major.$((minor + 1)).0"
  fi
  version="$base-dev.$(date -u +%Y%m%d%H%M)"
  say "lab release $version from $sources${broken:+ (broken $broken)}"

  say "sources"
  rm -rf "$lab" && mkdir -p "$lab"
  for pair in opngw:opngw console:opngw-console platform:opngw-platform login:opngw-login; do
    mkdir -p "$lab/${pair%%:*}"
    git --git-dir="$SRC/${pair#*:}.git" archive main | tar -x -C "$lab/${pair%%:*}"
  done
  git clone -q --no-checkout "$SRC/opngw-agent.git" "$lab/agent"
  git -C "$lab/agent" checkout -q -B lab origin/main
  for branch in $merge; do
    git -C "$lab/agent" -c user.name=lab -c user.email=lab@opngw.invalid \
      merge -q --no-edit "origin/$branch" >/dev/null
  done
  # A [patch] of opngw-proto to a workstation checkout points at this build's opngw instead.
  sed -i -E "s#^(opngw-proto = \{ path = \")[^\"]*(/crates/opngw-proto\" \})#\1$lab/opngw\2#" "$lab/agent/Cargo.toml"
  echo "$sources" >"$lab/SOURCES"

  # The release builds take every devbuild slot of the host: beside another heavy job their LTO
  # link got OOM-killed. devbuild jobs wait for the slots meanwhile.
  if [[ $priority == 1 ]]; then
    # devbuild's priority slot (DEVBUILD_PRIORITY=1): only for urgent fixes.
    exec 9>/srv/build/.heavy.prio.lock
    flock -w 7200 9 8>&-
  else
    exec 5>/srv/build/.heavy.1.lock 6>/srv/build/.heavy.2.lock 7>/srv/build/.heavy.3.lock
    flock -w 7200 5 8>&- && flock -w 7200 6 8>&- && flock -w 7200 7 8>&- || {
      echo "error: the heavy slots of the host stayed busy for 2 hours" >&2
      exit 1
    }
    # DEV and TST share their storage: wait while the host's IO pressure is high.
    if command -v io-calm >/dev/null; then io-calm; fi
  fi

  say "binaries (OPNGW_BUILD_VERSION=$version)"
  # Release builds beside other devbuild jobs: with every core rustc got OOM-killed.
  export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-4}"
  (cd "$lab/opngw" && OPNGW_BUILD_VERSION="$version" CARGO_TARGET_DIR="$work/target/opngw" \
    cargo build -q --release --locked -p opngw-control -p opngw-gateway -p opngw-edge)
  # The agent reports the lab version too: the control plane enables features by it.
  (cd "$lab/agent" && OPNGW_BUILD_VERSION="$version" CARGO_TARGET_DIR="$work/target/agent" \
    cargo build -q --release -p opngw-agent)

  say "web apps"
  local app
  for app in console platform login; do
    (cd "$lab/$app" && pnpm install -s --frozen-lockfile >/dev/null \
      && NEXT_OUTPUT=standalone pnpm -s build >/dev/null)
  done

  say "images $registry/<component>:$version"
  local stage="$work/stage"
  rm -rf "$stage" && mkdir -p "$stage/bin/amd64" "$stage/web"
  for b in opngw-control opngw-gateway opngw-edge; do cp "$work/target/opngw/release/$b" "$stage/bin/amd64/"; done
  cp "$work/target/agent/release/opngw-agent" "$stage/bin/amd64/"
  for d in var/lib/opngw shared var/lib/opngw-agent var/lib/opngw-storage var/lib/opngw-database \
    var/lib/opngw-bindings var/lib/opngw-objects; do mkdir -p "$stage/rootfs/$d"; done
  for app in console platform login; do
    local s="$lab/$app" out="$stage/web/$app"
    mkdir -p "$out/.next"
    cp -R "$s/.next/standalone/." "$out/"
    cp -R "$s/.next/static" "$out/.next/static"
    [[ ! -d "$s/public" ]] || cp -R "$s/public" "$out/public"
    find "$out/node_modules" -maxdepth 3 \( -name sharp -o -name '@img' -o -name 'sharp@*' -o -name '@img+*' \) \
      -prune -exec rm -rf {} +
    if find "$out" -name '*.node' | grep -q .; then echo "$app: native modules in the standalone build" >&2; exit 1; fi
  done
  local labels=(--label "org.opencontainers.image.version=$version" --label "com.opngw.lab.sources=$sources")
  build() { # name dockerfile context [args...]
    local name=$1 file=$2 ctx=$3
    shift 3
    docker build -q -f "$file" "${labels[@]}" "$@" -t "$registry/$name:$version" "$ctx" >/dev/null
    if [[ "$name" == "$broken" ]]; then
      # Deliberately broken: the image starts nothing (a failing health gate, then a rollback).
      printf 'FROM %s\nENTRYPOINT ["/opngw-lab-broken-build"]\n' "$registry/$name:$version" \
        | docker build -q "${labels[@]}" --label com.opngw.lab.broken=true -t "$registry/$name:$version" - >/dev/null
    fi
    docker --config "$docker_config" push -q "$registry/$name:$version" >/dev/null
    echo "    pushed $name"
  }
  for c in control gateway edge agent; do
    build "$c" "$lab/opngw/deploy/docker/release.Dockerfile" "$stage" --target "$c" \
      --build-arg RUNTIME_IMAGE=gcr.io/distroless/cc-debian13:nonroot
  done
  for app in console platform login; do
    build "$app" "$lab/opngw/deploy/docker/web-release.Dockerfile" "$stage/web/$app" \
      --build-arg "SOURCE_REPOSITORY=opngw-$app"
  done
  build updater "$lab/opngw/deploy/updater/Dockerfile" "$lab/opngw/deploy/updater"
  # Stream's transcoder (ADR-0131 §5), named as by publish.sh and the release workflow.
  build opngw-transcoder "$lab/opngw/deploy/transcoder/Dockerfile" "$lab/opngw/deploy/transcoder"
  mkdir -p "$stage/workerd"
  cp "$lab/agent/Dockerfile" "$lab/agent/NOTICE.workerd" "$stage/workerd/"
  build workerd "$stage/workerd/Dockerfile" "$stage/workerd" --target workerd
  docker images --format '{{.Repository}}:{{.Tag}}' | grep "^$registry/.*:$version\$" | xargs -r docker rmi -f >/dev/null
  exec 9>&- 5>&- 6>&- 7>&-

  say "mirror: tag v$version"
  git --git-dir="$mirror" fetch -q "$SRC/opngw.git" "+main:refs/heads/main"
  git --git-dir="$mirror" -c user.name="opngw lab" -c user.email=lab@opngw.invalid \
    tag -a "v$version" -m "opngw $version (lab)" "$sha_opngw"
  git --git-dir="$mirror" update-server-info

  say "feed: v$version"
  local notes="Lab build of opngw main (not a GitHub release). Sources: $sources."
  [[ -z "$broken" ]] || notes="DELIBERATELY BROKEN lab build ($broken does not start): tests the health gate and the rollback of automatic updates. $notes"
  python3 - "$feed" "$version" "$notes" "$feed_url" <<'PY'
import datetime, json, os, sys
path, version, notes, base = sys.argv[1:5]
try:
    releases = json.load(open(path))
except FileNotFoundError:
    releases = []
releases = [r for r in releases if r["tag_name"] != f"v{version}"]
releases.insert(0, {
    "tag_name": f"v{version}", "name": f"opngw {version}", "draft": False,
    "prerelease": "-" in version, "body": notes,
    "published_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    "html_url": f"{base}/releases/v{version}",
})
tmp = path + ".tmp"
json.dump(releases[:20], open(tmp, "w"), indent=2)
os.chmod(tmp, 0o644)
os.replace(tmp, path)
PY
  [[ -n "$broken" ]] || echo "$sources" >/srv/lab/last-sources
  echo "$version" >/srv/lab/last-version
  say "published opngw $version"
}

if [[ "${1:-}" == --host ]]; then
  shift
  host "$@"
else
  workstation "$@"
fi
