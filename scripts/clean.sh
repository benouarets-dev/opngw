#!/usr/bin/env bash
# Removes build artifacts that are no longer needed (Cargo caches, Next.js cache, Docker build cache).
# Images, containers and volumes are never touched.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

export PATH="/opt/homebrew/opt/rustup/bin:$HOME/.cargo/bin:$PATH"

# Incremental caches, debug symbol bundles, and build-script output grow without bound.
# target/wt* belongs to worktree builds of other sessions (e.g. a running dev control plane)
# and is left alone.
for dir in target fuzz/target; do
  [ -d "$dir" ] || continue
  find "$dir" -maxdepth 3 -path 'target/wt*' -prune -o -type d \( -name incremental -o -name build -o -name '*.dSYM' \) -prune -exec rm -rf {} +
  # Prune hashed test binaries and rlib/rmeta artifacts older than 24 h.
  find "$dir" -maxdepth 4 -path 'target/wt*' -prune -o -path '*/deps/*' -mtime +1 -delete 2>/dev/null || true
done

if command -v go >/dev/null 2>&1; then
  go clean -testcache >/dev/null 2>&1 || true
fi

# Docker build cache older than 24 h (only if the daemon is running).
if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
  docker builder prune --force --filter until=24h >/dev/null
fi

du -sh target 2>/dev/null || true
