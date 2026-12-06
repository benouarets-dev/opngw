#!/usr/bin/env bash
# Restarts BuildKit after its configuration changed (ADR-0118 addendum 2026-12-06): buildkitd reads
# buildkitd.toml only at start, and `docker compose up` does not recreate a service whose mounted
# file changed. install.sh leaves .opngw/buildkit/.restart-pending when it wrote a different
# buildkitd.toml and runs this after starting the stack; the updater runs it on every pass. A
# build that is running is never interrupted: while BuildKit has any process besides its daemon,
# the restart waits for the next pass.
#
#   deploy/updater/buildkit-reload.sh <installation directory>
set -euo pipefail

dir="${1:?usage: buildkit-reload.sh <installation directory>}"
marker="$dir/.opngw/buildkit/.restart-pending"
[[ -f "$marker" ]] || exit 0
id="$(cd "$dir" && docker compose ps -q buildkit 2>/dev/null || true)"
if [[ -z "$id" ]]; then
  # Not running: it reads the new configuration when it starts.
  rm -f "$marker"
  exit 0
fi
# The daemon (and rootlesskit's helpers) only: no build step, no runc. Unknown counts as busy.
if ! processes="$(docker top "$id" -o pid,args 2>/dev/null)"; then
  echo "BuildKit's processes are unknown; it restarts with its new configuration later."
  exit 0
fi
busy="$(awk 'NR > 1 { $1 = ""; sub(/^ +/, ""); print }' <<<"$processes" |
  grep -cvE '^(\S*/)?(buildkitd|rootlesskit|slirp4netns|exe)( |$)' || true)"
if [[ "${busy:-0}" -gt 0 ]]; then
  echo "BuildKit is building; it restarts with its new configuration once idle."
  exit 0
fi
(cd "$dir" && docker compose restart buildkit >/dev/null)
rm -f "$marker"
echo "BuildKit restarted with its new configuration."
