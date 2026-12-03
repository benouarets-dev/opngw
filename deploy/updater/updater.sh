#!/usr/bin/env bash
# Updater of an opngw installation (ADR-0079). Runs in its own container with the host's Docker
# socket and the installation directory mounted at the host's path, and carries out the updates
# the platform console requests through a directory only it and the control plane share:
#
#   request.json  {id, version, channel, requested_by, requested_at}   written by the control plane
#   status.json   {id, version, channel, requested_by, requested_at,
#                  state, started_at, finished_at, message}            written here
#   log.txt       output of install.sh for the current job              written here
#
# One job at a time: install.sh --update --version v<version> --channel <channel> recreates every
# service except this one (OPNGW_UPDATER=1); after the final status is written, a short-lived
# helper container recreates the updater with its new image.
set -euo pipefail

DIR="${OPNGW_INSTALL_DIR:?OPNGW_INSTALL_DIR names the installation directory}"
UPDATES="${OPNGW_UPDATES_DIR:-/updates}"
INTERVAL="${OPNGW_UPDATER_INTERVAL:-5}"
# Longest an update may take.
LIMIT="${OPNGW_UPDATER_TIMEOUT:-3600}"
REQUEST="$UPDATES/request.json"
STATUS="$UPDATES/status.json"
LOG="$UPDATES/log.txt"
# The control plane runs as this user and writes the requests.
CONTROL_UID=65532

now() { date -u +%Y-%m-%dT%H:%M:%SZ; }
say() { printf '%s updater: %s\n' "$(now)" "$*"; }

# Writes status.json atomically from the job's fields and the given state.
write_status() { # job-json state message [finished]
  local finished="${4:-}"
  jq --arg state "$2" --arg message "$3" --arg started "${STARTED:-}" --arg finished "$finished" \
    '{id, version, channel, requested_by, requested_at, state: $state,
      message: (if $message == "" then null else $message end),
      started_at: (if $started == "" then null else $started end),
      finished_at: (if $finished == "" then null else $finished end)}' <<<"$1" >"$STATUS.tmp"
  chmod 644 "$STATUS.tmp"
  mv "$STATUS.tmp" "$STATUS"
}

compose() { (cd "$DIR" && docker compose "$@"); }

# Version of the checkout (Cargo.toml names the release).
checkout_version() {
  sed -n 's/^version = "\(.*\)"$/\1/p' "$DIR/Cargo.toml" 2>/dev/null | head -n 1
}

# Whether the installation runs this version: the control plane's image carries it as its tag
# (or, built from source, the checkout names it).
installed() { # version
  local id image
  id="$(compose ps -q control 2>/dev/null | head -n 1 || true)"
  [[ -n "$id" ]] || return 1
  image="$(docker inspect --format '{{.Config.Image}}' "$id" 2>/dev/null || true)"
  [[ "$image" == *":$1" ]] && return 0
  [[ "$image" == *":local" && "$(checkout_version)" == "$1" ]]
}

# git ran as root in the host's checkout: give the files back to the directory's owner.
restore_owner() {
  local owner
  owner="$(stat -c %u:%g "$DIR")"
  [[ "$owner" != "0:0" ]] || return 0
  chown -R "$owner" "$DIR/.git" 2>/dev/null || true
  (cd "$DIR" && git ls-files -z | xargs -0 -r chown -h "$owner" 2>/dev/null) || true
}

# Recreates this container with the image and settings the installation names now. A helper
# container does it, so the recreation does not end with the process that started it.
update_self() {
  local image
  image="$(compose config --images updater 2>/dev/null | head -n 1 || true)"
  if [[ -z "$image" ]] || ! docker image inspect "$image" >/dev/null 2>&1; then
    image="$(docker inspect --format '{{.Config.Image}}' "$(compose ps -q updater | head -n 1)" 2>/dev/null || true)"
  fi
  [[ -n "$image" ]] || return 0
  docker rm -f opngw-updater-restart >/dev/null 2>&1 || true
  docker run -d --rm --name opngw-updater-restart \
    -v /var/run/docker.sock:/var/run/docker.sock -v "$DIR:$DIR" -w "$DIR" \
    --entrypoint docker "$image" compose up -d --no-deps updater >/dev/null \
    || say "cannot start the helper that recreates the updater"
}

# A job left `running` (the updater stopped mid-update): settle it by what is installed now.
settle() {
  [[ -f "$STATUS" ]] || return 0
  local job version
  job="$(cat "$STATUS")"
  [[ "$(jq -r '.state // empty' <<<"$job")" == "running" ]] || return 0
  version="$(jq -r '.version // empty' <<<"$job")"
  STARTED="$(jq -r '.started_at // empty' <<<"$job")"
  if installed "$version"; then
    write_status "$job" succeeded "opngw $version is installed" "$(now)"
  else
    write_status "$job" failed "interrupted: the updater stopped before the update finished" "$(now)"
  fi
  say "settled the interrupted update to $version"
}

run_job() {
  local job id version channel code
  job="$(jq -c '{id, version, channel, requested_by, requested_at}' "$REQUEST" 2>/dev/null || true)"
  rm -f "$REQUEST"
  [[ -n "$job" ]] || { say "ignored an unreadable request"; return 0; }
  id="$(jq -r '.id // empty' <<<"$job")"
  version="$(jq -r '.version // empty' <<<"$job")"
  channel="$(jq -r '.channel // "final"' <<<"$job")"
  version="${version#v}"
  STARTED="$(now)"
  if [[ -z "$id" || ! "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ \
    || ( "$channel" != final && "$channel" != beta ) ]]; then
    write_status "$job" failed "invalid request (version or channel)" "$(now)"
    return 0
  fi
  if [[ -f "$STATUS" && "$(jq -r '.state // empty' "$STATUS")" == "running" ]]; then
    say "ignored request $id: another update runs"
    return 0
  fi
  say "updating to $version (channel $channel, request $id)"
  : >"$LOG"
  chmod 644 "$LOG"
  write_status "$job" running ""
  {
    echo "== $(now) opngw update to $version (channel $channel)"
    echo "== requested by $(jq -r '.requested_by // "?"' <<<"$job") at $(jq -r '.requested_at // "?"' <<<"$job")"
  } >>"$LOG"
  set +e
  (cd "$DIR" && OPNGW_UPDATER=1 timeout "$LIMIT" bash "$DIR/install.sh" \
    --update --version "v$version" --channel "$channel") >>"$LOG" 2>&1 </dev/null
  code=$?
  set -e
  restore_owner
  if [[ $code -eq 0 ]] && installed "$version"; then
    echo "== $(now) opngw $version is installed" >>"$LOG"
    write_status "$job" succeeded "opngw $version is installed" "$(now)"
  elif [[ $code -eq 0 ]]; then
    echo "== $(now) the installer finished, but opngw $version is not running" >>"$LOG"
    write_status "$job" failed "the installer finished, but opngw $version is not running" "$(now)"
  elif [[ $code -eq 124 ]]; then
    echo "== $(now) the installer did not finish within ${LIMIT}s" >>"$LOG"
    write_status "$job" failed "the installer did not finish within ${LIMIT}s" "$(now)"
  else
    echo "== $(now) the installer failed (exit code $code)" >>"$LOG"
    write_status "$job" failed "the installer failed (exit code $code); see the log" "$(now)"
  fi
  say "update to $version ended"
  update_self
}

mkdir -p "$UPDATES"
# The control plane (non-root) writes requests; this process (root) everything else.
chown "$CONTROL_UID:$CONTROL_UID" "$UPDATES"
chmod 700 "$UPDATES"
[[ -d "$DIR/.git" && -f "$DIR/install.sh" ]] || {
  say "no installation at $DIR (OPNGW_INSTALL_DIR)"
  exit 1
}
settle
say "waiting for update requests in $UPDATES"
while true; do
  if [[ -f "$REQUEST" ]]; then
    run_job
  fi
  sleep "$INTERVAL"
done
