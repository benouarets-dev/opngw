#!/usr/bin/env bash
# Updater of an opngw installation (ADR-0079 and its addendum of 2026-12-05). Runs in its own
# container with the host's Docker socket and the installation directory mounted at the host's
# path, and carries out the updates the platform console (or the control plane's automatic
# updates) requests through a directory only it and the control plane share:
#
#   request.json  {id, version, channel, requested_by, requested_at, auto}   control plane
#   status.json   the request's fields and state, started_at, finished_at,
#                 message, previous, gate                                   written here
#   log.txt       output of install.sh for the current job                   written here
#   history.json  finished jobs, newest first (at most 20)                   written here
#   bad.json      versions that failed and were rolled back                  written here
#   snapshot/     the control database before the current update             written here
#
# One job at a time: before the update the control database is copied (SQLite backup), then
# install.sh --update --version v<version> --channel <channel> recreates every service except this
# one (OPNGW_UPDATER=1). A health gate follows (the control plane runs the version and is ready,
# the gateway is ready, the consoles and the registry answer through the gateway). When the
# installer or the gate fails, the database copy is put back and the previous version installed
# again (state rolled_back, the version marked bad). After the final status is written, a
# short-lived helper container recreates the updater with the image the installation names now.
set -euo pipefail

DIR="${OPNGW_INSTALL_DIR:?OPNGW_INSTALL_DIR names the installation directory}"
UPDATES="${OPNGW_UPDATES_DIR:-/updates}"
INTERVAL="${OPNGW_UPDATER_INTERVAL:-5}"
# Longest an update may take.
LIMIT="${OPNGW_UPDATER_TIMEOUT:-3600}"
# Longest the health gate waits for a new version to become healthy.
GATE_TIMEOUT="${OPNGW_UPDATER_GATE_TIMEOUT:-300}"
REQUEST="$UPDATES/request.json"
STATUS="$UPDATES/status.json"
LOG="$UPDATES/log.txt"
HISTORY="$UPDATES/history.json"
BAD="$UPDATES/bad.json"
SNAPSHOT="$UPDATES/snapshot"
# The control plane runs as this user and writes the requests.
CONTROL_UID=65532
# Where the control plane sees the shared directory (snapshots are taken in its volumes).
CONTROL_UPDATES=/var/lib/opngw/updates

now() { date -u +%Y-%m-%dT%H:%M:%SZ; }
say() { printf '%s updater: %s\n' "$(now)" "$*"; }
log() { echo "== $(now) $*" >>"$LOG"; }

# Writes status.json atomically from the job's fields and the given state.
write_status() { # job-json state message [finished]
  local finished="${4:-}"
  jq --arg state "$2" --arg message "$3" --arg started "${STARTED:-}" --arg finished "$finished" \
    --arg previous "${PREVIOUS:-}" --arg gate "${GATE:-}" \
    '{id, version, channel, requested_by, requested_at, auto: (.auto // false), state: $state,
      message: (if $message == "" then null else $message end),
      started_at: (if $started == "" then null else $started end),
      finished_at: (if $finished == "" then null else $finished end),
      previous: (if $previous == "" then null else $previous end),
      gate: (if $gate == "" then null else $gate end)}' <<<"$1" >"$STATUS.tmp"
  chmod 644 "$STATUS.tmp"
  mv "$STATUS.tmp" "$STATUS"
}

# Adds the finished job of status.json to history.json (newest first, at most 20).
remember() {
  local history="[]"
  [[ -f "$HISTORY" ]] && history="$(jq -c 'if type == "array" then . else [] end' "$HISTORY" 2>/dev/null || echo '[]')"
  jq -c --slurpfile job "$STATUS" '[$job[0]] + [.[] | select(.id != $job[0].id)] | .[:20]' \
    <<<"$history" >"$HISTORY.tmp"
  chmod 644 "$HISTORY.tmp"
  mv "$HISTORY.tmp" "$HISTORY"
}

# Marks a version bad: automatic updates skip it until a newer release exists.
mark_bad() { # version
  local bad="[]"
  [[ -f "$BAD" ]] && bad="$(jq -c 'if type == "array" then . else [] end' "$BAD" 2>/dev/null || echo '[]')"
  jq -c --arg v "$1" '(. + [$v]) | unique | .[-50:]' <<<"$bad" >"$BAD.tmp"
  chmod 644 "$BAD.tmp"
  mv "$BAD.tmp" "$BAD"
}

compose() { (cd "$DIR" && docker compose "$@"); }

# A setting of the installation's .env.
setting() { sed -n "s/^$1=//p" "$DIR/.env" 2>/dev/null | head -n 1; }

# Version of the checkout (Cargo.toml names the release).
checkout_version() {
  sed -n 's/^version = "\(.*\)"$/\1/p' "$DIR/Cargo.toml" 2>/dev/null | head -n 1
}

# The image the control plane's container names (running or not: a crashed control plane still
# names the version that was installed).
control_image() {
  local id
  id="$(compose ps -aq control 2>/dev/null | head -n 1 || true)"
  [[ -n "$id" ]] || return 0
  docker inspect --format '{{.Config.Image}}' "$id" 2>/dev/null || true
}

# The version the installation runs: the control plane's image tag (or, built from source, the
# checkout's version); empty if unknown.
running_version() {
  local image
  image="$(control_image)"
  [[ -n "$image" ]] || return 0
  if [[ "$image" == *":local" ]]; then
    checkout_version
  else
    echo "${image##*:}"
  fi
}

# Whether the installation runs this version (its control plane container is running).
installed() { # version
  [[ -n "$1" && "$(running_version)" == "$1" ]] || return 1
  [[ -n "$(compose ps -q --status running control 2>/dev/null | head -n 1)" ]]
}

# The control plane's tenant API port inside its container ([listener] address).
control_port() {
  local port
  port="$(awk '/^\[listener\]/ { l = 1; next } /^\[/ { l = 0 }
       l && /^address *= */ { sub(/.*:/, ""); sub(/".*/, ""); print; exit }' \
    "$DIR/.opngw/config/control.toml" 2>/dev/null || true)"
  echo "${port:-8080}"
}

# Whether the control plane answers GET /readyz: asked from inside its network namespace (it
# listens on loopback there; the consoles share it), with this updater's image.
control_ready() {
  local id image
  id="$(compose ps -q --status running control 2>/dev/null | head -n 1 || true)"
  image="$(own_image)"
  [[ -n "$id" && -n "$image" ]] || return 1
  docker run --rm --network "container:$id" --entrypoint curl "$image" \
    -fsS -m 5 "http://127.0.0.1:$(control_port)/readyz" >/dev/null 2>&1
}

# The updater's own image (it has sqlite3 for the database snapshots).
own_image() {
  docker inspect --format '{{.Config.Image}}' "$(compose ps -q updater | head -n 1)" 2>/dev/null || true
}

# Path of the control plane's SQLite database inside its container; empty for another database.
control_database() {
  awk '/^\[database\]/ { db = 1; next } /^\[/ { db = 0 }
       db && /^url *= *"sqlite:\/\// { sub(/^url *= *"sqlite:\/\//, ""); sub(/".*/, ""); print; exit }' \
    "$DIR/.opngw/config/control.toml" 2>/dev/null || true
}

# Copies the control database into $SNAPSHOT (SQLite online backup, as the control plane's user,
# inside its volumes). Returns 1 when there is nothing to copy.
snapshot() {
  local db id image
  db="$(control_database)"
  id="$(compose ps -aq control 2>/dev/null | head -n 1 || true)"
  image="$(own_image)"
  rm -rf "$SNAPSHOT"
  [[ -n "$db" && -n "$id" && -n "$image" ]] || return 1
  mkdir -p "$SNAPSHOT"
  chown "$CONTROL_UID:$CONTROL_UID" "$SNAPSHOT"
  docker run --rm --user "$CONTROL_UID:$CONTROL_UID" --volumes-from "$id" --network none \
    --entrypoint sqlite3 "$image" "$db" ".backup '$CONTROL_UPDATES/snapshot/control.db'" >>"$LOG" 2>&1 \
    || { rm -rf "$SNAPSHOT"; return 1; }
  echo "$db" >"$SNAPSHOT/path"
}

# Puts the database copy back (the control plane is stopped first).
restore() {
  local db id image
  [[ -f "$SNAPSHOT/control.db" && -f "$SNAPSHOT/path" ]] || return 1
  db="$(cat "$SNAPSHOT/path")"
  id="$(compose ps -aq control 2>/dev/null | head -n 1 || true)"
  image="$(own_image)"
  [[ -n "$id" && -n "$image" ]] || return 1
  compose stop control >>"$LOG" 2>&1 || true
  docker run --rm --user "$CONTROL_UID:$CONTROL_UID" --volumes-from "$id" --network none \
    --entrypoint sh "$image" -c \
    'cp "$1" "$2.restore" && rm -f "$2-wal" "$2-shm" && mv "$2.restore" "$2"' \
    restore "$CONTROL_UPDATES/snapshot/control.db" "$db" >>"$LOG" 2>&1
}

# host:port of a bind setting (0.0.0.0 and empty hosts become 127.0.0.1).
local_address() { # bind default
  local bind="${1:-$2}" host port
  port="${bind##*:}"
  host="${bind%:*}"
  [[ -z "$host" || "$host" == "0.0.0.0" || "$host" == "$bind" ]] && host=127.0.0.1
  echo "$host:$port"
}

# One round of health checks; sets GATE (the failed check) and GATE_MESSAGE.
checks() { # version
  local gateway https code domain
  GATE="" GATE_MESSAGE=""
  if ! installed "$1"; then
    GATE=version GATE_MESSAGE="the control plane does not run $1 (installed: $(running_version || true), running: $(compose ps -q --status running control 2>/dev/null | grep -q . && echo yes || echo no))"
    return 1
  fi
  if ! control_ready; then
    GATE=control GATE_MESSAGE="the control plane is not ready (GET /readyz)"
    return 1
  fi
  gateway="$(local_address "$(setting GATEWAY_ADMIN_BIND)" 127.0.0.1:9090)"
  if ! curl -fsS -m 5 "http://$gateway/readyz" >/dev/null 2>&1; then
    GATE=gateway GATE_MESSAGE="the gateway is not ready (http://$gateway/readyz)"
    return 1
  fi
  # Through the gateway, as a browser would: the consoles answer (no 5xx), the registry asks
  # for a login.
  https="$(local_address "$(setting GATEWAY_HTTPS_BIND)" 127.0.0.1:443)"
  for domain in "$(setting CONSOLE_DOMAIN)" "$(setting PLATFORM_DOMAIN)"; do
    [[ -n "$domain" ]] || continue
    code="$(curl -sk -m 10 -o /dev/null -w '%{http_code}' \
      --resolve "$domain:${https##*:}:${https%:*}" "https://$domain:${https##*:}/login" || true)"
    if [[ ! "$code" =~ ^[23] ]]; then
      GATE=route GATE_MESSAGE="https://$domain/login answered ${code:-nothing} through the gateway"
      return 1
    fi
  done
  domain="$(setting REGISTRY_DOMAIN)"
  if [[ -n "$domain" ]]; then
    code="$(curl -sk -m 10 -o /dev/null -w '%{http_code}' \
      --resolve "$domain:${https##*:}:${https%:*}" "https://$domain:${https##*:}/v2/" || true)"
    if [[ "$code" != 401 ]]; then
      GATE=route GATE_MESSAGE="https://$domain/v2/ answered ${code:-nothing} through the gateway (expected 401)"
      return 1
    fi
  fi
}

# Waits until every check passes, at most GATE_TIMEOUT seconds.
gate() { # version
  local deadline=$((SECONDS + GATE_TIMEOUT))
  while true; do
    if checks "$1"; then
      log "health gate passed for $1"
      return 0
    fi
    if ((SECONDS >= deadline)); then
      log "health gate failed for $1 ($GATE): $GATE_MESSAGE"
      return 1
    fi
    sleep 5
  done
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
    image="$(own_image)"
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
  PREVIOUS="$(jq -r '.previous // empty' <<<"$job")"
  GATE=""
  if installed "$version"; then
    write_status "$job" succeeded "opngw $version is installed" "$(now)"
  else
    write_status "$job" failed "interrupted: the updater stopped before the update finished" "$(now)"
  fi
  remember
  say "settled the interrupted update to $version"
}

# Installs a version with the installer of its release.
install_version() { # version channel
  set +e
  (cd "$DIR" && OPNGW_UPDATER=1 timeout "$LIMIT" bash "$DIR/install.sh" \
    --update --version "v$1" --channel "$2") >>"$LOG" 2>&1 </dev/null
  local code=$?
  set -e
  restore_owner
  return $code
}

# The new version failed: database copy back, previous version again, its health checked.
rollback() { # job version channel reason
  local job=$1 version=$2 channel=$3 reason=$4 restored="" code
  mark_bad "$version"
  if [[ -z "$PREVIOUS" || "$PREVIOUS" == "$version" ]]; then
    log "no previous version to return to"
    write_status "$job" failed "$reason; there is no previous version to return to" "$(now)"
    return
  fi
  log "rolling back to $PREVIOUS: $reason"
  if [[ "$SNAPSHOT_TAKEN" == 1 ]]; then
    if restore; then
      restored=" with the database as it was before the update"
      log "database restored from the copy taken before the update"
    else
      log "the database copy could not be restored"
    fi
  fi
  local gate="$GATE"
  if install_version "$PREVIOUS" "$channel" && gate "$PREVIOUS"; then
    GATE="$gate"
    log "opngw $PREVIOUS runs again$restored"
    write_status "$job" rolled_back "$reason; opngw $PREVIOUS runs again$restored" "$(now)"
  else
    code=$?
    GATE="$gate"
    log "the rollback to $PREVIOUS failed too (exit code $code; $GATE_MESSAGE)"
    write_status "$job" failed "$reason; the rollback to $PREVIOUS failed as well: ${GATE_MESSAGE:-installer exit code $code}" "$(now)"
  fi
}

run_job() {
  local job id version channel code reason
  job="$(jq -c '{id, version, channel, requested_by, requested_at, auto: (.auto // false)}' "$REQUEST" 2>/dev/null || true)"
  rm -f "$REQUEST"
  [[ -n "$job" ]] || { say "ignored an unreadable request"; return 0; }
  id="$(jq -r '.id // empty' <<<"$job")"
  version="$(jq -r '.version // empty' <<<"$job")"
  channel="$(jq -r '.channel // "final"' <<<"$job")"
  version="${version#v}"
  STARTED="$(now)" PREVIOUS="" GATE="" GATE_MESSAGE="" SNAPSHOT_TAKEN=0
  if [[ -z "$id" || ! "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ \
    || ( "$channel" != final && "$channel" != beta && "$channel" != dev ) ]]; then
    write_status "$job" failed "invalid request (version or channel)" "$(now)"
    remember
    return 0
  fi
  if [[ -f "$STATUS" && "$(jq -r '.state // empty' "$STATUS")" == "running" ]]; then
    say "ignored request $id: another update runs"
    return 0
  fi
  PREVIOUS="$(running_version || true)"
  say "updating from ${PREVIOUS:-?} to $version (channel $channel, request $id)"
  : >"$LOG"
  chmod 644 "$LOG"
  write_status "$job" running ""
  {
    echo "== $(now) opngw update from ${PREVIOUS:-?} to $version (channel $channel)"
    echo "== requested by $(jq -r '.requested_by // "?"' <<<"$job") at $(jq -r '.requested_at // "?"' <<<"$job")"
  } >>"$LOG"
  if snapshot; then
    SNAPSHOT_TAKEN=1
    log "control database copied (rollback point)"
  else
    log "no copy of the control database (not SQLite, or the control plane is missing); a rollback keeps the database"
  fi
  if install_version "$version" "$channel"; then
    code=0
  else
    code=$?
  fi
  if [[ $code -eq 0 ]] && gate "$version"; then
    log "opngw $version is installed"
    write_status "$job" succeeded "opngw $version is installed and healthy" "$(now)"
  else
    if [[ $code -eq 124 ]]; then
      GATE=installer reason="the installer did not finish within ${LIMIT}s"
    elif [[ $code -ne 0 ]]; then
      GATE=installer reason="the installer failed (exit code $code)"
    else
      reason="the health gate failed ($GATE): $GATE_MESSAGE"
    fi
    log "$reason"
    rollback "$job" "$version" "$channel" "$reason"
  fi
  remember
  rm -rf "$SNAPSHOT"
  say "update to $version ended: $(jq -r .state "$STATUS")"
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
  # A BuildKit configuration install.sh changed while a build was running (ADR-0118 addendum).
  if [[ -x "$DIR/deploy/updater/buildkit-reload.sh" ]]; then
    bash "$DIR/deploy/updater/buildkit-reload.sh" "$DIR" 2>&1 | while read -r line; do say "$line"; done || true
  fi
  sleep "$INTERVAL"
done
