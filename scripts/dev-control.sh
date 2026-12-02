#!/usr/bin/env bash
# Back up local SQLite state before compiling/starting this branch's control plane.
set -euo pipefail
umask 077

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
"$ROOT/scripts/dev-data.sh"
DB="$ROOT/.opngw/dev/control.db"
CONFIG="$ROOT/.opngw/dev/control.toml"

if [ ! -f "$CONFIG" ]; then
  echo "Missing $CONFIG; create the local Control configuration before starting." >&2
  exit 1
fi

if [ -f "$DB" ]; then
  python3 - "$DB" <<'PY'
import datetime
import pathlib
import sqlite3
import sys

db = pathlib.Path(sys.argv[1])
backups = db.parent / "backups"
backups.mkdir(mode=0o700, exist_ok=True)
stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
backup = backups / f"control-{stamp}.db"
try:
    source = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
    target = sqlite3.connect(backup)
    with target:
        source.backup(target)
    source.close()
    result = target.execute("PRAGMA integrity_check").fetchone()
    target.close()
    if result != ("ok",):
        raise RuntimeError(f"backup integrity check failed: {result}")
    backup.chmod(0o600)
except Exception:
    backup.unlink(missing_ok=True)
    raise
print(f"Verified database backup: {backup}")
PY
fi

cd "$ROOT"
exec cargo run -p opngw-control -- --config "$CONFIG" --pretty
