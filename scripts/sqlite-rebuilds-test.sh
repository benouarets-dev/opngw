#!/usr/bin/env bash
# Tests scripts/sqlite-rebuilds.py on made-up migrations.
set -euo pipefail
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
check() { python3 "$(dirname "$0")/sqlite-rebuilds.py" "$work" 2>/dev/null; }
expect() { # name want(0|1)
  local got=0
  check || got=1
  [ "$got" = "$2" ] || { echo "FAIL: $1 (exit $got, want $2)" >&2; exit 1; }
  echo "ok: $1"
}
rm -f "$work"/*.sql
printf 'CREATE TABLE a (id TEXT);\n-- DROP TABLE in a comment\n' >"$work/0300_plain.sql"
expect "a migration without DROP TABLE passes" 0
printf 'CREATE TABLE b_new (id TEXT);\nDROP TABLE b;\nALTER TABLE b_new RENAME TO b;\n' >"$work/0301_unsafe.sql"
expect "a rebuild inside sqlx's transaction is refused" 1
cat >"$work/0301_unsafe.sql" <<'SQL'
-- no-transaction
PRAGMA foreign_keys = OFF;
BEGIN IMMEDIATE;
CREATE TABLE b_new (id TEXT);
DROP TABLE b;
ALTER TABLE b_new RENAME TO b;
COMMIT;
PRAGMA foreign_keys = ON;
SQL
expect "a rebuild without foreign_key_check is refused" 1
sed -i 's/^COMMIT;/PRAGMA foreign_key_check;\nCOMMIT;/' "$work/0301_unsafe.sql"
expect "a rebuild with foreign keys off and checked passes" 0
printf 'DROP TABLE c;\n' >"$work/0100_old.sql"
expect "migrations up to the baseline are left alone" 0
