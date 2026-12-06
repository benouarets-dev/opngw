#!/bin/sh
# Drops the databases opngw_test_<uuid> that the store tests create on a PostgreSQL server
# (ADR-0150 §6).   scripts/pg-test-dbs.sh drop postgres://user:pass@host:port/postgres
# Without psql on PATH it runs psql inside the container OPNGW_TEST_POSTGRES_CONTAINER.
set -eu
[ "${1:-}" = drop ] || { echo "usage: $0 drop <postgres-url>" >&2; exit 2; }
url=${2:?postgres url}
if command -v psql >/dev/null 2>&1; then
  sql() { psql "$url" -Atqc "$1"; }
elif [ -n "${OPNGW_TEST_POSTGRES_CONTAINER:-}" ]; then
  user=$(printf '%s' "$url" | sed -E 's#^[a-z]+://([^:@/]+).*#\1#')
  sql() { docker exec -i "$OPNGW_TEST_POSTGRES_CONTAINER" psql -U "$user" -d postgres -Atqc "$1"; }
else
  echo "neither psql nor OPNGW_TEST_POSTGRES_CONTAINER; test databases kept" >&2
  exit 0
fi
sql "SELECT datname FROM pg_database WHERE datname LIKE 'opngw\_test\_%'" | while read -r db; do
  sql "DROP DATABASE IF EXISTS \"$db\" WITH (FORCE)"
done
