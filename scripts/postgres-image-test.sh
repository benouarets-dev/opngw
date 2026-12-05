#!/usr/bin/env bash
# Builds opngw's PostgreSQL image (deploy/postgres, ADR-0126 §1) for one or more major versions
# and checks it in a throwaway container: every extension of the allow-list
# (opngw_core::manifest::POSTGRES_EXTENSIONS) is created the way the instance's start script does
# it (CREATE EXTENSION IF NOT EXISTS … CASCADE; ALTER EXTENSION … UPDATE, as the superuser),
# pgvector answers an HNSW nearest-neighbour query, PostGIS a distance, pg_trgm a similarity, and
# the owner role (no superuser) uses them. Run on a Docker host (the dev host via devbuild):
#
#   devbuild -n X ~/Projects/opngw -- scripts/postgres-image-test.sh 16 17 18
#
# OPNGW_TEST_NAME names the containers and images (default opngw-pgimage-test); both are removed
# at the end.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
NAME="${OPNGW_TEST_NAME:-opngw-pgimage-test}"
versions=("$@")
[[ ${#versions[@]} -gt 0 ]] || versions=(18)

# The allow-list, from the Rust constant.
mapfile -t extensions < <(sed -n '/^pub const POSTGRES_EXTENSIONS/,/^];/p' crates/opngw-core/src/manifest.rs \
  | grep -o '"[a-z0-9_-]*"' | tr -d '"')
[[ ${#extensions[@]} -ge 20 ]] || { echo "allow-list not found" >&2; exit 1; }

cleanup() {
  for v in "${versions[@]}"; do
    docker rm -f "$NAME-$v" >/dev/null 2>&1 || true
    docker image rm -f "$NAME:$v" >/dev/null 2>&1 || true
  done
}
trap cleanup EXIT

for v in "${versions[@]}"; do
  echo "==> PostgreSQL $v"
  docker build --progress=plain --build-arg "PG_MAJOR=$v" -t "$NAME:$v" deploy/postgres >"/tmp/$NAME-$v.log" 2>&1 \
    || { tail -40 "/tmp/$NAME-$v.log" >&2; exit 1; }
  password="$(head -c 18 /dev/urandom | base64 | tr -d '/+=')"
  docker run -d --name "$NAME-$v" --network none -e POSTGRES_PASSWORD="$password" \
    -e POSTGRES_DB=shop "$NAME:$v" >/dev/null
  for _ in $(seq 1 60); do
    docker exec "$NAME-$v" pg_isready -q -U postgres -d shop 2>/dev/null && break
    sleep 1
  done
  sql() { docker exec -i "$NAME-$v" psql -q -v ON_ERROR_STOP=1 -At -U "${2:-postgres}" -d shop -c "$1"; }
  statements=""
  for e in "${extensions[@]}"; do
    statements+="CREATE EXTENSION IF NOT EXISTS \"$e\" CASCADE; ALTER EXTENSION \"$e\" UPDATE; "
  done
  sql "SET client_min_messages = warning; $statements"
  installed="$(sql "SELECT count(*) FROM pg_extension WHERE extname = ANY(string_to_array('$(IFS=,; echo "${extensions[*]}")', ','))")"
  [[ "$installed" == "${#extensions[@]}" ]] || { echo "only $installed of ${#extensions[@]} extensions installed" >&2; exit 1; }
  sql "SELECT extname || ' ' || extversion FROM pg_extension WHERE extname IN ('vector', 'postgis', 'pg_trgm') ORDER BY 1"
  sql "CREATE ROLE shop_owner LOGIN PASSWORD 'x'; ALTER DATABASE shop OWNER TO shop_owner; ALTER SCHEMA public OWNER TO shop_owner;"
  nearest="$(sql "CREATE TABLE items (id int PRIMARY KEY, embedding vector(3), place geometry(Point, 4326), name text);
    CREATE INDEX ON items USING hnsw (embedding vector_cosine_ops);
    CREATE INDEX ON items USING gin (name gin_trgm_ops);
    INSERT INTO items VALUES (1, '[1,0,0]', ST_SetSRID(ST_MakePoint(13.4, 52.5), 4326), 'berlin'),
      (2, '[0,1,0]', ST_SetSRID(ST_MakePoint(2.35, 48.86), 4326), 'paris');
    SET enable_seqscan = off;
    SELECT id FROM items ORDER BY embedding <=> '[0.9,0.1,0]' LIMIT 1;" shop_owner)"
  [[ "$nearest" == 1 ]] || { echo "nearest neighbour: $nearest" >&2; exit 1; }
  km="$(sql "SELECT round(ST_Distance(a.place::geography, b.place::geography) / 1000) FROM items a, items b WHERE a.id = 1 AND b.id = 2" shop_owner)"
  [[ "$km" == 87[0-9] ]] || { echo "distance Berlin–Paris: $km km" >&2; exit 1; }
  similar="$(sql "SELECT name FROM items WHERE name % 'berlinn'" shop_owner)"
  [[ "$similar" == berlin ]] || { echo "trigram match: $similar" >&2; exit 1; }
  # The owner role cannot create what the allow-list leaves out.
  if sql "CREATE EXTENSION file_fdw" shop_owner 2>/dev/null; then
    echo "the owner role created file_fdw" >&2; exit 1
  fi
  docker rm -f "$NAME-$v" >/dev/null
  echo "ok: PostgreSQL $v with ${#extensions[@]} extensions"
done
