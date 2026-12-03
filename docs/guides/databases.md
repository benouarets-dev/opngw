# SQLite databases

opngw runs SQLite databases that applications query over HTTP/JSON (M19, in progress; background:
ADR-0064 for the engine, ADR-0065 for nodes, databases and tokens). A database node keeps the
files; the control plane owns databases and tokens.

> Not yet included: read replicas.

## Backups

Every commit is shipped to the object storage (bucket `opngw-backups`, ADR-0067): a snapshot when
a database opens and whenever its WAL passes 64 MiB, then the WAL of each commit. A database node
that misses a database file (new disk, new node) restores it before serving it. Backups are kept
for seven days (at least the two newest generations). `install.sh` points the database node at the
local storage node; set `[hosting] backup_endpoint` to another S3 address to keep backups off the
host.

Restore a database to a point in time (the last seven days) on its page in the console or with
`POST /api/v1/tenants/{tenant}/databases/{id}/restore` and `{"at": "2026-12-01T10:15:00Z"}`. Every
change after that time is lost from the database (it remains in older backups for a while, so a
restore can be undone); queries fail for a moment while it runs.

## With `install.sh`

The single-host installation runs a database node (`database` service) that joins by itself;
applications reach their databases through their bindings (ADR-0083). With
`install.sh --public-database` the gateway also serves its query API on `https://db.<domain>`
(`--database-domain`) for tools outside the installation. Create databases and
tokens in the tenant console under **Hosting → Databases**, or declare them in `opngw.yaml`
([manifest guide](application-manifest.md#6-sqlite-databases)).

## 1. A database node on another host

1. In the platform console open **Nodes → Setup keys** and create a key with the role **Database**.
2. On the host, start the node with the key; it enrolls on the first start:

```sh
OPNGW_SETUP_KEY_FILE=/run/secrets/opngw-setup-key \
opngw-agent database \
  --endpoint https://control.example.com:8444 \
  --ca /etc/opngw/sync-ca.pem \
  --listen 10.0.0.8:9100
```

State and database files live in `/var/lib/opngw-database` (`--state-dir`, `--data-dir`). Run one
database node per installation for now.

## 2. Databases and tokens

```sh
curl -X POST "$OPNGW/api/v1/tenants/$TENANT/databases" \
  -H "authorization: Bearer $TOKEN" -H 'content-type: application/json' \
  -d '{"name": "shop", "max_bytes": 1073741824}'

curl -X POST "$OPNGW/api/v1/tenants/$TENANT/databases/$DATABASE/tokens" \
  -H "authorization: Bearer $TOKEN" -H 'content-type: application/json' \
  -d '{"name": "web"}'
```

The token response contains `token_secret`, shown only once. `DELETE …/databases/{id}` removes the
database **with its file**; `DELETE …/tokens/{token}` revokes a token within seconds.

## 3. Query

```sh
curl -X POST "https://db.example.com/v1/databases/$DATABASE/query" \
  -H "authorization: Bearer $DB_TOKEN" -H 'content-type: application/json' \
  -d '{"batch": [
        {"sql": "CREATE TABLE IF NOT EXISTS notes (id INTEGER PRIMARY KEY, title TEXT)"},
        {"sql": "INSERT INTO notes (title) VALUES (?1)", "params": ["hello"]}
      ]}'
```

- One statement (`{"sql", "params"}`) or a `batch`; every request is one transaction.
- Parameters: `null`, booleans, numbers, strings, `{"blob": "<base64>"}`.
- Results per statement: `columns`, `rows`, `meta` (`changes`, `last_row_id`, `duration_ms`).
- Not allowed: `ATTACH`, `BEGIN`/`COMMIT`/savepoints, most pragmas, `load_extension`, virtual
  tables, `VACUUM`. Limits: 30 s per request, 100 000 rows and 32 MiB per response, the database's
  size limit (507 `full`).
