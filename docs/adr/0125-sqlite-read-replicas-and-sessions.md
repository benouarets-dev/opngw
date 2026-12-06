# ADR-0125: SQLite read replicas and sessions

- **Status:** accepted
- **Date:** 2026-12-05
- **Context:** M19 item "Asynchronous read replicas pulling WAL frames with optional session
  LSN/bookmark tokens"; ADR-0064 to ADR-0067 (engine, database nodes, installation, backups),
  ADR-0083 (bindings RPC), ADR-0120 (branches); Cloudflare D1's read replication and Sessions API
  as the model

## Context

A database has one writer on one node (ADR-0064); reads queue behind writes and every query
crosses to that node. Cloudflare D1 answers the same problem with read replicas that follow the
primary asynchronously and a Sessions API: a session's queries see the database in an order that
never goes back (sequential consistency), a bookmark carries that position from one request to
the next, writes always go to the primary, and without a session everything runs on the
primary. opngw's SQLite binding mirrors D1, so applications written for D1 should keep their
semantics here.

## Decision

### Positions and bookmarks

- Every database keeps a **log position**: the current *generation* (the start of the WAL since
  the last checkpoint, as in ADR-0067) and the number of committed requests with WAL frames in it
  (the *sequence*). Automatic checkpoints are off for every database, not only backed-up ones; the
  worker checkpoints when the database opens, after a restore and when the WAL exceeds 64 MiB,
  and starts a new generation each time. Generations are Unix milliseconds made strictly
  increasing in the process.
- A **bookmark** is `<generation>-<sequence>`, each 16 lowercase hex digits. Clients treat it as
  opaque (D1 does not define its format either); compared as strings, a larger bookmark is a later
  state. A checkpoint does not change the content, so the last position of a generation and
  sequence 0 of the next one are the same state.
- Every query answer carries the `bookmark` of the state it saw (after a write: the commit) and
  `meta.served_by_primary` per result, as D1 does (`served_by_region` follows with regions, M29).

### Replication between database nodes

- The primary's database file does not change during a generation (only checkpoints write it), so
  a generation's **snapshot** is that file and its WAL is the list of commits since. The primary
  serves, on the query API's listener:
  - `GET /v1/databases/{id}/replication/snapshot`: the file, copied aside under a short lock that
    holds back the next checkpoint, with `x-opngw-bookmark: <generation>-0…0` and
    `x-opngw-page-size`;
  - `GET /v1/databases/{id}/replication/frames?after=<bookmark>&wait_ms=<0–25000>`: the WAL
    frames of the commits after the bookmark, only up to the last checksum-verified commit (ADR-0067
    reads the WAL the same way), with `x-opngw-bookmark` of their end; it waits up to `wait_ms`
    for a commit (long polling), then answers `204` with the current bookmark. A bookmark of an
    older generation answers `409 snapshot_required`, except within the previous generation:
    its last position continues in the current one, and the frames of its last commits (up to
    16 MiB, kept in memory from its checkpoint) bring a replica that was a little behind to that
    position.
  - Both need `Authorization: Bearer <replication token>`: per database, derived by the control
    plane with HMAC-SHA256 from the installation's seed (like the editor's token, ADR-0083). The
    primary receives only its SHA-256, replicas the token.
- A **replica** is a separate file `<id>.replica` in the rollback journal mode, read through a
  read-only connection with the engine's authorizer and limits. It is a cache: it starts from a
  snapshot at every start (and on `409`), never ships or restores backups, and is deleted when the
  node stops hosting it. A pull task long-polls the frames; the replica's worker applies them
  between requests (its single connection has no read transaction then): the newest image of every
  page of the pulled commits is written into the file, the file is cut to the last commit's size,
  and the header is set to the rollback mode with a new change counter, so SQLite drops its page
  cache before the next read. Requests and the apply never overlap, so a reader never sees half a
  commit.
- **Lag:** each replica knows the primary's position from every answer. `GET
  /v1/databases/{id}/replication` (a query token of the database) answers the role, the replica's
  `bookmark`, the `primary_bookmark`, `lag_commits` (commits of the primary's generation not yet
  applied), `lag_ms` (time since the replica was last in sync; 0 while it is), the number of
  snapshots taken and why the last one was (`snapshot_reason`), the time of the last pull and the
  last error. The node logs a warning when a replica falls
  more than 30 s behind.

### Sessions and routing

- The query API takes the header `x-opngw-session`:
  - absent: the primary (D1 without sessions);
  - `first-primary`: the primary;
  - `first-unconstrained`: any copy;
  - a bookmark: a copy at least at that bookmark.
- A replica node answers a request itself when every statement of the batch is read-only (SQLite
  decides, `sqlite3_stmt_readonly`) and the session allows it; for a bookmark ahead of it the
  replica pulls at once and waits up to 500 ms, then gives up. Everything else — writes, a
  bookmark the replica has not reached, no session, a replica still taking its first snapshot —
  is forwarded to the primary's query API with the caller's own token (replica nodes receive the
  database's token hashes to check it first). Writes are therefore transparent: the caller never
  addresses the primary.
- A session's position only moves forward: the SDKs send the largest bookmark they have seen with
  every query of a session, so a session that read from the primary never reads an older state
  from a replica afterwards.

### Placement and configuration

- Per database `read_replication.mode`: `disabled` (default) or `auto`, as D1's REST API names
  it: in `GET /tenants/{t}/databases/{id}`, settable on create and with
  `PATCH /tenants/{t}/databases/{id}` (`config:write`, audited).
- Until regions (M29) the **primary** is the oldest approved database node; with `auto`, every
  other approved database node runs a replica. Nodes report the URL other database nodes reach
  them at (`WatchRequest.replication_url`, field 3; the agent's `--advertise-url`); replicas need
  one at the primary. A promoted node (the primary was removed) restores the database from its
  backup, or else keeps its replica's file, never starts it empty.
- The state of a node from agent 0.1.6 on lists only what it hosts: the primary's databases with
  `replication_token_hash` (field 10), replicas with `primary_url` (8) and `replication_token` (9),
  and in `DatabaseState.elsewhere` (field 4) the databases another node hosts, whose local files
  it deletes without touching their backups. Older nodes receive the state as before (every
  database as a primary).

### Bindings and SDKs

- The bindings RPC passes `x-opngw-session` to the database node (`400 invalid` for anything but
  the two constraints and a bookmark); the answer keeps `bookmark` and `served_by_primary`
  (additions within v1).
- The SDKs add sessions in all four languages (parity feature `sqlite-sessions`): TypeScript
  `withSession(constraintOrBookmark?)` with `prepare`, `batch` and `getBookmark()` as on D1's
  binding (also on the Cloudflare-compatible D1 shim), Go `WithSession`, Python `with_session`,
  Rust `with_session`. The dev runtimes run sessions on their one file and return bookmarks of a
  local counter.

## Consequences

- Reads scale with database nodes and stay available while the primary is busy; writes do not
  scale, as on D1.
- Replicas cost a full copy on every start and after every new generation they missed; large,
  busy databases should keep their replicas running.
- Without regions the primary is fixed by age; placement by region, explicit primaries and moving
  a primary are M29.
- Every database's WAL now grows to 64 MiB between checkpoints (before, databases without backups
  checkpointed at SQLite's default of about 4 MiB).
- The console shows and sets the mode in a later step, the manifest a later addendum; until then
  the tenant API sets it.

## Addendum: read replicas in other regions (2026-12-06)

ROADMAP M31 "Read replicas in other regions". The decision above placed the primary on the oldest
database node and a replica on every other node, and every binding reached the one configured
database address (`[hosting.bindings] database`), so a replica far away from that address was
never read. Database nodes already carry a region (their setup key's, ADR-0042); this addendum
uses it, as D1 places a database by a location hint and serves sessions from the nearest replica.
Nothing changes in the database engine (opngw-database 0.1.1) or the agent.

### Placement by region

- `read_replication` gains two fields: `primary_region` (set when the database is created, D1's
  location hint) and `regions` (where replicas run with `auto`; empty: every region, as before).
  `POST /tenants/{t}/databases` takes both; `PATCH` changes `mode` and `regions` and refuses
  another `primary_region` (`409 primary_region_fixed`: moving the primary would move the
  database). Every region named must be the region of an approved database node (`400` lists the
  known ones). Stored in `databases.primary_region` and `databases.replica_regions`
  (migration 0156, comma-separated and read in Rust; the existing trigger gives database nodes a
  new state on every change).
- **Primary:** the oldest approved database node of `primary_region`; without one (or without a
  region) the oldest node of all, as before. The rule is stable while nodes join; when the node
  is removed the next one is promoted as in the decision above (restored from its backup or from
  its replica's file). A primary that fell back outside its region returns when a node of the
  region is approved again, by the same promotion.
- **Replicas:** with `auto`, every other approved node (agent 0.1.6 or later) whose region is
  listed in `regions`, or every other node without a list. Nodes outside are told the database
  lives elsewhere and delete their copy.

### Nearest copy through the gateways

- A SQLite binding's route in the snapshot (`BindingRoute.regional`) lists, per region, the
  `host:port` of the nodes that hold a copy (from the URLs they report, plain `http://` only), the
  primary's first. A gateway serving the binding tries the targets of its own region first and
  the configured database address after them, so a runner's queries reach the copy in its
  region. The node answers reads of sessions itself and forwards everything else to the primary
  (above), so writes and session-less queries are unchanged.
- The control plane publishes a new snapshot when these targets change (nodes approved or
  removed, URLs reported, a database's regions changed): they are part of the binding routes the
  hosting loop compares on every pass.

### Seeing where a database lives

`GET /tenants/{t}/databases/{id}/replicas` (`config:read`, paginated with `offset`/`limit` and
`total`) lists the copies, the primary's first: node, region, `primary` or `replica`, and the
node's own `GET /v1/databases/{id}/replication` answer (bookmarks, `lag_commits`, `lag_ms`,
snapshots, last error) read with the editor's token, `null` when a node does not answer within
3 s. The CLI shows it as `opngw db replicas <database>`.

### Consequences

- Reads of sessions stay in the runner's region when it has a database node; writes still cross
  to the primary's region.
- `served_by_region` (D1's per-result field) is not filled yet: the engine does not know its
  node's region. The answer's `meta.served_by_primary` stays as before.
- Explicitly moving a primary to another region (a planned failover) is not part of this
  addendum.

## Addendum: database regions for the replica picker (2026-12-06)

`GET /regions` lists the gateways' regions (a tenant's data region, ADR-0042); a database's
`primary_region` and replica `regions` must name regions of database nodes instead.
`GET /tenants/{t}/databases/regions` (`config:read`) answers the regions of the approved database
nodes with their node counts, `default_region` (the oldest database node's, where a primary
without `primary_region` lives) and `nodes_without_region`, so the console offers only regions a
database can be placed in.
