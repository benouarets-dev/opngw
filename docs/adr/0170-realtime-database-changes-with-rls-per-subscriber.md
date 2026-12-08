# ADR-0170: Realtime database changes with row-level security per subscriber

- **Status:** accepted
- **Date:** 2026-12-08
- **Context:**
  - M31 sub-item "Change events pushed to browsers over WebSockets with RLS checks per subscriber
    (needs the claims of ADR-0129 and Realtime's connections, M27)"; ADR-0128 §9 deferred it.
  - Related decisions: ADR-0128 (change streams, events, cursor, slot, pump), ADR-0129 (claims,
    `auth.*` helpers), ADR-0048 (user directories), ADR-0068 (application role, `NOBYPASSRLS`),
    ADR-0083 (runner `Queries`), ADR-0150 (paired store migrations), ADR-0155/0156 (realtime
    listener on the control plane, `realtime` binding, participant tokens).
  - Model: Supabase Realtime "Postgres Changes" (Phoenix channels, `postgres_changes` bindings,
    `access_token` refresh) as spoken by `@supabase/realtime-js` / supabase-js v2.

## Context

ADR-0128 captures changes (SQLite triggers into `opngw_changes`, PostgreSQL `test_decoding` slot)
and delivers them to queues and workflows. Browsers cannot consume those. Supabase lets a browser
subscribe to table changes and filters every event through the table's RLS policies for that
user. opngw has the pieces: a public realtime listener on the control plane (`/realtime/v1` on the
API host, ADR-0155 addendum), claims and `auth.uid()` in every PostgreSQL instance (ADR-0129), and
JWT access tokens from the environment's user directory (RFC 9068, realm keys). The hard part is
never delivering a row a subscriber may not read.

## Decision

### 1. Client protocol (Supabase-compatible)

- **Endpoint:** `wss://<api host>/realtime/v1/websocket?apikey=<public key>&vsn=1.0.0|2.0.0`,
  terminated by the control plane's realtime listener (`realtime.listen`, routed by the gateway's
  platform route). `apikey` is a per-environment **public key** (`rtpk_…`, not a secret, like
  Supabase's anon key) that only names the application environment; it grants nothing.
  `new RealtimeClient('wss://<host>/realtime/v1', {params: {apikey}})` from
  `@supabase/realtime-js` works unchanged; vsn 1.0.0 (JSON objects) and 2.0.0 (JSON arrays) are
  spoken, binary frames are not.
- **Join:** topic `realtime:<name>`, `phx_join` with `{config: {postgres_changes: [{event:
  "INSERT"|"UPDATE"|"DELETE"|"*", schema, table, filter?}], broadcast, presence, private},
  access_token}`. `broadcast`/`presence` config is accepted and ignored (they are Durable Objects,
  M25); `broadcast`/`presence` messages get an error reply. opngw extension, ignored by
  supabase-js: `config.opngw: {database, after}` — `database` names the resource (required only
  when the environment has more than one realtime database), `after` a cursor to resume from (§4).
- **Reply:** `phx_reply {status: "ok", response: {postgres_changes: [{id, event, schema, table,
  filter}]}}`, then `system {status: "ok", extension: "postgres_changes", message: "subscribed"}`.
  A binding to a table not opted in (§6), an unknown column or a bad filter fails the whole join
  with `phx_reply {status: "error", response: {reason}}`.
- **Filter:** Supabase's grammar `column=op.value`, `op` in `eq, neq, lt, lte, gt, gte, in`
  (`in.(a,b)`, ≤ 100 values); one filter per binding; evaluated by the control plane on `record`
  (INSERT/UPDATE) or `old_record` (DELETE: only when the column is in it, else the delete is not
  sent to a filtered binding).
- **Event:** `postgres_changes {ids: [<binding ids>], data: {schema, table, commit_timestamp,
  type, record, old_record, columns, errors: null, cursor}}` — ADR-0128 §2 names, which realtime-js
  maps to `eventType/new/old`. `cursor` is an extension. `TRUNCATE` is not delivered.
- **Notices:** `system {status, code, message}` with `code` in `subscribed`, `token_expired`,
  `rate_limited`, `checks_behind`, `slow_consumer`, `refetch` (`reason: truncate|reset|cursor_expired`).
- **Authentication:** `access_token` in the join payload (and `?access_token=` for clients that
  connect before they join). Accepted:
  1. an access token of the environment's `kind: oidc` user directory (`at+jwt`, realm key, `aud`
     = the resource's client); claims are built exactly as ADR-0129 §2 (`sub`, `role:
     "authenticated"`, `iss`, `auth_method: "oauth"`, `tenant`, `scopes`, `client_id`);
  2. a **changes token** the application's backend mints with the `realtime` binding
     (`createChangesToken({claims, ttl})`, HS256 under a key derived from the realtime master like
     participant tokens, `aud: "realtime-changes"`, bound to the environment, `ttl` ≤ 1 h, default
     10 min), for applications with their own sign-in or API-key identities (`claims` from
     `identityClaims(identity)`);
  3. no token: claims `{}` (`auth.role()` = `anon`), only when the database allows `anon` (§6).
  API keys, operator sessions and `X-Opngw-Identity` are never accepted over the socket.
- **Refresh:** `access_token {access_token}` on any channel replaces the connection's claims. A
  token with another `sub` or issuer closes every channel (rejoin required: no identity switch on
  an open socket).
- **Expiry:** `exp` is checked before *every* send, not by a timer alone. At `exp` delivery stops,
  each channel gets `system token_expired`; without a valid `access_token` within 30 s the
  channels are closed (`phx_close`). Events in between are not buffered; the client resumes with
  `after` (§4). Unauthenticated sockets that do not join within 10 s are closed.

### 2. Row-level security per subscriber, no leaks

- **The database decides.** For PostgreSQL every INSERT/UPDATE event is delivered to a subscriber
  only if the row is visible under that subscriber's claims, asked of the instance itself:

  ```sql
  -- one READ ONLY transaction, run by the runner as <database>_realtime
  SET LOCAL ROLE "<application role>";
  SELECT set_config('request.jwt.claims', $1, true);          -- the subscriber's claims
  SELECT <selectable columns> FROM <schema>.<table>
   WHERE (<pk columns>) IN (VALUES ($2), …);                   -- the batch's rows
  ```

  `<database>_realtime` is a new role of the start script: `LOGIN`, loopback trust only (like
  `<database>_changes`), `NOINHERIT`, `NOBYPASSRLS`, member of the application role, so it has
  rights only after `SET LOCAL ROLE`. The runner's `Query` gains `role`, `claims` and `params` and
  runs several steps (one per claims set) in one transaction; one round trip per batch chunk.
- **Deliver what the subscriber may read now, never the logged payload.** The event's `record` is
  replaced by the row as the check read it under the subscriber's claims; a row the check does not
  return is not delivered. A payload from the log could predate the row's visibility (a row secret
  at event time, visible later) and would leak; the row read under the claims cannot. Matching the
  row's `xmin` against the event's xid was rejected: rows written in a subtransaction (savepoints,
  PL/pgSQL `EXCEPTION` blocks, nested ORM transactions) carry the subtransaction's xid, so their
  events would be dropped silently. If the row changed since the event, the subscriber gets the
  newer visible version (and the later event again); several events of one row in one batch are
  coalesced into the last.
- **What is sent:** `record` as read (only columns the application role may select,
  `has_column_privilege`, from the pass's schema); on tables with RLS enabled `old_record`
  is cut to the primary key (old values could predate visibility), as Supabase does.
- **DELETE:** the row is gone, nothing can be checked. With `deletes: keys` the event with
  `old_record` = primary key only goes to every subscriber of the table and event, as on Supabase
  (UIs need deletes to stay correct, but the key reveals to everyone that an id existed: an e-mail
  address as key, a guessable counter). The default therefore follows the table: `none` on tables
  with RLS enabled (whose rows are private, so their keys are too), `keys` on tables without RLS
  (every subscriber sees their rows anyway). `deletes` in the manifest overrides it per table.
- **Tables without RLS** are checked the same way (the grant decides); the deployment warns
  "every subscriber sees every row of <table>".
- **SQLite has no RLS.** A table is realtime only with an explicit rule in the manifest, evaluated
  by the control plane on the row as read (ADR-0128 §3): `all` (every accepted token, `anon` only
  if allowed), `{owner: <column>}` (the column's text equals `sub`), `{scope: <scope>}` (in
  `scopes`). No rule, no realtime for that table (validation error).
- **Claims lifecycle.** Claims are snapshotted per connection (canonical JSON plus a generation)
  and swapped atomically on refresh. A check result is used only if the generation is unchanged
  when the event is sent; otherwise it is checked again. Token validity (exp, the directory user
  disabled or its session family revoked, a changes token below the environment's
  `token_version`) is checked at join, at refresh, every 60 s and synchronously before each send;
  revocation in the same process bumps the generation at once. Policies that depend on data
  (team membership) are naturally current: every event is checked when it is fanned out. Nothing
  is cached across events or claims except the schema facts of one pass.
- **Cost bound:** one step per (table in the batch, distinct claims set among its subscribers),
  never per connection; many tabs of one user share a step.
- **Never unchecked.** A check that fails, times out or is not reached in budget (§3) means the
  event is *not* delivered to the subscribers it was for.

### 3. Load limits

| Limit | Default (installation config) | Beyond it |
|---|---|---|
| Connections per environment / tenant | 500 / 2,000 | upgrade refused `429 too_many_connections` |
| Channels per connection | 100 | join error `too_many_channels` |
| `postgres_changes` bindings per channel | 20 | join error |
| Joins per connection | 10/s | join error `rate_limited` |
| Events per connection | 100/s | dropped, one `system rate_limited {dropped}` per second |
| Event size | 64 KiB (ADR-0128) | `record` = primary key, `old_record` null, `too_large: true` |
| Outbound queue | 256 frames or 1 MiB | `system slow_consumer`, socket closed (4008) |
| Heartbeat | 60 s without `phoenix heartbeat` | socket closed |
| Check steps | 1,000 per pass, 250 ms per step, 3 s per runner call | rest waits for the next pass |
| Check lag | 10 s behind the stream's head | `system checks_behind`, channel closed |

Tenant plans may raise the connection limits; usage (peak connections, messages) is metered per
environment.

### 4. Ordering and resumption

- Per subscriber, events of one database arrive in cursor order (ADR-0128 cursor); there is no
  order across databases. Live delivery is **at most once**.
- `config.opngw.after` replays from the source after the cursor (ADR-0128 `read_events`, at most
  1,000 events, checked like live ones) and then continues live. A cursor older than the
  retention, or a stream `reset`, yields `system refetch {reason: cursor_expired|reset}` and live
  delivery from the head: the client reloads its data. The SDKs remember the last cursor and
  resume on reconnect.

### 5. Where it runs

- **Tail:** per stream with realtime on, one task reads the stream after its own cursor — SQLite
  from `opngw_changes` (reads never consume), PostgreSQL from a second slot `opngw_realtime`
  (peek, fan out, then `pg_replication_slot_advance`), so it decodes only new WAL and is
  independent of webhook cursors. The slot exists only while realtime is on; invalidation follows
  ADR-0128 §4 and sends `refetch {reason: reset}`. Every 500 ms (SQLite) / 1 s (PostgreSQL) while
  it has subscribers, every 10 s otherwise (advance only).
- The tail runs under a lease (`database_realtime_tails`, 30 s) only on control planes with a
  realtime listener; the same process holds the sockets and fans out in memory. Until HA (M16)
  one replica serves realtime (ADR-0156); with M16, sticky routing by environment sends an
  environment's sockets to the replica holding its tails. No cross-replica bus.

### 6. Store, manifest and migration

```yaml
db:
  kind: postgres            # or sqlite
  changes:
    tables: [todos, messages]
    realtime:               # or realtime: true
      tables: [todos]       # default: every captured table
      deletes: { todos: keys }  # keys | none; default none with RLS, keys without
      anon: false
      rules:                # SQLite only, required per table
        todos: { owner: user_id }
```

- Migration **0212** (next free number, re-checked at merge), paired SQLite/PostgreSQL per
  ADR-0150 via `scripts/pg-migrations.py`: `database_realtime_tails` (tenant, application,
  environment, resource, holder, lease_until, cursor, status, error, updated_at) and
  `realtime_change_keys` (tenant, application, environment, public_key, token_version,
  created_at, rotated_at). Subscriptions live only in memory.
- **Opt-in only.** The role `<database>_realtime` and the slot `opngw_realtime` are created only
  for a database whose environment enables `changes.realtime`; nothing changes for the others.
  Enabling it needs a short restart of the instance (the start script adds the role, the slot
  needs `wal_level=logical`, already set by ADR-0128): it happens at the environment's next
  deployment, or at once through `POST …/environments/{env}/realtime/changes/apply` and the
  console's button, both marked "short restart". An existing database is never restarted
  silently. Previews and database branches (ADR-0120) behave the same: their own instance, their
  own opt-in from the manifest they are deployed with.
- **Runner feature.** `Query` steps with `role`, `claims` and `params` come with a runner
  capability `query-claims` (dev tag of opngw-agent in v0.2.0, no final release). An environment
  whose runner lacks it cannot enable realtime changes: `409 runner_outdated` and a preflight
  diagnosis naming the runner and the version it needs. Events are never delivered unchecked
  instead.

### 7. Surface

- **API:** `GET …/changes` adds `realtime {tables, deletes, anon, status, head, connections,
  subscriptions}` per stream; `GET …/realtime/changes` (public key, limits),
  `POST …/realtime/changes/key` (rotate, audited), `POST …/realtime/changes/tokens/revoke`
  (raise `token_version`, audited), `GET …/realtime/changes/connections` (paged: subject,
  connected_at, channels, dropped), `DELETE …/connections/{id}` (kick, audited).
- **Console:** Database → Changes → Realtime: tables and rules, live counts, public key and rotate,
  connections (paged), revoke tokens.
- **CLI:** `opngw db changes realtime [show|key rotate|revoke]` and
  `opngw db changes listen <db> --table … [--filter …] [--token …]` for debugging.
- **SDKs, parity feature `realtime-changes`** in TypeScript, Go, Python, Rust, C# and Java:
  `createChangesToken({claims, ttl})` on the `realtime` binding; a client
  `RealtimeClient(url, apiKey, {accessToken | getAccessToken})` → `channel(name, {database?,
  after?})` → `on("postgres_changes", {event, schema, table, filter}, cb)` → `subscribe()`,
  `setAuth(token)`, `unsubscribe()`, auto-resume with the last cursor; events typed as
  ADR-0128's `DatabaseChange`. TypeScript runs in browsers and React Native; the documentation
  also shows plain `@supabase/realtime-js`. Dev runtimes answer `unsupported_in_dev`.

### 8. Tests

- **Leaks:** two subscribers with different `sub` on a table with `owner_id = auth.uid()`; each
  gets only own rows, filters cannot widen it. Row secret at event time, made visible by a later
  update: the subscriber only ever receives the row as visible at check time, never the logged
  payload. A row written in a subtransaction (savepoint, PL/pgSQL `EXCEPTION` block) is
  delivered. Column privileges strip columns. `old_record` cut
  on RLS tables. DELETE defaults (`none` with RLS, `keys` without) and overrides.
- **Claims changes:** policy on a membership table, membership removed mid-stream: next event not
  delivered. Role change and token expiry in the middle of a stream: no further row after the
  change, for events already read but not yet sent included. `access_token` with new claims: checks in flight with old claims are discarded.
  Another `sub` closes channels. Expiry: no event after `exp` (clock-controlled), 30 s grace,
  close. Revoked directory session, disabled user, revoked changes tokens.
- **Limits:** each row of §3 at its boundary; slow consumer closed; check timeouts and budget lead
  to `checks_behind` and never to unchecked delivery; event size marker.
- **Rollout:** no role or slot without opt-in; opt-in restarts once, at deployment or explicit
  apply; a runner without `query-claims` gives `409 runner_outdated`, never unchecked delivery.
- **Ordering/resume:** cursor order, resume within retention, `cursor_expired`, slot reset.
- **SQLite:** rules `all`/`owner`/`scope`, missing rule refused, `anon`.
- **Compatibility:** `@supabase/realtime-js` (vsn 1.0.0 and 2.0.0) against the listener; SDK
  parity tests in all six languages.

## Consequences

- Browsers get live table changes with Supabase's client and semantics; RLS stays the single
  source of truth for PostgreSQL, and a missed check means a missed event, never a leak.
- Cost grows with events × distinct identities per table: one indexed primary-key lookup per
  step, batched. Busy tables with many users are the limit; the budget makes it visible
  (`checks_behind`) instead of slow.
- Coalescing means a subscriber may skip intermediate versions of a fast-changing row, and is not
  told when a row leaves its view (as on Supabase).
- One more slot per realtime PostgreSQL database holds WAL while the tail is behind (capped by
  `max_slot_wal_keep_size`); one more role; one short instance restart when an environment opts
  in; runners with the `query-claims` capability.
- Latency ≈ 0.5–1 s plus check time, above Supabase's, below ADR-0128's 2–5 s passes.
- Alternatives considered:
  - **WALRUS-style RLS in the database** (`realtime.apply_rls` with a subscription table in the
    user's database, wal2json): state and functions in every application database, `wal2json`
    not in our images (ADR-0128), and the subscription table would have to mirror sockets
    across control planes.
  - **Broadcasting without checks** (or only on the table grant): leaks rows across users; only
    acceptable for SQLite `all`, which is explicit.
  - **Checking the row but sending the logged payload, or matching `xmin` to the event's xid:**
    the first leaks old payloads of rows that became visible later; the second drops events of
    rows written in subtransactions (§2).
  - **Evaluating policies against the event's row image:** PostgreSQL applies policies to
    tables, not to `VALUES`; re-implementing them outside the database is a leak waiting to happen.
  - **Polling the tenant API (`…/changes/{db}/events`):** management credentials in browsers,
    seconds of latency, no per-user filtering.
