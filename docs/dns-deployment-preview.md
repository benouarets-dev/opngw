# Managed DNS deployment records

The first M15 DNS deployment API step is a read-only Cloudflare preview:

```http
POST /api/tenants/{tenant}/dns-providers/{id}/records/preview?api-version=1
Content-Type: application/json

{"name":"www.example.com","kind":"A","content":"192.0.2.10"}
```

The caller needs tenant configuration-write permission. The name must be the exact host of a
tenant route. `kind` is `A`, `AAAA` or `CNAME`; other types, including mail records, are excluded.
The configured DNS provider must be Cloudflare and its token must be able to read the zone and DNS
records. The endpoint returns `action: create`, `exists` or `conflict` and the types already at the
name. Existing record values and the provider token are never returned. A conflict is never
resolved by overwriting a record.

After a `create` preview, the caller can explicitly create the record:

```http
POST /api/tenants/{tenant}/dns-providers/{id}/records?api-version=1
Content-Type: application/json

{"name":"www.example.com","kind":"A","content":"192.0.2.10"}
```

The control plane first stores a pending opngw-owned intent, then creates the Cloudflare record
with an operation marker, and finally stores Cloudflare's zone and record IDs as active. If the
process stops after the provider write, the same request can recover the marked record. A repeat
request for an active record returns it without another provider write. A conflicting value or
an unowned record of the requested type fails without mutation. Other compatible DNS types can
coexist, including MX with A/AAAA. List only opngw-owned intents and records with
`GET /api/tenants/{tenant}/managed-dns-records?api-version=1`.

An active opngw-owned record can be updated with
`PUT /api/tenants/{tenant}/managed-dns-records/{id}?api-version=1` and the same JSON shape. Its
name and kind cannot change. `DELETE` on that URL removes only the recorded Cloudflare ID. Before
either provider write, opngw stores the intended action, then checks the zone, record ID, ownership
marker and current value. A retry recognizes a completed update or deletion. A mismatch fails with
409 and leaves the intent for inspection; it never rewrites the changed provider record. Cloudflare
does not provide an atomic compare-and-swap operation for these writes, so an external edit between
the preflight read and the provider write remains a race to address before automatic reconciliation.

Only opngw-owned A, AAAA or CNAME records can be changed through these routes. MX, Exchange,
Autodiscover, SPF, DKIM, DMARC and other mail-provider records are never targeted. Automatic
deployment DNS sync remains disabled until ownership-aware reconciliation is implemented. DNS
providers previously configured only for ACME DNS-01 keep working for certificate issuance.

## Preview against a deployed revision

The deployment-aware read-only plan accepts up to 25 declarations for one Cloudflare provider:

```http
POST /api/tenants/{tenant}/deployments/{revision}/dns/preview?api-version=1
Content-Type: application/json

{"dns_provider_id":"<provider-uuid>","records":[{"name":"www.example.com","kind":"A","content":"192.0.2.10"}]}
```

Each name must be an exact route host in that deployed revision. The response reports `create`,
`unchanged`, `update`, `pending`, or `conflict` for each declaration. It checks the current
Cloudflare record ID, ownership marker, value, and zone against opngw's ledger. An unowned
record is never adopted, even if its value matches. External values stay out of the response.
This endpoint makes no provider or deployment change. It reports only the declarations supplied
in the request. A later revision-aware plan will compare stored declarations across revisions
before proposing removal of any opngw-owned record.

## Persist declarations with deployments

`GET` and `PUT /api/tenants/{tenant}/dns-declarations?api-version=1` read or replace the tenant's
editable DNS draft. `PUT` accepts a JSON array with up to 25 objects containing
`dns_provider_id`, `name`, `kind`, and `content`; an empty array clears the draft. Each provider
must be a Cloudflare DNS provider of the tenant, and each name must match an exact draft route
host. Duplicate name/type entries and CNAME combinations are rejected. Saving never changes
Cloudflare records.

Deploying captures these declarations with the revision in the same database transaction as the
routing snapshot. `GET /api/tenants/{tenant}/deployments/{revision}/dns-declarations?api-version=1`
reads that immutable copy. Rollback creates a new revision with the earlier revision's DNS
declarations; discard restores them to the editable draft. The pending-changes response counts
DNS additions, changes and removals. `GET /api/tenants/{tenant}/deployments/{revision}/dns/preview?api-version=1` reads the saved
declarations and compares them with the immediately preceding revision (`revision - 1`) to return
a read-only plan for each configured provider. An empty array means neither revision declares any
public DNS. Declarations omitted in the target revision (for a new deployment or a rollback
revision) are evaluated as removal candidates without modifying provider DNS:

- `delete`: opngw holds an active managed record with a recorded Cloudflare record ID and zone ID,
  and the live Cloudflare record still matches that ID, ownership marker (`opngw-managed:<id>`),
  record type, and previous revision value.
- `unmanaged`: no opngw-owned record exists for that declaration; it is never proposed for
  deletion.
- `pending`: an opngw creation or mutation is still in flight for that record.
- `conflict`: the provider record was modified, removed, unmarked, or moved to another zone
  externally, or the stored ownership value no longer matches the previous revision.

The existing `POST` preview accepts caller-supplied values for what-if checks. Both previews leave
provider DNS unchanged.

## Explicitly apply conflict-free deployment DNS

After inspecting the read-only preview, an operator (`ConfigDeploy` permission: tenant `Admin` or
`Operator`) can explicitly apply conflict-free DNS entries for a deployed revision:

```http
POST /api/tenants/{tenant}/deployments/{revision}/dns/apply?api-version=1
Content-Type: application/json

{"allow_deletes":false}
```

The request body is optional; omitting it or passing `{}` defaults `allow_deletes` to `false`.
The handler recomputes the revision plan against live Cloudflare records and opngw's ownership
ledger, applies `create` and `update` entries first, and then handles `delete` candidates:

- `created` / `updated`: conflict-free records written via the durable reservation and ownership
  verification flow (`managed_dns.reserve` / `managed_dns.activate` / `managed_dns.update_begin` /
  `managed_dns.update`).
- `deleted`: runs only when `allow_deletes` is `true` and the live Cloudflare record still matches
  opngw's stored record ID, zone ID, `opngw-managed:<id>` marker, type, and previous revision
  value (`managed_dns.delete_begin` / `managed_dns.delete`). When `allow_deletes` is `false`,
  planned deletions are reported as `skipped` (`reason: "deletes_not_confirmed"`).
- `unchanged`: already matches the target revision; no provider write is made.
- `skipped`: `unmanaged` or `pending` entries are never mutated.
- `conflict`: unowned records, CNAME/type collisions, or externally modified provider records are
  never overwritten or deleted (`reason: "conflict"`, `"concurrent_change"`, or
  `"provider_conflict"`).
- `failed`: transient provider failure; the durable pending intent remains in the ledger so a
  repeat apply or single-record retry can recover safely.

Every apply call records a `"deployment_dns.apply"` summary entry in the tenant audit log with
the revision, `allow_deletes` flag, and per-outcome counts (never secrets or external DNS values).

## Drift detection and deployment reconciliation

Before any automatic or bulk mutation, operators and editors (`ConfigWrite` or `ConfigDeploy`) can
inspect all opngw-owned records of a tenant against live Cloudflare state and the latest deployed
revision with a read-only drift report:

```http
GET /api/tenants/{tenant}/managed-dns-records/drift?api-version=1
```

Each owned record is classified as `in_sync`, `pending`, `out_of_date`, `orphaned`, `drifted_value`,
`drifted_marker`, `drifted_zone`, `missing_remote`, or `conflict`. External record values and
provider tokens are never returned.

An operator (`ConfigDeploy` permission) can then run full reconciliation against the latest
deployed revision:

```http
POST /api/tenants/{tenant}/managed-dns-records/reconcile?api-version=1
Content-Type: application/json

{"allow_deletes":false,"abort_on_drift":true}
```

Both fields are optional (`allow_deletes` defaults to `false`; `abort_on_drift` defaults to `true`):

- **Pre-mutation drift gate:** When `abort_on_drift` is `true` and any opngw-owned record shows
  external drift (`drifted_value`, `drifted_marker`, `drifted_zone`, `missing_remote`, or
  `conflict`), reconciliation aborts before issuing any Cloudflare write (`aborted_due_to_drift: true`).
  Setting `abort_on_drift: false` leaves drifted records untouched while still reconciling
  unaffected conflict-free records.
- **Crash-safe pending recovery:** Interrupted `pending` create, update, or delete intents are
  recovered idempotently via the `opngw-managed:<id>` marker and stored record ID without creating
  duplicates.
- **Deployment sync & multi-revision orphan cleanup:** Conflict-free creates and updates from the
  latest deployed revision run first; any active opngw-owned record no longer declared in the latest
  revision (even if intermediate revisions were skipped) is deleted only when `allow_deletes` is
  `true` and live ownership checks pass.
- **Audit trail:** Every run records a `"managed_dns.reconcile"` entry in the tenant audit log with
  the latest revision, flags, `aborted_due_to_drift`, `drift_summary`, and per-outcome `summary`.
