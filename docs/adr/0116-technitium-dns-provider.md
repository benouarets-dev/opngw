# ADR-0116: Technitium DNS Server as a DNS provider

- **Status:** accepted
- **Date:** 2026-12-05
- **Refs:** ADR-0018 (DNS-01 and DNS providers), ADR-0108 §13 (automatic email DNS, `RecordApi`),
  ADR-0114 (platform ACME directory), M15 ("second portable adapter"), lab plan W3

## Context

Tenants' DNS providers (ADR-0018) serve three uses: DNS-01 challenges of public certificates,
route records of deployments (A/AAAA/CNAME, managed and reconciled by ownership markers) and
automatic email DNS (TXT/MX through the provider-neutral `RecordApi` of ADR-0108 §13). Only
Cloudflare managed records; webhooks answer DNS-01 alone. Installations on a private network – the
lab with `opngw.lab` and `app.lab`, customers' internal zones – usually run their own DNS server,
and with the platform ACME directory (ADR-0114) they can get wildcard certificates only through
DNS-01 at that server.

Technitium DNS Server is a common self-hosted authoritative and recursive server with an HTTP API:
an API token, `zones/list`, `zones/records/get|add|update|delete`, and a free-text `comments`
field on every record. Its records have no IDs: the API identifies a record by zone, name, type
and value.

## Decision

- **A third provider kind `technitium`** (`dns::Provider::Technitium`) with the base URL of the
  web service (`settings.url`, e.g. `http://10.0.0.10:5380`) and an API token, sealed with the
  vault like Cloudflare tokens (`dns-provider:<id>`), never returned or logged. It manages records
  (`dns::manages_records`) and therefore serves every use Cloudflare serves: DNS-01 (including
  wildcards and the platform ACME directory), route records and DNS declarations, and automatic
  email DNS. The email code calls only the contract; its adapter is now `autodns::ProviderRecords`
  for any provider that manages records.
- **The operator allows the URL.** The server is usually inside the LAN and tenants choose the
  URL, so a Technitium URL must start with a prefix in `[dns.technitium] allowed_urls` (normalized
  with a trailing `/`, like `[acme] dns_webhooks`): http(s), no credentials, query or fragment.
  Empty list: Technitium providers are refused. The check runs when a provider is created *and*
  every time one is used, so removing a prefix stops existing providers. Webhook prefixes and
  Technitium prefixes are separate lists.
- **Calls:** `POST {url}/api/<path>` with a form body that carries `token=` (never in the URL or
  access logs), answers `{"status": "ok" | "error" | "invalid-token"}`; errors are reported without
  the token. The zone of a name is the longest Primary or Forwarder zone of `zones/list` that
  contains it (secondary and stub zones are read-only copies). Records opngw creates get TTL 60.
- **Ownership and identity.** Every record opngw creates carries `opngw-managed:<operation id>` in
  `comments` – the marker the Cloudflare adapter writes into `comment`. Because Technitium has no
  record IDs, the adapter derives one from the marker: record ID `<TYPE>-<operation id>`, zone ID
  the zone's name. These are what `managed_dns_records` and the email domain's tracked records
  store. A create first re-reads the name: a record with its marker is reused (retry after a lost
  answer), any conflicting record (other content of the type, a CNAME or NS) refuses the create.
  An update or delete re-resolves the zone (must equal the stored one), re-reads the name, finds the
  record by its derived ID, re-checks marker, type and old value, and then addresses it by zone,
  name, type and its exact current value (MX: exchange and preference) – the API's own identity –
  so another value of the same record set is never touched. A record already gone counts as
  deleted. Unmarked records have no ID and cannot be changed through opngw.
- **DNS-01** adds the `_acme-challenge` TXT value with a fresh marker; the reference for cleanup is
  `<zone>/TXT-<operation id>`. A wildcard and its base name add two values at the same name. Cleanup
  deletes only a TXT record whose derived ID and value both match; a retried present reuses its own
  record with the same value.
- **Migration 0124** widens the `dns_providers.kind` CHECK constraint. SQLite cannot alter it, so
  the table is rebuilt; certificates, managed records and declarations reference it with `ON DELETE
  RESTRICT`, so the migration runs without sqlx's transaction (`-- no-transaction`) with foreign
  keys off inside its own transaction.
- **Tests** run against a real Technitium DNS Server: `scripts/technitium-test.sh` starts
  `technitium/dns-server` in a throwaway container bound to 127.0.0.1, creates the zones
  `tech.test` and `opngw.test`, a user with View/Modify/Delete on exactly those zones and an API
  token of that user, and runs `tests/technitium.rs` (route records, automatic email DNS on the
  contract alone, DNS-01, a wrong token) and the gateway test that issues `*.app.opngw.test` from
  the platform ACME directory with Technitium as both provider and resolver. Without the script
  these tests skip; the adapter's logic is also covered by unit tests against a fake API.

## Consequences

- The lab can issue `*.app.lab` from TST's platform ACME directory with its Technitium server, and
  customers with an internal Technitium get route records and email DNS like Cloudflare users.
- The operator decides which internal servers the control plane may call; a tenant cannot point a
  provider at another LAN address.
- A token with broad rights (an `admin` token) works but is not needed; the guide recommends a
  dedicated user with permissions on the zones opngw manages and a non-expiring API token.
- Hetzner DNS, the other M15 adapter, remains open; it fits the same contract.
