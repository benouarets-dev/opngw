# ADR-0110: Usage and billing

- **Status:** accepted
- **Date:** 2026-12-04
- **Context:** M21 "Usage & billing" (requested 2026-11-23); M13 usage metering (requests per
  tenant, API and caller, `version_usage`, CSV/JSON export); ADR-0042 (data regions), ADR-0061
  and ADR-0108 (secrets sealed with the vault per record), ADR-0059 (signed webhooks through the
  tenant console), ADR-0017 (two surfaces: platform and tenant console), ADR-0071 (tenant export)

## Context

An operator who runs opngw for others wants to sell plans: a monthly price with included
requests and bandwidth, a price for usage beyond it, and payment through a provider they already
have (Mollie in the EU, Stripe elsewhere). Tenants want to see what they use, what their plan
includes, their invoices, and to manage their payment method without handing card data to the
operator's installation. Installations that do not sell anything (the common self-hosted case)
want the usage view only.

What exists: gateways count requests per API, version, caller and UTC day (M13) and report them
with every usage report (`Sync/Usage`, every few seconds); the control plane keeps them in
`version_usage`. Requests to routes without an API and bytes are not counted anywhere. There are
no plans, prices, invoices or payment states.

## Decision

### 1. Metering: requests and bytes per tenant and day

Every request the gateway routes to a tenant is counted in a second meter next to the per-version
one: **(tenant, UTC day) → requests, bytes in, bytes out**. Bytes in are the request's
`Content-Length` (bodies without one count 0: chunked uploads are rare at the gateway and
counting them would mean wrapping every request body); bytes out are the response body bytes
actually sent, counted by a thin wrapper around the response body that adds its total when the
body ends or the connection drops (streams and WebSockets are counted up to that point).
Headers are not counted.

The meter is bounded (10 000 keys between two reports; one key per tenant and day, so it never
fills in practice) and rides on the existing usage report as `UsageReport.tenants`
(`TenantUsage {tenant, day, requests, bytes_in, bytes_out}`, field 3); a failed report puts the
counts back like the version counts. Older gateways send nothing there; older control planes
ignore it.

The control plane adds them to **`tenant_usage (tenant_id, day)`** (migration 0113), skipping
unknown tenants. Rows older than 400 days are removed by the billing job. Like `version_usage`
the counters are not part of the tenant export.

**Aggregation per billing period:** billing periods are **calendar months in UTC**
(`2026-12`). A period's usage of a tenant is the sum of its days; an organization's is the sum
over its tenants. `GET /tenants/{tenant}/billing` returns the current period for the tenant and
its organization with the daily series; `GET /tenants/{tenant}/billing/usage?months=1..24`
returns the totals per period.

Bandwidth in plans means **bytes out** (what leaves the gateways toward clients); bytes in are
shown, not billed.

### 2. The installation-wide switch

`GET|PUT /platform/billing` (platform admins): `enabled`, `currency` (ISO 4217, default `EUR`),
`due_days` (default 7), `grace_days` (default 14) and `read_only_days` (default 14).
**Billing is off by default.** While it is off, tenants see their usage only (no plan, no
invoices, no payment pages), no invoices are created and no dunning applies, whatever plans and
assignments exist. Plans and assignments can be prepared before switching it on.

### 3. Plans and assignment per organization

`/platform/billing/plans` (list, create, update, delete): a name, a description, a **monthly
price** in minor units (cents) and quotas:

| Quota | Kind | Beyond the quota |
|---|---|---|
| `included_requests` | per period | `request_overage_cents_per_million` (rounded up per invoice) |
| `included_bandwidth_bytes` | per period (bytes out) | `bandwidth_overage_cents_per_gb` (10^9 bytes, rounded up) |
| `max_routes` | count | creating a route beyond it is refused (`402 plan_limit`) |
| `max_nodes` | count | reported only (nodes running the organization's workloads; placement is the scheduler's) |

`null` means unlimited (for routes and nodes) or nothing included (for requests and bandwidth:
everything is overage). Storage and hosting quotas follow with their meters. One plan may be the
**default** for organizations without an assignment. A plan in use cannot be deleted; it can be
**archived** (no new assignments, existing ones keep it).

`PUT /platform/billing/accounts/{org} {"plan_id"}` assigns a plan to an organization;
`GET /platform/billing/accounts` lists organizations with plan, state and current usage
(paged). The plan applies to the whole organization: its quotas count over all its tenants.

### 4. Payment providers behind one trait

One provider per installation: **Stripe** or **Mollie**, behind `billing::PaymentProvider`:

```rust
trait PaymentProvider {
    async fn create_customer(&self, customer: &CustomerInput) -> Result<String>;
    async fn checkout(&self, request: &CheckoutRequest) -> Result<String>;      // hosted URL
    async fn portal(&self, request: &CheckoutRequest) -> Result<String>;        // hosted URL
    async fn collect(&self, invoice: &Invoice, customer: &str, mandate: bool, urls: &Urls)
        -> Result<Collection>;                                                  // reference, hosted URL
    async fn webhook(&self, headers: &HeaderMap, body: &[u8], now: i64)
        -> Result<Vec<ProviderEvent>, WebhookError>;
}
```

`PUT /platform/billing/provider {"provider", "api_key", "webhook_secret"}` stores the
credentials **sealed with the vault** (context `billing:provider`, needs `[pki]`); they are never
returned, the view only says which provider, whether it is a test key and whether a webhook
secret is set. `DELETE` removes them.

**No card data touches opngw.** Tenants add or change their payment method only on the
provider's hosted pages:

| | Stripe | Mollie |
|---|---|---|
| Customer | `POST /v1/customers` (once per organization) | `POST /v2/customers` |
| Payment method (`checkout`) | Checkout Session in `setup` mode; on completion the setup intent's payment method becomes the customer's default for invoices | a `first` payment of 0.01 in the plan currency that creates a mandate |
| Manage (`portal`) | Billing customer portal session | no portal: a new `first` payment (replaces the mandate) |
| Collect an invoice | invoice items + invoice (`charge_automatically`), finalized; `hosted_invoice_url` | `recurring` payment with the mandate, else a `oneoff` payment whose checkout link is the pay page |
| Retries | `Idempotency-Key: opngw-<invoice>-<step>` | `Idempotency-Key` |

**Webhooks** go to `POST /api/billing/webhook/{token}` on the tenant console (passed unchanged to
`/api/v1/billing/webhook/{token}` like GitHub's, ADR-0059); the random token (shown with the URL
in the platform console) keeps the endpoint unguessable.

- **Stripe:** `Stripe-Signature: t=…,v1=…` is checked: HMAC-SHA256 of `"{t}.{body}"` with the
  endpoint's signing secret, constant-time, any of several `v1`, and `t` within 5 minutes of now.
  Without a webhook secret Stripe webhooks are refused. Handled: `checkout.session.completed`
  (setup), `invoice.paid`, `invoice.payment_failed`; others are acknowledged and ignored.
- **Mollie:** payment webhooks carry only `id=tr_…` and are not signed by Mollie; the event is
  therefore never trusted: opngw **reads the payment back over the authenticated API** and acts
  on that. When a webhook secret is configured (Mollie's signed next-generation webhooks),
  `X-Mollie-Signature` (HMAC-SHA256 of the body, hex, optionally `sha256=`) is required too.
- Events are processed once: `(provider, event id)` lands in `billing_webhook_events`; a replay
  is acknowledged without effect.

### 5. Invoices, payment status and dunning

**Invoices** (`billing_invoices`, migration 0115) are made by opngw, not by the provider: on the
first run of the billing job after a period ends, every organization with a plan gets an invoice
for it — the plan price and one line per overage — unless the total is 0. Lines, plan name and
currency are copied in, so later plan changes do not alter issued invoices. Numbers are
`INV-<YYYYMM>-<n>` per installation. Invoices are kept when an organization is deleted.

The job then **collects** open invoices that have no provider reference: with a provider and a
customer it calls `collect`; without them the invoice stays open and the tenant console asks for
a payment method. Provider failures are logged and retried on the next run (every 5 minutes).

**Status** comes from the provider: `open` → `paid` (webhook) or `failed` (webhook; the provider
retries on its own). Platform admins can mark an invoice `paid` (bank transfer) or `void`
(`PUT /platform/billing/invoices/{id}`).

**Dunning** is a pure function of the oldest unpaid (`open` or `failed`) invoice: it is overdue
from the earlier of its due date (`issued + due_days`) and its first failure.

| Overdue for | State | Effect |
|---|---|---|
| — | `active` | none |
| < `grace_days` | `grace` | banner in the consoles |
| < `grace_days + read_only_days` | `read_only` | the tenant API refuses changes |
| beyond | `suspended` | read-only, and the gateways stop serving the organization's tenants |

The state is stored on the account (`billing_accounts.state`, `state_since`) and recomputed by
the job and right after each webhook, so a payment lifts it at once. **Nothing is deleted in any
state**: configuration, deployments, data and keys stay; `suspended` only leaves the
organization's tenant and application routing out of the snapshot the gateways receive (they
answer as for an unknown host), and lifting it republishes the snapshot with everything back.
State changes are audited (`billing.state`).

**Enforcement hooks** where the control plane already gates writes: a middleware on the tenant
surface answers `402 billing_read_only` to every non-GET request under `/tenants/{id}/…` and
`/organizations/{id}/…` while the organization is `read_only` or `suspended` (billing paths
excepted, so the tenant can pay), and `402 plan_limit` to `POST /tenants/{id}/routes` when the
plan's `max_routes` is reached. The platform surface is never gated.

### 6. Tenant and organization endpoints

- `GET /tenants/{tenant}/billing` (anyone who reads the tenant): `enabled`, the period, the
  tenant's and the organization's usage, the daily series and — with billing on — plan, quotas
  (used, included, unit), state and whether a payment method is ready.
- `GET /tenants/{tenant}/billing/usage?months=` totals per period.
- `GET /organizations/{org}/billing/invoices?offset=&limit=` (organization readers, including
  the compliance role), newest first.
- `POST /organizations/{org}/billing/checkout` and `…/portal` (organization owners and admins):
  `{"url"}` of the provider's hosted page; `return_url` comes from the tenant console origin.

### 7. Audit

`billing.settings`, `billing.provider.set|remove`, `billing.plan.create|update|delete`,
`billing.account.plan`, `billing.invoice.create|paid|failed|void`, `billing.state`,
`billing.checkout`, `billing.portal`. Credentials and webhook bodies are never written to the
audit log.

## Alternatives

| Option | Pros | Cons |
|---|---|---|
| Stripe Billing subscriptions with metered prices | Proration, tax, dunning emails by Stripe | Mollie has nothing comparable; plans would live in two places; opngw could not show quotas without mirroring them |
| Invoices made by the provider only | One source | Mollie has no invoices; usage lines need opngw's meters anyway |
| Bytes from the traffic log | No new meter | The traffic log is sampled per region and pruned after days; pinned tenants keep it in their region |
| Count request bodies exactly | Exact ingress | Wraps every request body on the hot path for a number nobody bills |
| Delete or stop deployments when suspended | Frees resources | Violates "never drop configuration"; resuming would need redeploys |
| One provider per organization | Flexibility | Operators sell with one merchant account; credentials per org multiply the secrets |

## Consequences

- An operator switches billing on, defines plans, assigns them, connects Mollie or Stripe, and
  invoices follow each month from the gateways' meters; tenants pay on the provider's pages.
- Verification with real test accounts of both providers is still open (sandbox checkout,
  portal, mandate amount, webhook delivery); the tests use recorded payloads and a fake API.
- Later: taxes and invoice PDFs (the provider's hosted invoice covers Stripe), proration on plan
  changes, storage and hosting quotas, credit notes, dunning emails, per-tenant breakdown on
  invoices.
