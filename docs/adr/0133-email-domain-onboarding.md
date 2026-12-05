# ADR-0133: Email domain onboarding as one flow

- **Status:** accepted
- **Date:** 2026-12-05
- **Context:** M22 item "Domain onboarding as one flow, like Cloudflare's"; ADR-0108 (sending
  domains, DNS plan, verification, automatic DNS §13), ADR-0111 (email routing and its MX check,
  `takeover_apex`), ADR-0116 (Technitium record API), ADR-0117 (Cloudflare parity, per-domain
  `enabled`), ADR-0123 (direct delivery); Cloudflare Email Service onboarding
  (`wrangler email sending enable <domain>` and the dashboard flow) as the model

## Context

Bringing a domain to the Email Service takes five calls today: add the sending domain, preview
and apply automatic DNS (or copy the records), verify, then, for receiving, `PUT` the routing
and verify its MX records separately. Each call has its own state and its own error, and a
console wizard or the CLI has to know the order. Cloudflare does it in one step: the domain is
added, the records are written to the zone (Cloudflare is the DNS) or shown, and the domain is
verified once for sending and routing.

The parts are right and stay: a domain is a zone plus an optional subdomain, the plan holds only
names opngw owns, automatic DNS creates only where nothing of a type is at the name and changes
or deletes only tracked ids, and routing never takes another provider's MX records without
`takeover_apex`. A domain often coexists with Microsoft 365/Exchange (user decision
2026-12-05): opngw sends from the apex or from its own subdomain and receives on a subdomain;
the existing apex MX, Autodiscover, SPF, DKIM and DMARC records are never touched.

## Decision

### One resource over the existing parts

- `POST /tenants/{t}/email/onboarding` with
  `{name, zone?, purpose?: sending|routing|both, dns?: auto|manual, provider_id?,
  routing_subdomain?, takeover_apex?, verify?}` (`config:write`):
  1. adds the sending domain if the tenant does not have it (DKIM key, survey of the zone),
     `201`; an existing one is kept, `200`;
  2. stores what was asked for with the domain (`email_domains.onboarding`, migration 0138:
     purpose, routing subdomain, takeover) and audits a change as `email.domain.onboarding`;
  3. with `auto`, applies the whole plan through the DNS provider (the ADR-0108 §13 apply, now
     shared): DKIM, the return path's SPF and MX, DMARC only where none applies, and, when the
     purpose includes routing, the routing MX records at the routing address;
  4. with `verify: true`, runs the verification below right away.
- `GET /tenants/{t}/email/onboarding/{domain}` returns the same resource for any sending domain,
  also one added without the flow (its purpose is derived: sending, plus routing when a routing
  row exists).
- `POST /tenants/{t}/email/onboarding/{domain}/verify` is the one verification.
- No second state: the sending domain, its tracked records and the routing row stay the source
  of truth; the resource is computed from them plus what this call did (DNS changes and errors,
  a routing that could not be turned on).

### Defaults and re-runs

- A missing field keeps what the domain has, else the default: purpose `sending`; DNS `auto`
  when `provider_id` is given or the domain already uses a provider, else `manual`; `auto`
  without a provider takes the domain's provider, else the tenant's only provider that manages
  records, else `422 dns_provider_required` naming the candidates.
- Running the same request again is safe: the domain is not added twice, records with a tracked
  id are `managed` and not created again, missing ones are retried. A re-run never turns
  anything off; narrowing the purpose is done with the existing calls (`PATCH …/domains/{d}`
  `enabled: false`, `PUT …/routing/domains/{d}` `enabled: false`).
- `manual` while automatic DNS tracks records is `409 dns_records_tracked` (roll back first),
  like removing such a domain; another provider than the tracked one is `409` as before.
- Purpose `routing` adds the domain with sending off (`enabled: false`, ADR-0117 §7); purpose
  `sending` or `both` turns sending on.

### One verification

The verification checks the sending plan (ADR-0108). Once the domain is verified and its purpose
includes routing, it turns routing on at the requested address (the domain or
`<routing_subdomain>.<domain>`) with the routing call's own checks, then checks the MX records.
Routing that cannot be turned on (`foreign_mx`, `domain_routed_elsewhere`) becomes a step that
needs the tenant, not an error of the call. A domain used for sending and routing therefore has
one DKIM key, one return path and one verification.

### Coexistence with another mail provider

When the routing address is the zone's apex and the survey found another provider's MX records,
the flow proposes no routing MX records there: the routing step is `action_required`
(`foreign_mx`) with the survey's suggested subdomain. With `routing_subdomain` the MX records go
to that name; with `takeover_apex` routing may use the apex, but automatic DNS still reports the
existing MX records as a conflict and never replaces them.

### The resource

`{domain, zone, purpose, status, steps, next, records, dns, routing_subdomain, takeover_apex,
sending, routing}`:

- `steps`: `domain`, `dns`, `verification`, `sending`, `routing`, each `done`, `pending`,
  `action_required`, `failed` or `skipped`, with a machine-readable `code`
  (`dns_records_missing`, `dns_conflict`, `dns_provider_error`, `dns_not_applied`,
  `not_checked`, `records_not_found`, `sending_disabled`, `waits_for_verification`,
  `foreign_mx`, `domain_routed_elsewhere`, `mx_not_found`, `routing_unavailable`) and a
  `detail` for people;
- `status`: `active` when every step of the purpose is done, `action_required` when a step
  needs the tenant or failed, else `pending`; `next` is the detail of the first open step;
- `records`: every record the purpose needs with the last check and `managed_id`, the list a
  wizard shows for manual entry;
- `dns`: mode, provider, the tenant's providers that manage records (id, name, kind), and the
  changes and errors of this call;
- `sending` and `routing`: the existing views (existing records kept, DMARC, settings, routing
  address and MX status).

This carries everything a console wizard needs; the console itself is a separate step.

### CLI

`opngw email domains enable <domain> [--zone] [--purpose] [--dns auto|manual] [--provider]
[--routing-subdomain] [--takeover-apex] [--verify]`, `opngw email domains verify <domain>` and
`opngw email domains status <domain>` print the steps and the records like wrangler, `--json`
the resource. `opngw email sending enable` stays as Cloudflare's sending-only command.

## Consequences

- The existing endpoints are unchanged; the add, verify, apply and routing calls now share their
  cores with the flow, so both paths keep the same checks and audits.
- Domains added before keep working: their onboarding is derived until a run stores one.
- `email_domains.onboarding` travels with tenant transfers like the other columns.
- Not in this step: the console wizard, periodic re-verification, and zone discovery from the DNS
  provider (`zone` defaults to the name; give it for a subdomain).
