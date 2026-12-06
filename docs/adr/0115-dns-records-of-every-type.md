# ADR-0115: DNS records of every type and automatic domain verification

- **Status:** accepted
- **Date:** 2026-12-05
- **Refs:** ADR-0018 (DNS providers), ADR-0043 (verified domains), ADR-0065 (managed route
  records), ADR-0108 §13 and ADR-0133 (automatic email DNS, `dns: auto`), ADR-0116 (Technitium),
  ADR-0127 (bucket custom domains), ADR-0137 (environment hosts), M15

## Context

A tenant's DNS provider (Cloudflare, Technitium) managed records through opngw in two narrow
ways: route records (`POST /tenants/{t}/dns-providers/{id}/records`, deployment DNS
declarations) – only `A`, `AAAA` and `CNAME`, only at the exact host of an API route – and the
email records of ADR-0108 §13. Three gaps followed:

- Hosts of hosted applications are not API routes, so `api.manduo.app.lab` was refused with
  "name is not the host of a tenant route" although the application serves it.
- Everything else a domain needs – `TXT` (site verification, SPF of another sender), `MX`, `SRV`,
  `CAA`, a delegated subzone (`NS`) – had to be written in the provider's own UI.
- opngw itself asks for `_opngw-verification.<host>` TXT records (user directory domains,
  organization domains, bucket custom domains) and then waited for a person to copy them into
  the provider, although the tenant had connected that very provider.

Cloudflare's DNS is the model: one records list per zone with every usual type, validated per
type, and products that need a record add it themselves when the zone is on the account.

## Decision

### 1. Record types

The records API takes `A`, `AAAA`, `CNAME`, `TXT`, `MX`, `SRV`, `CAA` and `NS` (`dns::rdata`),
each validated, with one canonical text form (zone-file presentation) that opngw stores and
compares:

| Type | Content | Checks |
|---|---|---|
| `A` / `AAAA` | `192.0.2.10` / `2001:db8::1` | address of the family, AAAA compressed |
| `CNAME` / `NS` | `target.example.com` | fully qualified host, no wildcard; NS not at a zone's apex and never a wildcard name |
| `TXT` | the text | 1–2048 characters, no quotes, backslashes or control characters |
| `MX` | `10 mail.example.com` | preference 0–65535, exchange a host |
| `SRV` | `10 5 5060 sip.example.com` | priority, weight, port 0–65535, target a host; name starts with `_service._proto` |
| `CAA` | `0 issue "letsencrypt.org"` | flags 0 or 128, tag `issue`, `issuewild` or `iodef` (a `mailto:`/`https:` URL), value ≤ 255 |

Names are lower case, without the trailing dot, may carry service labels (`_dmarc`,
`_sip._tcp`) and a leading `*` label. Deployment DNS declarations keep `A`/`AAAA`/`CNAME` at route
hosts of the revision (ADR-0065).

`TXT`, `MX`, `SRV`, `CAA` and `NS` are record sets: an opngw value may sit next to other values of
its type at the name (`managed_dns_records` is unique per provider, name, type and *content*,
migration 0128). A value is refused (`409`) when it exists unowned, when a CNAME is at the name,
when the name is delegated (`NS`) and the type is not `NS`, or when it is a second TXT policy record
of the same kind (`v=spf1`, `v=DKIM1`, `v=DMARC1`, …: two of them break the policy). `A`, `AAAA`
and `CNAME` keep the single-value rule of route records. The email code keeps its stricter check
before it writes.

Adapters: Cloudflare writes `MX` with `priority`, `SRV` and `CAA` with the structured `data`
object and reads them back from `data`; Technitium writes `preference`/`exchange`,
`priority`/`weight`/`port`/`target`, `flags`/`tag`/`value`, `nameServer`, and updates with the
`new…` fields. Both compare the canonical form, so a changed MX preference or SRV port is a
different value. Webhook providers stay DNS-01 only: their contract has no inventory, so opngw
cannot prove which record is its own.

### 2. Which names a tenant may write

A provider credential often reaches more than the tenant owns – one LAN DNS server serving
`app.lab` for every tenant, a Cloudflare token for a whole account – so the provider's reach does
not decide. A tenant writes a name only when it owns the name inside opngw (`dns::ownership`):

1. **Anchors.** The tenant's own claims: a route host or a host of one of its applications (with
   the environment hosts of ADR-0137) – the exact host plus service labels below it
   (`_acme-challenge.<host>`) – and, with their whole subtree, a *verified* user directory domain,
   a *verified* bucket custom domain, a *verified* email domain, a hosted DNS zone of the tenant
   and a *verified* domain of its organization (organization domains belong to every tenant of
   the organization).
2. **The closest claim wins.** If another tenant – in the same organization or not – holds a
   verified claim (or a route or application host) on the name that is at least as specific as
   the tenant's best anchor, the name is that claim's: an organization that verified
   `example.com` cannot overwrite `shop.example.com` another tenant routes or verified.
   Unverified claims own nothing.
3. **Verification records.** `_opngw-verification.<host>` TXT needs no anchor when its value is
   the tenant's own pending verification token for `<host>` and no foreign claim covers `<host>`:
   the record that proves ownership cannot require ownership first.
4. **The provider must serve the name.** The name must lie in one of the provider's zones
   (`422 dns_zone_not_found`); anything else is `403 dns_name_not_owned`.

The same rule applies to preview, create and update; delete and drift touch only records opngw
created (marker and stored value, as before).

### 3. Automatic verification

Verification records opngw asks for are published through the tenant's DNS provider when one
serves the zone, like `dns: auto` of the email onboarding (ADR-0133):

- **When:** when a user directory is created with an unverified domain (also by an application
  deployment), when a bucket custom domain or an organization domain is added, and on every
  `…/verify` call that does not find the record. Organization domains use a provider of the home
  tenant first, then of the organization's other tenants.
- **How:** the first record-managing provider of the tenant (oldest first) whose zones contain
  `_opngw-verification.<host>` gets the TXT record through the records path above (rule 3), stored
  in `managed_dns_records` with `purpose = verification:<claim>` (`realm:<id>`,
  `org_domain:<org>/<domain>`, `bucket_domain:<bucket>/<host>`).
- **Verified automatically:** a background pass every 30 s looks the records up in public DNS –
  the same lookup as the manual path, never the provider's API, because a provider can hold a
  zone that is not delegated to it – and verifies the claim once the record resolves, for 24
  hours after it was published (audit entries without actor, `automatic: true`). `…/verify`
  keeps working at any time.
- **Manual path:** without a provider for the zone nothing changes; a `…/verify` that published
  the record answers `422` with a note that the domain is verified automatically once it
  resolves.
- Email domains keep their own records and verification (ADR-0133).

Records of the records API (`purpose = record`) and verification records are their own
declaration: drift reports them `in_sync` and a reconcile never deletes them as orphaned.
Records created before (route records, deployment declarations) keep `purpose` empty and their
behaviour.

### 4. Application routes of an unverified user directory

A route of a hosted application whose access names a user directory that is not usable yet (its
domain is unverified) is served *closed* – access requires an API key with the scope
`opngw-route-closed` – instead of dropping the application's routing: the application's other
routes are served, and the closed route never hands its paths to a shorter, maybe public, prefix of
the same host. Conflicting routes (another tenant's host and prefix, a sign-in domain) are still
left out, now one by one. Both are logged with host and prefix.

### 5. Installation trust for lab and private installations

`[domains] trusted_suffixes` in `control.toml` (install.sh `--trusted-domains app.lab,opngw.lab`,
kept in `.env` as `TRUSTED_DOMAINS`) lists domain suffixes whose zones only the operator controls.
A user directory, organization or bucket custom domain equal to or below one of them counts as
verified without a TXT record:

- on creation (a user directory created by an application deployment included),
- on every `…/verify` call (no lookup; also the SSO domains of a directory's organizations),
- and, for domains that were pending before the suffix was configured, by a background pass at
  start and every minute.

The audit entry says `verified by installation trust (suffix <suffix>)` (`verified_by`,
`trusted_suffix`). The default is empty, so production behaves as before. Only the operator can
set it, and it must never name a suffix tenants can register names under (a public suffix): every
tenant could then claim every name below it. Email domains keep their DNS checks (DKIM, SPF,
MX); they are not a TXT token. Route hosts need no verification.

## Consequences

- A tenant manages a zone's usual records through opngw with the provider it already connected;
  the console's records view, the API and the docs describe one list per provider.
- Adding a user directory, bucket or organization domain in a zone the tenant's provider serves
  needs no DNS step: the domain is verified within a minute of the record resolving.
- The ownership rule prevents a shared provider credential from letting one tenant overwrite
  another's names; a tenant that owns nothing in opngw yet can still publish its own verification
  records.
- Migration 0128 rebuilds `managed_dns_records` (new CHECK, unique per content, `purpose`).
- DEV and TST trust their lab suffixes (`app.lab`, `opngw.lab`, `test.lab`, `dev.opngw.lab`), so
  applications with user directories work there without DNS steps; production installations
  leave the list empty.
- Webhook providers and record types beyond these eight (PTR, DS, HTTPS/SVCB, TLSA) stay out;
  they fit the same contract when needed.
