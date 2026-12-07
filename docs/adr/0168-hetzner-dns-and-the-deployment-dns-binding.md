# ADR-0168: Hetzner DNS and the deployment DNS binding

- **Status:** accepted
- **Date:** 2026-12-07
- **Context:**
  - M15 sub-item "Add Hetzner DNS to the same record contract".
  - M18 item "Optional deployment DNS binding: choose a configured provider and zone, publish only
    the application's declared public hostnames, and report DNS sync status alongside deployment
    status".
  - Related decisions: ADR-0018 (DNS providers, DNS-01), ADR-0115 (records of every type,
    ownership), ADR-0116 (Technitium, marker in comments), ADR-0054 (application deployments) and
    ADR-0137 (host mapping per environment).
  - Hetzner moved DNS into the Hetzner Cloud API (`api.hetzner.cloud/v1`, zones and RRSets). The
    old DNS Console API (`dns.hetzner.com`) was scheduled to shut down in May 2026.

## Context

Tenants already keep DNS providers (Cloudflare, Technitium, webhooks). opngw uses them for
DNS-01, for route records, for automatic email DNS and for the DNS records declared with a
deployment of the tenant configuration. Two gaps remain:

- **No Hetzner.** Hetzner DNS is a common choice for installations on Hetzner hosts, and opngw
  cannot use it.
- **No DNS for applications.** An application deployed from `opngw.yaml` gets its route hosts on
  the gateways, but nothing publishes them in DNS: the tenant has to create every record by hand.

## Decision

### 1. Providers behind one trait

`dns::RecordProvider` describes the record contract of ADR-0115:

- find the zone of a name;
- read the records at a name;
- create a managed record, or update or delete one by its stable id;
- present and clean up DNS-01 challenges.

Cloudflare, Technitium and Hetzner implement all of it; webhooks only DNS-01. A new provider is
one module, one `Provider` variant and one dispatch arm.

### 2. Hetzner (`kind: hetzner`)

- **Credentials.** An API token of a Hetzner Console project with read and write access, sealed in
  the vault like every provider secret. It is sent only as `Authorization: Bearer` to
  `https://api.hetzner.cloud/v1`. It never appears in logs, errors, audit entries or API answers.
- **Zones.** The zone of a name is found by walking up the name: `GET /zones?name=<candidate>`.
- **Records.** Hetzner keeps records as RRSets per name and type
  (`GET /zones/{zone}/rrsets?name=&type=`). opngw changes only its own values: `POST
  …/rrsets/{name}/{type}/actions/add_records` and `…/remove_records`. A set whose other values
  belong to someone else keeps them (record sets next to foreign values, ADR-0115).
- **Ownership.** Every record value carries a comment. opngw writes its ownership marker into the
  comment of the value it creates, as it does with Technitium (ADR-0116). The stable record id is
  derived from the zone, name, type and marker, so a retry after a crash finds the value it
  created.
- **Limits.** Answers `429` and `5xx` are retried with exponential backoff (1, 2 and 4 s, honoring
  `Retry-After`) and then fail with a message that names neither the token nor the request body.
  Hetzner's asynchronous actions are polled until they finish (`GET /actions/{id}`), at most 30 s.
- **Tests** run against a local mock of the API. Tests against Hetzner itself are skipped by user
  decision.

### 3. The deployment DNS binding

- **Configuration.** An application environment may name a DNS provider of its tenant and a zone,
  in `opngw.yaml` (`environments.<env>.dns: {provider: <name>, zone: <zone>}`), or through
  `PATCH /tenants/{tenant}/applications/{app}/environments/{env}`.
  - A provider of another tenant is not found (`404`), like any foreign resource.
  - The binding is optional: without it nothing changes.
  - A binding declared in `opngw.yaml` is applied at every deployment of the environment and
    removed when the manifest drops it; while the manifest declares one, the API refuses to
    change it (`409 dns_in_manifest`). `{"dns": null}` removes a binding set through the API.
  - Pull request previews are not published: their hosts change with every pull request.
- **Target.** The operator says where application hosts point:
  - `[hosting] dns_target` (a host name; opngw writes CNAME records);
  - or `[hosting] dns_addresses` (at most one IPv4 and one IPv6 address; opngw writes A and AAAA
    records). A CNAME cannot sit at a zone's apex, so apex hosts always get A and AAAA records;
    without addresses they are a conflict.

  Without either, a binding is refused (`422`), since there is nothing to publish.
- **What is published.** Only the environment's public route hosts, after the environment's host
  mapping (ADR-0137). Each host must lie in the bound zone and be the tenant's (ADR-0115 claims);
  any other host is reported as a conflict and never written. Wildcard hosts are skipped.
- **When.**
  - After every successful deployment, the control plane compares the wanted records with the
    provider's records and the ownership table, and writes only the differences. A redeploy with
    unchanged hosts makes no write calls.
  - Hosts that left the environment, and every host of a deleted environment or binding, lose
    their records, but only records opngw owns and that still hold the value opngw wrote. The
    same holds for every environment of a deleted application.
  - The sync runs in the background after the deployment went live; it never changes the
    deployment's status.
- **Failures never fail the deployment.** Each deployment carries a DNS status:
  - `dns.state` is `synced`, `pending`, `conflict` or `error`;
  - `dns.records` lists `{name, type, action, detail}`.

  Provider errors set `error` with a detail that contains no secret. The next deployment tries
  again, as does an explicit sync: `POST
  /tenants/{tenant}/applications/{app}/deployments/{id}/dns-sync`, or `opngw deployments dns-sync
  <id>` in the CLI.
- **Shown** on the deployment in the API, the console's deployment page and `opngw deployments
  show`.
- **Audit.** Every write and delete is audited as `dns.record.write` or `dns.record.delete` with
  the provider, zone, name and type, never the token.
- **Store.**
  - `application_dns_bindings`: environment → provider, zone and source (`manifest` or `api`).
    The provider reference is `ON DELETE RESTRICT`, like managed records and DNS declarations: a
    provider an environment publishes through cannot be deleted until the binding is removed.
  - `deployment_dns_status`: one row per deployment (`ON DELETE CASCADE`).
  - The records go into the existing ownership table with the purpose
    `application:<application id>:<environment>`; pending intents of an interrupted sync are
    finished by the next one, like the managed records' reconcile does. The tenant-wide reconcile
    leaves records with a purpose alone.
  - Migrations come as a SQLite and PostgreSQL pair (0198).

## Consequences

- Installations on Hetzner can use Hetzner DNS for DNS-01, route records, email DNS and
  application hosts.
- Applications can bring their DNS with them, without giving up records the tenant made by hand:
  unowned records are never changed.
- No SDK surface: the binding is configuration, not a runtime API.
- Alternatives considered:
  - **The old `dns.hetzner.com` API.** It is shut down.
  - **Records set by the deploying CI job.** That would need provider credentials in CI, and every
    pipeline would repeat the ownership checks.
