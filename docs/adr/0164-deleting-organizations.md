# ADR-0164: Deleting organizations

- **Status:** accepted
- **Date:** 2026-12-07
- **Context:** organizations could be created (platform admins) and renamed, but not deleted, on any
  surface. Related decisions: ADR-0017 (platform and tenant surfaces), ADR-0037 (audit hash
  chain), ADR-0071 (the tenant's tables for export and import), ADR-0110 (billing), ADR-0150
  (portable control store SQL).

## Decision

1. **Who.** `DELETE /api/v1/organizations/{org}` is allowed for an owner of the organization (a
   session or the command line tool's login, not a management token) and for a platform admin on
   the platform surface. Admins, compliance and members get 403; callers who do not see the
   organization get 404. On the tenant surface the billing gate applies: an organization that is
   read-only for unpaid invoices is deleted by a platform admin.
2. **Confirmation.** The body is `{"confirm": "<slug>", "cascade": false}`. A `confirm` other than
   the organization's slug answers 400 `confirmation_mismatch`.
3. **Blockers.** These keep an organization: applications (their environments, previews and
   workloads are part of them), standalone PostgreSQL databases, SQLite databases, buckets,
   pipelines with their sinks and streams, buckets' Iceberg catalogs and storage access keys
   (ADR-0159; addendum 2026-12-07: they were missing, the cascade removed them only through the
   tenant's rows, without their audit entries), active
   provider-managed DNS records, registry repositories that still hold a tag, GitHub installations
   of the organization and verified domains. Without `cascade` any of them answers 409
   `organization_not_empty` with `diagnostics.blockers = [{kind, count}]`.
   `GET /api/v1/organizations/{org}/deletion` returns the same list with slug and name, for the
   consoles and the command line tool (same rights as deleting).
4. **Cascade.** With `cascade: true` every blocker is removed through its own delete path, so its
   side effects happen and each writes its usual audit entry:
   applications (runners stop their workloads) → standalone PostgreSQL → pipelines → sinks →
   streams → Iceberg catalogs → storage access keys → SQLite databases → buckets (storage and database nodes drop the data) → provider-managed DNS records (deleted at
   the provider) → registry: every tagged manifest of the organization's repositories (the
   registry's garbage collection frees the blobs) → GitHub installations (unbound, as with
   `force=true`) → verified domains. A failure stops the cascade with what is left still in place;
   the same request again continues.
5. **The organization itself.** One write transaction then deletes the rest of each tenant's
   configuration in the reverse order of the transfer tables (ADR-0071: some references refuse a
   parent that still has children), bumps the assignment of runners that still held workloads of
   it, deletes the organization row and appends `organization.delete`. The foreign keys take
   tenants, memberships, invitations, management tokens, the billing account and runtime state
   with it. Users stay. Afterwards runners, storage and database nodes are woken and the gateway
   configuration is republished without the tenants.
6. **Audit.** `organization.delete` records the actor, `before = {id, slug, name}` and
   `after = {cascade, counts}`. Audit rows carry the organization id without a foreign key, so they
   and the hash chain outlive the organization; platform admins read them through the
   installation-wide export.
7. **Billing.** There is no subscription at the payment provider to cancel: opngw itself charges
   invoices (Mollie recurring payments against a mandate, Stripe payments). With the billing
   account gone no further charge starts. Issued invoices stay (`billing_invoices` has no foreign
   key); usage of the running period is not invoiced; the customer record at the provider stays
   there.

No migration: every table that belongs to an organization or tenant already references it with
`ON DELETE CASCADE` or is deleted explicitly in step 5.

## Consequences

- Deleting is final; there is no tombstone or grace period. A backup restore is the way back.
- New kinds of resources with effects outside the store must join the blocker list and the cascade.
- Unpaid organizations cannot delete themselves on the tenant surface.
