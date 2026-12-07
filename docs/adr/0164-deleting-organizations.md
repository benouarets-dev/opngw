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

## Addendum 2026-12-07: deleting tenants and organizations from the platform console

Platform admins delete a single tenant or a whole organization from the platform console, now or
on a date. Migration 0207 adds `deletion_schedules` and the step-up columns of `mfa_challenges`.

1. **API.** All on the platform surface and only for platform admins (`PlatformManage`):
   - `GET /api/v1/platform/deletions` lists the deletions.
   - `GET /api/v1/platform/deletions/preview?tenant_id=|organization_id=` says what goes and
     which name confirms it. For the organization's last tenant it says plainly that the
     organization stays without tenants, and that deleting the organization removes it as well.
   - `POST /api/v1/platform/deletions` schedules a deletion or deletes now.
   - `DELETE /api/v1/platform/deletions/{id}` cancels.

   Members read the deletion that covers them with `GET /api/v1/tenants/{tenant}/deletion` and
   `GET /api/v1/organizations/{org}/deletion-schedule`; the consoles show it with a countdown.
   The CLI cannot reach the platform surface yet; it follows the platform-scope CLI login.
2. **Scheduled.** The date must be at least an hour ahead. A deletion covers one tenant or one
   organization, and an organization's deletion covers its tenants: a second deletion that would
   overlap is refused with 409. Owners are e-mailed when it is scheduled and 24 hours before. A
   date less than a day ahead gets only the first e-mail. An admin can cancel until the run
   starts; after that the cancel answers 409. The audit log records `tenant.delete.schedule` and
   `tenant.delete.cancel`, or `organization.delete.schedule` and `organization.delete.cancel`.
3. **Suspension** is optional and on by default. A suspended tenant (or every tenant of a
   suspended organization):
   - leaves the gateway snapshot and the S3 endpoint, through the same subquery as unpaid
     organizations (ADR-0110);
   - leaves its runners' assignments, so its workloads stop while their volumes stay;
   - answers its tenant-surface API with 423 `scheduled_for_deletion`, except reading the tenant,
     the organization and the deletion itself.

   Its data is kept. Cancelling ends the suspension.
4. **Now.** An immediate deletion needs two things: the tenant's name (or the organization's
   slug) typed, and a fresh confirmation in the opngw app. The first request answers 428
   `mfa_confirmation_required` with a step-up challenge (`purpose = deletion`), pushed to the
   admin's apps. The browser sends the request again with the challenge's id once the app has
   approved the number. An approved step-up challenge counts once, only for the same browser
   session, and only for 10 minutes. It leaves the session's own MFA state alone. An admin
   without an app gets 403 `mfa_enrollment_required`. The same applies to
   `DELETE /api/v1/organizations/{org}` on the platform surface (`mfa_challenge` in its body);
   owners on the tenant surface still confirm with the slug alone.
5. **The run.** Every control plane instance runs the scheduler every 30 seconds. It sends due
   reminders (`reminded_at` is set with an atomic `UPDATE`, so each goes out once). It claims a
   due deletion with an atomic `UPDATE … SET state = 'running', lease_owner, lease_until` that
   matches only a scheduled, due row or a running row whose 15-minute lease has run out. The run
   renews the lease between steps and stops if it loses it.

   A tenant goes through the cascade of this ADR: workloads, then data, then its rows in the
   transfer tables' order, recorded as `tenant.delete`. An organization goes through the whole
   cascade (`organization.delete` with `scheduled: true`). Every step deletes what is still
   there, so a run cut short by a crash is claimed again after its lease and finishes. The
   schedule row goes with the tenant or organization.

Deletion stays final; the date and the suspension are the grace period.
