# ADR-0038: Retention periods per tenant

- **Status:** accepted
- **Date:** 2026-11-24
- **Context:** PLAN §8.2 (storage limitation, deletion jobs with evidence), M8

## Context

Operational data was deleted with fixed periods while new data arrived (traffic log 14 days,
security events 14 days, usage per version 90 days). Tenants have different obligations: some must
keep security events longer, others want traffic records gone sooner. The operator must also be
able to show that data was deleted.

## Decision

- **Periods per tenant** (`tenant_retention`; defaults without a row, PLAN §8.2):

  | Data | Default | Range |
  |---|---|---|
  | Traffic log | 14 days | 1–90 |
  | Security events | 90 days | 1–365 |
  | Requests per API version | 90 days | 30–400 |

  `GET /api/v1/tenants/{tenant}/retention` (`config:read` or `audit:read`),
  `PUT …/retention` for tenant admins only (`MembersManage`): shortening a period deletes data, so
  editors and management tokens cannot change it. Changes are audited
  (`tenant.retention.update`).
- **Deletion job.** Every hour (first right after the start) the control plane deletes each
  tenant's expired records, one transaction per tenant and kind. Inserting no longer deletes.
- **Evidence.** Each deletion that removes records writes an audit record `retention.delete` with
  the kind, the cutoff and the number of records, in the same transaction – hash-chained and
  covered by the signed checkpoints (ADR-0037). The console's retention page lists them
  (`GET …/audit?action=retention.delete&newest=true`; the audit listing gained `action` and
  `newest`).
- **Not covered:** the audit log (evidence; its chain spans all tenants – removing old records
  would break verification from the start) and quota counters (deleted 62 days after their last
  update, they hold no personal data beyond credential ids).

## Consequences

- The security event default rises from 14 to 90 days, as PLAN §8.2 proposes.
- Shortened periods take effect within an hour; data is not recoverable afterwards.
- Installation-wide upper limits set by the operator, and retention of the audit log itself, are
  left for later.
