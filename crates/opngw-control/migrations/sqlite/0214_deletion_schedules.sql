-- Scheduled deletion of a tenant or an organization (ADR-0164 addendum 2026-12-07). A row exists
-- from scheduling until the deletion is done: it goes with the tenant or organization it deletes
-- (or with a cancel). `state` is `scheduled` until an instance of the control plane claims the
-- row with a lease (`running`); a run whose lease ran out (a crashed instance) is claimed again
-- and continues. With `suspend`, the tenant (or every tenant of the organization) is suspended
-- meanwhile: no routing, no workloads, no tenant API; its data is kept.
CREATE TABLE deletion_schedules (
    id              TEXT PRIMARY KEY,
    kind            TEXT NOT NULL CHECK (kind IN ('tenant', 'organization')),
    organization_id TEXT NOT NULL REFERENCES organizations (id) ON DELETE CASCADE,
    tenant_id       TEXT REFERENCES tenants (id) ON DELETE CASCADE,
    run_at          TEXT NOT NULL,
    suspend         INTEGER NOT NULL DEFAULT 1,
    state           TEXT NOT NULL DEFAULT 'scheduled' CHECK (state IN ('scheduled', 'running')),
    reminded_at     TEXT,
    lease_owner     TEXT,
    lease_until     TEXT,
    created_by      TEXT,
    created_at      TEXT NOT NULL,
    started_at      TEXT,
    CHECK ((kind = 'tenant') = (tenant_id IS NOT NULL))
);
CREATE UNIQUE INDEX deletion_schedules_tenant ON deletion_schedules (tenant_id)
    WHERE tenant_id IS NOT NULL;
CREATE UNIQUE INDEX deletion_schedules_organization ON deletion_schedules (organization_id)
    WHERE kind = 'organization';
CREATE INDEX deletion_schedules_run_at ON deletion_schedules (state, run_at);

-- A step-up confirmation in the app for one operation (here an immediate deletion) instead of a
-- sign-in: it leaves the session's state alone and is used once.
ALTER TABLE mfa_challenges ADD COLUMN purpose TEXT;
ALTER TABLE mfa_challenges ADD COLUMN used_at TEXT;
