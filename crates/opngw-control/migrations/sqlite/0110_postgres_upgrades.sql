-- Minor upgrades of managed PostgreSQL instances (ADR-0106).
--
-- The image an instance runs is pinned per workload: deployments keep it until an upgrade moves it
-- to the image `[hosting] postgres_images` names for the instance's major version. Standalone
-- databases keep their image in their workload; the pin is recorded for them as well.
CREATE TABLE postgres_pins (
    workload_id TEXT PRIMARY KEY,
    tenant_id   TEXT NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    -- Major version the image belongs to; a manifest with another version starts over.
    version     TEXT NOT NULL,
    image       TEXT NOT NULL,
    pinned_at   TEXT NOT NULL
);

-- An upgrade: scheduled → backing_up (an export of the database first) → switching (the new
-- image is rolled out) → succeeded, or rolled_back (the new image did not come up; the old one
-- runs again), failed (nothing was changed) or cancelled (before it started).
CREATE TABLE postgres_upgrades (
    id              TEXT PRIMARY KEY,
    tenant_id       TEXT NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    workload_id     TEXT NOT NULL,
    application_id  TEXT REFERENCES applications (id) ON DELETE CASCADE,
    environment     TEXT,
    resource        TEXT NOT NULL,
    from_image      TEXT NOT NULL,
    to_image        TEXT NOT NULL,
    status          TEXT NOT NULL CHECK (status IN ('scheduled', 'backing_up', 'switching',
                        'succeeded', 'rolled_back', 'failed', 'cancelled')),
    scheduled_at    TEXT NOT NULL,
    -- The export taken first (ADR-0080), kept like every export.
    backup_job      TEXT,
    -- Fingerprint of the container before the switch: a container with another one is the new.
    old_fingerprint TEXT,
    -- The deployment that rolled the new (or, after a rollback, the old) image out
    -- (application instances).
    deployment_id   TEXT,
    switched_at     TEXT,
    finished_at     TEXT,
    message         TEXT,
    requested_by    TEXT,
    created_at      TEXT NOT NULL
);
CREATE INDEX postgres_upgrades_workload ON postgres_upgrades (tenant_id, workload_id, created_at);
-- One upgrade at a time per instance.
CREATE UNIQUE INDEX postgres_upgrades_active ON postgres_upgrades (workload_id)
    WHERE status IN ('scheduled', 'backing_up', 'switching');
