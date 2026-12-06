-- PostgreSQL mirror of sqlite/0110_postgres_upgrades.sql (ADR-0150).
-- Minor upgrades of managed PostgreSQL instances (ADR-0106).
--
-- The image an instance runs is pinned per workload: deployments keep it until an upgrade moves it
-- to the image `[hosting] postgres_images` names for the instance's major version. Standalone
-- databases keep their image in their workload; the pin is recorded for them as well.
CREATE TABLE postgres_pins (
    workload_id TEXT COLLATE "C" PRIMARY KEY,
    tenant_id   TEXT COLLATE "C" NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    -- Major version the image belongs to; a manifest with another version starts over.
    version     TEXT COLLATE "C" NOT NULL,
    image       TEXT COLLATE "C" NOT NULL,
    pinned_at   TEXT COLLATE "C" NOT NULL
);

-- An upgrade: scheduled → backing_up (an export of the database first) → switching (the new
-- image is rolled out) → succeeded, or rolled_back (the new image did not come up; the old one
-- runs again), failed (nothing was changed) or cancelled (before it started).
CREATE TABLE postgres_upgrades (
    id              TEXT COLLATE "C" PRIMARY KEY,
    tenant_id       TEXT COLLATE "C" NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    workload_id     TEXT COLLATE "C" NOT NULL,
    application_id  TEXT COLLATE "C" REFERENCES applications (id) ON DELETE CASCADE,
    environment     TEXT COLLATE "C",
    resource        TEXT COLLATE "C" NOT NULL,
    from_image      TEXT COLLATE "C" NOT NULL,
    to_image        TEXT COLLATE "C" NOT NULL,
    status          TEXT COLLATE "C" NOT NULL CHECK (status IN ('scheduled', 'backing_up', 'switching',
                        'succeeded', 'rolled_back', 'failed', 'cancelled')),
    scheduled_at    TEXT COLLATE "C" NOT NULL,
    -- The export taken first (ADR-0080), kept like every export.
    backup_job      TEXT COLLATE "C",
    -- Fingerprint of the container before the switch: a container with another one is the new.
    old_fingerprint TEXT COLLATE "C",
    -- The deployment that rolled the new (or, after a rollback, the old) image out
    -- (application instances).
    deployment_id   TEXT COLLATE "C",
    switched_at     TEXT COLLATE "C",
    finished_at     TEXT COLLATE "C",
    message         TEXT COLLATE "C",
    requested_by    TEXT COLLATE "C",
    created_at      TEXT COLLATE "C" NOT NULL
);
CREATE INDEX postgres_upgrades_workload ON postgres_upgrades (tenant_id, workload_id, created_at);
-- One upgrade at a time per instance.
CREATE UNIQUE INDEX postgres_upgrades_active ON postgres_upgrades (workload_id)
    WHERE status IN ('scheduled', 'backing_up', 'switching');
