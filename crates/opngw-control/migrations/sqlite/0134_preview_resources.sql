-- Buckets and sign-in resources in previews (ADR-0120 addendum): branch records of kinds
-- `bucket` and `oidc`, mode `shared`, `target_id` (the preview's own bucket name, user directory
-- or client) and `cursor` (the last key a bucket copy copied). SQLite cannot widen a CHECK
-- constraint in place.
CREATE TABLE database_branches_new (
    application_id     TEXT NOT NULL REFERENCES applications (id) ON DELETE CASCADE,
    environment        TEXT NOT NULL,
    resource           TEXT NOT NULL,
    kind               TEXT NOT NULL CHECK (kind IN ('sqlite', 'postgres', 'bucket', 'oidc')),
    mode               TEXT NOT NULL CHECK (mode IN ('schema', 'copy', 'empty', 'shared')),
    source_environment TEXT NOT NULL,
    source_id          TEXT,
    status             TEXT NOT NULL
        CHECK (status IN ('pending', 'copying', 'ready', 'failed', 'removing')),
    message            TEXT,
    export_job         TEXT,
    import_job         TEXT,
    drop_job           TEXT,
    bytes              INTEGER,
    created_at         TEXT NOT NULL,
    branched_at        TEXT,
    updated_at         TEXT NOT NULL,
    target_id          TEXT,
    cursor             TEXT,
    PRIMARY KEY (application_id, environment, resource)
);
INSERT INTO database_branches_new (application_id, environment, resource, kind, mode,
    source_environment, source_id, status, message, export_job, import_job, drop_job, bytes,
    created_at, branched_at, updated_at)
    SELECT application_id, environment, resource, kind, mode, source_environment, source_id,
    status, message, export_job, import_job, drop_job, bytes, created_at, branched_at, updated_at
    FROM database_branches;
DROP TABLE database_branches;
ALTER TABLE database_branches_new RENAME TO database_branches;
CREATE INDEX database_branches_status ON database_branches (status);

-- Volumes and Durable Object directories of removed previews' workloads (ADR-0120 addendum):
-- the signed assignment carries the released ones to the runner (agent 0.1.6 and later), which
-- removes what no assigned workload uses. `released_at` is empty while a PostgreSQL instance's
-- backups still exist. Rows go when the environment is assigned workloads again, or 7 days after
-- their release.
CREATE TABLE retired_volumes (
    node_id         TEXT NOT NULL,
    kind            TEXT NOT NULL CHECK (kind IN ('volume', 'objects')),
    -- The volume's name without the runner's `opngw-` prefix, or the objects directory
    -- `<tenant>/<application>/<environment>`.
    name            TEXT NOT NULL,
    tenant_id       TEXT NOT NULL,
    application_id  TEXT NOT NULL,
    environment     TEXT NOT NULL,
    created_at      TEXT NOT NULL,
    released_at     TEXT,
    -- Durable Objects: their backups in the runners' bucket are deleted.
    backups_deleted INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (node_id, kind, name)
);
CREATE INDEX retired_volumes_environment ON retired_volumes (application_id, environment);
