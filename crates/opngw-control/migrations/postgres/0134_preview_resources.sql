-- PostgreSQL mirror of sqlite/0134_preview_resources.sql (ADR-0150).
-- Buckets and sign-in resources in previews (ADR-0120 addendum): branch records of kinds
-- `bucket` and `oidc`, mode `shared`, `target_id` (the preview's own bucket name, user directory
-- or client) and `cursor` (the last key a bucket copy copied). SQLite cannot widen a CHECK
-- constraint in place.
-- SQLite rebuilds database_branches; here the kind and mode checks are replaced and the columns
-- added in place.
ALTER TABLE database_branches DROP CONSTRAINT database_branches_kind_check;
ALTER TABLE database_branches ADD CONSTRAINT database_branches_kind_check
    CHECK (kind IN ('sqlite', 'postgres', 'bucket', 'oidc'));
ALTER TABLE database_branches DROP CONSTRAINT database_branches_mode_check;
ALTER TABLE database_branches ADD CONSTRAINT database_branches_mode_check
    CHECK (mode IN ('schema', 'copy', 'empty', 'shared'));
ALTER TABLE database_branches ADD COLUMN target_id TEXT COLLATE "C";
ALTER TABLE database_branches ADD COLUMN cursor TEXT COLLATE "C";

-- Volumes and Durable Object directories of removed previews' workloads (ADR-0120 addendum):
-- the signed assignment carries the released ones to the runner (agent 0.1.6 and later), which
-- removes what no assigned workload uses. `released_at` is empty while a PostgreSQL instance's
-- backups still exist. Rows go when the environment is assigned workloads again, or 7 days after
-- their release.
CREATE TABLE retired_volumes (
    node_id         TEXT COLLATE "C" NOT NULL,
    kind            TEXT COLLATE "C" NOT NULL CHECK (kind IN ('volume', 'objects')),
    -- The volume's name without the runner's `opngw-` prefix, or the objects directory
    -- `<tenant>/<application>/<environment>`.
    name            TEXT COLLATE "C" NOT NULL,
    tenant_id       TEXT COLLATE "C" NOT NULL,
    application_id  TEXT COLLATE "C" NOT NULL,
    environment     TEXT COLLATE "C" NOT NULL,
    created_at      TEXT COLLATE "C" NOT NULL,
    released_at     TEXT COLLATE "C",
    -- Durable Objects: their backups in the runners' bucket are deleted.
    backups_deleted BIGINT NOT NULL DEFAULT 0,
    PRIMARY KEY (node_id, kind, name)
);
CREATE INDEX retired_volumes_environment ON retired_volumes (application_id, environment);
