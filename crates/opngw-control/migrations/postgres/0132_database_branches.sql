-- PostgreSQL mirror of sqlite/0132_database_branches.sql (ADR-0150).
-- Database branches of preview environments (ADR-0120): one row per database resource of a
-- preview, made at its first deployment from the base environment's database at that moment.
-- `source_id` is the base's SQLite database id or PostgreSQL workload id (none: the base had no
-- database, the branch starts empty). Rows go with the preview.
CREATE TABLE database_branches (
    application_id     TEXT COLLATE "C" NOT NULL REFERENCES applications (id) ON DELETE CASCADE,
    environment        TEXT COLLATE "C" NOT NULL,
    resource           TEXT COLLATE "C" NOT NULL,
    kind               TEXT COLLATE "C" NOT NULL CHECK (kind IN ('sqlite', 'postgres')),
    mode               TEXT COLLATE "C" NOT NULL CHECK (mode IN ('schema', 'copy', 'empty')),
    source_environment TEXT COLLATE "C" NOT NULL,
    source_id          TEXT COLLATE "C",
    status             TEXT COLLATE "C" NOT NULL
        CHECK (status IN ('pending', 'copying', 'ready', 'failed', 'removing')),
    message            TEXT COLLATE "C",
    -- PostgreSQL: the export on the base, the import into the branch, the drop at removal.
    export_job         TEXT COLLATE "C",
    import_job         TEXT COLLATE "C",
    drop_job           TEXT COLLATE "C",
    -- Size of the copied dump (PostgreSQL).
    bytes              BIGINT,
    created_at         TEXT COLLATE "C" NOT NULL,
    -- The moment the branch's data shows: the start of `pg_dump`, or when the SQLite branch was
    -- first served.
    branched_at        TEXT COLLATE "C",
    updated_at         TEXT COLLATE "C" NOT NULL,
    PRIMARY KEY (application_id, environment, resource)
);
CREATE INDEX database_branches_status ON database_branches (status);

-- A job that drops a branch's database before its preview's workloads go (kind `drop`: no
-- input, no output). SQLite cannot widen a CHECK constraint in place.
-- SQLite rebuilds postgres_jobs for the new kind; here the kind check is replaced in place (the
-- indexes stay as they are).
ALTER TABLE postgres_jobs DROP CONSTRAINT postgres_jobs_kind_check;
ALTER TABLE postgres_jobs ADD CONSTRAINT postgres_jobs_kind_check
    CHECK (kind IN ('export', 'import', 'drop'));
