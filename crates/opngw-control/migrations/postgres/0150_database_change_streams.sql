-- PostgreSQL mirror of sqlite/0150_database_change_streams.sql (ADR-0150).
-- Database change streams (ADR-0128): the state of each stream of a live deployment, and the
-- lease that lets one control plane at a time read it. The events themselves stay in the
-- database (SQLite's opngw_changes table, PostgreSQL's replication slot).
CREATE TABLE database_change_streams (
    application_id     TEXT COLLATE "C" NOT NULL REFERENCES applications (id) ON DELETE CASCADE,
    environment        TEXT COLLATE "C" NOT NULL,
    resource           TEXT COLLATE "C" NOT NULL,
    engine             TEXT COLLATE "C" NOT NULL CHECK (engine IN ('sqlite', 'postgres')),
    status             TEXT COLLATE "C" NOT NULL DEFAULT 'starting'
        CHECK (status IN ('starting', 'active', 'reset', 'error')),
    error              TEXT COLLATE "C",
    reset_at           TEXT COLLATE "C",
    -- The newest cursor read from the source.
    head               TEXT COLLATE "C",
    -- Events in the source and the time of the oldest, as the last pass saw them.
    pending            BIGINT NOT NULL DEFAULT 0,
    oldest_pending_at  TEXT COLLATE "C",
    lease_owner        TEXT COLLATE "C",
    lease_until        TEXT COLLATE "C",
    updated_at         TEXT COLLATE "C" NOT NULL,
    PRIMARY KEY (application_id, environment, resource)
);
