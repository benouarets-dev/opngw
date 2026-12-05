-- Database change streams (ADR-0128): the state of each stream of a live deployment, and the
-- lease that lets one control plane at a time read it. The events themselves stay in the
-- database (SQLite's opngw_changes table, PostgreSQL's replication slot).
CREATE TABLE database_change_streams (
    application_id     TEXT NOT NULL REFERENCES applications (id) ON DELETE CASCADE,
    environment        TEXT NOT NULL,
    resource           TEXT NOT NULL,
    engine             TEXT NOT NULL CHECK (engine IN ('sqlite', 'postgres')),
    status             TEXT NOT NULL DEFAULT 'starting'
        CHECK (status IN ('starting', 'active', 'reset', 'error')),
    error              TEXT,
    reset_at           TEXT,
    -- The newest cursor read from the source.
    head               TEXT,
    -- Events in the source and the time of the oldest, as the last pass saw them.
    pending            INTEGER NOT NULL DEFAULT 0,
    oldest_pending_at  TEXT,
    lease_owner        TEXT,
    lease_until        TEXT,
    updated_at         TEXT NOT NULL,
    PRIMARY KEY (application_id, environment, resource)
);
