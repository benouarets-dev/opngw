-- Leases of the control plane instances (ADR-0151): the holder of 'jobs' runs the background jobs.
CREATE TABLE control_leases (
    name        TEXT PRIMARY KEY,
    holder      TEXT NOT NULL,
    holder_name TEXT NOT NULL,
    generation  INTEGER NOT NULL,
    acquired_at TEXT NOT NULL,
    expires_at  TEXT NOT NULL
);
