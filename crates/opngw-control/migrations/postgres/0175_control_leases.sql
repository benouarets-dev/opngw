-- PostgreSQL mirror of sqlite/0175_control_leases.sql (ADR-0150).
-- Leases of the control plane instances (ADR-0151): the holder of 'jobs' runs the background jobs.
CREATE TABLE control_leases (
    name        TEXT COLLATE "C" PRIMARY KEY,
    holder      TEXT COLLATE "C" NOT NULL,
    holder_name TEXT COLLATE "C" NOT NULL,
    generation  BIGINT NOT NULL,
    acquired_at TEXT COLLATE "C" NOT NULL,
    expires_at  TEXT COLLATE "C" NOT NULL
);
