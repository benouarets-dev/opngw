-- Several control plane instances on one database (ADR-0153): the instances themselves, a change
-- counter per hub that every write bumps in its transaction, and the staged rollout's candidate
-- (ADR-0027), which moves from memory into the store.
CREATE TABLE control_instances (
    id         TEXT PRIMARY KEY,
    name       TEXT NOT NULL,
    started_at TEXT NOT NULL,
    last_seen  TEXT NOT NULL,
    version    TEXT NOT NULL,
    address    TEXT
);
CREATE INDEX control_instances_last_seen ON control_instances (last_seen);

CREATE TABLE hub_versions (
    hub     TEXT PRIMARY KEY,
    version INTEGER NOT NULL
);

CREATE TABLE rollout_candidates (
    id         INTEGER PRIMARY KEY CHECK (id = 1),
    version    INTEGER NOT NULL,
    started_at TEXT NOT NULL,
    halted     INTEGER NOT NULL DEFAULT 0 CHECK (halted IN (0, 1))
);
