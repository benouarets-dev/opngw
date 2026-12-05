-- Durable Object classes moved between applications (ADR-0134 §2): one row per namespace an
-- environment takes over from another application's storage, copied from that application's
-- backup by the runner once (`OPNGW_OBJECTS_IMPORT`). `state` is pending, applied or failed.
CREATE TABLE object_transfers (
    id                    TEXT NOT NULL PRIMARY KEY,
    application_id        TEXT NOT NULL REFERENCES applications (id) ON DELETE CASCADE,
    environment           TEXT NOT NULL,
    unique_key            TEXT NOT NULL,
    source_application_id TEXT NOT NULL,
    backup_ms             INTEGER NOT NULL,
    state                 TEXT NOT NULL,
    error                 TEXT,
    requested_at          TEXT NOT NULL,
    finished_at           TEXT,
    UNIQUE (application_id, environment, unique_key)
);
