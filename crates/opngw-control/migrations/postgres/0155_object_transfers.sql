-- PostgreSQL mirror of sqlite/0155_object_transfers.sql (ADR-0150).
-- Durable Object classes moved between applications (ADR-0134 §2): one row per namespace an
-- environment takes over from another application's storage, copied from that application's
-- backup by the runner once (`OPNGW_OBJECTS_IMPORT`). `state` is pending, applied or failed.
CREATE TABLE object_transfers (
    id                    TEXT COLLATE "C" NOT NULL PRIMARY KEY,
    application_id        TEXT COLLATE "C" NOT NULL REFERENCES applications (id) ON DELETE CASCADE,
    environment           TEXT COLLATE "C" NOT NULL,
    unique_key            TEXT COLLATE "C" NOT NULL,
    source_application_id TEXT COLLATE "C" NOT NULL,
    backup_ms             BIGINT NOT NULL,
    state                 TEXT COLLATE "C" NOT NULL,
    error                 TEXT COLLATE "C",
    requested_at          TEXT COLLATE "C" NOT NULL,
    finished_at           TEXT COLLATE "C",
    UNIQUE (application_id, environment, unique_key)
);
