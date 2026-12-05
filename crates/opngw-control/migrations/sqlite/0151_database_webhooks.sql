-- Database webhooks (ADR-0128 §6): each webhook's cursor in its stream and its retry state, and
-- the history of its batches (the 100 newest per webhook). The webhooks themselves are in the
-- live manifest (`resources.<db>.changes.webhooks`).
CREATE TABLE database_webhooks (
    application_id    TEXT NOT NULL REFERENCES applications (id) ON DELETE CASCADE,
    environment       TEXT NOT NULL,
    resource          TEXT NOT NULL,
    webhook           TEXT NOT NULL,
    -- The last event read (delivered or skipped by the filters); null: from the start.
    cursor            TEXT,
    delivered         INTEGER NOT NULL DEFAULT 0,
    dropped           INTEGER NOT NULL DEFAULT 0,
    attempts          INTEGER NOT NULL DEFAULT 0,
    next_attempt_at   TEXT,
    last_error        TEXT,
    last_delivery_at  TEXT,
    updated_at        TEXT NOT NULL,
    PRIMARY KEY (application_id, environment, resource, webhook)
);

CREATE TABLE database_webhook_deliveries (
    id              INTEGER PRIMARY KEY,
    application_id  TEXT NOT NULL REFERENCES applications (id) ON DELETE CASCADE,
    environment     TEXT NOT NULL,
    resource        TEXT NOT NULL,
    webhook         TEXT NOT NULL,
    started_at      TEXT NOT NULL,
    duration_ms     INTEGER NOT NULL,
    events          INTEGER NOT NULL,
    status          TEXT NOT NULL CHECK (status IN ('delivered', 'failed', 'dropped')),
    first_cursor    TEXT,
    last_cursor     TEXT,
    error           TEXT
);
CREATE INDEX database_webhook_deliveries_webhook
    ON database_webhook_deliveries (application_id, environment, resource, webhook, id);
