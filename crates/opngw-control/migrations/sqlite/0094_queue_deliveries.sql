-- Batches delivered to queue consumers (ADR-0090): the 100 newest per queue, for the console's
-- queue view and the API. The messages themselves live in the environment's queue database on a
-- database node.
CREATE TABLE queue_deliveries (
    id             INTEGER PRIMARY KEY,
    application_id TEXT NOT NULL REFERENCES applications (id) ON DELETE CASCADE,
    environment    TEXT NOT NULL,
    queue          TEXT NOT NULL,
    component      TEXT NOT NULL,
    started_at     TEXT NOT NULL,
    duration_ms    INTEGER NOT NULL,
    messages       INTEGER NOT NULL,
    acked          INTEGER NOT NULL,
    retried        INTEGER NOT NULL,
    dead_lettered  INTEGER NOT NULL,
    http_status    INTEGER,
    error          TEXT
);
CREATE INDEX queue_deliveries_queue ON queue_deliveries (application_id, environment, queue, id);
