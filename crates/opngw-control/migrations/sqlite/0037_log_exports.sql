-- Log export destinations per tenant (M8, ADR-0040): webhooks, syslog, OTLP. The secret (webhook
-- signing key or OTLP token) is sealed with the vault; cursors hold the last exported id per stream.
CREATE TABLE log_exports (
    id               TEXT PRIMARY KEY,
    tenant_id        TEXT NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    name             TEXT NOT NULL,
    kind             TEXT NOT NULL CHECK (kind IN ('webhook', 'syslog', 'otlp')),
    endpoint         TEXT NOT NULL,
    streams          TEXT NOT NULL,
    enabled          INTEGER NOT NULL CHECK (enabled IN (0, 1)),
    secret           BLOB,
    cursors          TEXT NOT NULL,
    created_at       TEXT NOT NULL,
    last_success_at  TEXT,
    last_error       TEXT
);
CREATE INDEX log_exports_tenant ON log_exports (tenant_id);
