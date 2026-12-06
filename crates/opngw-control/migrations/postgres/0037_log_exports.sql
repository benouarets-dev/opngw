-- PostgreSQL mirror of sqlite/0037_log_exports.sql (ADR-0150).
-- Log export destinations per tenant (M8, ADR-0040): webhooks, syslog, OTLP. The secret (webhook
-- signing key or OTLP token) is sealed with the vault; cursors hold the last exported id per stream.
CREATE TABLE log_exports (
    id               TEXT COLLATE "C" PRIMARY KEY,
    tenant_id        TEXT COLLATE "C" NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    name             TEXT COLLATE "C" NOT NULL,
    kind             TEXT COLLATE "C" NOT NULL CHECK (kind IN ('webhook', 'syslog', 'otlp')),
    endpoint         TEXT COLLATE "C" NOT NULL,
    streams          TEXT COLLATE "C" NOT NULL,
    enabled          BIGINT NOT NULL CHECK (enabled IN (0, 1)),
    secret           BYTEA,
    cursors          TEXT COLLATE "C" NOT NULL,
    created_at       TEXT COLLATE "C" NOT NULL,
    last_success_at  TEXT COLLATE "C",
    last_error       TEXT COLLATE "C"
);
CREATE INDEX log_exports_tenant ON log_exports (tenant_id);
