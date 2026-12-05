-- Watermark profiles of Stream (ADR-0131 §4; the image is watermarks/<uid> in the Stream bucket)
-- and the tenant's webhook (one per tenant, as Cloudflare's; the secret is sealed
-- "stream-webhook:<tenant>").
CREATE TABLE stream_watermarks (
    uid             TEXT PRIMARY KEY,
    tenant_id       TEXT NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    name            TEXT NOT NULL DEFAULT '',
    size            INTEGER NOT NULL,
    width           INTEGER NOT NULL,
    height          INTEGER NOT NULL,
    opacity         REAL NOT NULL DEFAULT 1,
    padding         REAL NOT NULL DEFAULT 0.05,
    scale           REAL NOT NULL DEFAULT 0.15,
    position        TEXT NOT NULL DEFAULT 'upperRight',
    downloaded_from TEXT,
    created_at      TEXT NOT NULL
);
CREATE INDEX stream_watermarks_tenant ON stream_watermarks (tenant_id);

CREATE TABLE stream_webhooks (
    tenant_id        TEXT PRIMARY KEY REFERENCES tenants (id) ON DELETE CASCADE,
    url              TEXT NOT NULL,
    sealed_secret    BLOB NOT NULL,
    last_status      INTEGER,
    last_error       TEXT,
    last_delivery_at TEXT,
    modified_at      TEXT NOT NULL
);
