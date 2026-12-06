-- PostgreSQL mirror of sqlite/0149_stream_watermarks.sql (ADR-0150).
-- Watermark profiles of Stream (ADR-0131 §4; the image is watermarks/<uid> in the Stream bucket)
-- and the tenant's webhook (one per tenant, as Cloudflare's; the secret is sealed
-- "stream-webhook:<tenant>").
CREATE TABLE stream_watermarks (
    uid             TEXT COLLATE "C" PRIMARY KEY,
    tenant_id       TEXT COLLATE "C" NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    name            TEXT COLLATE "C" NOT NULL DEFAULT '',
    size            BIGINT NOT NULL,
    width           BIGINT NOT NULL,
    height          BIGINT NOT NULL,
    opacity         DOUBLE PRECISION NOT NULL DEFAULT 1,
    padding         DOUBLE PRECISION NOT NULL DEFAULT 0.05,
    scale           DOUBLE PRECISION NOT NULL DEFAULT 0.15,
    position        TEXT COLLATE "C" NOT NULL DEFAULT 'upperRight',
    downloaded_from TEXT COLLATE "C",
    created_at      TEXT COLLATE "C" NOT NULL
);
CREATE INDEX stream_watermarks_tenant ON stream_watermarks (tenant_id);

CREATE TABLE stream_webhooks (
    tenant_id        TEXT COLLATE "C" PRIMARY KEY REFERENCES tenants (id) ON DELETE CASCADE,
    url              TEXT COLLATE "C" NOT NULL,
    sealed_secret    BYTEA NOT NULL,
    last_status      BIGINT,
    last_error       TEXT COLLATE "C",
    last_delivery_at TEXT COLLATE "C",
    modified_at      TEXT COLLATE "C" NOT NULL
);
