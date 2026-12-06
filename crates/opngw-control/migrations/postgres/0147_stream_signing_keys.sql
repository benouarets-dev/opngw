-- PostgreSQL mirror of sqlite/0147_stream_signing_keys.sql (ADR-0150).
-- Signing keys of Stream tokens (ADR-0131 §6): RS256 keys of a tenant. `managed` is the key the
-- token endpoint signs with when no key is given (created on first use, not listed). The private
-- key is sealed ("stream-key:<id>"); the public key is kept as JWK modulus and exponent.
CREATE TABLE stream_signing_keys (
    id             TEXT COLLATE "C" PRIMARY KEY,
    tenant_id      TEXT COLLATE "C" NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    managed        BIGINT NOT NULL DEFAULT 0,
    n              TEXT COLLATE "C" NOT NULL,
    e              TEXT COLLATE "C" NOT NULL,
    sealed_private BYTEA NOT NULL,
    created_at     TEXT COLLATE "C" NOT NULL
);
CREATE INDEX stream_signing_keys_tenant ON stream_signing_keys (tenant_id);
