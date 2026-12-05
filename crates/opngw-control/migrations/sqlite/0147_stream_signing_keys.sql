-- Signing keys of Stream tokens (ADR-0131 §6): RS256 keys of a tenant. `managed` is the key the
-- token endpoint signs with when no key is given (created on first use, not listed). The private
-- key is sealed ("stream-key:<id>"); the public key is kept as JWK modulus and exponent.
CREATE TABLE stream_signing_keys (
    id             TEXT PRIMARY KEY,
    tenant_id      TEXT NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    managed        INTEGER NOT NULL DEFAULT 0,
    n              TEXT NOT NULL,
    e              TEXT NOT NULL,
    sealed_private BLOB NOT NULL,
    created_at     TEXT NOT NULL
);
CREATE INDEX stream_signing_keys_tenant ON stream_signing_keys (tenant_id);
