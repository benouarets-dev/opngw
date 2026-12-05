-- TURN and STUN on edges (ADR-0154). The installation's TURN master (32 bytes, sealed with the
-- vault under `turn:{secret_id}`) from which every key's secret and every credential derive; the
-- edges fetch it over the sync API by `secret_id`.
CREATE TABLE realtime_settings (
    id                 INTEGER PRIMARY KEY CHECK (id = 1),
    turn_secret_id     TEXT NOT NULL,
    sealed_turn_master BLOB NOT NULL,
    created_at         TEXT NOT NULL
);

-- TURN keys of a tenant, optionally of one application; `environment` is set for the key the
-- `realtime` binding of an environment uses. The API token is stored as its SHA-256.
CREATE TABLE realtime_turn_keys (
    id             TEXT PRIMARY KEY,
    tenant_id      TEXT NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    application_id TEXT REFERENCES applications (id) ON DELETE CASCADE,
    environment    TEXT,
    name           TEXT NOT NULL,
    token_hash     BLOB NOT NULL UNIQUE,
    created_at     TEXT NOT NULL,
    updated_at     TEXT NOT NULL
);
CREATE INDEX realtime_turn_keys_tenant ON realtime_turn_keys (tenant_id, created_at);
CREATE UNIQUE INDEX realtime_turn_keys_environment
    ON realtime_turn_keys (application_id, environment) WHERE environment IS NOT NULL;

-- Credentials revoked before they expire; removed once expired.
CREATE TABLE realtime_turn_revoked (
    username   TEXT PRIMARY KEY,
    key_id     TEXT NOT NULL REFERENCES realtime_turn_keys (id) ON DELETE CASCADE,
    expires_at INTEGER NOT NULL
);

-- Realtime usage per tenant, day, kind (`turn`, and the SFU's `sfu` of ADR-0155) and subject
-- (the key or app uid): allocations or sessions, bytes in and out, track seconds.
CREATE TABLE realtime_usage (
    tenant_id   TEXT NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    day         TEXT NOT NULL,
    kind        TEXT NOT NULL,
    subject     TEXT NOT NULL,
    count       INTEGER NOT NULL DEFAULT 0,
    bytes_in    INTEGER NOT NULL DEFAULT 0,
    bytes_out   INTEGER NOT NULL DEFAULT 0,
    seconds     INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (tenant_id, day, kind, subject)
);
