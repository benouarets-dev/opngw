-- Internal ACME server (M4): targets obtain certificates from the tenant CA with standard clients.

-- External account binding keys (RFC 8555 §7.3.4); an ACME account needs one.
CREATE TABLE acme_eab_keys (
    id          TEXT PRIMARY KEY,                 -- EAB key id (kid)
    tenant_id   TEXT NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    name        TEXT NOT NULL,
    sealed_key  BLOB NOT NULL,                    -- HMAC key, sealed with the vault
    created_at  TEXT NOT NULL,
    created_by  TEXT REFERENCES users (id) ON DELETE SET NULL
);

CREATE TABLE acme_server_accounts (
    id          TEXT PRIMARY KEY,
    tenant_id   TEXT NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    eab_id      TEXT NOT NULL REFERENCES acme_eab_keys (id) ON DELETE CASCADE,
    thumbprint  TEXT NOT NULL UNIQUE,             -- RFC 7638 thumbprint of the account key
    jwk         TEXT NOT NULL,
    created_at  TEXT NOT NULL
);

CREATE TABLE acme_server_orders (
    id               TEXT PRIMARY KEY,
    account_id       TEXT NOT NULL REFERENCES acme_server_accounts (id) ON DELETE CASCADE,
    identifiers      TEXT NOT NULL,               -- JSON [{"type": "dns", "value": "..."}]
    status           TEXT NOT NULL CHECK (status IN ('ready', 'valid')),
    expires_at       TEXT NOT NULL,
    certificate_pem  TEXT,
    created_at       TEXT NOT NULL
);
