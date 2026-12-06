-- PostgreSQL mirror of sqlite/0008_acme_server.sql (ADR-0150).
-- Internal ACME server (M4): targets obtain certificates from the tenant CA with standard clients.

-- External account binding keys (RFC 8555 §7.3.4); an ACME account needs one.
CREATE TABLE acme_eab_keys (
    id          TEXT COLLATE "C" PRIMARY KEY,                 -- EAB key id (kid)
    tenant_id   TEXT COLLATE "C" NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    name        TEXT COLLATE "C" NOT NULL,
    sealed_key  BYTEA NOT NULL,                    -- HMAC key, sealed with the vault
    created_at  TEXT COLLATE "C" NOT NULL,
    created_by  TEXT COLLATE "C" REFERENCES users (id) ON DELETE SET NULL
);

CREATE TABLE acme_server_accounts (
    id          TEXT COLLATE "C" PRIMARY KEY,
    tenant_id   TEXT COLLATE "C" NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    eab_id      TEXT COLLATE "C" NOT NULL REFERENCES acme_eab_keys (id) ON DELETE CASCADE,
    thumbprint  TEXT COLLATE "C" NOT NULL UNIQUE,             -- RFC 7638 thumbprint of the account key
    jwk         TEXT COLLATE "C" NOT NULL,
    created_at  TEXT COLLATE "C" NOT NULL
);

CREATE TABLE acme_server_orders (
    id               TEXT COLLATE "C" PRIMARY KEY,
    account_id       TEXT COLLATE "C" NOT NULL REFERENCES acme_server_accounts (id) ON DELETE CASCADE,
    identifiers      TEXT COLLATE "C" NOT NULL,               -- JSON [{"type": "dns", "value": "..."}]
    status           TEXT COLLATE "C" NOT NULL CHECK (status IN ('ready', 'valid')),
    expires_at       TEXT COLLATE "C" NOT NULL,
    certificate_pem  TEXT COLLATE "C",
    created_at       TEXT COLLATE "C" NOT NULL
);
