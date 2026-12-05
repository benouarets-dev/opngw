-- Platform ACME directory (ADR-0114): certificates from the installation's own PKI for
-- installations without a public CA, after real HTTP-01/DNS-01 validation.

CREATE TABLE platform_acme_accounts (
    id          TEXT PRIMARY KEY,
    thumbprint  TEXT NOT NULL UNIQUE,             -- RFC 7638 thumbprint of the account key
    jwk         TEXT NOT NULL,
    contact     TEXT NOT NULL DEFAULT '[]',       -- JSON array of URIs
    status      TEXT NOT NULL CHECK (status IN ('valid', 'deactivated')),
    created_at  TEXT NOT NULL
);
CREATE INDEX platform_acme_accounts_created ON platform_acme_accounts (created_at);

CREATE TABLE platform_acme_orders (
    id                  TEXT PRIMARY KEY,
    account_id          TEXT NOT NULL REFERENCES platform_acme_accounts (id) ON DELETE CASCADE,
    identifiers         TEXT NOT NULL,            -- JSON [{"type": "dns", "value": "..."}]
    status              TEXT NOT NULL
                        CHECK (status IN ('pending', 'ready', 'processing', 'valid', 'invalid')),
    expires_at          TEXT NOT NULL,
    error               TEXT,                     -- JSON problem document of an invalid order
    certificate_serial  TEXT,
    certificate_pem     TEXT,
    created_at          TEXT NOT NULL
);
CREATE INDEX platform_acme_orders_account ON platform_acme_orders (account_id, created_at);
CREATE INDEX platform_acme_orders_serial ON platform_acme_orders (certificate_serial);

-- One authorization per identifier of an order; the challenge that was answered is recorded.
CREATE TABLE platform_acme_authorizations (
    id            TEXT PRIMARY KEY,
    order_id      TEXT NOT NULL REFERENCES platform_acme_orders (id) ON DELETE CASCADE,
    position      INTEGER NOT NULL,
    name          TEXT NOT NULL,                  -- DNS name without the wildcard prefix
    wildcard      INTEGER NOT NULL DEFAULT 0,
    token         TEXT NOT NULL,
    status        TEXT NOT NULL CHECK (status IN ('pending', 'valid', 'invalid')),
    challenge     TEXT CHECK (challenge IN ('http-01', 'dns-01')),
    processing    INTEGER NOT NULL DEFAULT 0,     -- a validation runs
    error         TEXT,                           -- JSON problem document
    validated_at  TEXT,
    expires_at    TEXT NOT NULL,
    UNIQUE (order_id, position)
);
