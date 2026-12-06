-- PostgreSQL mirror of sqlite/0123_platform_acme_directory.sql (ADR-0150).
-- Platform ACME directory (ADR-0114): certificates from the installation's own PKI for
-- installations without a public CA, after real HTTP-01/DNS-01 validation.

CREATE TABLE platform_acme_accounts (
    id          TEXT COLLATE "C" PRIMARY KEY,
    thumbprint  TEXT COLLATE "C" NOT NULL UNIQUE,             -- RFC 7638 thumbprint of the account key
    jwk         TEXT COLLATE "C" NOT NULL,
    contact     TEXT COLLATE "C" NOT NULL DEFAULT '[]',       -- JSON array of URIs
    status      TEXT COLLATE "C" NOT NULL CHECK (status IN ('valid', 'deactivated')),
    created_at  TEXT COLLATE "C" NOT NULL
);
CREATE INDEX platform_acme_accounts_created ON platform_acme_accounts (created_at);

CREATE TABLE platform_acme_orders (
    id                  TEXT COLLATE "C" PRIMARY KEY,
    account_id          TEXT COLLATE "C" NOT NULL REFERENCES platform_acme_accounts (id) ON DELETE CASCADE,
    identifiers         TEXT COLLATE "C" NOT NULL,            -- JSON [{"type": "dns", "value": "..."}]
    status              TEXT COLLATE "C" NOT NULL
                        CHECK (status IN ('pending', 'ready', 'processing', 'valid', 'invalid')),
    expires_at          TEXT COLLATE "C" NOT NULL,
    error               TEXT COLLATE "C",                     -- JSON problem document of an invalid order
    certificate_serial  TEXT COLLATE "C",
    certificate_pem     TEXT COLLATE "C",
    created_at          TEXT COLLATE "C" NOT NULL
);
CREATE INDEX platform_acme_orders_account ON platform_acme_orders (account_id, created_at);
CREATE INDEX platform_acme_orders_serial ON platform_acme_orders (certificate_serial);

-- One authorization per identifier of an order; the challenge that was answered is recorded.
CREATE TABLE platform_acme_authorizations (
    id            TEXT COLLATE "C" PRIMARY KEY,
    order_id      TEXT COLLATE "C" NOT NULL REFERENCES platform_acme_orders (id) ON DELETE CASCADE,
    position      BIGINT NOT NULL,
    name          TEXT COLLATE "C" NOT NULL,                  -- DNS name without the wildcard prefix
    wildcard      BIGINT NOT NULL DEFAULT 0,
    token         TEXT COLLATE "C" NOT NULL,
    status        TEXT COLLATE "C" NOT NULL CHECK (status IN ('pending', 'valid', 'invalid')),
    challenge     TEXT COLLATE "C" CHECK (challenge IN ('http-01', 'dns-01')),
    processing    BIGINT NOT NULL DEFAULT 0,     -- a validation runs
    error         TEXT COLLATE "C",                           -- JSON problem document
    validated_at  TEXT COLLATE "C",
    expires_at    TEXT COLLATE "C" NOT NULL,
    UNIQUE (order_id, position)
);
