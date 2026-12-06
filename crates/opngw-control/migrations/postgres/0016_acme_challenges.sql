-- PostgreSQL mirror of sqlite/0016_acme_challenges.sql (ADR-0150).
-- ACME DNS-01 and TLS-ALPN-01 (M4, ADR-0018).

-- DNS providers of a tenant for DNS-01: credentials sealed with the PKI vault, never returned.
CREATE TABLE dns_providers (
    id            TEXT COLLATE "C" PRIMARY KEY,
    tenant_id     TEXT COLLATE "C" NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    name          TEXT COLLATE "C" NOT NULL,
    kind          TEXT COLLATE "C" NOT NULL CHECK (kind IN ('cloudflare', 'webhook')),
    settings      TEXT COLLATE "C" NOT NULL,             -- JSON, not secret (e.g. webhook URL, propagation)
    sealed_secret BYTEA NOT NULL,
    created_at    TEXT COLLATE "C" NOT NULL,
    UNIQUE (tenant_id, name)
);

ALTER TABLE public_certificates ADD COLUMN challenge TEXT COLLATE "C" NOT NULL DEFAULT 'http-01'
    CHECK (challenge IN ('http-01', 'tls-alpn-01', 'dns-01'));
-- A provider in use cannot be deleted (the certificate would fail at its next renewal).
ALTER TABLE public_certificates ADD COLUMN dns_provider_id TEXT COLLATE "C"
    REFERENCES dns_providers (id) ON DELETE RESTRICT;

-- HTTP-01 challenges are answered by token, TLS-ALPN-01 challenges by host name.
ALTER TABLE acme_challenges ADD COLUMN kind TEXT COLLATE "C" NOT NULL DEFAULT 'http-01'
    CHECK (kind IN ('http-01', 'tls-alpn-01'));
ALTER TABLE acme_challenges ADD COLUMN host TEXT COLLATE "C";
