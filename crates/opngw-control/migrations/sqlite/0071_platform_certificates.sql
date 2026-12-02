-- Certificates of platform services (the consoles behind the gateway) belong to no tenant
-- (ADR-0056). SQLite cannot drop NOT NULL, so public_certificates is rebuilt; the challenges that
-- reference it are kept aside meanwhile so no running order loses them.
CREATE TABLE acme_challenges_keep AS SELECT * FROM acme_challenges;
DROP TABLE acme_challenges;

CREATE TABLE public_certificates_new (
    id              TEXT PRIMARY KEY,
    -- NULL: a platform certificate (consoles).
    tenant_id       TEXT REFERENCES tenants (id) ON DELETE CASCADE,
    hosts           TEXT NOT NULL,
    status          TEXT NOT NULL CHECK (status IN ('pending', 'valid', 'failed')),
    chain_pem       TEXT,
    sealed_key      BLOB,
    not_before      TEXT,
    not_after       TEXT,
    last_error      TEXT,
    attempted_at    TEXT,
    created_at      TEXT NOT NULL,
    updated_at      TEXT NOT NULL,
    challenge       TEXT NOT NULL DEFAULT 'http-01'
        CHECK (challenge IN ('http-01', 'tls-alpn-01', 'dns-01')),
    dns_provider_id TEXT REFERENCES dns_providers (id) ON DELETE RESTRICT
);
INSERT INTO public_certificates_new (id, tenant_id, hosts, status, chain_pem, sealed_key,
    not_before, not_after, last_error, attempted_at, created_at, updated_at, challenge,
    dns_provider_id)
SELECT id, tenant_id, hosts, status, chain_pem, sealed_key, not_before, not_after, last_error,
    attempted_at, created_at, updated_at, challenge, dns_provider_id
FROM public_certificates;
DROP TABLE public_certificates;
ALTER TABLE public_certificates_new RENAME TO public_certificates;

CREATE TABLE acme_challenges (
    token             TEXT PRIMARY KEY,
    key_authorization TEXT NOT NULL,
    certificate_id    TEXT NOT NULL REFERENCES public_certificates (id) ON DELETE CASCADE,
    created_at        TEXT NOT NULL,
    kind              TEXT NOT NULL DEFAULT 'http-01' CHECK (kind IN ('http-01', 'tls-alpn-01')),
    host              TEXT
);
INSERT INTO acme_challenges (token, key_authorization, certificate_id, created_at, kind, host)
SELECT token, key_authorization, certificate_id, created_at, kind, host FROM acme_challenges_keep;
DROP TABLE acme_challenges_keep;
