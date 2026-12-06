-- PostgreSQL mirror of sqlite/0007_acme.sql (ADR-0150).
-- ACME client (M4): public listener certificates ordered by the control plane.

CREATE TABLE acme_account (
    directory            TEXT COLLATE "C" PRIMARY KEY,
    sealed_credentials   BYTEA NOT NULL,      -- instant-acme AccountCredentials JSON, sealed
    created_at           TEXT COLLATE "C" NOT NULL
);

CREATE TABLE public_certificates (
    id          TEXT COLLATE "C" PRIMARY KEY,
    tenant_id   TEXT COLLATE "C" NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    hosts       TEXT COLLATE "C" NOT NULL,               -- JSON array of DNS names
    status      TEXT COLLATE "C" NOT NULL CHECK (status IN ('pending', 'valid', 'failed')),
    chain_pem   TEXT COLLATE "C",
    sealed_key  BYTEA,
    not_before  TEXT COLLATE "C",
    not_after   TEXT COLLATE "C",
    last_error  TEXT COLLATE "C",
    attempted_at TEXT COLLATE "C",
    created_at  TEXT COLLATE "C" NOT NULL,
    updated_at  TEXT COLLATE "C" NOT NULL
);

-- HTTP-01 challenges of running orders; distributed to all gateways in the snapshot.
CREATE TABLE acme_challenges (
    token             TEXT COLLATE "C" PRIMARY KEY,
    key_authorization TEXT COLLATE "C" NOT NULL,
    certificate_id    TEXT COLLATE "C" NOT NULL REFERENCES public_certificates (id) ON DELETE CASCADE,
    created_at        TEXT COLLATE "C" NOT NULL
);
