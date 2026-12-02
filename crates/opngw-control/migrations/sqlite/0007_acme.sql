-- ACME client (M4): public listener certificates ordered by the control plane.

CREATE TABLE acme_account (
    directory            TEXT PRIMARY KEY,
    sealed_credentials   BLOB NOT NULL,      -- instant-acme AccountCredentials JSON, sealed
    created_at           TEXT NOT NULL
);

CREATE TABLE public_certificates (
    id          TEXT PRIMARY KEY,
    tenant_id   TEXT NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    hosts       TEXT NOT NULL,               -- JSON array of DNS names
    status      TEXT NOT NULL CHECK (status IN ('pending', 'valid', 'failed')),
    chain_pem   TEXT,
    sealed_key  BLOB,
    not_before  TEXT,
    not_after   TEXT,
    last_error  TEXT,
    attempted_at TEXT,
    created_at  TEXT NOT NULL,
    updated_at  TEXT NOT NULL
);

-- HTTP-01 challenges of running orders; distributed to all gateways in the snapshot.
CREATE TABLE acme_challenges (
    token             TEXT PRIMARY KEY,
    key_authorization TEXT NOT NULL,
    certificate_id    TEXT NOT NULL REFERENCES public_certificates (id) ON DELETE CASCADE,
    created_at        TEXT NOT NULL
);
