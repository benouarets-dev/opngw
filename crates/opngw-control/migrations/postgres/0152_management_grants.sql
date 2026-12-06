-- PostgreSQL mirror of sqlite/0152_management_grants.sql (ADR-0150).
-- Management access of an application (ADR-0138): one grant per application, environment and
-- `kind: management_access` resource. The approved scopes and directory, the pending request
-- (with its code and the deployment to resume), and the token issued for it (stored as its
-- SHA-256; the previous one stays valid for a short overlap after a rotation).
CREATE TABLE management_grants (
    id                   TEXT COLLATE "C" PRIMARY KEY,
    tenant_id            TEXT COLLATE "C" NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    application_id       TEXT COLLATE "C" NOT NULL REFERENCES applications (id) ON DELETE CASCADE,
    environment          TEXT COLLATE "C" NOT NULL,
    resource             TEXT COLLATE "C" NOT NULL,
    -- Approved: JSON array of scopes (empty: nothing approved), the sign-in resource and its
    -- user directory.
    scopes               TEXT COLLATE "C" NOT NULL DEFAULT '[]',
    directory            TEXT COLLATE "C",
    realm_id             TEXT COLLATE "C",
    approved_by          TEXT COLLATE "C",
    approved_at          TEXT COLLATE "C",
    -- Pending request: what the manifest asks for, its code, and the deployment input (JSON)
    -- resumed once it is approved.
    request_scopes       TEXT COLLATE "C",
    request_directory    TEXT COLLATE "C",
    request_realm_id     TEXT COLLATE "C",
    user_code            TEXT COLLATE "C" UNIQUE,
    requested_by         TEXT COLLATE "C",
    requested_at         TEXT COLLATE "C",
    resume               TEXT COLLATE "C",
    -- The last decision against a request, and the outcome of the last resumed deployment.
    denied_by            TEXT COLLATE "C",
    denied_at            TEXT COLLATE "C",
    resumed_deployment   TEXT COLLATE "C",
    resume_error         TEXT COLLATE "C",
    -- The token.
    token_hash           BYTEA UNIQUE,
    token_created_at     TEXT COLLATE "C",
    previous_token_hash  BYTEA UNIQUE,
    previous_valid_until TEXT COLLATE "C",
    last_used_at         TEXT COLLATE "C",
    created_at           TEXT COLLATE "C" NOT NULL,
    UNIQUE (application_id, environment, resource)
);
CREATE INDEX management_grants_tenant ON management_grants (tenant_id, created_at);
