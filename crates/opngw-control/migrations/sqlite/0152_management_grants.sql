-- Management access of an application (ADR-0138): one grant per application, environment and
-- `kind: management_access` resource. The approved scopes and directory, the pending request
-- (with its code and the deployment to resume), and the token issued for it (stored as its
-- SHA-256; the previous one stays valid for a short overlap after a rotation).
CREATE TABLE management_grants (
    id                   TEXT PRIMARY KEY,
    tenant_id            TEXT NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    application_id       TEXT NOT NULL REFERENCES applications (id) ON DELETE CASCADE,
    environment          TEXT NOT NULL,
    resource             TEXT NOT NULL,
    -- Approved: JSON array of scopes (empty: nothing approved), the sign-in resource and its
    -- user directory.
    scopes               TEXT NOT NULL DEFAULT '[]',
    directory            TEXT,
    realm_id             TEXT,
    approved_by          TEXT,
    approved_at          TEXT,
    -- Pending request: what the manifest asks for, its code, and the deployment input (JSON)
    -- resumed once it is approved.
    request_scopes       TEXT,
    request_directory    TEXT,
    request_realm_id     TEXT,
    user_code            TEXT UNIQUE,
    requested_by         TEXT,
    requested_at         TEXT,
    resume               TEXT,
    -- The last decision against a request, and the outcome of the last resumed deployment.
    denied_by            TEXT,
    denied_at            TEXT,
    resumed_deployment   TEXT,
    resume_error         TEXT,
    -- The token.
    token_hash           BLOB UNIQUE,
    token_created_at     TEXT,
    previous_token_hash  BLOB UNIQUE,
    previous_valid_until TEXT,
    last_used_at         TEXT,
    created_at           TEXT NOT NULL,
    UNIQUE (application_id, environment, resource)
);
CREATE INDEX management_grants_tenant ON management_grants (tenant_id, created_at);
