-- PostgreSQL mirror of sqlite/0003_auth.sql (ADR-0150).
-- Access control (M3): route access rules, API keys, OAuth/OIDC directories, node identity keys.

-- RouteAccess as JSON; '{}' = no rule = denied (default-deny, deploy rejects it).
ALTER TABLE routes ADD COLUMN access TEXT COLLATE "C" NOT NULL DEFAULT '{}';

-- Only the SHA-256 of the secret part is stored; the full key is shown once on creation.
CREATE TABLE api_keys (
    id          TEXT COLLATE "C" PRIMARY KEY,                -- public key id, part of the key string
    tenant_id   TEXT COLLATE "C" NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    name        TEXT COLLATE "C" NOT NULL,
    sha256      TEXT COLLATE "C" NOT NULL,
    scopes      TEXT COLLATE "C" NOT NULL DEFAULT '[]',      -- JSON array
    created_at  TEXT COLLATE "C" NOT NULL,
    created_by  TEXT COLLATE "C" NOT NULL REFERENCES users (id),
    expires_at  TEXT COLLATE "C"
);
CREATE INDEX api_keys_tenant ON api_keys (tenant_id);

CREATE TABLE directories (
    id          TEXT COLLATE "C" PRIMARY KEY,
    tenant_id   TEXT COLLATE "C" NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    name        TEXT COLLATE "C" NOT NULL,
    issuer      TEXT COLLATE "C" NOT NULL,
    jwks_uri    TEXT COLLATE "C" NOT NULL,
    audiences   TEXT COLLATE "C" NOT NULL,                   -- JSON array
    algorithms  TEXT COLLATE "C" NOT NULL,                   -- JSON array
    created_at  TEXT COLLATE "C" NOT NULL,
    updated_at  TEXT COLLATE "C" NOT NULL,
    UNIQUE (tenant_id, name)
);

-- Public identity-header keys reported by the node (JSON array of {kid, x}).
ALTER TABLE nodes ADD COLUMN identity_keys TEXT COLLATE "C" NOT NULL DEFAULT '[]';
