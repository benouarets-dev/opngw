-- PostgreSQL mirror of sqlite/0032_management_tokens.sql (ADR-0150).
-- Management API tokens (ADR-0034): personal, limited to one tenant and to scopes, with expiry.
-- Only the SHA-256 of the token is stored.
CREATE TABLE management_tokens (
    id           TEXT COLLATE "C" PRIMARY KEY,
    token_hash   BYTEA NOT NULL UNIQUE,
    user_id      TEXT COLLATE "C" NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    tenant_id    TEXT COLLATE "C" NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    name         TEXT COLLATE "C" NOT NULL,
    scopes       TEXT COLLATE "C" NOT NULL,
    created_at   TEXT COLLATE "C" NOT NULL,
    expires_at   TEXT COLLATE "C" NOT NULL,
    last_used_at TEXT COLLATE "C"
);
CREATE INDEX management_tokens_user ON management_tokens (user_id);
