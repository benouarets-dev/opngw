-- opngw control plane schema v1 (SQLite). PostgreSQL gets its own migrations in M6 (ADR-0003).
-- Portable subset only: UUIDv7 ids as TEXT, UTC timestamps as RFC 3339 TEXT, JSON as TEXT.

CREATE TABLE organizations (
    id          TEXT PRIMARY KEY,
    name        TEXT NOT NULL,
    slug        TEXT NOT NULL UNIQUE,
    created_at  TEXT NOT NULL
);

CREATE TABLE tenants (
    id              TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL REFERENCES organizations (id) ON DELETE CASCADE,
    name            TEXT NOT NULL,
    slug            TEXT NOT NULL,
    created_at      TEXT NOT NULL,
    UNIQUE (organization_id, slug)
);

CREATE TABLE users (
    id            TEXT PRIMARY KEY,
    email         TEXT NOT NULL UNIQUE,
    display_name  TEXT NOT NULL,
    super_admin   INTEGER NOT NULL DEFAULT 0 CHECK (super_admin IN (0, 1)),
    created_at    TEXT NOT NULL,
    disabled_at   TEXT
);

CREATE TABLE org_memberships (
    organization_id TEXT NOT NULL REFERENCES organizations (id) ON DELETE CASCADE,
    user_id         TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    role            TEXT NOT NULL CHECK (role IN ('owner', 'admin', 'compliance', 'member')),
    created_at      TEXT NOT NULL,
    PRIMARY KEY (organization_id, user_id)
);

CREATE TABLE tenant_memberships (
    tenant_id   TEXT NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    user_id     TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    role        TEXT NOT NULL CHECK (role IN ('admin', 'editor', 'operator', 'viewer', 'auditor')),
    created_at  TEXT NOT NULL,
    PRIMARY KEY (tenant_id, user_id)
);

CREATE TABLE passkeys (
    id            TEXT PRIMARY KEY,
    user_id       TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    name          TEXT NOT NULL,
    credential_id TEXT NOT NULL UNIQUE,   -- base64url; a credential never belongs to two accounts
    credential    TEXT NOT NULL,          -- webauthn-rs Passkey as JSON (public key material only)
    created_at    TEXT NOT NULL,
    last_used_at  TEXT
);
CREATE INDEX passkeys_user ON passkeys (user_id);

-- Only SHA-256 hashes of session tokens are stored.
CREATE TABLE sessions (
    token_hash    BLOB PRIMARY KEY,
    user_id       TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    created_at    TEXT NOT NULL,
    expires_at    TEXT NOT NULL,
    last_seen_at  TEXT NOT NULL
);
CREATE INDEX sessions_user ON sessions (user_id);

CREATE TABLE invitations (
    token_hash      BLOB PRIMARY KEY,
    email           TEXT NOT NULL,
    organization_id TEXT NOT NULL REFERENCES organizations (id) ON DELETE CASCADE,
    org_role        TEXT NOT NULL CHECK (org_role IN ('owner', 'admin', 'compliance', 'member')),
    tenant_id       TEXT REFERENCES tenants (id) ON DELETE CASCADE,
    tenant_role     TEXT CHECK (tenant_role IN ('admin', 'editor', 'operator', 'viewer', 'auditor')),
    invited_by      TEXT NOT NULL REFERENCES users (id),
    created_at      TEXT NOT NULL,
    expires_at      TEXT NOT NULL,
    accepted_at     TEXT
);

-- Append-only audit log; every entry hashes its predecessor (tamper evidence, PLAN §5.10).
CREATE TABLE audit_log (
    seq             INTEGER PRIMARY KEY AUTOINCREMENT,
    id              TEXT NOT NULL UNIQUE,
    at              TEXT NOT NULL,
    actor_user_id   TEXT,
    organization_id TEXT,
    tenant_id       TEXT,
    action          TEXT NOT NULL,
    subject         TEXT NOT NULL,
    before          TEXT,
    after           TEXT,
    prev_hash       BLOB NOT NULL,
    hash            BLOB NOT NULL
);
CREATE INDEX audit_log_org ON audit_log (organization_id, seq);
CREATE INDEX audit_log_tenant ON audit_log (tenant_id, seq);
