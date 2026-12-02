-- User directories of tenants ("realms", M17, ADR-0048): people of the tenant's applications, the
-- OpenID provider in front of them and the domain their sign-in pages run on.

CREATE TABLE realms (
    id                 TEXT PRIMARY KEY,
    tenant_id          TEXT NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    name               TEXT NOT NULL,
    domain             TEXT NOT NULL,          -- host of the sign-in pages, e.g. id.example.com
    domain_token       TEXT NOT NULL,
    domain_verified_at TEXT,
    audience           TEXT NOT NULL,          -- `aud` of access tokens
    sign_up            INTEGER NOT NULL DEFAULT 0 CHECK (sign_up IN (0, 1)),
    passwords          INTEGER NOT NULL DEFAULT 1 CHECK (passwords IN (0, 1)),
    branding           TEXT NOT NULL DEFAULT '{}',
    created_at         TEXT NOT NULL,
    updated_at         TEXT NOT NULL,
    UNIQUE (tenant_id, name)
);
-- A verified domain belongs to one realm; unverified claims do not block others.
CREATE UNIQUE INDEX realms_domain ON realms (domain) WHERE domain_verified_at IS NOT NULL;

-- Signing keys; a retired key stays published until the tokens signed with it have expired.
CREATE TABLE realm_keys (
    kid            TEXT PRIMARY KEY,
    realm_id       TEXT NOT NULL REFERENCES realms (id) ON DELETE CASCADE,
    x              TEXT NOT NULL,              -- P-256 public key (JWK)
    y              TEXT NOT NULL,
    sealed_private BLOB NOT NULL,              -- PKCS#8, sealed with the PKI vault
    created_at     TEXT NOT NULL,
    retired_at     TEXT
);
CREATE INDEX realm_keys_realm ON realm_keys (realm_id);

-- Applications that sign people in.
CREATE TABLE realm_clients (
    id                  TEXT PRIMARY KEY,      -- client_id
    realm_id            TEXT NOT NULL REFERENCES realms (id) ON DELETE CASCADE,
    name                TEXT NOT NULL,
    kind                TEXT NOT NULL CHECK (kind IN ('web', 'spa', 'native', 'service')),
    secret_hash         BLOB,                  -- SHA-256; only confidential clients
    redirect_uris       TEXT NOT NULL,         -- JSON list
    logout_uris         TEXT NOT NULL,         -- JSON list
    scopes              TEXT NOT NULL,         -- JSON list of API scopes it may ask for
    home_url            TEXT,
    branding            TEXT NOT NULL DEFAULT '{}',
    created_at          TEXT NOT NULL,
    updated_at          TEXT NOT NULL,
    UNIQUE (realm_id, name)
);

CREATE TABLE realm_users (
    id              TEXT PRIMARY KEY,          -- `sub`
    realm_id        TEXT NOT NULL REFERENCES realms (id) ON DELETE CASCADE,
    email           TEXT NOT NULL,
    email_verified  INTEGER NOT NULL DEFAULT 0 CHECK (email_verified IN (0, 1)),
    display_name    TEXT NOT NULL,
    password_hash   TEXT,                      -- Argon2id (PHC string)
    failed_attempts INTEGER NOT NULL DEFAULT 0,
    locked_until    TEXT,
    disabled_at     TEXT,
    last_sign_in_at TEXT,
    created_at      TEXT NOT NULL,
    updated_at      TEXT NOT NULL,
    UNIQUE (realm_id, email)
);

CREATE TABLE realm_passkeys (
    id            TEXT PRIMARY KEY,
    user_id       TEXT NOT NULL REFERENCES realm_users (id) ON DELETE CASCADE,
    name          TEXT NOT NULL,
    credential_id TEXT NOT NULL,
    credential    TEXT NOT NULL,
    created_at    TEXT NOT NULL,
    last_used_at  TEXT,
    UNIQUE (user_id, credential_id)
);

CREATE TABLE realm_recovery_codes (
    user_id   TEXT NOT NULL REFERENCES realm_users (id) ON DELETE CASCADE,
    code_hash BLOB NOT NULL,
    PRIMARY KEY (user_id, code_hash)
);

-- Single sign-on sessions on the sign-in domain.
CREATE TABLE realm_sessions (
    id           TEXT PRIMARY KEY,             -- `sid`
    token_hash   BLOB NOT NULL UNIQUE,
    user_id      TEXT NOT NULL REFERENCES realm_users (id) ON DELETE CASCADE,
    method       TEXT NOT NULL,                -- passkey, password, recovery
    auth_time    TEXT NOT NULL,
    created_at   TEXT NOT NULL,
    last_seen_at TEXT NOT NULL,
    expires_at   TEXT NOT NULL
);
CREATE INDEX realm_sessions_user ON realm_sessions (user_id);

-- Pending authorization requests, bound to the browser by a cookie.
CREATE TABLE realm_requests (
    id             TEXT PRIMARY KEY,
    browser_hash   BLOB NOT NULL,
    client_id      TEXT NOT NULL REFERENCES realm_clients (id) ON DELETE CASCADE,
    redirect_uri   TEXT NOT NULL,
    scope          TEXT NOT NULL,
    state          TEXT,
    nonce          TEXT,
    code_challenge TEXT NOT NULL,
    login_hint     TEXT,
    min_auth_time  TEXT,                       -- prompt=login, max_age
    expires_at     TEXT NOT NULL
);

-- Authorization codes (single use) and refresh tokens (rotated); a family is everything that came
-- from one sign-in and is revoked together.
CREATE TABLE realm_grants (
    token_hash     BLOB PRIMARY KEY,
    kind           TEXT NOT NULL CHECK (kind IN ('code', 'refresh')),
    family         TEXT NOT NULL,
    client_id      TEXT NOT NULL REFERENCES realm_clients (id) ON DELETE CASCADE,
    user_id        TEXT NOT NULL REFERENCES realm_users (id) ON DELETE CASCADE,
    session_id     TEXT NOT NULL,
    method         TEXT NOT NULL,
    auth_time      TEXT NOT NULL,
    scope          TEXT NOT NULL,
    redirect_uri   TEXT,
    nonce          TEXT,
    code_challenge TEXT,
    created_at     TEXT NOT NULL,
    expires_at     TEXT NOT NULL,
    family_expires_at TEXT NOT NULL,
    used_at        TEXT
);
CREATE INDEX realm_grants_family ON realm_grants (family);
CREATE INDEX realm_grants_user ON realm_grants (user_id);

-- One-time links: invitations (later also e-mail confirmation and password reset).
CREATE TABLE realm_links (
    token_hash BLOB PRIMARY KEY,
    realm_id   TEXT NOT NULL REFERENCES realms (id) ON DELETE CASCADE,
    kind       TEXT NOT NULL CHECK (kind IN ('invite', 'sign_up', 'reset', 'email')),
    email      TEXT NOT NULL,
    user_id    TEXT REFERENCES realm_users (id) ON DELETE CASCADE,
    client_id  TEXT REFERENCES realm_clients (id) ON DELETE SET NULL,
    created_by TEXT,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL
);
CREATE INDEX realm_links_realm ON realm_links (realm_id, email);

-- Pictures of the sign-in pages.
CREATE TABLE realm_assets (
    realm_id     TEXT NOT NULL REFERENCES realms (id) ON DELETE CASCADE,
    owner        TEXT NOT NULL,                -- realm id or client id
    kind         TEXT NOT NULL CHECK (kind IN ('logo', 'logo_dark', 'background', 'favicon')),
    content_type TEXT NOT NULL,
    sha256       TEXT NOT NULL,
    bytes        BLOB NOT NULL,
    PRIMARY KEY (realm_id, owner, kind)
);
