-- PostgreSQL mirror of sqlite/0042_realms.sql (ADR-0150).
-- User directories of tenants ("realms", M17, ADR-0048): people of the tenant's applications, the
-- OpenID provider in front of them and the domain their sign-in pages run on.

CREATE TABLE realms (
    id                 TEXT COLLATE "C" PRIMARY KEY,
    tenant_id          TEXT COLLATE "C" NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    name               TEXT COLLATE "C" NOT NULL,
    domain             TEXT COLLATE "C" NOT NULL,          -- host of the sign-in pages, e.g. id.example.com
    domain_token       TEXT COLLATE "C" NOT NULL,
    domain_verified_at TEXT COLLATE "C",
    audience           TEXT COLLATE "C" NOT NULL,          -- `aud` of access tokens
    sign_up            BIGINT NOT NULL DEFAULT 0 CHECK (sign_up IN (0, 1)),
    passwords          BIGINT NOT NULL DEFAULT 1 CHECK (passwords IN (0, 1)),
    branding           TEXT COLLATE "C" NOT NULL DEFAULT '{}',
    created_at         TEXT COLLATE "C" NOT NULL,
    updated_at         TEXT COLLATE "C" NOT NULL,
    UNIQUE (tenant_id, name)
);
-- A verified domain belongs to one realm; unverified claims do not block others.
CREATE UNIQUE INDEX realms_domain ON realms (domain) WHERE domain_verified_at IS NOT NULL;

-- Signing keys; a retired key stays published until the tokens signed with it have expired.
CREATE TABLE realm_keys (
    kid            TEXT COLLATE "C" PRIMARY KEY,
    realm_id       TEXT COLLATE "C" NOT NULL REFERENCES realms (id) ON DELETE CASCADE,
    x              TEXT COLLATE "C" NOT NULL,              -- P-256 public key (JWK)
    y              TEXT COLLATE "C" NOT NULL,
    sealed_private BYTEA NOT NULL,              -- PKCS#8, sealed with the PKI vault
    created_at     TEXT COLLATE "C" NOT NULL,
    retired_at     TEXT COLLATE "C"
);
CREATE INDEX realm_keys_realm ON realm_keys (realm_id);

-- Applications that sign people in.
CREATE TABLE realm_clients (
    id                  TEXT COLLATE "C" PRIMARY KEY,      -- client_id
    realm_id            TEXT COLLATE "C" NOT NULL REFERENCES realms (id) ON DELETE CASCADE,
    name                TEXT COLLATE "C" NOT NULL,
    kind                TEXT COLLATE "C" NOT NULL CHECK (kind IN ('web', 'spa', 'native', 'service')),
    secret_hash         BYTEA,                  -- SHA-256; only confidential clients
    redirect_uris       TEXT COLLATE "C" NOT NULL,         -- JSON list
    logout_uris         TEXT COLLATE "C" NOT NULL,         -- JSON list
    scopes              TEXT COLLATE "C" NOT NULL,         -- JSON list of API scopes it may ask for
    home_url            TEXT COLLATE "C",
    branding            TEXT COLLATE "C" NOT NULL DEFAULT '{}',
    created_at          TEXT COLLATE "C" NOT NULL,
    updated_at          TEXT COLLATE "C" NOT NULL,
    UNIQUE (realm_id, name)
);

CREATE TABLE realm_users (
    id              TEXT COLLATE "C" PRIMARY KEY,          -- `sub`
    realm_id        TEXT COLLATE "C" NOT NULL REFERENCES realms (id) ON DELETE CASCADE,
    email           TEXT COLLATE "C" NOT NULL,
    email_verified  BIGINT NOT NULL DEFAULT 0 CHECK (email_verified IN (0, 1)),
    display_name    TEXT COLLATE "C" NOT NULL,
    password_hash   TEXT COLLATE "C",                      -- Argon2id (PHC string)
    failed_attempts BIGINT NOT NULL DEFAULT 0,
    locked_until    TEXT COLLATE "C",
    disabled_at     TEXT COLLATE "C",
    last_sign_in_at TEXT COLLATE "C",
    created_at      TEXT COLLATE "C" NOT NULL,
    updated_at      TEXT COLLATE "C" NOT NULL,
    UNIQUE (realm_id, email)
);

CREATE TABLE realm_passkeys (
    id            TEXT COLLATE "C" PRIMARY KEY,
    user_id       TEXT COLLATE "C" NOT NULL REFERENCES realm_users (id) ON DELETE CASCADE,
    name          TEXT COLLATE "C" NOT NULL,
    credential_id TEXT COLLATE "C" NOT NULL,
    credential    TEXT COLLATE "C" NOT NULL,
    created_at    TEXT COLLATE "C" NOT NULL,
    last_used_at  TEXT COLLATE "C",
    UNIQUE (user_id, credential_id)
);

CREATE TABLE realm_recovery_codes (
    user_id   TEXT COLLATE "C" NOT NULL REFERENCES realm_users (id) ON DELETE CASCADE,
    code_hash BYTEA NOT NULL,
    PRIMARY KEY (user_id, code_hash)
);

-- Single sign-on sessions on the sign-in domain.
CREATE TABLE realm_sessions (
    id           TEXT COLLATE "C" PRIMARY KEY,             -- `sid`
    token_hash   BYTEA NOT NULL UNIQUE,
    user_id      TEXT COLLATE "C" NOT NULL REFERENCES realm_users (id) ON DELETE CASCADE,
    method       TEXT COLLATE "C" NOT NULL,                -- passkey, password, recovery
    auth_time    TEXT COLLATE "C" NOT NULL,
    created_at   TEXT COLLATE "C" NOT NULL,
    last_seen_at TEXT COLLATE "C" NOT NULL,
    expires_at   TEXT COLLATE "C" NOT NULL
);
CREATE INDEX realm_sessions_user ON realm_sessions (user_id);

-- Pending authorization requests, bound to the browser by a cookie.
CREATE TABLE realm_requests (
    id             TEXT COLLATE "C" PRIMARY KEY,
    browser_hash   BYTEA NOT NULL,
    client_id      TEXT COLLATE "C" NOT NULL REFERENCES realm_clients (id) ON DELETE CASCADE,
    redirect_uri   TEXT COLLATE "C" NOT NULL,
    scope          TEXT COLLATE "C" NOT NULL,
    state          TEXT COLLATE "C",
    nonce          TEXT COLLATE "C",
    code_challenge TEXT COLLATE "C" NOT NULL,
    login_hint     TEXT COLLATE "C",
    min_auth_time  TEXT COLLATE "C",                       -- prompt=login, max_age
    expires_at     TEXT COLLATE "C" NOT NULL
);

-- Authorization codes (single use) and refresh tokens (rotated); a family is everything that came
-- from one sign-in and is revoked together.
CREATE TABLE realm_grants (
    token_hash     BYTEA PRIMARY KEY,
    kind           TEXT COLLATE "C" NOT NULL CHECK (kind IN ('code', 'refresh')),
    family         TEXT COLLATE "C" NOT NULL,
    client_id      TEXT COLLATE "C" NOT NULL REFERENCES realm_clients (id) ON DELETE CASCADE,
    user_id        TEXT COLLATE "C" NOT NULL REFERENCES realm_users (id) ON DELETE CASCADE,
    session_id     TEXT COLLATE "C" NOT NULL,
    method         TEXT COLLATE "C" NOT NULL,
    auth_time      TEXT COLLATE "C" NOT NULL,
    scope          TEXT COLLATE "C" NOT NULL,
    redirect_uri   TEXT COLLATE "C",
    nonce          TEXT COLLATE "C",
    code_challenge TEXT COLLATE "C",
    created_at     TEXT COLLATE "C" NOT NULL,
    expires_at     TEXT COLLATE "C" NOT NULL,
    family_expires_at TEXT COLLATE "C" NOT NULL,
    used_at        TEXT COLLATE "C"
);
CREATE INDEX realm_grants_family ON realm_grants (family);
CREATE INDEX realm_grants_user ON realm_grants (user_id);

-- One-time links: invitations (later also e-mail confirmation and password reset).
CREATE TABLE realm_links (
    token_hash BYTEA PRIMARY KEY,
    realm_id   TEXT COLLATE "C" NOT NULL REFERENCES realms (id) ON DELETE CASCADE,
    kind       TEXT COLLATE "C" NOT NULL CHECK (kind IN ('invite', 'sign_up', 'reset', 'email')),
    email      TEXT COLLATE "C" NOT NULL,
    user_id    TEXT COLLATE "C" REFERENCES realm_users (id) ON DELETE CASCADE,
    client_id  TEXT COLLATE "C" REFERENCES realm_clients (id) ON DELETE SET NULL,
    created_by TEXT COLLATE "C",
    created_at TEXT COLLATE "C" NOT NULL,
    expires_at TEXT COLLATE "C" NOT NULL
);
CREATE INDEX realm_links_realm ON realm_links (realm_id, email);

-- Pictures of the sign-in pages.
CREATE TABLE realm_assets (
    realm_id     TEXT COLLATE "C" NOT NULL REFERENCES realms (id) ON DELETE CASCADE,
    owner        TEXT COLLATE "C" NOT NULL,                -- realm id or client id
    kind         TEXT COLLATE "C" NOT NULL CHECK (kind IN ('logo', 'logo_dark', 'background', 'favicon')),
    content_type TEXT COLLATE "C" NOT NULL,
    sha256       TEXT COLLATE "C" NOT NULL,
    bytes        BYTEA NOT NULL,
    PRIMARY KEY (realm_id, owner, kind)
);
