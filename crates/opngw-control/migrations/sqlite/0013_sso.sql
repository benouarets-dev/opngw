-- Console SSO (M9, PLAN §4.5): one platform IdP for platform admins, one IdP per tenant.

CREATE TABLE identity_providers (
    id            TEXT PRIMARY KEY,
    tenant_id     TEXT REFERENCES tenants (id) ON DELETE CASCADE,  -- NULL = platform IdP
    name          TEXT NOT NULL,
    protocol      TEXT NOT NULL CHECK (protocol IN ('oidc', 'saml')),
    config        TEXT NOT NULL,             -- protocol settings as JSON (no secrets)
    sealed_secret BLOB,                      -- OIDC client secret, sealed with the PKI vault
    enforce_new   INTEGER NOT NULL DEFAULT 0 CHECK (enforce_new IN (0, 1)),
    created_at    TEXT NOT NULL,
    updated_at    TEXT NOT NULL
);
CREATE UNIQUE INDEX identity_providers_platform ON identity_providers ((tenant_id IS NULL)) WHERE tenant_id IS NULL;
CREATE UNIQUE INDEX identity_providers_tenant ON identity_providers (tenant_id) WHERE tenant_id IS NOT NULL;

-- Binding: a bound account must sign in through this IdP (the super admin is never bound).
ALTER TABLE users ADD COLUMN sso_idp_id TEXT REFERENCES identity_providers (id) ON DELETE SET NULL;

-- Accounts known to an IdP by its stable subject (never matched by e-mail after the first sign-in).
CREATE TABLE user_identities (
    idp_id     TEXT NOT NULL REFERENCES identity_providers (id) ON DELETE CASCADE,
    subject    TEXT NOT NULL,
    user_id    TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    created_at TEXT NOT NULL,
    PRIMARY KEY (idp_id, subject),
    UNIQUE (idp_id, user_id)
);

-- Pending sign-ins (state, nonce, PKCE verifier), short-lived and single-use.
CREATE TABLE sso_requests (
    state       TEXT PRIMARY KEY,
    idp_id      TEXT NOT NULL REFERENCES identity_providers (id) ON DELETE CASCADE,
    user_id     TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    nonce       TEXT NOT NULL,
    verifier    TEXT NOT NULL,
    expires_at  TEXT NOT NULL
);

-- New tenant members are bound when their tenant enforces SSO for new members.
CREATE TRIGGER sso_bind_new_tenant_member AFTER INSERT ON tenant_memberships
BEGIN
    UPDATE users SET sso_idp_id = (
        SELECT id FROM identity_providers WHERE tenant_id = NEW.tenant_id AND enforce_new = 1
    )
    WHERE id = NEW.user_id AND super_admin = 0 AND sso_idp_id IS NULL
      AND EXISTS (SELECT 1 FROM identity_providers WHERE tenant_id = NEW.tenant_id AND enforce_new = 1);
END;

-- New platform admins are bound when the platform enforces SSO.
CREATE TRIGGER sso_bind_new_platform_admin AFTER UPDATE OF platform_admin ON users
WHEN NEW.platform_admin = 1 AND OLD.platform_admin = 0 AND NEW.super_admin = 0 AND NEW.sso_idp_id IS NULL
BEGIN
    UPDATE users SET sso_idp_id = (
        SELECT id FROM identity_providers WHERE tenant_id IS NULL AND enforce_new = 1
    )
    WHERE id = NEW.id
      AND EXISTS (SELECT 1 FROM identity_providers WHERE tenant_id IS NULL AND enforce_new = 1);
END;

-- A super admin is never bound (also when the role is handed over to a bound account).
CREATE TRIGGER sso_unbind_super_admin AFTER UPDATE OF super_admin ON users
WHEN NEW.super_admin = 1 AND NEW.sso_idp_id IS NOT NULL
BEGIN
    UPDATE users SET sso_idp_id = NULL WHERE id = NEW.id;
END;
