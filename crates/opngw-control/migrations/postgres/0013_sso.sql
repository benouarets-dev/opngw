-- PostgreSQL mirror of sqlite/0013_sso.sql (ADR-0150).
-- Console SSO (M9, PLAN §4.5): one platform IdP for platform admins, one IdP per tenant.

CREATE TABLE identity_providers (
    id            TEXT COLLATE "C" PRIMARY KEY,
    tenant_id     TEXT COLLATE "C" REFERENCES tenants (id) ON DELETE CASCADE,  -- NULL = platform IdP
    name          TEXT COLLATE "C" NOT NULL,
    protocol      TEXT COLLATE "C" NOT NULL CHECK (protocol IN ('oidc', 'saml')),
    config        TEXT COLLATE "C" NOT NULL,             -- protocol settings as JSON (no secrets)
    sealed_secret BYTEA,                      -- OIDC client secret, sealed with the PKI vault
    enforce_new   BIGINT NOT NULL DEFAULT 0 CHECK (enforce_new IN (0, 1)),
    created_at    TEXT COLLATE "C" NOT NULL,
    updated_at    TEXT COLLATE "C" NOT NULL
);
CREATE UNIQUE INDEX identity_providers_platform ON identity_providers ((tenant_id IS NULL)) WHERE tenant_id IS NULL;
CREATE UNIQUE INDEX identity_providers_tenant ON identity_providers (tenant_id) WHERE tenant_id IS NOT NULL;

-- Binding: a bound account must sign in through this IdP (the super admin is never bound).
ALTER TABLE users ADD COLUMN sso_idp_id TEXT COLLATE "C" REFERENCES identity_providers (id) ON DELETE SET NULL;

-- Accounts known to an IdP by its stable subject (never matched by e-mail after the first sign-in).
CREATE TABLE user_identities (
    idp_id     TEXT COLLATE "C" NOT NULL REFERENCES identity_providers (id) ON DELETE CASCADE,
    subject    TEXT COLLATE "C" NOT NULL,
    user_id    TEXT COLLATE "C" NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    created_at TEXT COLLATE "C" NOT NULL,
    PRIMARY KEY (idp_id, subject),
    UNIQUE (idp_id, user_id)
);

-- Pending sign-ins (state, nonce, PKCE verifier), short-lived and single-use.
CREATE TABLE sso_requests (
    state       TEXT COLLATE "C" PRIMARY KEY,
    idp_id      TEXT COLLATE "C" NOT NULL REFERENCES identity_providers (id) ON DELETE CASCADE,
    user_id     TEXT COLLATE "C" NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    nonce       TEXT COLLATE "C" NOT NULL,
    verifier    TEXT COLLATE "C" NOT NULL,
    expires_at  TEXT COLLATE "C" NOT NULL
);

-- New tenant members are bound when their tenant enforces SSO for new members.
CREATE FUNCTION sso_bind_new_tenant_member_fn() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    UPDATE users SET sso_idp_id = (
        SELECT id FROM identity_providers WHERE tenant_id = NEW.tenant_id AND enforce_new = 1
    )
    WHERE id = NEW.user_id AND super_admin = 0 AND sso_idp_id IS NULL
      AND EXISTS (SELECT 1 FROM identity_providers WHERE tenant_id = NEW.tenant_id AND enforce_new = 1);
    RETURN NULL;
END;
$$;
CREATE TRIGGER sso_bind_new_tenant_member AFTER INSERT ON tenant_memberships
FOR EACH ROW
EXECUTE FUNCTION sso_bind_new_tenant_member_fn();

-- New platform admins are bound when the platform enforces SSO.
CREATE FUNCTION sso_bind_new_platform_admin_fn() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    UPDATE users SET sso_idp_id = (
        SELECT id FROM identity_providers WHERE tenant_id IS NULL AND enforce_new = 1
    )
    WHERE id = NEW.id
      AND EXISTS (SELECT 1 FROM identity_providers WHERE tenant_id IS NULL AND enforce_new = 1);
    RETURN NULL;
END;
$$;
CREATE TRIGGER sso_bind_new_platform_admin AFTER UPDATE OF platform_admin ON users
FOR EACH ROW
WHEN (NEW.platform_admin = 1 AND OLD.platform_admin = 0 AND NEW.super_admin = 0 AND NEW.sso_idp_id IS NULL)
EXECUTE FUNCTION sso_bind_new_platform_admin_fn();

-- A super admin is never bound (also when the role is handed over to a bound account).
CREATE FUNCTION sso_unbind_super_admin_fn() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    UPDATE users SET sso_idp_id = NULL WHERE id = NEW.id;
    RETURN NULL;
END;
$$;
CREATE TRIGGER sso_unbind_super_admin AFTER UPDATE OF super_admin ON users
FOR EACH ROW
WHEN (NEW.super_admin = 1 AND NEW.sso_idp_id IS NOT NULL)
EXECUTE FUNCTION sso_unbind_super_admin_fn();
