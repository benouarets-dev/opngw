-- Verified domains and just-in-time members (M9, ADR-0043). A domain is proven with a DNS TXT
-- record; a verified domain belongs to one organization only. With a home tenant, unknown addresses
-- of the domain sign in through that tenant's IdP and become members on their first sign-in.
CREATE TABLE org_domains (
    organization_id TEXT NOT NULL REFERENCES organizations (id) ON DELETE CASCADE,
    domain          TEXT NOT NULL,
    token           TEXT NOT NULL,
    tenant_id       TEXT REFERENCES tenants (id) ON DELETE SET NULL,
    tenant_role     TEXT CHECK (tenant_role IN ('admin', 'editor', 'operator', 'viewer', 'auditor')),
    created_at      TEXT NOT NULL,
    verified_at     TEXT,
    PRIMARY KEY (organization_id, domain)
);
CREATE UNIQUE INDEX org_domains_verified ON org_domains (domain) WHERE verified_at IS NOT NULL;

-- SSO sign-ins may now start without an account (just-in-time): user_id NULL, the address entered
-- in `email`. Pending sign-ins are short-lived, so the table is rebuilt empty.
DROP TABLE sso_requests;
CREATE TABLE sso_requests (
    state       TEXT PRIMARY KEY,
    idp_id      TEXT NOT NULL REFERENCES identity_providers (id) ON DELETE CASCADE,
    user_id     TEXT REFERENCES users (id) ON DELETE CASCADE,
    email       TEXT,
    nonce       TEXT NOT NULL,
    verifier    TEXT NOT NULL,
    expires_at  TEXT NOT NULL,
    persistent  INTEGER NOT NULL DEFAULT 0 CHECK (persistent IN (0, 1)),
    CHECK (user_id IS NOT NULL OR email IS NOT NULL)
);
