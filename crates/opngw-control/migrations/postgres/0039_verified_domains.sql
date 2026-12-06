-- PostgreSQL mirror of sqlite/0039_verified_domains.sql (ADR-0150).
-- Verified domains and just-in-time members (M9, ADR-0043). A domain is proven with a DNS TXT
-- record; a verified domain belongs to one organization only. With a home tenant, unknown addresses
-- of the domain sign in through that tenant's IdP and become members on their first sign-in.
CREATE TABLE org_domains (
    organization_id TEXT COLLATE "C" NOT NULL REFERENCES organizations (id) ON DELETE CASCADE,
    domain          TEXT COLLATE "C" NOT NULL,
    token           TEXT COLLATE "C" NOT NULL,
    tenant_id       TEXT COLLATE "C" REFERENCES tenants (id) ON DELETE SET NULL,
    tenant_role     TEXT COLLATE "C" CHECK (tenant_role IN ('admin', 'editor', 'operator', 'viewer', 'auditor')),
    created_at      TEXT COLLATE "C" NOT NULL,
    verified_at     TEXT COLLATE "C",
    PRIMARY KEY (organization_id, domain)
);
CREATE UNIQUE INDEX org_domains_verified ON org_domains (domain) WHERE verified_at IS NOT NULL;

-- SSO sign-ins may now start without an account (just-in-time): user_id NULL, the address entered
-- in `email`. Pending sign-ins are short-lived, so the table is rebuilt empty.
DROP TABLE sso_requests;
CREATE TABLE sso_requests (
    state       TEXT COLLATE "C" PRIMARY KEY,
    idp_id      TEXT COLLATE "C" NOT NULL REFERENCES identity_providers (id) ON DELETE CASCADE,
    user_id     TEXT COLLATE "C" REFERENCES users (id) ON DELETE CASCADE,
    email       TEXT COLLATE "C",
    nonce       TEXT COLLATE "C" NOT NULL,
    verifier    TEXT COLLATE "C" NOT NULL,
    expires_at  TEXT COLLATE "C" NOT NULL,
    persistent  BIGINT NOT NULL DEFAULT 0 CHECK (persistent IN (0, 1)),
    CHECK (user_id IS NOT NULL OR email IS NOT NULL)
);
