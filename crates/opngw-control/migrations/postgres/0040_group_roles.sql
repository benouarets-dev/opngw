-- PostgreSQL mirror of sqlite/0040_group_roles.sql (ADR-0150).
-- Group → role mapping of a tenant's identity provider (M9, ADR-0045): the first match in order
-- decides the tenant role at every SSO sign-in.

CREATE TABLE idp_group_roles (
    idp_id     TEXT COLLATE "C" NOT NULL REFERENCES identity_providers (id) ON DELETE CASCADE,
    position   BIGINT NOT NULL,
    group_name TEXT COLLATE "C" NOT NULL,
    role       TEXT COLLATE "C" NOT NULL CHECK (role IN ('admin', 'editor', 'operator', 'viewer', 'auditor')),
    PRIMARY KEY (idp_id, group_name)
);
