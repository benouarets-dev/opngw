-- PostgreSQL mirror of sqlite/0044_realm_organizations.sql (ADR-0150).
-- Organizations (customers of the tenant), roles and permissions of user directories (ADR-0050).
CREATE TABLE realm_roles (
    id             TEXT COLLATE "C" PRIMARY KEY,
    realm_id       TEXT COLLATE "C" NOT NULL REFERENCES realms (id) ON DELETE CASCADE,
    name           TEXT COLLATE "C" NOT NULL,              -- as in tokens
    description    TEXT COLLATE "C" NOT NULL DEFAULT '',
    kind           TEXT COLLATE "C" NOT NULL CHECK (kind IN ('directory', 'organization')),
    permissions    TEXT COLLATE "C" NOT NULL,              -- JSON array
    manage_members BIGINT NOT NULL DEFAULT 0 CHECK (manage_members IN (0, 1)),
    created_at     TEXT COLLATE "C" NOT NULL,
    updated_at     TEXT COLLATE "C" NOT NULL,
    UNIQUE (realm_id, name)
);

CREATE TABLE realm_orgs (
    id          TEXT COLLATE "C" PRIMARY KEY,
    realm_id    TEXT COLLATE "C" NOT NULL REFERENCES realms (id) ON DELETE CASCADE,
    name        TEXT COLLATE "C" NOT NULL,
    disabled_at TEXT COLLATE "C",
    created_at  TEXT COLLATE "C" NOT NULL,
    updated_at  TEXT COLLATE "C" NOT NULL,
    UNIQUE (realm_id, name)
);

CREATE TABLE realm_org_members (
    org_id     TEXT COLLATE "C" NOT NULL REFERENCES realm_orgs (id) ON DELETE CASCADE,
    user_id    TEXT COLLATE "C" NOT NULL REFERENCES realm_users (id) ON DELETE CASCADE,
    created_at TEXT COLLATE "C" NOT NULL,
    PRIMARY KEY (org_id, user_id)
);
CREATE INDEX realm_org_members_user ON realm_org_members (user_id);

-- Roles in an organization …
CREATE TABLE realm_org_roles (
    org_id  TEXT COLLATE "C" NOT NULL,
    user_id TEXT COLLATE "C" NOT NULL,
    role_id TEXT COLLATE "C" NOT NULL REFERENCES realm_roles (id) ON DELETE CASCADE,
    PRIMARY KEY (org_id, user_id, role_id),
    FOREIGN KEY (org_id, user_id) REFERENCES realm_org_members (org_id, user_id) ON DELETE CASCADE
);

-- … and everywhere in the directory.
CREATE TABLE realm_user_roles (
    user_id TEXT COLLATE "C" NOT NULL REFERENCES realm_users (id) ON DELETE CASCADE,
    role_id TEXT COLLATE "C" NOT NULL REFERENCES realm_roles (id) ON DELETE CASCADE,
    PRIMARY KEY (user_id, role_id)
);

-- Invitations into an organization, with the roles to give.
ALTER TABLE realm_links ADD COLUMN org_id TEXT COLLATE "C" REFERENCES realm_orgs (id) ON DELETE CASCADE;
ALTER TABLE realm_links ADD COLUMN roles TEXT COLLATE "C" NOT NULL DEFAULT '[]';

-- Whether tokens of an application are for an organization.
ALTER TABLE realm_clients ADD COLUMN organizations TEXT COLLATE "C" NOT NULL DEFAULT 'none'
    CHECK (organizations IN ('none', 'optional', 'required'));
ALTER TABLE realm_requests ADD COLUMN organization TEXT COLLATE "C";
ALTER TABLE realm_grants ADD COLUMN org_id TEXT COLLATE "C" REFERENCES realm_orgs (id) ON DELETE CASCADE;
