-- Organizations (customers of the tenant), roles and permissions of user directories (ADR-0050).
CREATE TABLE realm_roles (
    id             TEXT PRIMARY KEY,
    realm_id       TEXT NOT NULL REFERENCES realms (id) ON DELETE CASCADE,
    name           TEXT NOT NULL,              -- as in tokens
    description    TEXT NOT NULL DEFAULT '',
    kind           TEXT NOT NULL CHECK (kind IN ('directory', 'organization')),
    permissions    TEXT NOT NULL,              -- JSON array
    manage_members INTEGER NOT NULL DEFAULT 0 CHECK (manage_members IN (0, 1)),
    created_at     TEXT NOT NULL,
    updated_at     TEXT NOT NULL,
    UNIQUE (realm_id, name)
);

CREATE TABLE realm_orgs (
    id          TEXT PRIMARY KEY,
    realm_id    TEXT NOT NULL REFERENCES realms (id) ON DELETE CASCADE,
    name        TEXT NOT NULL,
    disabled_at TEXT,
    created_at  TEXT NOT NULL,
    updated_at  TEXT NOT NULL,
    UNIQUE (realm_id, name)
);

CREATE TABLE realm_org_members (
    org_id     TEXT NOT NULL REFERENCES realm_orgs (id) ON DELETE CASCADE,
    user_id    TEXT NOT NULL REFERENCES realm_users (id) ON DELETE CASCADE,
    created_at TEXT NOT NULL,
    PRIMARY KEY (org_id, user_id)
);
CREATE INDEX realm_org_members_user ON realm_org_members (user_id);

-- Roles in an organization …
CREATE TABLE realm_org_roles (
    org_id  TEXT NOT NULL,
    user_id TEXT NOT NULL,
    role_id TEXT NOT NULL REFERENCES realm_roles (id) ON DELETE CASCADE,
    PRIMARY KEY (org_id, user_id, role_id),
    FOREIGN KEY (org_id, user_id) REFERENCES realm_org_members (org_id, user_id) ON DELETE CASCADE
);

-- … and everywhere in the directory.
CREATE TABLE realm_user_roles (
    user_id TEXT NOT NULL REFERENCES realm_users (id) ON DELETE CASCADE,
    role_id TEXT NOT NULL REFERENCES realm_roles (id) ON DELETE CASCADE,
    PRIMARY KEY (user_id, role_id)
);

-- Invitations into an organization, with the roles to give.
ALTER TABLE realm_links ADD COLUMN org_id TEXT REFERENCES realm_orgs (id) ON DELETE CASCADE;
ALTER TABLE realm_links ADD COLUMN roles TEXT NOT NULL DEFAULT '[]';

-- Whether tokens of an application are for an organization.
ALTER TABLE realm_clients ADD COLUMN organizations TEXT NOT NULL DEFAULT 'none'
    CHECK (organizations IN ('none', 'optional', 'required'));
ALTER TABLE realm_requests ADD COLUMN organization TEXT;
ALTER TABLE realm_grants ADD COLUMN org_id TEXT REFERENCES realm_orgs (id) ON DELETE CASCADE;
