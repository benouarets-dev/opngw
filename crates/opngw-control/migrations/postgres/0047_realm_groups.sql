-- PostgreSQL mirror of sqlite/0047_realm_groups.sql (ADR-0150).
CREATE UNIQUE INDEX realm_users_realm_and_id ON realm_users (realm_id, id);

CREATE TABLE realm_groups (
    realm_id TEXT COLLATE "C" NOT NULL REFERENCES realms (id) ON DELETE CASCADE,
    name     TEXT COLLATE "C" NOT NULL,
    PRIMARY KEY (realm_id, name)
);

CREATE TABLE realm_user_groups (
    realm_id TEXT COLLATE "C" NOT NULL,
    user_id  TEXT COLLATE "C" NOT NULL,
    name     TEXT COLLATE "C" NOT NULL,
    PRIMARY KEY (realm_id, user_id, name),
    FOREIGN KEY (realm_id, user_id) REFERENCES realm_users (realm_id, id) ON DELETE CASCADE,
    FOREIGN KEY (realm_id, name) REFERENCES realm_groups (realm_id, name) ON DELETE CASCADE
);
CREATE INDEX realm_user_groups_group ON realm_user_groups (realm_id, name);
