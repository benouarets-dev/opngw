-- SCIM 2.0 provisioning per tenant identity provider (M9, ADR-0046).

CREATE TABLE scim_tokens (
    id           TEXT PRIMARY KEY,
    idp_id       TEXT NOT NULL REFERENCES identity_providers (id) ON DELETE CASCADE,
    name         TEXT NOT NULL,
    token_hash   BLOB NOT NULL UNIQUE,   -- SHA-256 of the secret
    created_at   TEXT NOT NULL,
    expires_at   TEXT NOT NULL,
    last_used_at TEXT
);
CREATE INDEX scim_tokens_idp ON scim_tokens (idp_id);

-- What the identity provider says about a person; `user_id` is the console account.
CREATE TABLE scim_users (
    id           TEXT PRIMARY KEY,
    idp_id       TEXT NOT NULL REFERENCES identity_providers (id) ON DELETE CASCADE,
    user_id      TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    user_name    TEXT NOT NULL,          -- lower case, unique per identity provider
    email        TEXT NOT NULL,
    external_id  TEXT,
    display_name TEXT NOT NULL,
    active       INTEGER NOT NULL CHECK (active IN (0, 1)),
    created_at   TEXT NOT NULL,
    updated_at   TEXT NOT NULL,
    UNIQUE (idp_id, user_name),
    UNIQUE (idp_id, user_id)
);
CREATE INDEX scim_users_user ON scim_users (user_id);

CREATE TABLE scim_groups (
    id           TEXT PRIMARY KEY,
    idp_id       TEXT NOT NULL REFERENCES identity_providers (id) ON DELETE CASCADE,
    display_name TEXT NOT NULL,
    external_id  TEXT,
    created_at   TEXT NOT NULL,
    updated_at   TEXT NOT NULL,
    UNIQUE (idp_id, display_name)
);

CREATE TABLE scim_group_members (
    group_id  TEXT NOT NULL REFERENCES scim_groups (id) ON DELETE CASCADE,
    member_id TEXT NOT NULL REFERENCES scim_users (id) ON DELETE CASCADE,
    PRIMARY KEY (group_id, member_id)
);
CREATE INDEX scim_group_members_member ON scim_group_members (member_id);
