-- Enterprise SSO for applications (ADR-0109): one SSO connection per directory organization,
-- its verified domains, linked subjects, pending sign-ins, setup links and SCIM provisioning.

CREATE TABLE realm_sso_connections (
    id            TEXT PRIMARY KEY,
    realm_id      TEXT NOT NULL REFERENCES realms (id) ON DELETE CASCADE,
    org_id        TEXT NOT NULL UNIQUE REFERENCES realm_orgs (id) ON DELETE CASCADE,
    name          TEXT NOT NULL,
    config        TEXT NOT NULL,              -- JSON ProviderConfig (oidc | saml)
    client_secret BLOB,                       -- sealed, context realm-sso-secret:{id}
    enabled       INTEGER NOT NULL DEFAULT 0 CHECK (enabled IN (0, 1)),
    enforcement   TEXT NOT NULL DEFAULT 'fallback' CHECK (enforcement IN ('fallback', 'sso_only')),
    jit           INTEGER NOT NULL DEFAULT 0 CHECK (jit IN (0, 1)),
    default_roles TEXT NOT NULL DEFAULT '[]', -- JSON array of organization role names
    group_roles   TEXT NOT NULL DEFAULT '[]', -- JSON [{group, roles}]
    attributes    TEXT NOT NULL DEFAULT '{}', -- JSON {directory attribute key: provider attribute}
    last_test     TEXT,                       -- JSON result of the last test sign-in
    last_sign_in_at TEXT,
    created_at    TEXT NOT NULL,
    updated_at    TEXT NOT NULL,
    UNIQUE (realm_id, id)
);

CREATE TABLE realm_sso_domains (
    realm_id    TEXT NOT NULL REFERENCES realms (id) ON DELETE CASCADE,
    org_id      TEXT NOT NULL REFERENCES realm_orgs (id) ON DELETE CASCADE,
    domain      TEXT NOT NULL,
    token       TEXT NOT NULL,
    verified_at TEXT,
    created_at  TEXT NOT NULL,
    PRIMARY KEY (org_id, domain)
);
-- A verified domain belongs to one organization per directory.
CREATE UNIQUE INDEX realm_sso_domains_verified ON realm_sso_domains (realm_id, domain)
    WHERE verified_at IS NOT NULL;

CREATE TABLE realm_sso_identities (
    realm_id      TEXT NOT NULL,
    connection_id TEXT NOT NULL,
    subject       TEXT NOT NULL,
    user_id       TEXT NOT NULL,
    PRIMARY KEY (connection_id, subject),
    UNIQUE (connection_id, user_id),
    FOREIGN KEY (realm_id, connection_id) REFERENCES realm_sso_connections (realm_id, id) ON DELETE CASCADE,
    FOREIGN KEY (realm_id, user_id) REFERENCES realm_users (realm_id, id) ON DELETE CASCADE
);
CREATE INDEX realm_sso_identities_user ON realm_sso_identities (user_id);

CREATE TABLE realm_sso_requests (
    state_hash    BLOB PRIMARY KEY,
    realm_id      TEXT NOT NULL,
    connection_id TEXT NOT NULL,
    browser_hash  BLOB NOT NULL,
    request_id    TEXT REFERENCES realm_requests (id) ON DELETE CASCADE,
    nonce         TEXT NOT NULL,
    verifier      TEXT NOT NULL,
    test          INTEGER NOT NULL DEFAULT 0 CHECK (test IN (0, 1)),
    identity      TEXT,                       -- JSON, set by the SAML assertion consumer service
    expires_at    TEXT NOT NULL,
    FOREIGN KEY (realm_id, connection_id) REFERENCES realm_sso_connections (realm_id, id) ON DELETE CASCADE
);
CREATE INDEX realm_sso_requests_expiry ON realm_sso_requests (expires_at);

CREATE TABLE realm_sso_setup_links (
    id         TEXT PRIMARY KEY,
    realm_id   TEXT NOT NULL REFERENCES realms (id) ON DELETE CASCADE,
    org_id     TEXT NOT NULL REFERENCES realm_orgs (id) ON DELETE CASCADE,
    token_hash BLOB NOT NULL UNIQUE,
    created_by TEXT,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL
);
CREATE INDEX realm_sso_setup_links_org ON realm_sso_setup_links (org_id);

CREATE TABLE realm_scim_tokens (
    id           TEXT PRIMARY KEY,
    realm_id     TEXT NOT NULL REFERENCES realms (id) ON DELETE CASCADE,
    org_id       TEXT NOT NULL REFERENCES realm_orgs (id) ON DELETE CASCADE,
    name         TEXT NOT NULL,
    token_hash   BLOB NOT NULL UNIQUE,
    created_at   TEXT NOT NULL,
    expires_at   TEXT NOT NULL,
    last_used_at TEXT
);
CREATE INDEX realm_scim_tokens_org ON realm_scim_tokens (org_id);

-- People an organization's identity provider provisions (the SCIM id is the person's id).
CREATE TABLE realm_scim_users (
    realm_id    TEXT NOT NULL,
    org_id      TEXT NOT NULL REFERENCES realm_orgs (id) ON DELETE CASCADE,
    user_id     TEXT NOT NULL,
    user_name   TEXT NOT NULL,
    external_id TEXT,
    active      INTEGER NOT NULL CHECK (active IN (0, 1)),
    created_at  TEXT NOT NULL,
    updated_at  TEXT NOT NULL,
    PRIMARY KEY (org_id, user_id),
    UNIQUE (org_id, user_name),
    FOREIGN KEY (realm_id, user_id) REFERENCES realm_users (realm_id, id) ON DELETE CASCADE
);

CREATE TABLE realm_scim_groups (
    id           TEXT PRIMARY KEY,
    realm_id     TEXT NOT NULL REFERENCES realms (id) ON DELETE CASCADE,
    org_id       TEXT NOT NULL REFERENCES realm_orgs (id) ON DELETE CASCADE,
    display_name TEXT NOT NULL,
    external_id  TEXT,
    created_at   TEXT NOT NULL,
    updated_at   TEXT NOT NULL,
    UNIQUE (org_id, display_name)
);

CREATE TABLE realm_scim_group_members (
    realm_id TEXT NOT NULL,
    group_id TEXT NOT NULL REFERENCES realm_scim_groups (id) ON DELETE CASCADE,
    org_id   TEXT NOT NULL,
    user_id  TEXT NOT NULL,
    PRIMARY KEY (group_id, user_id),
    FOREIGN KEY (org_id, user_id) REFERENCES realm_scim_users (org_id, user_id) ON DELETE CASCADE
);
CREATE INDEX realm_scim_group_members_user ON realm_scim_group_members (org_id, user_id);
