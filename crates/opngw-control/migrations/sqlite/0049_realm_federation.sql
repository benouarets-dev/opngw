CREATE TABLE realm_providers (
    id            TEXT PRIMARY KEY,
    realm_id      TEXT NOT NULL REFERENCES realms (id) ON DELETE CASCADE,
    name          TEXT NOT NULL,
    issuer        TEXT NOT NULL,
    client_id     TEXT NOT NULL,
    client_secret BLOB,
    sign_up       BOOLEAN NOT NULL,
    UNIQUE (realm_id, id),
    UNIQUE (realm_id, issuer, client_id)
);

CREATE TABLE realm_federated_identities (
    realm_id    TEXT NOT NULL,
    provider_id TEXT NOT NULL,
    subject     TEXT NOT NULL,
    user_id     TEXT NOT NULL,
    PRIMARY KEY (provider_id, subject),
    UNIQUE (provider_id, user_id),
    FOREIGN KEY (realm_id, provider_id) REFERENCES realm_providers (realm_id, id) ON DELETE CASCADE,
    FOREIGN KEY (realm_id, user_id) REFERENCES realm_users (realm_id, id) ON DELETE CASCADE
);

CREATE TABLE realm_federation_requests (
    state_hash   BLOB PRIMARY KEY,
    realm_id     TEXT NOT NULL,
    provider_id  TEXT NOT NULL,
    browser_hash BLOB NOT NULL,
    request_id   TEXT REFERENCES realm_requests (id) ON DELETE CASCADE,
    nonce        TEXT NOT NULL,
    verifier     TEXT NOT NULL,
    invitation   BLOB,
    expires_at   TEXT NOT NULL,
    FOREIGN KEY (realm_id, provider_id) REFERENCES realm_providers (realm_id, id) ON DELETE CASCADE
);
CREATE INDEX realm_federation_requests_expiry ON realm_federation_requests (expires_at);
