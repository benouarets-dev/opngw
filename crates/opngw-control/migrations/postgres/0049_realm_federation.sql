-- PostgreSQL mirror of sqlite/0049_realm_federation.sql (ADR-0150).
CREATE TABLE realm_providers (
    id            TEXT COLLATE "C" PRIMARY KEY,
    realm_id      TEXT COLLATE "C" NOT NULL REFERENCES realms (id) ON DELETE CASCADE,
    name          TEXT COLLATE "C" NOT NULL,
    issuer        TEXT COLLATE "C" NOT NULL,
    client_id     TEXT COLLATE "C" NOT NULL,
    client_secret BYTEA,
    sign_up       BIGINT NOT NULL,
    UNIQUE (realm_id, id),
    UNIQUE (realm_id, issuer, client_id)
);

CREATE TABLE realm_federated_identities (
    realm_id    TEXT COLLATE "C" NOT NULL,
    provider_id TEXT COLLATE "C" NOT NULL,
    subject     TEXT COLLATE "C" NOT NULL,
    user_id     TEXT COLLATE "C" NOT NULL,
    PRIMARY KEY (provider_id, subject),
    UNIQUE (provider_id, user_id),
    FOREIGN KEY (realm_id, provider_id) REFERENCES realm_providers (realm_id, id) ON DELETE CASCADE,
    FOREIGN KEY (realm_id, user_id) REFERENCES realm_users (realm_id, id) ON DELETE CASCADE
);

CREATE TABLE realm_federation_requests (
    state_hash   BYTEA PRIMARY KEY,
    realm_id     TEXT COLLATE "C" NOT NULL,
    provider_id  TEXT COLLATE "C" NOT NULL,
    browser_hash BYTEA NOT NULL,
    request_id   TEXT COLLATE "C" REFERENCES realm_requests (id) ON DELETE CASCADE,
    nonce        TEXT COLLATE "C" NOT NULL,
    verifier     TEXT COLLATE "C" NOT NULL,
    invitation   BYTEA,
    expires_at   TEXT COLLATE "C" NOT NULL,
    FOREIGN KEY (realm_id, provider_id) REFERENCES realm_providers (realm_id, id) ON DELETE CASCADE
);
CREATE INDEX realm_federation_requests_expiry ON realm_federation_requests (expires_at);
