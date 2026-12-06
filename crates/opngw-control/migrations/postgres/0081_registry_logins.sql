-- PostgreSQL mirror of sqlite/0081_registry_logins.sql (ADR-0150).
-- Logins at the organization registries (ADR-0077): refresh tokens the docker CLI keeps as its
-- identity token. Only the SHA-256 of the token is stored. A login made with a management token
-- keeps that token's limits and ends with it.
CREATE TABLE registry_logins (
    id                  TEXT COLLATE "C" PRIMARY KEY,
    token_hash          BYTEA NOT NULL UNIQUE,
    user_id             TEXT COLLATE "C" NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    management_token_id TEXT COLLATE "C" REFERENCES management_tokens (id) ON DELETE CASCADE,
    label               TEXT COLLATE "C" NOT NULL,
    created_at          TEXT COLLATE "C" NOT NULL,
    last_used_at        TEXT COLLATE "C",
    expires_at          TEXT COLLATE "C" NOT NULL
);
CREATE INDEX registry_logins_user ON registry_logins (user_id);
