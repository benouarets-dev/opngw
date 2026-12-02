-- Logins at the organization registries (ADR-0077): refresh tokens the docker CLI keeps as its
-- identity token. Only the SHA-256 of the token is stored. A login made with a management token
-- keeps that token's limits and ends with it.
CREATE TABLE registry_logins (
    id                  TEXT PRIMARY KEY,
    token_hash          BLOB NOT NULL UNIQUE,
    user_id             TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    management_token_id TEXT REFERENCES management_tokens (id) ON DELETE CASCADE,
    label               TEXT NOT NULL,
    created_at          TEXT NOT NULL,
    last_used_at        TEXT,
    expires_at          TEXT NOT NULL
);
CREATE INDEX registry_logins_user ON registry_logins (user_id);
