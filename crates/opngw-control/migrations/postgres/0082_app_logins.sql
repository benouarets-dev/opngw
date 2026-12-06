-- PostgreSQL mirror of sqlite/0082_app_logins.sql (ADR-0150).
-- Sign-ins of the mobile app (ADR-0078): app sessions used as bearer tokens (`opngw_app_…`). Only
-- the SHA-256 of the token is stored. The push token (Expo) and the events the person wants to hear
-- about belong to the login, so signing out of the app also ends its notifications.
CREATE TABLE app_logins (
    id           TEXT COLLATE "C" PRIMARY KEY,
    token_hash   BYTEA NOT NULL UNIQUE,
    user_id      TEXT COLLATE "C" NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    label        TEXT COLLATE "C" NOT NULL,
    created_at   TEXT COLLATE "C" NOT NULL,
    last_used_at TEXT COLLATE "C",
    expires_at   TEXT COLLATE "C" NOT NULL,
    push_token   TEXT COLLATE "C",
    push_events  TEXT COLLATE "C" NOT NULL DEFAULT '[]'
);
CREATE INDEX app_logins_user ON app_logins (user_id);
CREATE INDEX app_logins_push ON app_logins (push_token) WHERE push_token IS NOT NULL;
