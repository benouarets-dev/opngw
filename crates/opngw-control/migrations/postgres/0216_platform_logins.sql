-- PostgreSQL mirror of sqlite/0215_platform_logins.sql (ADR-0150).
-- Logins of the command line tool on the platform surface (ADR-0089 addendum 2026-12-08):
-- `opngw login --platform`, approved by a platform admin in the platform console with a
-- confirmation in the opngw app. Only the SHA-256 of the token (`opngw_pt_…`) is kept. A login
-- ends after an hour without use (`expires_at`, moved on with each use) and at the latest at
-- `max_expires_at`; there is no refresh. Losing the platform admin role ends all of them.
CREATE TABLE platform_logins (
    id             TEXT COLLATE "C" PRIMARY KEY,
    token_hash     BYTEA NOT NULL UNIQUE,
    user_id        TEXT COLLATE "C" NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    client         TEXT COLLATE "C" NOT NULL,
    device_host    TEXT COLLATE "C",
    device_ip      TEXT COLLATE "C",
    created_at     TEXT COLLATE "C" NOT NULL,
    last_used_at   TEXT COLLATE "C",
    expires_at     TEXT COLLATE "C" NOT NULL,
    max_expires_at TEXT COLLATE "C" NOT NULL
);
CREATE INDEX platform_logins_user ON platform_logins (user_id);
