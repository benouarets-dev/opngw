-- Logins of the command line tool on the platform surface (ADR-0089 addendum 2026-12-08):
-- `opngw login --platform`, approved by a platform admin in the platform console with a
-- confirmation in the opngw app. Only the SHA-256 of the token (`opngw_pt_…`) is kept. A login
-- ends after an hour without use (`expires_at`, moved on with each use) and at the latest at
-- `max_expires_at`; there is no refresh. Losing the platform admin role ends all of them.
CREATE TABLE platform_logins (
    id             TEXT PRIMARY KEY,
    token_hash     BLOB NOT NULL UNIQUE,
    user_id        TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    client         TEXT NOT NULL,
    device_host    TEXT,
    device_ip      TEXT,
    created_at     TEXT NOT NULL,
    last_used_at   TEXT,
    expires_at     TEXT NOT NULL,
    max_expires_at TEXT NOT NULL
);
CREATE INDEX platform_logins_user ON platform_logins (user_id);
