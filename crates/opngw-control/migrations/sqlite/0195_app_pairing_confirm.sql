-- ADR-0163 addendum "confirmed pairing": a scanned pairing code starts a pending app session that
-- becomes active only when the app picks the number the console shows.
ALTER TABLE app_logins ADD COLUMN status TEXT NOT NULL DEFAULT 'active'
    CHECK (status IN ('pending', 'active'));
ALTER TABLE app_logins ADD COLUMN paired_at TEXT;

-- Pairing codes live on after the scan: the console follows them by id until confirmed.
DROP INDEX app_pairings_user;
DROP TABLE app_pairings;
CREATE TABLE app_pairings (
    id           TEXT PRIMARY KEY,
    code_hash    BLOB NOT NULL UNIQUE,
    user_id      TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    client       TEXT NOT NULL CHECK (client IN ('app', 'authenticator')),
    surface      TEXT NOT NULL CHECK (surface IN ('console', 'platform', 'cli')),
    status       TEXT NOT NULL DEFAULT 'waiting'
        CHECK (status IN ('waiting', 'scanned', 'active', 'rejected', 'expired')),
    created_at   TEXT NOT NULL,
    expires_at   TEXT NOT NULL,
    app_login_id TEXT REFERENCES app_logins (id) ON DELETE SET NULL,
    device_name  TEXT,
    number       INTEGER,
    numbers      TEXT,
    scanned_at   TEXT,
    confirm_by   TEXT,
    answered_at  TEXT
);
CREATE INDEX app_pairings_user ON app_pairings (user_id, client, status);
CREATE INDEX app_pairings_login ON app_pairings (app_login_id);
