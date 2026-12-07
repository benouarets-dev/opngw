-- PostgreSQL mirror of sqlite/0195_app_pairing_confirm.sql (ADR-0150).
-- ADR-0163 addendum "confirmed pairing": a scanned pairing code starts a pending app session that
-- becomes active only when the app picks the number the console shows.
ALTER TABLE app_logins ADD COLUMN status TEXT COLLATE "C" NOT NULL DEFAULT 'active'
    CHECK (status IN ('pending', 'active'));
ALTER TABLE app_logins ADD COLUMN paired_at TEXT COLLATE "C";

-- Pairing codes live on after the scan: the console follows them by id until confirmed.
DROP INDEX app_pairings_user;
DROP TABLE app_pairings;
CREATE TABLE app_pairings (
    id           TEXT COLLATE "C" PRIMARY KEY,
    code_hash    BYTEA NOT NULL UNIQUE,
    user_id      TEXT COLLATE "C" NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    client       TEXT COLLATE "C" NOT NULL CHECK (client IN ('app', 'authenticator')),
    surface      TEXT COLLATE "C" NOT NULL CHECK (surface IN ('console', 'platform', 'cli')),
    status       TEXT COLLATE "C" NOT NULL DEFAULT 'waiting'
        CHECK (status IN ('waiting', 'scanned', 'active', 'rejected', 'expired')),
    created_at   TEXT COLLATE "C" NOT NULL,
    expires_at   TEXT COLLATE "C" NOT NULL,
    app_login_id TEXT COLLATE "C" REFERENCES app_logins (id) ON DELETE SET NULL,
    device_name  TEXT COLLATE "C",
    number       BIGINT,
    numbers      TEXT COLLATE "C",
    scanned_at   TEXT COLLATE "C",
    confirm_by   TEXT COLLATE "C",
    answered_at  TEXT COLLATE "C"
);
CREATE INDEX app_pairings_user ON app_pairings (user_id, client, status);
CREATE INDEX app_pairings_login ON app_pairings (app_login_id);
