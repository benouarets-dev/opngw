-- Second factor of people in user directories who sign in with a password (ADR-0049).
CREATE TABLE realm_totp (
    user_id      TEXT PRIMARY KEY REFERENCES realm_users (id) ON DELETE CASCADE,
    secret       BLOB NOT NULL,                -- sealed
    confirmed_at TEXT,                         -- set once a code was entered
    last_step    INTEGER NOT NULL DEFAULT 0,   -- a code works once
    created_at   TEXT NOT NULL
);
