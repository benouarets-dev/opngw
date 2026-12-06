-- PostgreSQL mirror of sqlite/0043_realm_totp.sql (ADR-0150).
-- Second factor of people in user directories who sign in with a password (ADR-0049).
CREATE TABLE realm_totp (
    user_id      TEXT COLLATE "C" PRIMARY KEY REFERENCES realm_users (id) ON DELETE CASCADE,
    secret       BYTEA NOT NULL,                -- sealed
    confirmed_at TEXT COLLATE "C",                         -- set once a code was entered
    last_step    BIGINT NOT NULL DEFAULT 0,   -- a code works once
    created_at   TEXT COLLATE "C" NOT NULL
);
