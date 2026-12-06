-- PostgreSQL mirror of sqlite/0004_recovery_codes.sql (ADR-0150).
-- One-time recovery codes for lost passkeys (replaces TOTP, see ADR-0009). Only SHA-256 hashes.
CREATE TABLE recovery_codes (
    user_id    TEXT COLLATE "C" NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    code_hash  BYTEA NOT NULL,
    created_at TEXT COLLATE "C" NOT NULL,
    used_at    TEXT COLLATE "C",
    PRIMARY KEY (user_id, code_hash)
);
