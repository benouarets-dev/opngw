-- PostgreSQL mirror of sqlite/0025_setup_keys.sql (ADR-0150).
-- Setup keys for joining nodes (PLAN §6.5) and node credential rotation.
CREATE TABLE setup_keys (
    id                TEXT COLLATE "C" PRIMARY KEY,
    name              TEXT COLLATE "C" NOT NULL,
    role              TEXT COLLATE "C" NOT NULL CHECK (role IN ('edge', 'gateway')),
    region            TEXT COLLATE "C",
    secret_hash       BYTEA NOT NULL UNIQUE,
    expires_at        TEXT COLLATE "C" NOT NULL,
    max_uses          BIGINT NOT NULL CHECK (max_uses > 0),
    uses              BIGINT NOT NULL DEFAULT 0,
    requires_approval BIGINT NOT NULL DEFAULT 0,
    revoked_at        TEXT COLLATE "C",
    created_at        TEXT COLLATE "C" NOT NULL
);

ALTER TABLE nodes ADD COLUMN region TEXT COLLATE "C";
-- 0 until an administrator approves a node that joined with an approval-requiring key.
ALTER TABLE nodes ADD COLUMN approved BIGINT NOT NULL DEFAULT 1;
ALTER TABLE nodes ADD COLUMN setup_key_id TEXT COLLATE "C";
ALTER TABLE nodes ADD COLUMN token_issued_at TEXT COLLATE "C";
-- Rotated token handed out but not used yet; the first use replaces token_hash.
ALTER TABLE nodes ADD COLUMN next_token_hash BYTEA;
ALTER TABLE nodes ADD COLUMN rotate_requested BIGINT NOT NULL DEFAULT 0;
CREATE UNIQUE INDEX nodes_next_token_hash ON nodes (next_token_hash);
