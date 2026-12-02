-- Setup keys for joining nodes (PLAN §6.5) and node credential rotation.
CREATE TABLE setup_keys (
    id                TEXT PRIMARY KEY,
    name              TEXT NOT NULL,
    role              TEXT NOT NULL CHECK (role IN ('edge', 'gateway')),
    region            TEXT,
    secret_hash       BLOB NOT NULL UNIQUE,
    expires_at        TEXT NOT NULL,
    max_uses          INTEGER NOT NULL CHECK (max_uses > 0),
    uses              INTEGER NOT NULL DEFAULT 0,
    requires_approval INTEGER NOT NULL DEFAULT 0,
    revoked_at        TEXT,
    created_at        TEXT NOT NULL
);

ALTER TABLE nodes ADD COLUMN region TEXT;
-- 0 until an administrator approves a node that joined with an approval-requiring key.
ALTER TABLE nodes ADD COLUMN approved INTEGER NOT NULL DEFAULT 1;
ALTER TABLE nodes ADD COLUMN setup_key_id TEXT;
ALTER TABLE nodes ADD COLUMN token_issued_at TEXT;
-- Rotated token handed out but not used yet; the first use replaces token_hash.
ALTER TABLE nodes ADD COLUMN next_token_hash BLOB;
ALTER TABLE nodes ADD COLUMN rotate_requested INTEGER NOT NULL DEFAULT 0;
CREATE UNIQUE INDEX nodes_next_token_hash ON nodes (next_token_hash);
