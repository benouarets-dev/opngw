-- no-transaction
-- Builder nodes (M18, ADR-0167): the node role `builder`. SQLite cannot change a CHECK
-- constraint, so nodes and setup_keys are rebuilt as in 0181 (with 0183's connected_instance).
-- Storage placements, replication states and runner runtimes reference nodes with ON DELETE
-- CASCADE: while foreign keys are enforced, dropping nodes would delete their rows. The rebuild
-- therefore runs outside sqlx's transaction with foreign keys off, in its own transaction (as
-- 0210); the references keep pointing at "nodes" and the ids are copied unchanged.
PRAGMA foreign_keys = OFF;
BEGIN IMMEDIATE;
CREATE TABLE nodes_new (
    id                 TEXT PRIMARY KEY,
    name               TEXT NOT NULL UNIQUE,
    role               TEXT NOT NULL CHECK (role IN ('edge', 'gateway', 'runner', 'storage', 'database', 'media', 'builder')),
    token_hash         BLOB NOT NULL UNIQUE,
    created_at         TEXT NOT NULL,
    last_seen_at       TEXT,
    software_version   TEXT,
    reported_version   INTEGER,
    reported_sha256    BLOB,
    report_ok          INTEGER,
    report_error       TEXT,
    identity_keys      TEXT NOT NULL DEFAULT '[]',
    region             TEXT,
    approved           INTEGER NOT NULL DEFAULT 1,
    setup_key_id       TEXT,
    token_issued_at    TEXT,
    next_token_hash    BLOB,
    rotate_requested   INTEGER NOT NULL DEFAULT 0,
    edge_endpoint      TEXT,
    assignment_version INTEGER NOT NULL DEFAULT 0,
    internal_address   TEXT,
    connected_instance TEXT
);
INSERT INTO nodes_new SELECT id, name, role, token_hash, created_at, last_seen_at,
    software_version, reported_version, reported_sha256, report_ok, report_error, identity_keys,
    region, approved, setup_key_id, token_issued_at, next_token_hash, rotate_requested,
    edge_endpoint, assignment_version, internal_address, connected_instance FROM nodes;
DROP TABLE nodes;
ALTER TABLE nodes_new RENAME TO nodes;
CREATE UNIQUE INDEX nodes_next_token_hash ON nodes (next_token_hash);

-- Dropping nodes dropped the triggers of 0136 (created again in 0181); they are created again.
CREATE TRIGGER database_nodes_insert AFTER INSERT ON nodes WHEN NEW.role = 'database'
BEGIN UPDATE database_version SET version = version + 1 WHERE id = 1; END;
CREATE TRIGGER database_nodes_update AFTER UPDATE OF approved, software_version ON nodes
WHEN NEW.role = 'database'
    AND (OLD.approved IS NOT NEW.approved OR OLD.software_version IS NOT NEW.software_version)
BEGIN UPDATE database_version SET version = version + 1 WHERE id = 1; END;
CREATE TRIGGER database_nodes_delete AFTER DELETE ON nodes WHEN OLD.role = 'database'
BEGIN UPDATE database_version SET version = version + 1 WHERE id = 1; END;

CREATE TABLE setup_keys_new (
    id                TEXT PRIMARY KEY,
    name              TEXT NOT NULL,
    role              TEXT NOT NULL CHECK (role IN ('edge', 'gateway', 'runner', 'storage', 'database', 'media', 'builder')),
    region            TEXT,
    secret_hash       BLOB NOT NULL UNIQUE,
    expires_at        TEXT NOT NULL,
    max_uses          INTEGER NOT NULL CHECK (max_uses > 0),
    uses              INTEGER NOT NULL DEFAULT 0,
    requires_approval INTEGER NOT NULL DEFAULT 0,
    revoked_at        TEXT,
    created_at        TEXT NOT NULL
);
INSERT INTO setup_keys_new SELECT id, name, role, region, secret_hash, expires_at, max_uses, uses,
    requires_approval, revoked_at, created_at FROM setup_keys;
DROP TABLE setup_keys;
ALTER TABLE setup_keys_new RENAME TO setup_keys;
PRAGMA foreign_key_check;
COMMIT;
PRAGMA foreign_keys = ON;
