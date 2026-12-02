-- SQLite databases (M19, ADR-0065): database nodes, databases and their tokens. SQLite cannot
-- change a CHECK constraint, so nodes and setup_keys are rebuilt with the new role as in 0068.
CREATE TABLE nodes_new (
    id                 TEXT PRIMARY KEY,
    name               TEXT NOT NULL UNIQUE,
    role               TEXT NOT NULL CHECK (role IN ('edge', 'gateway', 'runner', 'storage', 'database')),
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
    assignment_version INTEGER NOT NULL DEFAULT 0
);
INSERT INTO nodes_new SELECT id, name, role, token_hash, created_at, last_seen_at,
    software_version, reported_version, reported_sha256, report_ok, report_error, identity_keys,
    region, approved, setup_key_id, token_issued_at, next_token_hash, rotate_requested,
    edge_endpoint, assignment_version FROM nodes;
DROP TABLE nodes;
ALTER TABLE nodes_new RENAME TO nodes;
CREATE UNIQUE INDEX nodes_next_token_hash ON nodes (next_token_hash);

CREATE TABLE setup_keys_new (
    id                TEXT PRIMARY KEY,
    name              TEXT NOT NULL,
    role              TEXT NOT NULL CHECK (role IN ('edge', 'gateway', 'runner', 'storage', 'database')),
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

-- Names are unique per tenant; the node finds a database by its id.
CREATE TABLE databases (
    id         TEXT PRIMARY KEY,
    tenant_id  TEXT NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    name       TEXT NOT NULL,
    max_bytes  INTEGER NOT NULL,
    created_at TEXT NOT NULL,
    UNIQUE (tenant_id, name)
);

-- Tokens that may query a database; only their SHA-256 is stored (and handed to the nodes).
CREATE TABLE database_tokens (
    id          TEXT PRIMARY KEY,
    database_id TEXT NOT NULL REFERENCES databases (id) ON DELETE CASCADE,
    name        TEXT NOT NULL,
    token_hash  BLOB NOT NULL UNIQUE,
    created_at  TEXT NOT NULL
);
CREATE INDEX database_tokens_database ON database_tokens (database_id);

-- Increased by every change of databases and tokens, including cascades; database nodes receive
-- a new state when it grows.
CREATE TABLE database_version (
    id      INTEGER PRIMARY KEY CHECK (id = 1),
    version INTEGER NOT NULL
);
INSERT INTO database_version (id, version) VALUES (1, 0);
CREATE TRIGGER databases_insert AFTER INSERT ON databases
BEGIN UPDATE database_version SET version = version + 1 WHERE id = 1; END;
CREATE TRIGGER databases_update AFTER UPDATE ON databases
BEGIN UPDATE database_version SET version = version + 1 WHERE id = 1; END;
CREATE TRIGGER databases_delete AFTER DELETE ON databases
BEGIN UPDATE database_version SET version = version + 1 WHERE id = 1; END;
CREATE TRIGGER database_tokens_insert AFTER INSERT ON database_tokens
BEGIN UPDATE database_version SET version = version + 1 WHERE id = 1; END;
CREATE TRIGGER database_tokens_update AFTER UPDATE ON database_tokens
BEGIN UPDATE database_version SET version = version + 1 WHERE id = 1; END;
CREATE TRIGGER database_tokens_delete AFTER DELETE ON database_tokens
BEGIN UPDATE database_version SET version = version + 1 WHERE id = 1; END;
