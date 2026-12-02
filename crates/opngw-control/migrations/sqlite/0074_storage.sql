-- Object storage (M19, ADR-0061): storage nodes, buckets and access keys. SQLite cannot change a
-- CHECK constraint, so nodes and setup_keys are rebuilt with the new role as in 0068.
CREATE TABLE nodes_new (
    id                 TEXT PRIMARY KEY,
    name               TEXT NOT NULL UNIQUE,
    role               TEXT NOT NULL CHECK (role IN ('edge', 'gateway', 'runner', 'storage')),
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
    role              TEXT NOT NULL CHECK (role IN ('edge', 'gateway', 'runner', 'storage')),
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

-- Bucket names are unique in the installation (path-style S3 addressing). The data key that
-- encrypts the bucket's objects on the storage nodes is sealed with the vault
-- ("storage-bucket:<id>").
CREATE TABLE storage_buckets (
    id         TEXT PRIMARY KEY,
    tenant_id  TEXT NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    name       TEXT NOT NULL UNIQUE,
    sealed_key BLOB NOT NULL,
    created_at TEXT NOT NULL
);
CREATE INDEX storage_buckets_tenant ON storage_buckets (tenant_id);

-- S3 access keys: the id is the access key id, the secret is sealed ("storage-key:<id>").
-- A key without rows in storage_key_buckets and all_buckets = 0 reaches no bucket.
CREATE TABLE storage_keys (
    id            TEXT PRIMARY KEY,
    tenant_id     TEXT NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    name          TEXT NOT NULL,
    sealed_secret BLOB NOT NULL,
    write         INTEGER NOT NULL,
    all_buckets   INTEGER NOT NULL,
    created_at    TEXT NOT NULL
);
CREATE INDEX storage_keys_tenant ON storage_keys (tenant_id);

CREATE TABLE storage_key_buckets (
    key_id    TEXT NOT NULL REFERENCES storage_keys (id) ON DELETE CASCADE,
    bucket_id TEXT NOT NULL REFERENCES storage_buckets (id) ON DELETE CASCADE,
    PRIMARY KEY (key_id, bucket_id)
);
CREATE INDEX storage_key_buckets_bucket ON storage_key_buckets (bucket_id);

-- Increased by every change of buckets or keys, including the cascades of a removed tenant;
-- storage nodes receive a new state when it grows.
CREATE TABLE storage_version (
    id      INTEGER PRIMARY KEY CHECK (id = 1),
    version INTEGER NOT NULL
);
INSERT INTO storage_version (id, version) VALUES (1, 0);
CREATE TRIGGER storage_buckets_insert AFTER INSERT ON storage_buckets
BEGIN UPDATE storage_version SET version = version + 1 WHERE id = 1; END;
CREATE TRIGGER storage_buckets_update AFTER UPDATE ON storage_buckets
BEGIN UPDATE storage_version SET version = version + 1 WHERE id = 1; END;
CREATE TRIGGER storage_buckets_delete AFTER DELETE ON storage_buckets
BEGIN UPDATE storage_version SET version = version + 1 WHERE id = 1; END;
CREATE TRIGGER storage_keys_insert AFTER INSERT ON storage_keys
BEGIN UPDATE storage_version SET version = version + 1 WHERE id = 1; END;
CREATE TRIGGER storage_keys_update AFTER UPDATE ON storage_keys
BEGIN UPDATE storage_version SET version = version + 1 WHERE id = 1; END;
CREATE TRIGGER storage_keys_delete AFTER DELETE ON storage_keys
BEGIN UPDATE storage_version SET version = version + 1 WHERE id = 1; END;
CREATE TRIGGER storage_key_buckets_insert AFTER INSERT ON storage_key_buckets
BEGIN UPDATE storage_version SET version = version + 1 WHERE id = 1; END;
CREATE TRIGGER storage_key_buckets_update AFTER UPDATE ON storage_key_buckets
BEGIN UPDATE storage_version SET version = version + 1 WHERE id = 1; END;
CREATE TRIGGER storage_key_buckets_delete AFTER DELETE ON storage_key_buckets
BEGIN UPDATE storage_version SET version = version + 1 WHERE id = 1; END;
