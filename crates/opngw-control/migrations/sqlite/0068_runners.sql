-- Runner nodes for hosted applications (M18, ADR-0053). SQLite cannot change a CHECK constraint,
-- so nodes and setup_keys are rebuilt with the new role; no table references either of them.
CREATE TABLE nodes_new (
    id                 TEXT PRIMARY KEY,
    name               TEXT NOT NULL UNIQUE,
    role               TEXT NOT NULL CHECK (role IN ('edge', 'gateway', 'runner')),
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
    -- Runners: version of the assigned workloads, increased with every change.
    assignment_version INTEGER NOT NULL DEFAULT 0
);
INSERT INTO nodes_new (id, name, role, token_hash, created_at, last_seen_at, software_version,
    reported_version, reported_sha256, report_ok, report_error, identity_keys, region, approved,
    setup_key_id, token_issued_at, next_token_hash, rotate_requested, edge_endpoint)
SELECT id, name, role, token_hash, created_at, last_seen_at, software_version, reported_version,
    reported_sha256, report_ok, report_error, identity_keys, region, approved, setup_key_id,
    token_issued_at, next_token_hash, rotate_requested, edge_endpoint
FROM nodes;
DROP TABLE nodes;
ALTER TABLE nodes_new RENAME TO nodes;
CREATE UNIQUE INDEX nodes_next_token_hash ON nodes (next_token_hash);

CREATE TABLE setup_keys_new (
    id                TEXT PRIMARY KEY,
    name              TEXT NOT NULL,
    role              TEXT NOT NULL CHECK (role IN ('edge', 'gateway', 'runner')),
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

-- Desired state of a runner: one row per workload (component of an application environment),
-- `spec` is the JSON of opngw_core::workload::Workload. Removed with the application; a removed
-- runner node takes its rows with it (store).
CREATE TABLE runner_workloads (
    id             TEXT PRIMARY KEY,
    node_id        TEXT NOT NULL,
    tenant_id      TEXT NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    application_id TEXT NOT NULL REFERENCES applications (id) ON DELETE CASCADE,
    spec           TEXT NOT NULL,
    updated_at     TEXT NOT NULL
);
CREATE INDEX runner_workloads_node ON runner_workloads (node_id);
CREATE INDEX runner_workloads_application ON runner_workloads (application_id);

-- What a runner last reported per container (replaced with every report).
CREATE TABLE runner_containers (
    node_id     TEXT NOT NULL,
    workload_id TEXT NOT NULL,
    replica     INTEGER NOT NULL,
    state       TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    address     TEXT,
    exit_code   INTEGER,
    message     TEXT,
    updated_at  TEXT NOT NULL,
    PRIMARY KEY (node_id, workload_id, replica)
);
