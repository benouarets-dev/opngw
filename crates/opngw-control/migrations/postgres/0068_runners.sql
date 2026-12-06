-- PostgreSQL mirror of sqlite/0068_runners.sql (ADR-0150).
-- Runner nodes for hosted applications (M18, ADR-0053). SQLite cannot change a CHECK constraint,
-- so nodes and setup_keys are rebuilt with the new role; no table references either of them.
-- SQLite rebuilds both tables; here the role checks are replaced in place.
ALTER TABLE nodes DROP CONSTRAINT nodes_role_check;
ALTER TABLE nodes ADD CONSTRAINT nodes_role_check CHECK (role IN ('edge', 'gateway', 'runner'));
-- Runners: version of the assigned workloads, increased with every change.
ALTER TABLE nodes ADD COLUMN assignment_version BIGINT NOT NULL DEFAULT 0;

ALTER TABLE setup_keys DROP CONSTRAINT setup_keys_role_check;
ALTER TABLE setup_keys ADD CONSTRAINT setup_keys_role_check CHECK (role IN ('edge', 'gateway', 'runner'));

-- Desired state of a runner: one row per workload (component of an application environment),
-- `spec` is the JSON of opngw_core::workload::Workload. Removed with the application; a removed
-- runner node takes its rows with it (store).
CREATE TABLE runner_workloads (
    id             TEXT COLLATE "C" PRIMARY KEY,
    node_id        TEXT COLLATE "C" NOT NULL,
    tenant_id      TEXT COLLATE "C" NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    application_id TEXT COLLATE "C" NOT NULL REFERENCES applications (id) ON DELETE CASCADE,
    spec           TEXT COLLATE "C" NOT NULL,
    updated_at     TEXT COLLATE "C" NOT NULL
);
CREATE INDEX runner_workloads_node ON runner_workloads (node_id);
CREATE INDEX runner_workloads_application ON runner_workloads (application_id);

-- What a runner last reported per container (replaced with every report).
CREATE TABLE runner_containers (
    node_id     TEXT COLLATE "C" NOT NULL,
    workload_id TEXT COLLATE "C" NOT NULL,
    replica     BIGINT NOT NULL,
    state       TEXT COLLATE "C" NOT NULL,
    fingerprint TEXT COLLATE "C" NOT NULL,
    address     TEXT COLLATE "C",
    exit_code   BIGINT,
    message     TEXT COLLATE "C",
    updated_at  TEXT COLLATE "C" NOT NULL,
    PRIMARY KEY (node_id, workload_id, replica)
);
