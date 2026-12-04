-- Workflows and cron on demand (ADR-0087).

-- Every fire of a cron trigger, once: the primary key decides which control plane fires it.
CREATE TABLE cron_runs (
    application_id TEXT NOT NULL REFERENCES applications (id) ON DELETE CASCADE,
    environment    TEXT NOT NULL,
    component      TEXT NOT NULL,
    cron           TEXT NOT NULL,
    -- The minute it fires for (RFC 3339, UTC).
    scheduled_at   TEXT NOT NULL,
    tenant_id      TEXT NOT NULL,
    status         TEXT NOT NULL CHECK (status IN ('running', 'succeeded', 'failed')),
    started_at     TEXT NOT NULL,
    finished_at    TEXT,
    duration_ms    INTEGER,
    -- The component's HTTP status; NULL when it did not answer.
    http_status    INTEGER,
    error          TEXT,
    -- The workflow instance a fire of a workflow component started.
    instance_id    TEXT,
    PRIMARY KEY (application_id, environment, component, cron, scheduled_at)
);
CREATE INDEX cron_runs_started ON cron_runs (application_id, started_at);

-- Components that run only on demand (kind: workflow): the runner's assignment holds their
-- workloads only while `until` is set (it is cleared when it has passed).
CREATE TABLE component_demand (
    application_id TEXT NOT NULL REFERENCES applications (id) ON DELETE CASCADE,
    environment    TEXT NOT NULL,
    component      TEXT NOT NULL,
    node_id        TEXT NOT NULL,
    until          TEXT,
    PRIMARY KEY (application_id, environment, component)
);

-- Why a sleeping environment was woken: 'request' (a gateway held one) or 'invocation' (a cron
-- fire or a workflow step; it sleeps again soon after its invocations end).
ALTER TABLE environment_scale ADD COLUMN woken_for TEXT;
-- Invocations of the environment's components in flight, and when the last one ended.
ALTER TABLE environment_scale ADD COLUMN invocations INTEGER NOT NULL DEFAULT 0;
ALTER TABLE environment_scale ADD COLUMN invoked_at TEXT;

CREATE TABLE workflow_instances (
    id             TEXT PRIMARY KEY,
    tenant_id      TEXT NOT NULL,
    application_id TEXT NOT NULL REFERENCES applications (id) ON DELETE CASCADE,
    environment    TEXT NOT NULL,
    workflow       TEXT NOT NULL,
    status         TEXT NOT NULL CHECK (status IN ('queued', 'running', 'sleeping', 'waiting',
                       'retrying', 'complete', 'errored', 'terminated')),
    params         TEXT NOT NULL,
    output         TEXT,
    error          TEXT,
    -- Failed calls of the current piece of work (the call itself, not a step).
    attempt        INTEGER NOT NULL DEFAULT 0,
    -- When the engine calls it next (queued, sleeping, retrying, waiting for a timeout).
    next_at        TEXT,
    -- The step and event type it waits for.
    wait_step      TEXT,
    wait_event     TEXT,
    -- A call in flight holds the instance until then.
    lease_until    TEXT,
    created_by     TEXT,
    created_at     TEXT NOT NULL,
    updated_at     TEXT NOT NULL,
    finished_at    TEXT
);
CREATE INDEX workflow_instances_due ON workflow_instances (status, next_at);
CREATE INDEX workflow_instances_list
    ON workflow_instances (application_id, environment, workflow, created_at);

CREATE TABLE workflow_steps (
    instance_id TEXT NOT NULL REFERENCES workflow_instances (id) ON DELETE CASCADE,
    seq         INTEGER NOT NULL,
    name        TEXT NOT NULL,
    status      TEXT NOT NULL CHECK (status IN ('complete', 'failed', 'sleeping', 'waiting')),
    output      TEXT,
    error       TEXT,
    attempts    INTEGER NOT NULL DEFAULT 0,
    started_at  TEXT NOT NULL,
    finished_at TEXT,
    PRIMARY KEY (instance_id, seq),
    UNIQUE (instance_id, name)
);

CREATE TABLE workflow_events (
    id          TEXT PRIMARY KEY,
    instance_id TEXT NOT NULL REFERENCES workflow_instances (id) ON DELETE CASCADE,
    type        TEXT NOT NULL,
    payload     TEXT NOT NULL,
    created_at  TEXT NOT NULL,
    consumed_at TEXT
);
CREATE INDEX workflow_events_instance ON workflow_events (instance_id, type, consumed_at);
