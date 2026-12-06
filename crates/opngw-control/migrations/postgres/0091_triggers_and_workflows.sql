-- PostgreSQL mirror of sqlite/0091_triggers_and_workflows.sql (ADR-0150).
-- Workflows and cron on demand (ADR-0087).

-- Every fire of a cron trigger, once: the primary key decides which control plane fires it.
CREATE TABLE cron_runs (
    application_id TEXT COLLATE "C" NOT NULL REFERENCES applications (id) ON DELETE CASCADE,
    environment    TEXT COLLATE "C" NOT NULL,
    component      TEXT COLLATE "C" NOT NULL,
    cron           TEXT COLLATE "C" NOT NULL,
    -- The minute it fires for (RFC 3339, UTC).
    scheduled_at   TEXT COLLATE "C" NOT NULL,
    tenant_id      TEXT COLLATE "C" NOT NULL,
    status         TEXT COLLATE "C" NOT NULL CHECK (status IN ('running', 'succeeded', 'failed')),
    started_at     TEXT COLLATE "C" NOT NULL,
    finished_at    TEXT COLLATE "C",
    duration_ms    BIGINT,
    -- The component's HTTP status; NULL when it did not answer.
    http_status    BIGINT,
    error          TEXT COLLATE "C",
    -- The workflow instance a fire of a workflow component started.
    instance_id    TEXT COLLATE "C",
    PRIMARY KEY (application_id, environment, component, cron, scheduled_at)
);
CREATE INDEX cron_runs_started ON cron_runs (application_id, started_at);

-- Components that run only on demand (kind: workflow): the runner's assignment holds their
-- workloads only while `until` is set (it is cleared when it has passed).
CREATE TABLE component_demand (
    application_id TEXT COLLATE "C" NOT NULL REFERENCES applications (id) ON DELETE CASCADE,
    environment    TEXT COLLATE "C" NOT NULL,
    component      TEXT COLLATE "C" NOT NULL,
    node_id        TEXT COLLATE "C" NOT NULL,
    until          TEXT COLLATE "C",
    PRIMARY KEY (application_id, environment, component)
);

-- Why a sleeping environment was woken: 'request' (a gateway held one) or 'invocation' (a cron
-- fire or a workflow step; it sleeps again soon after its invocations end).
ALTER TABLE environment_scale ADD COLUMN woken_for TEXT COLLATE "C";
-- Invocations of the environment's components in flight, and when the last one ended.
ALTER TABLE environment_scale ADD COLUMN invocations BIGINT NOT NULL DEFAULT 0;
ALTER TABLE environment_scale ADD COLUMN invoked_at TEXT COLLATE "C";

CREATE TABLE workflow_instances (
    id             TEXT COLLATE "C" PRIMARY KEY,
    tenant_id      TEXT COLLATE "C" NOT NULL,
    application_id TEXT COLLATE "C" NOT NULL REFERENCES applications (id) ON DELETE CASCADE,
    environment    TEXT COLLATE "C" NOT NULL,
    workflow       TEXT COLLATE "C" NOT NULL,
    status         TEXT COLLATE "C" NOT NULL CHECK (status IN ('queued', 'running', 'sleeping', 'waiting',
                       'retrying', 'complete', 'errored', 'terminated')),
    params         TEXT COLLATE "C" NOT NULL,
    output         TEXT COLLATE "C",
    error          TEXT COLLATE "C",
    -- Failed calls of the current piece of work (the call itself, not a step).
    attempt        BIGINT NOT NULL DEFAULT 0,
    -- When the engine calls it next (queued, sleeping, retrying, waiting for a timeout).
    next_at        TEXT COLLATE "C",
    -- The step and event type it waits for.
    wait_step      TEXT COLLATE "C",
    wait_event     TEXT COLLATE "C",
    -- A call in flight holds the instance until then.
    lease_until    TEXT COLLATE "C",
    created_by     TEXT COLLATE "C",
    created_at     TEXT COLLATE "C" NOT NULL,
    updated_at     TEXT COLLATE "C" NOT NULL,
    finished_at    TEXT COLLATE "C"
);
CREATE INDEX workflow_instances_due ON workflow_instances (status, next_at);
CREATE INDEX workflow_instances_list
    ON workflow_instances (application_id, environment, workflow, created_at);

CREATE TABLE workflow_steps (
    instance_id TEXT COLLATE "C" NOT NULL REFERENCES workflow_instances (id) ON DELETE CASCADE,
    seq         BIGINT NOT NULL,
    name        TEXT COLLATE "C" NOT NULL,
    status      TEXT COLLATE "C" NOT NULL CHECK (status IN ('complete', 'failed', 'sleeping', 'waiting')),
    output      TEXT COLLATE "C",
    error       TEXT COLLATE "C",
    attempts    BIGINT NOT NULL DEFAULT 0,
    started_at  TEXT COLLATE "C" NOT NULL,
    finished_at TEXT COLLATE "C",
    PRIMARY KEY (instance_id, seq),
    UNIQUE (instance_id, name)
);

CREATE TABLE workflow_events (
    id          TEXT COLLATE "C" PRIMARY KEY,
    instance_id TEXT COLLATE "C" NOT NULL REFERENCES workflow_instances (id) ON DELETE CASCADE,
    type        TEXT COLLATE "C" NOT NULL,
    payload     TEXT COLLATE "C" NOT NULL,
    created_at  TEXT COLLATE "C" NOT NULL,
    consumed_at TEXT COLLATE "C"
);
CREATE INDEX workflow_events_instance ON workflow_events (instance_id, type, consumed_at);
