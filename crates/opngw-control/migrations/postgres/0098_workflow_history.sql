-- PostgreSQL mirror of sqlite/0098_workflow_history.sql (ADR-0150).
-- The history of a workflow instance (ADR-0087 addendum): what happened to it, in order, for the
-- console's run view. It goes with the instance (30 days after the instance ended); the newest
-- 2000 entries per instance are kept.
CREATE TABLE workflow_history (
    instance_id TEXT COLLATE "C" NOT NULL REFERENCES workflow_instances (id) ON DELETE CASCADE,
    seq         BIGINT NOT NULL,
    at          TEXT COLLATE "C" NOT NULL,
    -- created, call, step, sleeping, waiting, retrying, complete, errored, terminated, paused,
    -- resumed, restarted, retried, event
    type        TEXT COLLATE "C" NOT NULL,
    step        TEXT COLLATE "C",
    -- JSON
    detail      TEXT COLLATE "C",
    PRIMARY KEY (instance_id, seq)
);
