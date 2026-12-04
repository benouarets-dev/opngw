-- The history of a workflow instance (ADR-0087 addendum): what happened to it, in order, for the
-- console's run view. It goes with the instance (30 days after the instance ended); the newest
-- 2000 entries per instance are kept.
CREATE TABLE workflow_history (
    instance_id TEXT NOT NULL REFERENCES workflow_instances (id) ON DELETE CASCADE,
    seq         INTEGER NOT NULL,
    at          TEXT NOT NULL,
    -- created, call, step, sleeping, waiting, retrying, complete, errored, terminated, paused,
    -- resumed, restarted, retried, event
    type        TEXT NOT NULL,
    step        TEXT,
    -- JSON
    detail      TEXT,
    PRIMARY KEY (instance_id, seq)
);
