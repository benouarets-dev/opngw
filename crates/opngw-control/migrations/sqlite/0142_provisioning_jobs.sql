-- Provisioning jobs (ADR-0119 §3): one job creates one node through an infrastructure provider,
-- requested -> creating -> enrolling -> ready (-> draining) | failed -> cleaned. The setup key is
-- single-use; its secret is never stored here. `pool_id` is set for jobs of a node pool (§5).
CREATE TABLE provisioning_jobs (
    id            TEXT PRIMARY KEY,
    provider_id   TEXT NOT NULL,
    pool_id       TEXT,
    role          TEXT NOT NULL CHECK (role IN ('gateway', 'edge', 'runner')),
    region        TEXT,
    name          TEXT NOT NULL,
    location      TEXT NOT NULL,
    size          TEXT NOT NULL,
    state         TEXT NOT NULL CHECK (state IN
                    ('requested', 'creating', 'enrolling', 'ready', 'draining', 'failed', 'cleaned')),
    setup_key_id  TEXT,
    machine_id    TEXT,
    node_id       TEXT,
    error         TEXT,
    attempts      INTEGER NOT NULL DEFAULT 0,
    drain_until   TEXT,
    created_at    TEXT NOT NULL,
    updated_at    TEXT NOT NULL
);
CREATE INDEX provisioning_jobs_state ON provisioning_jobs (state);
CREATE INDEX provisioning_jobs_pool ON provisioning_jobs (pool_id, state);
CREATE INDEX provisioning_jobs_created ON provisioning_jobs (created_at DESC);
