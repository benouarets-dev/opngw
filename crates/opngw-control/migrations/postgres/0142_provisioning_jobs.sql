-- PostgreSQL mirror of sqlite/0142_provisioning_jobs.sql (ADR-0150).
-- Provisioning jobs (ADR-0119 §3): one job creates one node through an infrastructure provider,
-- requested -> creating -> enrolling -> ready (-> draining) | failed -> cleaned. The setup key is
-- single-use; its secret is never stored here. `pool_id` is set for jobs of a node pool (§5).
CREATE TABLE provisioning_jobs (
    id            TEXT COLLATE "C" PRIMARY KEY,
    provider_id   TEXT COLLATE "C" NOT NULL,
    pool_id       TEXT COLLATE "C",
    role          TEXT COLLATE "C" NOT NULL CHECK (role IN ('gateway', 'edge', 'runner')),
    region        TEXT COLLATE "C",
    name          TEXT COLLATE "C" NOT NULL,
    location      TEXT COLLATE "C" NOT NULL,
    size          TEXT COLLATE "C" NOT NULL,
    state         TEXT COLLATE "C" NOT NULL CHECK (state IN
                    ('requested', 'creating', 'enrolling', 'ready', 'draining', 'failed', 'cleaned')),
    setup_key_id  TEXT COLLATE "C",
    machine_id    TEXT COLLATE "C",
    node_id       TEXT COLLATE "C",
    error         TEXT COLLATE "C",
    attempts      BIGINT NOT NULL DEFAULT 0,
    drain_until   TEXT COLLATE "C",
    created_at    TEXT COLLATE "C" NOT NULL,
    updated_at    TEXT COLLATE "C" NOT NULL
);
CREATE INDEX provisioning_jobs_state ON provisioning_jobs (state);
CREATE INDEX provisioning_jobs_pool ON provisioning_jobs (pool_id, state);
CREATE INDEX provisioning_jobs_created ON provisioning_jobs (created_at DESC);
