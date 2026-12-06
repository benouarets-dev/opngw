-- PostgreSQL mirror of sqlite/0143_node_pools.sql (ADR-0150).
-- Node pools (ADR-0119 §5): desired state per provider, role and region; the reconciler keeps
-- `desired_count` provisioning jobs active and drains the newest nodes on scale down.
CREATE TABLE node_pools (
    id             TEXT COLLATE "C" PRIMARY KEY,
    name           TEXT COLLATE "C" NOT NULL UNIQUE,
    provider_id    TEXT COLLATE "C" NOT NULL,
    role           TEXT COLLATE "C" NOT NULL CHECK (role IN ('gateway', 'edge', 'runner')),
    region         TEXT COLLATE "C",
    location       TEXT COLLATE "C" NOT NULL,
    size           TEXT COLLATE "C" NOT NULL,
    desired_count  BIGINT NOT NULL CHECK (desired_count BETWEEN 0 AND 50),
    drain_seconds  BIGINT NOT NULL CHECK (drain_seconds BETWEEN 0 AND 86400),
    created_at     TEXT COLLATE "C" NOT NULL,
    updated_at     TEXT COLLATE "C" NOT NULL
);
