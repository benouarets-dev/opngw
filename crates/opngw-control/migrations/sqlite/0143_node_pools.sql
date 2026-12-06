-- Node pools (ADR-0119 §5): desired state per provider, role and region; the reconciler keeps
-- `desired_count` provisioning jobs active and drains the newest nodes on scale down.
CREATE TABLE node_pools (
    id             TEXT PRIMARY KEY,
    name           TEXT NOT NULL UNIQUE,
    provider_id    TEXT NOT NULL,
    role           TEXT NOT NULL CHECK (role IN ('gateway', 'edge', 'runner')),
    region         TEXT,
    location       TEXT NOT NULL,
    size           TEXT NOT NULL,
    desired_count  INTEGER NOT NULL CHECK (desired_count BETWEEN 0 AND 50),
    drain_seconds  INTEGER NOT NULL CHECK (drain_seconds BETWEEN 0 AND 86400),
    created_at     TEXT NOT NULL,
    updated_at     TEXT NOT NULL
);
