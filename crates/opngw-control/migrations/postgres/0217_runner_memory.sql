-- PostgreSQL mirror of sqlite/0217_runner_memory.sql (ADR-0150).
-- The memory of each runner as it last measured it (M18 placement by memory budget): the memory
-- its workloads may use (its cgroup's limit, else the machine's) and what was available.
CREATE TABLE runner_memory (
    node_id TEXT COLLATE "C" PRIMARY KEY REFERENCES nodes (id) ON DELETE CASCADE,
    total_bytes BIGINT NOT NULL,
    available_bytes BIGINT NOT NULL,
    measured_at TEXT COLLATE "C" NOT NULL,
    updated_at TEXT COLLATE "C" NOT NULL
);
