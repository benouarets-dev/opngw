-- The memory of each runner as it last measured it (M18 placement by memory budget): the memory
-- its workloads may use (its cgroup's limit, else the machine's) and what was available.
CREATE TABLE runner_memory (
    node_id TEXT PRIMARY KEY REFERENCES nodes (id) ON DELETE CASCADE,
    total_bytes INTEGER NOT NULL,
    available_bytes INTEGER NOT NULL,
    measured_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
