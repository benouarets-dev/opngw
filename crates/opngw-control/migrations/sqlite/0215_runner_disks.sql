-- The disk of each runner as it last measured it (ADR-0169 addendum, requirement 3): the free
-- space of its file systems (`file_systems`, a JSON list of {path, total_bytes, available_bytes})
-- and the space of its volumes (`volumes`, a JSON list of {name, used_bytes}).
CREATE TABLE runner_disks (
    node_id TEXT PRIMARY KEY REFERENCES nodes (id) ON DELETE CASCADE,
    file_systems TEXT NOT NULL DEFAULT '[]',
    volumes TEXT NOT NULL DEFAULT '[]',
    measured_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
