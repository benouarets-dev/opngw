-- PostgreSQL mirror of sqlite/0215_runner_disks.sql (ADR-0150).
-- The disk of each runner as it last measured it (ADR-0169 addendum, requirement 3): the free
-- space of its file systems (`file_systems`, a JSON list of {path, total_bytes, available_bytes})
-- and the space of its volumes (`volumes`, a JSON list of {name, used_bytes}).
CREATE TABLE runner_disks (
    node_id TEXT COLLATE "C" PRIMARY KEY REFERENCES nodes (id) ON DELETE CASCADE,
    file_systems TEXT COLLATE "C" NOT NULL DEFAULT '[]',
    volumes TEXT COLLATE "C" NOT NULL DEFAULT '[]',
    measured_at TEXT COLLATE "C" NOT NULL,
    updated_at TEXT COLLATE "C" NOT NULL
);
