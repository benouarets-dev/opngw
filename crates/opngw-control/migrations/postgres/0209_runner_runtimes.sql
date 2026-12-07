-- PostgreSQL mirror of sqlite/0205_runner_runtimes.sql (ADR-0150).
-- The container runtime of each runner and its verified sandboxes (ADR-0169 §3), as the runner
-- last reported them. `sandboxes` is a JSON list ("runc", "runsc"); `verified_at` is the last
-- probe that passed for gVisor (NULL: none passed).
CREATE TABLE runner_runtimes (
    node_id TEXT COLLATE "C" PRIMARY KEY REFERENCES nodes (id) ON DELETE CASCADE,
    engine TEXT COLLATE "C" NOT NULL,
    sandboxes TEXT COLLATE "C" NOT NULL DEFAULT '[]',
    runsc_version TEXT COLLATE "C",
    probed_at TEXT COLLATE "C",
    verified_at TEXT COLLATE "C",
    probe_error TEXT COLLATE "C",
    updated_at TEXT COLLATE "C" NOT NULL
);
