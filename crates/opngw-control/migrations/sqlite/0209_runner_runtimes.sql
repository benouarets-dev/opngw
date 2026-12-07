-- The container runtime of each runner and its verified sandboxes (ADR-0169 §3), as the runner
-- last reported them. `sandboxes` is a JSON list ("runc", "runsc"); `verified_at` is the last
-- probe that passed for gVisor (NULL: none passed).
CREATE TABLE runner_runtimes (
    node_id TEXT PRIMARY KEY REFERENCES nodes (id) ON DELETE CASCADE,
    engine TEXT NOT NULL,
    sandboxes TEXT NOT NULL DEFAULT '[]',
    runsc_version TEXT,
    probed_at TEXT,
    verified_at TEXT,
    probe_error TEXT,
    updated_at TEXT NOT NULL
);
