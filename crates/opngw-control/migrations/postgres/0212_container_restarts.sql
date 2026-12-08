-- PostgreSQL mirror of sqlite/0212_container_restarts.sql (ADR-0150).
-- Restarts of an isolate's host as the runner reports them (ADR-0086 addendum 2026-12-08): when
-- the host of the isolate's current generation last stopped and was started again, why
-- ("memory", "crashed" or "stalled") and how often. NULL and 0 while it never stopped.
ALTER TABLE runner_containers ADD COLUMN restarted_at TEXT COLLATE "C";
ALTER TABLE runner_containers ADD COLUMN restart_reason TEXT COLLATE "C";
ALTER TABLE runner_containers ADD COLUMN restarts BIGINT NOT NULL DEFAULT 0;
