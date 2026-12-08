-- Restarts of an isolate's host as the runner reports them (ADR-0086 addendum 2026-12-08): when
-- the host of the isolate's current generation last stopped and was started again, why
-- ("memory", "crashed" or "stalled") and how often. NULL and 0 while it never stopped.
ALTER TABLE runner_containers ADD COLUMN restarted_at TEXT;
ALTER TABLE runner_containers ADD COLUMN restart_reason TEXT;
ALTER TABLE runner_containers ADD COLUMN restarts INTEGER NOT NULL DEFAULT 0;
