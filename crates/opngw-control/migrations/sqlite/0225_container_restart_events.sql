-- Restart events are summarized (ADR-0086 addendum 2026-12-08): at most one audit record per
-- workload and reason in 10 minutes. Per container: when and for which reason the last record
-- was written, and the restarts not yet in a record.
ALTER TABLE runner_containers ADD COLUMN restart_event_at TEXT;
ALTER TABLE runner_containers ADD COLUMN restart_event_reason TEXT;
ALTER TABLE runner_containers ADD COLUMN restart_unreported INTEGER NOT NULL DEFAULT 0;
