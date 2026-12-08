-- PostgreSQL mirror of sqlite/0224_container_restart_details.sql (ADR-0150).
-- Restarts of every container, not only of isolate hosts (ADR-0086 addendum 2026-12-08): the exit
-- code of a crash, and an isolate's V8 heap as the runner samples it (its peak in the current
-- generation and its limit; NULL when the runner cannot tell).
ALTER TABLE runner_containers ADD COLUMN restart_exit_code BIGINT;
ALTER TABLE runner_containers ADD COLUMN heap_used_peak_bytes BIGINT;
ALTER TABLE runner_containers ADD COLUMN heap_limit_bytes BIGINT;
