-- PostgreSQL mirror of sqlite/0219_runner_disk_low.sql (ADR-0150).
-- Whether a runner counts as low on disk space (ADR-0169 addendum, requirement 3): set when a file
-- system falls under the agent's limit, cleared only once every file system has clearly more room
-- again (hysteresis), so a runner at the limit raises one event and one mail, not one per report.
ALTER TABLE runner_disks ADD COLUMN low BIGINT NOT NULL DEFAULT 0 CHECK (low IN (0, 1));
