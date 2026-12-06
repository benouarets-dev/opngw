-- PostgreSQL mirror of sqlite/0125_automatic_updates.sql (ADR-0150).
-- Automatic updates (ADR-0079 addendum 2026-12-05): the channel `dev` (lab builds X.Y.Z-dev.N),
-- the per-installation switch for automatic updates (NULL: the default of [updates] auto), and
-- the update jobs whose outcome is in the audit log already (each once).
-- SQLite rebuilds the table; here channel becomes nullable with the new check, and the switch is
-- added in place.
ALTER TABLE platform_updates ALTER COLUMN channel DROP NOT NULL;
ALTER TABLE platform_updates DROP CONSTRAINT platform_updates_channel_check;
ALTER TABLE platform_updates ADD CONSTRAINT platform_updates_channel_check
    CHECK (channel IS NULL OR channel IN ('final', 'beta', 'dev'));
ALTER TABLE platform_updates ADD COLUMN auto_update BIGINT
    CHECK (auto_update IS NULL OR auto_update IN (0, 1));

CREATE TABLE platform_update_results (
    job_id      TEXT COLLATE "C" PRIMARY KEY,
    recorded_at TEXT COLLATE "C" NOT NULL
);
