-- Automatic updates (ADR-0079 addendum 2026-12-05): the channel `dev` (lab builds X.Y.Z-dev.N),
-- the per-installation switch for automatic updates (NULL: the default of [updates] auto), and
-- the update jobs whose outcome is in the audit log already (each once).
CREATE TABLE platform_updates_new (
    id          INTEGER PRIMARY KEY CHECK (id = 1),
    channel     TEXT CHECK (channel IS NULL OR channel IN ('final', 'beta', 'dev')),
    auto_update INTEGER CHECK (auto_update IS NULL OR auto_update IN (0, 1))
);
INSERT INTO platform_updates_new (id, channel) SELECT id, channel FROM platform_updates;
DROP TABLE platform_updates;
ALTER TABLE platform_updates_new RENAME TO platform_updates;

CREATE TABLE platform_update_results (
    job_id      TEXT PRIMARY KEY,
    recorded_at TEXT NOT NULL
);
