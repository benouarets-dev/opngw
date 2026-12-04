-- Backups of Durable Objects (ADR-0092). The runner that holds an environment's objects backs
-- them up into the runners' backup bucket when the control plane says they are due; a restore is
-- requested here and carried to the runner by the next deployment.
ALTER TABLE object_storage ADD COLUMN backup_request TEXT;
ALTER TABLE object_storage ADD COLUMN backup_requested_at TEXT;
-- The runner's last answer for the environment (a backup written, nothing changed, or an error).
ALTER TABLE object_storage ADD COLUMN backup_checked_at TEXT;
ALTER TABLE object_storage ADD COLUMN backup_error TEXT;
-- The requested restore: its id, the backup (unix ms), and when it was requested.
ALTER TABLE object_storage ADD COLUMN restore_id TEXT;
ALTER TABLE object_storage ADD COLUMN restore_backup INTEGER;
ALTER TABLE object_storage ADD COLUMN restore_requested_at TEXT;

-- The backups the runners wrote, as they reported them (the manifests in the bucket are the
-- source of truth for a restore). Rows go when the runner's retention removes the backup.
CREATE TABLE object_backups (
    application_id TEXT NOT NULL REFERENCES applications (id) ON DELETE CASCADE,
    environment    TEXT NOT NULL,
    -- Unix milliseconds of the manifest; the backup's id.
    taken_ms       INTEGER NOT NULL,
    node_id        TEXT NOT NULL,
    files          INTEGER NOT NULL,
    bytes          INTEGER NOT NULL,
    uploaded_bytes INTEGER NOT NULL,
    request_id     TEXT,
    PRIMARY KEY (application_id, environment, taken_ms)
);
