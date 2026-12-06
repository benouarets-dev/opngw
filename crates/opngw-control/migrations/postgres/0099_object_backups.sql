-- PostgreSQL mirror of sqlite/0099_object_backups.sql (ADR-0150).
-- Backups of Durable Objects (ADR-0092). The runner that holds an environment's objects backs
-- them up into the runners' backup bucket when the control plane says they are due; a restore is
-- requested here and carried to the runner by the next deployment.
ALTER TABLE object_storage ADD COLUMN backup_request TEXT COLLATE "C";
ALTER TABLE object_storage ADD COLUMN backup_requested_at TEXT COLLATE "C";
-- The runner's last answer for the environment (a backup written, nothing changed, or an error).
ALTER TABLE object_storage ADD COLUMN backup_checked_at TEXT COLLATE "C";
ALTER TABLE object_storage ADD COLUMN backup_error TEXT COLLATE "C";
-- The requested restore: its id, the backup (unix ms), and when it was requested.
ALTER TABLE object_storage ADD COLUMN restore_id TEXT COLLATE "C";
ALTER TABLE object_storage ADD COLUMN restore_backup BIGINT;
ALTER TABLE object_storage ADD COLUMN restore_requested_at TEXT COLLATE "C";

-- The backups the runners wrote, as they reported them (the manifests in the bucket are the
-- source of truth for a restore). Rows go when the runner's retention removes the backup.
CREATE TABLE object_backups (
    application_id TEXT COLLATE "C" NOT NULL REFERENCES applications (id) ON DELETE CASCADE,
    environment    TEXT COLLATE "C" NOT NULL,
    -- Unix milliseconds of the manifest; the backup's id.
    taken_ms       BIGINT NOT NULL,
    node_id        TEXT COLLATE "C" NOT NULL,
    files          BIGINT NOT NULL,
    bytes          BIGINT NOT NULL,
    uploaded_bytes BIGINT NOT NULL,
    request_id     TEXT COLLATE "C",
    PRIMARY KEY (application_id, environment, taken_ms)
);
