-- Database backups (M19, ADR-0067): the seed of the platform bucket `opngw-backups` and its access
-- key, sealed with the vault ("storage-backup"); created on first use.
CREATE TABLE storage_backup (
    id          INTEGER PRIMARY KEY CHECK (id = 1),
    sealed_seed BLOB NOT NULL
);
