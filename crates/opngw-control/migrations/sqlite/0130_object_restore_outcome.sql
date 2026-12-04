-- The outcome of a restore of Durable Objects (ADR-0092 addendum): the runner reports whether it
-- put the backup in place. Only a pending restore rides on later deployments; an applied or failed
-- one stays as the environment's last restore. NULL (a restore requested before this migration)
-- reads as pending.
ALTER TABLE object_storage ADD COLUMN restore_state TEXT;
ALTER TABLE object_storage ADD COLUMN restore_error TEXT;
ALTER TABLE object_storage ADD COLUMN restore_finished_at TEXT;
