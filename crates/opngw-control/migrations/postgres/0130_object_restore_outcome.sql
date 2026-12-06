-- PostgreSQL mirror of sqlite/0130_object_restore_outcome.sql (ADR-0150).
-- The outcome of a restore of Durable Objects (ADR-0092 addendum): the runner reports whether it
-- put the backup in place. Only a pending restore rides on later deployments; an applied or failed
-- one stays as the environment's last restore. NULL (a restore requested before this migration)
-- reads as pending.
ALTER TABLE object_storage ADD COLUMN restore_state TEXT COLLATE "C";
ALTER TABLE object_storage ADD COLUMN restore_error TEXT COLLATE "C";
ALTER TABLE object_storage ADD COLUMN restore_finished_at TEXT COLLATE "C";
