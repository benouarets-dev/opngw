-- PostgreSQL mirror of sqlite/0192_storage_chunks.sql (ADR-0150).
-- Content-addressed chunks (ADR-0161): what each storage node's engine supports (a JSON array,
-- `["chunks"]`), and per replica the bytes it stores and its scrub findings, from its reports.
ALTER TABLE storage_node_addresses ADD COLUMN capabilities TEXT COLLATE "C" NOT NULL DEFAULT '[]';
ALTER TABLE storage_replicas ADD COLUMN stored_bytes BIGINT NOT NULL DEFAULT 0;
ALTER TABLE storage_replicas ADD COLUMN scrub_repaired BIGINT NOT NULL DEFAULT 0;
ALTER TABLE storage_replicas ADD COLUMN scrub_failed BIGINT NOT NULL DEFAULT 0;
