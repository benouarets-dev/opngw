-- PostgreSQL mirror of sqlite/0183_nodes_connected_instance_restore.sql (ADR-0150).
-- 0181 rebuilt `nodes` only on SQLite, so the column from 0178 is still here; keep the pair a no-op.
ALTER TABLE nodes ADD COLUMN IF NOT EXISTS connected_instance TEXT COLLATE "C";
