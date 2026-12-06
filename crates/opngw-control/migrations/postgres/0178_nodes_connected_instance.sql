-- PostgreSQL mirror of sqlite/0178_nodes_connected_instance.sql (ADR-0150).
-- The control plane instance that holds a node's sync stream (ADR-0153 §3), refreshed with the
-- node's last_seen_at every few seconds while the stream is open.
ALTER TABLE nodes ADD COLUMN connected_instance TEXT COLLATE "C";
