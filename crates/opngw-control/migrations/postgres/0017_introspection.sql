-- PostgreSQL mirror of sqlite/0017_introspection.sql (ADR-0150).
-- Token introspection (RFC 7662) per directory (M3). The client secret is sealed with the vault and
-- delivered to nodes over the sync API by its secret_id, never in the snapshot.
ALTER TABLE directories ADD COLUMN introspection_endpoint TEXT COLLATE "C";
ALTER TABLE directories ADD COLUMN introspection_client_id TEXT COLLATE "C";
ALTER TABLE directories ADD COLUMN introspection_secret_id TEXT COLLATE "C";
ALTER TABLE directories ADD COLUMN sealed_introspection_secret BYTEA;
