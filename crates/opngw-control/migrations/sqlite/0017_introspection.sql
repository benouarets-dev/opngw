-- Token introspection (RFC 7662) per directory (M3). The client secret is sealed with the vault and
-- delivered to nodes over the sync API by its secret_id, never in the snapshot.
ALTER TABLE directories ADD COLUMN introspection_endpoint TEXT;
ALTER TABLE directories ADD COLUMN introspection_client_id TEXT;
ALTER TABLE directories ADD COLUMN introspection_secret_id TEXT;
ALTER TABLE directories ADD COLUMN sealed_introspection_secret BLOB;
