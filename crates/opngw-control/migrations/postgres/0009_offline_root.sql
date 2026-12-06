-- PostgreSQL mirror of sqlite/0009_offline_root.sql (ADR-0150).
-- Offline root CA (M4): while a CA key is offline, its last CRL (signed before going offline, long
-- next-update) is served from here.
ALTER TABLE certificate_authorities ADD COLUMN offline_crl BYTEA;
