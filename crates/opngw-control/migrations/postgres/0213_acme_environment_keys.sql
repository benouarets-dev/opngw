-- PostgreSQL mirror of sqlite/0212_acme_environment_keys.sql (ADR-0150).
-- EAB keys bound to an application environment (ADR-0162 §3): the control plane creates one when
-- a component of the environment has `acme: true` and passes it to those components only. Orders
-- with such a key may name only that environment's `<component>.<environment>.<application>.internal`
-- names. A key without application and environment stays a tenant key (ADR-0014).
--
-- retire_at: set when the key is rotated; it stays valid until then (24 hours), afterwards it and
-- its accounts are removed. Deleting the application removes its keys.
ALTER TABLE acme_eab_keys ADD COLUMN application_id TEXT COLLATE "C" REFERENCES applications (id) ON DELETE CASCADE;
ALTER TABLE acme_eab_keys ADD COLUMN environment TEXT COLLATE "C";
ALTER TABLE acme_eab_keys ADD COLUMN retire_at TEXT COLLATE "C";
CREATE INDEX acme_eab_keys_environment ON acme_eab_keys (application_id, environment);
