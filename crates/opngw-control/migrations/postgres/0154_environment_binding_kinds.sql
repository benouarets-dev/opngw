-- PostgreSQL mirror of sqlite/0154_environment_binding_kinds.sql (ADR-0150).
-- Binding kinds are Rust's to own (crate::store::BINDING_KINDS): 0133 rebuilt
-- environment_bindings with a CHECK of the kinds of its time, so every later kind (email, images,
-- vectorize, browser) failed the deployment that stored it. The table is rebuilt without it.
-- SQLite rebuilds the table without the check; here the check is dropped in place.
ALTER TABLE environment_bindings DROP CONSTRAINT environment_bindings_kind_check;
