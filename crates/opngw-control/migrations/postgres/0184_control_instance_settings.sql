-- PostgreSQL mirror of sqlite/0184_control_instance_settings.sql (ADR-0150).
ALTER TABLE control_instances ADD COLUMN settings_sha TEXT COLLATE "C";
