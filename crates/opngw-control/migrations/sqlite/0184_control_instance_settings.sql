-- The fingerprint of the settings each control plane instance routes by (ADR-0155 addendum
-- 2026-12-06): an instance republishes the snapshot for changed settings only when every other
-- live instance runs the same settings, so differing instances do not take turns.
ALTER TABLE control_instances ADD COLUMN settings_sha TEXT;
