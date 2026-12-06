-- 0181 rebuilt `nodes` without 0178's connected_instance (ADR-0153 §3); add it back.
ALTER TABLE nodes ADD COLUMN connected_instance TEXT;
