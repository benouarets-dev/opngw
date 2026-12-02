-- Spam heuristics (M5): part of the managed ruleset settings of a tenant.
ALTER TABLE waf_settings ADD COLUMN spam TEXT NOT NULL DEFAULT '{}';
