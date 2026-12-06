-- PostgreSQL mirror of sqlite/0023_spam.sql (ADR-0150).
-- Spam heuristics (M5): part of the managed ruleset settings of a tenant.
ALTER TABLE waf_settings ADD COLUMN spam TEXT COLLATE "C" NOT NULL DEFAULT '{}';
