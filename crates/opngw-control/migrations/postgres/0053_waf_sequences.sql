-- PostgreSQL mirror of sqlite/0053_waf_sequences.sql (ADR-0150).
-- M11: multi-step abuse sequence detection rules per tenant.
ALTER TABLE waf_settings ADD COLUMN sequences TEXT COLLATE "C" NOT NULL DEFAULT '[]';
