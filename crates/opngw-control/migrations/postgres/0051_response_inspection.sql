-- PostgreSQL mirror of sqlite/0051_response_inspection.sql (ADR-0150).
-- M11: response inspection (sensitive data detection and masking) settings per tenant.
ALTER TABLE waf_settings ADD COLUMN response TEXT COLLATE "C" NOT NULL DEFAULT '{}';
