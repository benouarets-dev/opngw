-- PostgreSQL mirror of sqlite/0054_script_monitoring.sql (ADR-0150).
-- M11: client-side script monitoring (CSP reports & script inventory) per tenant.
ALTER TABLE waf_settings ADD COLUMN script_monitoring TEXT COLLATE "C" NOT NULL DEFAULT '{}';
