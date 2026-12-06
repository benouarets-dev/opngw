-- PostgreSQL mirror of sqlite/0052_leaked_credentials.sql (ADR-0150).
-- M11: leaked-credential check settings for sign-in endpoints per tenant.
ALTER TABLE waf_settings ADD COLUMN leaked_credentials TEXT COLLATE "C" NOT NULL DEFAULT '{}';
