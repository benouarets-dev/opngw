-- M11: leaked-credential check settings for sign-in endpoints per tenant.
ALTER TABLE waf_settings ADD COLUMN leaked_credentials TEXT NOT NULL DEFAULT '{}';
