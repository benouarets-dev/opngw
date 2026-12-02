-- M11: client-side script monitoring (CSP reports & script inventory) per tenant.
ALTER TABLE waf_settings ADD COLUMN script_monitoring TEXT NOT NULL DEFAULT '{}';
