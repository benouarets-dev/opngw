-- M11: response inspection (sensitive data detection and masking) settings per tenant.
ALTER TABLE waf_settings ADD COLUMN response TEXT NOT NULL DEFAULT '{}';
