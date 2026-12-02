-- M11: multi-step abuse sequence detection rules per tenant.
ALTER TABLE waf_settings ADD COLUMN sequences TEXT NOT NULL DEFAULT '[]';
