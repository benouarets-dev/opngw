-- Deploy banner (M5): the full editable configuration (APIs, pools, routes) of every deployment, so
-- that undeployed changes can be shown and discarded. NULL for revisions deployed before.
ALTER TABLE tenant_deployments ADD COLUMN draft TEXT;
