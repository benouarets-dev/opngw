-- PostgreSQL mirror of sqlite/0038_tenant_region.sql (ADR-0150).
-- Data region of a tenant (M8, ADR-0042): only gateways of that region serve its routes and keep
-- its traffic records and security events. NULL = not pinned. Set once.
ALTER TABLE tenants ADD COLUMN region TEXT COLLATE "C";
