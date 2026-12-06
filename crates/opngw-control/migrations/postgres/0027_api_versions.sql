-- PostgreSQL mirror of sqlite/0027_api_versions.sql (ADR-0150).
-- API versions (ADR-0028): stored with their API, routes belong to one version or none.
ALTER TABLE apis ADD COLUMN versions TEXT COLLATE "C" NOT NULL DEFAULT '[]';

-- Routes of different versions share host and prefix: the version joins the key. SQLite rebuilds
-- the table; here the column is added and the unique constraint replaced in place.
ALTER TABLE routes ADD COLUMN version TEXT COLLATE "C" NOT NULL DEFAULT '';   -- '' = unversioned
ALTER TABLE routes DROP CONSTRAINT routes_tenant_id_host_prefix_key;
ALTER TABLE routes ADD CONSTRAINT routes_tenant_id_host_prefix_version_key
    UNIQUE (tenant_id, host, prefix, version);
