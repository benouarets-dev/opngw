-- PostgreSQL mirror of sqlite/0181_realtime_media.sql (ADR-0150).
-- WebRTC SFU on media nodes (M27, ADR-0155): the node role `media` and the realtime apps of a
-- tenant, whose secret (the bearer token of the SFU API) is stored as its SHA-256; an app with
-- `environment` belongs to that environment's `realtime` binding.
-- SQLite rebuilds nodes and setup_keys for the new role; here the role checks are replaced in place.
ALTER TABLE nodes DROP CONSTRAINT nodes_role_check;
ALTER TABLE nodes ADD CONSTRAINT nodes_role_check
    CHECK (role IN ('edge', 'gateway', 'runner', 'storage', 'database', 'media'));
ALTER TABLE setup_keys DROP CONSTRAINT setup_keys_role_check;
ALTER TABLE setup_keys ADD CONSTRAINT setup_keys_role_check
    CHECK (role IN ('edge', 'gateway', 'runner', 'storage', 'database', 'media'));

CREATE TABLE realtime_apps (
    id          TEXT COLLATE "C" PRIMARY KEY,
    tenant_id   TEXT COLLATE "C" NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    application_id TEXT COLLATE "C" REFERENCES applications (id) ON DELETE CASCADE,
    environment    TEXT COLLATE "C",
    name        TEXT COLLATE "C" NOT NULL,
    secret_hash BYTEA NOT NULL UNIQUE,
    created_at  TEXT COLLATE "C" NOT NULL,
    updated_at  TEXT COLLATE "C" NOT NULL
);
CREATE INDEX realtime_apps_tenant ON realtime_apps (tenant_id, created_at);
-- The app of an environment's `realtime` binding (ADR-0156 §4).
CREATE UNIQUE INDEX realtime_apps_environment
    ON realtime_apps (application_id, environment) WHERE environment IS NOT NULL;
