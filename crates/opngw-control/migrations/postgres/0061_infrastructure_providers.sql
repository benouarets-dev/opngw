-- PostgreSQL mirror of sqlite/0061_infrastructure_providers.sql (ADR-0150).
-- Infrastructure provider configuration and envelope-encrypted credentials (M15).
CREATE TABLE infrastructure_providers (
    id                  TEXT COLLATE "C" PRIMARY KEY,
    name                TEXT COLLATE "C" NOT NULL UNIQUE,
    kind                TEXT COLLATE "C" NOT NULL CHECK (kind IN ('proxmox', 'hetzner_cloud', 'docker')),
    settings_json       TEXT COLLATE "C" NOT NULL,
    sealed_credentials BYTEA NOT NULL,
    created_at          TEXT COLLATE "C" NOT NULL,
    updated_at          TEXT COLLATE "C" NOT NULL
);
