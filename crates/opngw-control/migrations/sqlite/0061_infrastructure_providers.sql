-- Infrastructure provider configuration and envelope-encrypted credentials (M15).
CREATE TABLE infrastructure_providers (
    id                  TEXT PRIMARY KEY,
    name                TEXT NOT NULL UNIQUE,
    kind                TEXT NOT NULL CHECK (kind IN ('proxmox', 'hetzner_cloud', 'docker')),
    settings_json       TEXT NOT NULL,
    sealed_credentials BLOB NOT NULL,
    created_at          TEXT NOT NULL,
    updated_at          TEXT NOT NULL
);
