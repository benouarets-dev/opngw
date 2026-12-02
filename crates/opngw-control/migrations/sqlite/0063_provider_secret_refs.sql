-- Provider credentials now reference write-only platform secrets (M15).
ALTER TABLE infrastructure_providers
    ADD COLUMN credentials_secret_id TEXT REFERENCES platform_secrets(id) ON DELETE RESTRICT;
