-- PostgreSQL mirror of sqlite/0063_provider_secret_refs.sql (ADR-0150).
-- Provider credentials now reference write-only platform secrets (M15).
ALTER TABLE infrastructure_providers
    ADD COLUMN credentials_secret_id TEXT COLLATE "C" REFERENCES platform_secrets(id) ON DELETE RESTRICT;
