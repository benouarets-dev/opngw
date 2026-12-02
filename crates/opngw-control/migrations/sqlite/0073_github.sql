-- "Connect GitHub" (M18, ADR-0059): one GitHub App per installation, created by a platform
-- administrator; its credentials are sealed with the vault.
CREATE TABLE github_app (
    id                    INTEGER PRIMARY KEY CHECK (id = 1),
    app_id                INTEGER NOT NULL,
    slug                  TEXT NOT NULL,
    html_url              TEXT NOT NULL,
    client_id             TEXT NOT NULL,
    sealed_client_secret  BLOB NOT NULL,
    sealed_private_key    BLOB NOT NULL,
    sealed_webhook_secret BLOB NOT NULL,
    created_at            TEXT NOT NULL
);

-- Installations of the app, each bound to one tenant after the installing person proved access.
CREATE TABLE github_installations (
    installation_id INTEGER PRIMARY KEY,
    tenant_id       TEXT NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    account         TEXT NOT NULL,
    created_at      TEXT NOT NULL
);
CREATE INDEX github_installations_tenant ON github_installations (tenant_id);

-- A source read through an installation needs no token; pushes to its branch can deploy.
ALTER TABLE application_sources ADD COLUMN installation_id INTEGER;
ALTER TABLE application_sources ADD COLUMN auto_deploy INTEGER NOT NULL DEFAULT 0;
