-- no-transaction
-- Hetzner DNS providers (ADR-0168). SQLite cannot change a CHECK constraint, so dns_providers is
-- rebuilt as in 0124: certificates, managed records and DNS declarations reference it with
-- ON DELETE RESTRICT, which would refuse the DROP while foreign keys are enforced; the rebuild
-- therefore runs outside sqlx's transaction with foreign keys off, in its own transaction; the
-- references keep pointing at "dns_providers" and the ids are copied unchanged.
PRAGMA foreign_keys = OFF;
BEGIN IMMEDIATE;
CREATE TABLE dns_providers_new (
    id            TEXT PRIMARY KEY,
    tenant_id     TEXT NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    name          TEXT NOT NULL,
    kind          TEXT NOT NULL CHECK (kind IN ('cloudflare', 'webhook', 'technitium', 'hetzner')),
    settings      TEXT NOT NULL,             -- JSON, not secret (e.g. URL, propagation)
    sealed_secret BLOB NOT NULL,
    created_at    TEXT NOT NULL,
    UNIQUE (tenant_id, name)
);
INSERT INTO dns_providers_new (id, tenant_id, name, kind, settings, sealed_secret, created_at)
SELECT id, tenant_id, name, kind, settings, sealed_secret, created_at FROM dns_providers;
DROP TABLE dns_providers;
ALTER TABLE dns_providers_new RENAME TO dns_providers;
COMMIT;
PRAGMA foreign_keys = ON;
