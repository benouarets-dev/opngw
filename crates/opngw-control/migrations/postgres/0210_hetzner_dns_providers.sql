-- PostgreSQL mirror of sqlite/0196_hetzner_dns_providers.sql (ADR-0150).
-- Hetzner DNS providers (ADR-0168). SQLite cannot change a CHECK constraint and rebuilds
-- dns_providers outside sqlx's transaction with foreign keys off; PostgreSQL replaces the check in
-- place, inside the usual migration transaction, and the references to dns_providers stay intact.
ALTER TABLE dns_providers DROP CONSTRAINT dns_providers_kind_check;
ALTER TABLE dns_providers ADD CONSTRAINT dns_providers_kind_check
    CHECK (kind IN ('cloudflare', 'webhook', 'technitium', 'hetzner'));
