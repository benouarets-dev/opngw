-- PostgreSQL mirror of sqlite/0071_platform_certificates.sql (ADR-0150).
-- Certificates of platform services (the consoles behind the gateway) belong to no tenant
-- (ADR-0056). SQLite cannot drop NOT NULL, so public_certificates is rebuilt; the challenges that
-- reference it are kept aside meanwhile so no running order loses them.
-- SQLite rebuilds both tables (acme_challenges unchanged); here NOT NULL is simply dropped.
-- NULL tenant_id: a platform certificate (consoles).
ALTER TABLE public_certificates ALTER COLUMN tenant_id DROP NOT NULL;
