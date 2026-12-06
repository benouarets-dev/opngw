-- PostgreSQL mirror of sqlite/0046_realm_require_mfa.sql (ADR-0150).
ALTER TABLE realms ADD COLUMN require_mfa BIGINT NOT NULL DEFAULT 0 CHECK (require_mfa IN (0, 1));
