-- PostgreSQL mirror of sqlite/0177_realm_providers_sign_up_integer.sql (ADR-0150): the column is
-- BIGINT here already; only the default and the check of the SQLite side are added.
ALTER TABLE realm_providers ALTER COLUMN sign_up SET DEFAULT 0;
ALTER TABLE realm_providers ADD CONSTRAINT realm_providers_sign_up_check CHECK (sign_up IN (0, 1));
