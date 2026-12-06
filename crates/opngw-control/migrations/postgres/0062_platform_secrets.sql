-- PostgreSQL mirror of sqlite/0062_platform_secrets.sql (ADR-0150).
-- General platform secret vault. Values are encrypted before they reach this table.
CREATE TABLE platform_secrets (
    id               TEXT COLLATE "C" PRIMARY KEY,
    name             TEXT COLLATE "C" NOT NULL UNIQUE,
    description      TEXT COLLATE "C" NOT NULL DEFAULT '',
    sealed_value     BYTEA NOT NULL,
    created_at       TEXT COLLATE "C" NOT NULL,
    updated_at       TEXT COLLATE "C" NOT NULL
);
