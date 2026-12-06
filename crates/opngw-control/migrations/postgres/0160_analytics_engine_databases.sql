-- PostgreSQL mirror of sqlite/0160_analytics_engine_databases.sql (ADR-0150).
-- Analytics Engine (ADR-0140 §1): every tenant that binds a dataset has one SQLite database on the
-- database nodes, `_analytics_engine`, with one table for all its datasets. The database is an
-- ordinary row of `databases` (kind `sqlite`), hidden from the database API by its name.
CREATE TABLE analytics_engine_databases (
    tenant_id   TEXT COLLATE "C" PRIMARY KEY REFERENCES tenants (id) ON DELETE CASCADE,
    database_id TEXT COLLATE "C" NOT NULL UNIQUE REFERENCES databases (id) ON DELETE CASCADE,
    created_at  TEXT COLLATE "C" NOT NULL,
    -- The last time retention deleted points (ADR-0140 §5).
    pruned_at   TEXT COLLATE "C"
);
