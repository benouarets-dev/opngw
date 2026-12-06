-- PostgreSQL mirror of sqlite/0093_kv_and_queues.sql (ADR-0150).
-- KV namespaces and queues (ADR-0090): both are SQLite databases on the database nodes, told
-- apart by `kind` (`sqlite` for the databases of ADR-0064/0066, `kv` for a namespace, `queues`
-- for the queues of an environment); environment_bindings takes the kinds `kv` and `queue`, whose
-- target is the database id.
ALTER TABLE databases ADD COLUMN kind TEXT COLLATE "C" NOT NULL DEFAULT 'sqlite'
    CHECK (kind IN ('sqlite', 'kv', 'queues'));

-- SQLite rebuilds the table; here the kind check is replaced in place.
ALTER TABLE environment_bindings DROP CONSTRAINT environment_bindings_kind_check;
ALTER TABLE environment_bindings ADD CONSTRAINT environment_bindings_kind_check
    CHECK (kind IN ('bucket', 'sqlite', 'postgres', 'service', 'kv', 'queue'));
