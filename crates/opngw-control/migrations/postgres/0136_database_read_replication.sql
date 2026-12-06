-- PostgreSQL mirror of sqlite/0136_database_read_replication.sql (ADR-0150).
-- SQLite read replicas (ADR-0125): the replication mode per database (Cloudflare D1's
-- `read_replication.mode`) and the URL each database node is reached at by the others. Database
-- nodes receive a new state when either changes, and when the set of approved database nodes or
-- their software versions change (placement: the oldest node keeps the primary).
ALTER TABLE databases ADD COLUMN read_replication TEXT COLLATE "C" NOT NULL DEFAULT 'disabled'
    CHECK (read_replication IN ('disabled', 'auto'));

CREATE TABLE database_node_urls (
    node_id    TEXT COLLATE "C" PRIMARY KEY REFERENCES nodes (id) ON DELETE CASCADE,
    url        TEXT COLLATE "C" NOT NULL,
    updated_at TEXT COLLATE "C" NOT NULL
);

CREATE FUNCTION database_node_urls_insert_fn() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    UPDATE database_version SET version = version + 1 WHERE id = 1;
    RETURN NULL;
END;
$$;
CREATE TRIGGER database_node_urls_insert AFTER INSERT ON database_node_urls
FOR EACH ROW
EXECUTE FUNCTION database_node_urls_insert_fn();
CREATE FUNCTION database_node_urls_update_fn() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    UPDATE database_version SET version = version + 1 WHERE id = 1;
    RETURN NULL;
END;
$$;
CREATE TRIGGER database_node_urls_update AFTER UPDATE OF url ON database_node_urls
FOR EACH ROW
WHEN (OLD.url IS DISTINCT FROM NEW.url)
EXECUTE FUNCTION database_node_urls_update_fn();
CREATE FUNCTION database_node_urls_delete_fn() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    UPDATE database_version SET version = version + 1 WHERE id = 1;
    RETURN NULL;
END;
$$;
CREATE TRIGGER database_node_urls_delete AFTER DELETE ON database_node_urls
FOR EACH ROW
EXECUTE FUNCTION database_node_urls_delete_fn();

CREATE FUNCTION database_nodes_insert_fn() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    UPDATE database_version SET version = version + 1 WHERE id = 1;
    RETURN NULL;
END;
$$;
CREATE TRIGGER database_nodes_insert AFTER INSERT ON nodes
FOR EACH ROW
WHEN (NEW.role = 'database')
EXECUTE FUNCTION database_nodes_insert_fn();
CREATE FUNCTION database_nodes_update_fn() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    UPDATE database_version SET version = version + 1 WHERE id = 1;
    RETURN NULL;
END;
$$;
CREATE TRIGGER database_nodes_update AFTER UPDATE OF approved, software_version ON nodes
FOR EACH ROW
WHEN (NEW.role = 'database' AND (OLD.approved IS DISTINCT FROM NEW.approved OR OLD.software_version IS DISTINCT FROM NEW.software_version))
EXECUTE FUNCTION database_nodes_update_fn();
CREATE FUNCTION database_nodes_delete_fn() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    UPDATE database_version SET version = version + 1 WHERE id = 1;
    RETURN NULL;
END;
$$;
CREATE TRIGGER database_nodes_delete AFTER DELETE ON nodes
FOR EACH ROW
WHEN (OLD.role = 'database')
EXECUTE FUNCTION database_nodes_delete_fn();
