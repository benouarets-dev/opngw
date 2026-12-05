-- SQLite read replicas (ADR-0125): the replication mode per database (Cloudflare D1's
-- `read_replication.mode`) and the URL each database node is reached at by the others. Database
-- nodes receive a new state when either changes, and when the set of approved database nodes or
-- their software versions change (placement: the oldest node keeps the primary).
ALTER TABLE databases ADD COLUMN read_replication TEXT NOT NULL DEFAULT 'disabled'
    CHECK (read_replication IN ('disabled', 'auto'));

CREATE TABLE database_node_urls (
    node_id    TEXT PRIMARY KEY REFERENCES nodes (id) ON DELETE CASCADE,
    url        TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TRIGGER database_node_urls_insert AFTER INSERT ON database_node_urls
BEGIN UPDATE database_version SET version = version + 1 WHERE id = 1; END;
CREATE TRIGGER database_node_urls_update AFTER UPDATE OF url ON database_node_urls
WHEN OLD.url IS NOT NEW.url
BEGIN UPDATE database_version SET version = version + 1 WHERE id = 1; END;
CREATE TRIGGER database_node_urls_delete AFTER DELETE ON database_node_urls
BEGIN UPDATE database_version SET version = version + 1 WHERE id = 1; END;

CREATE TRIGGER database_nodes_insert AFTER INSERT ON nodes WHEN NEW.role = 'database'
BEGIN UPDATE database_version SET version = version + 1 WHERE id = 1; END;
CREATE TRIGGER database_nodes_update AFTER UPDATE OF approved, software_version ON nodes
WHEN NEW.role = 'database'
    AND (OLD.approved IS NOT NEW.approved OR OLD.software_version IS NOT NEW.software_version)
BEGIN UPDATE database_version SET version = version + 1 WHERE id = 1; END;
CREATE TRIGGER database_nodes_delete AFTER DELETE ON nodes WHEN OLD.role = 'database'
BEGIN UPDATE database_version SET version = version + 1 WHERE id = 1; END;
