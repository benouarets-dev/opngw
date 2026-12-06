-- PostgreSQL mirror of sqlite/0158_storage_nodes_replication.sql (ADR-0150).
-- Object storage replication (ADR-0139): the private addresses each storage node reports with its
-- replica report every 10 seconds; the report time is its liveness signal for failover and
-- replacement. Nodes without a row (agents before replication) hold no replicas.
CREATE TABLE storage_node_addresses (
    node_id         TEXT COLLATE "C" PRIMARY KEY REFERENCES nodes (id) ON DELETE CASCADE,
    s3_url          TEXT COLLATE "C" NOT NULL,
    replication_url TEXT COLLATE "C" NOT NULL,
    reported_at     TEXT COLLATE "C" NOT NULL
);
