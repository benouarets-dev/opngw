-- Object storage replication (ADR-0139): the private addresses each storage node reports with its
-- replica report every 10 seconds; the report time is its liveness signal for failover and
-- replacement. Nodes without a row (agents before replication) hold no replicas.
CREATE TABLE storage_node_addresses (
    node_id         TEXT PRIMARY KEY REFERENCES nodes (id) ON DELETE CASCADE,
    s3_url          TEXT NOT NULL,
    replication_url TEXT NOT NULL,
    reported_at     TEXT NOT NULL
);
