-- Object storage replication (ADR-0139): the replica set of every bucket (tenant buckets and the
-- platform backup buckets, so no reference to storage_buckets; the placement job removes rows of
-- buckets that are gone). Position 0 is the primary; the epoch increases whenever it changes.
CREATE TABLE storage_placements (
    bucket_id  TEXT PRIMARY KEY,
    epoch      INTEGER NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE storage_replicas (
    bucket_id   TEXT NOT NULL REFERENCES storage_placements (bucket_id) ON DELETE CASCADE,
    node_id     TEXT NOT NULL REFERENCES nodes (id) ON DELETE CASCADE,
    position    INTEGER NOT NULL,
    -- 0 while a replacement copies the bucket; the primary's report makes it 1.
    ready       INTEGER NOT NULL,
    -- From the latest report: the primary serves, a follower is in sync.
    in_sync     INTEGER NOT NULL DEFAULT 0,
    reported_at TEXT,
    PRIMARY KEY (bucket_id, node_id)
);
CREATE INDEX storage_replicas_node ON storage_replicas (node_id);
