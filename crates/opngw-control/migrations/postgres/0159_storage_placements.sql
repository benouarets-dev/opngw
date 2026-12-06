-- PostgreSQL mirror of sqlite/0159_storage_placements.sql (ADR-0150).
-- Object storage replication (ADR-0139): the replica set of every bucket (tenant buckets and the
-- platform backup buckets, so no reference to storage_buckets; the placement job removes rows of
-- buckets that are gone). Position 0 is the primary; the epoch increases whenever it changes.
CREATE TABLE storage_placements (
    bucket_id  TEXT COLLATE "C" PRIMARY KEY,
    epoch      BIGINT NOT NULL,
    updated_at TEXT COLLATE "C" NOT NULL
);

CREATE TABLE storage_replicas (
    bucket_id   TEXT COLLATE "C" NOT NULL REFERENCES storage_placements (bucket_id) ON DELETE CASCADE,
    node_id     TEXT COLLATE "C" NOT NULL REFERENCES nodes (id) ON DELETE CASCADE,
    position    BIGINT NOT NULL,
    -- 0 while a replacement copies the bucket; the primary's report makes it 1.
    ready       BIGINT NOT NULL,
    -- From the latest report: the primary serves, a follower is in sync.
    in_sync     BIGINT NOT NULL DEFAULT 0,
    reported_at TEXT COLLATE "C",
    PRIMARY KEY (bucket_id, node_id)
);
CREATE INDEX storage_replicas_node ON storage_replicas (node_id);
