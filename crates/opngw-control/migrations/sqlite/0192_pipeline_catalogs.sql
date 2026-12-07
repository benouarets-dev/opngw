-- Iceberg REST catalogs of buckets (ADR-0159 §5, R2 Data Catalog). The id is the warehouse id,
-- also the first path segment below `__r2_data_catalog/` in the bucket. `key_id` and
-- `sealed_secret` are the bucket's storage access key that Iceberg clients receive.
CREATE TABLE pipeline_catalogs (
    id            TEXT PRIMARY KEY,
    tenant_id     TEXT NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    bucket        TEXT NOT NULL,
    key_id        TEXT NOT NULL,
    sealed_secret BLOB NOT NULL,
    created_at    TEXT NOT NULL,
    UNIQUE (tenant_id, bucket)
);

-- Namespaces: the levels joined with U+001F; properties as a JSON object.
CREATE TABLE pipeline_catalog_namespaces (
    catalog_id TEXT NOT NULL REFERENCES pipeline_catalogs (id) ON DELETE CASCADE,
    name       TEXT NOT NULL,
    properties TEXT NOT NULL,
    PRIMARY KEY (catalog_id, name)
);

-- Tables: the location of their current metadata file, swapped by each commit.
CREATE TABLE pipeline_catalog_tables (
    catalog_id        TEXT NOT NULL,
    namespace         TEXT NOT NULL,
    name              TEXT NOT NULL,
    table_uuid        TEXT NOT NULL,
    metadata_location TEXT NOT NULL,
    updated_at        TEXT NOT NULL,
    PRIMARY KEY (catalog_id, namespace, name),
    FOREIGN KEY (catalog_id, namespace)
        REFERENCES pipeline_catalog_namespaces (catalog_id, name) ON DELETE CASCADE
);
