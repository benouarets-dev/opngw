-- Public buckets and custom domains (ADR-0127). A bucket is public while its managed URL is on or
-- one of its custom domains is verified and enabled; storage nodes then receive the bucket's
-- read-only public key, so the state version follows every change of either (the existing
-- trigger on storage_buckets covers public_url).
ALTER TABLE storage_buckets ADD COLUMN public_url INTEGER NOT NULL DEFAULT 0;

CREATE TABLE storage_bucket_domains (
    host              TEXT PRIMARY KEY,
    bucket_id         TEXT NOT NULL REFERENCES storage_buckets (id) ON DELETE CASCADE,
    token             TEXT NOT NULL,
    verified_at       TEXT,
    enabled           INTEGER NOT NULL DEFAULT 1,
    min_tls           TEXT NOT NULL DEFAULT '1.2' CHECK (min_tls IN ('1.2', '1.3')),
    cache_enabled     INTEGER NOT NULL DEFAULT 0,
    cache_default_ttl INTEGER NOT NULL DEFAULT 3600,
    cache_max_ttl     INTEGER NOT NULL DEFAULT 86400,
    created_at        TEXT NOT NULL
);
CREATE INDEX storage_bucket_domains_bucket ON storage_bucket_domains (bucket_id);

CREATE TRIGGER storage_bucket_domains_insert AFTER INSERT ON storage_bucket_domains
BEGIN UPDATE storage_version SET version = version + 1 WHERE id = 1; END;
CREATE TRIGGER storage_bucket_domains_update AFTER UPDATE OF verified_at, enabled
    ON storage_bucket_domains
WHEN OLD.verified_at IS NOT NEW.verified_at OR OLD.enabled IS NOT NEW.enabled
BEGIN UPDATE storage_version SET version = version + 1 WHERE id = 1; END;
CREATE TRIGGER storage_bucket_domains_delete AFTER DELETE ON storage_bucket_domains
BEGIN UPDATE storage_version SET version = version + 1 WHERE id = 1; END;
