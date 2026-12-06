-- PostgreSQL mirror of sqlite/0137_public_buckets.sql (ADR-0150).
-- Public buckets and custom domains (ADR-0127). A bucket is public while its managed URL is on or
-- one of its custom domains is verified and enabled; storage nodes then receive the bucket's
-- read-only public key, so the state version follows every change of either (the existing
-- trigger on storage_buckets covers public_url).
ALTER TABLE storage_buckets ADD COLUMN public_url BIGINT NOT NULL DEFAULT 0;

CREATE TABLE storage_bucket_domains (
    host              TEXT COLLATE "C" PRIMARY KEY,
    bucket_id         TEXT COLLATE "C" NOT NULL REFERENCES storage_buckets (id) ON DELETE CASCADE,
    token             TEXT COLLATE "C" NOT NULL,
    verified_at       TEXT COLLATE "C",
    enabled           BIGINT NOT NULL DEFAULT 1,
    min_tls           TEXT COLLATE "C" NOT NULL DEFAULT '1.2' CHECK (min_tls IN ('1.2', '1.3')),
    cache_enabled     BIGINT NOT NULL DEFAULT 0,
    cache_default_ttl BIGINT NOT NULL DEFAULT 3600,
    cache_max_ttl     BIGINT NOT NULL DEFAULT 86400,
    created_at        TEXT COLLATE "C" NOT NULL
);
CREATE INDEX storage_bucket_domains_bucket ON storage_bucket_domains (bucket_id);

CREATE FUNCTION storage_bucket_domains_insert_fn() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    UPDATE storage_version SET version = version + 1 WHERE id = 1;
    RETURN NULL;
END;
$$;
CREATE TRIGGER storage_bucket_domains_insert AFTER INSERT ON storage_bucket_domains
FOR EACH ROW
EXECUTE FUNCTION storage_bucket_domains_insert_fn();
CREATE FUNCTION storage_bucket_domains_update_fn() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    UPDATE storage_version SET version = version + 1 WHERE id = 1;
    RETURN NULL;
END;
$$;
CREATE TRIGGER storage_bucket_domains_update AFTER UPDATE OF verified_at, enabled ON storage_bucket_domains
FOR EACH ROW
WHEN (OLD.verified_at IS DISTINCT FROM NEW.verified_at OR OLD.enabled IS DISTINCT FROM NEW.enabled)
EXECUTE FUNCTION storage_bucket_domains_update_fn();
CREATE FUNCTION storage_bucket_domains_delete_fn() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    UPDATE storage_version SET version = version + 1 WHERE id = 1;
    RETURN NULL;
END;
$$;
CREATE TRIGGER storage_bucket_domains_delete AFTER DELETE ON storage_bucket_domains
FOR EACH ROW
EXECUTE FUNCTION storage_bucket_domains_delete_fn();
