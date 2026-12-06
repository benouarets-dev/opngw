-- PostgreSQL mirror of sqlite/0153_bucket_policies.sql (ADR-0150).
-- Bucket policies and signed URLs (ADR-0127 addendum). One row per bucket that has a policy or
-- whose signing key was replaced; a bucket without a row has the default policy (`{}`) and
-- signing generation 0. `policy` is JSON checked by the API and read in Rust; `signed_urls`
-- mirrors its `signed_urls.enabled` so the storage state needs no JSON. The store raises the
-- storage state version itself when `signed_urls` or `signing_generation` change.
CREATE TABLE storage_bucket_policies (
    bucket_id          TEXT COLLATE "C" PRIMARY KEY REFERENCES storage_buckets (id) ON DELETE CASCADE,
    policy             TEXT COLLATE "C" NOT NULL,
    signed_urls        BIGINT NOT NULL DEFAULT 1 CHECK (signed_urls IN (0, 1)),
    signing_generation BIGINT NOT NULL DEFAULT 0,
    updated_at         TEXT COLLATE "C" NOT NULL
);
