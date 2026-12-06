-- PostgreSQL mirror of sqlite/0146_stream_uploads.sql (ADR-0150).
-- Unfinished Stream uploads (ADR-0131 §4): tus uploads and one-time direct creator upload URLs.
-- The id is the SHA-256 (hex) of the secret in the upload URL; the URL itself is not stored.
CREATE TABLE stream_uploads (
    id          TEXT COLLATE "C" PRIMARY KEY,
    video_uid   TEXT COLLATE "C" NOT NULL REFERENCES stream_videos (uid) ON DELETE CASCADE,
    tenant_id   TEXT COLLATE "C" NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    kind        TEXT COLLATE "C" NOT NULL CHECK (kind IN ('tus', 'post')),
    -- tus: Upload-Length, the bytes received and the size of every chunk but the last.
    length      BIGINT,
    received    BIGINT NOT NULL DEFAULT 0,
    chunk       BIGINT,
    -- The object storage's multipart upload and its parts (JSON [[number, etag], …]).
    s3_upload   TEXT COLLATE "C",
    parts       TEXT COLLATE "C" NOT NULL DEFAULT '[]',
    expires_at  TEXT COLLATE "C" NOT NULL,
    created_at  TEXT COLLATE "C" NOT NULL
);
CREATE INDEX stream_uploads_video ON stream_uploads (video_uid);
