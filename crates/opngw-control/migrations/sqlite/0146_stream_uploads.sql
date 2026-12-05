-- Unfinished Stream uploads (ADR-0131 §4): tus uploads and one-time direct creator upload URLs.
-- The id is the SHA-256 (hex) of the secret in the upload URL; the URL itself is not stored.
CREATE TABLE stream_uploads (
    id          TEXT PRIMARY KEY,
    video_uid   TEXT NOT NULL REFERENCES stream_videos (uid) ON DELETE CASCADE,
    tenant_id   TEXT NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    kind        TEXT NOT NULL CHECK (kind IN ('tus', 'post')),
    -- tus: Upload-Length, the bytes received and the size of every chunk but the last.
    length      INTEGER,
    received    INTEGER NOT NULL DEFAULT 0,
    chunk       INTEGER,
    -- The object storage's multipart upload and its parts (JSON [[number, etag], …]).
    s3_upload   TEXT,
    parts       TEXT NOT NULL DEFAULT '[]',
    expires_at  TEXT NOT NULL,
    created_at  TEXT NOT NULL
);
CREATE INDEX stream_uploads_video ON stream_uploads (video_uid);
