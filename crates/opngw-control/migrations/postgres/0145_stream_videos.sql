-- PostgreSQL mirror of sqlite/0145_stream_videos.sql (ADR-0150).
-- Stream videos (ADR-0131 §4): one row per video of a tenant. Files live in the tenant's Stream
-- bucket under videos/<uid>/; the row carries Cloudflare's video fields.
CREATE TABLE stream_videos (
    uid                  TEXT COLLATE "C" PRIMARY KEY,
    tenant_id            TEXT COLLATE "C" NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    state                TEXT COLLATE "C" NOT NULL CHECK (state IN ('pendingupload', 'downloading', 'queued',
                                                        'inprogress', 'ready', 'error')),
    pct_complete         DOUBLE PRECISION NOT NULL DEFAULT 0,
    error_code           TEXT COLLATE "C",
    error_text           TEXT COLLATE "C",
    meta                 TEXT COLLATE "C" NOT NULL DEFAULT '{}',
    creator              TEXT COLLATE "C",
    -- Bytes of the original; null until uploaded.
    size                 BIGINT,
    -- Seconds; -1 until known.
    duration             DOUBLE PRECISION NOT NULL DEFAULT -1,
    input_width          BIGINT NOT NULL DEFAULT -1,
    input_height         BIGINT NOT NULL DEFAULT -1,
    require_signed_urls  BIGINT NOT NULL DEFAULT 0,
    allowed_origins      TEXT COLLATE "C" NOT NULL DEFAULT '[]',
    thumbnail_pct        DOUBLE PRECISION NOT NULL DEFAULT 0,
    max_duration_seconds BIGINT,
    max_size_bytes       BIGINT,
    scheduled_deletion   TEXT COLLATE "C",
    upload_expiry        TEXT COLLATE "C",
    -- Upload by URL: the source; clips: the source video and the range in seconds.
    source_url           TEXT COLLATE "C",
    clipped_from         TEXT COLLATE "C",
    clip_start           DOUBLE PRECISION,
    clip_end             DOUBLE PRECISION,
    watermark            TEXT COLLATE "C",
    -- Heights of the finished renditions (JSON array).
    renditions           TEXT COLLATE "C" NOT NULL DEFAULT '[]',
    -- The MP4 download: null (none), inprogress, ready or error.
    download_state       TEXT COLLATE "C",
    ready_at             TEXT COLLATE "C",
    uploaded_at          TEXT COLLATE "C",
    created_at           TEXT COLLATE "C" NOT NULL,
    modified_at          TEXT COLLATE "C" NOT NULL
);
CREATE INDEX stream_videos_tenant ON stream_videos (tenant_id, created_at);
