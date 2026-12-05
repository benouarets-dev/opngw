-- Stream videos (ADR-0131 §4): one row per video of a tenant. Files live in the tenant's Stream
-- bucket under videos/<uid>/; the row carries Cloudflare's video fields.
CREATE TABLE stream_videos (
    uid                  TEXT PRIMARY KEY,
    tenant_id            TEXT NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    state                TEXT NOT NULL CHECK (state IN ('pendingupload', 'downloading', 'queued',
                                                        'inprogress', 'ready', 'error')),
    pct_complete         REAL NOT NULL DEFAULT 0,
    error_code           TEXT,
    error_text           TEXT,
    meta                 TEXT NOT NULL DEFAULT '{}',
    creator              TEXT,
    -- Bytes of the original; null until uploaded.
    size                 INTEGER,
    -- Seconds; -1 until known.
    duration             REAL NOT NULL DEFAULT -1,
    input_width          INTEGER NOT NULL DEFAULT -1,
    input_height         INTEGER NOT NULL DEFAULT -1,
    require_signed_urls  INTEGER NOT NULL DEFAULT 0,
    allowed_origins      TEXT NOT NULL DEFAULT '[]',
    thumbnail_pct        REAL NOT NULL DEFAULT 0,
    max_duration_seconds INTEGER,
    max_size_bytes       INTEGER,
    scheduled_deletion   TEXT,
    upload_expiry        TEXT,
    -- Upload by URL: the source; clips: the source video and the range in seconds.
    source_url           TEXT,
    clipped_from         TEXT,
    clip_start           REAL,
    clip_end             REAL,
    watermark            TEXT,
    -- Heights of the finished renditions (JSON array).
    renditions           TEXT NOT NULL DEFAULT '[]',
    -- The MP4 download: null (none), inprogress, ready or error.
    download_state       TEXT,
    ready_at             TEXT,
    uploaded_at          TEXT,
    created_at           TEXT NOT NULL,
    modified_at          TEXT NOT NULL
);
CREATE INDEX stream_videos_tenant ON stream_videos (tenant_id, created_at);
