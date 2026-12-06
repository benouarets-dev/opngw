-- PostgreSQL mirror of sqlite/0148_stream_jobs.sql (ADR-0150).
-- Transcoding jobs (ADR-0131 §5): one-off transcoder containers on runners. A job is queued when
-- an upload finishes, handed to a runner (running) and reports through the job API with its
-- token (the SHA-256 is stored).
CREATE TABLE stream_jobs (
    id          TEXT COLLATE "C" PRIMARY KEY,
    tenant_id   TEXT COLLATE "C" NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    video_uid   TEXT COLLATE "C" REFERENCES stream_videos (uid) ON DELETE CASCADE,
    kind        TEXT COLLATE "C" NOT NULL CHECK (kind IN ('transcode', 'download', 'media')),
    state       TEXT COLLATE "C" NOT NULL CHECK (state IN ('queued', 'running', 'done', 'failed')),
    input       TEXT COLLATE "C" NOT NULL DEFAULT '{}',
    token_hash  TEXT COLLATE "C" NOT NULL,
    runner_id   TEXT COLLATE "C",
    attempts    BIGINT NOT NULL DEFAULT 0,
    error       TEXT COLLATE "C",
    created_at  TEXT COLLATE "C" NOT NULL,
    started_at  TEXT COLLATE "C",
    finished_at TEXT COLLATE "C"
);
CREATE INDEX stream_jobs_state ON stream_jobs (state, created_at);
