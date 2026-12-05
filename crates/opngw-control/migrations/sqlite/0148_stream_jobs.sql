-- Transcoding jobs (ADR-0131 §5): one-off transcoder containers on runners. A job is queued when
-- an upload finishes, handed to a runner (running) and reports through the job API with its
-- token (the SHA-256 is stored).
CREATE TABLE stream_jobs (
    id          TEXT PRIMARY KEY,
    tenant_id   TEXT NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    video_uid   TEXT REFERENCES stream_videos (uid) ON DELETE CASCADE,
    kind        TEXT NOT NULL CHECK (kind IN ('transcode', 'download', 'media')),
    state       TEXT NOT NULL CHECK (state IN ('queued', 'running', 'done', 'failed')),
    input       TEXT NOT NULL DEFAULT '{}',
    token_hash  TEXT NOT NULL,
    runner_id   TEXT,
    attempts    INTEGER NOT NULL DEFAULT 0,
    error       TEXT,
    created_at  TEXT NOT NULL,
    started_at  TEXT,
    finished_at TEXT
);
CREATE INDEX stream_jobs_state ON stream_jobs (state, created_at);
