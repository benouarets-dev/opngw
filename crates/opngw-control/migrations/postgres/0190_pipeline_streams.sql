-- PostgreSQL mirror of sqlite/0190_pipeline_streams.sql (ADR-0150).
-- Pipelines as tenant objects (ADR-0159 §1): streams receive records, sinks describe the files,
-- pipelines connect a stream to a sink with SQL. Ids are 32 lower-case hex digits (Cloudflare's).
-- `definition` is the object as created (JSON, without credentials).
CREATE TABLE pipeline_streams (
    id          TEXT COLLATE "C" PRIMARY KEY,
    tenant_id   TEXT COLLATE "C" NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    name        TEXT COLLATE "C" NOT NULL,
    definition  TEXT COLLATE "C" NOT NULL,
    version     BIGINT NOT NULL DEFAULT 1,
    created_at  TEXT COLLATE "C" NOT NULL,
    modified_at TEXT COLLATE "C" NOT NULL,
    UNIQUE (tenant_id, name)
);

CREATE TABLE pipeline_sinks (
    id          TEXT COLLATE "C" PRIMARY KEY,
    tenant_id   TEXT COLLATE "C" NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    name        TEXT COLLATE "C" NOT NULL,
    definition  TEXT COLLATE "C" NOT NULL,
    version     BIGINT NOT NULL DEFAULT 1,
    created_at  TEXT COLLATE "C" NOT NULL,
    modified_at TEXT COLLATE "C" NOT NULL,
    UNIQUE (tenant_id, name)
);

-- A pipeline reads one stream and writes one sink; both stay while a pipeline uses them.
-- `failures` counts rolls that failed in a row, `failure_reason` is the last one's error.
CREATE TABLE pipeline_pipelines (
    id             TEXT COLLATE "C" PRIMARY KEY,
    tenant_id      TEXT COLLATE "C" NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    name           TEXT COLLATE "C" NOT NULL,
    sql_text       TEXT COLLATE "C" NOT NULL,
    stream_id      TEXT COLLATE "C" NOT NULL REFERENCES pipeline_streams (id),
    sink_id        TEXT COLLATE "C" NOT NULL REFERENCES pipeline_sinks (id),
    failures       BIGINT NOT NULL DEFAULT 0,
    failure_reason TEXT COLLATE "C",
    created_at     TEXT COLLATE "C" NOT NULL,
    modified_at    TEXT COLLATE "C" NOT NULL,
    UNIQUE (tenant_id, name)
);

CREATE INDEX pipeline_pipelines_stream ON pipeline_pipelines (stream_id);
CREATE INDEX pipeline_pipelines_sink ON pipeline_pipelines (sink_id);
