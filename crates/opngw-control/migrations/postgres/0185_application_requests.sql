-- PostgreSQL mirror of sqlite/0185_application_requests.sql (ADR-0150).
-- Request metrics of hosted applications (ADR-0158): what the gateways count per component pool
-- (`app-…`, the pool names the application, environment and component), added up over all
-- gateways per minute (resolution 60, kept 2 days) and per hour (resolution 3600, kept 30 days).
-- latency_0 … latency_13 count requests per latency bucket
-- (opngw_core::app_metrics::LATENCY_BOUNDS_US plus one open-ended bucket).
CREATE TABLE application_requests (
    tenant_id   TEXT COLLATE "C" NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    pool        TEXT COLLATE "C" NOT NULL,
    resolution  BIGINT NOT NULL,
    bucket      BIGINT NOT NULL,
    requests    BIGINT NOT NULL DEFAULT 0,
    status_2xx  BIGINT NOT NULL DEFAULT 0,
    status_3xx  BIGINT NOT NULL DEFAULT 0,
    status_4xx  BIGINT NOT NULL DEFAULT 0,
    status_5xx  BIGINT NOT NULL DEFAULT 0,
    duration_us BIGINT NOT NULL DEFAULT 0,
    latency_0   BIGINT NOT NULL DEFAULT 0,
    latency_1   BIGINT NOT NULL DEFAULT 0,
    latency_2   BIGINT NOT NULL DEFAULT 0,
    latency_3   BIGINT NOT NULL DEFAULT 0,
    latency_4   BIGINT NOT NULL DEFAULT 0,
    latency_5   BIGINT NOT NULL DEFAULT 0,
    latency_6   BIGINT NOT NULL DEFAULT 0,
    latency_7   BIGINT NOT NULL DEFAULT 0,
    latency_8   BIGINT NOT NULL DEFAULT 0,
    latency_9   BIGINT NOT NULL DEFAULT 0,
    latency_10  BIGINT NOT NULL DEFAULT 0,
    latency_11  BIGINT NOT NULL DEFAULT 0,
    latency_12  BIGINT NOT NULL DEFAULT 0,
    latency_13  BIGINT NOT NULL DEFAULT 0,
    PRIMARY KEY (tenant_id, pool, resolution, bucket)
);

CREATE INDEX application_requests_age ON application_requests (resolution, bucket);
