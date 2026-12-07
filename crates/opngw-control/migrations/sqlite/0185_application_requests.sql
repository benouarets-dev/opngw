-- Request metrics of hosted applications (ADR-0158): what the gateways count per component pool
-- (`app-…`, the pool names the application, environment and component), added up over all
-- gateways per minute (resolution 60, kept 2 days) and per hour (resolution 3600, kept 30 days).
-- latency_0 … latency_13 count requests per latency bucket
-- (opngw_core::app_metrics::LATENCY_BOUNDS_US plus one open-ended bucket).
CREATE TABLE application_requests (
    tenant_id   TEXT NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    pool        TEXT NOT NULL,
    resolution  INTEGER NOT NULL,
    bucket      INTEGER NOT NULL,
    requests    INTEGER NOT NULL DEFAULT 0,
    status_2xx  INTEGER NOT NULL DEFAULT 0,
    status_3xx  INTEGER NOT NULL DEFAULT 0,
    status_4xx  INTEGER NOT NULL DEFAULT 0,
    status_5xx  INTEGER NOT NULL DEFAULT 0,
    duration_us INTEGER NOT NULL DEFAULT 0,
    latency_0   INTEGER NOT NULL DEFAULT 0,
    latency_1   INTEGER NOT NULL DEFAULT 0,
    latency_2   INTEGER NOT NULL DEFAULT 0,
    latency_3   INTEGER NOT NULL DEFAULT 0,
    latency_4   INTEGER NOT NULL DEFAULT 0,
    latency_5   INTEGER NOT NULL DEFAULT 0,
    latency_6   INTEGER NOT NULL DEFAULT 0,
    latency_7   INTEGER NOT NULL DEFAULT 0,
    latency_8   INTEGER NOT NULL DEFAULT 0,
    latency_9   INTEGER NOT NULL DEFAULT 0,
    latency_10  INTEGER NOT NULL DEFAULT 0,
    latency_11  INTEGER NOT NULL DEFAULT 0,
    latency_12  INTEGER NOT NULL DEFAULT 0,
    latency_13  INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (tenant_id, pool, resolution, bucket)
);

CREATE INDEX application_requests_age ON application_requests (resolution, bucket);
