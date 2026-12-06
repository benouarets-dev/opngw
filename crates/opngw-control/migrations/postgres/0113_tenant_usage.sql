-- PostgreSQL mirror of sqlite/0113_tenant_usage.sql (ADR-0150).
-- Requests and bytes per tenant and UTC day from the gateways' usage reports (ADR-0110). Bytes in
-- are request Content-Lengths, bytes out the response body bytes sent. The billing job removes
-- days older than 400 days.
CREATE TABLE tenant_usage (
    tenant_id TEXT COLLATE "C" NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    day       TEXT COLLATE "C" NOT NULL,
    requests  BIGINT NOT NULL DEFAULT 0,
    bytes_in  BIGINT NOT NULL DEFAULT 0,
    bytes_out BIGINT NOT NULL DEFAULT 0,
    PRIMARY KEY (tenant_id, day)
);
CREATE INDEX tenant_usage_day ON tenant_usage (day);
