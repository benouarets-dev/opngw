-- Requests and bytes per tenant and UTC day from the gateways' usage reports (ADR-0110). Bytes in
-- are request Content-Lengths, bytes out the response body bytes sent. The billing job removes
-- days older than 400 days.
CREATE TABLE tenant_usage (
    tenant_id TEXT NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    day       TEXT NOT NULL,
    requests  INTEGER NOT NULL DEFAULT 0,
    bytes_in  INTEGER NOT NULL DEFAULT 0,
    bytes_out INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (tenant_id, day)
);
CREATE INDEX tenant_usage_day ON tenant_usage (day);
