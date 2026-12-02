-- Retention periods per tenant (M8, ADR-0038). Without a row the defaults apply.
CREATE TABLE tenant_retention (
    tenant_id            TEXT PRIMARY KEY REFERENCES tenants (id) ON DELETE CASCADE,
    traffic_days         INTEGER NOT NULL,
    security_event_days  INTEGER NOT NULL,
    usage_days           INTEGER NOT NULL,
    updated_at           TEXT NOT NULL
);
CREATE INDEX version_usage_tenant_day ON version_usage (tenant_id, day);
CREATE INDEX security_events_tenant_at ON security_events (tenant_id, at);
CREATE INDEX traffic_log_tenant_at ON traffic_log (tenant_id, at);
