-- Security events reported by the nodes (M5): firewall and managed rule matches. Kept 14 days.
-- No client address and no request content (PLAN §5.10).
CREATE TABLE security_events (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    tenant_id   TEXT NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    node_id     TEXT NOT NULL,
    at          TEXT NOT NULL,
    request_id  TEXT NOT NULL,
    route       TEXT NOT NULL,
    rule        TEXT NOT NULL,
    action      TEXT NOT NULL,
    location    TEXT NOT NULL,
    method      TEXT NOT NULL
);
CREATE INDEX security_events_tenant ON security_events (tenant_id, id);
CREATE INDEX security_events_at ON security_events (at);
