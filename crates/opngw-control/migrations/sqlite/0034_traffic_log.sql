-- Traffic log (M8): one record per routed request, reported by the gateways. No path, query,
-- headers or bodies; the client address arrives pseudonymized (IPv4 /24, IPv6 /48). Kept 14 days.
CREATE TABLE traffic_log (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    tenant_id    TEXT NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    node_id      TEXT NOT NULL,
    at           TEXT NOT NULL,
    request_id   TEXT NOT NULL,
    route        TEXT NOT NULL,
    version      TEXT NOT NULL,
    method       TEXT NOT NULL,
    status       INTEGER NOT NULL,
    duration_us  INTEGER NOT NULL,
    auth         TEXT NOT NULL,
    credential   TEXT NOT NULL,
    client       TEXT NOT NULL,
    upstream     TEXT NOT NULL
);
CREATE INDEX traffic_log_tenant ON traffic_log (tenant_id, id);
CREATE INDEX traffic_log_at ON traffic_log (at);
