-- DNS records created by opngw. Pending rows are durable before any provider write so a
-- retried operation can recover a remote record by its opngw marker after a process crash.
CREATE TABLE managed_dns_records (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    dns_provider_id TEXT NOT NULL REFERENCES dns_providers(id) ON DELETE RESTRICT,
    name TEXT NOT NULL,
    kind TEXT NOT NULL CHECK(kind IN ('A', 'AAAA', 'CNAME')),
    content TEXT NOT NULL,
    state TEXT NOT NULL CHECK(state IN ('pending', 'active')),
    remote_zone_id TEXT,
    remote_record_id TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE(dns_provider_id, name, kind),
    CHECK ((state = 'pending' AND remote_zone_id IS NULL AND remote_record_id IS NULL)
        OR (state = 'active' AND remote_zone_id IS NOT NULL AND remote_record_id IS NOT NULL))
);
CREATE INDEX managed_dns_records_tenant ON managed_dns_records(tenant_id, name);
