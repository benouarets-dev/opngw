-- PostgreSQL mirror of sqlite/0064_managed_dns_records.sql (ADR-0150).
-- DNS records created by opngw. Pending rows are durable before any provider write so a
-- retried operation can recover a remote record by its opngw marker after a process crash.
CREATE TABLE managed_dns_records (
    id TEXT COLLATE "C" PRIMARY KEY,
    tenant_id TEXT COLLATE "C" NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    dns_provider_id TEXT COLLATE "C" NOT NULL REFERENCES dns_providers(id) ON DELETE RESTRICT,
    name TEXT COLLATE "C" NOT NULL,
    kind TEXT COLLATE "C" NOT NULL CHECK(kind IN ('A', 'AAAA', 'CNAME')),
    content TEXT COLLATE "C" NOT NULL,
    state TEXT COLLATE "C" NOT NULL CHECK(state IN ('pending', 'active')),
    remote_zone_id TEXT COLLATE "C",
    remote_record_id TEXT COLLATE "C",
    created_at TEXT COLLATE "C" NOT NULL,
    updated_at TEXT COLLATE "C" NOT NULL,
    UNIQUE(dns_provider_id, name, kind),
    CHECK ((state = 'pending' AND remote_zone_id IS NULL AND remote_record_id IS NULL)
        OR (state = 'active' AND remote_zone_id IS NOT NULL AND remote_record_id IS NOT NULL))
);
CREATE INDEX managed_dns_records_tenant ON managed_dns_records(tenant_id, name);
