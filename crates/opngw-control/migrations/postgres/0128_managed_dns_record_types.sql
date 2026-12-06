-- PostgreSQL mirror of sqlite/0128_managed_dns_record_types.sql (ADR-0150). Nothing refers to the
-- table, so the rebuild runs unchanged here.
-- Managed DNS records of every usual type (ADR-0115): A, AAAA, CNAME, TXT, MX, SRV, CAA and NS.
--
-- The record-set types (TXT, MX, SRV, CAA, NS) may hold several opngw-owned values at one name,
-- so a value is unique per provider, name, type and content; A, AAAA and CNAME stay one value
-- per provider, name and type (checked by the store, as before). `purpose` says why opngw owns
-- the record: NULL for route records and deployment DNS declarations (ADR-0065), `record` for a
-- record the tenant created through the records API, `verification:<claim>` for a domain
-- verification TXT record opngw published itself (`verification:realm:<id>`,
-- `verification:org_domain:<domain>`, `verification:bucket_domain:<host>`).
CREATE TABLE managed_dns_records_new (
    id TEXT COLLATE "C" PRIMARY KEY,
    tenant_id TEXT COLLATE "C" NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    dns_provider_id TEXT COLLATE "C" NOT NULL REFERENCES dns_providers(id) ON DELETE RESTRICT,
    name TEXT COLLATE "C" NOT NULL,
    kind TEXT COLLATE "C" NOT NULL
        CHECK (kind IN ('A', 'AAAA', 'CNAME', 'TXT', 'MX', 'SRV', 'CAA', 'NS')),
    content TEXT COLLATE "C" NOT NULL,
    state TEXT COLLATE "C" NOT NULL CHECK (state IN ('pending', 'active')),
    remote_zone_id TEXT COLLATE "C",
    remote_record_id TEXT COLLATE "C",
    created_at TEXT COLLATE "C" NOT NULL,
    updated_at TEXT COLLATE "C" NOT NULL,
    pending_action TEXT COLLATE "C" CHECK (pending_action IN ('update', 'delete')),
    pending_content TEXT COLLATE "C",
    purpose TEXT COLLATE "C",
    UNIQUE (dns_provider_id, name, kind, content),
    CHECK ((state = 'pending' AND remote_zone_id IS NULL AND remote_record_id IS NULL)
        OR (state = 'active' AND remote_zone_id IS NOT NULL AND remote_record_id IS NOT NULL))
);
INSERT INTO managed_dns_records_new (id, tenant_id, dns_provider_id, name, kind, content, state,
    remote_zone_id, remote_record_id, created_at, updated_at, pending_action, pending_content)
SELECT id, tenant_id, dns_provider_id, name, kind, content, state, remote_zone_id,
    remote_record_id, created_at, updated_at, pending_action, pending_content
FROM managed_dns_records;
DROP TABLE managed_dns_records;
ALTER TABLE managed_dns_records_new RENAME TO managed_dns_records;
CREATE INDEX managed_dns_records_tenant ON managed_dns_records (tenant_id, name);
CREATE INDEX managed_dns_records_purpose ON managed_dns_records (purpose)
    WHERE purpose IS NOT NULL;
