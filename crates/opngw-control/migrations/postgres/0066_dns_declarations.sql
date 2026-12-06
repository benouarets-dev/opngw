-- PostgreSQL mirror of sqlite/0066_dns_declarations.sql (ADR-0150).
-- Editable public DNS declarations. A deployment stores an immutable copy in its draft JSON.
CREATE TABLE tenant_dns_declarations (
    tenant_id TEXT COLLATE "C" NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    dns_provider_id TEXT COLLATE "C" NOT NULL REFERENCES dns_providers(id) ON DELETE RESTRICT,
    name TEXT COLLATE "C" NOT NULL,
    kind TEXT COLLATE "C" NOT NULL CHECK(kind IN ('A', 'AAAA', 'CNAME')),
    content TEXT COLLATE "C" NOT NULL,
    PRIMARY KEY (tenant_id, dns_provider_id, name, kind)
);

CREATE TABLE deployment_dns_declarations (
    tenant_id TEXT COLLATE "C" NOT NULL,
    revision BIGINT NOT NULL,
    dns_provider_id TEXT COLLATE "C" NOT NULL REFERENCES dns_providers(id) ON DELETE RESTRICT,
    name TEXT COLLATE "C" NOT NULL,
    kind TEXT COLLATE "C" NOT NULL CHECK(kind IN ('A', 'AAAA', 'CNAME')),
    content TEXT COLLATE "C" NOT NULL,
    PRIMARY KEY (tenant_id, revision, dns_provider_id, name, kind),
    FOREIGN KEY (tenant_id, revision) REFERENCES tenant_deployments(tenant_id, revision) ON DELETE CASCADE
);
