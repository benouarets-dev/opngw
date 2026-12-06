-- PostgreSQL mirror of sqlite/0060_dns_zones.sql (ADR-0150).
-- Authoritative DNS zones and records with optional DNSSEC (ECDSAP256SHA256) and health-based routing (M14).
CREATE TABLE dns_zones (
    id                 TEXT COLLATE "C" PRIMARY KEY,
    tenant_id          TEXT COLLATE "C" NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    name               TEXT COLLATE "C" NOT NULL UNIQUE,
    ttl                BIGINT NOT NULL DEFAULT 300,
    soa_serial         BIGINT NOT NULL DEFAULT 1,
    soa_mname          TEXT COLLATE "C" NOT NULL DEFAULT '',
    soa_rname          TEXT COLLATE "C" NOT NULL DEFAULT '',
    dnssec_key_tag     BIGINT,
    dnssec_public_key  TEXT COLLATE "C",
    dnssec_ds_record   TEXT COLLATE "C",
    dnssec_sealed_key  BYTEA,
    created_at         TEXT COLLATE "C" NOT NULL,
    updated_at         TEXT COLLATE "C" NOT NULL
);
CREATE INDEX idx_dns_zones_tenant ON dns_zones(tenant_id);

CREATE TABLE dns_records (
    id           TEXT COLLATE "C" PRIMARY KEY,
    zone_id      TEXT COLLATE "C" NOT NULL REFERENCES dns_zones(id) ON DELETE CASCADE,
    name         TEXT COLLATE "C" NOT NULL,
    rtype        TEXT COLLATE "C" NOT NULL,
    ttl          BIGINT NOT NULL DEFAULT 300,
    values_json  TEXT COLLATE "C" NOT NULL,
    health_pool  TEXT COLLATE "C",
    updated_at   TEXT COLLATE "C" NOT NULL,
    UNIQUE(zone_id, name, rtype)
);
CREATE INDEX idx_dns_records_zone ON dns_records(zone_id);
