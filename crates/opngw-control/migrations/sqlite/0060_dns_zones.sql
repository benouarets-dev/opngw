-- Authoritative DNS zones and records with optional DNSSEC (ECDSAP256SHA256) and health-based routing (M14).
CREATE TABLE dns_zones (
    id                 TEXT PRIMARY KEY,
    tenant_id          TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    name               TEXT NOT NULL UNIQUE,
    ttl                INTEGER NOT NULL DEFAULT 300,
    soa_serial         INTEGER NOT NULL DEFAULT 1,
    soa_mname          TEXT NOT NULL DEFAULT '',
    soa_rname          TEXT NOT NULL DEFAULT '',
    dnssec_key_tag     INTEGER,
    dnssec_public_key  TEXT,
    dnssec_ds_record   TEXT,
    dnssec_sealed_key  BLOB,
    created_at         TEXT NOT NULL,
    updated_at         TEXT NOT NULL
);
CREATE INDEX idx_dns_zones_tenant ON dns_zones(tenant_id);

CREATE TABLE dns_records (
    id           TEXT PRIMARY KEY,
    zone_id      TEXT NOT NULL REFERENCES dns_zones(id) ON DELETE CASCADE,
    name         TEXT NOT NULL,
    rtype        TEXT NOT NULL,
    ttl          INTEGER NOT NULL DEFAULT 300,
    values_json  TEXT NOT NULL,
    health_pool  TEXT,
    updated_at   TEXT NOT NULL,
    UNIQUE(zone_id, name, rtype)
);
CREATE INDEX idx_dns_records_zone ON dns_records(zone_id);
