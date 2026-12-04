//! Authoritative DNS zone and record management API with optional `DNSSEC` (`ECDSAP256SHA256`)
//! and health-based record binding (PLAN §9.1, M14).

use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use opngw_core::dns::{
    DNSSEC_ALG_ECDSAP256SHA256, DNSSEC_FLAGS_CSK, DnsRecordConfig, DnsRecordType, normalize_domain,
    validate_record,
};
use ring::digest::{SHA256, digest};
use ring::rand::SystemRandom;
use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
use serde::Deserialize;
use utoipa::ToSchema;
use uuid::Uuid;

use super::config::{audit, republish, tenant_scope};
use super::{ApiError, ApiResult, AppStateRef, Authed};
use crate::clock;
use crate::domain::Permission;
use crate::gateway::{DnsRecord, DnsZone, DnssecInfo};

/// Request body for creating an authoritative DNS zone.
#[derive(Debug, Deserialize, ToSchema)]
pub struct CreateZoneInput {
    /// Zone apex domain (e.g. `example.com`).
    pub name: String,
    /// Default zone & SOA TTL in seconds (30–86400, default 300).
    pub ttl: Option<u32>,
    /// Primary nameserver FQDN in SOA (defaults to `ns1.<zone>`).
    #[serde(default)]
    pub soa_mname: String,
    /// Responsible mailbox in SOA DNS format (defaults to `hostmaster.<zone>`).
    #[serde(default)]
    pub soa_rname: String,
    /// Enable live `DNSSEC` signing (`ECDSAP256SHA256`, generates CSK and `DS` record).
    #[serde(default)]
    pub dnssec: bool,
}

/// Request body for creating or updating a DNS record set in a zone.
#[derive(Debug, Deserialize, ToSchema)]
pub struct DnsRecordInput {
    /// Owner name relative to the zone (`"@"` for apex, `"api"`, `"*.app"`).
    pub name: String,
    /// Record type (`A`, `AAAA`, `CNAME`, `TXT`, `MX`, `NS`, `SRV`, `CAA`).
    pub rtype: String,
    /// Record TTL in seconds (30–86400, default 300).
    pub ttl: Option<u32>,
    /// One or more record values in presentation format.
    pub values: Vec<String>,
    /// Optional pool name/id (or `"@gateways"`) for live health-based `A`/`AAAA` filtering.
    pub health_pool: Option<String>,
}

/// Vault AAD context for sealing a zone's `DNSSEC` private signing key.
pub(crate) fn dnssec_vault_context(zone_id: Uuid) -> String {
    format!("dnssec:{zone_id}")
}

/// Lists authoritative DNS zones (with records and public `DNSSEC` DS metadata) of a tenant.
#[utoipa::path(
    get,
    path = "/api/v1/tenants/{tenant}/dns/zones",
    tag = "configuration",
    params(("tenant" = Uuid, Path)),
    responses((status = 200, body = Vec<DnsZone>))
)]
pub async fn list_zones(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
) -> ApiResult<Json<Vec<DnsZone>>> {
    let (_, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigRead, scope)?;
    Ok(Json(state.config.dns_zones(tenant).await?))
}

/// Gets a single authoritative DNS zone of a tenant.
#[utoipa::path(
    get,
    path = "/api/v1/tenants/{tenant}/dns/zones/{id}",
    tag = "configuration",
    params(("tenant" = Uuid, Path), ("id" = Uuid, Path)),
    responses((status = 200, body = DnsZone))
)]
pub async fn get_zone(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id)): Path<(Uuid, Uuid)>,
) -> ApiResult<Json<DnsZone>> {
    let (_, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigRead, scope)?;
    let zone = state
        .config
        .dns_zone(tenant, id)
        .await?
        .ok_or_else(ApiError::not_found)?;
    Ok(Json(zone))
}

/// Creates an authoritative DNS zone (optionally generating a `DNSSEC` `ECDSAP256SHA256` CSK) and
/// publishes it to gateways/edges.
#[utoipa::path(
    post,
    path = "/api/v1/tenants/{tenant}/dns/zones",
    tag = "configuration",
    params(("tenant" = Uuid, Path)),
    request_body = CreateZoneInput,
    responses((status = 201, body = DnsZone))
)]
pub async fn create_zone(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
    Json(input): Json<CreateZoneInput>,
) -> ApiResult<(StatusCode, Json<DnsZone>)> {
    let (org, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigWrite, scope)?;
    let name =
        normalize_domain(&input.name, false).map_err(|e| ApiError::bad_request(e.to_string()))?;
    super::reserved::check_tenant(&state, tenant, [name.as_str()]).await?;
    let ttl = input.ttl.unwrap_or(opngw_core::dns::DEFAULT_TTL);
    if !(30..=86_400).contains(&ttl) {
        return Err(ApiError::bad_request(
            "zone ttl must be between 30 and 86400",
        ));
    }
    let primary_ns = if input.soa_mname.trim().is_empty() {
        String::new()
    } else {
        normalize_domain(&input.soa_mname, false)
            .map_err(|e| ApiError::bad_request(e.to_string()))?
    };
    let admin_email = if input.soa_rname.trim().is_empty() {
        String::new()
    } else {
        normalize_domain(&input.soa_rname, false)
            .map_err(|e| ApiError::bad_request(e.to_string()))?
    };
    let id = Uuid::now_v7();
    let (dnssec, sealed_key) = if input.dnssec {
        let vault = state.vault.as_deref().ok_or_else(|| {
            ApiError::unavailable("encryption key is required for DNSSEC signing")
        })?;
        let (info, pkcs8) = generate_p256_dnssec(&name)?;
        let sealed = vault
            .seal(&dnssec_vault_context(id), &pkcs8)
            .map_err(|e| ApiError::internal(&e))?;
        (Some(info), Some(sealed))
    } else {
        (None, None)
    };
    let now = clock::now();
    let zone = DnsZone {
        id,
        tenant_id: tenant,
        name: name.clone(),
        ttl,
        soa_serial: 1,
        soa_mname: primary_ns,
        soa_rname: admin_email,
        dnssec,
        records: Vec::new(),
        created_at: now,
        updated_at: now,
    };
    let entry = audit(
        &authed,
        org,
        tenant,
        "dns.zone.create",
        format!("dns_zone:{id}"),
    )
    .after(serde_json::json!({ "name": name, "dnssec": input.dnssec }));
    state
        .config
        .create_dns_zone(&zone, sealed_key.as_deref(), entry)
        .await?;
    republish(&state, None).await?;
    Ok((StatusCode::CREATED, Json(zone)))
}

/// Deletes an authoritative DNS zone and all its records, then republishes snapshots.
#[utoipa::path(
    delete,
    path = "/api/v1/tenants/{tenant}/dns/zones/{id}",
    tag = "configuration",
    params(("tenant" = Uuid, Path), ("id" = Uuid, Path)),
    responses((status = 204))
)]
pub async fn delete_zone(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id)): Path<(Uuid, Uuid)>,
) -> ApiResult<StatusCode> {
    let (org, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigWrite, scope)?;
    let entry = audit(
        &authed,
        org,
        tenant,
        "dns.zone.delete",
        format!("dns_zone:{id}"),
    );
    state.config.delete_dns_zone(tenant, id, entry).await?;
    republish(&state, None).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Adds a DNS record set to an authoritative zone and republishes snapshots.
#[utoipa::path(
    post,
    path = "/api/v1/tenants/{tenant}/dns/zones/{id}/records",
    tag = "configuration",
    params(("tenant" = Uuid, Path), ("id" = Uuid, Path)),
    request_body = DnsRecordInput,
    responses((status = 201, body = DnsRecord))
)]
pub async fn create_record(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, zone_id)): Path<(Uuid, Uuid)>,
    Json(input): Json<DnsRecordInput>,
) -> ApiResult<(StatusCode, Json<DnsRecord>)> {
    let (org, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigWrite, scope)?;
    let zone = state
        .config
        .dns_zone(tenant, zone_id)
        .await?
        .ok_or_else(ApiError::not_found)?;
    if zone.records.len() >= opngw_core::dns::MAX_RECORDS_PER_ZONE {
        return Err(ApiError::bad_request(
            "zone has reached the maximum record limit",
        ));
    }
    let record = build_validated_record(&state, tenant, &zone, Uuid::now_v7(), input).await?;
    check_cname_rules(&zone, &record, None)?;
    let entry = audit(
        &authed,
        org,
        tenant,
        "dns.record.create",
        format!("dns_record:{}", record.id),
    )
    .after(serde_json::json!({ "zone": zone.name, "name": record.name, "rtype": record.rtype.as_str() }));
    state
        .config
        .save_dns_record(tenant, &record, true, entry)
        .await?;
    republish(&state, None).await?;
    Ok((StatusCode::CREATED, Json(record)))
}

/// Updates an existing DNS record set in an authoritative zone and republishes snapshots.
#[utoipa::path(
    put,
    path = "/api/v1/tenants/{tenant}/dns/zones/{id}/records/{record_id}",
    tag = "configuration",
    params(("tenant" = Uuid, Path), ("id" = Uuid, Path), ("record_id" = Uuid, Path)),
    request_body = DnsRecordInput,
    responses((status = 200, body = DnsRecord))
)]
pub async fn update_record(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, zone_id, record_id)): Path<(Uuid, Uuid, Uuid)>,
    Json(input): Json<DnsRecordInput>,
) -> ApiResult<Json<DnsRecord>> {
    let (org, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigWrite, scope)?;
    let zone = state
        .config
        .dns_zone(tenant, zone_id)
        .await?
        .ok_or_else(ApiError::not_found)?;
    let record = build_validated_record(&state, tenant, &zone, record_id, input).await?;
    check_cname_rules(&zone, &record, Some(record_id))?;
    let entry = audit(
        &authed,
        org,
        tenant,
        "dns.record.update",
        format!("dns_record:{record_id}"),
    )
    .after(serde_json::json!({ "zone": zone.name, "name": record.name, "rtype": record.rtype.as_str() }));
    state
        .config
        .save_dns_record(tenant, &record, false, entry)
        .await?;
    republish(&state, None).await?;
    Ok(Json(record))
}

/// Deletes a DNS record set from an authoritative zone and republishes snapshots.
#[utoipa::path(
    delete,
    path = "/api/v1/tenants/{tenant}/dns/zones/{id}/records/{record_id}",
    tag = "configuration",
    params(("tenant" = Uuid, Path), ("id" = Uuid, Path), ("record_id" = Uuid, Path)),
    responses((status = 204))
)]
pub async fn delete_record(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, zone_id, record_id)): Path<(Uuid, Uuid, Uuid)>,
) -> ApiResult<StatusCode> {
    let (org, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigWrite, scope)?;
    let entry = audit(
        &authed,
        org,
        tenant,
        "dns.record.delete",
        format!("dns_record:{record_id}"),
    );
    state
        .config
        .delete_dns_record(tenant, zone_id, record_id, entry)
        .await?;
    republish(&state, None).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn build_validated_record(
    state: &AppStateRef,
    tenant: Uuid,
    zone: &DnsZone,
    record_id: Uuid,
    input: DnsRecordInput,
) -> ApiResult<DnsRecord> {
    let rtype = DnsRecordType::parse(&input.rtype).ok_or_else(|| {
        ApiError::bad_request(format!(
            "unsupported record type {:?} (use A, AAAA, CNAME, TXT, MX, NS, SRV, CAA)",
            input.rtype
        ))
    })?;
    let health_pool = match input.health_pool {
        None => None,
        Some(raw) if raw.trim().is_empty() => None,
        Some(raw) if raw.trim() == "@gateways" => Some("@gateways".to_owned()),
        Some(raw) => {
            let trimmed = raw.trim();
            let pools = state.config.pools(tenant).await?;
            let found = pools
                .iter()
                .find(|p| p.name == trimmed || p.id.to_string() == trimmed)
                .ok_or_else(|| {
                    ApiError::bad_request(format!("unknown health_pool {trimmed:?} in tenant"))
                })?;
            Some(found.id.to_string())
        }
    };
    let mut cfg = DnsRecordConfig {
        name: input.name,
        rtype,
        ttl: input.ttl.unwrap_or(zone.ttl),
        values: input.values,
        health_pool,
    };
    validate_record(&mut cfg, &zone.name).map_err(|e| ApiError::bad_request(e.to_string()))?;
    Ok(DnsRecord {
        id: record_id,
        zone_id: zone.id,
        name: cfg.name,
        rtype: cfg.rtype,
        ttl: cfg.ttl,
        values: cfg.values,
        health_pool: cfg.health_pool,
        updated_at: clock::now(),
    })
}

fn check_cname_rules(
    zone: &DnsZone,
    candidate: &DnsRecord,
    ignore_id: Option<Uuid>,
) -> ApiResult<()> {
    for existing in &zone.records {
        if Some(existing.id) == ignore_id || existing.name != candidate.name {
            continue;
        }
        if candidate.rtype == DnsRecordType::Cname || existing.rtype == DnsRecordType::Cname {
            return Err(ApiError::bad_request(format!(
                "CNAME at {:?} cannot coexist with other record types",
                candidate.name
            )));
        }
    }
    Ok(())
}

/// Generates a fresh P-256 `ECDSAP256SHA256` CSK and returns `(public_metadata, pkcs8_bytes)`.
fn generate_p256_dnssec(zone_name: &str) -> ApiResult<(DnssecInfo, Vec<u8>)> {
    let rng = SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
        .map_err(|_| ApiError::internal(&"DNSSEC key generation failed"))?;
    let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &rng)
        .map_err(|_| ApiError::internal(&"DNSSEC key parsing failed"))?;
    let raw_pub = pair.public_key().as_ref();
    if raw_pub.len() != 65 || raw_pub[0] != 0x04 {
        return Err(ApiError::internal(&"unexpected P-256 key format"));
    }
    let xy = &raw_pub[1..];
    let mut rdata = Vec::with_capacity(4 + xy.len());
    rdata.extend_from_slice(&DNSSEC_FLAGS_CSK.to_be_bytes());
    rdata.push(3); // protocol 3
    rdata.push(DNSSEC_ALG_ECDSAP256SHA256);
    rdata.extend_from_slice(xy);
    let key_tag = rfc4034_key_tag(&rdata);
    let ds_hex = rfc4034_ds_sha256_hex(zone_name, &rdata);
    Ok((
        DnssecInfo {
            key_tag,
            algorithm: DNSSEC_ALG_ECDSAP256SHA256,
            flags: DNSSEC_FLAGS_CSK,
            public_key: B64.encode(xy),
            ds_record: format!("{key_tag} {DNSSEC_ALG_ECDSAP256SHA256} 2 {ds_hex}"),
        },
        pkcs8.as_ref().to_vec(),
    ))
}

fn rfc4034_key_tag(rdata: &[u8]) -> u16 {
    let mut ac: u32 = 0;
    for (i, &b) in rdata.iter().enumerate() {
        ac += if i & 1 == 1 {
            u32::from(b)
        } else {
            u32::from(b) << 8
        };
    }
    ac += (ac >> 16) & 0xffff;
    u16::try_from(ac & 0xffff).unwrap_or(0)
}

fn rfc4034_ds_sha256_hex(zone_name: &str, dnskey_rdata: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut input = Vec::with_capacity(zone_name.len() + 2 + dnskey_rdata.len());
    for label in zone_name.trim_end_matches('.').split('.') {
        if let Ok(len) = u8::try_from(label.len()) {
            input.push(len);
            input.extend_from_slice(label.to_ascii_lowercase().as_bytes());
        }
    }
    input.push(0);
    input.extend_from_slice(dnskey_rdata);
    let hash = digest(&SHA256, &input);
    let mut hex = String::with_capacity(64);
    for b in hash.as_ref() {
        let _ = write!(hex, "{b:02X}");
    }
    hex
}
