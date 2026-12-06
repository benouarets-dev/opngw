//! Public access to buckets (ADR-0127), modelled on Cloudflare R2: a managed URL
//! (`https://<bucket id>.<domain>`, off by default, rate limited) and custom domains (proven with
//! a TXT record or a verified domain of the organization, with TLS and cache settings). Both serve
//! only `GET` and `HEAD` of objects through the gateways.

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::routing::{get, post, put};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use super::config::{audit, republish, tenant_scope};
use super::{ApiError, ApiResult, AppState, AppStateRef, Authed};
use crate::domain::Permission;
use crate::domains::{normalize, record_name, record_value};
use crate::store::{BucketDomain, BucketPublic};

pub(super) fn routes() -> Router<AppStateRef> {
    Router::new()
        .route(
            "/tenants/{tenant}/storage/buckets/{name}/domains/managed",
            get(managed).put(set_managed),
        )
        .route(
            "/tenants/{tenant}/storage/buckets/{name}/domains/custom",
            get(custom_domains).post(add_custom_domain),
        )
        .route(
            "/tenants/{tenant}/storage/buckets/{name}/domains/custom/{domain}",
            put(update_custom_domain).delete(remove_custom_domain),
        )
        .route(
            "/tenants/{tenant}/storage/buckets/{name}/domains/custom/{domain}/verify",
            post(verify_custom_domain),
        )
}

/// A bucket's managed public URL.
#[derive(Debug, Serialize, ToSchema)]
pub struct ManagedDomainView {
    pub bucket_id: Uuid,
    /// Whether the managed URL serves the bucket's objects.
    pub enabled: bool,
    /// Its host (also while off), if the installation offers managed URLs.
    pub domain: Option<String>,
    /// `https://<domain>` while enabled.
    pub url: Option<String>,
}

/// Turns the managed URL on or off.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ManagedDomainInput {
    pub enabled: bool,
}

/// Caching of a custom domain's objects at the gateways (and edges).
#[derive(Debug, Clone, Copy, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct DomainCache {
    #[serde(default)]
    pub enabled: bool,
    /// Lifetime of objects without `Cache-Control` freshness (1–86 400 s, default 3600).
    #[serde(default = "default_ttl")]
    pub default_ttl_seconds: u32,
    /// Longest lifetime, also when an object asks for more (up to 604 800 s, default 86 400).
    #[serde(default = "default_max_ttl")]
    pub max_ttl_seconds: u32,
}

const fn default_ttl() -> u32 {
    3600
}
const fn default_max_ttl() -> u32 {
    86_400
}

/// The TXT record that proves a custom domain.
#[derive(Debug, Serialize, ToSchema)]
pub struct DomainVerification {
    /// `_opngw-verification.<domain>`.
    pub record_name: String,
    /// `opngw-verification=<token>`.
    pub record_value: String,
}

/// A custom domain of a bucket.
#[derive(Debug, Serialize, ToSchema)]
pub struct CustomDomainView {
    pub domain: String,
    /// `pending` (not verified yet), `active` (served) or `disabled`.
    pub status: String,
    pub enabled: bool,
    /// `1.2` or `1.3`.
    pub min_tls: String,
    pub cache: DomainCache,
    /// The record to create while the domain is pending.
    pub verification: Option<DomainVerification>,
    pub verified_at: Option<String>,
    pub created_at: String,
    /// `https://<domain>`.
    pub url: String,
}

/// The custom domains of a bucket (at most 50).
#[derive(Debug, Serialize, ToSchema)]
pub struct CustomDomainList {
    pub domains: Vec<CustomDomainView>,
}

/// A new custom domain.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CustomDomainInput {
    /// A host the organization controls, e.g. `assets.example.com` (no wildcards).
    pub domain: String,
    #[serde(default = "enabled")]
    pub enabled: bool,
    /// `1.2` (default) or `1.3`.
    #[serde(default)]
    pub min_tls: Option<String>,
    #[serde(default)]
    pub cache: Option<DomainCache>,
}

const fn enabled() -> bool {
    true
}

/// Changes of a custom domain; absent fields stay.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CustomDomainUpdate {
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub min_tls: Option<String>,
    #[serde(default)]
    pub cache: Option<DomainCache>,
}

fn view(d: BucketDomain) -> CustomDomainView {
    let status = match (d.verified_at.is_some(), d.enabled) {
        (false, _) => "pending",
        (true, true) => "active",
        (true, false) => "disabled",
    };
    CustomDomainView {
        status: status.into(),
        enabled: d.enabled,
        min_tls: d.min_tls,
        cache: DomainCache {
            enabled: d.cache_enabled,
            default_ttl_seconds: d.cache_default_ttl,
            max_ttl_seconds: d.cache_max_ttl,
        },
        verification: d.verified_at.is_none().then(|| DomainVerification {
            record_name: record_name(&d.host),
            record_value: record_value(&d.token),
        }),
        verified_at: d.verified_at.map(crate::clock::format),
        created_at: crate::clock::format(d.created_at),
        url: format!("https://{}", d.host),
        domain: d.host,
    }
}

fn public_config(state: &AppState) -> ApiResult<&crate::gateway::PublicBuckets> {
    state
        .login
        .upstream
        .public_buckets
        .as_ref()
        .ok_or_else(|| ApiError::unavailable("public buckets are not configured"))
}

async fn bucket(state: &AppState, tenant: Uuid, name: &str) -> ApiResult<BucketPublic> {
    state
        .storage
        .bucket_public(tenant, name)
        .await?
        .ok_or_else(ApiError::not_found)
}

async fn domain(state: &AppState, bucket: Uuid, host: &str) -> ApiResult<BucketDomain> {
    let host = normalize(host).ok_or_else(ApiError::not_found)?;
    state
        .storage
        .bucket_domains(bucket)
        .await?
        .into_iter()
        .find(|d| d.host == host)
        .ok_or_else(ApiError::not_found)
}

fn check_min_tls(value: &str) -> ApiResult<()> {
    if matches!(value, "1.2" | "1.3") {
        Ok(())
    } else {
        Err(ApiError::bad_request("min_tls is 1.2 or 1.3"))
    }
}

fn check_cache(cache: DomainCache) -> ApiResult<()> {
    opngw_core::config::validate_cache(&opngw_core::config::CacheConfig {
        enabled: cache.enabled,
        default_ttl_seconds: cache.default_ttl_seconds,
        max_ttl_seconds: cache.max_ttl_seconds,
        max_body_bytes: 10_485_760,
        stale_while_error_seconds: 0,
        tiered: true,
        vary: Vec::new(),
    })
    .map_err(ApiError::bad_request)
}

/// Storage nodes and gateways follow a change of public access.
async fn publish(state: &AppState) -> ApiResult<()> {
    state.storage_hub.notify();
    republish(state, None).await.map(|_| ())
}

fn managed_view(state: &AppState, bucket: &BucketPublic) -> ManagedDomainView {
    let domain = state
        .login
        .upstream
        .public_buckets
        .as_ref()
        .and_then(|c| c.domain.as_deref())
        .map(|d| crate::public_buckets::managed_host(bucket.id, d));
    ManagedDomainView {
        bucket_id: bucket.id,
        enabled: bucket.public_url,
        url: domain
            .as_ref()
            .filter(|_| bucket.public_url)
            .map(|d| format!("https://{d}")),
        domain,
    }
}

/// The bucket's managed public URL.
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/storage/buckets/{name}/domains/managed",
    tag = "storage", params(("tenant" = Uuid, Path), ("name" = String, Path)),
    responses((status = 200, body = ManagedDomainView), (status = 404, body = super::ErrorBody)))]
pub async fn managed(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, name)): Path<(Uuid, String)>,
) -> ApiResult<Json<ManagedDomainView>> {
    tenant_scope(&state, &authed, tenant).await?;
    let bucket = bucket(&state, tenant, &name).await?;
    Ok(Json(managed_view(&state, &bucket)))
}

/// Turns the managed public URL on or off.
///
/// While on, anyone may read the bucket's objects (never list or write them) at
/// `https://<bucket id>.<domain>`, rate limited per client.
#[utoipa::path(put, path = "/api/v1/tenants/{tenant}/storage/buckets/{name}/domains/managed",
    tag = "storage", request_body = ManagedDomainInput,
    params(("tenant" = Uuid, Path), ("name" = String, Path)),
    responses((status = 200, body = ManagedDomainView), (status = 404, body = super::ErrorBody),
              (status = 503, description = "the installation offers no managed URLs")))]
pub async fn set_managed(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, name)): Path<(Uuid, String)>,
    Json(input): Json<ManagedDomainInput>,
) -> ApiResult<Json<ManagedDomainView>> {
    let (org, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigWrite, scope)?;
    let mut bucket = bucket(&state, tenant, &name).await?;
    if input.enabled && public_config(&state)?.domain.is_none() {
        return Err(ApiError::unavailable(
            "this installation offers no managed URLs (hosting.public_buckets.domain)",
        ));
    }
    let action = if input.enabled {
        "storage.bucket.public_url.enable"
    } else {
        "storage.bucket.public_url.disable"
    };
    let entry = audit(&authed, org, tenant, action, format!("bucket:{name}"));
    state
        .storage
        .set_bucket_public_url(bucket.id, input.enabled, entry)
        .await?;
    bucket.public_url = input.enabled;
    publish(&state).await?;
    Ok(Json(managed_view(&state, &bucket)))
}

/// The bucket's custom domains.
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/storage/buckets/{name}/domains/custom",
    tag = "storage", params(("tenant" = Uuid, Path), ("name" = String, Path)),
    responses((status = 200, body = CustomDomainList), (status = 404, body = super::ErrorBody)))]
pub async fn custom_domains(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, name)): Path<(Uuid, String)>,
) -> ApiResult<Json<CustomDomainList>> {
    tenant_scope(&state, &authed, tenant).await?;
    let bucket = bucket(&state, tenant, &name).await?;
    let domains = state.storage.bucket_domains(bucket.id).await?;
    Ok(Json(CustomDomainList {
        domains: domains.into_iter().map(view).collect(),
    }))
}

/// Adds a custom domain.
///
/// A host under a domain the organization verified is active at once; otherwise the answer names
/// the TXT record that proves it (then `…/verify`). The host needs a DNS record pointing at the
/// gateways; its certificate is requested once it is active.
#[utoipa::path(post, path = "/api/v1/tenants/{tenant}/storage/buckets/{name}/domains/custom",
    tag = "storage", request_body = CustomDomainInput,
    params(("tenant" = Uuid, Path), ("name" = String, Path)),
    responses((status = 201, body = CustomDomainView), (status = 400, body = super::ErrorBody),
              (status = 403, body = super::ErrorBody, description = "reserved domain"),
              (status = 409, body = super::ErrorBody, description = "host taken"),
              (status = 503, description = "public buckets are not configured")))]
pub async fn add_custom_domain(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, name)): Path<(Uuid, String)>,
    Json(input): Json<CustomDomainInput>,
) -> ApiResult<(StatusCode, Json<CustomDomainView>)> {
    let (org, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigWrite, scope)?;
    let config = public_config(&state)?;
    let bucket = bucket(&state, tenant, &name).await?;
    let host = normalize(&input.domain).ok_or_else(|| {
        ApiError::bad_request("a host name like assets.example.com (no wildcards or addresses)")
    })?;
    if let Some(managed) = &config.domain
        && (host == *managed || host.ends_with(&format!(".{managed}")))
    {
        return Err(ApiError::bad_request(
            "hosts under the managed domain belong to managed URLs",
        ));
    }
    if state
        .login
        .upstream
        .platform_routes
        .iter()
        .any(|r| r.host.eq_ignore_ascii_case(&host))
    {
        return Err(ApiError::bad_request("this host belongs to the platform"));
    }
    super::reserved::check_tenant(&state, tenant, [host.as_str()]).await?;
    let min_tls = input.min_tls.unwrap_or_else(|| "1.2".into());
    check_min_tls(&min_tls)?;
    let cache = input.cache.unwrap_or(DomainCache {
        enabled: false,
        default_ttl_seconds: default_ttl(),
        max_ttl_seconds: default_max_ttl(),
    });
    check_cache(cache)?;
    // A host under a domain the organization proved (ADR-0043) needs no record of its own.
    let trusted = crate::domains::trusted_by(&host, &state.trusted_domains);
    let proven = trusted.is_some()
        || state.store.org_domains(org).await?.into_iter().any(|d| {
            d.verified_at.is_some()
                && (host == d.domain || host.ends_with(&format!(".{}", d.domain)))
        });
    let now = crate::clock::now();
    let domain = BucketDomain {
        host: host.clone(),
        bucket_id: bucket.id,
        token: crate::sso::oidc::random(),
        verified_at: proven.then_some(now),
        enabled: input.enabled,
        min_tls,
        cache_enabled: cache.enabled,
        cache_default_ttl: cache.default_ttl_seconds,
        cache_max_ttl: cache.max_ttl_seconds,
        created_at: now,
    };
    let entry = audit(
        &authed,
        org,
        tenant,
        "storage.bucket.domain.add",
        format!("bucket:{name}"),
    )
    .after(serde_json::json!({ "domain": host, "verified": proven,
        "verified_by": trusted.map(|s| format!("installation trust (suffix {s})")) }));
    match state.storage.create_bucket_domain(&domain, entry).await {
        Err(crate::store::StoreError::Conflict) => {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                "conflict",
                "this host is already the domain of a bucket",
            ));
        }
        other => other?,
    }
    if domain.active() {
        publish(&state).await?;
    }
    if domain.verified_at.is_none() {
        // Through the tenant's DNS provider when one serves the zone (ADR-0115); verified in
        // the background once it resolves.
        let pending = super::dns_records::Pending::bucket_domain(&domain);
        super::dns_records::publish_verification(
            &state,
            tenant,
            org,
            Some(authed.actor.user.id),
            &pending,
        )
        .await;
    }
    Ok((StatusCode::CREATED, Json(view(domain))))
}

/// Looks for the domain's TXT record and activates the domain.
#[utoipa::path(post,
    path = "/api/v1/tenants/{tenant}/storage/buckets/{name}/domains/custom/{domain}/verify",
    tag = "storage",
    params(("tenant" = Uuid, Path), ("name" = String, Path), ("domain" = String, Path)),
    responses((status = 200, body = CustomDomainView), (status = 404, body = super::ErrorBody),
              (status = 422, body = super::ErrorBody, description = "no such record yet")))]
pub async fn verify_custom_domain(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, name, host)): Path<(Uuid, String, String)>,
) -> ApiResult<Json<CustomDomainView>> {
    let (org, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigWrite, scope)?;
    let bucket = bucket(&state, tenant, &name).await?;
    let mut domain = domain(&state, bucket.id, &host).await?;
    if domain.verified_at.is_some() {
        return Ok(Json(view(domain)));
    }
    let (record, value) = (record_name(&domain.host), record_value(&domain.token));
    let trusted = crate::domains::trusted_by(&domain.host, &state.trusted_domains);
    if trusted.is_none() && !super::dns_records::txt_found(&state, &record, &value).await? {
        // Through the tenant's DNS provider when one serves the zone (ADR-0115).
        let pending = super::dns_records::Pending::bucket_domain(&domain);
        let auto = super::dns_records::publish_verification(
            &state,
            tenant,
            org,
            Some(authed.actor.user.id),
            &pending,
        )
        .await;
        let published = matches!(auto, super::dns_records::AutoDns::Published { .. });
        if !published || !super::dns_records::txt_found(&state, &record, &value).await? {
            return Err(ApiError::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "not_found",
                format!(
                    "no TXT record {record} = \"{value}\" yet (DNS changes can take a while){}",
                    auto.note()
                ),
            ));
        }
    }
    domain.verified_at = Some(crate::clock::now());
    let entry = audit(
        &authed,
        org,
        tenant,
        "storage.bucket.domain.verify",
        format!("bucket:{name}"),
    )
    .after(serde_json::json!({ "domain": domain.host,
        "verified_by": trusted.map(|s| format!("installation trust (suffix {s})")) }));
    state.storage.update_bucket_domain(&domain, entry).await?;
    publish(&state).await?;
    Ok(Json(view(domain)))
}

/// Changes whether a custom domain serves the bucket, its minimum TLS version and its cache.
#[utoipa::path(put,
    path = "/api/v1/tenants/{tenant}/storage/buckets/{name}/domains/custom/{domain}",
    tag = "storage", request_body = CustomDomainUpdate,
    params(("tenant" = Uuid, Path), ("name" = String, Path), ("domain" = String, Path)),
    responses((status = 200, body = CustomDomainView), (status = 400, body = super::ErrorBody),
              (status = 404, body = super::ErrorBody)))]
pub async fn update_custom_domain(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, name, host)): Path<(Uuid, String, String)>,
    Json(input): Json<CustomDomainUpdate>,
) -> ApiResult<Json<CustomDomainView>> {
    let (org, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigWrite, scope)?;
    let bucket = bucket(&state, tenant, &name).await?;
    let mut domain = domain(&state, bucket.id, &host).await?;
    if let Some(min_tls) = input.min_tls {
        check_min_tls(&min_tls)?;
        domain.min_tls = min_tls;
    }
    if let Some(cache) = input.cache {
        check_cache(cache)?;
        domain.cache_enabled = cache.enabled;
        domain.cache_default_ttl = cache.default_ttl_seconds;
        domain.cache_max_ttl = cache.max_ttl_seconds;
    }
    if let Some(enabled) = input.enabled {
        domain.enabled = enabled;
    }
    let entry = audit(
        &authed,
        org,
        tenant,
        "storage.bucket.domain.update",
        format!("bucket:{name}"),
    )
    .after(serde_json::json!({
        "domain": domain.host,
        "enabled": domain.enabled,
        "min_tls": domain.min_tls,
        "cache": domain.cache_enabled,
    }));
    state.storage.update_bucket_domain(&domain, entry).await?;
    publish(&state).await?;
    Ok(Json(view(domain)))
}

/// Removes a custom domain; the gateways stop serving it.
#[utoipa::path(delete,
    path = "/api/v1/tenants/{tenant}/storage/buckets/{name}/domains/custom/{domain}",
    tag = "storage",
    params(("tenant" = Uuid, Path), ("name" = String, Path), ("domain" = String, Path)),
    responses((status = 204), (status = 404, body = super::ErrorBody)))]
pub async fn remove_custom_domain(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, name, host)): Path<(Uuid, String, String)>,
) -> ApiResult<StatusCode> {
    let (org, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigWrite, scope)?;
    let bucket = bucket(&state, tenant, &name).await?;
    let domain = domain(&state, bucket.id, &host).await?;
    let entry = audit(
        &authed,
        org,
        tenant,
        "storage.bucket.domain.remove",
        format!("bucket:{name}"),
    )
    .before(serde_json::json!({ "domain": domain.host }));
    state
        .storage
        .delete_bucket_domain(bucket.id, &domain.host, entry)
        .await?;
    if domain.active() {
        publish(&state).await?;
    }
    Ok(StatusCode::NO_CONTENT)
}
