//! Gateway configuration of a tenant (draft), deployments, rollout status and nodes.

use std::sync::Arc;

use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use opngw_core::NodeRole;
use opngw_core::auth::{JWT_ALGORITHMS, RouteAccess, validate_access};
use opngw_core::config::{
    CircuitBreakerConfig, CrsConfig, HealthCheckConfig, PoolConfig, RetryConfig, RouteConfig,
    UpstreamProtocol, is_host_port, normalize_host, normalize_prefix, validate_routing,
    validate_traffic,
};
use opngw_core::transform::{CorsConfig, RewriteConfig, validate_cors, validate_rewrite};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use super::{ApiError, ApiResult, AppState, AppStateRef, Authed};
use crate::audit::AuditEntry;
use crate::auth::{self, Token};
use crate::clock;
use crate::domain::{Permission, Scope};
use crate::gateway::{
    self, Api, ApiKey, Deployment, Directory, Draft, Introspection, Node, PendingChanges, Pool,
    Route, SignedSnapshot, SnapshotInput, TenantRouting,
};
use crate::node_status::{NodeView, Targets};

// ----------------------------------------------------------------------------- DTOs

/// Pool to create or replace.
#[derive(Deserialize, ToSchema)]
pub struct PoolInput {
    /// Name, unique within the tenant.
    pub name: String,
    /// Target addresses `host:port` (plain HTTP/1.1 until M4).
    pub targets: Vec<String>,
    /// Active health check (fields default as in the gateway configuration).
    #[schema(value_type = Option<Object>)]
    pub health_check: Option<HealthCheckConfig>,
    /// Connect to the targets with mTLS (target certificates from the tenant CA).
    #[serde(default)]
    pub tls: bool,
    /// Circuit breaker, e.g. `{"consecutive_failures": 5, "open_ms": 30000}`; absent = off.
    #[serde(default)]
    #[schema(value_type = Option<Object>)]
    pub circuit_breaker: Option<CircuitBreakerConfig>,
    /// Slow start in ms (1000–600000) for targets returning to rotation; absent = off.
    #[serde(default)]
    pub slow_start_ms: Option<u64>,
    /// `http1` (default) or `http2`: HTTP/2 to the targets, for gRPC (h2c without `tls`).
    #[serde(default)]
    #[schema(value_type = Option<String>)]
    pub protocol: UpstreamProtocol,
}

/// API to create.
#[derive(Deserialize, ToSchema)]
pub struct ApiInput {
    /// Name, unique within the tenant.
    pub name: String,
}

/// Route to create or replace.
#[derive(Deserialize, ToSchema)]
pub struct RouteInput {
    /// API of the route.
    pub api_id: Uuid,
    /// Exact (`api.example.com`) or wildcard (`*.example.com`) host; empty = any host.
    pub host: Option<String>,
    /// Path prefix, e.g. `/users`.
    pub prefix: String,
    /// Target pool.
    pub pool_id: Uuid,
    /// Remove the prefix before forwarding.
    #[serde(default)]
    pub strip_prefix: bool,
    /// Who may call the route: `{"public": true}`, `{"api_key": {"scopes": []}}` and/or
    /// `{"oauth": {"directory": "<directory id>", "scopes": []}}`. Routes are denied by default.
    #[schema(value_type = Object)]
    pub access: RouteAccess,
    /// Rate limits, e.g. `[{"key": "ip", "requests": 100, "window_seconds": 60}]`; keys `ip`,
    /// `credential`, `route`.
    #[serde(default)]
    #[schema(value_type = Vec<Object>)]
    pub rate_limits: Vec<opngw_core::ratelimit::RateLimit>,
    /// Quotas, e.g. `[{"key": "credential", "requests": 10000, "period": "month"}]`.
    #[serde(default)]
    #[schema(value_type = Vec<Object>)]
    pub quotas: Vec<opngw_core::ratelimit::Quota>,
    /// Version of the API the route belongs to (its name); absent = unversioned.
    #[serde(default)]
    pub version: Option<String>,
    /// Largest request body in bytes (1 byte – 1 GiB, capped by each node's own limit); absent =
    /// the node's limit.
    #[serde(default)]
    pub max_body_bytes: Option<u64>,
    /// Time to the response head in ms (1–300000), all attempts included; absent = the node's
    /// request timeout.
    #[serde(default)]
    pub timeout_ms: Option<u64>,
    /// Retries, e.g. `{"attempts": 2, "per_try_timeout_ms": 1000, "on": [502, 503, 504]}`; only
    /// requests without a body are retried.
    #[serde(default)]
    #[schema(value_type = Option<Object>)]
    pub retries: Option<RetryConfig>,
    /// Rewrites, e.g. `{"prefix": "/v1", "request_headers": {"set": {"x-tenant": "acme"}},
    /// "response_headers": {"remove": ["server"]}}`.
    #[serde(default)]
    #[schema(value_type = Option<Object>)]
    pub rewrite: Option<RewriteConfig>,
    /// CORS, e.g. `{"origins": ["https://app.example.com"], "credentials": true}`.
    #[serde(default)]
    #[schema(value_type = Option<Object>)]
    pub cors: Option<CorsConfig>,
    /// Forward WebSocket upgrades; with CORS only allowed origins may connect.
    #[serde(default)]
    pub websockets: bool,
    /// Waiting room for traffic peaks: `{"max_active_users": 500, "new_users_per_minute": 100}`.
    #[serde(default)]
    #[schema(value_type = Option<Object>)]
    pub waiting_room: Option<opngw_core::config::WaitingRoomConfig>,
    /// Tenant-isolated response caching: `{"default_ttl_seconds": 60, "tiered": true}`.
    #[serde(default)]
    #[schema(value_type = Option<Object>)]
    pub cache: Option<opngw_core::config::CacheConfig>,
    /// `proxy-wasm` plugins executed on request/response headers (M13).
    #[serde(default)]
    #[schema(value_type = Vec<Object>)]
    pub wasm_plugins: Vec<opngw_core::config::WasmPluginConfig>,
}

impl RouteInput {
    /// A route with defaults for everything but its place, pool, access and version.
    pub(super) const fn new(
        api_id: Uuid,
        host: Option<String>,
        prefix: String,
        pool_id: Uuid,
        access: RouteAccess,
        version: Option<String>,
    ) -> Self {
        Self {
            api_id,
            host,
            prefix,
            pool_id,
            strip_prefix: false,
            access,
            rate_limits: Vec::new(),
            quotas: Vec::new(),
            version,
            max_body_bytes: None,
            timeout_ms: None,
            retries: None,
            rewrite: None,
            cors: None,
            websockets: false,
            waiting_room: None,
            cache: None,
            wasm_plugins: Vec::new(),
        }
    }
}

/// Result of a deployment.
#[derive(Serialize, ToSchema)]
pub struct DeployResult {
    /// The new revision.
    pub deployment: Deployment,
}

/// Rollout status of the tenant's configuration.
#[derive(Serialize, ToSchema)]
pub struct Rollout {
    /// Newest global configuration version.
    pub published_version: u64,
    /// Newest revision of this tenant.
    pub revision: Option<i64>,
    /// Global version that contains it; nodes reporting at least this version run it.
    pub required_version: Option<i64>,
    /// Nodes with their last report.
    pub nodes: Vec<Node>,
}

/// Node to register.
#[derive(Deserialize, ToSchema)]
pub struct NodeInput {
    /// Unique name.
    pub name: String,
    /// `gateway` or `edge`.
    #[schema(value_type = String)]
    pub role: NodeRole,
    /// Region (`a-z`, `0-9`, `-`).
    pub region: Option<String>,
}

/// A registered node; the token is shown exactly once.
#[derive(Serialize, ToSchema)]
pub struct NodeCreated {
    /// Node.
    pub node: Node,
    /// Token for the node's `sync.token_file`.
    pub token: String,
    /// Public key for the node's `sync.signing_key`.
    pub signing_key: String,
}

/// Sync API information for operators.
#[derive(Serialize, ToSchema)]
pub struct SyncInfo {
    /// Ed25519 public key (base64) that nodes pin.
    pub signing_key: String,
    /// Newest published version.
    pub version: u64,
}

// ----------------------------------------------------------------------------- helpers

pub(super) async fn tenant_scope(
    state: &AppState,
    authed: &Authed,
    tenant: Uuid,
) -> ApiResult<(Uuid, Scope)> {
    let t = state
        .store
        .tenant(tenant)
        .await?
        .ok_or_else(ApiError::not_found)?;
    let org = t.organization_id;
    let scope = Scope::Tenant { org, tenant };
    if !authed.actor.can(Permission::ConfigRead, scope) {
        return Err(ApiError::not_found());
    }
    Ok((org, scope))
}

pub(super) fn audit(
    authed: &Authed,
    org: Uuid,
    tenant: Uuid,
    action: &'static str,
    subject: String,
) -> AuditEntry {
    AuditEntry::new(Some(authed.actor.user.id), action, subject)
        .org(org)
        .tenant(tenant)
}

pub(super) fn pool_from_input(id: Uuid, tenant: Uuid, input: PoolInput) -> ApiResult<Pool> {
    let name = input.name.trim().to_owned();
    if name.is_empty() || name.chars().count() > 100 {
        return Err(ApiError::bad_request("name must have 1–100 characters"));
    }
    let targets: Vec<String> = input.targets.iter().map(|t| t.trim().to_owned()).collect();
    if let Some(bad) = targets.iter().find(|t| !is_host_port(t)) {
        return Err(ApiError::bad_request(format!(
            "target {bad:?} must be host:port"
        )));
    }
    // Reuse the gateway's validation for target count and health check settings.
    let check = PoolConfig {
        name: id.to_string(),
        targets: targets.clone(),
        health_check: input.health_check.clone(),
        tls: input.tls,
        tls_name: None,
        circuit_breaker: input.circuit_breaker,
        slow_start_ms: input.slow_start_ms,
        protocol: input.protocol,
        wake: false,
        restarting: false,
        isolate_host: None,
    };
    validate_routing(&[check], &mut []).map_err(|e| ApiError::bad_request(e.to_string()))?;
    Ok(Pool {
        id,
        tenant_id: tenant,
        name,
        targets,
        health_check: input.health_check,
        tls: input.tls,
        circuit_breaker: input.circuit_breaker,
        slow_start_ms: input.slow_start_ms,
        protocol: input.protocol,
        updated_at: clock::now(),
    })
}

pub(super) fn route_from_input(id: Uuid, tenant: Uuid, input: &RouteInput) -> ApiResult<Route> {
    opngw_core::ratelimit::validate(&input.rate_limits).map_err(ApiError::bad_request)?;
    opngw_core::ratelimit::validate_quotas(&input.quotas).map_err(ApiError::bad_request)?;
    validate_traffic(input.timeout_ms, input.retries.as_ref()).map_err(ApiError::bad_request)?;
    if let Some(rewrite) = &input.rewrite {
        validate_rewrite(rewrite, input.strip_prefix).map_err(ApiError::bad_request)?;
    }
    if let Some(cors) = &input.cors {
        validate_cors(cors).map_err(ApiError::bad_request)?;
    }
    if input
        .max_body_bytes
        .is_some_and(|b| b == 0 || b > opngw_core::config::MAX_ROUTE_BODY_BYTES)
    {
        return Err(ApiError::bad_request(
            "max_body_bytes must be between 1 byte and 1 GiB",
        ));
    }
    let prefix = normalize_prefix(input.prefix.trim()).ok_or_else(|| {
        ApiError::bad_request(
            "prefix must start with '/' and must not contain '?', '#', '//' or dot segments",
        )
    })?;
    let host = match input.host.as_deref().map(str::trim) {
        None | Some("") => None,
        Some(h) => Some(
            normalize_host(h)
                .ok_or_else(|| ApiError::bad_request(format!("invalid host {h:?}")))?,
        ),
    };
    if let Some(wr) = &input.waiting_room {
        opngw_core::config::validate_waiting_room(wr).map_err(ApiError::bad_request)?;
    }
    if let Some(cache) = &input.cache {
        opngw_core::config::validate_cache(cache).map_err(ApiError::bad_request)?;
    }
    if !input.wasm_plugins.is_empty() {
        opngw_core::config::validate_wasm_plugins(&input.wasm_plugins)
            .map_err(ApiError::bad_request)?;
    }
    Ok(Route {
        id,
        tenant_id: tenant,
        api_id: input.api_id,
        host,
        prefix,
        pool_id: input.pool_id,
        strip_prefix: input.strip_prefix,
        access: input.access.clone(),
        rate_limits: input.rate_limits.clone(),
        quotas: input.quotas.clone(),
        max_body_bytes: input.max_body_bytes,
        crs: None,
        timeout_ms: input.timeout_ms,
        retries: input.retries.clone(),
        rewrite: input.rewrite.clone(),
        cors: input.cors.clone(),
        websockets: input.websockets,
        waiting_room: input.waiting_room.clone(),
        cache: input.cache.clone(),
        wasm_plugins: input.wasm_plugins.clone(),
        version: input
            .version
            .as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .map(str::to_owned),
        updated_at: clock::now(),
    })
}

/// Checks that an OpenAPI document compiles and describes at least one operation.
pub(super) fn check_schema(document: &serde_json::Value) -> ApiResult<()> {
    if document.to_string().len() > opngw_waf::openapi::MAX_DOCUMENT_BYTES {
        return Err(ApiError::bad_request("the document is larger than 2 MiB"));
    }
    let spec = opngw_waf::openapi::Spec::compile(document)
        .map_err(|e| ApiError::bad_request(format!("OpenAPI document: {e}")))?;
    if spec.operations() == 0 {
        return Err(ApiError::bad_request(
            "OpenAPI document: no operations (get, post, …) in paths",
        ));
    }
    Ok(())
}

/// A versioned route must name a version of its API.
pub(super) async fn check_version(state: &AppState, route: &Route) -> ApiResult<()> {
    let Some(name) = &route.version else {
        return Ok(());
    };
    let known = state
        .config
        .apis(route.tenant_id)
        .await?
        .iter()
        .find(|a| a.id == route.api_id)
        .is_some_and(|a| a.versions.iter().any(|v| &v.name == name));
    if known {
        Ok(())
    } else {
        Err(ApiError::bad_request(format!(
            "the API has no version {name:?}"
        )))
    }
}

/// Everything whose tokens routes of the tenant can accept: token issuers and user directories.
pub(crate) async fn issuers(state: &AppState, tenant: Uuid) -> ApiResult<Vec<Directory>> {
    let mut all = state.config.directories(tenant).await?;
    all.extend(
        state
            .realms
            .realms(tenant)
            .await?
            .into_iter()
            .map(|r| Directory {
                id: r.id,
                tenant_id: r.tenant_id,
                name: r.name,
                // The snapshot carries its keys; the address is for people.
                jwks_uri: format!("https://{}/oauth2/jwks", r.domain),
                issuer: r.issuer,
                audiences: vec![r.audience],
                algorithms: vec!["ES256".into()],
                introspection: None,
                updated_at: r.updated_at,
            }),
    );
    Ok(all)
}

/// Checks the access rule of a route against the tenant's directories (default-deny).
pub(super) async fn check_access(state: &AppState, route: &Route) -> ApiResult<()> {
    let directories: Vec<_> = issuers(state, route.tenant_id)
        .await?
        .iter()
        .map(Directory::to_config)
        .collect();
    let probe = RouteConfig {
        host: route.host.clone(),
        prefix: route.prefix.clone(),
        pool: route.pool_id.to_string(),
        strip_prefix: route.strip_prefix,
        access: route.access.clone(),
        tenant: Some(route.tenant_id.to_string()),
        api: None,
        rate_limits: route.rate_limits.clone(),
        quotas: route.quotas.clone(),
        max_body_bytes: route.max_body_bytes,
        schema: None,
        crs: None,
        version: None,
        timeout_ms: None,
        retries: None,
        rewrite: None,
        cors: None,
        websockets: false,
        region: None,
        waiting_room: None,
        cache: None,
        wasm_plugins: Vec::new(),
        bucket: None,
        bucket_cors: Vec::new(),
    };
    validate_access(&[probe], &[], &directories).map_err(|e| ApiError::bad_request(e.to_string()))
}

/// Builds and signs a snapshot from the publishing transaction's input.
fn builder(
    state: &AppState,
) -> impl Fn(u64, &SnapshotInput) -> Result<SignedSnapshot, String> + Send + Sync + use<> {
    let key = Arc::clone(&state.signer);
    let login = state.login.upstream.clone();
    let vault = state.vault.clone();
    move |version: u64, input: &SnapshotInput| {
        let mut snapshot = gateway::merge(version, input, &login)?;
        if !input.dns_zones.is_empty() {
            use base64::Engine as _;
            snapshot.dns_zones = input
                .dns_zones
                .iter()
                .map(|z| {
                    let mut cfg = z.config.clone();
                    if let (Some(info), Some(sealed)) = (&z.dnssec_info, &z.sealed_dnssec_key) {
                        let vault = vault.as_deref().ok_or_else(|| {
                            "encryption key is required to unseal DNSSEC zone keys".to_owned()
                        })?;
                        let pkcs8 = vault
                            .open(&super::dns::dnssec_vault_context(z.id), sealed)
                            .map_err(|e| {
                                format!("failed to unseal DNSSEC key for {}: {e}", cfg.name)
                            })?;
                        cfg.dnssec = Some(opngw_core::dns::DnssecZoneKey {
                            key_tag: info.key_tag,
                            algorithm: info.algorithm,
                            flags: info.flags,
                            public_key_b64: info.public_key.clone(),
                            ds_record: info.ds_record.clone(),
                            private_pkcs8_b64: base64::engine::general_purpose::STANDARD
                                .encode(&pkcs8),
                        });
                    }
                    Ok::<_, String>(cfg)
                })
                .collect::<Result<Vec<_>, _>>()?;
            opngw_core::dns::validate_dns_zones(&mut snapshot.dns_zones)
                .map_err(|e| e.to_string())?;
        }
        key.sign(&snapshot)
    }
}

/// Publishes a new version after a live change (API keys, directories, certificates) and pushes it
/// to the nodes; returns the new version.
pub(crate) async fn republish(state: &AppState, entry: Option<AuditEntry>) -> ApiResult<u64> {
    let signed = state.config.publish(&builder(state), entry).await?;
    let version = signed.version;
    tracing::info!(version, "configuration republished");
    state.hub.publish(signed);
    Ok(version)
}

/// Distributes ended Zero Trust sessions to the gateways (ADR-0112). The revocation itself is
/// stored already; a failed publication is retried by the next one and only logged.
pub(crate) async fn zero_trust_revoked(state: &AppState) {
    if let Err(err) = republish(state, None).await {
        tracing::error!(error = ?err, "cannot publish ended Zero Trust sessions");
    }
}

/// Deploys a tenant configuration: next revision, merged and signed global version, push to nodes.
async fn deploy_routing(
    state: &AppState,
    authed: &Authed,
    org: Uuid,
    tenant: Uuid,
    routing: &TenantRouting,
    draft: Option<&Draft>,
    action: &'static str,
) -> ApiResult<Deployment> {
    if let Some(draft) = draft {
        for record in &draft.dns {
            if !routing
                .routes
                .iter()
                .any(|route| route.host.as_deref() == Some(&record.name))
            {
                return Err(ApiError::bad_request(
                    "declared DNS name is not a host in this deployment",
                ));
            }
        }
    }
    // Edges send a pinned tenant's requests to its region by host (ADR-0042).
    if state
        .store
        .tenant(tenant)
        .await?
        .is_some_and(|t| t.region.is_some())
        && routing.routes.iter().any(|r| r.host.is_none())
    {
        return Err(ApiError::bad_request(
            "every route of a tenant pinned to a region needs a host",
        ));
    }
    let build = builder(state);
    let entry =
        audit(authed, org, tenant, action, format!("tenant:{tenant}")).after(serde_json::json!({
            "routes": routing.routes.len(),
            "pools": routing.pools.len(),
        }));
    let (deployment, signed) = state
        .config
        .deploy(tenant, authed.actor.user.id, routing, draft, &build, entry)
        .await?;
    tracing::info!(%tenant, revision = deployment.revision, version = signed.version, "configuration deployed");
    state.hub.publish(signed);
    Ok(deployment)
}

// ----------------------------------------------------------------------------- pools

/// Pools of a tenant.
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/pools", tag = "configuration",
    params(("tenant" = Uuid, Path)), responses((status = 200, body = Vec<Pool>)))]
pub async fn pools(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
) -> ApiResult<Json<Vec<Pool>>> {
    tenant_scope(&state, &authed, tenant).await?;
    Ok(Json(state.config.pools(tenant).await?))
}

/// Creates a pool.
#[utoipa::path(post, path = "/api/v1/tenants/{tenant}/pools", tag = "configuration", request_body = PoolInput,
    params(("tenant" = Uuid, Path)), responses((status = 201, body = Pool), (status = 409, body = super::ErrorBody)))]
pub async fn create_pool(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
    Json(input): Json<PoolInput>,
) -> ApiResult<Response> {
    let (org, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigWrite, scope)?;
    let pool = pool_from_input(Uuid::now_v7(), tenant, input)?;
    let entry = audit(
        &authed,
        org,
        tenant,
        "pool.create",
        format!("pool:{}", pool.id),
    )
    .after(&pool);
    state.config.save_pool(&pool, true, entry).await?;
    Ok((StatusCode::CREATED, Json(pool)).into_response())
}

/// Replaces a pool.
#[utoipa::path(put, path = "/api/v1/tenants/{tenant}/pools/{id}", tag = "configuration", request_body = PoolInput,
    params(("tenant" = Uuid, Path), ("id" = Uuid, Path)), responses((status = 200, body = Pool)))]
pub async fn update_pool(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id)): Path<(Uuid, Uuid)>,
    Json(input): Json<PoolInput>,
) -> ApiResult<Json<Pool>> {
    let (org, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigWrite, scope)?;
    let before = state
        .config
        .pools(tenant)
        .await?
        .into_iter()
        .find(|p| p.id == id);
    let pool = pool_from_input(id, tenant, input)?;
    let entry = audit(&authed, org, tenant, "pool.update", format!("pool:{id}"))
        .before(before)
        .after(&pool);
    state.config.save_pool(&pool, false, entry).await?;
    Ok(Json(pool))
}

/// Deletes an unused pool.
#[utoipa::path(delete, path = "/api/v1/tenants/{tenant}/pools/{id}", tag = "configuration",
    params(("tenant" = Uuid, Path), ("id" = Uuid, Path)), responses((status = 204), (status = 422, body = super::ErrorBody)))]
pub async fn delete_pool(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id)): Path<(Uuid, Uuid)>,
) -> ApiResult<StatusCode> {
    let (org, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigWrite, scope)?;
    let entry = audit(&authed, org, tenant, "pool.delete", format!("pool:{id}"));
    state.config.delete_pool(tenant, id, entry).await?;
    Ok(StatusCode::NO_CONTENT)
}

// ----------------------------------------------------------------------------- APIs

/// APIs of a tenant.
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/apis", tag = "configuration",
    params(("tenant" = Uuid, Path)), responses((status = 200, body = Vec<Api>)))]
pub async fn apis(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
) -> ApiResult<Json<Vec<Api>>> {
    tenant_scope(&state, &authed, tenant).await?;
    Ok(Json(state.config.apis(tenant).await?))
}

/// Creates an API.
#[utoipa::path(post, path = "/api/v1/tenants/{tenant}/apis", tag = "configuration", request_body = ApiInput,
    params(("tenant" = Uuid, Path)), responses((status = 201, body = Api)))]
pub async fn create_api(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
    Json(input): Json<ApiInput>,
) -> ApiResult<Response> {
    let (org, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigWrite, scope)?;
    let name = input.name.trim().to_owned();
    if name.is_empty() || name.chars().count() > 100 {
        return Err(ApiError::bad_request("name must have 1–100 characters"));
    }
    let api = Api {
        id: Uuid::now_v7(),
        tenant_id: tenant,
        name,
        schema: None,
        versions: Vec::new(),
        created_at: clock::now(),
    };
    let entry = audit(
        &authed,
        org,
        tenant,
        "api.create",
        format!("api:{}", api.id),
    )
    .after(&api);
    state.config.create_api(&api, entry).await?;
    Ok((StatusCode::CREATED, Json(api)).into_response())
}

/// Sets the OpenAPI document of an API and its validation mode (draft; live after a deployment).
#[utoipa::path(put, path = "/api/v1/tenants/{tenant}/apis/{id}/schema", tag = "configuration",
    request_body = crate::gateway::ApiSchema,
    params(("tenant" = Uuid, Path), ("id" = Uuid, Path)), responses((status = 200, body = Api)))]
pub async fn set_api_schema(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id)): Path<(Uuid, Uuid)>,
    Json(input): Json<crate::gateway::ApiSchema>,
) -> ApiResult<Json<Api>> {
    let (org, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigWrite, scope)?;
    check_schema(&input.document)?;
    let mut api = state
        .config
        .apis(tenant)
        .await?
        .into_iter()
        .find(|a| a.id == id)
        .ok_or_else(ApiError::not_found)?;
    api.schema = Some(input);
    let entry = audit(&authed, org, tenant, "api.schema", format!("api:{id}"))
        .after(api.schema.as_ref().map(|s| s.mode));
    state
        .config
        .set_api_schema(tenant, id, api.schema.as_ref(), entry)
        .await?;
    Ok(Json(api))
}

/// Removes the OpenAPI document of an API (draft).
#[utoipa::path(delete, path = "/api/v1/tenants/{tenant}/apis/{id}/schema", tag = "configuration",
    params(("tenant" = Uuid, Path), ("id" = Uuid, Path)), responses((status = 204)))]
pub async fn delete_api_schema(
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
        "api.schema_delete",
        format!("api:{id}"),
    );
    state.config.set_api_schema(tenant, id, None, entry).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Deletes an API and its routes.
#[utoipa::path(delete, path = "/api/v1/tenants/{tenant}/apis/{id}", tag = "configuration",
    params(("tenant" = Uuid, Path), ("id" = Uuid, Path)), responses((status = 204)))]
pub async fn delete_api(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id)): Path<(Uuid, Uuid)>,
) -> ApiResult<StatusCode> {
    let (org, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigWrite, scope)?;
    let entry = audit(&authed, org, tenant, "api.delete", format!("api:{id}"));
    state.config.delete_api(tenant, id, entry).await?;
    Ok(StatusCode::NO_CONTENT)
}

// ----------------------------------------------------------------------------- routes

/// Routes of a tenant (draft).
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/routes", tag = "configuration",
    params(("tenant" = Uuid, Path)), responses((status = 200, body = Vec<Route>)))]
pub async fn routes(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
) -> ApiResult<Json<Vec<Route>>> {
    tenant_scope(&state, &authed, tenant).await?;
    Ok(Json(state.config.routes(tenant).await?))
}

/// Creates a route.
#[utoipa::path(post, path = "/api/v1/tenants/{tenant}/routes", tag = "configuration", request_body = RouteInput,
    params(("tenant" = Uuid, Path)), responses((status = 201, body = Route), (status = 409, body = super::ErrorBody)))]
pub async fn create_route(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
    Json(input): Json<RouteInput>,
) -> ApiResult<Response> {
    let (org, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigWrite, scope)?;
    let route = route_from_input(Uuid::now_v7(), tenant, &input)?;
    super::reserved::check_tenant(&state, tenant, route.host.as_deref()).await?;
    check_access(&state, &route).await?;
    check_version(&state, &route).await?;
    let entry = audit(
        &authed,
        org,
        tenant,
        "route.create",
        format!("route:{}", route.id),
    )
    .after(&route);
    state.config.save_route(&route, true, entry).await?;
    Ok((StatusCode::CREATED, Json(route)).into_response())
}

/// Replaces a route.
#[utoipa::path(put, path = "/api/v1/tenants/{tenant}/routes/{id}", tag = "configuration", request_body = RouteInput,
    params(("tenant" = Uuid, Path), ("id" = Uuid, Path)), responses((status = 200, body = Route)))]
pub async fn update_route(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id)): Path<(Uuid, Uuid)>,
    Json(input): Json<RouteInput>,
) -> ApiResult<Json<Route>> {
    let (org, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigWrite, scope)?;
    let before = state
        .config
        .routes(tenant)
        .await?
        .into_iter()
        .find(|r| r.id == id);
    let route = route_from_input(id, tenant, &input)?;
    super::reserved::check_tenant(&state, tenant, route.host.as_deref()).await?;
    check_access(&state, &route).await?;
    check_version(&state, &route).await?;
    let entry = audit(&authed, org, tenant, "route.update", format!("route:{id}"))
        .before(before)
        .after(&route);
    state.config.save_route(&route, false, entry).await?;
    Ok(Json(route))
}

/// Sets or clears the anomaly scoring rules of a draft route.
#[utoipa::path(put, path = "/api/v1/tenants/{tenant}/routes/{id}/crs", tag = "configuration",
    request_body(content = Option<Object>, description = "Inline rules, optional upstream profile, mode, paranoia and threshold. Send null to clear."),
    params(("tenant" = Uuid, Path), ("id" = Uuid, Path)), responses((status = 204, description = "Draft updated")))]
pub async fn set_route_crs(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id)): Path<(Uuid, Uuid)>,
    Json(crs): Json<Option<CrsConfig>>,
) -> ApiResult<StatusCode> {
    let (org, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigWrite, scope)?;
    if let Some(config) = &crs {
        gateway::validate_crs(config).map_err(ApiError::bad_request)?;
    }
    let action = if crs.is_some() {
        "route.crs.set"
    } else {
        "route.crs.clear"
    };
    let entry = audit(&authed, org, tenant, action, format!("route:{id}"));
    state
        .config
        .set_route_crs(tenant, id, crs.as_ref(), entry)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Deletes a route.
#[utoipa::path(delete, path = "/api/v1/tenants/{tenant}/routes/{id}", tag = "configuration",
    params(("tenant" = Uuid, Path), ("id" = Uuid, Path)), responses((status = 204)))]
pub async fn delete_route(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id)): Path<(Uuid, Uuid)>,
) -> ApiResult<StatusCode> {
    let (org, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigWrite, scope)?;
    let entry = audit(&authed, org, tenant, "route.delete", format!("route:{id}"));
    state.config.delete_route(tenant, id, entry).await?;
    Ok(StatusCode::NO_CONTENT)
}

// ----------------------------------------------------------------------------- deployments

/// Deployed revisions of a tenant, newest first.
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/deployments", tag = "configuration",
    params(("tenant" = Uuid, Path)), responses((status = 200, body = Vec<Deployment>)))]
pub async fn deployments(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
) -> ApiResult<Json<Vec<Deployment>>> {
    tenant_scope(&state, &authed, tenant).await?;
    Ok(Json(state.config.deployments(tenant).await?))
}

/// Deploys the current draft (validated, conflict-checked against other tenants, signed, pushed).
#[utoipa::path(post, path = "/api/v1/tenants/{tenant}/deployments", tag = "configuration",
    params(("tenant" = Uuid, Path)), responses((status = 201, body = DeployResult), (status = 422, body = super::ErrorBody)))]
pub async fn deploy(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
) -> ApiResult<Response> {
    let (org, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigDeploy, scope)?;
    let deployment = deploy_draft(&state, &authed, org, tenant, "config.deploy").await?;
    Ok((StatusCode::CREATED, Json(DeployResult { deployment })).into_response())
}

/// Validates, signs and pushes the tenant's draft. Firewall rules, lists and the managed WAF go
/// live this way on every change (ADR-0082); the caller checks the permission.
pub(super) async fn deploy_draft(
    state: &AppState,
    authed: &Authed,
    org: Uuid,
    tenant: Uuid,
    action: &'static str,
) -> ApiResult<Deployment> {
    let draft = state.config.draft(tenant).await?;
    let directories = issuers(state, tenant).await?;
    let routing = TenantRouting::from_draft(&draft, &directories)
        .map_err(|m| ApiError::new(StatusCode::UNPROCESSABLE_ENTITY, "invalid", m))?;
    deploy_routing(state, authed, org, tenant, &routing, Some(&draft), action).await
}

/// Deploys an earlier revision again (rollback); the draft stays unchanged.
#[utoipa::path(post, path = "/api/v1/tenants/{tenant}/deployments/{revision}/rollback", tag = "configuration",
    params(("tenant" = Uuid, Path), ("revision" = i64, Path)), responses((status = 201, body = DeployResult)))]
pub async fn rollback(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, revision)): Path<(Uuid, i64)>,
) -> ApiResult<Response> {
    let (org, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigDeploy, scope)?;
    let routing = state
        .config
        .deployment_config(tenant, revision)
        .await?
        .ok_or_else(ApiError::not_found)?;
    // The rolled-back revision's draft becomes the base for "discard".
    let draft = state.config.deployment_draft(tenant, revision).await?;
    let deployment = deploy_routing(
        &state,
        &authed,
        org,
        tenant,
        &routing,
        draft.as_ref(),
        "config.rollback",
    )
    .await?;
    Ok((StatusCode::CREATED, Json(DeployResult { deployment })).into_response())
}

/// Undeployed changes of the draft compared with the newest deployment.
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/changes", tag = "configuration",
    params(("tenant" = Uuid, Path)), responses((status = 200, body = PendingChanges)))]
pub async fn changes(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
) -> ApiResult<Json<PendingChanges>> {
    tenant_scope(&state, &authed, tenant).await?;
    let draft = state.config.draft(tenant).await?;
    let deployed = state.config.deployed_draft(tenant).await?;
    let deployed = deployed
        .as_ref()
        .map(|(revision, d)| (*revision, d.as_ref()));
    Ok(Json(PendingChanges::compare(&draft, deployed)))
}

/// Resets the draft (APIs, pools, routes) to the newest deployment.
#[utoipa::path(post, path = "/api/v1/tenants/{tenant}/changes/discard", tag = "configuration",
    params(("tenant" = Uuid, Path)), responses((status = 204), (status = 409, body = super::ErrorBody)))]
pub async fn discard(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
) -> ApiResult<StatusCode> {
    let (org, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigWrite, scope)?;
    let (revision, draft) = match state.config.deployed_draft(tenant).await? {
        Some((revision, Some(draft))) => (revision, draft),
        Some(_) => {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                "not_discardable",
                "the deployed revision predates stored drafts; deploy once to enable discarding",
            ));
        }
        None => {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                "not_discardable",
                "nothing deployed yet",
            ));
        }
    };
    let entry = audit(
        &authed,
        org,
        tenant,
        "config.discard",
        format!("tenant:{tenant}"),
    )
    .after(serde_json::json!({ "revision": revision }));
    state.config.replace_draft(tenant, &draft, entry).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Which nodes run the tenant's newest revision.
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/rollout", tag = "configuration",
    params(("tenant" = Uuid, Path)), responses((status = 200, body = Rollout)))]
pub async fn rollout(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
) -> ApiResult<Json<Rollout>> {
    tenant_scope(&state, &authed, tenant).await?;
    let latest = state.config.deployments(tenant).await?.into_iter().next();
    Ok(Json(Rollout {
        published_version: state.hub.version(),
        revision: latest.as_ref().map(|d| d.revision),
        required_version: latest.map(|d| d.config_version),
        nodes: state.config.nodes().await?,
    }))
}

// ----------------------------------------------------------------------------- nodes (platform)

/// Registered nodes with their sync status by role; runners with the isolate hosts they started
/// again in the last 24 hours (`isolate_restarts`).
///
/// Gateways and edges are compared with the configuration snapshot of their region, runners with
/// their assignment, database and storage nodes with the state delivered on their watch stream;
/// `offline` after three minutes without contact. A runner lists the isolate hosts it started
/// again in the last 24 hours (`isolate_restarts`: tenant, at, reason `memory`, `crashed` or
/// `stalled`, count; at most 20) and its disk (`disk`: free space of its file systems with `low`,
/// space of its volumes, as measured every few minutes).
#[utoipa::path(get, path = "/api/v1/nodes", tag = "configuration",
    responses((status = 200, body = Vec<NodeView>)))]
pub async fn nodes(
    State(state): State<AppStateRef>,
    authed: Authed,
) -> ApiResult<Json<Vec<NodeView>>> {
    authed.require(Permission::PlatformManage, Scope::Platform)?;
    let nodes = state.config.nodes().await?;
    let targets = Targets {
        snapshot: state.hub.stable_version(),
        canary_snapshot: state.hub.version(),
        canaries: nodes
            .iter()
            .filter(|n| n.role.is_data_plane() && state.hub.is_canary(n.region.as_deref()))
            .map(|n| n.id)
            .collect(),
        assignments: state.runners.assignment_versions().await?,
        database: state.databases.database_version().await?,
        storage: state.storage.storage_version().await?,
    };
    let capabilities = state.runners.runner_capabilities().await?;
    let now = clock::now();
    let restarts = state
        .runners
        .isolate_restarts(
            now - crate::node_status::ISOLATE_RESTARTS_SINCE,
            crate::node_status::ISOLATE_RESTARTS_LIMIT * nodes.len().max(1),
        )
        .await?;
    let disks = state.runners.runner_disks().await?;
    let reported = state.runners.runner_memory().await?;
    let reserve = state
        .hosting_config
        .as_ref()
        .and_then(|h| h.memory_reserve_bytes);
    let mut views = Vec::with_capacity(nodes.len());
    for node in nodes {
        let id = node.id;
        let memory = if node.role == NodeRole::Runner {
            let (_, assigned) =
                super::hosting::planned_workloads(&state, node.id, None, None).await?;
            Some(crate::memory_budget::view(
                &assigned,
                reported.iter().find(|m| m.node_id == node.id),
                reserve,
                now,
            ))
        } else {
            None
        };
        let mut view = NodeView::new(node, &targets, now)
            .with_restarts(&restarts)
            .with_disk(&disks)
            .with_memory(memory);
        if let Some((_, c)) = capabilities.iter().find(|(n, _)| *n == id) {
            view.capabilities.clone_from(c);
        }
        views.push(view);
    }
    Ok(Json(views))
}

/// Registers a node and returns its token once (nodes can also join with a setup key).
#[utoipa::path(post, path = "/api/v1/nodes", tag = "configuration", request_body = NodeInput,
    responses((status = 201, body = NodeCreated), (status = 409, body = super::ErrorBody)))]
pub async fn create_node(
    State(state): State<AppStateRef>,
    authed: Authed,
    Json(input): Json<NodeInput>,
) -> ApiResult<Response> {
    authed.require(Permission::PlatformManage, Scope::Platform)?;
    let name = input.name.trim().to_owned();
    if !crate::domain::is_valid_slug(&name) {
        return Err(ApiError::bad_request(
            "name must be 1–63 characters a-z, 0-9 and '-'",
        ));
    }
    let token = Token::generate();
    let now = clock::now();
    let node = Node {
        id: Uuid::now_v7(),
        name,
        role: input.role,
        created_at: now,
        last_seen_at: None,
        software_version: None,
        reported_version: None,
        report_ok: None,
        report_error: None,
        region: super::nodes::region(input.region.as_deref())?,
        approved: true,
        rotate_requested: false,
        token_issued_at: now,
    };
    let entry = AuditEntry::new(
        Some(authed.actor.user.id),
        "node.create",
        format!("node:{}", node.id),
    )
    .after(&node);
    state.config.create_node(&node, &token.hash, entry).await?;
    // Node-to-node mTLS only accepts nodes listed in the snapshot.
    republish(&state, None).await?;
    let created = NodeCreated {
        node,
        token: token.secret,
        signing_key: state.signer.public_key(),
    };
    Ok((StatusCode::CREATED, Json(created)).into_response())
}

/// Removes a node; its token stops working and open sync streams end.
#[utoipa::path(delete, path = "/api/v1/nodes/{id}", tag = "configuration",
    params(("id" = Uuid, Path)), responses((status = 204)))]
pub async fn delete_node(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    authed.require(Permission::PlatformManage, Scope::Platform)?;
    let entry = AuditEntry::new(
        Some(authed.actor.user.id),
        "node.delete",
        format!("node:{id}"),
    );
    state.config.delete_node(id, entry).await?;
    // A removed node is rejected by its peers with this version, before its certificate expires.
    republish(&state, None).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Signing key and current version of the sync API.
#[utoipa::path(get, path = "/api/v1/sync", tag = "configuration", responses((status = 200, body = SyncInfo)))]
pub async fn sync_info(
    State(state): State<AppStateRef>,
    authed: Authed,
) -> ApiResult<Json<SyncInfo>> {
    authed.require(Permission::PlatformManage, Scope::Platform)?;
    Ok(Json(SyncInfo {
        signing_key: state.signer.public_key(),
        version: state.hub.version(),
    }))
}

/// Stage of the staged rollout (ADR-0027).
#[utoipa::path(get, path = "/api/v1/rollout", tag = "configuration",
    responses((status = 200, body = crate::sync::RolloutStatus)))]
pub async fn rollout_status(
    State(state): State<AppStateRef>,
    authed: Authed,
) -> ApiResult<Json<crate::sync::RolloutStatus>> {
    authed.require(Permission::PlatformManage, Scope::Platform)?;
    Ok(Json(state.hub.status()))
}

/// Promotes the version on the canaries to all nodes now (also a halted one).
#[utoipa::path(post, path = "/api/v1/rollout/promote", tag = "configuration",
    responses((status = 200, body = crate::sync::RolloutStatus), (status = 409, body = super::ErrorBody)))]
pub async fn promote_rollout(
    State(state): State<AppStateRef>,
    authed: Authed,
) -> ApiResult<Json<crate::sync::RolloutStatus>> {
    authed.require(Permission::PlatformManage, Scope::Platform)?;
    let Some(version) = state.hub.promote() else {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "no_candidate",
            "no version is waiting on the canaries",
        ));
    };
    let entry = AuditEntry::new(
        Some(authed.actor.user.id),
        "rollout.promote",
        format!("version:{version}"),
    );
    state.store.record_audit(entry).await?;
    Ok(Json(state.hub.status()))
}

// ----------------------------------------------------------------------------- API keys

/// API key to create.
#[derive(Deserialize, ToSchema)]
pub struct ApiKeyInput {
    /// Label, e.g. the consuming application.
    pub name: String,
    /// Granted scopes.
    #[serde(default)]
    pub scopes: Vec<String>,
    /// Lifetime in days; empty = no expiry.
    pub expires_in_days: Option<u32>,
}

/// A created API key; `key` is shown exactly once.
#[derive(Serialize, ToSchema)]
pub struct ApiKeyCreated {
    /// Stored key (without secret).
    pub api_key: ApiKey,
    /// Full key `opngw_live_<id>_<secret>` for the client.
    pub key: String,
}

/// Rotation settings.
#[derive(Deserialize, ToSchema)]
pub struct RotateInput {
    /// Hours the old key keeps working (default 24, 0 = revoke immediately).
    pub overlap_hours: Option<u32>,
}

fn key_id() -> String {
    const ALPHABET: &[u8] = b"abcdefghijkmnpqrstuvwxyz23456789";
    Token::generate().hash[..12]
        .iter()
        .map(|b| char::from(ALPHABET[usize::from(*b) % ALPHABET.len()]))
        .collect()
}

pub(super) fn new_key(
    tenant: Uuid,
    actor: Uuid,
    name: String,
    scopes: Vec<String>,
    expires_in_days: Option<u32>,
) -> (ApiKey, String) {
    let token = Token::generate();
    let id = key_id();
    let sha256 =
        auth::hash_token(&token.secret)
            .iter()
            .fold(String::with_capacity(64), |mut s, b| {
                use std::fmt::Write;
                let _ = write!(s, "{b:02x}");
                s
            });
    let now = clock::now();
    let key = ApiKey {
        id: id.clone(),
        tenant_id: tenant,
        name,
        sha256,
        scopes,
        created_at: now,
        created_by: actor,
        expires_at: expires_in_days.map(|d| now + time::Duration::days(i64::from(d))),
    };
    (key, format!("opngw_live_{id}_{}", token.secret))
}

pub(super) fn check_scopes(scopes: &[String]) -> ApiResult<()> {
    let ok = scopes
        .iter()
        .all(|s| !s.is_empty() && s.len() <= 128 && s.bytes().all(|b| b.is_ascii_graphic()));
    if ok {
        Ok(())
    } else {
        Err(ApiError::bad_request(
            "scopes must be non-empty and contain no spaces",
        ))
    }
}

/// API keys of a tenant (without secrets).
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/api-keys", tag = "configuration",
    params(("tenant" = Uuid, Path)), responses((status = 200, body = Vec<ApiKey>)))]
pub async fn api_keys(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
) -> ApiResult<Json<Vec<ApiKey>>> {
    tenant_scope(&state, &authed, tenant).await?;
    Ok(Json(state.config.api_keys(tenant).await?))
}

/// Creates an API key; it is active on all gateways immediately (no deployment needed).
#[utoipa::path(post, path = "/api/v1/tenants/{tenant}/api-keys", tag = "configuration", request_body = ApiKeyInput,
    params(("tenant" = Uuid, Path)), responses((status = 201, body = ApiKeyCreated)))]
pub async fn create_api_key(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
    Json(input): Json<ApiKeyInput>,
) -> ApiResult<Response> {
    let (org, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigWrite, scope)?;
    let name = input.name.trim().to_owned();
    if name.is_empty() || name.chars().count() > 100 {
        return Err(ApiError::bad_request("name must have 1–100 characters"));
    }
    check_scopes(&input.scopes)?;
    let (api_key, key) = new_key(
        tenant,
        authed.actor.user.id,
        name,
        input.scopes,
        input.expires_in_days,
    );
    let entry = audit(
        &authed,
        org,
        tenant,
        "api_key.create",
        format!("api_key:{}", api_key.id),
    )
    .after(&api_key);
    state.config.create_api_key(&api_key, entry).await?;
    republish(&state, None).await?;
    Ok((StatusCode::CREATED, Json(ApiKeyCreated { api_key, key })).into_response())
}

/// Rotates an API key: issues a new key with the same scopes; the old one expires after the overlap.
#[utoipa::path(post, path = "/api/v1/tenants/{tenant}/api-keys/{id}/rotate", tag = "configuration", request_body = RotateInput,
    params(("tenant" = Uuid, Path), ("id" = String, Path)), responses((status = 201, body = ApiKeyCreated)))]
pub async fn rotate_api_key(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id)): Path<(Uuid, String)>,
    Json(input): Json<RotateInput>,
) -> ApiResult<Response> {
    let (org, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigWrite, scope)?;
    let old = state
        .config
        .api_keys(tenant)
        .await?
        .into_iter()
        .find(|k| k.id == id)
        .ok_or_else(ApiError::not_found)?;
    let (api_key, key) = new_key(
        tenant,
        authed.actor.user.id,
        old.name.clone(),
        old.scopes.clone(),
        None,
    );
    let api_key = ApiKey {
        expires_at: old.expires_at.filter(|t| *t > clock::now()),
        ..api_key
    };
    let entry = audit(
        &authed,
        org,
        tenant,
        "api_key.create",
        format!("api_key:{}", api_key.id),
    )
    .after(serde_json::json!({ "rotated_from": old.id }));
    state.config.create_api_key(&api_key, entry).await?;
    let overlap = time::Duration::hours(i64::from(input.overlap_hours.unwrap_or(24)));
    let entry = audit(
        &authed,
        org,
        tenant,
        "api_key.rotate",
        format!("api_key:{}", old.id),
    )
    .after(
        serde_json::json!({ "replaced_by": api_key.id, "overlap_hours": overlap.whole_hours() }),
    );
    state
        .config
        .expire_api_key(tenant, &old.id, clock::now() + overlap, entry)
        .await?;
    republish(&state, None).await?;
    Ok((StatusCode::CREATED, Json(ApiKeyCreated { api_key, key })).into_response())
}

/// Revokes an API key on all gateways immediately.
#[utoipa::path(delete, path = "/api/v1/tenants/{tenant}/api-keys/{id}", tag = "configuration",
    params(("tenant" = Uuid, Path), ("id" = String, Path)), responses((status = 204)))]
pub async fn delete_api_key(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id)): Path<(Uuid, String)>,
) -> ApiResult<StatusCode> {
    let (org, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigWrite, scope)?;
    let entry = audit(
        &authed,
        org,
        tenant,
        "api_key.revoke",
        format!("api_key:{id}"),
    );
    state.config.delete_api_key(tenant, &id, entry).await?;
    republish(&state, None).await?;
    Ok(StatusCode::NO_CONTENT)
}

// ----------------------------------------------------------------------------- directories

/// Directory to create or replace.
#[derive(Deserialize, ToSchema)]
pub struct DirectoryInput {
    /// Name, unique within the tenant.
    pub name: String,
    /// Expected `iss` claim.
    pub issuer: String,
    /// HTTPS URL of the JWKS.
    pub jwks_uri: String,
    /// Accepted audiences (at least one).
    pub audiences: Vec<String>,
    /// Accepted algorithms (default RS256, ES256, EdDSA).
    pub algorithms: Option<Vec<String>>,
    /// Token introspection (RFC 7662) for opaque tokens; omit to disable.
    #[serde(default)]
    pub introspection: Option<IntrospectionInput>,
}

/// Introspection settings of a directory.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct IntrospectionInput {
    /// HTTPS URL of the endpoint.
    pub endpoint: String,
    /// Client id.
    pub client_id: String,
    /// Client secret; required when introspection is enabled, omit on updates to keep it.
    #[serde(default)]
    pub client_secret: Option<String>,
}

/// Builds a directory from the input; returns the sealed new introspection secret, if any.
/// `existing` is the stored directory on updates (its secret is kept when none is sent).
fn directory_from_input(
    state: &AppState,
    id: Uuid,
    tenant: Uuid,
    input: DirectoryInput,
    existing: Option<&Directory>,
) -> ApiResult<(Directory, Option<Vec<u8>>)> {
    let mut sealed = None;
    let introspection = match input.introspection {
        None => None,
        Some(i) => {
            let secret = i
                .client_secret
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty());
            let secret_id = match (secret, existing.and_then(|d| d.introspection.as_ref())) {
                (Some(secret), _) => {
                    let vault = state.vault.as_ref().ok_or_else(|| {
                        ApiError::bad_request(
                            "token introspection needs [pki] in control.toml (the secret is sealed)",
                        )
                    })?;
                    let secret_id = Uuid::now_v7().simple().to_string();
                    sealed =
                        Some(vault.seal(&format!("introspection:{secret_id}"), secret.as_bytes())?);
                    secret_id
                }
                (None, Some(current)) => current.secret_id.clone(),
                (None, None) => {
                    return Err(ApiError::bad_request(
                        "the introspection client secret is required",
                    ));
                }
            };
            Some(Introspection {
                endpoint: i.endpoint.trim().to_owned(),
                client_id: i.client_id.trim().to_owned(),
                secret_id,
            })
        }
    };
    let directory = Directory {
        id,
        tenant_id: tenant,
        name: input.name.trim().to_owned(),
        issuer: input.issuer.trim().to_owned(),
        jwks_uri: input.jwks_uri.trim().to_owned(),
        audiences: input
            .audiences
            .iter()
            .map(|a| a.trim().to_owned())
            .filter(|a| !a.is_empty())
            .collect(),
        algorithms: input
            .algorithms
            .unwrap_or_else(|| JWT_ALGORITHMS.iter().map(|a| (*a).to_owned()).collect()),
        introspection,
        updated_at: clock::now(),
    };
    if directory.name.is_empty() || directory.name.chars().count() > 100 {
        return Err(ApiError::bad_request("name must have 1–100 characters"));
    }
    validate_access(&[], &[], &[directory.to_config()])
        .map_err(|e| ApiError::bad_request(e.to_string()))?;
    Ok((directory, sealed))
}

/// Directories of a tenant.
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/directories", tag = "configuration",
    params(("tenant" = Uuid, Path)), responses((status = 200, body = Vec<Directory>)))]
pub async fn directories(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
) -> ApiResult<Json<Vec<Directory>>> {
    tenant_scope(&state, &authed, tenant).await?;
    Ok(Json(state.config.directories(tenant).await?))
}

/// Creates a directory (effective on all gateways immediately).
#[utoipa::path(post, path = "/api/v1/tenants/{tenant}/directories", tag = "configuration", request_body = DirectoryInput,
    params(("tenant" = Uuid, Path)), responses((status = 201, body = Directory)))]
pub async fn create_directory(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
    Json(input): Json<DirectoryInput>,
) -> ApiResult<Response> {
    let (org, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigWrite, scope)?;
    let (directory, sealed) = directory_from_input(&state, Uuid::now_v7(), tenant, input, None)?;
    let entry = audit(
        &authed,
        org,
        tenant,
        "directory.create",
        format!("directory:{}", directory.id),
    )
    .after(&directory);
    state
        .config
        .save_directory(&directory, sealed.as_deref(), true, entry)
        .await?;
    republish(&state, None).await?;
    Ok((StatusCode::CREATED, Json(directory)).into_response())
}

/// Replaces a directory.
#[utoipa::path(put, path = "/api/v1/tenants/{tenant}/directories/{id}", tag = "configuration", request_body = DirectoryInput,
    params(("tenant" = Uuid, Path), ("id" = Uuid, Path)), responses((status = 200, body = Directory)))]
pub async fn update_directory(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id)): Path<(Uuid, Uuid)>,
    Json(input): Json<DirectoryInput>,
) -> ApiResult<Json<Directory>> {
    let (org, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigWrite, scope)?;
    let existing = state
        .config
        .directories(tenant)
        .await?
        .into_iter()
        .find(|d| d.id == id)
        .ok_or_else(ApiError::not_found)?;
    let (directory, sealed) = directory_from_input(&state, id, tenant, input, Some(&existing))?;
    let entry = audit(
        &authed,
        org,
        tenant,
        "directory.update",
        format!("directory:{id}"),
    )
    .after(&directory);
    state
        .config
        .save_directory(&directory, sealed.as_deref(), false, entry)
        .await?;
    republish(&state, None).await?;
    Ok(Json(directory))
}

/// Deletes an unused directory.
#[utoipa::path(delete, path = "/api/v1/tenants/{tenant}/directories/{id}", tag = "configuration",
    params(("tenant" = Uuid, Path), ("id" = Uuid, Path)), responses((status = 204), (status = 422, body = super::ErrorBody)))]
pub async fn delete_directory(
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
        "directory.delete",
        format!("directory:{id}"),
    );
    state.config.delete_directory(tenant, id, entry).await?;
    republish(&state, None).await?;
    Ok(StatusCode::NO_CONTENT)
}
