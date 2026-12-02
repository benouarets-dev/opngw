//! Self-hosted developer portal per tenant (PLAN §9.1, M13).
//!
//! Provides:
//! - Admin configuration (`GET/PUT /api/v1/tenants/{tenant}/portal`)
//! - Authenticated API catalog & `OpenAPI` documents (`/api/v1/tenants/{tenant}/portal/...`)
//! - Scoped self-service API key creation, listing and revocation bound to the caller's user id
//! - Optional unauthenticated read-only HTML portal and `OpenAPI` documents at `/portal/{tenant}`

use std::collections::{BTreeSet, HashMap};
use std::fmt::Write as _;

use axum::Json;
use axum::Router;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use opngw_core::config::VersionStatus;
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

use super::config::{ApiKeyCreated, audit, check_scopes, new_key, republish, tenant_scope};
use super::{ApiError, ApiResult, AppStateRef, Authed};
use crate::clock;
use crate::domain::Permission;
use crate::gateway::{Api, ApiKey, PortalSettings, Route};

/// Portal configuration update payload.
#[derive(Debug, Deserialize, ToSchema)]
pub struct PortalInput {
    /// Whether the developer portal is active.
    pub enabled: bool,
    /// Portal heading shown to developers (at most 120 characters).
    #[serde(default)]
    pub title: String,
    /// Short description shown on the landing page (at most 500 characters).
    #[serde(default)]
    pub description: String,
    /// Allow unauthenticated read-only access at `/portal/{tenant}`.
    #[serde(default = "default_true")]
    pub public_docs: bool,
    /// Allow authenticated tenant members to mint and revoke their own scoped API keys.
    #[serde(default)]
    pub self_service_keys: bool,
    /// Scopes developers may request on self-service API keys.
    #[serde(default)]
    pub allowed_scopes: Vec<String>,
    /// Maximum active self-service keys per developer user (1–50, default 5).
    pub max_keys_per_user: Option<u32>,
    /// Lifetime in days for self-service API keys (1–365, default 90).
    pub default_key_ttl_days: Option<u32>,
}

const fn default_true() -> bool {
    true
}

/// Request to mint a scoped self-service API key from the developer portal.
#[derive(Debug, Deserialize, ToSchema)]
pub struct PortalKeyInput {
    /// Key label (1–100 characters).
    pub name: String,
    /// Requested scopes (non-empty subset of `portal.allowed_scopes`).
    pub scopes: Vec<String>,
}

/// Optional version selector for fetching an `OpenAPI` document.
#[derive(Debug, Deserialize, IntoParams)]
pub struct SpecQuery {
    /// Specific API version name; omit for the API's top-level `OpenAPI` document.
    pub version: Option<String>,
}

/// Developer portal catalog of published APIs and routes.
#[derive(Debug, Serialize, ToSchema)]
pub struct PortalCatalog {
    /// Tenant.
    pub tenant_id: Uuid,
    /// Portal title.
    pub title: String,
    /// Portal description.
    pub description: String,
    /// Whether public read-only documentation is enabled.
    pub public_docs: bool,
    /// Whether self-service API key creation is enabled.
    pub self_service_keys: bool,
    /// Scopes available for self-service API keys.
    pub allowed_scopes: Vec<String>,
    /// Published APIs of the tenant.
    pub apis: Vec<PortalApi>,
}

/// One API entry in the developer portal catalog.
#[derive(Debug, Serialize, ToSchema)]
pub struct PortalApi {
    /// API id.
    pub id: Uuid,
    /// API name.
    pub name: String,
    /// Whether the API has a top-level `OpenAPI` document.
    pub has_schema: bool,
    /// Relative path to fetch the top-level `OpenAPI` JSON document.
    pub openapi_path: Option<String>,
    /// Non-draft versions of the API.
    pub versions: Vec<PortalApiVersion>,
    /// Routes exposing this API.
    pub routes: Vec<PortalRoute>,
}

/// One published version of an API in the developer portal.
#[derive(Debug, Serialize, ToSchema)]
pub struct PortalApiVersion {
    /// Version name.
    pub name: String,
    /// Lifecycle status (`beta`, `stable`, `deprecated`, `retired`).
    #[schema(value_type = String)]
    pub status: VersionStatus,
    /// Whether this version provides its own `OpenAPI` document.
    pub has_schema: bool,
    /// Relative path to fetch this version's `OpenAPI` JSON document.
    pub openapi_path: Option<String>,
}

/// Route summary exposed in the developer portal.
#[derive(Debug, Serialize, ToSchema)]
pub struct PortalRoute {
    /// Host pattern (`None` = any host).
    pub host: Option<String>,
    /// Path prefix.
    pub prefix: String,
    /// Version name, if versioned.
    pub version: Option<String>,
    /// Access summary (`public`, `api_key`, `oauth`, `api_key_or_oauth`).
    pub auth: &'static str,
    /// Scopes accepted/required by the route.
    pub scopes: Vec<String>,
}

async fn load_portal(state: &AppStateRef, tenant: Uuid) -> ApiResult<PortalSettings> {
    Ok(state
        .config
        .portal(tenant)
        .await?
        .unwrap_or_else(|| PortalSettings::disabled(tenant, clock::now())))
}

fn require_self_service(portal: &PortalSettings) -> ApiResult<()> {
    if !portal.enabled {
        return Err(ApiError::not_found());
    }
    if !portal.self_service_keys {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "self_service_disabled",
            "self-service API keys are disabled for this portal",
        ));
    }
    Ok(())
}

fn route_auth(route: &Route) -> (&'static str, Vec<String>) {
    if route.access.public {
        return ("public", Vec::new());
    }
    let has_key = route.access.api_key.is_some();
    let has_oauth = route.access.oauth.is_some();
    let kind = match (has_key, has_oauth) {
        (true, true) => "api_key_or_oauth",
        (true, false) => "api_key",
        (false, true) => "oauth",
        (false, false) => "restricted",
    };
    let mut scopes = BTreeSet::new();
    if let Some(ak) = &route.access.api_key {
        scopes.extend(ak.scopes.iter().cloned());
    }
    if let Some(oa) = &route.access.oauth {
        scopes.extend(oa.scopes.iter().cloned());
    }
    (kind, scopes.into_iter().collect())
}

fn build_catalog(
    portal: &PortalSettings,
    apis: &[Api],
    routes: &[Route],
    public_prefix: bool,
) -> PortalCatalog {
    let mut routes_by_api: HashMap<Uuid, Vec<PortalRoute>> = HashMap::new();
    for route in routes {
        let (auth, scopes) = route_auth(route);
        routes_by_api
            .entry(route.api_id)
            .or_default()
            .push(PortalRoute {
                host: route.host.clone(),
                prefix: route.prefix.clone(),
                version: route.version.clone(),
                auth,
                scopes,
            });
    }
    let base = if public_prefix {
        format!("/portal/{}", portal.tenant_id)
    } else {
        format!("/api/v1/tenants/{}/portal", portal.tenant_id)
    };
    let portal_apis = apis
        .iter()
        .map(|api| {
            let has_schema = api.schema.is_some();
            let openapi_path = has_schema.then(|| format!("{base}/apis/{}/openapi.json", api.id));
            let versions = api
                .versions
                .iter()
                .filter(|v| v.status != VersionStatus::Draft)
                .map(|v| {
                    let v_has = v.schema.is_some();
                    PortalApiVersion {
                        name: v.name.clone(),
                        status: v.status,
                        has_schema: v_has,
                        openapi_path: v_has.then(|| {
                            format!("{base}/apis/{}/openapi.json?version={}", api.id, v.name)
                        }),
                    }
                })
                .collect();
            let mut api_routes = routes_by_api.remove(&api.id).unwrap_or_default();
            api_routes.sort_by(|a, b| a.host.cmp(&b.host).then(a.prefix.cmp(&b.prefix)));
            PortalApi {
                id: api.id,
                name: api.name.clone(),
                has_schema,
                openapi_path,
                versions,
                routes: api_routes,
            }
        })
        .collect();
    let title = if portal.title.is_empty() {
        "Developer Portal".to_owned()
    } else {
        portal.title.clone()
    };
    PortalCatalog {
        tenant_id: portal.tenant_id,
        title,
        description: portal.description.clone(),
        public_docs: portal.public_docs,
        self_service_keys: portal.self_service_keys,
        allowed_scopes: portal.allowed_scopes.clone(),
        apis: portal_apis,
    }
}

fn find_openapi_document(
    apis: &[Api],
    api_id: Uuid,
    version: Option<&str>,
) -> ApiResult<serde_json::Value> {
    let api = apis
        .iter()
        .find(|a| a.id == api_id)
        .ok_or_else(ApiError::not_found)?;
    if let Some(ver) = version {
        let v = api
            .versions
            .iter()
            .find(|v| v.name == ver && v.status != VersionStatus::Draft)
            .ok_or_else(ApiError::not_found)?;
        let doc = v
            .schema
            .as_ref()
            .map(|s| s.document.clone())
            .ok_or_else(ApiError::not_found)?;
        return Ok(doc);
    }
    api.schema
        .as_ref()
        .map(|s| s.document.clone())
        .ok_or_else(ApiError::not_found)
}

fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

fn render_portal_html(catalog: &PortalCatalog) -> String {
    let mut body = String::with_capacity(2048);
    let _ = write!(
        body,
        "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">\
         <meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
         <title>{}</title>\
         <style>\
         body{{font-family:system-ui,-apple-system,sans-serif;max-width:56rem;margin:2rem auto;padding:0 1rem;color:#111827;background:#f9fafb;line-height:1.5}}\
         header{{margin-bottom:2rem;border-bottom:1px solid #e5e7eb;padding-bottom:1rem}}\
         .card{{background:#fff;border:1px solid #e5e7eb;border-radius:.5rem;padding:1.25rem;margin-bottom:1rem}}\
         code{{background:#f3f4f6;padding:.15rem .35rem;border-radius:.25rem;font-size:.9em}}\
         .badge{{display:inline-block;font-size:.75rem;padding:.15rem .45rem;border-radius:9999px;background:#e0e7ff;color:#3730a3;margin-right:.35rem}}\
         table{{width:100%;border-collapse:collapse;margin-top:.75rem}}\
         th,td{{text-align:left;padding:.45rem .5rem;border-top:1px solid #e5e7eb;font-size:.9rem}}\
         a{{color:#1d4ed8;text-decoration:none}}a:hover{{text-decoration:underline}}\
         </style></head><body><header><h1>{}</h1>",
        escape_html(&catalog.title),
        escape_html(&catalog.title),
    );
    if !catalog.description.is_empty() {
        let _ = write!(body, "<p>{}</p>", escape_html(&catalog.description));
    }
    body.push_str("</header><main>");
    if catalog.apis.is_empty() {
        body.push_str("<p>No APIs published yet.</p>");
    }
    for api in &catalog.apis {
        let _ = write!(
            body,
            "<section class=\"card\"><h2>{}</h2>",
            escape_html(&api.name)
        );
        if let Some(path) = &api.openapi_path {
            let _ = write!(
                body,
                "<p><a href=\"{}\">Download OpenAPI specification (JSON)</a></p>",
                escape_html(path)
            );
        }
        if !api.versions.is_empty() {
            body.push_str("<p>Versions: ");
            for v in &api.versions {
                let _ = write!(
                    body,
                    "<span class=\"badge\">v{} ({:?})</span>",
                    escape_html(&v.name),
                    v.status
                );
                if let Some(vpath) = &v.openapi_path {
                    let _ = write!(body, "<a href=\"{}\">OpenAPI</a> ", escape_html(vpath));
                }
            }
            body.push_str("</p>");
        }
        if !api.routes.is_empty() {
            body.push_str(
                "<table><thead><tr><th>Endpoint</th><th>Auth</th><th>Scopes</th></tr></thead><tbody>",
            );
            for r in &api.routes {
                let endpoint = match &r.host {
                    Some(h) => format!("{h}{}", r.prefix),
                    None => r.prefix.clone(),
                };
                let scopes = if r.scopes.is_empty() {
                    "—".to_owned()
                } else {
                    r.scopes.join(", ")
                };
                let _ = write!(
                    body,
                    "<tr><td><code>{}</code></td><td>{}</td><td><code>{}</code></td></tr>",
                    escape_html(&endpoint),
                    escape_html(r.auth),
                    escape_html(&scopes),
                );
            }
            body.push_str("</tbody></table>");
        }
        body.push_str("</section>");
    }
    body.push_str("</main></body></html>");
    body
}

// ----------------------------------------------------------------------------- Admin endpoints

/// Reads the self-hosted developer portal configuration of a tenant.
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/portal", tag = "configuration",
    params(("tenant" = Uuid, Path)), responses((status = 200, body = PortalSettings)))]
pub async fn get_settings(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
) -> ApiResult<Json<PortalSettings>> {
    tenant_scope(&state, &authed, tenant).await?;
    Ok(Json(load_portal(&state, tenant).await?))
}

/// Updates the self-hosted developer portal configuration of a tenant.
#[utoipa::path(put, path = "/api/v1/tenants/{tenant}/portal", tag = "configuration",
    request_body = PortalInput, params(("tenant" = Uuid, Path)),
    responses((status = 200, body = PortalSettings), (status = 400, body = super::ErrorBody)))]
pub async fn update_settings(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
    Json(input): Json<PortalInput>,
) -> ApiResult<Json<PortalSettings>> {
    let (org, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigWrite, scope)?;

    let title = input.title.trim().to_owned();
    if title.chars().count() > 120 {
        return Err(ApiError::bad_request(
            "title must have at most 120 characters",
        ));
    }
    let description = input.description.trim().to_owned();
    if description.chars().count() > 500 {
        return Err(ApiError::bad_request(
            "description must have at most 500 characters",
        ));
    }
    let allowed_scopes: Vec<String> = input
        .allowed_scopes
        .into_iter()
        .map(|s| s.trim().to_owned())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    check_scopes(&allowed_scopes)?;
    let max_keys_per_user = input.max_keys_per_user.unwrap_or(5);
    if !(1..=50).contains(&max_keys_per_user) {
        return Err(ApiError::bad_request(
            "max_keys_per_user must be between 1 and 50",
        ));
    }
    let default_key_ttl_days = input.default_key_ttl_days.unwrap_or(90);
    if !(1..=365).contains(&default_key_ttl_days) {
        return Err(ApiError::bad_request(
            "default_key_ttl_days must be between 1 and 365",
        ));
    }

    let settings = PortalSettings {
        tenant_id: tenant,
        enabled: input.enabled,
        title,
        description,
        public_docs: input.public_docs,
        self_service_keys: input.self_service_keys,
        allowed_scopes,
        max_keys_per_user,
        default_key_ttl_days,
        updated_at: clock::now(),
    };
    let entry = audit(
        &authed,
        org,
        tenant,
        "portal.update",
        format!("portal:{tenant}"),
    )
    .after(&settings);
    state.config.save_portal(&settings, entry).await?;
    Ok(Json(settings))
}

// ----------------------------------------------------------------------------- Authenticated developer endpoints

/// Returns the developer portal API catalog for authenticated tenant members.
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/portal/catalog", tag = "configuration",
    params(("tenant" = Uuid, Path)), responses((status = 200, body = PortalCatalog)))]
pub async fn catalog(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
) -> ApiResult<Json<PortalCatalog>> {
    tenant_scope(&state, &authed, tenant).await?;
    let portal = load_portal(&state, tenant).await?;
    if !portal.enabled {
        return Err(ApiError::not_found());
    }
    let apis = state.config.apis(tenant).await?;
    let routes = state.config.routes(tenant).await?;
    Ok(Json(build_catalog(&portal, &apis, &routes, false)))
}

/// Returns an API's (or version's) `OpenAPI` JSON specification from the developer portal.
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/portal/apis/{id}/openapi.json",
    tag = "configuration", params(("tenant" = Uuid, Path), ("id" = Uuid, Path), SpecQuery),
    responses((status = 200, body = Object), (status = 404, body = super::ErrorBody)))]
pub async fn openapi_spec(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id)): Path<(Uuid, Uuid)>,
    Query(query): Query<SpecQuery>,
) -> ApiResult<Json<serde_json::Value>> {
    tenant_scope(&state, &authed, tenant).await?;
    let portal = load_portal(&state, tenant).await?;
    if !portal.enabled {
        return Err(ApiError::not_found());
    }
    let apis = state.config.apis(tenant).await?;
    let doc = find_openapi_document(&apis, id, query.version.as_deref())?;
    Ok(Json(doc))
}

/// Lists the caller's own self-service API keys in this tenant.
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/portal/keys", tag = "configuration",
    params(("tenant" = Uuid, Path)), responses((status = 200, body = Vec<ApiKey>)))]
pub async fn list_keys(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
) -> ApiResult<Json<Vec<ApiKey>>> {
    tenant_scope(&state, &authed, tenant).await?;
    let portal = load_portal(&state, tenant).await?;
    require_self_service(&portal)?;
    let mine = state
        .config
        .api_keys(tenant)
        .await?
        .into_iter()
        .filter(|k| k.created_by == authed.actor.user.id)
        .collect();
    Ok(Json(mine))
}

/// Creates a scoped self-service API key owned by the signed-in developer.
#[utoipa::path(post, path = "/api/v1/tenants/{tenant}/portal/keys", tag = "configuration",
    request_body = PortalKeyInput, params(("tenant" = Uuid, Path)),
    responses(
        (status = 201, body = ApiKeyCreated),
        (status = 400, body = super::ErrorBody),
        (status = 403, body = super::ErrorBody),
        (status = 422, body = super::ErrorBody),
    ))]
pub async fn create_key(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
    Json(input): Json<PortalKeyInput>,
) -> ApiResult<Response> {
    let (org, _scope) = tenant_scope(&state, &authed, tenant).await?;
    let portal = load_portal(&state, tenant).await?;
    require_self_service(&portal)?;

    let name = input.name.trim().to_owned();
    if name.is_empty() || name.chars().count() > 100 {
        return Err(ApiError::bad_request("name must have 1–100 characters"));
    }
    let scopes: Vec<String> = input
        .scopes
        .into_iter()
        .map(|s| s.trim().to_owned())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    if scopes.is_empty() {
        return Err(ApiError::bad_request("at least one scope is required"));
    }
    check_scopes(&scopes)?;
    for scope in &scopes {
        if !portal.allowed_scopes.iter().any(|allowed| allowed == scope) {
            return Err(ApiError::bad_request(format!(
                "scope {scope:?} is not allowed by the developer portal"
            )));
        }
    }

    let now = clock::now();
    let active_mine = state
        .config
        .api_keys(tenant)
        .await?
        .into_iter()
        .filter(|k| k.created_by == authed.actor.user.id && k.expires_at.is_none_or(|t| t > now))
        .count();
    if active_mine >= usize::try_from(portal.max_keys_per_user).unwrap_or(5) {
        return Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "key_limit",
            format!(
                "maximum of {} active self-service keys reached",
                portal.max_keys_per_user
            ),
        ));
    }

    let (api_key, key) = new_key(
        tenant,
        authed.actor.user.id,
        name,
        scopes,
        Some(portal.default_key_ttl_days),
    );
    let entry = audit(
        &authed,
        org,
        tenant,
        "portal.api_key.create",
        format!("api_key:{}", api_key.id),
    )
    .after(&api_key);
    state.config.create_api_key(&api_key, entry).await?;
    republish(&state, None).await?;
    Ok((StatusCode::CREATED, Json(ApiKeyCreated { api_key, key })).into_response())
}

/// Revokes one of the caller's own self-service API keys.
#[utoipa::path(delete, path = "/api/v1/tenants/{tenant}/portal/keys/{id}", tag = "configuration",
    params(("tenant" = Uuid, Path), ("id" = String, Path)),
    responses((status = 204), (status = 404, body = super::ErrorBody)))]
pub async fn delete_key(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id)): Path<(Uuid, String)>,
) -> ApiResult<StatusCode> {
    let (org, _scope) = tenant_scope(&state, &authed, tenant).await?;
    let portal = load_portal(&state, tenant).await?;
    require_self_service(&portal)?;

    let owned = state
        .config
        .api_keys(tenant)
        .await?
        .into_iter()
        .any(|k| k.id == id && k.created_by == authed.actor.user.id);
    if !owned {
        return Err(ApiError::not_found());
    }
    let entry = audit(
        &authed,
        org,
        tenant,
        "portal.api_key.revoke",
        format!("api_key:{id}"),
    );
    state.config.delete_api_key(tenant, &id, entry).await?;
    republish(&state, None).await?;
    Ok(StatusCode::NO_CONTENT)
}

// ----------------------------------------------------------------------------- Public read-only portal

/// Unauthenticated read-only developer portal HTML page (only when `enabled && public_docs`).
async fn public_page(
    State(state): State<AppStateRef>,
    Path(tenant): Path<Uuid>,
) -> ApiResult<Response> {
    let portal = load_portal(&state, tenant).await?;
    if !portal.enabled || !portal.public_docs {
        return Err(ApiError::not_found());
    }
    let apis = state.config.apis(tenant).await?;
    let routes = state.config.routes(tenant).await?;
    let html = render_portal_html(&build_catalog(&portal, &apis, &routes, true));
    let mut response = (StatusCode::OK, html).into_response();
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'",
        ),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    Ok(response)
}

/// Unauthenticated read-only `OpenAPI` JSON spec (only when `enabled && public_docs`).
async fn public_openapi(
    State(state): State<AppStateRef>,
    Path((tenant, id)): Path<(Uuid, Uuid)>,
    Query(query): Query<SpecQuery>,
) -> ApiResult<Response> {
    let portal = load_portal(&state, tenant).await?;
    if !portal.enabled || !portal.public_docs {
        return Err(ApiError::not_found());
    }
    let apis = state.config.apis(tenant).await?;
    let doc = find_openapi_document(&apis, id, query.version.as_deref())?;
    let mut response = Json(doc).into_response();
    response.headers_mut().insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    Ok(response)
}

/// Public read-only developer portal routes mounted outside session/CSRF middleware.
pub(super) fn public_router() -> Router<AppStateRef> {
    Router::new()
        .route("/portal/{tenant}", get(public_page))
        .route(
            "/portal/{tenant}/apis/{id}/openapi.json",
            get(public_openapi),
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn html_escapes_untrusted_text() {
        assert_eq!(
            escape_html("<script>alert(\"x&y\")</script>"),
            "&lt;script&gt;alert(&quot;x&amp;y&quot;)&lt;/script&gt;"
        );
    }
}
