//! Browser Run limits of a tenant (ADR-0130 §4).

use axum::Json;
use axum::extract::{Path, State};
use uuid::Uuid;

use super::config::{audit, tenant_scope};
use super::{ApiError, ApiResult, AppStateRef, Authed};
use crate::browser::{BrowserEgress, BrowserLimits};
use crate::domain::{Permission, Scope};

/// The tenant's browser limits (readable with the configuration permission).
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/browser/limits", tag = "browser",
    params(("tenant" = Uuid, Path)), responses((status = 200, body = BrowserLimits)))]
pub async fn limits(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
) -> ApiResult<Json<BrowserLimits>> {
    let (_, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigRead, scope)?;
    Ok(Json(state.config.browser_limits(tenant).await?))
}

/// Sets the tenant's browser limits (operators of the installation: the browsers run on its
/// runners). Runners apply them with the next binding set.
#[utoipa::path(put, path = "/api/v1/tenants/{tenant}/browser/limits", tag = "browser",
    request_body = BrowserLimits, params(("tenant" = Uuid, Path)),
    responses((status = 200, body = BrowserLimits), (status = 400, body = super::ErrorBody)))]
pub async fn set_limits(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
    Json(input): Json<BrowserLimits>,
) -> ApiResult<Json<BrowserLimits>> {
    let (org, _) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::PlatformManage, Scope::Platform)?;
    input.validate().map_err(ApiError::bad_request)?;
    let before = state.config.browser_limits(tenant).await?;
    let entry = audit(
        &authed,
        org,
        tenant,
        "tenant.browser_limits.update",
        format!("tenant:{tenant}"),
    )
    .before(before)
    .after(input);
    state
        .config
        .set_browser_limits(tenant, &input, entry)
        .await?;
    Ok(Json(input))
}

/// Private networks the environment's browsers may reach (ADR-0130 addendum E1; readable with
/// the configuration permission). Without any, they reach public addresses only.
#[utoipa::path(get,
    path = "/api/v1/tenants/{tenant}/applications/{id}/environments/{environment}/browser/egress",
    tag = "browser",
    params(("tenant" = Uuid, Path), ("id" = Uuid, Path), ("environment" = String, Path)),
    responses((status = 200, body = BrowserEgress)))]
pub async fn egress(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id, environment)): Path<(Uuid, Uuid, String)>,
) -> ApiResult<Json<BrowserEgress>> {
    let (_, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigRead, scope)?;
    application_of(&state, tenant, id).await?;
    Ok(Json(BrowserEgress {
        allow_networks: state.config.browser_egress(id, &environment).await?,
    }))
}

/// Opens private networks to the environment's browsers (operators of the installation: the
/// networks are theirs). Loopback, the runner's own and the control plane's addresses stay
/// refused. Runners apply it with the next binding set.
#[utoipa::path(put,
    path = "/api/v1/tenants/{tenant}/applications/{id}/environments/{environment}/browser/egress",
    tag = "browser", request_body = BrowserEgress,
    params(("tenant" = Uuid, Path), ("id" = Uuid, Path), ("environment" = String, Path)),
    responses((status = 200, body = BrowserEgress), (status = 400, body = super::ErrorBody)))]
pub async fn set_egress(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id, environment)): Path<(Uuid, Uuid, String)>,
    Json(mut input): Json<BrowserEgress>,
) -> ApiResult<Json<BrowserEgress>> {
    let (org, _) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::PlatformManage, Scope::Platform)?;
    application_of(&state, tenant, id).await?;
    input.validate().map_err(ApiError::bad_request)?;
    let before = state.config.browser_egress(id, &environment).await?;
    let entry = audit(
        &authed,
        org,
        tenant,
        "environment.browser_egress.update",
        format!("application:{id}/{environment}"),
    )
    .before(serde_json::json!({ "allow_networks": before }))
    .after(serde_json::json!({ "allow_networks": input.allow_networks }));
    state
        .config
        .set_browser_egress(id, &environment, &input.allow_networks, entry)
        .await?;
    Ok(Json(input))
}

/// 404 unless the application belongs to the tenant.
pub(super) async fn application_of(state: &AppStateRef, tenant: Uuid, id: Uuid) -> ApiResult<()> {
    state
        .applications
        .application(tenant, id)
        .await?
        .ok_or_else(ApiError::not_found)
        .map(drop)
}
