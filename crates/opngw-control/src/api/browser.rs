//! Browser Run limits of a tenant (ADR-0130 §4).

use axum::Json;
use axum::extract::{Path, State};
use uuid::Uuid;

use super::config::{audit, tenant_scope};
use super::{ApiError, ApiResult, AppStateRef, Authed};
use crate::browser::BrowserLimits;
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
