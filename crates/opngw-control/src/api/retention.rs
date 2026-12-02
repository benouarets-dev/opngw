//! Retention periods of a tenant's operational data (PLAN §8.2, ADR-0038).

use axum::Json;
use axum::extract::{Path, State};
use uuid::Uuid;

use super::config::{audit, tenant_scope};
use super::{ApiError, ApiResult, AppStateRef, Authed};
use crate::domain::Permission;
use crate::gateway::Retention;

/// Retention periods of the tenant (readable with the configuration or the audit permission).
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/retention", tag = "logs",
    params(("tenant" = Uuid, Path)), responses((status = 200, body = Retention)))]
pub async fn retention(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
) -> ApiResult<Json<Retention>> {
    let (_, scope) = tenant_scope(&state, &authed, tenant).await?;
    if !authed.actor.can(Permission::ConfigRead, scope)
        && !authed.actor.can(Permission::AuditRead, scope)
    {
        return Err(ApiError::forbidden());
    }
    Ok(Json(state.config.retention(tenant).await?))
}

/// Sets the retention periods (tenant admins: shortening them deletes data at the next hourly
/// run, so editors and tokens cannot).
#[utoipa::path(put, path = "/api/v1/tenants/{tenant}/retention", tag = "logs",
    request_body = Retention, params(("tenant" = Uuid, Path)),
    responses((status = 200, body = Retention), (status = 400, body = super::ErrorBody)))]
pub async fn set_retention(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
    Json(input): Json<Retention>,
) -> ApiResult<Json<Retention>> {
    let (org, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::MembersManage, scope)?;
    input.validate().map_err(ApiError::bad_request)?;
    let before = state.config.retention(tenant).await?;
    let entry = audit(
        &authed,
        org,
        tenant,
        "tenant.retention.update",
        format!("tenant:{tenant}"),
    )
    .before(before)
    .after(input);
    state.config.set_retention(tenant, &input, entry).await?;
    // Gateways of a pinned tenant's region apply the periods themselves (ADR-0042).
    if super::traffic::region_of(&state, tenant).await?.is_some() {
        super::config::republish(&state, None).await?;
    }
    Ok(Json(input))
}
