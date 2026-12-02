//! Platform administrators and the single super admin (PLAN §4.5).

use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use super::{ApiError, ApiResult, AppStateRef, Authed};
use crate::audit::AuditEntry;
use crate::domain::{Permission, Scope, User};

/// Request to make an existing account a platform admin.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct PlatformAdminRequest {
    /// E-mail address of the account.
    pub email: String,
}

/// Request to hand over the super admin role.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct TransferRequest {
    /// The new super admin (must have a passkey).
    pub user_id: Uuid,
}

/// A platform administrator.
#[derive(Debug, Serialize, ToSchema)]
pub struct PlatformAdmin {
    /// Account.
    pub user: User,
}

fn require_super_admin(authed: &Authed) -> ApiResult<()> {
    if authed.actor.user.super_admin {
        Ok(())
    } else {
        Err(ApiError::forbidden())
    }
}

/// Platform administrators, super admin first.
#[utoipa::path(get, path = "/api/v1/platform/admins", tag = "platform",
    responses((status = 200, body = Vec<PlatformAdmin>)))]
pub async fn admins(
    State(state): State<AppStateRef>,
    authed: Authed,
) -> ApiResult<Json<Vec<PlatformAdmin>>> {
    authed.require(Permission::PlatformManage, Scope::Platform)?;
    let admins = state.store.platform_admins().await?;
    Ok(Json(
        admins
            .into_iter()
            .map(|user| PlatformAdmin { user })
            .collect(),
    ))
}

/// Makes an existing account a platform admin (super admin only).
#[utoipa::path(post, path = "/api/v1/platform/admins", tag = "platform", request_body = PlatformAdminRequest,
    responses((status = 204), (status = 404, body = super::ErrorBody)))]
pub async fn grant(
    State(state): State<AppStateRef>,
    authed: Authed,
    Json(input): Json<PlatformAdminRequest>,
) -> ApiResult<StatusCode> {
    require_super_admin(&authed)?;
    let email = input.email.trim().to_ascii_lowercase();
    let user = state
        .store
        .user_by_email(&email)
        .await?
        .ok_or_else(ApiError::not_found)?;
    let entry = AuditEntry::new(
        Some(authed.actor.user.id),
        "platform.admin_grant",
        format!("user:{}", user.id),
    );
    state.store.set_platform_admin(user.id, true, entry).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Removes platform administration from an account (super admin only; not from the super admin).
#[utoipa::path(delete, path = "/api/v1/platform/admins/{user}", tag = "platform",
    params(("user" = Uuid, Path)), responses((status = 204)))]
pub async fn revoke(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(user): Path<Uuid>,
) -> ApiResult<StatusCode> {
    require_super_admin(&authed)?;
    let entry = AuditEntry::new(
        Some(authed.actor.user.id),
        "platform.admin_revoke",
        format!("user:{user}"),
    );
    state.store.set_platform_admin(user, false, entry).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Hands the super admin role to another account; the caller stays a platform admin.
#[utoipa::path(post, path = "/api/v1/platform/super-admin", tag = "platform", request_body = TransferRequest,
    responses((status = 204), (status = 409, body = super::ErrorBody)))]
pub async fn transfer(
    State(state): State<AppStateRef>,
    authed: Authed,
    Json(input): Json<TransferRequest>,
) -> ApiResult<StatusCode> {
    require_super_admin(&authed)?;
    let entry = AuditEntry::new(
        Some(authed.actor.user.id),
        "platform.super_admin_transfer",
        format!("user:{}", input.user_id),
    )
    .before(serde_json::json!({ "super_admin": authed.actor.user.id }))
    .after(serde_json::json!({ "super_admin": input.user_id }));
    state
        .store
        .transfer_super_admin(authed.actor.user.id, input.user_id, entry)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}
