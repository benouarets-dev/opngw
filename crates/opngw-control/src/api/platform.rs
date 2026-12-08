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

/// A control plane instance (ADR-0153 §4).
#[derive(Debug, Serialize, ToSchema)]
pub struct ControlInstanceView {
    pub id: Uuid,
    /// `OPNGW_INSTANCE_NAME` or the host name.
    pub name: String,
    #[serde(with = "time::serde::rfc3339")]
    pub started_at: time::OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub last_seen: time::OffsetDateTime,
    pub version: String,
    /// Holds the `jobs` lease: runs the background jobs (ADR-0151).
    pub runs_jobs: bool,
    /// Nodes with an open sync stream on this instance.
    pub nodes: i64,
}

/// Control plane instances seen in the last minute.
#[derive(Debug, Serialize, ToSchema)]
pub struct ControlInstances {
    pub instances: Vec<ControlInstanceView>,
    /// Generation of the `jobs` lease (+1 on every change of holder).
    pub jobs_generation: Option<i64>,
}

/// Control plane instances seen in the last minute and which one runs the background jobs.
#[utoipa::path(get, path = "/api/v1/platform/control-instances", tag = "platform",
    responses((status = 200, body = ControlInstances)))]
pub async fn control_instances(
    State(state): State<AppStateRef>,
    authed: Authed,
) -> ApiResult<Json<ControlInstances>> {
    authed.require(Permission::PlatformManage, Scope::Platform)?;
    let view = state
        .store
        .cluster_view(crate::clock::now() - time::Duration::minutes(1))
        .await?;
    let holder = view.jobs.as_ref().map(|(id, _)| id.as_str());
    let instances = view
        .instances
        .into_iter()
        .map(|i| {
            let id = i.id.to_string();
            ControlInstanceView {
                runs_jobs: holder == Some(id.as_str()),
                nodes: view
                    .nodes
                    .iter()
                    .find(|(instance, _)| *instance == id)
                    .map_or(0, |(_, n)| *n),
                id: i.id,
                name: i.name,
                started_at: i.started_at,
                last_seen: i.last_seen,
                version: i.version,
            }
        })
        .collect();
    Ok(Json(ControlInstances {
        instances,
        jobs_generation: view.jobs.map(|(_, generation)| generation),
    }))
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
    // Their command line logins on the platform end with the role (ADR-0089 addendum).
    super::platform_login::revoke_all(&state, user, Some(authed.actor.user.id)).await?;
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
