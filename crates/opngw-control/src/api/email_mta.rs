//! How mail leaves the installation, for platform admins (ADR-0123 §8): the delivery mode and
//! the counters and destinations of opngw's own MTA.

use axum::extract::State;
use axum::routing::get;
use axum::{Json, Router};
use serde::Serialize;
use utoipa::ToSchema;

use super::{ApiError, ApiResult, AppStateRef, Authed};
use crate::domain::{Permission, Scope};
use crate::email::mta::{Mode, MtaStats};

pub(super) fn platform_routes() -> Router<AppStateRef> {
    Router::new().route("/platform/email/delivery", get(delivery))
}

/// The delivery backend and, in direct mode, the MTA's state.
#[derive(Debug, Serialize, ToSchema)]
pub struct DeliveryView {
    /// `direct` (opngw's own MTA) or `relay`.
    pub mode: Mode,
    /// Counters since the start and destinations (direct mode only).
    pub mta: Option<MtaStats>,
}

/// How mail leaves the installation (platform admins).
#[utoipa::path(get, path = "/api/v1/platform/email/delivery", tag = "email",
    responses((status = 200, body = DeliveryView), (status = 503, body = super::ErrorBody)))]
pub async fn delivery(
    State(state): State<AppStateRef>,
    authed: Authed,
) -> ApiResult<Json<DeliveryView>> {
    authed.require(Permission::PlatformManage, Scope::Platform)?;
    let email = state
        .email
        .as_deref()
        .ok_or_else(|| ApiError::unavailable("email sending is not configured ([email])"))?;
    Ok(Json(DeliveryView {
        mode: email.config.mode(),
        mta: email.mta().map(crate::email::mta::Mta::stats),
    }))
}
