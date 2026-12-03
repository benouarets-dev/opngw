//! In-dashboard updates (ADR-0079): releases of the chosen channel, the release channel, and update
//! requests the updater container carries out. Plain JSON on the platform surface, for the platform
//! console and the app alike.

use std::cmp::Ordering;

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use utoipa::ToSchema;

use super::{ApiError, ApiResult, AppStateRef, Authed};
use crate::audit::AuditEntry;
use crate::domain::{Permission, Scope};
use crate::updates::{Channel, Job, LISTED, Release, Version, channel_releases};

/// Updates of the installation: running version, channel, releases and the current job.
#[derive(Debug, Serialize, ToSchema)]
pub struct UpdateStatus {
    /// Whether an updater is configured (`[updates]` in `control.toml`); without it nothing can be
    /// requested and no releases are listed.
    pub available: bool,
    /// The running version, e.g. `0.1.10`.
    pub current: String,
    /// The release channel.
    pub channel: Channel,
    /// The newest release of the channel.
    pub latest: Option<Release>,
    /// Whether `latest` is newer than `current`.
    pub update_available: bool,
    /// The newest releases of the channel (at most 10), newest first.
    pub releases: Vec<Release>,
    /// The current or last update job.
    pub job: Option<Job>,
    /// When the releases were fetched from GitHub (cached for ten minutes).
    #[serde(with = "time::serde::rfc3339::option")]
    pub checked_at: Option<OffsetDateTime>,
    /// Why the releases could not be listed (e.g. GitHub unreachable).
    pub error: Option<String>,
}

/// Request to change the release channel.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ChannelRequest {
    /// `final` or `beta`.
    pub channel: Channel,
}

/// Request to update the installation.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct UpdateRequest {
    /// A release of the current channel newer than the running version, e.g. `0.1.11`
    /// (a leading `v` is accepted).
    pub version: String,
}

/// Running version, release channel, releases of the channel and the current update job.
#[utoipa::path(get, path = "/api/v1/platform/updates", tag = "platform",
    responses((status = 200, body = UpdateStatus), (status = 403, body = super::ErrorBody)))]
pub async fn status(
    State(state): State<AppStateRef>,
    authed: Authed,
) -> ApiResult<Json<UpdateStatus>> {
    authed.require(Permission::PlatformManage, Scope::Platform)?;
    Ok(Json(current_status(&state).await?))
}

/// Checks GitHub for releases now instead of using the list cached for ten minutes (at most once
/// every 30 seconds), and answers like `GET /api/v1/platform/updates`.
#[utoipa::path(post, path = "/api/v1/platform/updates/check", tag = "platform",
    responses((status = 200, body = UpdateStatus), (status = 403, body = super::ErrorBody)))]
pub async fn check(
    State(state): State<AppStateRef>,
    authed: Authed,
) -> ApiResult<Json<UpdateStatus>> {
    authed.require(Permission::PlatformManage, Scope::Platform)?;
    state.updates.forget_releases().await;
    Ok(Json(current_status(&state).await?))
}

async fn current_status(state: &AppStateRef) -> ApiResult<UpdateStatus> {
    let updates = &state.updates;
    let channel = updates.channel().await?;
    let (result, checked_at) = updates.releases().await;
    let (all, error) = match result {
        Ok(all) => (all, None),
        Err(error) => (Vec::new(), Some(error)),
    };
    let mut releases = channel_releases(&all, channel);
    releases.truncate(LISTED);
    let latest = releases.first().cloned();
    let current = updates.current_version();
    let update_available = latest
        .as_ref()
        .and_then(Release::parsed)
        .is_some_and(|v| *v > current);
    Ok(UpdateStatus {
        available: updates.available(),
        current: updates.current().to_owned(),
        channel,
        latest,
        update_available,
        releases,
        job: updates.job(),
        checked_at,
        error,
    })
}

/// Chooses the release channel the updates come from.
#[utoipa::path(put, path = "/api/v1/platform/updates/channel", tag = "platform",
    request_body = ChannelRequest,
    responses((status = 204), (status = 403, body = super::ErrorBody)))]
pub async fn set_channel(
    State(state): State<AppStateRef>,
    authed: Authed,
    Json(input): Json<ChannelRequest>,
) -> ApiResult<StatusCode> {
    authed.require(Permission::PlatformManage, Scope::Platform)?;
    let before = state.updates.channel().await?;
    let entry = AuditEntry::new(
        Some(authed.actor.user.id),
        "platform.update.channel",
        "updates",
    )
    .before(serde_json::json!({ "channel": before }))
    .after(serde_json::json!({ "channel": input.channel }));
    state
        .updates
        .store()
        .set_update_channel(input.channel.as_str(), entry)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Asks the updater to install a release of the current channel. Answers with the pending job;
/// `GET /platform/updates` shows its progress.
#[utoipa::path(post, path = "/api/v1/platform/updates", tag = "platform",
    request_body = UpdateRequest,
    responses((status = 202, body = Job),
        (status = 409, description = "`update_running`, `already_installed`", body = super::ErrorBody),
        (status = 422, description = "`invalid_version`, `unknown_version`, `downgrade`", body = super::ErrorBody),
        (status = 502, description = "`releases_unavailable`", body = super::ErrorBody),
        (status = 503, description = "`updates_unavailable`", body = super::ErrorBody)))]
pub async fn request(
    State(state): State<AppStateRef>,
    authed: Authed,
    Json(input): Json<UpdateRequest>,
) -> ApiResult<(StatusCode, Json<Job>)> {
    authed.require(Permission::PlatformManage, Scope::Platform)?;
    let updates = &state.updates;
    if !updates.available() {
        return Err(ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "updates_unavailable",
            "this installation has no updater (no [updates] section in control.toml)",
        ));
    }
    let Some(version) = Version::parse(&input.version) else {
        return Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_version",
            "version must be a release version such as 0.1.11 or 0.2.0-beta.1",
        ));
    };
    let _one_at_a_time = updates.lock().await;
    if let Some(job) = updates.job().filter(Job::active) {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "update_running",
            format!("the update to {} is not finished yet", job.version),
        ));
    }
    let channel = updates.channel().await?;
    let releases =
        updates.releases().await.0.map_err(|error| {
            ApiError::new(StatusCode::BAD_GATEWAY, "releases_unavailable", error)
        })?;
    let Some(release) = channel_releases(&releases, channel)
        .into_iter()
        .find(|r| r.parsed() == Some(&version))
    else {
        return Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "unknown_version",
            format!(
                "{version} is not a release of the {} channel",
                channel.as_str()
            ),
        ));
    };
    match version.cmp(&updates.current_version()) {
        Ordering::Greater => {}
        Ordering::Equal => {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                "already_installed",
                format!("{version} is already installed"),
            ));
        }
        Ordering::Less => {
            return Err(ApiError::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "downgrade",
                format!(
                    "{version} is older than the running {}; downgrades are not supported",
                    updates.current()
                ),
            ));
        }
    }
    let job = updates
        .write_request(&release.version, channel, &authed.actor.user.email)
        .map_err(|e| ApiError::internal(&e))?;
    let entry = AuditEntry::new(
        Some(authed.actor.user.id),
        "platform.update.request",
        format!("update:{}", job.id),
    )
    .before(serde_json::json!({ "version": updates.current() }))
    .after(serde_json::json!({ "version": job.version, "channel": channel }));
    updates.store().record_update_request(entry).await?;
    Ok((StatusCode::ACCEPTED, Json(job)))
}
