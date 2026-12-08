//! The command line tool on the platform surface (ADR-0089 addendum 2026-12-08):
//! `opngw login --platform` starts a device login at the platform's `POST /api/v1/cli/device`; a
//! platform admin types the code on the platform console's `/device` page, sees the asking
//! device (host, address, time) and approves it with a confirmation in the opngw app. The tool
//! collects a short-lived `opngw_pt_…` token at `POST /api/v1/cli/token`: it ends after an hour
//! without use and eight hours after the login at the latest; there is no refresh. Only its hash
//! is stored. Losing the platform admin role ends every such login at once.

use axum::Json;
use axum::Router;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use super::{ApiError, ApiResult, AppState, AppStateRef, Authed, Via};
use crate::audit::AuditEntry;
use crate::auth::{Token, hash_token};
use crate::cli_login::{PLATFORM_IDLE, PLATFORM_MAX, PLATFORM_PREFIX};
use crate::clock;
use crate::domain::Actor;
use crate::registry::{no_store, oauth_error};
use crate::store::{PlatformLogin, StoreError};

/// Purpose of the app confirmation that approves a platform login.
const PURPOSE: &str = "cli_platform";

/// Routes of the platform surface for signed-in admins: the approval and the list of logins.
pub(super) fn routes() -> Router<AppStateRef> {
    Router::new()
        .route("/device/{code}", get(super::cli_login::device))
        .route("/device/{code}/approve", post(approve))
        .route("/device/{code}/deny", post(deny))
        .route("/platform/cli-logins", get(list))
        .route("/platform/cli-logins/{id}", delete(remove))
}

/// Only a platform admin in a browser session approves platform logins (no token, app or CLI).
pub(super) fn approver(authed: &Authed) -> ApiResult<()> {
    if authed.via != Via::Session || !authed.actor.is_platform_admin() {
        return Err(ApiError::forbidden());
    }
    Ok(())
}

/// The approval's confirmation in the app.
#[derive(Debug, Default, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ApproveDevice {
    /// The approved step-up challenge (from a 428 `mfa_confirmation_required`).
    pub mfa_challenge: Option<Uuid>,
}

/// Approves a platform login after a confirmation in the app: the first request answers 428 with
/// the number to approve, the second (with `mfa_challenge`) approves.
#[utoipa::path(post, path = "/api/v1/device/{code}/approve", tag = "platform",
    params(("code" = String, Path)), request_body = ApproveDevice,
    responses((status = 204), (status = 404, body = super::ErrorBody),
        (status = 428, body = super::ErrorBody)))]
pub(crate) async fn approve(
    State(state): State<AppStateRef>,
    authed: Authed,
    headers: HeaderMap,
    Path(code): Path<String>,
    body: Option<Json<ApproveDevice>>,
) -> ApiResult<StatusCode> {
    approver(&authed)?;
    let device = state
        .apps
        .devices
        .find(&code)
        .filter(|d| d.access == crate::cli_login::LoginAccess::Platform)
        .ok_or_else(ApiError::not_found)?;
    let message = format!(
        "Allow the command line tool on {} to act as platform admin?",
        device.host.as_deref().unwrap_or("an unnamed device")
    );
    let input = body.map_or_else(Default::default, |Json(b)| b);
    super::mfa::require_step_up(
        &state,
        &authed,
        PURPOSE,
        input.mfa_challenge,
        &message,
        &headers,
    )
    .await?;
    if state
        .apps
        .devices
        .decide(&code, authed.actor.user.id, true, true)
    {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(ApiError::not_found())
    }
}

/// Denies a platform login.
#[utoipa::path(post, path = "/api/v1/device/{code}/deny", tag = "platform",
    params(("code" = String, Path)),
    responses((status = 204), (status = 404, body = super::ErrorBody)))]
pub(crate) async fn deny(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(code): Path<String>,
) -> ApiResult<StatusCode> {
    approver(&authed)?;
    if state
        .apps
        .devices
        .decide(&code, authed.actor.user.id, false, true)
    {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(ApiError::not_found())
    }
}

/// The token of an approved platform login (RFC 6749 §5.1).
#[derive(Debug, Serialize, ToSchema)]
pub struct PlatformTokenAnswer {
    /// `opngw_pt_…`, sent as `Authorization: Bearer …` to the platform API; returned once.
    pub access_token: String,
    /// `Bearer`.
    pub token_type: &'static str,
    /// Seconds until it ends unless used (every use moves this on, up to `max_expires_at`).
    pub expires_in: i64,
    /// End at the latest (RFC 3339).
    pub max_expires_at: String,
}

fn device_json(login: &PlatformLogin) -> serde_json::Value {
    serde_json::json!({
        "login": login.id,
        "client": login.client,
        "host": login.device_host,
        "ip": login.device_ip,
    })
}

/// Hands out the token of a platform login approved by `user`, if they are still a platform
/// admin with the app connected.
pub(super) async fn issue(
    state: &AppState,
    user: Uuid,
    client: String,
    host: Option<String>,
    ip: Option<String>,
) -> Response {
    let admin = match state.store.user_with_memberships(user).await {
        Ok(Some((u, _, _))) => u.platform_admin,
        Ok(None) => false,
        Err(e) => return ApiError::from(e).into_response(),
    };
    let enrolled = match state.apps.mfa.mfa_enrolled(user).await {
        Ok(enrolled) => enrolled,
        Err(e) => return ApiError::from(e).into_response(),
    };
    if !admin || !enrolled {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "access_denied",
            "the account is no platform admin with the opngw app connected",
        );
    }
    let secret = format!("{PLATFORM_PREFIX}{}", Token::generate().secret);
    let now = clock::now();
    let login = PlatformLogin {
        id: Uuid::now_v7(),
        token_hash: hash_token(&secret),
        user_id: user,
        client,
        device_host: host,
        device_ip: ip,
        created_at: now,
        last_used_at: None,
        expires_at: now + PLATFORM_IDLE,
        max_expires_at: now + PLATFORM_MAX,
    };
    let entry = AuditEntry::new(
        Some(user),
        "platform_login.approve",
        format!("platform-login:{}", login.id),
    )
    .after(device_json(&login));
    if let Err(e) = state.store.create_platform_login(&login, entry).await {
        return ApiError::from(e).into_response();
    }
    no_store(
        Json(PlatformTokenAnswer {
            access_token: secret,
            token_type: "Bearer",
            expires_in: PLATFORM_IDLE.whole_seconds(),
            max_expires_at: clock::format(login.max_expires_at),
        })
        .into_response(),
    )
}

/// Ends a platform login with `audit_action` (`platform_login.revoke` or `.expire`).
async fn end(state: &AppState, login: &PlatformLogin, actor: Option<Uuid>, action: &'static str) {
    let entry = AuditEntry::new(actor, action, format!("platform-login:{}", login.id))
        .before(device_json(login));
    match state
        .store
        .delete_platform_login(login.user_id, login.id, entry)
        .await
    {
        Ok(()) | Err(StoreError::NotFound) => {}
        Err(e) => tracing::warn!(error = %e, "ending a platform login failed"),
    }
}

/// `opngw logout --platform`: ends the login with this token (unknown ones are no error).
pub(super) async fn revoke(state: &AppState, secret: &str) {
    if let Ok(Some(login)) = state.store.platform_login(&hash_token(secret)).await {
        end(state, &login, Some(login.user_id), "platform_login.revoke").await;
    }
}

/// Ends every platform login of `user` (they lost the platform admin role).
///
/// # Errors
///
/// The store failed.
pub(crate) async fn revoke_all(
    state: &AppState,
    user: Uuid,
    actor: Option<Uuid>,
) -> ApiResult<u64> {
    Ok(state.store.delete_platform_logins(user, actor).await?)
}

/// Paths a platform login may not use: the admins themselves and the account's credentials stay
/// with the console.
fn reachable(method: &Method, path: &str) -> bool {
    let path = path
        .strip_prefix("/api/v1")
        .or_else(|| path.strip_prefix("/api"))
        .unwrap_or(path);
    let under = |prefix: &str| path == prefix || path.starts_with(&format!("{prefix}/"));
    !(under("/platform/admins")
        || under("/platform/super-admin")
        || under("/platform/cli-logins")
        || under("/me/passkeys")
        || under("/me/recovery-codes")
        || under("/me/app-pairings")
        || under("/device")
        || under("/setup")
        || (path == "/me" && *method == Method::DELETE))
}

/// Resolves a platform login token to its platform admin.
pub(super) async fn authenticate(
    state: &AppStateRef,
    method: &Method,
    path: &str,
    secret: &str,
) -> ApiResult<Authed> {
    if state.surface != crate::domain::Surface::Platform {
        return Err(ApiError::unauthorized());
    }
    let token_hash = hash_token(secret);
    let login = state
        .store
        .platform_login(&token_hash)
        .await?
        .ok_or_else(ApiError::unauthorized)?;
    let now = clock::now();
    if login.expires_at <= now || login.max_expires_at <= now {
        end(state, &login, None, "platform_login.expire").await;
        return Err(ApiError::new(
            StatusCode::UNAUTHORIZED,
            "platform_login_expired",
            "the platform login ended; run `opngw login --platform` again",
        ));
    }
    let (user, orgs, tenants) = state
        .store
        .user_with_memberships(login.user_id)
        .await?
        .ok_or_else(ApiError::unauthorized)?;
    if !user.platform_admin {
        end(state, &login, None, "platform_login.revoke").await;
        return Err(ApiError::unauthorized());
    }
    if !reachable(method, path) {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "cli_scope",
            "the command line tool cannot change platform admins or the account's credentials; \
             use the platform console",
        ));
    }
    if login
        .last_used_at
        .is_none_or(|at| now - at > time::Duration::minutes(1))
    {
        let until = (now + PLATFORM_IDLE).min(login.max_expires_at);
        state
            .store
            .touch_platform_login(login.id, now, until)
            .await?;
    }
    Ok(Authed {
        actor: Actor {
            platform: true,
            user,
            orgs,
            tenants,
            grant: None,
        },
        token_hash,
        app_login: None,
        via: Via::Cli,
    })
}

/// A platform login as its admin sees it.
#[derive(Debug, Serialize, ToSchema)]
pub struct PlatformLoginView {
    pub id: Uuid,
    pub client: String,
    pub host: Option<String>,
    pub ip: Option<String>,
    pub created_at: String,
    pub last_used_at: Option<String>,
    /// End unless used.
    pub expires_at: String,
    /// End at the latest.
    pub max_expires_at: String,
}

/// The caller's active platform logins of the command line tool, newest first.
#[utoipa::path(get, path = "/api/v1/platform/cli-logins", tag = "platform",
    responses((status = 200, body = [PlatformLoginView])))]
pub(crate) async fn list(
    State(state): State<AppStateRef>,
    authed: Authed,
) -> ApiResult<Json<Vec<PlatformLoginView>>> {
    approver(&authed)?;
    let now = clock::now();
    let logins = state.store.platform_logins(authed.actor.user.id).await?;
    Ok(Json(
        logins
            .into_iter()
            .filter(|l| l.expires_at > now && l.max_expires_at > now)
            .map(|l| PlatformLoginView {
                id: l.id,
                client: l.client,
                host: l.device_host,
                ip: l.device_ip,
                created_at: clock::format(l.created_at),
                last_used_at: l.last_used_at.map(clock::format),
                expires_at: clock::format(l.expires_at),
                max_expires_at: clock::format(l.max_expires_at),
            })
            .collect(),
    ))
}

/// Ends one of the caller's platform logins.
#[utoipa::path(delete, path = "/api/v1/platform/cli-logins/{id}", tag = "platform",
    params(("id" = Uuid, Path)),
    responses((status = 204), (status = 404, body = super::ErrorBody)))]
pub(crate) async fn remove(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    approver(&authed)?;
    let user = authed.actor.user.id;
    let login = state
        .store
        .platform_logins(user)
        .await?
        .into_iter()
        .find(|l| l.id == id)
        .ok_or_else(ApiError::not_found)?;
    let entry = AuditEntry::new(
        Some(user),
        "platform_login.revoke",
        format!("platform-login:{id}"),
    )
    .before(device_json(&login));
    state.store.delete_platform_login(user, id, entry).await?;
    Ok(StatusCode::NO_CONTENT)
}
