//! Browser login of the command line tool (ADR-0089): `opngw login` starts a device authorization
//! (RFC 8628) at `POST /api/v1/cli/device`, a person signed in to the tenant console approves it at
//! `/device`, and the tool collects a login token (`opngw_rt_…`) at `POST /api/v1/cli/token`. The
//! token is sent as `Authorization: Bearer` and acts as the person on the tenant surface, like an
//! app session (ADR-0078): everything but the account's credentials and the approval of other
//! sign-ins. The same approval page serves the registry's device logins (ADR-0077).

use axum::Json;
use axum::Router;
use axum::extract::{Path, State};
use axum::http::{Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use serde::Serialize;
use time::Duration;
use utoipa::ToSchema;

use super::{ApiError, ApiResult, AppStateRef, Authed};
use crate::auth::hash_token;
use crate::cli_login::{self, DeviceStatus, LOGIN_DAYS, LoginAccess, PREFIX, Poll};
use crate::clock;
use crate::domain::{Actor, Surface};
use crate::registry::{DEVICE_GRANT, no_store, oauth_error, param, params, start_device};

/// Client label of the command line tool.
const CLIENT: &str = "opngw cli";

/// A device login waiting for a decision.
#[derive(Debug, Serialize, ToSchema)]
pub struct DeviceView {
    /// `ABCD-EFGH`.
    pub user_code: String,
    /// The asking client, e.g. `opngw cli` or `docker`.
    pub client: String,
    /// What the login will reach: `account` (the management API as the person and the registry)
    /// or `registry` (push and pull only).
    pub access: LoginAccess,
    /// Start (RFC 3339).
    pub created_at: String,
    /// End of the request (RFC 3339).
    pub expires_at: String,
    /// `pending`, `approved` or `denied`.
    pub status: DeviceStatus,
}

/// The login token of an approved device (RFC 6749 §5.1).
#[derive(Debug, Serialize, ToSchema)]
pub struct CliTokenAnswer {
    /// `opngw_rt_…`, sent as `Authorization: Bearer …`; returned once.
    pub access_token: String,
    /// `Bearer`.
    pub token_type: &'static str,
    /// Seconds until it ends unless used; every use moves the end forward.
    pub expires_in: i64,
}

/// Approval of device logins (merged into the tenant API; browser sessions only).
pub(super) fn routes() -> Router<AppStateRef> {
    Router::new()
        .route("/device/{code}", get(device))
        .route("/device/{code}/approve", post(approve))
        .route("/device/{code}/deny", post(deny))
}

/// The device flow of the command line tool: no credential and no `Origin` (not a browser).
pub(super) fn public_routes() -> Router<AppStateRef> {
    Router::new()
        .route("/cli/device", post(start))
        .route("/cli/token", post(token))
        .route("/cli/revoke", post(revoke))
}

/// Resolves a login token of the command line tool to its owner. Only logins approved for the
/// account reach the API, only on the tenant surface, and not the account's credentials.
pub(super) async fn authenticate(
    state: &AppStateRef,
    method: &Method,
    path: &str,
    secret: &str,
) -> ApiResult<Authed> {
    if state.surface != Surface::Tenant {
        return Err(ApiError::unauthorized());
    }
    let token_hash = hash_token(secret);
    let login = state
        .registry_store
        .registry_login(&token_hash)
        .await?
        .ok_or_else(ApiError::unauthorized)?;
    let now = clock::now();
    if login.expires_at <= now || !login.api || login.management_token_id.is_some() {
        return Err(ApiError::unauthorized());
    }
    if !super::apps::reachable(Surface::Tenant, method, path) {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "cli_scope",
            "the command line tool cannot change the account's credentials; use the console",
        ));
    }
    if login
        .last_used_at
        .is_none_or(|at| now - at > Duration::minutes(1))
    {
        state
            .registry_store
            .touch_registry_login(login.id, now, now + Duration::days(LOGIN_DAYS))
            .await?;
    }
    let (user, orgs, tenants) = state
        .store
        .user_with_memberships(login.user_id)
        .await?
        .ok_or_else(ApiError::unauthorized)?;
    Ok(Authed {
        actor: Actor {
            platform: false,
            user,
            orgs,
            tenants,
            grant: None,
        },
        token_hash,
        app_login: None,
    })
}

/// Starts a login of the command line tool (form `client_id`, RFC 8628 §3.1): returns the
/// `device_code` to poll with, the `user_code` and the console page to approve it at.
#[utoipa::path(post, path = "/api/v1/cli/device", tag = "account",
    responses((status = 200, description = "device authorization (RFC 8628 §3.2)"),
        (status = 503, description = "too many pending logins")))]
pub async fn start(State(state): State<AppStateRef>, body: bytes::Bytes) -> Response {
    if state.surface != Surface::Tenant {
        return ApiError::not_found().into_response();
    }
    start_device(&state, &body, LoginAccess::Account, CLIENT)
}

/// Collects the login token once the device login is approved (form
/// `grant_type=urn:ietf:params:oauth:grant-type:device_code`, `device_code`). Errors follow
/// RFC 8628 §3.5: `authorization_pending`, `slow_down`, `access_denied`, `expired_token`.
#[utoipa::path(post, path = "/api/v1/cli/token", tag = "account",
    responses((status = 200, body = CliTokenAnswer),
        (status = 400, description = "RFC 6749 §5.2 error")))]
pub async fn token(State(state): State<AppStateRef>, body: bytes::Bytes) -> Response {
    if state.surface != Surface::Tenant {
        return ApiError::not_found().into_response();
    }
    let params = params(&body);
    if param(&params, "grant_type") != Some(DEVICE_GRANT) {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "unsupported_grant_type",
            "use the device code grant",
        );
    }
    let Some(code) = param(&params, "device_code") else {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "device_code is missing",
        );
    };
    let (user, client, access) = match state.apps.devices.poll(code) {
        Poll::Approved {
            user,
            client,
            access,
        } => (user, client, access),
        Poll::Pending => {
            return oauth_error(
                StatusCode::BAD_REQUEST,
                "authorization_pending",
                "waiting for approval in the console",
            );
        }
        Poll::SlowDown => {
            return oauth_error(StatusCode::BAD_REQUEST, "slow_down", "poll less often");
        }
        Poll::Denied => {
            return oauth_error(
                StatusCode::BAD_REQUEST,
                "access_denied",
                "the login was denied",
            );
        }
        Poll::Expired => {
            return oauth_error(
                StatusCode::BAD_REQUEST,
                "expired_token",
                "the code expired; start again",
            );
        }
    };
    let actor = match state.store.user_with_memberships(user).await {
        Ok(Some((user, orgs, tenants))) => Actor {
            platform: false,
            user,
            orgs,
            tenants,
            grant: None,
        },
        Ok(None) => {
            return oauth_error(
                StatusCode::BAD_REQUEST,
                "invalid_grant",
                "the account no longer exists",
            );
        }
        Err(e) => return ApiError::from(e).into_response(),
    };
    match cli_login::create(&state, &actor, None, client, "device", access).await {
        Ok(secret) => no_store(
            Json(CliTokenAnswer {
                access_token: secret,
                token_type: "Bearer",
                expires_in: LOGIN_DAYS * 24 * 60 * 60,
            })
            .into_response(),
        ),
        Err(e) => e.into_response(),
    }
}

/// Ends a login with its token (RFC 7009, form `token=opngw_rt_…`): `opngw logout`. Always 200.
#[utoipa::path(post, path = "/api/v1/cli/revoke", tag = "account",
    responses((status = 200)))]
pub async fn revoke(State(state): State<AppStateRef>, body: bytes::Bytes) -> Response {
    let params = params(&body);
    if let Some(token) = param(&params, "token").filter(|t| t.starts_with(PREFIX)) {
        cli_login::revoke(&state, token).await;
    }
    no_store(StatusCode::OK.into_response())
}

/// A pending device login by its user code, with the client and what it will reach.
#[utoipa::path(get, path = "/api/v1/device/{code}", tag = "account",
    params(("code" = String, Path, description = "User code, e.g. ABCD-EFGH")),
    responses((status = 200, body = DeviceView), (status = 404, body = super::ErrorBody)))]
pub async fn device(
    State(state): State<AppStateRef>,
    _authed: Authed,
    Path(code): Path<String>,
) -> ApiResult<Json<DeviceView>> {
    let device = state
        .apps
        .devices
        .find(&code)
        .ok_or_else(ApiError::not_found)?;
    Ok(Json(DeviceView {
        user_code: device.user_code,
        client: device.client,
        access: device.access,
        created_at: clock::format(device.created_at),
        expires_at: clock::format(device.expires_at),
        status: device.status,
    }))
}

/// Approves a device login: the device gets a login of the signed-in person.
#[utoipa::path(post, path = "/api/v1/device/{code}/approve", tag = "account",
    params(("code" = String, Path)),
    responses((status = 204), (status = 404, body = super::ErrorBody)))]
pub async fn approve(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(code): Path<String>,
) -> ApiResult<StatusCode> {
    decide(&state, &authed, &code, true)
}

/// Denies a device login.
#[utoipa::path(post, path = "/api/v1/device/{code}/deny", tag = "account",
    params(("code" = String, Path)),
    responses((status = 204), (status = 404, body = super::ErrorBody)))]
pub async fn deny(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(code): Path<String>,
) -> ApiResult<StatusCode> {
    decide(&state, &authed, &code, false)
}

/// Approves or denies; only a person in a browser session decides (no management token, app
/// session or command line login hands out logins).
pub(super) fn decide(
    state: &AppStateRef,
    authed: &Authed,
    code: &str,
    approve: bool,
) -> ApiResult<StatusCode> {
    if authed.actor.grant.is_some() || authed.app_login.is_some() {
        return Err(ApiError::forbidden());
    }
    if state
        .apps
        .devices
        .decide(code, authed.actor.user.id, approve)
    {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(ApiError::not_found())
    }
}
