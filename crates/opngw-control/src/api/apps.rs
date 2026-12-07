//! Sign-in of the mobile app (ADR-0078): the console approves a sign-in for a signed-in person and
//! hands the app a one-time code, which the app redeems with its PKCE verifier for an app session
//! (`opngw_app_…`, a bearer token). App sessions act as their owner on the surface whose console
//! approved them (ADR-0017): on the tenant surface with everything but the account's credentials,
//! which stay with browser sessions; on the platform surface only for the platform's updates.

use axum::Json;
use axum::Router;
use axum::extract::{Path, Query, State};
use axum::http::{Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post, put};
use serde::{Deserialize, Serialize};
use time::Duration;
use utoipa::ToSchema;
use uuid::Uuid;

use super::{ApiError, ApiResult, AppStateRef, Authed};
use crate::apps::{EVENTS, RedeemError};
use crate::audit::AuditEntry;
use crate::auth::{Token, hash_token};
use crate::clock;
use crate::domain::{Actor, Surface};
use crate::store::{
    AppClient, AppLogin, AppPairing, PairingOutcome, PairingScan, PushRegistration,
};

/// Prefix of app session tokens (lets secret scanners recognize them).
pub(crate) const PREFIX: &str = "opngw_app_";
/// An app session ends this long after its last use.
const IDLE: Duration = Duration::days(90);
/// How long a pairing code behind the console's QR code may be redeemed (ADR-0163 §2).
const PAIRING_TTL: Duration = Duration::minutes(5);
/// How long after the scan the app may confirm a pairing (ADR-0163 addendum "confirmed pairing").
const CONFIRM_TTL: Duration = Duration::minutes(10);

/// An approved sign-in for the app.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct AppAuthorizeInput {
    /// `base64url(SHA-256(code_verifier))` (PKCE S256).
    pub code_challenge: String,
    /// Device name shown in the session list, e.g. `Anna's iPhone`.
    pub name: String,
}

/// The one-time code for the app.
#[derive(Debug, Serialize, ToSchema)]
pub struct AppAuthorizeAnswer {
    /// Redeem within `expires_in` seconds at `POST /api/v1/app/token`.
    pub code: String,
    /// Seconds.
    pub expires_in: i64,
}

/// Redemption of a code.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct AppTokenInput {
    /// The code from the redirect.
    pub code: String,
    /// The PKCE verifier.
    pub code_verifier: String,
}

/// A new app session; the token is returned once.
#[derive(Debug, Serialize, ToSchema)]
pub struct AppTokenAnswer {
    /// `opngw_app_…`, sent as `Authorization: Bearer …`.
    pub token: String,
    /// Id of the session.
    pub id: Uuid,
    /// Expiry (RFC 3339); every use moves it forward.
    pub expires_at: String,
}

/// A pairing as the console follows it.
#[derive(Debug, Serialize, ToSchema)]
pub struct AppPairingView {
    /// Id.
    pub id: Uuid,
    /// `app` or `authenticator`.
    pub client: String,
    /// `waiting`, `scanned`, `active`, `rejected` or `expired`.
    pub status: String,
    /// The number to pick in the app (only while `scanned`).
    pub number: Option<i64>,
    /// Device name the app sent (after the scan).
    pub device_name: Option<String>,
    /// The code's expiry, or after the scan the confirmation deadline (RFC 3339).
    pub expires_at: String,
}

/// The pairing of the calling app session.
#[derive(Debug, Serialize, ToSchema)]
pub struct AppPairingState {
    /// `pending` or `active`.
    pub status: String,
    /// Three numbers, one of them shown in the console (empty once active).
    pub numbers: Vec<i64>,
    /// Confirm before (RFC 3339); `null` once active.
    pub expires_at: Option<String>,
    /// The pairing's id (`null` for sessions signed in through the console's authorize page).
    pub id: Option<Uuid>,
    /// `app` or `authenticator`.
    pub client: String,
    /// Where the code was made: `console`, `platform` or `cli`.
    pub surface: Option<String>,
    /// The account's e-mail address.
    pub account: String,
}

/// The number picked in the app.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct AppPairingConfirm {
    /// One of the three numbers.
    pub number: i64,
}

/// The outcome, always with 200: `active`, `rejected` or `expired` (the latter two end the
/// session; later calls answer 401).
#[derive(Debug, Serialize, ToSchema)]
pub struct AppPairingConfirmed {
    /// `active`, `rejected` or `expired`.
    pub status: String,
}

/// A device (app session) in the account's list.
#[derive(Debug, Serialize, ToSchema)]
pub struct AppDeviceView {
    /// Id.
    pub id: Uuid,
    /// Device name.
    pub name: String,
    /// `app` or `authenticator`.
    pub client: String,
    /// `pending` (waiting for the confirmation in the app) or `active`.
    pub status: String,
    /// When it was connected (RFC 3339).
    pub paired_at: String,
    /// Last request (RFC 3339).
    pub last_used_at: Option<String>,
    /// Whether it registered for push notifications.
    pub push: bool,
}

/// One page of devices.
#[derive(Debug, Serialize, ToSchema)]
pub struct AppDevices {
    /// Devices, newest first.
    pub devices: Vec<AppDeviceView>,
    /// Page (from 1).
    pub page: i64,
    /// Devices per page.
    pub per_page: i64,
    /// All devices.
    pub total: i64,
}

/// Paging of device lists.
#[derive(Debug, Deserialize, utoipa::IntoParams)]
pub struct DevicesQuery {
    /// Page (from 1).
    pub page: Option<i64>,
    /// Devices per page (1-100, default 20).
    pub per_page: Option<i64>,
}

/// An app session in the account's list.
#[derive(Debug, Serialize, ToSchema)]
pub struct AppLoginView {
    /// Id.
    pub id: Uuid,
    /// Device name.
    pub label: String,
    /// Creation time (RFC 3339).
    pub created_at: String,
    /// Last request (RFC 3339).
    pub last_used_at: Option<String>,
    /// Expiry (RFC 3339).
    pub expires_at: String,
    /// Whether the device receives notifications.
    pub push: bool,
    /// The session making this request.
    pub current: bool,
    /// `app` or `authenticator`.
    pub client: String,
}

/// A pairing code for the console's QR code.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct AppPairingInput {
    /// `app` (the opngw app) or `authenticator`.
    pub client: String,
}

/// A one-time pairing code and the link the QR code shows.
#[derive(Debug, Serialize, ToSchema)]
pub struct AppPairingAnswer {
    /// Id: follow the pairing at `GET /api/v1/me/app-pairings/{id}`.
    pub id: Uuid,
    /// The code (redeemed by the app at `POST /api/v1/app/connect`).
    pub code: String,
    /// `https://<console>/app/connect?code=…` or `…/authenticator/connect?code=…`.
    pub url: String,
    /// Expiry (RFC 3339), five minutes.
    pub expires_at: String,
}

/// Redemption of a pairing code by the app.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct AppConnectInput {
    /// The code from the QR code or link.
    pub code: String,
    /// Device name shown in the session list, e.g. `Anna's iPhone`.
    pub device_name: String,
    /// `app` or `authenticator`; must match the code.
    pub client: String,
}

/// Push settings of the installation (ADR-0163 §1).
#[derive(Debug, Serialize, ToSchema)]
pub struct DiscoveryPush {
    /// `apns`, `relay` or `none`.
    pub provider: String,
    /// The relay, with `relay` only.
    pub relay_url: Option<String>,
}

/// `/.well-known/opngw-configuration`: where the apps find the installation's parts.
#[derive(Debug, Serialize, ToSchema)]
pub struct Discovery {
    /// Format version, 1.
    pub version: u32,
    /// Origin of the console.
    pub console: String,
    /// Origin of the platform console.
    pub platform: Option<String>,
    /// Base of `/api/v1` (the console's origin).
    pub api: String,
    /// Host of the registry, if there is one.
    pub registry: Option<String>,
    /// Push settings.
    pub push: DiscoveryPush,
}

/// Push registration of the calling app session (ADR-0163 §3).
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct AppPushInput {
    /// `apns`, `relay` or the deprecated `expo`; may be left out with an Expo token.
    #[serde(default)]
    pub provider: Option<String>,
    /// APNs device token (hex), the relay's opaque token, or `ExponentPushToken[…]`.
    pub token: String,
    /// `sandbox` or `production` (required for `apns`).
    #[serde(default)]
    pub environment: Option<String>,
    /// The app's bundle id (required for `apns`: one of `[push.apns] topics`).
    #[serde(default)]
    pub bundle_id: Option<String>,
    /// `deployment_failed`, `certificate_expiring`, `security_event`, `mfa_challenge`.
    pub events: Vec<String>,
    /// The push-to-start token of the sign-in request Live Activity (APNs: hex; relay: the
    /// relay's token of kind `liveactivity_start`). Stored; left out, it is cleared.
    #[serde(default)]
    pub live_activity_token: Option<String>,
}

/// What the app registers (ADR-0163 §3).
#[derive(Debug, Serialize, ToSchema)]
pub struct AppPushConfig {
    /// `apns`, `relay` or `none`.
    pub provider: String,
    /// The relay, with `relay` only.
    pub relay_url: Option<String>,
    /// The bundle id the calling app registers with (`null` with `none`).
    pub bundle_id: Option<String>,
    /// Events the app can ask for.
    pub events: Vec<String>,
    /// The control plane's installation id at the relay (`relay` only): the app sends it with
    /// `POST /v1/devices`, and the relay binds the relay token to it. `null` otherwise or while
    /// the relay cannot be reached.
    pub installation: Option<String>,
}

/// A stored notification of the calling app session.
#[derive(Debug, Serialize, ToSchema)]
pub struct AppNotificationView {
    /// Id (acknowledge it with `POST /api/v1/app/notifications/ack`).
    pub id: Uuid,
    /// Title.
    pub title: String,
    /// Text.
    pub body: String,
    /// The event, e.g. `mfa_challenge`.
    pub category: String,
    /// Ids the app opens, e.g. `{"challenge": "…"}`.
    #[schema(value_type = Object)]
    pub data: serde_json::Value,
    /// Creation time (RFC 3339).
    pub created_at: String,
}

/// Pending notifications of the calling app session.
#[derive(Debug, Serialize, ToSchema)]
pub struct AppNotifications {
    /// The last ten minutes, newest first.
    pub notifications: Vec<AppNotificationView>,
}

/// Notifications the app has shown.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct AppNotificationsAck {
    /// Their ids.
    pub ids: Vec<String>,
}

/// Bundle id of the published opngw app (what the relay delivers to).
const APP_BUNDLE: &str = "com.opngw.app";
/// Bundle id of the published Authenticator.
const AUTHENTICATOR_BUNDLE: &str = "com.opngw.authenticator";

/// Errors of the token endpoint in the shape of RFC 6749 §5.2.
fn grant_error(code: &'static str, message: &str) -> ApiError {
    ApiError::new(StatusCode::BAD_REQUEST, code, message)
}

/// Routes that need a session or an app session (merged into the tenant API).
pub(super) fn routes() -> Router<AppStateRef> {
    Router::new()
        .route("/me/app-logins/authorize", post(authorize))
        .route("/me/app-pairings", post(create_pairing))
        .route("/me/app-pairings/{id}", get(pairing_status))
        .route("/me/app-devices", get(devices))
        .route("/me/app-devices/{id}", delete(remove_device))
        .route("/app/pairing", get(pairing_state).delete(cancel_pairing))
        .route("/app/pairing/confirm", post(confirm_pairing))
        .route("/me/app-logins", get(list))
        .route("/me/app-logins/{id}", delete(revoke))
        .route("/app/session", delete(sign_out))
        .route("/app/push", put(set_push).delete(clear_push))
        .route("/app/push/config", get(push_config))
        .route("/app/notifications", get(notifications))
        .route("/app/notifications/ack", post(ack_notifications))
}

/// Platform administrators' routes (merged into the platform API).
pub(super) fn platform_routes() -> Router<AppStateRef> {
    Router::new()
        .route("/platform/users/{user}/app-devices", get(user_devices))
        .route(
            "/platform/users/{user}/app-devices/{id}",
            delete(remove_user_device),
        )
}

/// The token endpoint: no credential and no `Origin` (the app is not a browser).
pub(super) fn public_routes() -> Router<AppStateRef> {
    Router::new()
        .route("/app/token", post(token))
        .route("/app/connect", post(connect))
}

/// `/.well-known/opngw-configuration` (no credential, ADR-0163 §1).
pub(super) fn discovery_routes() -> Router<AppStateRef> {
    Router::new().route("/.well-known/opngw-configuration", get(discovery))
}

/// Paths that stay with browser sessions (with everything below them).
const SESSION_ONLY: [&str; 13] = [
    "/me/tokens",
    "/me/app-devices",
    "/me/app-pairings",
    "/me/passkeys",
    "/me/recovery-codes",
    "/me/app-logins",
    "/me/registry-logins",
    "/me/export",
    "/account",
    "/auth",
    "/registry/device",
    "/device",
    "/token",
];

/// `POST /me/app-pairings`, which interactive logins of the command line tool may use too
/// (`opngw app connect`, ADR-0163 addendum).
pub(super) fn cli_pairing(method: &Method, path: &str) -> bool {
    let path = path
        .strip_prefix("/api/v1")
        .or_else(|| path.strip_prefix("/api"))
        .unwrap_or(path);
    method == Method::POST && path == "/me/app-pairings"
}

/// Whether an Authenticator session may use a path: `/app/*` and reading `/me` (ADR-0163 §2).
fn authenticator_reachable(method: &Method, path: &str) -> bool {
    let path = path
        .strip_prefix("/api/v1")
        .or_else(|| path.strip_prefix("/api"))
        .unwrap_or(path);
    (path == "/me" && method == Method::GET) || under(path, "/app")
}

/// Paths an app session on the platform surface may use: the own account (read), signing out,
/// the platform's updates (ADR-0079), notifications and sign-in requests (ADR-0163), with
/// everything below them.
const PLATFORM_REACHABLE: [&str; 5] = [
    "/app/session",
    "/platform/updates",
    "/app/push",
    "/app/notifications",
    "/app/mfa",
];

fn under(path: &str, prefix: &str) -> bool {
    path.strip_prefix(prefix)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

/// Paths an app session (and a login of the command line tool, ADR-0089) may use. On the tenant surface everything but the account's credentials
/// and sessions, the approval of other sign-ins, and the tenants' identity providers; on the
/// platform surface only [`PLATFORM_REACHABLE`] and reading `/me`.
pub(super) fn reachable(surface: Surface, method: &Method, path: &str) -> bool {
    let path = path
        .strip_prefix("/api/v1")
        .or_else(|| path.strip_prefix("/api"))
        .unwrap_or(path);
    if surface == Surface::Platform {
        return (path == "/me" && method == Method::GET)
            || PLATFORM_REACHABLE.iter().any(|prefix| under(path, prefix));
    }
    if SESSION_ONLY.iter().any(|prefix| under(path, prefix)) {
        return false;
    }
    if path == "/me" && method == Method::DELETE {
        return false;
    }
    // Identity providers of tenants (SSO, SCIM tokens) stay with browser sessions.
    path.strip_prefix("/tenants/")
        .and_then(|rest| rest.split('/').nth(1))
        .is_none_or(|segment| segment != "idp")
}

/// Resolves an app session to its owner.
pub(super) async fn authenticate(
    state: &AppStateRef,
    method: &Method,
    path: &str,
    secret: &str,
) -> ApiResult<Authed> {
    let token_hash = hash_token(secret);
    let login = state
        .apps
        .store
        .app_login(&token_hash)
        .await?
        .ok_or_else(ApiError::unauthorized)?;
    let now = clock::now();
    // Valid only on the surface whose console approved it, like a browser session.
    if login.expires_at <= now || login.surface != state.surface {
        return Err(ApiError::unauthorized());
    }
    if login.pending {
        // Unconfirmed past its time: the session ends (ADR-0163 addendum "confirmed pairing").
        if let Some(pairing) = state.apps.store.pairing_of_login(login.id).await?
            && pairing.status_at(now) == "expired"
        {
            expire(state, &pairing).await?;
            return Err(ApiError::unauthorized());
        }
        if !pending_reachable(method, path) {
            return Err(ApiError::new(
                StatusCode::FORBIDDEN,
                "pairing_pending",
                "confirm the pairing in the app first",
            ));
        }
    }
    if login.client == AppClient::Authenticator && !authenticator_reachable(method, path) {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "app_scope",
            "Authenticator reaches only its sign-in requests; use the console",
        ));
    }
    if !reachable(state.surface, method, path) {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "app_scope",
            if state.surface == Surface::Platform {
                "the app manages only the platform's updates; use the platform console"
            } else {
                "the app cannot change the account's credentials; use the console"
            },
        ));
    }
    if login
        .last_used_at
        .is_none_or(|at| now - at > Duration::minutes(1))
    {
        state
            .apps
            .store
            .touch_app_login(login.id, now, now + IDLE)
            .await?;
    }
    let (user, orgs, tenants) = state
        .store
        .user_with_memberships(login.user_id)
        .await?
        .ok_or_else(ApiError::unauthorized)?;
    Ok(Authed {
        actor: Actor {
            platform: state.surface == Surface::Platform,
            user,
            orgs,
            tenants,
            grant: None,
        },
        token_hash,
        app_login: Some(login.id),
        via: super::Via::App,
    })
}

/// Approves a sign-in of the app for the signed-in person (a browser session only) and returns
/// the one-time code the console hands to the app.
#[utoipa::path(post, path = "/api/v1/me/app-logins/authorize", tag = "account",
    request_body = AppAuthorizeInput,
    responses((status = 200, body = AppAuthorizeAnswer), (status = 400, body = super::ErrorBody)))]
pub async fn authorize(
    State(state): State<AppStateRef>,
    authed: Authed,
    Json(input): Json<AppAuthorizeInput>,
) -> ApiResult<Json<AppAuthorizeAnswer>> {
    if authed.actor.grant.is_some() || authed.app_login.is_some() {
        return Err(ApiError::forbidden());
    }
    // 32 bytes of SHA-256 are 43 base64url characters.
    let challenge = input.code_challenge.trim();
    if challenge.len() != 43
        || !challenge
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(ApiError::bad_request(
            "code_challenge must be base64url(SHA-256(code_verifier))",
        ));
    }
    let name: String = input.name.trim().chars().take(100).collect();
    let name = if name.is_empty() {
        "opngw app".to_owned()
    } else {
        name
    };
    let code = state
        .apps
        .codes
        .issue(
            authed.actor.user.id,
            state.surface,
            challenge.to_owned(),
            name,
        )
        .ok_or_else(|| ApiError::unavailable("too many sign-ins in progress; try again later"))?;
    Ok(Json(AppAuthorizeAnswer {
        code,
        expires_in: 120,
    }))
}

/// Redeems a one-time code with the PKCE verifier for an app session.
#[utoipa::path(post, path = "/api/v1/app/token", tag = "account", request_body = AppTokenInput,
    responses((status = 200, body = AppTokenAnswer), (status = 400, body = super::ErrorBody)))]
pub async fn token(
    State(state): State<AppStateRef>,
    Json(input): Json<AppTokenInput>,
) -> ApiResult<Response> {
    let approved = state
        .apps
        .codes
        .redeem(&input.code, &input.code_verifier)
        .map_err(|e| match e {
            RedeemError::UnknownCode => {
                grant_error("invalid_grant", "the code is unknown, used or expired")
            }
            RedeemError::WrongVerifier => {
                grant_error("invalid_grant", "the code verifier does not match")
            }
        })?;
    // A code approved in the platform console is not redeemable at the tenant API, and vice versa.
    if approved.surface != state.surface {
        return Err(grant_error(
            "invalid_grant",
            "the code is unknown, used or expired",
        ));
    }
    let secret = format!("{PREFIX}{}", Token::generate().secret);
    let now = clock::now();
    let login = AppLogin {
        id: Uuid::now_v7(),
        token_hash: hash_token(&secret),
        user_id: approved.user,
        surface: approved.surface,
        label: approved.label,
        created_at: now,
        last_used_at: None,
        expires_at: now + IDLE,
        push: None,
        push_events: Vec::new(),
        client: AppClient::App,
        pending: false,
        paired_at: None,
    };
    let entry = AuditEntry::new(
        Some(approved.user),
        "app.login",
        format!("app-login:{}", login.id),
    )
    .after(serde_json::json!({ "label": login.label }));
    state.apps.store.create_app_login(&login, entry).await?;
    Ok(Json(AppTokenAnswer {
        token: secret,
        id: login.id,
        expires_at: clock::format(login.expires_at),
    })
    .into_response())
}

/// Makes a one-time pairing code for the console's QR code (a browser session, or the person's own
/// login of the command line tool for `opngw app connect`).
#[utoipa::path(post, path = "/api/v1/me/app-pairings", tag = "account",
    request_body = AppPairingInput,
    responses((status = 200, body = AppPairingAnswer), (status = 400, body = super::ErrorBody)))]
pub async fn create_pairing(
    State(state): State<AppStateRef>,
    authed: Authed,
    Json(input): Json<AppPairingInput>,
) -> ApiResult<Json<AppPairingAnswer>> {
    // The person's complete session or own CLI login; never tokens or app sessions.
    let surface = match authed.via {
        super::Via::Session if authed.actor.grant.is_none() => match state.surface {
            Surface::Tenant => "console",
            Surface::Platform => "platform",
        },
        super::Via::Cli if authed.actor.grant.is_none() => "cli",
        _ => return Err(ApiError::forbidden()),
    };
    let client = AppClient::parse(input.client.trim())
        .ok_or_else(|| ApiError::bad_request("client must be app or authenticator"))?;
    let code = Token::generate();
    let now = clock::now();
    let expires_at = now + PAIRING_TTL;
    let user = authed.actor.user.id;
    let pairing = AppPairing {
        id: Uuid::now_v7(),
        user_id: user,
        client,
        surface: surface.to_owned(),
        status: "waiting".to_owned(),
        created_at: now,
        expires_at,
        app_login: None,
        device_name: None,
        number: None,
        numbers: Vec::new(),
        scanned_at: None,
        confirm_by: None,
    };
    let entry = AuditEntry::new(
        Some(user),
        "app.pairing",
        format!("app-pairing:{}", pairing.id),
    )
    .after(serde_json::json!({ "client": client.as_str(), "surface": surface }));
    state
        .apps
        .store
        .create_pairing(&pairing, &code.hash, entry)
        .await?;
    // Phones reach the console's origin; the platform API stays private (ADR-0163 §2).
    let path = match client {
        AppClient::App => "app/connect",
        AppClient::Authenticator => "authenticator/connect",
    };
    let url = format!(
        "{}/{path}?code={}",
        state.tenant_origin.trim_end_matches('/'),
        code.secret
    );
    Ok(Json(AppPairingAnswer {
        id: pairing.id,
        code: code.secret,
        url,
        expires_at: clock::format(expires_at),
    }))
}

/// Redeems a pairing code for an app session of the console (tenant surface).
#[utoipa::path(post, path = "/api/v1/app/connect", tag = "account", request_body = AppConnectInput,
    responses((status = 200, body = AppTokenAnswer), (status = 400, body = super::ErrorBody),
              (status = 409, body = super::ErrorBody)))]
pub async fn connect(
    State(state): State<AppStateRef>,
    Json(input): Json<AppConnectInput>,
) -> ApiResult<Response> {
    let unknown = || grant_error("invalid_grant", "the code is unknown, used or expired");
    let client = AppClient::parse(input.client.trim())
        .ok_or_else(|| ApiError::bad_request("client must be app or authenticator"))?;
    if state.surface != Surface::Tenant {
        return Err(unknown());
    }
    let name: String = input.device_name.trim().chars().take(100).collect();
    let name = if name.is_empty() {
        match client {
            AppClient::App => "opngw app".to_owned(),
            AppClient::Authenticator => "Authenticator".to_owned(),
        }
    } else {
        name
    };
    let secret = format!("{PREFIX}{}", Token::generate().secret);
    let now = clock::now();
    let login = AppLogin {
        id: Uuid::now_v7(),
        token_hash: hash_token(&secret),
        user_id: Uuid::nil(),
        surface: Surface::Tenant,
        label: name,
        created_at: now,
        last_used_at: None,
        expires_at: now + IDLE,
        push: None,
        push_events: Vec::new(),
        client,
        pending: true,
        paired_at: None,
    };
    let (number, numbers) = crate::apps::number_choice();
    let entry = AuditEntry::new(
        None,
        "app.pairing.scanned",
        format!("app-login:{}", login.id),
    )
    .after(serde_json::json!({ "label": login.label, "client": client.as_str() }));
    match state
        .apps
        .store
        .scan_pairing(
            &hash_token(input.code.trim()),
            client,
            &login,
            number,
            &numbers,
            now + CONFIRM_TTL,
            entry,
        )
        .await?
    {
        PairingScan::Unknown => return Err(unknown()),
        PairingScan::OtherClient => {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                "client_mismatch",
                "this code is for the other app",
            ));
        }
        PairingScan::Scanned(_) => {}
    }
    Ok(Json(AppTokenAnswer {
        token: secret,
        id: login.id,
        expires_at: clock::format(login.expires_at),
    })
    .into_response())
}

/// Where the apps find the console, the API, the registry and the push relay (ADR-0163 §1).
#[utoipa::path(get, path = "/.well-known/opngw-configuration", tag = "account",
    responses((status = 200, body = Discovery)))]
pub async fn discovery(State(state): State<AppStateRef>) -> Response {
    use crate::config::PushProvider;
    let console = state.tenant_origin.trim_end_matches('/').to_owned();
    let platform = if state.surface == Surface::Platform {
        Some(state.origin.trim_end_matches('/').to_owned())
    } else {
        state.apps.platform_origin.clone()
    };
    let provider = state.apps.push.provider();
    let (provider, relay_url) = match provider {
        PushProvider::Apns => ("apns", None),
        PushProvider::Relay => ("relay", Some(state.apps.push.relay_url())),
        // The native apps do not speak Expo (deprecated).
        PushProvider::Expo | PushProvider::None => ("none", None),
    };
    let body = Discovery {
        version: 1,
        api: console.clone(),
        console,
        platform,
        registry: state.registry.as_ref().map(|r| r.public_host.clone()),
        push: DiscoveryPush {
            provider: provider.to_owned(),
            relay_url,
        },
    };
    let mut response = Json(body).into_response();
    response.headers_mut().insert(
        axum::http::header::CACHE_CONTROL,
        axum::http::HeaderValue::from_static("public, max-age=300"),
    );
    response
}

/// The own app sessions (unexpired) of this surface, newest first.
#[utoipa::path(get, path = "/api/v1/me/app-logins", tag = "account",
    responses((status = 200, body = Vec<AppLoginView>)))]
pub async fn list(
    State(state): State<AppStateRef>,
    authed: Authed,
) -> ApiResult<Json<Vec<AppLoginView>>> {
    let now = clock::now();
    let logins = state
        .apps
        .store
        .app_logins(authed.actor.user.id)
        .await?
        .into_iter()
        .filter(|l| l.expires_at > now && l.surface == state.surface)
        .map(|l| AppLoginView {
            current: authed.app_login == Some(l.id),
            id: l.id,
            label: l.label,
            created_at: clock::format(l.created_at),
            last_used_at: l.last_used_at.map(clock::format),
            expires_at: clock::format(l.expires_at),
            push: l.push.is_some() && !l.push_events.is_empty(),
            client: l.client.as_str().to_owned(),
        })
        .collect();
    Ok(Json(logins))
}

async fn end(state: &AppStateRef, user: Uuid, id: Uuid) -> ApiResult<StatusCode> {
    let entry = AuditEntry::new(Some(user), "app.logout", format!("app-login:{id}"));
    state.apps.store.delete_app_login(user, id, entry).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Ends one of the own app sessions; the app then needs to sign in again.
#[utoipa::path(delete, path = "/api/v1/me/app-logins/{id}", tag = "account",
    params(("id" = Uuid, Path)), responses((status = 204), (status = 404, body = super::ErrorBody)))]
pub async fn revoke(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    end(&state, authed.actor.user.id, id).await
}

fn app_login(authed: &Authed) -> ApiResult<Uuid> {
    authed.app_login.ok_or_else(|| {
        ApiError::new(
            StatusCode::FORBIDDEN,
            "app_only",
            "only the app's own session can do this",
        )
    })
}

/// Ends the calling app session (signing out in the app).
#[utoipa::path(delete, path = "/api/v1/app/session", tag = "account",
    responses((status = 204), (status = 403, body = super::ErrorBody)))]
pub async fn sign_out(State(state): State<AppStateRef>, authed: Authed) -> ApiResult<StatusCode> {
    let id = app_login(&authed)?;
    end(&state, authed.actor.user.id, id).await
}

/// Turns notifications of the calling app session on for the given events.
#[utoipa::path(put, path = "/api/v1/app/push", tag = "account", request_body = AppPushInput,
    responses((status = 204), (status = 400, body = super::ErrorBody)))]
pub async fn set_push(
    State(state): State<AppStateRef>,
    authed: Authed,
    Json(input): Json<AppPushInput>,
) -> ApiResult<StatusCode> {
    let id = app_login(&authed)?;
    let registration = registration(&state, input.provider.as_deref(), &input)?;
    let mut events = Vec::new();
    for event in input.events {
        if !EVENTS.contains(&event.as_str()) {
            return Err(ApiError::bad_request(format!(
                "unknown event {event:?}; known: {}",
                EVENTS.join(", ")
            )));
        }
        if !events.contains(&event) {
            events.push(event);
        }
    }
    let live = live_activity_token(&registration.provider, input.live_activity_token.as_deref())?;
    state
        .apps
        .store
        .set_app_push(id, Some(&registration), &events)
        .await?;
    state
        .apps
        .store
        .set_live_activity_token(id, live.as_deref())
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Whether `token` is a Live Activity token of `provider`: hex (at most 512) for APNs, a relay
/// token for the relay.
#[must_use]
pub fn live_activity_token_is_valid(provider: &str, token: &str) -> bool {
    match provider {
        "apns" => {
            !token.is_empty() && token.len() <= 512 && token.bytes().all(|b| b.is_ascii_hexdigit())
        }
        "relay" => {
            !token.is_empty() && token.len() <= 4096 && token.bytes().all(|b| b.is_ascii_graphic())
        }
        _ => false,
    }
}

/// A Live Activity push-to-start token: hex (at most 512) for APNs, a relay token for the relay.
fn live_activity_token(provider: &str, token: Option<&str>) -> ApiResult<Option<String>> {
    let Some(token) = token.map(str::trim).filter(|t| !t.is_empty()) else {
        return Ok(None);
    };
    if live_activity_token_is_valid(provider, token) {
        Ok(Some(token.to_owned()))
    } else {
        Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_live_activity_token",
            "live_activity_token must be an APNs token (hex, at most 512) or a relay token",
        ))
    }
}

/// Checks a push registration (ADR-0163 §3).
fn registration(
    state: &AppStateRef,
    provider: Option<&str>,
    input: &AppPushInput,
) -> ApiResult<PushRegistration> {
    let token = input.token.trim();
    let expo = ["ExponentPushToken[", "ExpoPushToken["]
        .iter()
        .any(|p| token.starts_with(p));
    let provider = match provider.map(str::trim) {
        Some(p) => p,
        None if expo => "expo",
        None => {
            return Err(ApiError::bad_request(
                "provider must be apns, relay or expo",
            ));
        }
    };
    let environment = match input.environment.as_deref().map(str::trim) {
        None | Some("") => None,
        Some(e @ ("sandbox" | "production")) => Some(e.to_owned()),
        Some(_) => {
            return Err(ApiError::bad_request(
                "environment must be sandbox or production",
            ));
        }
    };
    let bundle_id = input
        .bundle_id
        .as_deref()
        .map(str::trim)
        .filter(|b| !b.is_empty())
        .map(str::to_owned);
    if bundle_id.as_ref().is_some_and(|b| {
        b.len() > 200
            || !b
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'.' || c == b'-')
    }) {
        return Err(ApiError::bad_request(
            "bundle_id is not a bundle identifier",
        ));
    }
    match provider {
        "expo" => {
            if !(expo && token.ends_with(']') && token.len() <= 200) {
                return Err(ApiError::bad_request(
                    "token must be an Expo push token (ExponentPushToken[…])",
                ));
            }
        }
        "apns" => {
            let Some(apns) = state.apps.push.apns() else {
                return Err(ApiError::bad_request(
                    "this installation does not send through APNs directly; see /api/v1/app/push/config",
                ));
            };
            if token.is_empty()
                || token.len() > 200
                || !token.bytes().all(|b| b.is_ascii_hexdigit())
            {
                return Err(ApiError::bad_request(
                    "token must be an APNs device token (hex)",
                ));
            }
            if environment.is_none() {
                return Err(ApiError::bad_request(
                    "environment (sandbox or production) is required for apns",
                ));
            }
            if !bundle_id.as_deref().is_some_and(|b| apns.allows_topic(b)) {
                return Err(ApiError::bad_request(format!(
                    "bundle_id must be one of {}",
                    apns.topics().join(", ")
                )));
            }
        }
        "relay" => {
            if token.is_empty()
                || token.len() > 4096
                || !token.bytes().all(|b| b.is_ascii_graphic())
            {
                return Err(ApiError::bad_request("token must be a relay token"));
            }
        }
        _ => {
            return Err(ApiError::bad_request(
                "provider must be apns, relay or expo",
            ));
        }
    }
    Ok(PushRegistration {
        provider: provider.to_owned(),
        token: token.to_owned(),
        environment,
        bundle_id,
    })
}

/// The client of the calling app session.
async fn client_of(state: &AppStateRef, authed: &Authed) -> ApiResult<AppClient> {
    let id = app_login(authed)?;
    Ok(state
        .apps
        .store
        .app_logins(authed.actor.user.id)
        .await?
        .into_iter()
        .find(|l| l.id == id)
        .map_or(AppClient::App, |l| l.client))
}

/// What the calling app registers: the provider, the relay and its bundle id (ADR-0163 §3).
#[utoipa::path(get, path = "/api/v1/app/push/config", tag = "account",
    responses((status = 200, body = AppPushConfig), (status = 403, body = super::ErrorBody)))]
pub async fn push_config(
    State(state): State<AppStateRef>,
    authed: Authed,
) -> ApiResult<Json<AppPushConfig>> {
    use crate::config::PushProvider;
    let client = client_of(&state, &authed).await?;
    let authenticator = client == AppClient::Authenticator;
    let published = if authenticator {
        AUTHENTICATOR_BUNDLE
    } else {
        APP_BUNDLE
    };
    let (provider, relay_url, bundle_id) = match state.apps.push.provider() {
        PushProvider::Apns => {
            // An own build keeps its ids: the topic of the client's kind, else the published id.
            let topic = state.apps.push.apns().and_then(|apns| {
                apns.topics()
                    .iter()
                    .find(|t| t.ends_with(".authenticator") == authenticator)
                    .cloned()
            });
            (
                "apns",
                None,
                Some(topic.unwrap_or_else(|| published.to_owned())),
            )
        }
        PushProvider::Relay => (
            "relay",
            Some(state.apps.push.relay_url()),
            Some(published.to_owned()),
        ),
        PushProvider::Expo | PushProvider::None => ("none", None, None),
    };
    let installation = if provider == "relay" {
        state.apps.push.relay_installation().await
    } else {
        None
    };
    Ok(Json(AppPushConfig {
        provider: provider.to_owned(),
        relay_url,
        bundle_id,
        events: EVENTS.iter().map(|e| (*e).to_owned()).collect(),
        installation,
    }))
}

/// Pending notifications of the calling app session from the last ten minutes, newest first.
#[utoipa::path(get, path = "/api/v1/app/notifications", tag = "account",
    responses((status = 200, body = AppNotifications), (status = 403, body = super::ErrorBody)))]
pub async fn notifications(
    State(state): State<AppStateRef>,
    authed: Authed,
) -> ApiResult<Json<AppNotifications>> {
    let id = app_login(&authed)?;
    let since = clock::now() - crate::apps::NOTIFICATION_WINDOW;
    let notifications = state
        .apps
        .store
        .app_notifications(id, since)
        .await?
        .into_iter()
        .map(|n| AppNotificationView {
            id: n.id,
            title: n.title,
            body: n.body,
            category: n.category,
            data: n.data,
            created_at: clock::format(n.created_at),
        })
        .collect();
    Ok(Json(AppNotifications { notifications }))
}

/// Drops notifications the app has shown.
#[utoipa::path(post, path = "/api/v1/app/notifications/ack", tag = "account",
    request_body = AppNotificationsAck,
    responses((status = 204), (status = 403, body = super::ErrorBody)))]
pub async fn ack_notifications(
    State(state): State<AppStateRef>,
    authed: Authed,
    Json(input): Json<AppNotificationsAck>,
) -> ApiResult<StatusCode> {
    let id = app_login(&authed)?;
    if input.ids.len() > 1000 {
        return Err(ApiError::bad_request("at most 1000 ids"));
    }
    // Ids of nothing (or of someone else's notifications) are ignored.
    let ids: Vec<Uuid> = input
        .ids
        .iter()
        .filter_map(|i| Uuid::parse_str(i.trim()).ok())
        .collect();
    state.apps.store.ack_app_notifications(id, &ids).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Turns notifications of the calling app session off.
#[utoipa::path(delete, path = "/api/v1/app/push", tag = "account",
    responses((status = 204), (status = 403, body = super::ErrorBody)))]
pub async fn clear_push(State(state): State<AppStateRef>, authed: Authed) -> ApiResult<StatusCode> {
    let id = app_login(&authed)?;
    state.apps.store.set_app_push(id, None, &[]).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn credentials_stay_with_browser_sessions() {
        let get = Method::GET;
        for path in [
            "/api/v1/me/tokens",
            "/api/v1/me/tokens/1",
            "/api/v1/me/passkeys/start",
            "/api/v1/me/recovery-codes",
            "/api/v1/me/app-logins/authorize",
            "/api/v1/me/app-logins",
            "/api/v1/account/sessions",
            "/api/v1/auth/logout",
            "/api/v1/token",
            "/api/v1/registry/device/ABCD/approve",
            "/api/v1/tenants/t1/idp",
            "/api/v1/tenants/t1/idp/scim/tokens",
            "/api/me/export",
        ] {
            assert!(!reachable(Surface::Tenant, &get, path), "{path}");
        }
        assert!(!reachable(Surface::Tenant, &Method::DELETE, "/api/v1/me"));
        for path in [
            "/api/v1/me",
            "/api/v1/organizations",
            "/api/v1/tenants/t1/applications",
            "/api/v1/tenants/t1/live",
            "/api/v1/app/push",
            "/api/v1/app/session",
            "/api/v1/tokens-like",
        ] {
            assert!(reachable(Surface::Tenant, &get, path), "{path}");
        }
    }

    #[test]
    fn the_platform_app_reaches_only_the_updates() {
        let get = Method::GET;
        for (method, path) in [
            (&get, "/api/v1/me"),
            (&get, "/api/v1/platform/updates"),
            (&Method::POST, "/api/v1/platform/updates"),
            (&Method::PUT, "/api/v1/platform/updates/channel"),
            (&Method::DELETE, "/api/v1/app/session"),
            (&Method::PUT, "/api/v1/app/push"),
            (&get, "/api/v1/app/notifications"),
            (&get, "/api/v1/app/mfa/challenges"),
        ] {
            assert!(reachable(Surface::Platform, method, path), "{path}");
        }
        for (method, path) in [
            (&Method::DELETE, "/api/v1/me"),
            (&Method::PATCH, "/api/v1/me"),
            (&get, "/api/v1/platform/admins"),
            (&Method::POST, "/api/v1/platform/super-admin"),
            (&get, "/api/v1/platform/secrets"),
            (&get, "/api/v1/platform/idp"),
            (&get, "/api/v1/platform/updates-like"),
            (&get, "/api/v1/organizations"),
            (&get, "/api/v1/me/tokens"),
            (&get, "/api/v1/me/app-logins"),
        ] {
            assert!(
                !reachable(Surface::Platform, method, path),
                "{method} {path}"
            );
        }
    }
}

/// What a pending app session reaches: the account and its pairing.
fn pending_reachable(method: &Method, path: &str) -> bool {
    let path = path
        .strip_prefix("/api/v1")
        .or_else(|| path.strip_prefix("/api"))
        .unwrap_or(path);
    (method == Method::GET && (path == "/me" || path == "/app/pairing"))
        || (method == Method::DELETE && path == "/app/pairing")
        || (method == Method::POST && path == "/app/pairing/confirm")
}

/// Ends a pairing that was not confirmed in time, with its session.
async fn expire(state: &AppStateRef, pairing: &AppPairing) -> ApiResult<String> {
    let user = pairing.user_id;
    let entry = AuditEntry::new(
        Some(user),
        "app.pairing.expire",
        format!("app-pairing:{}", pairing.id),
    )
    .after(serde_json::json!({ "app_login": pairing.app_login }));
    Ok(state
        .apps
        .store
        .finish_pairing(pairing.id, PairingOutcome::Expired, entry)
        .await?)
}

fn pairing_view(pairing: &AppPairing, status: &str) -> AppPairingView {
    let scanned = status == "scanned";
    AppPairingView {
        id: pairing.id,
        client: pairing.client.as_str().to_owned(),
        status: status.to_owned(),
        number: if scanned { pairing.number } else { None },
        device_name: pairing.device_name.clone(),
        expires_at: clock::format(pairing.confirm_by.unwrap_or(pairing.expires_at)),
    }
}

/// Follows a pairing of the console's QR code: `scanned` with the number to pick in the app, then
/// `active`, `rejected` or `expired`.
#[utoipa::path(get, path = "/api/v1/me/app-pairings/{id}", tag = "account",
    params(("id" = Uuid, Path)),
    responses((status = 200, body = AppPairingView), (status = 404, body = super::ErrorBody)))]
pub async fn pairing_status(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<AppPairingView>> {
    if authed.app_login.is_some() || authed.actor.grant.is_some() {
        return Err(ApiError::forbidden());
    }
    let pairing = state
        .apps
        .store
        .app_pairing(id)
        .await?
        .filter(|p| p.user_id == authed.actor.user.id)
        .ok_or_else(ApiError::not_found)?;
    let now = clock::now();
    let mut status = pairing.status_at(now).to_owned();
    if status == "expired" && pairing.status == "scanned" {
        status = expire(&state, &pairing).await?;
    }
    Ok(Json(pairing_view(&pairing, &status)))
}

/// The pairing of the calling app session: the three numbers to pick from while it is pending.
#[utoipa::path(get, path = "/api/v1/app/pairing", tag = "account",
    responses((status = 200, body = AppPairingState), (status = 401, body = super::ErrorBody)))]
pub async fn pairing_state(
    State(state): State<AppStateRef>,
    authed: Authed,
) -> ApiResult<Json<AppPairingState>> {
    let id = app_login(&authed)?;
    let login = state
        .apps
        .store
        .app_logins(authed.actor.user.id)
        .await?
        .into_iter()
        .find(|l| l.id == id)
        .ok_or_else(ApiError::unauthorized)?;
    let pairing = state.apps.store.pairing_of_login(id).await?;
    let pending = login.pending;
    Ok(Json(AppPairingState {
        status: if pending { "pending" } else { "active" }.to_owned(),
        numbers: if pending {
            pairing
                .as_ref()
                .map_or_else(Vec::new, |p| p.numbers.clone())
        } else {
            Vec::new()
        },
        expires_at: if pending {
            pairing
                .as_ref()
                .and_then(|p| p.confirm_by)
                .map(clock::format)
        } else {
            None
        },
        id: pairing.as_ref().map(|p| p.id),
        client: login.client.as_str().to_owned(),
        surface: pairing.map(|p| p.surface),
        account: authed.actor.user.email.clone(),
    }))
}

/// Confirms the pairing with the number the console shows: `active` with the right one; a wrong
/// number (`rejected`) or a late answer (`expired`) ends the session. Always 200: the status is
/// in the body.
#[utoipa::path(post, path = "/api/v1/app/pairing/confirm", tag = "account",
    request_body = AppPairingConfirm,
    responses((status = 200, body = AppPairingConfirmed), (status = 404, body = super::ErrorBody)))]
pub async fn confirm_pairing(
    State(state): State<AppStateRef>,
    authed: Authed,
    Json(input): Json<AppPairingConfirm>,
) -> ApiResult<Json<AppPairingConfirmed>> {
    let id = app_login(&authed)?;
    let Some(pairing) = state.apps.store.pairing_of_login(id).await? else {
        return Err(ApiError::new(
            StatusCode::NOT_FOUND,
            "no_pairing",
            "this session was not made by a pairing code",
        ));
    };
    let user = authed.actor.user.id;
    let status = match pairing.status_at(clock::now()) {
        "scanned" => {
            let (outcome, action) = if Some(input.number) == pairing.number {
                (PairingOutcome::Active, "app.pairing.confirm")
            } else {
                (PairingOutcome::Rejected, "app.pairing.reject")
            };
            let entry = AuditEntry::new(Some(user), action, format!("app-pairing:{}", pairing.id))
                .after(serde_json::json!({
                    "app_login": id,
                    "client": pairing.client.as_str(),
                    "label": pairing.device_name,
                }));
            state
                .apps
                .store
                .finish_pairing(pairing.id, outcome, entry)
                .await?
        }
        "expired" if pairing.status == "scanned" => expire(&state, &pairing).await?,
        other => other.to_owned(),
    };
    Ok(Json(AppPairingConfirmed { status }))
}

fn device_view(login: AppLogin) -> AppDeviceView {
    AppDeviceView {
        id: login.id,
        name: login.label,
        client: login.client.as_str().to_owned(),
        status: if login.pending { "pending" } else { "active" }.to_owned(),
        paired_at: clock::format(login.paired_at.unwrap_or(login.created_at)),
        last_used_at: login.last_used_at.map(clock::format),
        push: login.push.is_some() && !login.push_events.is_empty(),
    }
}

/// One page of a person's devices (both surfaces).
pub(super) async fn device_page(
    state: &AppStateRef,
    user: Uuid,
    query: &DevicesQuery,
) -> ApiResult<AppDevices> {
    let per_page = query.per_page.unwrap_or(20).clamp(1, 100);
    let page = query.page.unwrap_or(1).max(1);
    let (devices, total) = state
        .apps
        .store
        .app_devices(user, per_page, (page - 1) * per_page)
        .await?;
    Ok(AppDevices {
        devices: devices.into_iter().map(device_view).collect(),
        page,
        per_page,
        total,
    })
}

/// The own devices (sessions of the opngw app and Authenticator, both surfaces), newest first.
#[utoipa::path(get, path = "/api/v1/me/app-devices", tag = "account", params(DevicesQuery),
    responses((status = 200, body = AppDevices)))]
pub async fn devices(
    State(state): State<AppStateRef>,
    authed: Authed,
    Query(query): Query<DevicesQuery>,
) -> ApiResult<Json<AppDevices>> {
    Ok(Json(
        device_page(&state, authed.actor.user.id, &query).await?,
    ))
}

/// Removes one of the own devices: its session and push registration end.
#[utoipa::path(delete, path = "/api/v1/me/app-devices/{id}", tag = "account",
    params(("id" = Uuid, Path)), responses((status = 204), (status = 404, body = super::ErrorBody)))]
pub async fn remove_device(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    let user = authed.actor.user.id;
    let entry = AuditEntry::new(Some(user), "app.device.remove", format!("app-login:{id}"));
    state.apps.store.delete_app_login(user, id, entry).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// A person's devices for platform administrators (read-only): `{user}` is the account's id or
/// e-mail address.
#[utoipa::path(get, path = "/api/v1/platform/users/{user}/app-devices", tag = "platform",
    params(("user" = String, Path), DevicesQuery),
    responses((status = 200, body = AppDevices), (status = 404, body = super::ErrorBody)))]
pub async fn user_devices(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(user): Path<String>,
    Query(query): Query<DevicesQuery>,
) -> ApiResult<Json<AppDevices>> {
    use crate::domain::{Permission, Scope};
    authed.require(Permission::PlatformManage, Scope::Platform)?;
    let id = user_id(&state, &user).await?;
    Ok(Json(device_page(&state, id, &query).await?))
}

/// An account by id or e-mail address.
async fn user_id(state: &AppStateRef, user: &str) -> ApiResult<Uuid> {
    match Uuid::parse_str(user.trim()) {
        Ok(id) => Ok(id),
        Err(_) => Ok(state
            .store
            .user_by_email(&user.trim().to_ascii_lowercase())
            .await?
            .ok_or_else(ApiError::not_found)?
            .id),
    }
}

/// Removes another person's device (a lost phone; break-glass for an enrolled account): its app
/// session ends. Platform administrators cannot remove their own devices here, so a stolen admin
/// session cannot drop the approval of its own sign-ins; they use their settings (or recovery
/// codes) instead.
#[utoipa::path(delete, path = "/api/v1/platform/users/{user}/app-devices/{id}", tag = "platform",
    params(("user" = String, Path), ("id" = Uuid, Path)),
    responses((status = 204), (status = 403, body = super::ErrorBody),
              (status = 404, body = super::ErrorBody)))]
pub async fn remove_user_device(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((user, id)): Path<(String, Uuid)>,
) -> ApiResult<StatusCode> {
    use crate::domain::{Permission, Scope};
    authed.require(Permission::PlatformManage, Scope::Platform)?;
    let target = user_id(&state, &user).await?;
    let admin = authed.actor.user.id;
    if target == admin {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "own_device",
            "remove your own devices in your settings, not as an administrator",
        ));
    }
    let entry = AuditEntry::new(Some(admin), "app.device.remove", format!("app-login:{id}"))
        .after(serde_json::json!({ "user": target }));
    state.apps.store.delete_app_login(target, id, entry).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Cancels a pending pairing in the app: its session ends and the console shows `rejected`. An
/// active session signs out with `DELETE /api/v1/app/session` instead (409 here).
#[utoipa::path(delete, path = "/api/v1/app/pairing", tag = "account",
    responses((status = 204), (status = 404, body = super::ErrorBody),
              (status = 409, body = super::ErrorBody)))]
pub async fn cancel_pairing(
    State(state): State<AppStateRef>,
    authed: Authed,
) -> ApiResult<StatusCode> {
    let id = app_login(&authed)?;
    let Some(pairing) = state.apps.store.pairing_of_login(id).await? else {
        return Err(ApiError::new(
            StatusCode::NOT_FOUND,
            "no_pairing",
            "this session was not made by a pairing code",
        ));
    };
    if pairing.status != "scanned" {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "pairing_active",
            "the pairing is confirmed; sign out with DELETE /api/v1/app/session",
        ));
    }
    let user = authed.actor.user.id;
    let entry = AuditEntry::new(
        Some(user),
        "app.pairing.cancel",
        format!("app-pairing:{}", pairing.id),
    )
    .after(serde_json::json!({ "app_login": id, "client": pairing.client.as_str() }));
    state
        .apps
        .store
        .finish_pairing(pairing.id, PairingOutcome::Rejected, entry)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}
