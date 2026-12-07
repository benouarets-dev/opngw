//! Sign-in of the mobile app (ADR-0078): the console approves a sign-in for a signed-in person and
//! hands the app a one-time code, which the app redeems with its PKCE verifier for an app session
//! (`opngw_app_…`, a bearer token). App sessions act as their owner on the surface whose console
//! approved them (ADR-0017): on the tenant surface with everything but the account's credentials,
//! which stay with browser sessions; on the platform surface only for the platform's updates.

use axum::Json;
use axum::Router;
use axum::extract::{Path, State};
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
use crate::store::{AppClient, AppLogin, PairingTake, PushRegistration};

/// Prefix of app session tokens (lets secret scanners recognize them).
pub(crate) const PREFIX: &str = "opngw_app_";
/// An app session ends this long after its last use.
const IDLE: Duration = Duration::days(90);
/// How long a pairing code behind the console's QR code may be redeemed (ADR-0163 §2).
const PAIRING_TTL: Duration = Duration::minutes(5);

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
        .route("/me/app-logins", get(list))
        .route("/me/app-logins/{id}", delete(revoke))
        .route("/app/session", delete(sign_out))
        .route("/app/push", put(set_push).delete(clear_push))
        .route("/app/push/config", get(push_config))
        .route("/app/notifications", get(notifications))
        .route("/app/notifications/ack", post(ack_notifications))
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
const SESSION_ONLY: [&str; 12] = [
    "/me/tokens",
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
        super::Via::Session if authed.actor.grant.is_none() => "console",
        super::Via::Cli if authed.actor.grant.is_none() => "cli",
        _ => return Err(ApiError::forbidden()),
    };
    let client = AppClient::parse(input.client.trim())
        .ok_or_else(|| ApiError::bad_request("client must be app or authenticator"))?;
    let code = Token::generate();
    let expires_at = clock::now() + PAIRING_TTL;
    let user = authed.actor.user.id;
    let entry = AuditEntry::new(Some(user), "app.pairing", format!("user:{user}"))
        .after(serde_json::json!({ "client": client.as_str(), "surface": surface }));
    state
        .apps
        .store
        .create_pairing(&code.hash, user, client, expires_at, entry)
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
    let user = match state
        .apps
        .store
        .take_pairing(&hash_token(input.code.trim()), client)
        .await?
    {
        PairingTake::Unknown => return Err(unknown()),
        PairingTake::OtherClient => {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                "client_mismatch",
                "this code is for the other app",
            ));
        }
        PairingTake::User(user) => user,
    };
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
        user_id: user,
        surface: Surface::Tenant,
        label: name,
        created_at: now,
        last_used_at: None,
        expires_at: now + IDLE,
        push: None,
        push_events: Vec::new(),
        client,
    };
    let entry = AuditEntry::new(Some(user), "app.login", format!("app-login:{}", login.id)).after(
        serde_json::json!({ "label": login.label, "client": client.as_str(), "paired": true }),
    );
    state.apps.store.create_app_login(&login, entry).await?;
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
    state
        .apps
        .store
        .set_app_push(id, Some(&registration), &events)
        .await?;
    Ok(StatusCode::NO_CONTENT)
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
    Ok(Json(AppPushConfig {
        provider: provider.to_owned(),
        relay_url,
        bundle_id,
        events: EVENTS.iter().map(|e| (*e).to_owned()).collect(),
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
