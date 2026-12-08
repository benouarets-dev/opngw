//! Browser login of the command line tool (ADR-0089): `opngw login` starts a device authorization
//! (RFC 8628) at `POST /api/v1/cli/device`, a person signed in to the tenant console approves it at
//! `/device`, and the tool collects a login token (`opngw_rt_…`) at `POST /api/v1/cli/token`. The
//! token is sent as `Authorization: Bearer` and acts as the person on the tenant surface, like an
//! app session (ADR-0078): everything but the account's credentials and the approval of other
//! sign-ins. The same approval page serves the registry's device logins (ADR-0077).
//!
//! `GET /api/v1/cli/install` serves the tool's install script with this console filled in; the
//! console answers it at `/cli/install` (`curl -fsSL https://<console>/cli/install | sh`).

use axum::Json;
use axum::Router;
use axum::extract::{Path, State};
use axum::http::{HeaderValue, Method, StatusCode, header};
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
    /// Host name the device reported.
    pub host: Option<String>,
    /// Address the device asked from.
    pub ip: Option<String>,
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
        .route("/cli/install", get(install))
}

/// The device flow on the platform surface (`opngw login --platform`).
pub(super) fn platform_public_routes() -> Router<AppStateRef> {
    Router::new()
        .route("/cli/device", post(start))
        .route("/cli/token", post(token))
        .route("/cli/revoke", post(revoke))
}

/// `install.sh` of benouarets-dev/opngw-cli, vendored: keep it identical (a test compares both
/// when the checkout sits next to this one).
const INSTALL_SCRIPT: &str = include_str!("../../assets/cli-install.sh");
/// The line of the script that names the console to remember; replaced with this console.
const SERVER_LINE: &str = "\nDEFAULT_SERVER=''\n";

/// A POSIX shell single-quoted word: `'` becomes `'\''`, everything else stays literal.
fn shell_quote(text: &str) -> String {
    format!("'{}'", text.replace('\'', r"'\''"))
}

/// The install script with `server` as its default console.
fn install_script(server: &str) -> String {
    INSTALL_SCRIPT.replacen(
        SERVER_LINE,
        &format!("\nDEFAULT_SERVER={}\n", shell_quote(server)),
        1,
    )
}

/// The install script of the command line tool with this console as its default server:
/// `curl -fsSL https://<console>/cli/install | sh` installs `opngw` and remembers the console, so
/// `opngw login` needs no `--server`. No credential.
#[utoipa::path(get, path = "/api/v1/cli/install", tag = "account",
    responses((status = 200, description = "POSIX sh installer", content_type = "text/x-shellscript")))]
pub async fn install(State(state): State<AppStateRef>) -> Response {
    if state.surface != Surface::Tenant {
        return ApiError::not_found().into_response();
    }
    let mut response = install_script(&state.tenant_origin).into_response();
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/x-shellscript; charset=utf-8"),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    response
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
    // The person's own login may also make pairing codes for the apps (ADR-0163 addendum).
    if !super::apps::reachable(Surface::Tenant, method, path)
        && !super::apps::cli_pairing(method, path)
    {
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
        via: super::Via::Cli,
    })
}

/// Starts a login of the command line tool (form `client_id`, RFC 8628 §3.1): returns the
/// `device_code` to poll with, the `user_code` and the console page to approve it at.
#[utoipa::path(post, path = "/api/v1/cli/device", tag = "account",
    responses((status = 200, description = "device authorization (RFC 8628 §3.2)"),
        (status = 503, description = "too many pending logins")))]
pub async fn start(
    State(state): State<AppStateRef>,
    headers: axum::http::HeaderMap,
    body: bytes::Bytes,
) -> Response {
    let ip = client_ip(&headers);
    if !state.apps.devices.admit_start(&ip) {
        return too_many();
    }
    match state.surface {
        Surface::Tenant => start_device(&state, &body, LoginAccess::Account, CLIENT, Some(ip)),
        Surface::Platform => start_device(&state, &body, LoginAccess::Platform, CLIENT, Some(ip)),
    }
}

/// The address a request came from, as the proxy in front reports it (`unknown` without one).
pub(super) fn client_ip(headers: &axum::http::HeaderMap) -> String {
    crate::mfa::ClientInfo::from_headers(headers)
        .ip
        .unwrap_or_else(|| "unknown".to_owned())
}

/// 429 of the device flow (RFC 6749 error body).
pub(super) fn too_many() -> Response {
    oauth_error(
        StatusCode::TOO_MANY_REQUESTS,
        "slow_down",
        "too many requests from this address; try again later",
    )
}

/// Collects the login token once the device login is approved (form
/// `grant_type=urn:ietf:params:oauth:grant-type:device_code`, `device_code`). Errors follow
/// RFC 8628 §3.5: `authorization_pending`, `slow_down`, `access_denied`, `expired_token`.
#[utoipa::path(post, path = "/api/v1/cli/token", tag = "account",
    responses((status = 200, body = CliTokenAnswer),
        (status = 400, description = "RFC 6749 §5.2 error")))]
pub async fn token(
    State(state): State<AppStateRef>,
    headers: axum::http::HeaderMap,
    body: bytes::Bytes,
) -> Response {
    if !state.apps.devices.admit_poll(&client_ip(&headers)) {
        return too_many();
    }
    let platform = state.surface == Surface::Platform;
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
    let (user, client, access, host, ip) = match state.apps.devices.poll(code, platform) {
        Poll::Approved {
            user,
            client,
            access,
            host,
            ip,
        } => (user, client, access, host, ip),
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
    if platform {
        return super::platform_login::issue(&state, user, client, host, ip).await;
    }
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
    match param(&params, "token") {
        Some(token) if state.surface == Surface::Tenant && token.starts_with(PREFIX) => {
            cli_login::revoke(&state, token).await;
        }
        Some(token)
            if state.surface == Surface::Platform
                && token.starts_with(cli_login::PLATFORM_PREFIX) =>
        {
            super::platform_login::revoke(&state, token).await;
        }
        _ => {}
    }
    no_store(StatusCode::OK.into_response())
}

/// A pending device login by its user code, with the client and what it will reach.
#[utoipa::path(get, path = "/api/v1/device/{code}", tag = "account",
    params(("code" = String, Path, description = "User code, e.g. ABCD-EFGH")),
    responses((status = 200, body = DeviceView), (status = 404, body = super::ErrorBody)))]
pub async fn device(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(code): Path<String>,
) -> ApiResult<Json<DeviceView>> {
    let platform = state.surface == Surface::Platform;
    if platform {
        super::platform_login::approver(&authed)?;
    }
    let device = state
        .apps
        .devices
        .find(&code)
        .filter(|d| (d.access == LoginAccess::Platform) == platform)
        .ok_or_else(ApiError::not_found)?;
    Ok(Json(DeviceView {
        user_code: device.user_code,
        client: device.client,
        access: device.access,
        host: device.host,
        ip: device.ip,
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
        .decide(code, authed.actor.user.id, approve, false)
    {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(ApiError::not_found())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_install_script_names_the_console_quoted() {
        assert_eq!(INSTALL_SCRIPT.matches(SERVER_LINE).count(), 1);
        let script = install_script("https://console.example.com");
        assert!(script.contains("\nDEFAULT_SERVER='https://console.example.com'\n"));
        assert!(!script.contains(SERVER_LINE));
        // Whatever the origin holds, sh reads it back as one literal word and runs nothing.
        for odd in [
            "https://x'$(touch /tmp/p)`id`\\",
            "https://a.example';echo pwned;'",
            "https://a.example\nrm -rf ~\n'",
            "it's \"quoted\" ${HOME} $$ !",
        ] {
            let quoted = shell_quote(odd);
            let out = std::process::Command::new("sh")
                .args(["-c", &format!("v={quoted}; printf '%s' \"$v\"")])
                .output()
                .unwrap();
            assert!(out.status.success());
            assert_eq!(String::from_utf8(out.stdout).unwrap(), odd);
            let script = install_script(odd);
            assert!(script.contains(&format!("\nDEFAULT_SERVER={quoted}\n")));
        }
        assert_eq!(shell_quote("a'b"), r"'a'\''b'");
        assert_eq!(shell_quote(""), "''");
    }

    /// The vendored script equals `install.sh` of an opngw-cli checkout next to this repository
    /// (or `OPNGW_CLI_DIR`); without one there is nothing to compare.
    #[test]
    fn the_install_script_matches_opngw_cli() {
        let dir = std::env::var_os("OPNGW_CLI_DIR").map_or_else(
            || std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../opngw-cli"),
            std::path::PathBuf::from,
        );
        let Ok(upstream) = std::fs::read_to_string(dir.join("install.sh")) else {
            eprintln!("skipped: no opngw-cli checkout at {}", dir.display());
            return;
        };
        assert!(
            upstream == INSTALL_SCRIPT,
            "crates/opngw-control/assets/cli-install.sh differs from {}: copy it over",
            dir.join("install.sh").display()
        );
    }
}
