//! Who may do what in the registry: the token endpoint (distribution token spec, `GET` with
//! basic auth and the `OAuth2` `POST` with the password, refresh token and device code grants), the
//! device authorization endpoint (RFC 8628), token revocation (RFC 7009) and the access tokens
//! the proxy checks.
//!
//! Access tokens are signed by the control plane with a key that lives in memory: they last a few
//! minutes, and the docker CLI asks for a new one whenever the registry answers 401.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Mutex;

use axum::Json;
use axum::extract::{RawQuery, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use ring::hmac;
use ring::rand::SystemRandom;
use serde::{Deserialize, Serialize};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use super::Registry;
use crate::api::{ApiError, AppStateRef, tokens};
use crate::audit::AuditEntry;
use crate::auth::{Token, hash_token};
use crate::clock;
use crate::domain::{Actor, Organization, TokenScope};
use crate::store::{ManagementToken, RegistryLogin};

/// Prefix of refresh tokens (lets secret scanners recognize them).
pub const REFRESH_PREFIX: &str = "opngw_rt_";
/// A login lasts this long after its last use.
const LOGIN_DAYS: i64 = 90;
/// Lifetime of a device login request.
const DEVICE_MINUTES: i64 = 10;
/// Seconds a device waits between polls.
const DEVICE_INTERVAL: i64 = 5;
/// Pending device logins at most (the endpoint needs no authentication).
const MAX_DEVICES: usize = 1000;
/// The device code grant (RFC 8628).
const DEVICE_GRANT: &str = "urn:ietf:params:oauth:grant-type:device_code";
/// Symbols of user codes: no look-alikes (no I, O, 0, 1); 32 symbols keep `% 32` unbiased.
const USER_CODE_ALPHABET: &[u8; 32] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

/// What a token allows on one repository.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Access {
    /// Public name, `<org-slug>/<path>`.
    pub name: String,
    /// The organization behind the slug (the internal name uses its id).
    pub org: Uuid,
    /// `pull`, `push`, `delete`.
    pub actions: Vec<String>,
}

/// Contents of an access token.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct Claims {
    /// The user.
    pub sub: Uuid,
    /// The registry's public host.
    pub aud: String,
    /// Expiry (Unix seconds).
    pub exp: i64,
    /// Granted repositories.
    pub access: Vec<Access>,
}

impl Claims {
    /// The organization of `name` if the token allows `action` on it.
    pub(super) fn allows(&self, name: &str, action: &str) -> Option<Uuid> {
        self.access
            .iter()
            .find(|a| a.name == name && a.actions.iter().any(|a| a == action))
            .map(|a| a.org)
    }
}

/// Signs and checks access tokens.
pub(super) struct Tokens {
    key: hmac::Key,
}

impl Tokens {
    pub(super) fn generate() -> Result<Self, String> {
        let key = hmac::Key::generate(hmac::HMAC_SHA256, &SystemRandom::new())
            .map_err(|_| "random number generator failed".to_owned())?;
        Ok(Self { key })
    }

    fn sign(&self, claims: &Claims) -> String {
        let payload = URL_SAFE_NO_PAD.encode(serde_json::to_vec(claims).unwrap_or_default());
        let tag = hmac::sign(&self.key, payload.as_bytes());
        format!("{payload}.{}", URL_SAFE_NO_PAD.encode(tag.as_ref()))
    }

    fn verify(&self, token: &str, audience: &str) -> Option<Claims> {
        let (payload, tag) = token.split_once('.')?;
        let tag = URL_SAFE_NO_PAD.decode(tag).ok()?;
        hmac::verify(&self.key, payload.as_bytes(), &tag).ok()?;
        let claims: Claims = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).ok()?).ok()?;
        (claims.aud == audience && claims.exp > clock::now().unix_timestamp()).then_some(claims)
    }
}

impl Registry {
    /// The claims of a valid access token for this registry.
    pub(super) fn verify(&self, token: &str) -> Option<Claims> {
        self.tokens.verify(token, &self.public_host)
    }
}

// ----------------------------------------------------------------------------- device logins

/// State of a device login.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum DeviceStatus {
    /// Waiting for someone signed in to approve or deny it.
    Pending,
    /// Approved; the device collects its tokens with its next poll.
    Approved,
    /// Denied.
    Denied,
}

/// A device login as the console shows it.
#[derive(Debug, Clone)]
pub struct Device {
    /// `ABCD-EFGH`.
    pub user_code: String,
    /// The client that asks, e.g. `opngw cli`.
    pub client: String,
    /// Start.
    pub created_at: OffsetDateTime,
    /// End of the request.
    pub expires_at: OffsetDateTime,
    /// State.
    pub status: DeviceStatus,
}

#[derive(Debug)]
struct Pending {
    device: Device,
    /// Who approved it.
    user: Option<Uuid>,
    /// Seconds between polls.
    interval: i64,
    last_poll: Option<OffsetDateTime>,
}

/// Pending device logins by the hash of their device code.
#[derive(Debug, Default)]
pub(super) struct Devices {
    pending: Mutex<HashMap<Vec<u8>, Pending>>,
}

/// What a poll of a device finds.
enum Poll {
    Pending,
    SlowDown,
    Denied,
    Expired,
    Approved { user: Uuid, client: String },
}

/// Removes the separators of a user code a person typed and capitalizes it.
fn normalize_user_code(code: &str) -> String {
    code.chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|c| c.to_ascii_uppercase())
        .collect()
}

fn user_code() -> String {
    let bytes = Token::generate().hash;
    let chars: String = bytes[..8]
        .iter()
        .map(|b| char::from(USER_CODE_ALPHABET[usize::from(*b) % 32]))
        .collect();
    format!("{}-{}", &chars[..4], &chars[4..])
}

impl Devices {
    fn start(&self, client: String) -> Option<(String, Device)> {
        let mut pending = self
            .pending
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let now = clock::now();
        pending.retain(|_, p| p.device.expires_at > now);
        if pending.len() >= MAX_DEVICES {
            return None;
        }
        let code = Token::generate();
        let device = Device {
            user_code: user_code(),
            client,
            created_at: now,
            expires_at: now + Duration::minutes(DEVICE_MINUTES),
            status: DeviceStatus::Pending,
        };
        pending.insert(
            code.hash,
            Pending {
                device: device.clone(),
                user: None,
                interval: DEVICE_INTERVAL,
                last_poll: None,
            },
        );
        Some((code.secret, device))
    }

    fn find(&self, user_code: &str) -> Option<Device> {
        let wanted = normalize_user_code(user_code);
        let pending = self
            .pending
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let now = clock::now();
        pending
            .values()
            .find(|p| {
                normalize_user_code(&p.device.user_code) == wanted && p.device.expires_at > now
            })
            .map(|p| p.device.clone())
    }

    fn decide(&self, user_code: &str, user: Uuid, approve: bool) -> bool {
        let wanted = normalize_user_code(user_code);
        let mut pending = self
            .pending
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let now = clock::now();
        let Some(p) = pending.values_mut().find(|p| {
            normalize_user_code(&p.device.user_code) == wanted
                && p.device.expires_at > now
                && p.device.status == DeviceStatus::Pending
        }) else {
            return false;
        };
        if approve {
            p.device.status = DeviceStatus::Approved;
            p.user = Some(user);
        } else {
            p.device.status = DeviceStatus::Denied;
        }
        true
    }

    fn poll(&self, device_code: &str) -> Poll {
        let hash = hash_token(device_code);
        let mut pending = self
            .pending
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let now = clock::now();
        let Some(p) = pending.get_mut(&hash) else {
            return Poll::Expired;
        };
        if p.device.expires_at <= now {
            pending.remove(&hash);
            return Poll::Expired;
        }
        match (p.device.status, p.user) {
            (DeviceStatus::Approved, Some(user)) => {
                let client = p.device.client.clone();
                pending.remove(&hash);
                Poll::Approved { user, client }
            }
            (DeviceStatus::Denied, _) => {
                pending.remove(&hash);
                Poll::Denied
            }
            _ => {
                let early = p
                    .last_poll
                    .is_some_and(|at| now - at < Duration::seconds(p.interval));
                p.last_poll = Some(now);
                if early {
                    p.interval += 5;
                    Poll::SlowDown
                } else {
                    Poll::Pending
                }
            }
        }
    }
}

impl Registry {
    /// A pending, unexpired device login by its user code (separators and case do not matter).
    #[must_use]
    pub fn device(&self, user_code: &str) -> Option<Device> {
        self.devices.find(user_code)
    }

    /// Approves (for `user`) or denies a pending device login; `false` if there is none.
    #[must_use]
    pub fn decide_device(&self, user_code: &str, user: Uuid, approve: bool) -> bool {
        self.devices.decide(user_code, user, approve)
    }
}

// ----------------------------------------------------------------------------- identities

/// How a request authenticated.
enum Via {
    Token(ManagementToken),
    Login,
}

/// The user behind a password or refresh token, with the limits of a management token.
struct Identity {
    actor: Actor,
    via: Via,
}

/// Whether a management token holds `registry:pull` or `registry:push`.
fn registry_token(token: &ManagementToken) -> bool {
    token
        .scopes
        .iter()
        .any(|s| matches!(s, TokenScope::RegistryPull | TokenScope::RegistryPush))
}

/// Resolves a management token or a refresh token; `None` for anything else, expired or revoked.
async fn identify(state: &AppStateRef, secret: &str) -> Result<Option<Identity>, ApiError> {
    if secret.starts_with(REFRESH_PREFIX) {
        let Some(login) = state
            .registry_store
            .registry_login(&hash_token(secret))
            .await?
        else {
            return Ok(None);
        };
        let now = clock::now();
        if login.expires_at <= now {
            return Ok(None);
        }
        let actor = match login.management_token_id {
            Some(id) => {
                let token = state
                    .store
                    .management_tokens(login.user_id)
                    .await?
                    .into_iter()
                    .find(|t| t.id == id && t.expires_at > now && registry_token(t));
                match token {
                    Some(token) => tokens::token_actor(state, &token).await?,
                    None => None,
                }
            }
            None => state.store.user_with_memberships(login.user_id).await?.map(
                |(user, orgs, tenants)| Actor {
                    platform: false,
                    user,
                    orgs,
                    tenants,
                    grant: None,
                },
            ),
        };
        let Some(actor) = actor else {
            return Ok(None);
        };
        if login
            .last_used_at
            .is_none_or(|at| now - at > Duration::minutes(1))
        {
            state
                .registry_store
                .touch_registry_login(login.id, now, now + Duration::days(LOGIN_DAYS))
                .await?;
        }
        return Ok(Some(Identity {
            actor,
            via: Via::Login,
        }));
    }
    // A token without a registry scope cannot sign in, rather than log in to nothing.
    let Some(token) = tokens::valid_token(state, secret)
        .await?
        .filter(registry_token)
    else {
        return Ok(None);
    };
    Ok(tokens::token_actor(state, &token)
        .await?
        .map(|actor| Identity {
            actor,
            via: Via::Token(token),
        }))
}

/// The requested repositories (`repository:<name>:<actions>`) the actor may use, with the
/// actions it holds. Other organizations, unknown slugs and invalid names are left out alike.
async fn grant(
    state: &AppStateRef,
    actor: &Actor,
    scopes: &[String],
) -> Result<Vec<Access>, ApiError> {
    let mut wanted: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for scope in scopes.iter().flat_map(|s| s.split_whitespace()) {
        let Some(rest) = scope.strip_prefix("repository:") else {
            continue;
        };
        let Some((name, actions)) = rest.rsplit_once(':') else {
            continue;
        };
        wanted.entry(name).or_default().extend(actions.split(','));
    }
    let mut orgs: HashMap<&str, Option<Organization>> = HashMap::new();
    let mut access = Vec::new();
    for (name, actions) in wanted {
        let Some(public) = super::split_public(name) else {
            continue;
        };
        if !orgs.contains_key(public.slug) {
            let org = state
                .registry_store
                .organization_by_slug(public.slug)
                .await?;
            orgs.insert(public.slug, org);
        }
        let Some(Some(org)) = orgs.get(public.slug) else {
            continue;
        };
        let rights = actor.registry_rights(org.id);
        let all = actions.contains("*");
        let granted: Vec<String> = [
            ("pull", rights.pull),
            ("push", rights.push),
            ("delete", rights.delete),
        ]
        .into_iter()
        .filter(|(action, held)| *held && (all || actions.contains(action)))
        .map(|(action, _)| action.to_owned())
        .collect();
        if !granted.is_empty() {
            access.push(Access {
                name: name.to_owned(),
                org: org.id,
                actions: granted,
            });
        }
    }
    Ok(access)
}

// ----------------------------------------------------------------------------- endpoints

#[derive(Debug, Serialize)]
struct TokenAnswer {
    /// The access token (distribution token spec).
    token: String,
    /// The same (`OAuth2`).
    access_token: String,
    token_type: &'static str,
    expires_in: i64,
    issued_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    refresh_token: Option<String>,
}

fn no_store(mut response: Response) -> Response {
    let headers = response.headers_mut();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    response
}

/// An `OAuth2` error (RFC 6749 §5.2, RFC 8628 §3.5).
fn oauth_error(status: StatusCode, error: &'static str, description: &str) -> Response {
    no_store(
        (
            status,
            Json(serde_json::json!({ "error": error, "error_description": description })),
        )
            .into_response(),
    )
}

/// 401 of the `GET` token endpoint: the docker CLI shows the message.
fn unauthorized(registry: &Registry) -> Response {
    let mut response = (
        StatusCode::UNAUTHORIZED,
        Json(serde_json::json!({ "errors": [{ "code": "UNAUTHORIZED",
            "message": "sign in with a management token or an opngw registry login" }] })),
    )
        .into_response();
    if let Ok(value) = HeaderValue::from_str(&format!("Basic realm=\"{}\"", registry.public_host)) {
        response
            .headers_mut()
            .insert(header::WWW_AUTHENTICATE, value);
    }
    response
}

fn registry(state: &AppStateRef) -> Result<&Registry, ApiError> {
    state.registry.as_deref().ok_or_else(ApiError::not_found)
}

/// Parameters of a query string or form body (a key may repeat).
fn params(text: &[u8]) -> Vec<(String, String)> {
    url::form_urlencoded::parse(text).into_owned().collect()
}

fn param<'a>(params: &'a [(String, String)], key: &str) -> Option<&'a str> {
    params
        .iter()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.as_str())
        .filter(|v| !v.is_empty())
}

fn scopes(params: &[(String, String)]) -> Vec<String> {
    params
        .iter()
        .filter(|(k, _)| k == "scope")
        .map(|(_, v)| v.clone())
        .collect()
}

/// A client label: printable, at most 100 characters.
fn label(client: Option<&str>, fallback: &str) -> String {
    let label: String = client
        .unwrap_or(fallback)
        .chars()
        .filter(|c| !c.is_control())
        .take(100)
        .collect();
    if label.trim().is_empty() {
        fallback.to_owned()
    } else {
        label.trim().to_owned()
    }
}

/// Stores a new login of the actor (limited like `token`, if given) and returns its secret.
async fn login(
    state: &AppStateRef,
    actor: &Actor,
    token: Option<&ManagementToken>,
    client: String,
    via: &'static str,
) -> Result<String, ApiError> {
    let secret = format!("{REFRESH_PREFIX}{}", Token::generate().secret);
    let now = clock::now();
    let login = RegistryLogin {
        id: Uuid::now_v7(),
        token_hash: hash_token(&secret),
        user_id: actor.user.id,
        management_token_id: token.map(|t| t.id),
        label: client,
        created_at: now,
        last_used_at: None,
        expires_at: now + Duration::days(LOGIN_DAYS),
    };
    let mut entry = AuditEntry::new(
        Some(actor.user.id),
        "registry.login",
        format!("registry-login:{}", login.id),
    )
    .after(serde_json::json!({ "label": login.label, "via": via,
        "management_token": login.management_token_id }));
    if let Some(grant) = &actor.grant {
        entry = entry.org(grant.org).tenant(grant.tenant);
    }
    state
        .registry_store
        .create_registry_login(&login, entry)
        .await?;
    Ok(secret)
}

/// Issues an access token for the granted scopes.
async fn issue(
    state: &AppStateRef,
    registry: &Registry,
    actor: &Actor,
    scopes: &[String],
    refresh_token: Option<String>,
) -> Response {
    let access = match grant(state, actor, scopes).await {
        Ok(access) => access,
        Err(e) => return e.into_response(),
    };
    let now = clock::now();
    let claims = Claims {
        sub: actor.user.id,
        aud: registry.public_host.clone(),
        exp: (now + registry.token_lifetime).unix_timestamp(),
        access,
    };
    let token = registry.tokens.sign(&claims);
    no_store(
        Json(TokenAnswer {
            access_token: token.clone(),
            token,
            token_type: "Bearer",
            expires_in: registry.token_lifetime.whole_seconds(),
            issued_at: clock::format(now),
            refresh_token,
        })
        .into_response(),
    )
}

/// The password of a basic `Authorization` header.
fn basic_password(headers: &HeaderMap) -> Option<String> {
    let value = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let encoded = value
        .strip_prefix("Basic ")
        .or_else(|| value.strip_prefix("basic "))?;
    let decoded = String::from_utf8(STANDARD.decode(encoded.trim()).ok()?).ok()?;
    decoded
        .split_once(':')
        .map(|(_, password)| password.to_owned())
}

/// `GET /token?service=…&scope=…` with basic auth: the password is a management token
/// (`opngw_pat_…`) or a refresh token (`opngw_rt_…`); the user name is not checked.
/// `offline_token=true` with a management token also returns a refresh token.
pub(super) async fn token_get(
    State(state): State<AppStateRef>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
) -> Response {
    let registry = match registry(&state) {
        Ok(registry) => registry,
        Err(e) => return e.into_response(),
    };
    let params = params(query.unwrap_or_default().as_bytes());
    let Some(password) = basic_password(&headers) else {
        return unauthorized(registry);
    };
    let identity = match identify(&state, &password).await {
        Ok(Some(identity)) => identity,
        Ok(None) => return unauthorized(registry),
        Err(e) => return e.into_response(),
    };
    let refresh = match (&identity.via, param(&params, "offline_token")) {
        (Via::Token(token), Some("true")) => {
            let client = label(param(&params, "client_id"), "docker");
            match login(&state, &identity.actor, Some(token), client, "password").await {
                Ok(secret) => Some(secret),
                Err(e) => return e.into_response(),
            }
        }
        _ => None,
    };
    issue(&state, registry, &identity.actor, &scopes(&params), refresh).await
}

/// `POST /token` (form, `OAuth2`): `grant_type=password` (password = management token;
/// `access_type=offline` adds a refresh token), `refresh_token`, or the device code grant.
pub(super) async fn token_post(State(state): State<AppStateRef>, body: bytes::Bytes) -> Response {
    let registry = match registry(&state) {
        Ok(registry) => registry,
        Err(e) => return e.into_response(),
    };
    let params = params(&body);
    let scopes = scopes(&params);
    let client = param(&params, "client_id");
    match param(&params, "grant_type") {
        Some("password") => {
            let Some(password) = param(&params, "password") else {
                return oauth_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    "password is missing",
                );
            };
            let identity = match identify(&state, password).await {
                Ok(Some(identity)) => identity,
                Ok(None) => return invalid_credentials(),
                Err(e) => return e.into_response(),
            };
            let refresh = match (&identity.via, param(&params, "access_type")) {
                (Via::Token(token), Some("offline")) => {
                    match login(
                        &state,
                        &identity.actor,
                        Some(token),
                        label(client, "docker"),
                        "password",
                    )
                    .await
                    {
                        Ok(secret) => Some(secret),
                        Err(e) => return e.into_response(),
                    }
                }
                // A refresh token used as password stays the login.
                (Via::Login, Some("offline")) => Some(password.to_owned()),
                _ => None,
            };
            issue(&state, registry, &identity.actor, &scopes, refresh).await
        }
        Some("refresh_token") => {
            let Some(refresh) =
                param(&params, "refresh_token").filter(|t| t.starts_with(REFRESH_PREFIX))
            else {
                return invalid_credentials();
            };
            match identify(&state, refresh).await {
                Ok(Some(identity)) => issue(&state, registry, &identity.actor, &scopes, None).await,
                Ok(None) => invalid_credentials(),
                Err(e) => e.into_response(),
            }
        }
        Some(DEVICE_GRANT) => {
            let Some(code) = param(&params, "device_code") else {
                return oauth_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    "device_code is missing",
                );
            };
            device_token(&state, registry, code, &scopes).await
        }
        _ => oauth_error(
            StatusCode::BAD_REQUEST,
            "unsupported_grant_type",
            "use password, refresh_token or the device code grant",
        ),
    }
}

fn invalid_credentials() -> Response {
    oauth_error(
        StatusCode::BAD_REQUEST,
        "invalid_grant",
        "the token is unknown, expired or revoked",
    )
}

async fn device_token(
    state: &AppStateRef,
    registry: &Registry,
    code: &str,
    scopes: &[String],
) -> Response {
    let (user, client) = match registry.devices.poll(code) {
        Poll::Approved { user, client } => (user, client),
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
        Ok(None) => return invalid_credentials(),
        Err(e) => return ApiError::from(e).into_response(),
    };
    let refresh = match login(state, &actor, None, client, "device").await {
        Ok(secret) => secret,
        Err(e) => return e.into_response(),
    };
    issue(state, registry, &actor, scopes, Some(refresh)).await
}

#[derive(Debug, Serialize)]
struct DeviceAuthorization {
    device_code: String,
    user_code: String,
    verification_uri: String,
    verification_uri_complete: String,
    expires_in: i64,
    interval: i64,
}

/// `POST /device` (RFC 8628): starts a login a signed-in person approves in the console.
pub(super) async fn device(State(state): State<AppStateRef>, body: bytes::Bytes) -> Response {
    let registry = match registry(&state) {
        Ok(registry) => registry,
        Err(e) => return e.into_response(),
    };
    let params = params(&body);
    let client = label(param(&params, "client_id"), "device");
    let Some((device_code, device)) = registry.devices.start(client) else {
        return oauth_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "temporarily_unavailable",
            "too many pending logins; try again later",
        );
    };
    let verification_uri = format!("{}/registry/device", state.tenant_origin);
    no_store(
        Json(DeviceAuthorization {
            device_code,
            verification_uri_complete: format!("{verification_uri}?code={}", device.user_code),
            user_code: device.user_code,
            verification_uri,
            expires_in: DEVICE_MINUTES * 60,
            interval: DEVICE_INTERVAL,
        })
        .into_response(),
    )
}

/// `POST /revoke` (RFC 7009, form `token=opngw_rt_…`): ends a login. Always 200.
pub(super) async fn revoke(State(state): State<AppStateRef>, body: bytes::Bytes) -> Response {
    let params = params(&body);
    if let Some(token) = param(&params, "token").filter(|t| t.starts_with(REFRESH_PREFIX))
        && let Ok(Some(login)) = state
            .registry_store
            .registry_login(&hash_token(token))
            .await
    {
        let entry = AuditEntry::new(
            Some(login.user_id),
            "registry.logout",
            format!("registry-login:{}", login.id),
        );
        if let Err(e) = state
            .registry_store
            .delete_registry_login(login.user_id, login.id, entry)
            .await
        {
            tracing::warn!(error = %e, "registry logout failed");
        }
    }
    no_store(StatusCode::OK.into_response())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn access_tokens_are_signed_bound_and_expire() {
        let tokens = Tokens::generate().unwrap();
        let org = Uuid::now_v7();
        let claims = |exp: i64| Claims {
            sub: Uuid::now_v7(),
            aud: "registry.example.com".into(),
            exp,
            access: vec![Access {
                name: "acme/api".into(),
                org,
                actions: vec!["pull".into()],
            }],
        };
        let later = clock::now().unix_timestamp() + 60;
        let token = tokens.sign(&claims(later));
        let verified = tokens.verify(&token, "registry.example.com").unwrap();
        assert_eq!(verified.allows("acme/api", "pull"), Some(org));
        assert_eq!(verified.allows("acme/api", "push"), None);
        assert_eq!(verified.allows("acme/other", "pull"), None);
        assert!(tokens.verify(&token, "other.example.com").is_none());
        assert!(
            Tokens::generate()
                .unwrap()
                .verify(&token, "registry.example.com")
                .is_none()
        );
        let expired = tokens.sign(&claims(later - 120));
        assert!(tokens.verify(&expired, "registry.example.com").is_none());
        // A changed payload breaks the signature.
        let (_, tag) = token.split_once('.').unwrap();
        let mut forged = claims(later);
        forged.access[0].actions.push("push".into());
        let payload = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&forged).unwrap());
        assert!(
            tokens
                .verify(&format!("{payload}.{tag}"), "registry.example.com")
                .is_none()
        );
    }

    #[test]
    fn device_logins_wait_for_a_decision() {
        let devices = Devices::default();
        let (code, device) = devices.start("opngw cli".into()).unwrap();
        assert_eq!(device.user_code.len(), 9);
        assert!(matches!(devices.poll(&code), Poll::Pending));
        assert!(matches!(devices.poll(&code), Poll::SlowDown));
        let typed = device.user_code.to_lowercase().replace('-', " ");
        assert_eq!(devices.find(&typed).unwrap().client, "opngw cli");
        let user = Uuid::now_v7();
        assert!(devices.decide(&typed, user, true));
        assert!(!devices.decide(&typed, user, false), "decided once");
        assert!(matches!(devices.poll(&code), Poll::Approved { user: u, .. } if u == user));
        assert!(
            matches!(devices.poll(&code), Poll::Expired),
            "collected once"
        );
        assert!(matches!(devices.poll("unknown"), Poll::Expired));

        let (code, device) = devices.start("docker".into()).unwrap();
        assert!(devices.decide(&device.user_code, user, false));
        assert!(matches!(devices.poll(&code), Poll::Denied));
    }
}
