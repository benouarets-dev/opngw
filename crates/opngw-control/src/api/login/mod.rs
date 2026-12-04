//! API of the sign-in pages (ADR-0048): the OpenID provider of every realm and what the sign-in
//! application needs. It listens on its own address; the sign-in application (a server) is its only
//! client and passes the host people used, which selects the realm.

mod account;
mod federation;
pub(super) mod mailed;
pub(super) mod oauth;
pub(super) mod org;
mod signin;
mod sso;
mod totp;

use axum::Router;
use axum::extract::DefaultBodyLimit;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::Response;
use axum::routing::{delete, get, post, put};
use std::collections::HashMap;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};
use time::OffsetDateTime;
use uuid::Uuid;
use webauthn_rs::prelude::{DiscoverableAuthentication, PasskeyRegistration};
use webauthn_rs::{Webauthn, WebauthnBuilder};

use super::{ApiError, ApiResult, AppState, AppStateRef};
use crate::auth;
use crate::clock;
use crate::realm::{Realm, RealmUser};
use crate::store::RealmSession;

/// How long a started sign-in stays valid.
const REQUEST_LIFETIME: time::Duration = time::Duration::minutes(30);
/// Session without "stay signed in".
const SESSION_HOURS: i64 = 12;
/// Session with "stay signed in".
const REMEMBER_DAYS: i64 = 30;
const CEREMONY_TTL: Duration = Duration::from_mins(5);
const MAX_CEREMONIES: usize = 10_000;

/// Routes of the sign-in API.
pub fn router(state: AppStateRef) -> Router {
    Router::new()
        .route("/.well-known/openid-configuration", get(oauth::discovery))
        .route(
            "/.well-known/oauth-authorization-server",
            get(oauth::discovery),
        )
        .route("/oauth2/jwks", get(oauth::jwks))
        .route("/oauth2/authorize", get(oauth::authorize))
        .route(
            "/oauth2/token",
            post(oauth::token).options(oauth::preflight),
        )
        .route(
            "/oauth2/userinfo",
            get(oauth::userinfo)
                .post(oauth::userinfo)
                .options(oauth::preflight),
        )
        .route(
            "/oauth2/revoke",
            post(oauth::revoke).options(oauth::preflight),
        )
        .route("/oauth2/logout", get(oauth::logout))
        .route("/login/v1/context", get(signin::context))
        .route("/login/v1/password", post(signin::password))
        .route("/login/v1/federation/start", post(federation::start))
        .route("/login/v1/federation/callback", get(federation::callback))
        .route("/login/v1/passkey/start", post(signin::passkey_start))
        .route("/login/v1/passkey/finish", post(signin::passkey_finish))
        .route("/login/v1/recovery", post(signin::recovery))
        .route("/login/v1/continue", post(signin::resume))
        .route("/login/v1/invitation", get(signin::invitation))
        .route(
            "/login/v1/invitation/password",
            post(signin::invitation_password),
        )
        .route(
            "/login/v1/invitation/passkey/start",
            post(signin::invitation_passkey_start),
        )
        .route(
            "/login/v1/invitation/passkey/finish",
            post(signin::invitation_passkey_finish),
        )
        .route("/login/v1/totp", post(totp::second_step))
        .route("/login/v1/sign-up", post(mailed::sign_up))
        .route(
            "/login/v1/reset",
            get(mailed::reset_view).post(mailed::reset_request),
        )
        .route("/login/v1/reset/password", post(mailed::reset_password))
        .route(
            "/login/v1/reset/passkey/start",
            post(mailed::reset_passkey_start),
        )
        .route(
            "/login/v1/reset/passkey/finish",
            post(mailed::reset_passkey_finish),
        )
        .route(
            "/login/v1/email",
            get(mailed::email_view).post(mailed::email_confirm),
        )
        .route("/login/v1/sign-out", post(account::sign_out))
        .route(
            "/login/v1/me",
            get(account::me).put(account::update).delete(account::erase),
        )
        .route("/login/v1/me/export", get(account::export))
        .route("/login/v1/me/email", post(mailed::email_request))
        .route("/login/v1/me/totp/start", post(totp::start))
        .route("/login/v1/me/totp/finish", post(totp::finish))
        .route("/login/v1/me/totp", delete(totp::remove))
        .route("/login/v1/me/password", post(account::set_password))
        .route("/login/v1/me/recovery-codes", post(account::recovery_codes))
        .route("/login/v1/me/passkeys/start", post(account::passkey_start))
        .route(
            "/login/v1/me/passkeys/finish",
            post(account::passkey_finish),
        )
        .route(
            "/login/v1/me/passkeys/{id}",
            delete(account::passkey_delete),
        )
        .route(
            "/login/v1/me/sessions/{id}",
            delete(account::session_delete),
        )
        .route("/login/v1/assets/{owner}/{kind}", get(signin::asset))
        .merge(organizations())
        .merge(enterprise_sso())
        .layer(DefaultBodyLimit::max(64 * 1024))
        .layer(middleware::from_fn(no_store))
        .with_state(state)
}

fn organizations() -> Router<AppStateRef> {
    Router::new()
        .route("/login/v1/invitation/accept", post(org::accept))
        .route("/login/v1/organization", post(org::choose))
        .route("/login/v1/me/organizations", get(org::own))
        .route("/login/v1/organizations/{org}", get(org::read))
        .route(
            "/login/v1/organizations/{org}/invitations",
            post(org::invite),
        )
        .route(
            "/login/v1/organizations/{org}/invitations/{email}",
            delete(org::withdraw),
        )
        .route(
            "/login/v1/organizations/{org}/members/{member}",
            put(org::set_roles).delete(org::remove),
        )
}

fn enterprise_sso() -> Router<AppStateRef> {
    Router::new()
        .route("/login/v1/sso/discover", post(sso::discover))
        .route("/login/v1/sso/test", get(sso::test))
        .route("/login/v1/sso/callback", get(sso::callback))
        .route("/login/v1/sso/saml/acs", post(sso::acs))
        .route("/login/v1/sso/continue", get(sso::resume))
        .route("/login/v1/sso-setup", get(sso::setup_view))
        .route("/login/v1/sso-setup/connection", put(sso::setup_save))
        .route("/login/v1/sso-setup/domains", post(sso::setup_add_domain))
        .route(
            "/login/v1/sso-setup/domains/{domain}",
            delete(sso::setup_remove_domain),
        )
        .route(
            "/login/v1/sso-setup/domains/{domain}/verify",
            post(sso::setup_verify_domain),
        )
        .route("/login/v1/sso-setup/test", post(sso::setup_test))
        .route(
            "/login/v1/sso-setup/scim-tokens",
            post(sso::setup_scim_token),
        )
        // SAML responses with certificates and many groups are larger than other requests.
        .layer(DefaultBodyLimit::max(512 * 1024))
}

async fn no_store(request: axum::extract::Request, next: Next) -> Response {
    let mut response = next.run(request).await;
    let headers = response.headers_mut();
    headers
        .entry(header::CACHE_CONTROL)
        .or_insert(HeaderValue::from_static("no-store"));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    response
}

/// Settings of the sign-in API.
#[derive(Debug, Clone, Default)]
pub struct LoginSettings {
    /// Whether the sign-in API runs (`[login]`).
    pub enabled: bool,
    /// Domains `localhost[:port]` without proof and TLS (development).
    pub allow_localhost: bool,
    /// Installation-approved upstream OIDC authorities.
    pub oidc_upstream_hosts: Vec<String>,
    /// Where gateways reach the sign-in application.
    pub upstream: crate::gateway::LoginUpstream,
}

/// Pending WebAuthn ceremonies of realms. Single instance, like those of the console.
#[derive(Debug)]
pub(super) enum Ceremony {
    /// Sign-in with a passkey.
    SignIn {
        realm: Uuid,
        state: Box<DiscoverableAuthentication>,
    },
    /// First passkey of an invited person.
    Invitation {
        realm: Uuid,
        state: Box<PasskeyRegistration>,
        link: Vec<u8>,
        user: Uuid,
        name: String,
    },
    /// New passkey with a link to regain access.
    Reset {
        realm: Uuid,
        state: Box<PasskeyRegistration>,
        link: Vec<u8>,
        user: Uuid,
    },
    /// Primary sign-in accepted, the authenticator code is missing.
    SecondStep {
        realm: Uuid,
        user: Uuid,
        request: Option<Uuid>,
        remember: bool,
        provider: Option<(Uuid, Vec<u8>)>,
    },
    /// Another passkey of a signed-in person.
    Add {
        realm: Uuid,
        state: Box<PasskeyRegistration>,
        user: Uuid,
        name: String,
    },
}

/// Pending ceremonies, keyed by a random id handed to the client.
#[derive(Debug, Default)]
pub struct Ceremonies(Mutex<HashMap<Uuid, (Instant, Ceremony)>>);

struct VerifiedFirstFactor {
    realm: Uuid,
    user: Uuid,
    request: Option<Uuid>,
    remember: bool,
    provider: Option<Uuid>,
}

impl Ceremonies {
    fn insert(&self, ceremony: Ceremony) -> ApiResult<Uuid> {
        let mut pending = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let now = Instant::now();
        pending.retain(|_, (created, _)| now.duration_since(*created) < CEREMONY_TTL);
        if pending.len() >= MAX_CEREMONIES {
            return Err(ApiError::unavailable(
                "too many pending sign-ins, retry later",
            ));
        }
        let id = Uuid::new_v4();
        pending.insert(id, (now, ceremony));
        Ok(id)
    }

    /// A sign-in that waits for its code; it stays pending.
    fn second_step(&self, id: Uuid, browser: Option<&str>) -> Option<VerifiedFirstFactor> {
        match self
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&id)
        {
            Some((
                created,
                Ceremony::SecondStep {
                    realm,
                    user,
                    request,
                    remember,
                    provider,
                },
            )) if created.elapsed() < CEREMONY_TTL => {
                let provider = match provider {
                    None => None,
                    Some((id, hash))
                        if browser.is_some_and(|cookie| auth::hash_token(cookie) == *hash) =>
                    {
                        Some(*id)
                    }
                    Some(_) => return None,
                };
                Some(VerifiedFirstFactor {
                    realm: *realm,
                    user: *user,
                    request: *request,
                    remember: *remember,
                    provider,
                })
            }
            _ => None,
        }
    }

    fn take(&self, id: Uuid) -> Option<Ceremony> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&id)
            .filter(|(created, _)| created.elapsed() < CEREMONY_TTL)
            .map(|(_, c)| c)
    }
}

/// The realm of the host people used.
async fn realm(state: &AppState, headers: &HeaderMap) -> ApiResult<Realm> {
    let host = headers
        .get("x-forwarded-host")
        .or_else(|| headers.get(header::HOST))
        .and_then(|v| v.to_str().ok())
        .map_or("", |h| h.split(',').next().unwrap_or_default().trim())
        .to_ascii_lowercase();
    let host = host.strip_suffix(":443").unwrap_or(&host);
    state
        .realms
        .realm_by_domain(host)
        .await?
        .ok_or_else(ApiError::not_found)
}

fn webauthn(realm: &Realm) -> ApiResult<Webauthn> {
    let origin = url::Url::parse(&realm.issuer).map_err(|e| ApiError::internal(&e))?;
    let host = realm.domain.split(':').next().unwrap_or_default();
    WebauthnBuilder::new(host, &origin)
        .map(|b| b.rp_name(&realm.name))
        .and_then(WebauthnBuilder::build)
        .map_err(|e| ApiError::internal(&e))
}

// ----------------------------------------------------------------------------- cookies

/// Cookie with the session.
const SESSION: &str = "opngw_sso";
/// Cookie that binds authorization requests to the browser.
const BROWSER: &str = "opngw_browser";

fn secure(realm: &Realm) -> bool {
    realm.issuer.starts_with("https://")
}

fn cookie_name(realm: &Realm, name: &str) -> String {
    if secure(realm) {
        format!("__Host-{name}")
    } else {
        name.to_owned()
    }
}

/// `Set-Cookie`: host only, not readable by scripts, sent with navigations from applications (`Lax`).
/// Without `max_age` it ends with the browser session.
fn set_cookie(realm: &Realm, name: &str, value: &str, max_age: Option<i64>) -> Option<HeaderValue> {
    let name = cookie_name(realm, name);
    let secure = if secure(realm) { "; Secure" } else { "" };
    let age = max_age.map_or_else(String::new, |a| format!("; Max-Age={a}"));
    HeaderValue::from_str(&format!(
        "{name}={value}; Path=/; HttpOnly; SameSite=Lax{secure}{age}"
    ))
    .ok()
}

fn cookie<'a>(realm: &Realm, headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    let name = cookie_name(realm, name);
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .find(|(n, _)| *n == name)
        .map(|(_, v)| v)
        .filter(|v| !v.is_empty())
}

/// The signed-in person.
async fn session(
    state: &AppState,
    realm: &Realm,
    headers: &HeaderMap,
) -> ApiResult<Option<(RealmSession, RealmUser)>> {
    let Some(secret) = cookie(realm, headers, SESSION) else {
        return Ok(None);
    };
    let now = clock::now();
    let found = state
        .realms
        .realm_session(realm.id, &auth::hash_token(secret), now)
        .await?;
    if let Some((session, _)) = &found
        && now - session.last_seen_at > time::Duration::minutes(1)
    {
        state.realms.touch_realm_session(session.id, now).await?;
    }
    Ok(found)
}

async fn signed_in(
    state: &AppState,
    realm: &Realm,
    headers: &HeaderMap,
) -> ApiResult<(RealmSession, RealmUser)> {
    session(state, realm, headers)
        .await?
        .ok_or_else(ApiError::unauthorized)
}

/// Days or hours a session lasts.
fn session_end(now: OffsetDateTime, remember: bool) -> OffsetDateTime {
    if remember {
        now + time::Duration::days(REMEMBER_DAYS)
    } else {
        now + time::Duration::hours(SESSION_HOURS)
    }
}

/// A generic refusal of a sign-in.
fn refused() -> ApiError {
    ApiError::new(StatusCode::UNAUTHORIZED, "sign_in_failed", "sign-in failed")
}

/// Deletes expired requests, sessions, grants and links every ten minutes.
pub async fn run_purge(
    realms: std::sync::Arc<dyn crate::store::RealmStore>,
    mut stop: tokio::sync::watch::Receiver<bool>,
) {
    let mut tick = tokio::time::interval(Duration::from_mins(10));
    loop {
        tokio::select! {
            _ = tick.tick() => {
                if let Err(e) = realms.purge_realms(clock::now()).await {
                    tracing::warn!(error = %e, "cannot delete expired sign-in data");
                }
            }
            _ = stop.changed() => return,
        }
    }
}
