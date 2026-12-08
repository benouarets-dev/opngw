//! Operator MFA through the mobile apps (ADR-0163 §4-5): the browser's side of a sign-in waiting
//! for the app (`/auth/mfa`) and the app's side answering it (`/app/mfa/challenges`).

use std::collections::BTreeMap;
use std::sync::Arc;

use axum::Json;
use axum::Router;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use super::{ApiError, ApiResult, AppState, AppStateRef, Authed, Via};
use crate::audit::AuditEntry;
use crate::auth::{Token, hash_token};
use crate::clock;
use crate::domain::Surface;
use crate::mfa::{CHALLENGE_TTL, ClientInfo, HANDOFF_TTL, LIST_WINDOW, RATE_LIMIT, RATE_WINDOW};
use crate::store::{MfaAnswer, MfaChallenge, SessionMfa};

/// The sign-in's client as the app shows it.
#[derive(Debug, Serialize, ToSchema)]
pub struct ChallengeClient {
    /// e.g. `Safari`.
    pub browser: Option<String>,
    /// e.g. `macOS`.
    pub os: Option<String>,
    /// The client's address.
    pub ip: Option<String>,
    /// Where the address is (no `GeoIP` database: `null`).
    pub location: Option<String>,
}

/// A sign-in request for the app.
#[derive(Debug, Serialize, ToSchema)]
pub struct ChallengeView {
    /// Id.
    pub id: String,
    /// `pending`, `approved`, `denied` or `expired`.
    pub status: String,
    /// `console` or `platform`.
    pub surface: String,
    /// The account's e-mail address.
    pub account: String,
    /// The sign-in's browser, system and address.
    pub client: ChallengeClient,
    /// Three numbers, one of them shown in the browser, in random order.
    pub numbers: Vec<i64>,
    /// Creation time (RFC 3339).
    pub created_at: String,
    /// Expiry (RFC 3339), two minutes after creation.
    pub expires_at: String,
}

/// The app's sign-in requests.
#[derive(Debug, Serialize, ToSchema)]
pub struct ChallengeList {
    /// The last 24 hours, newest first.
    pub challenges: Vec<ChallengeView>,
}

/// Approval with the number the browser shows, or with the handoff code of a same-device link.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ApproveInput {
    /// The number picked in the app.
    #[serde(default)]
    pub number: Option<i64>,
    /// The handoff code of the `opngw-auth://approve` link (same-device approval); instead of
    /// `number`.
    #[serde(default)]
    pub handoff: Option<String>,
}

/// The link that hands a waiting sign-in over to the opngw app on the same device.
#[derive(Debug, Serialize, ToSchema)]
pub struct HandoffAnswer {
    /// `opngw-auth://approve?origin=…&challenge=…&handoff=…` (the opngw Authenticator).
    pub url: String,
    /// The same link for the opngw app: `opngw://approve?…`.
    pub app_url: String,
    /// Expiry of the handoff code (RFC 3339), two minutes.
    pub expires_at: String,
}

/// The final status of an answered challenge.
#[derive(Debug, Serialize, ToSchema)]
pub struct ApproveAnswer {
    /// `approved`, `denied` or `expired`.
    pub status: String,
}

/// Denial of a sign-in request.
#[derive(Debug, Default, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct DenyInput {
    /// Also record it as an account security event ("this was not me").
    #[serde(default)]
    pub report: bool,
}

/// The browser's view of its challenge.
#[derive(Debug, Serialize, ToSchema)]
pub struct BrowserChallenge {
    /// Id.
    pub id: String,
    /// The number to pick in the app.
    pub number: i64,
    /// `pending`, `approved`, `denied` or `expired`.
    pub status: String,
    /// Expiry (RFC 3339).
    pub expires_at: String,
}

/// The MFA state of the browser session (poll every two seconds while it waits).
#[derive(Debug, Serialize, ToSchema)]
pub struct MfaState {
    /// `none` (complete), `challenge`, `enroll` or `denied`.
    pub state: String,
    /// The account's e-mail address.
    pub account: String,
    /// Whether an app of the account is registered for sign-in requests.
    pub enrolled: bool,
    /// The kinds of app registered for sign-in requests (`app`, `authenticator`), the most
    /// recently used first: the same-device link opens the first (no device details).
    pub apps: Vec<String>,
    /// The newest challenge of this session.
    pub challenge: Option<BrowserChallenge>,
    /// Seconds until a new sign-in request is possible, while the account is at the rate limit
    /// (5 in 10 minutes); `null` otherwise.
    pub retry_after: Option<i64>,
}

/// Browser routes (a session, also an incomplete one).
pub(super) fn routes() -> Router<AppStateRef> {
    Router::new()
        .route("/auth/mfa", get(state_of))
        .route("/auth/mfa/challenge", post(challenge_again))
        .route("/auth/mfa/challenges/{id}/handoff", post(handoff))
        .route("/app/mfa/challenges", get(list))
        .route("/app/mfa/challenges/{id}", get(show))
        .route("/app/mfa/challenges/{id}/approve", post(approve))
        .route("/app/mfa/challenges/{id}/deny", post(deny))
        .route("/app/mfa/challenges/{id}/activity", put(activity))
}

fn api_path(path: &str) -> &str {
    path.strip_prefix("/api/v1")
        .or_else(|| path.strip_prefix("/api"))
        .unwrap_or(path)
}

/// What an incomplete session may reach (ADR-0163 §5).
pub(super) fn pending_reachable(mfa: SessionMfa, method: &Method, path: &str) -> bool {
    let path = api_path(path);
    if path == "/auth/mfa" || path == "/auth/mfa/challenge" || path == "/auth/logout" {
        return true;
    }
    // Same-device approval of the session's own challenge (the handler checks the session).
    if mfa == SessionMfa::Challenge
        && method == Method::POST
        && path
            .strip_prefix("/auth/mfa/challenges/")
            .and_then(|rest| rest.strip_suffix("/handoff"))
            .is_some_and(|id| !id.is_empty() && !id.contains('/'))
    {
        return true;
    }
    mfa == SessionMfa::Enroll
        && ((path == "/me/app-pairings" && method == Method::POST)
            || (path.starts_with("/me/app-pairings/") && method == Method::GET)
            || ((path == "/me/app-logins" || path == "/me/app-devices") && method == Method::GET))
}

/// The answer to requests of an incomplete session.
pub(super) fn mfa_required() -> ApiError {
    ApiError::new(
        StatusCode::FORBIDDEN,
        "mfa_required",
        "approve the sign-in in the opngw app first",
    )
}

/// Starts the request's Live Activity in the background (ADR-0163 addendum "Live Activity").
fn spawn_live_start(
    state: &AppState,
    user: Uuid,
    challenge: Uuid,
    expires_at: time::OffsetDateTime,
) {
    let mfa = Arc::clone(&state.apps.mfa);
    let push = Arc::clone(&state.apps.push);
    let surface = surface_name(state.surface);
    let host = host_of(&state.origin);
    tokio::spawn(async move {
        crate::mfa::start_live_activities(
            mfa.as_ref(),
            &push,
            user,
            challenge,
            surface,
            &host,
            expires_at,
        )
        .await;
    });
}

/// Ends the person's Live Activities in the background once no request is open.
fn spawn_live_end(state: &AppState, user: Uuid, status: &str) {
    use crate::push::live::Outcome;
    let outcome = match status {
        "approved" => Outcome::Approved,
        "denied" => Outcome::Denied,
        "expired" => Outcome::Expired,
        _ => return,
    };
    let mfa = Arc::clone(&state.apps.mfa);
    let push = Arc::clone(&state.apps.push);
    tokio::spawn(async move {
        crate::mfa::end_live_activities(mfa.as_ref(), &push, user, outcome).await;
    });
}

const fn surface_name(surface: Surface) -> &'static str {
    match surface {
        Surface::Tenant => "console",
        Surface::Platform => "platform",
    }
}

fn host_of(origin: &str) -> String {
    url::Url::parse(origin)
        .ok()
        .and_then(|u| u.host_str().map(str::to_owned))
        .unwrap_or_else(|| origin.to_owned())
}

/// Creates a challenge for the waiting session `session_hash` and wakes the person's apps.
/// `Ok(false)` when the account asked too often.
async fn create_challenge(
    state: &AppState,
    user: Uuid,
    email: &str,
    session_hash: &[u8],
    client: &ClientInfo,
) -> ApiResult<bool> {
    let (number, numbers) = crate::mfa::numbers();
    let now = clock::now();
    let challenge = MfaChallenge {
        id: Uuid::now_v7(),
        user_id: user,
        session_hash: session_hash.to_vec(),
        surface: state.surface,
        number,
        numbers,
        status: "pending".to_owned(),
        browser: client.browser.clone(),
        os: client.os.clone(),
        ip: client.ip.clone(),
        location: None,
        created_at: now,
        expires_at: now + CHALLENGE_TTL,
    };
    let entry = AuditEntry::new(Some(user), "mfa.challenge", format!("user:{user}")).after(
        serde_json::json!({ "challenge": challenge.id, "surface": surface_name(state.surface) }),
    );
    if !state
        .apps
        .mfa
        .create_mfa_challenge(&challenge, RATE_LIMIT, now - RATE_WINDOW, entry)
        .await?
    {
        return Ok(false);
    }
    state.apps.push.notify_user(
        user,
        "mfa_challenge",
        crate::apps::Message {
            title: "Sign-in request".to_owned(),
            body: format!(
                "Approve the sign-in of {email} to {}?",
                host_of(&state.origin)
            ),
            data: BTreeMap::from([("challenge", challenge.id.to_string())]),
        },
    );
    spawn_live_start(state, user, challenge.id, challenge.expires_at);
    Ok(true)
}

/// The MFA state a new session of `user` starts in, and, for `challenge`, its challenge: an
/// enrolled account is asked (unless a recovery code was used), a required one without an app may
/// only enroll.
pub(super) async fn session_state(
    state: &AppState,
    user: Uuid,
    recovery: bool,
) -> ApiResult<Option<SessionMfa>> {
    let (person, orgs, _) = state
        .store
        .user_with_memberships(user)
        .await?
        .ok_or_else(ApiError::sign_in_failed)?;
    let enrolled = state.apps.mfa.mfa_enrolled(user).await?;
    if enrolled && recovery {
        state
            .store
            .record_audit(
                AuditEntry::new(Some(user), "mfa.bypass", format!("user:{user}"))
                    .after(serde_json::json!({ "with": "recovery_code" })),
            )
            .await?;
        return Ok(None);
    }
    if enrolled {
        return Ok(Some(SessionMfa::Challenge));
    }
    if state.apps.mfa_required && crate::mfa::required(&person, &orgs) {
        return Ok(Some(SessionMfa::Enroll));
    }
    Ok(None)
}

/// Starts the challenge of a session created in the `challenge` state.
pub(super) async fn start(
    state: &AppState,
    user: Uuid,
    session_hash: &[u8],
    headers: &HeaderMap,
) -> ApiResult<()> {
    let email = state
        .store
        .user_with_memberships(user)
        .await?
        .map_or_else(String::new, |(u, _, _)| u.email);
    // Rate-limited: the session waits without a challenge and the browser may ask again later.
    create_challenge(
        state,
        user,
        &email,
        session_hash,
        &ClientInfo::from_headers(headers),
    )
    .await?;
    Ok(())
}

async fn browser_state(state: &AppState, authed: &Authed) -> ApiResult<MfaState> {
    let session = state
        .store
        .session(&authed.token_hash)
        .await?
        .ok_or_else(ApiError::unauthorized)?;
    let user = authed.actor.user.id;
    let challenge = state
        .apps
        .mfa
        .session_mfa_challenge(&authed.token_hash)
        .await?
        .map(|c| BrowserChallenge {
            id: c.id.to_string(),
            number: c.number,
            status: c.status_at(clock::now()).to_owned(),
            expires_at: clock::format(c.expires_at),
        });
    Ok(MfaState {
        state: session.mfa.map_or("none", SessionMfa::as_str).to_owned(),
        account: authed.actor.user.email.clone(),
        enrolled: state.apps.mfa.mfa_enrolled(user).await?,
        apps: state.apps.mfa.mfa_clients(user).await?,
        challenge,
        retry_after: retry_after(state, user).await?,
    })
}

/// Seconds until the oldest challenge in the window leaves it, while the account is at the limit.
async fn retry_after(state: &AppState, user: Uuid) -> ApiResult<Option<i64>> {
    let now = clock::now();
    let (count, oldest) = state
        .apps
        .mfa
        .mfa_challenge_window(user, now - RATE_WINDOW)
        .await?;
    Ok(match oldest {
        Some(oldest) if count >= RATE_LIMIT => {
            let left = oldest + RATE_WINDOW - now;
            // Rounded up, at least one second.
            let millis = i64::try_from(left.whole_milliseconds()).unwrap_or(i64::MAX - 999);
            Some((millis + 999).div_euclid(1000).max(1))
        }
        _ => None,
    })
}

fn browser_only(authed: &Authed) -> ApiResult<()> {
    if authed.via == Via::Session {
        Ok(())
    } else {
        Err(ApiError::forbidden())
    }
}

/// The MFA state of the calling browser session and its newest challenge.
#[utoipa::path(get, path = "/api/v1/auth/mfa", tag = "account",
    responses((status = 200, body = MfaState), (status = 401, body = super::ErrorBody)))]
pub async fn state_of(
    State(state): State<AppStateRef>,
    authed: Authed,
) -> ApiResult<Json<MfaState>> {
    browser_only(&authed)?;
    Ok(Json(browser_state(&state, &authed).await?))
}

/// Sends a new sign-in request to the apps: after the previous one expired, or, while enrolling,
/// once an app is connected.
#[utoipa::path(post, path = "/api/v1/auth/mfa/challenge", tag = "account",
    responses((status = 200, body = MfaState), (status = 409, body = super::ErrorBody),
              (status = 429, body = super::ErrorBody,
               headers(("Retry-After" = i64, description = "Seconds until a new request is possible")))))]
pub async fn challenge_again(
    State(state): State<AppStateRef>,
    headers: HeaderMap,
    authed: Authed,
) -> ApiResult<Response> {
    browser_only(&authed)?;
    let current = browser_state(&state, &authed).await?;
    let pending = current
        .challenge
        .as_ref()
        .is_some_and(|c| c.status == "pending");
    let allowed = match current.state.as_str() {
        "challenge" => !pending,
        "enroll" => current.enrolled,
        _ => false,
    };
    if !allowed {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "no_challenge",
            "this session cannot ask for a sign-in request now",
        ));
    }
    let user = &authed.actor.user;
    if !create_challenge(
        &state,
        user.id,
        &user.email,
        &authed.token_hash,
        &ClientInfo::from_headers(&headers),
    )
    .await?
    {
        let seconds = retry_after(&state, user.id).await?.unwrap_or(1);
        let mut response = ApiError::new(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            "too many sign-in requests; try again later",
        )
        .into_response();
        response
            .headers_mut()
            .insert(header::RETRY_AFTER, HeaderValue::from(seconds));
        return Ok(response);
    }
    Ok(Json(browser_state(&state, &authed).await?).into_response())
}

fn app_only(authed: &Authed) -> ApiResult<Uuid> {
    match (authed.via, authed.app_login) {
        (Via::App, Some(id)) => Ok(id),
        _ => Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "app_only",
            "only the app's own session can do this",
        )),
    }
}

/// The id of a path, or 404 (`[A-Za-z0-9_-]{1,128}` and a UUID).
fn challenge_id(id: &str) -> ApiResult<Uuid> {
    let shaped = !id.is_empty()
        && id.len() <= 128
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    shaped
        .then(|| Uuid::parse_str(id).ok())
        .flatten()
        .ok_or_else(ApiError::not_found)
}

fn view(challenge: &MfaChallenge, account: &str) -> ChallengeView {
    ChallengeView {
        id: challenge.id.to_string(),
        status: challenge.status_at(clock::now()).to_owned(),
        surface: surface_name(challenge.surface).to_owned(),
        account: account.to_owned(),
        client: ChallengeClient {
            browser: challenge.browser.clone(),
            os: challenge.os.clone(),
            ip: challenge.ip.clone(),
            location: challenge.location.clone(),
        },
        numbers: challenge.numbers.clone(),
        created_at: clock::format(challenge.created_at),
        expires_at: clock::format(challenge.expires_at),
    }
}

async fn own_challenge(state: &AppState, authed: &Authed, id: &str) -> ApiResult<MfaChallenge> {
    let id = challenge_id(id)?;
    state
        .apps
        .mfa
        .mfa_challenge(id)
        .await?
        .filter(|c| c.user_id == authed.actor.user.id)
        .ok_or_else(ApiError::not_found)
}

/// The person's sign-in requests of the last 24 hours, newest first.
#[utoipa::path(get, path = "/api/v1/app/mfa/challenges", tag = "account",
    responses((status = 200, body = ChallengeList), (status = 403, body = super::ErrorBody)))]
pub async fn list(
    State(state): State<AppStateRef>,
    authed: Authed,
) -> ApiResult<Json<ChallengeList>> {
    app_only(&authed)?;
    let challenges = state
        .apps
        .mfa
        .mfa_challenges(authed.actor.user.id, clock::now() - LIST_WINDOW, 50)
        .await?
        .iter()
        .map(|c| view(c, &authed.actor.user.email))
        .collect();
    Ok(Json(ChallengeList { challenges }))
}

/// One sign-in request of the person.
#[utoipa::path(get, path = "/api/v1/app/mfa/challenges/{id}", tag = "account",
    params(("id" = String, Path)),
    responses((status = 200, body = ChallengeView), (status = 404, body = super::ErrorBody)))]
pub async fn show(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(id): Path<String>,
) -> ApiResult<Json<ChallengeView>> {
    app_only(&authed)?;
    let challenge = own_challenge(&state, &authed, &id).await?;
    Ok(Json(view(&challenge, &authed.actor.user.email)))
}

/// The activity token the app got for a request's Live Activity (update and end).
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ActivityInput {
    /// APNs: hex; relay: the relay's token of kind `liveactivity_update`.
    pub token: String,
}

/// Registers the request's Live Activity token; the server ends the activity when no request of
/// the person is open any more.
#[utoipa::path(put, path = "/api/v1/app/mfa/challenges/{id}/activity", tag = "account",
    params(("id" = String, Path)), request_body = ActivityInput,
    responses((status = 204), (status = 404, body = super::ErrorBody),
              (status = 422, body = super::ErrorBody)))]
pub async fn activity(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(id): Path<String>,
    Json(input): Json<ActivityInput>,
) -> ApiResult<StatusCode> {
    let login = app_only(&authed)?;
    let challenge = own_challenge(&state, &authed, &id).await?;
    let token = input.token.trim();
    if !(super::live_activity_token_is_valid("apns", token)
        || super::live_activity_token_is_valid("relay", token))
    {
        return Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_activity_token",
            "token must be an APNs token (hex) or a relay token",
        ));
    }
    if !state
        .apps
        .mfa
        .set_challenge_activity(challenge.id, authed.actor.user.id, login, token)
        .await?
    {
        return Err(ApiError::not_found());
    }
    Ok(StatusCode::NO_CONTENT)
}

/// Approves a sign-in request with the number the browser shows; another number denies it.
#[utoipa::path(post, path = "/api/v1/app/mfa/challenges/{id}/approve", tag = "account",
    params(("id" = String, Path)), request_body = ApproveInput,
    responses((status = 200, body = ApproveAnswer), (status = 404, body = super::ErrorBody)))]
pub async fn approve(
    State(state): State<AppStateRef>,
    headers: HeaderMap,
    authed: Authed,
    Path(id): Path<String>,
    Json(input): Json<ApproveInput>,
) -> ApiResult<Json<ApproveAnswer>> {
    let login = app_only(&authed)?;
    let challenge = own_challenge(&state, &authed, &id).await?;
    let user = authed.actor.user.id;
    let (matched, method, reason) = match (input.number, input.handoff) {
        (Some(number), None) => (number == challenge.number, "number", "wrong_number"),
        (None, Some(code)) => {
            // Only from the address the waiting browser signed in from; elsewhere the app falls
            // back to the number (not an answer, the code stays usable).
            let ip = ClientInfo::from_headers(&headers).ip;
            if ip.is_none() || ip != challenge.ip {
                return Err(ApiError::new(
                    StatusCode::CONFLICT,
                    "handoff_not_same_device",
                    "this phone is not on the network of the waiting sign-in; pick the number",
                ));
            }
            let taken = state
                .apps
                .mfa
                .take_mfa_handoff(challenge.id, &hash_token(&code), clock::now())
                .await?;
            (taken, "handoff", "wrong_handoff")
        }
        _ => {
            return Err(ApiError::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "invalid_answer",
                "send either number or handoff",
            ));
        }
    };
    let (answer, action) = if matched {
        (MfaAnswer::Approve, "mfa.approve")
    } else {
        (MfaAnswer::Deny, "mfa.deny")
    };
    let entry =
        AuditEntry::new(Some(user), action, format!("user:{user}")).after(serde_json::json!({
            "challenge": challenge.id,
            "app_login": login,
            "surface": surface_name(challenge.surface),
            "method": method,
            "reason": if matched { "approved" } else { reason },
        }));
    let status = state
        .apps
        .mfa
        .answer_mfa_challenge(challenge.id, user, answer, login, entry)
        .await?;
    spawn_live_end(&state, user, &status);
    Ok(Json(ApproveAnswer { status }))
}

/// Same-device approval: a one-time handoff link for the pending challenge of the calling browser
/// session, valid two minutes (ADR-0163 addendum "Same-device approval"). Each call replaces the
/// previous code; the code appears only in this answer.
#[utoipa::path(post, path = "/api/v1/auth/mfa/challenges/{id}/handoff", tag = "account",
    params(("id" = String, Path)),
    responses((status = 200, body = HandoffAnswer), (status = 404, body = super::ErrorBody)))]
pub async fn handoff(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(id): Path<String>,
) -> ApiResult<Json<HandoffAnswer>> {
    browser_only(&authed)?;
    let id = challenge_id(&id)?;
    let code = Token::generate();
    let expires_at = clock::now() + HANDOFF_TTL;
    let stored = state
        .apps
        .mfa
        .set_mfa_handoff(id, &authed.token_hash, &code.hash, expires_at)
        .await?;
    if !stored {
        return Err(ApiError::not_found());
    }
    let origin = if state.surface == Surface::Platform {
        &state.origin
    } else {
        &state.tenant_origin
    };
    let query = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("origin", origin.trim_end_matches('/'))
        .append_pair("challenge", &id.to_string())
        .append_pair("handoff", &code.secret)
        .finish();
    Ok(Json(HandoffAnswer {
        url: format!("opngw-auth://approve?{query}"),
        app_url: format!("opngw://approve?{query}"),
        expires_at: clock::format(expires_at),
    }))
}

/// Denies a sign-in request; `report` also records an account security event.
#[utoipa::path(post, path = "/api/v1/app/mfa/challenges/{id}/deny", tag = "account",
    params(("id" = String, Path)), request_body = DenyInput,
    responses((status = 204), (status = 404, body = super::ErrorBody)))]
pub async fn deny(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(id): Path<String>,
    body: Option<Json<DenyInput>>,
) -> ApiResult<StatusCode> {
    let login = app_only(&authed)?;
    let report = body.is_some_and(|Json(b)| b.report);
    let challenge = own_challenge(&state, &authed, &id).await?;
    let user = authed.actor.user.id;
    let action = if report { "mfa.report" } else { "mfa.deny" };
    let entry =
        AuditEntry::new(Some(user), action, format!("user:{user}")).after(serde_json::json!({
            "challenge": challenge.id,
            "app_login": login,
            "surface": surface_name(challenge.surface),
            "ip": challenge.ip,
            "browser": challenge.browser,
            "os": challenge.os,
        }));
    let status = state
        .apps
        .mfa
        .answer_mfa_challenge(challenge.id, user, MfaAnswer::Deny, login, entry)
        .await?;
    spawn_live_end(&state, user, &status);
    if report {
        tracing::warn!(%user, challenge = %challenge.id, ip = challenge.ip.as_deref().unwrap_or("-"),
            "sign-in request reported as not made by the account holder");
    }
    Ok(StatusCode::NO_CONTENT)
}

/// A step-up confirmation in the app for one operation (ADR-0164 addendum): the number the
/// browser shows, and the id it sends back with the operation once the app approved.
#[derive(Debug, Serialize, ToSchema)]
pub struct StepUp {
    pub challenge: String,
    pub number: i64,
    pub expires_at: String,
}

/// How long an approved step-up confirmation can be used.
pub(super) const STEP_UP_FRESH: time::Duration = time::Duration::minutes(10);

/// Uses the approved step-up confirmation `challenge` of this browser session for `purpose`, or
/// asks for one: 428 `mfa_confirmation_required` with a new challenge (pushed to the person's
/// apps with `message`) in `diagnostics.step_up`. Tokens and app sessions get 403; a person
/// without an app gets 403 `mfa_enrollment_required`.
pub(super) async fn require_step_up(
    state: &AppState,
    authed: &Authed,
    purpose: &str,
    challenge: Option<Uuid>,
    message: &str,
    headers: &HeaderMap,
) -> ApiResult<()> {
    // A browser session, or a platform login of the command line tool, which polls (ADR-0089
    // addendum).
    let platform_cli = authed.via == Via::Cli && authed.actor.platform;
    if !platform_cli {
        browser_only(authed)?;
    }
    let user = authed.actor.user.id;
    if let Some(id) = challenge
        && state
            .apps
            .mfa
            .use_step_up_challenge(
                id,
                user,
                &authed.token_hash,
                purpose,
                clock::now() - STEP_UP_FRESH,
            )
            .await?
    {
        return Ok(());
    }
    // Sent again before the app answered: the same challenge, no second push. A denied or
    // expired one ends the attempt instead of asking again.
    if let Some(id) = challenge
        && let Some(open) = state.apps.mfa.mfa_challenge(id).await?
        && open.user_id == user
        && open.session_hash == authed.token_hash
    {
        match open.status_at(clock::now()) {
            "pending" => return Err(confirmation_required(&open)),
            "denied" => {
                return Err(ApiError::new(
                    StatusCode::FORBIDDEN,
                    "mfa_denied",
                    "the confirmation was denied in the app",
                ));
            }
            "expired" => {
                return Err(ApiError::new(
                    StatusCode::GONE,
                    "mfa_expired",
                    "the confirmation expired; start again",
                ));
            }
            _ => {}
        }
    }
    if !state.apps.mfa.mfa_enrolled(user).await? {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "mfa_enrollment_required",
            "connect the opngw app to your account first: this needs a confirmation in the app",
        ));
    }
    let client = ClientInfo::from_headers(headers);
    let (number, numbers) = crate::mfa::numbers();
    let now = clock::now();
    let step = MfaChallenge {
        id: Uuid::now_v7(),
        user_id: user,
        session_hash: authed.token_hash.clone(),
        surface: state.surface,
        number,
        numbers,
        status: "pending".to_owned(),
        browser: client.browser,
        os: client.os,
        ip: client.ip,
        location: None,
        created_at: now,
        expires_at: now + CHALLENGE_TTL,
    };
    let entry = AuditEntry::new(Some(user), "mfa.challenge", format!("user:{user}"))
        .after(serde_json::json!({ "challenge": step.id, "purpose": purpose }));
    if !state
        .apps
        .mfa
        .create_step_up_challenge(&step, purpose, RATE_LIMIT, now - RATE_WINDOW, entry)
        .await?
    {
        return Err(ApiError::new(
            StatusCode::TOO_MANY_REQUESTS,
            "mfa_rate_limited",
            "too many confirmations requested; try again in a few minutes",
        ));
    }
    state.apps.push.notify_user(
        user,
        "mfa_challenge",
        crate::apps::Message {
            title: "Confirm".to_owned(),
            body: message.to_owned(),
            data: BTreeMap::from([("challenge", step.id.to_string())]),
        },
    );
    Err(confirmation_required(&step))
}

/// 428 `mfa_confirmation_required` with the challenge to approve in `diagnostics.step_up`.
fn confirmation_required(step: &MfaChallenge) -> ApiError {
    ApiError::new(
        StatusCode::PRECONDITION_REQUIRED,
        "mfa_confirmation_required",
        "confirm in the opngw app with the number shown, then send the request again with the challenge",
    )
    .with_diagnostics(serde_json::json!({
        "step_up": StepUp {
            challenge: step.id.to_string(),
            number: step.number,
            expires_at: clock::format(step.expires_at),
        }
    }))
}
