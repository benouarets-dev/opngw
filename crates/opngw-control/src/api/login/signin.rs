//! Signing in: context of the page, password, passkey, recovery code, invitations.

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use webauthn_rs::prelude::{Passkey, PublicKeyCredential, RegisterPublicKeyCredential};

use super::{
    BROWSER, Ceremony, SESSION, cookie, oauth, org, realm, refused, session, session_end,
    set_cookie, webauthn,
};
use crate::api::{ApiError, ApiResult, AppState, AppStateRef};
use crate::auth::{self, Token};
use crate::clock;
use crate::domain::normalize_email;
use crate::realm::brand::Branding;
use crate::realm::{Client, Method, Realm, RealmUser, password};
use crate::store::{AuthRequest, LinkKind, RealmLink, RealmPasskey, RealmSession, StoreError};

/// How long password sign-in pauses after too many wrong passwords.
pub(super) const LOCK_MINUTES: i64 = 15;

/// Query with the id of a pending request.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct RequestQuery {
    request: Option<Uuid>,
    invitation: Option<String>,
}

/// What a page shows.
#[derive(Debug, Serialize)]
#[allow(clippy::struct_excessive_bools)] // flags of the page, as the page reads them
pub(super) struct Context {
    realm: String,
    passwords: bool,
    sign_up: bool,
    /// Whether a forgotten password can be reset by mail.
    mail: bool,
    branding: Branding,
    /// Kind → address of the picture.
    assets: std::collections::BTreeMap<String, String>,
    client: Option<String>,
    home_url: Option<String>,
    login_hint: Option<String>,
    /// Address of the signed-in person.
    user: Option<String>,
    providers: Vec<ProviderOption>,
    /// Whether organizations of the directory sign in by SSO (ADR-0109).
    sso: bool,
}

#[derive(Debug, Serialize)]
struct ProviderOption {
    id: Uuid,
    name: String,
    sign_up: bool,
}

/// The pending request, if it belongs to this browser.
pub(super) async fn pending(
    state: &AppState,
    realm: &Realm,
    headers: &HeaderMap,
    id: Option<Uuid>,
) -> ApiResult<Option<(AuthRequest, Client)>> {
    let (Some(id), Some(browser)) = (id, cookie(realm, headers, BROWSER)) else {
        return Ok(None);
    };
    let Some(request) = state.realms.realm_request(id, clock::now()).await? else {
        return Ok(None);
    };
    if request.browser_hash != auth::hash_token(browser) {
        return Ok(None);
    }
    Ok(state
        .realms
        .realm_client(realm.id, request.client_id)
        .await?
        .map(|client| (request, client)))
}

pub(super) async fn context(
    State(state): State<AppStateRef>,
    headers: HeaderMap,
    Query(query): Query<RequestQuery>,
) -> ApiResult<Json<Context>> {
    let realm = realm(&state, &headers).await?;
    let pending = pending(&state, &realm, &headers, query.request).await?;
    let client = match (&pending, query.invitation) {
        (None, Some(token)) => {
            let link = match link(&state, &realm, &token, &JOINING).await {
                Ok(link) => Some(link),
                Err(error) if error.status == StatusCode::NOT_FOUND => None,
                Err(error) => return Err(error),
            };
            match link.and_then(|link| link.client_id) {
                Some(id) => state.realms.realm_client(realm.id, id).await?,
                None => None,
            }
        }
        _ => None,
    };
    let (request, client) = pending
        .as_ref()
        .map_or((None, client.as_ref()), |(r, c)| (Some(r), Some(c)));
    let user = session(&state, &realm, &headers).await?;
    Ok(Json(
        view(&state, &realm, request, client, user.map(|(_, u)| u)).await?,
    ))
}

pub(super) async fn view(
    state: &AppState,
    realm: &Realm,
    pending: Option<&AuthRequest>,
    client: Option<&Client>,
    user: Option<RealmUser>,
) -> ApiResult<Context> {
    let mut assets = std::collections::BTreeMap::new();
    let mut branding = realm.branding.clone();
    for (kind, sha) in state.realms.realm_assets(realm.id, realm.id).await? {
        let short = sha.get(..16).unwrap_or_default();
        assets.insert(
            kind.clone(),
            format!("/assets/{}/{kind}?v={short}", realm.id),
        );
    }
    if let Some(client) = client {
        branding = client.branding.clone().over(&branding);
        let own = state.realms.realm_assets(realm.id, client.id).await?;
        if own.iter().any(|(kind, _)| kind == "logo") {
            assets.remove("logo_dark");
        }
        for (kind, sha) in own {
            let short = sha.get(..16).unwrap_or_default();
            assets.insert(
                kind.clone(),
                format!("/assets/{}/{kind}?v={short}", client.id),
            );
        }
    }
    let providers = state
        .realm_federation
        .providers(realm.id)
        .await?
        .into_iter()
        .filter(|provider| super::super::realm_federation::allowed(state, realm, &provider.issuer))
        .map(|provider| ProviderOption {
            id: provider.id,
            name: provider.name,
            sign_up: provider.sign_up && realm.sign_up,
        })
        .collect();
    let sso = state
        .realm_sso
        .sso_connections(realm.id, 0, 200)
        .await?
        .0
        .iter()
        .any(|c| c.enabled);
    Ok(Context {
        sso,
        realm: realm.name.clone(),
        passwords: realm.passwords,
        sign_up: realm.sign_up && state.mail.is_some(),
        mail: state.mail.is_some(),
        branding,
        assets,
        client: client.map(|c| c.name.clone()),
        home_url: client.and_then(|c| c.home_url.clone()),
        login_hint: pending.and_then(|r| r.login_hint.clone()),
        user: user.map(|u| u.email),
        providers,
    })
}

/// A picture of the sign-in pages.
pub(super) async fn asset(
    State(state): State<AppStateRef>,
    headers: HeaderMap,
    Path((owner, kind)): Path<(Uuid, String)>,
) -> ApiResult<Response> {
    let realm = realm(&state, &headers).await?;
    let asset = state
        .realms
        .realm_asset(realm.id, owner, &kind)
        .await?
        .ok_or_else(ApiError::not_found)?;
    let mut response = asset.bytes.into_response();
    let headers = response.headers_mut();
    if let Ok(value) = HeaderValue::from_str(&asset.content_type) {
        headers.insert(header::CONTENT_TYPE, value);
    }
    // The address changes with the content.
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=31536000, immutable"),
    );
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("default-src 'none'; sandbox"),
    );
    Ok(response)
}

/// Where the browser goes next.
#[derive(Debug, Serialize)]
pub(super) struct Next {
    pub(super) redirect: String,
}

pub(super) struct Destination {
    request: Option<Uuid>,
    pub(super) fallback: Option<String>,
    pub(super) provider: Option<Uuid>,
}

impl Destination {
    pub(super) fn account(request: Option<Uuid>) -> Self {
        Self {
            request,
            fallback: None,
            provider: None,
        }
    }
}

/// Starts the session and answers the pending request.
pub(super) async fn complete(
    state: &AppState,
    realm: &Realm,
    headers: &HeaderMap,
    destination: Destination,
    user: &RealmUser,
    method: Method,
    remember: bool,
) -> ApiResult<Response> {
    if user.disabled_at.is_some() {
        return Err(refused());
    }
    // People of an organization that enforces SSO sign in through it only (ADR-0109).
    if method != Method::Sso {
        super::sso::check_enforcement(state, realm, &user.email).await?;
    }
    // A session of somebody else in this browser ends, so it cannot be mixed up.
    let mut replaces = None;
    if let Some((old, _)) = session(state, realm, headers).await? {
        if old.user_id == user.id {
            replaces = Some(old.id);
        } else {
            state.realms.end_realm_session(old.user_id, old.id).await?;
        }
    }
    let token = Token::generate();
    let now = clock::now();
    let started = RealmSession {
        id: Uuid::now_v7(),
        token_hash: token.hash,
        user_id: user.id,
        method,
        auth_time: now,
        created_at: now,
        last_seen_at: now,
        expires_at: session_end(now, remember),
    };
    state
        .realms
        .create_realm_session(&started, replaces, destination.provider)
        .await?;
    tracing::info!(realm = %realm.id, user = %user.id, ?method, "signed in to a realm");
    let redirect = match pending(state, realm, headers, destination.request).await? {
        Some((request, client)) => {
            oauth::issue_code(state, realm, &client, &request, &started).await?
        }
        None if realm.require_mfa && !method.is_mfa() => "/account?mfa=required".to_owned(),
        None => destination
            .fallback
            .unwrap_or_else(|| "/account".to_owned()),
    };
    let mut response = Json(Next { redirect }).into_response();
    let age = remember.then_some(super::REMEMBER_DAYS * 24 * 3600);
    if let Some(value) = set_cookie(realm, SESSION, &token.secret, age) {
        response.headers_mut().append(header::SET_COOKIE, value);
    }
    Ok(response)
}

/// Sign-in with a password.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct PasswordBody {
    request: Option<Uuid>,
    email: String,
    password: String,
    #[serde(default)]
    remember: bool,
}

pub(super) async fn password(
    State(state): State<AppStateRef>,
    headers: HeaderMap,
    Json(body): Json<PasswordBody>,
) -> ApiResult<Response> {
    let realm = realm(&state, &headers).await?;
    if !realm.passwords {
        return Err(refused());
    }
    let email = normalize_email(&body.email);
    if let Some(email) = &email {
        super::sso::check_enforcement(&state, &realm, email).await?;
    }
    let user = match &email {
        Some(email) => state.realms.realm_user_by_email(realm.id, email).await?,
        None => None,
    };
    let now = clock::now();
    let locked = user
        .as_ref()
        .is_some_and(|u| u.locked_until.is_some_and(|until| until > now));
    let stored = match &user {
        Some(u) if !locked => state.realms.realm_password(u.id).await?,
        _ => None,
    };
    // Unknown, locked and passwordless accounts cost the same and get the same answer.
    let right = password::verify(body.password, stored).await;
    match user {
        Some(user) if right && user.totp => {
            let ceremony_id = state.realm_ceremonies.insert(Ceremony::SecondStep {
                realm: realm.id,
                user: user.id,
                request: body.request,
                remember: body.remember,
                provider: None,
            })?;
            Ok(Json(NeedsCode {
                second_step: ceremony_id,
            })
            .into_response())
        }
        Some(user) if right => {
            complete(
                &state,
                &realm,
                &headers,
                Destination::account(body.request),
                &user,
                Method::Password,
                body.remember,
            )
            .await
        }
        Some(user) if !locked => {
            let until = now + time::Duration::minutes(LOCK_MINUTES);
            state
                .realms
                .realm_password_failed(user.id, password::MAX_FAILURES, until)
                .await?;
            Err(refused())
        }
        _ => Err(refused()),
    }
}

/// The password is right, a code of the authenticator app is missing.
#[derive(Serialize)]
struct NeedsCode {
    second_step: Uuid,
}

/// Sign-in with a one-time recovery code.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RecoveryBody {
    request: Option<Uuid>,
    email: String,
    code: String,
}

pub(super) async fn recovery(
    State(state): State<AppStateRef>,
    headers: HeaderMap,
    Json(body): Json<RecoveryBody>,
) -> ApiResult<Response> {
    let realm = realm(&state, &headers).await?;
    let email = normalize_email(&body.email).ok_or_else(refused)?;
    let user = state
        .realms
        .realm_user_by_email(realm.id, &email)
        .await?
        .ok_or_else(refused)?;
    // A recovery code stands in for the password: the same lock and the same count of failures.
    let now = clock::now();
    if user.locked_until.is_some_and(|until| until > now) {
        return Err(refused());
    }
    let code = normalize_code(&body.code);
    if !state
        .realms
        .use_realm_recovery_code(user.id, &auth::hash_token(&code))
        .await?
    {
        let until = now + time::Duration::minutes(LOCK_MINUTES);
        state
            .realms
            .realm_password_failed(user.id, password::MAX_FAILURES, until)
            .await?;
        return Err(refused());
    }
    complete(
        &state,
        &realm,
        &headers,
        Destination::account(body.request),
        &user,
        Method::Recovery,
        false,
    )
    .await
}

/// Recovery codes are entered with or without separators.
pub(super) fn normalize_code(code: &str) -> String {
    code.chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

/// Answers a pending request with the session there is ("continue as").
pub(super) async fn resume(
    State(state): State<AppStateRef>,
    headers: HeaderMap,
    Json(body): Json<RequestQuery>,
) -> ApiResult<Json<Next>> {
    let realm = realm(&state, &headers).await?;
    let (session, _) = super::signed_in(&state, &realm, &headers).await?;
    let (request, client) = pending(&state, &realm, &headers, body.request)
        .await?
        .ok_or_else(ApiError::not_found)?;
    if request
        .min_auth_time
        .is_some_and(|min| session.auth_time < min)
    {
        return Err(ApiError::unauthorized());
    }
    let redirect = oauth::issue_code(&state, &realm, &client, &request, &session).await?;
    Ok(Json(Next { redirect }))
}

// ----------------------------------------------------------------------------- passkeys

/// A started ceremony.
#[derive(Debug, Serialize)]
pub(super) struct Started {
    pub(super) ceremony_id: Uuid,
    pub(super) options: serde_json::Value,
}

/// Registration options that ask for a discoverable credential, so people can sign in without
/// entering an address.
pub(super) fn discoverable(options: impl Serialize) -> ApiResult<serde_json::Value> {
    let mut options = serde_json::to_value(options).map_err(|e| ApiError::internal(&e))?;
    let selection = &mut options["publicKey"]["authenticatorSelection"];
    selection["residentKey"] = "required".into();
    selection["requireResidentKey"] = true.into();
    Ok(options)
}

pub(super) async fn passkey_start(
    State(state): State<AppStateRef>,
    headers: HeaderMap,
) -> ApiResult<Json<Started>> {
    let realm = realm(&state, &headers).await?;
    let (challenge, auth) = webauthn(&realm)?.start_discoverable_authentication()?;
    let ceremony_id = state.realm_ceremonies.insert(Ceremony::SignIn {
        realm: realm.id,
        state: Box::new(auth),
    })?;
    let mut options = serde_json::to_value(challenge).map_err(|e| ApiError::internal(&e))?;
    // The page has a button; browsers offer passkeys in the address field only on request.
    if let Some(object) = options.as_object_mut() {
        object.remove("mediation");
    }
    Ok(Json(Started {
        ceremony_id,
        options,
    }))
}

/// Sign-in with a passkey.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct PasskeyBody {
    request: Option<Uuid>,
    ceremony_id: Uuid,
    credential: PublicKeyCredential,
    #[serde(default)]
    remember: bool,
}

pub(super) async fn passkey_finish(
    State(state): State<AppStateRef>,
    headers: HeaderMap,
    Json(body): Json<PasskeyBody>,
) -> ApiResult<Response> {
    let realm = realm(&state, &headers).await?;
    let Some(Ceremony::SignIn {
        realm: of,
        state: started,
    }) = state.realm_ceremonies.take(body.ceremony_id)
    else {
        return Err(refused());
    };
    if of != realm.id {
        return Err(refused());
    }
    let webauthn = webauthn(&realm)?;
    let (user_id, credential_id) = webauthn
        .identify_discoverable_authentication(&body.credential)
        .map_err(|_| refused())?;
    let user = state
        .realms
        .realm_user(realm.id, user_id)
        .await?
        .ok_or_else(refused)?;
    let (id, mut key) = state
        .realms
        .realm_passkeys(user.id)
        .await?
        .into_iter()
        .filter_map(|p| {
            let key: Passkey = serde_json::from_str(&p.credential).ok()?;
            Some((p.id, key))
        })
        .find(|(_, k)| k.cred_id().as_ref() as &[u8] == credential_id)
        .ok_or_else(refused)?;
    let result = webauthn
        .finish_discoverable_authentication_v2(&body.credential, *started, &key)
        .map_err(|_| refused())?;
    if !result.user_verified() {
        return Err(refused());
    }
    key.update_credential(&result);
    let credential = serde_json::to_string(&key).map_err(|e| ApiError::internal(&e))?;
    state
        .realms
        .update_realm_passkey(id, &credential, clock::now())
        .await?;
    complete(
        &state,
        &realm,
        &headers,
        Destination::account(body.request),
        &user,
        Method::Passkey,
        body.remember,
    )
    .await
}

/// A registered passkey as it is stored.
pub(super) fn stored(user: Uuid, name: String, passkey: &Passkey) -> ApiResult<RealmPasskey> {
    use base64::Engine;
    Ok(RealmPasskey {
        id: Uuid::now_v7(),
        user_id: user,
        name,
        credential_id: base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(passkey.cred_id()),
        credential: serde_json::to_string(passkey).map_err(|e| ApiError::internal(&e))?,
        created_at: clock::now(),
        last_used_at: None,
    })
}

// ----------------------------------------------------------------------------- invitations

/// Secret of a link.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct LinkQuery {
    pub(super) token: String,
}

/// An open invitation.
#[derive(Debug, Serialize)]
pub(super) struct InvitationView {
    email: String,
    client: Option<String>,
    /// Organization the person becomes a member of.
    organization: Option<String>,
    /// Whether there is an account already.
    exists: bool,
    /// Whether it is signed in here.
    signed_in: bool,
    context: Context,
}

/// A usable link of one of these kinds.
pub(super) async fn link(
    state: &AppState,
    realm: &Realm,
    token: &str,
    kinds: &[LinkKind],
) -> ApiResult<RealmLink> {
    state
        .realms
        .realm_link(realm.id, &auth::hash_token(token), clock::now())
        .await?
        .filter(|l| kinds.contains(&l.kind))
        .ok_or_else(ApiError::not_found)
}

/// Links that create an account.
pub(super) const JOINING: [LinkKind; 2] = [LinkKind::Invite, LinkKind::SignUp];

pub(super) async fn invitation(
    State(state): State<AppStateRef>,
    headers: HeaderMap,
    Query(query): Query<LinkQuery>,
) -> ApiResult<Json<InvitationView>> {
    let realm = realm(&state, &headers).await?;
    let link = link(&state, &realm, &query.token, &JOINING).await?;
    let client = match link.client_id {
        Some(id) => state.realms.realm_client(realm.id, id).await?,
        None => None,
    };
    let user = state
        .realms
        .realm_user_by_email(realm.id, &link.email)
        .await?;
    let current = session(&state, &realm, &headers).await?;
    Ok(Json(InvitationView {
        organization: org::of_link(&state, &realm, &link).await?,
        exists: link.org_id.is_some() && user.is_some(),
        signed_in: current.is_some_and(|(_, u)| u.email == link.email),
        email: link.email,
        client: client.as_ref().map(|c| c.name.clone()),
        context: view(&state, &realm, None, client.as_ref(), None).await?,
    }))
}

fn display_name(name: &str) -> ApiResult<String> {
    let name = name.trim();
    if name.is_empty() || name.chars().count() > 100 || name.chars().any(char::is_control) {
        return Err(ApiError::bad_request("name must have 1–100 characters"));
    }
    Ok(name.to_owned())
}

/// Creates the account of an invited person and uses up the link. The link reached the address, so
/// the address is confirmed.
async fn join(
    state: &AppState,
    realm: &Realm,
    link: &RealmLink,
    id: Uuid,
    name: String,
) -> ApiResult<RealmUser> {
    if !state.realms.take_realm_link(&link.token_hash).await? {
        return Err(ApiError::not_found());
    }
    let user = RealmUser {
        id,
        realm_id: realm.id,
        email: link.email.clone(),
        email_verified: true,
        display_name: name,
        has_password: false,
        passkeys: 0,
        totp: false,
        locked_until: None,
        disabled_at: None,
        last_sign_in_at: None,
        created_at: clock::now(),
    };
    match state.realms.create_realm_user(&user, None).await {
        Ok(()) => {
            org::add_member(state, realm, link, user.id).await?;
            Ok(user)
        }
        Err(StoreError::Conflict) => Err(ApiError::new(
            StatusCode::CONFLICT,
            "conflict",
            "an account with this address exists",
        )),
        Err(e) => Err(e.into()),
    }
}

/// Address of the application of a link.
pub(super) async fn home(
    state: &AppState,
    realm: &Realm,
    link: &RealmLink,
) -> ApiResult<Option<String>> {
    Ok(match link.client_id {
        Some(id) => state
            .realms
            .realm_client(realm.id, id)
            .await?
            .and_then(|c| c.home_url),
        None => None,
    })
}

/// Where a new person goes: to the application they were invited to, else to their account.
async fn joined(
    state: &AppState,
    realm: &Realm,
    headers: &HeaderMap,
    link: &RealmLink,
    user: &RealmUser,
    method: Method,
) -> ApiResult<Response> {
    let destination = Destination {
        request: link.request_id,
        fallback: home(state, realm, link).await?,
        provider: None,
    };
    complete(state, realm, headers, destination, user, method, false).await
}

/// Accepting an invitation with a password.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct JoinPassword {
    token: String,
    name: String,
    password: String,
}

/// An unacceptable new password, with its reason as code.
pub(super) fn weak(reason: &'static str) -> ApiError {
    ApiError::new(
        StatusCode::UNPROCESSABLE_ENTITY,
        reason,
        "the password is not acceptable",
    )
}

pub(super) async fn invitation_password(
    State(state): State<AppStateRef>,
    headers: HeaderMap,
    Json(body): Json<JoinPassword>,
) -> ApiResult<Response> {
    let realm = realm(&state, &headers).await?;
    let link = link(&state, &realm, &body.token, &JOINING).await?;
    if !realm.passwords {
        return Err(refused());
    }
    let name = display_name(&body.name)?;
    password::check(&body.password, &link.email).map_err(weak)?;
    let hash = password::hash(body.password)
        .await
        .map_err(|e| ApiError::internal(&e))?;
    let user = join(&state, &realm, &link, Uuid::now_v7(), name).await?;
    state
        .realms
        .set_realm_password(user.id, Some(&hash), None)
        .await?;
    joined(&state, &realm, &headers, &link, &user, Method::Password).await
}

/// Accepting an invitation with a passkey.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct JoinPasskey {
    token: String,
    name: String,
}

pub(super) async fn invitation_passkey_start(
    State(state): State<AppStateRef>,
    headers: HeaderMap,
    Json(body): Json<JoinPasskey>,
) -> ApiResult<Json<Started>> {
    let realm = realm(&state, &headers).await?;
    let link = link(&state, &realm, &body.token, &JOINING).await?;
    let name = display_name(&body.name)?;
    let user = Uuid::now_v7();
    let (challenge, registration) =
        webauthn(&realm)?.start_passkey_registration(user, &link.email, &name, None)?;
    let ceremony_id = state.realm_ceremonies.insert(Ceremony::Invitation {
        realm: realm.id,
        state: Box::new(registration),
        link: link.token_hash,
        user,
        name,
    })?;
    Ok(Json(Started {
        ceremony_id,
        options: discoverable(challenge)?,
    }))
}

/// A registered credential.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Registered {
    pub(super) ceremony_id: Uuid,
    pub(super) credential: RegisterPublicKeyCredential,
}

pub(super) async fn invitation_passkey_finish(
    State(state): State<AppStateRef>,
    headers: HeaderMap,
    Json(body): Json<Registered>,
) -> ApiResult<Response> {
    let realm = realm(&state, &headers).await?;
    let Some(Ceremony::Invitation {
        realm: of,
        state: started,
        link,
        user,
        name,
    }) = state.realm_ceremonies.take(body.ceremony_id)
    else {
        return Err(refused());
    };
    if of != realm.id {
        return Err(refused());
    }
    let passkey = webauthn(&realm)?.finish_passkey_registration(&body.credential, &started)?;
    let link = state
        .realms
        .realm_link(realm.id, &link, clock::now())
        .await?
        .ok_or_else(ApiError::not_found)?;
    let user = join(&state, &realm, &link, user, name).await?;
    state
        .realms
        .add_realm_passkey(&stored(user.id, "Passkey".into(), &passkey)?)
        .await?;
    joined(&state, &realm, &headers, &link, &user, Method::Passkey).await
}
