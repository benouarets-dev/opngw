//! OpenID provider of a realm: authorization code with PKCE, refresh tokens with rotation, client
//! credentials, user info, revocation, sign-out (RFC 6749, 7009, 7636, 9068, 9207, `OpenID Connect`
//! Core and RP-Initiated Logout).

use std::collections::HashMap;

use axum::Json;
use axum::body::Bytes;
use axum::extract::{RawQuery, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use opngw_identity::jwt::{self, JwkSet};
use serde_json::{Value, json};
use time::{Duration, OffsetDateTime};
use url::Url;
use uuid::Uuid;

use super::{BROWSER, REQUEST_LIFETIME, SESSION, cookie, realm, session, set_cookie};
use crate::api::{ApiError, ApiResult, AppState, AppStateRef};
use crate::auth::{self, Token};
use crate::clock;
use crate::realm::org::{Choice, OrganizationMode, choose};
use crate::realm::token::{self, ACCESS_TTL, SigningKey};
use crate::realm::{Client, ClientKind, Realm, RealmUser, zero_trust};
use crate::sso::oidc::challenge;
use crate::store::{AuthRequest, Grant, RealmSession};

/// A rotated refresh token of a confidential application still works this long (seconds).
const REFRESH_GRACE: i64 = 30;
/// Lifetime of authorization codes.
const CODE_SECONDS: i64 = 60;
/// A refresh token not used for this long ends.
const REFRESH_DAYS: i64 = 30;
/// Longest chain of refresh tokens.
const FAMILY_DAYS: i64 = 180;
/// Longest parameter.
const MAX_PARAMETER: usize = 2_000;

/// Parameters of a query or form; a repeated one is an error (RFC 6749 §3.1).
fn parameters(text: &str) -> Option<HashMap<String, String>> {
    let mut found = HashMap::new();
    for (name, value) in url::form_urlencoded::parse(text.as_bytes()) {
        if value.len() > MAX_PARAMETER
            || found
                .insert(name.into_owned(), value.into_owned())
                .is_some()
        {
            return None;
        }
    }
    Some(found)
}

/// A field of a form, empty if absent.
fn field<'f>(form: &'f HashMap<String, String>, name: &str) -> &'f str {
    form.get(name).map_or("", String::as_str)
}

fn redirect(location: &str) -> Response {
    let mut response = StatusCode::SEE_OTHER.into_response();
    let headers = response.headers_mut();
    match HeaderValue::from_str(location) {
        Ok(value) => headers.insert(header::LOCATION, value),
        Err(_) => headers.insert(header::LOCATION, HeaderValue::from_static("/error")),
    };
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    response
}

/// Adds parameters to a registered URI.
fn with_parameters(uri: &str, parameters: &[(&str, &str)]) -> ApiResult<String> {
    let mut url = Url::parse(uri).map_err(|e| ApiError::internal(&e))?;
    url.query_pairs_mut().extend_pairs(parameters);
    Ok(url.into())
}

// ----------------------------------------------------------------------------- discovery

pub(in crate::api) async fn discovery(
    State(state): State<AppStateRef>,
    headers: HeaderMap,
) -> ApiResult<Response> {
    let realm = realm(&state, &headers).await?;
    let iss = &realm.issuer;
    let document = json!({
        "issuer": iss,
        "authorization_endpoint": format!("{iss}/oauth2/authorize"),
        "token_endpoint": format!("{iss}/oauth2/token"),
        "userinfo_endpoint": format!("{iss}/oauth2/userinfo"),
        "revocation_endpoint": format!("{iss}/oauth2/revoke"),
        "end_session_endpoint": format!("{iss}/oauth2/logout"),
        "jwks_uri": format!("{iss}/oauth2/jwks"),
        "response_types_supported": ["code"],
        "response_modes_supported": ["query"],
        "grant_types_supported": ["authorization_code", "refresh_token", "client_credentials"],
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post", "none"],
        "revocation_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post", "none"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["ES256"],
        "scopes_supported": crate::realm::STANDARD_SCOPES,
        "claims_supported": ["sub", "iss", "aud", "exp", "iat", "auth_time", "nonce", "amr", "sid",
            "name", "email", "email_verified", "groups"],
        "prompt_values_supported": ["none", "login", "create"],
        "authorization_response_iss_parameter_supported": true,
        "organization_none_supported": true,
        "request_parameter_supported": false,
        "request_uri_parameter_supported": false,
        "ui_locales_supported": crate::realm::brand::LANGUAGES,
    });
    Ok(public(Json(document).into_response()))
}

/// Discovery documents may be read by every page.
fn public(mut response: Response) -> Response {
    let headers = response.headers_mut();
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_ORIGIN,
        HeaderValue::from_static("*"),
    );
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=300"),
    );
    response
}

pub(in crate::api) async fn jwks(
    State(state): State<AppStateRef>,
    headers: HeaderMap,
) -> ApiResult<Response> {
    let realm = realm(&state, &headers).await?;
    let keys: Vec<Value> = state
        .realms
        .realm_keys(realm.id)
        .await?
        .iter()
        .map(|k| k.public.jwk())
        .collect();
    Ok(public(Json(json!({ "keys": keys })).into_response()))
}

/// The key that signs now.
async fn signing_key(state: &AppState, realm: &Realm) -> ApiResult<SigningKey> {
    let key = state
        .realms
        .realm_keys(realm.id)
        .await?
        .into_iter()
        .find(|k| k.retired_at.is_none())
        .ok_or_else(|| ApiError::unavailable("the realm has no signing key"))?;
    let vault = state
        .vault
        .as_ref()
        .ok_or_else(|| ApiError::unavailable("[pki] is not configured"))?;
    let pkcs8 = vault.open(
        &super::super::realms::key_context(&key.public.kid),
        &key.sealed,
    )?;
    SigningKey::from_pkcs8(key.public.kid, &pkcs8).map_err(|e| ApiError::internal(&e))
}

// ----------------------------------------------------------------------------- authorize

/// A request that cannot be answered to the application: people see an error page.
fn error_page(code: &str) -> Response {
    redirect(&format!("/error?code={code}"))
}

/// An error for the application.
fn error_redirect(
    realm: &Realm,
    uri: &str,
    state: Option<&str>,
    error: &str,
    description: &str,
) -> ApiResult<Response> {
    Ok(redirect(&error_location(
        realm,
        uri,
        state,
        error,
        description,
    )?))
}

fn error_location(
    realm: &Realm,
    uri: &str,
    state: Option<&str>,
    error: &str,
    description: &str,
) -> ApiResult<String> {
    let mut parameters = vec![("error", error), ("error_description", description)];
    if let Some(state) = state {
        parameters.push(("state", state));
    }
    parameters.push(("iss", &realm.issuer));
    with_parameters(uri, &parameters)
}

/// Whether a PKCE challenge can be a SHA-256 (base64url).
fn challenge_ok(c: &str) -> bool {
    c.len() == 43
        && c.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn requested_organization(
    requested: Option<&str>,
    mode: OrganizationMode,
) -> Result<Option<Uuid>, ()> {
    match requested {
        None => Ok(None),
        Some("none") if mode != OrganizationMode::Required => Ok(Some(Uuid::nil())),
        Some(id) if mode != OrganizationMode::None => id
            .parse::<Uuid>()
            .ok()
            .filter(|id| !id.is_nil())
            .map(Some)
            .ok_or(()),
        Some(_) => Err(()),
    }
}

pub(in crate::api) async fn authorize(
    State(state): State<AppStateRef>,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
) -> ApiResult<Response> {
    let realm = realm(&state, &headers).await?;
    let Some(p) = parameters(query.as_deref().unwrap_or_default()) else {
        return Ok(error_page("invalid_request"));
    };
    let get = |name: &str| p.get(name).map(String::as_str).filter(|v| !v.is_empty());

    // Until application and address are known to belong together nothing is redirected there.
    let Some(client) = requesting_client(&state, &realm, get("client_id")).await? else {
        return Ok(error_page("unknown_client"));
    };
    let Some(uri) = get("redirect_uri").filter(|uri| {
        client.allows_redirect(uri)
            || (zero_trust::is_client(realm.id, client.id)
                && zero_trust::allows_redirect(&state.hub, realm.id, uri))
    }) else {
        return Ok(error_page("redirect_uri"));
    };
    let app_state = get("state");
    let fail =
        |error: &str, description: &str| error_redirect(&realm, uri, app_state, error, description);
    if get("response_type") != Some("code") {
        return fail("unsupported_response_type", "response_type must be code");
    }
    if get("response_mode").is_some_and(|m| m != "query") {
        return fail("invalid_request", "response_mode must be query");
    }
    if p.contains_key("request") {
        return fail("request_not_supported", "request is not supported");
    }
    if p.contains_key("request_uri") {
        return fail("request_uri_not_supported", "request_uri is not supported");
    }
    let Some(code_challenge) = get("code_challenge").filter(|c| challenge_ok(c)) else {
        return fail("invalid_request", "PKCE (code_challenge) is required");
    };
    if get("code_challenge_method") != Some("S256") {
        return fail("invalid_request", "code_challenge_method must be S256");
    }
    let scopes = client.grant(get("scope").unwrap_or_default());
    if !scopes.iter().any(|s| s == "openid") {
        return fail("invalid_scope", "scope must contain openid");
    }
    let now = clock::now();
    let prompts: Vec<&str> = get("prompt").unwrap_or_default().split(' ').collect();
    let mut min_auth_time: Option<OffsetDateTime> = None;
    if prompts.contains(&"login") {
        min_auth_time = Some(now);
    } else if let Some(age) = get("max_age") {
        let Ok(age) = age.parse::<u32>() else {
            return fail("invalid_request", "max_age must be a number");
        };
        min_auth_time = Some(now - Duration::seconds(i64::from(age)));
    }
    let Ok(organization) = requested_organization(get("organization"), client.organizations) else {
        return fail("invalid_request", "organization is not known");
    };
    let request = AuthRequest {
        id: Uuid::now_v7(),
        browser_hash: Vec::new(),
        client_id: client.id,
        redirect_uri: uri.to_owned(),
        scope: scopes.join(" "),
        state: app_state.map(str::to_owned),
        nonce: get("nonce").map(str::to_owned),
        code_challenge: code_challenge.to_owned(),
        login_hint: get("login_hint").and_then(crate::domain::normalize_email),
        min_auth_time,
        organization,
        expires_at: now + REQUEST_LIFETIME,
    };
    let current = session(&state, &realm, &headers).await?;
    let usable = current.filter(|(s, _)| {
        min_auth_time.is_none_or(|min| s.auth_time >= min)
            && (!realm.require_mfa || s.method.is_mfa())
    });
    if let Some((session, _)) = usable
        && !prompts.contains(&"create")
        && !prompts.contains(&"select_account")
    {
        if let Some(location) = outcome(&state, &realm, &client, &request, &session).await? {
            return Ok(redirect(&location));
        }
        if prompts.contains(&"none") {
            return fail("interaction_required", "an organization must be chosen");
        }
        let locales = get("ui_locales");
        return pend(&state, &realm, &headers, request, "organization", locales).await;
    }
    if prompts.contains(&"none") {
        return fail("login_required", "nobody is signed in");
    }
    let page = if prompts.contains(&"create") && realm.sign_up && state.mail.is_some() {
        "sign-up"
    } else {
        "sign-in"
    };
    let locales = get("ui_locales");
    pend(&state, &realm, &headers, request, page, locales).await
}

/// The application of an authorization request; services sign nobody in.
async fn requesting_client(
    state: &AppState,
    realm: &Realm,
    id: Option<&str>,
) -> ApiResult<Option<Client>> {
    let client = match id.and_then(|id| id.parse().ok()) {
        Some(id) if zero_trust::is_client(realm.id, id) => {
            Some(zero_trust_client(state, realm).await?)
        }
        Some(id) => state.realms.realm_client(realm.id, id).await?,
        None => None,
    };
    Ok(client.filter(|c| c.kind != ClientKind::Service))
}

/// The realm's Zero Trust client (ADR-0112), created on first use.
async fn zero_trust_client(state: &AppState, realm: &Realm) -> ApiResult<Client> {
    let id = zero_trust::client_id(realm.id);
    if let Some(client) = state.realms.realm_client(realm.id, id).await? {
        return Ok(client);
    }
    let client = zero_trust::client(realm.id, clock::now());
    let audit =
        crate::audit::AuditEntry::new(None, "realm.client_create", format!("realm:{}", realm.id))
            .tenant(realm.tenant_id)
            .after(json!({ "client": id, "name": client.name, "kind": client.kind }));
    state.realms.save_realm_client(&client, audit).await?;
    Ok(client)
}

/// Stores the request, bound to this browser, and shows a page.
async fn pend(
    state: &AppState,
    realm: &Realm,
    headers: &HeaderMap,
    mut request: AuthRequest,
    page: &str,
    locales: Option<&str>,
) -> ApiResult<Response> {
    let known = cookie(realm, headers, BROWSER).map(str::to_owned);
    let browser = known.unwrap_or_else(|| Token::generate().secret);
    request.browser_hash = auth::hash_token(&browser);
    state.realms.create_realm_request(&request).await?;
    let language = locales
        .unwrap_or_default()
        .split(' ')
        .map(|l| l.split('-').next().unwrap_or_default())
        .find(|l| crate::realm::brand::LANGUAGES.contains(l))
        .map_or_else(String::new, |l| format!("&lang={l}"));
    let mut response = redirect(&format!("/{page}?request={}{language}", request.id));
    if let Some(value) = set_cookie(realm, BROWSER, &browser, None) {
        response.headers_mut().append(header::SET_COOKIE, value);
    }
    Ok(response)
}

/// Answers a pending request (single use): the address with the code or an error, or the page to
/// choose an organization.
pub(super) async fn issue_code(
    state: &AppState,
    realm: &Realm,
    client: &Client,
    request: &AuthRequest,
    session: &RealmSession,
) -> ApiResult<String> {
    if realm.require_mfa && !session.method.is_mfa() {
        return Ok(format!("/account?request={}", request.id));
    }
    let Some(location) = outcome(state, realm, client, request, session).await? else {
        return Ok(format!("/organization?request={}", request.id));
    };
    if !state.realms.take_realm_request(request.id).await? {
        return Err(ApiError::not_found());
    }
    Ok(location)
}

/// Where a request ends; `None` if the person has to choose an organization first.
async fn outcome(
    state: &AppState,
    realm: &Realm,
    client: &Client,
    request: &AuthRequest,
    session: &RealmSession,
) -> ApiResult<Option<String>> {
    let own: Vec<Uuid> = if client.organizations == OrganizationMode::None {
        Vec::new()
    } else {
        let orgs = state.realm_orgs.realm_orgs_of(session.user_id).await?;
        orgs.iter().map(|o| o.id).collect()
    };
    let org = match choose(client.organizations, request.organization, &own) {
        Choice::Without => None,
        Choice::With(org) => Some(org),
        Choice::Ask => return Ok(None),
        Choice::Refused => {
            return error_location(
                realm,
                &request.redirect_uri,
                request.state.as_deref(),
                "access_denied",
                "not a member of the organization",
            )
            .map(Some);
        }
    };
    code_location(state, realm, client, request, session, org)
        .await
        .map(Some)
}

async fn code_location(
    state: &AppState,
    realm: &Realm,
    client: &Client,
    request: &AuthRequest,
    session: &RealmSession,
    org: Option<Uuid>,
) -> ApiResult<String> {
    let code = Token::generate();
    let now = clock::now();
    let expires_at = now + Duration::seconds(CODE_SECONDS);
    state
        .realms
        .create_realm_grant(&Grant {
            token_hash: code.hash,
            code: true,
            family: Uuid::now_v7(),
            client_id: client.id,
            user_id: session.user_id,
            session_id: session.id,
            method: session.method,
            auth_time: session.auth_time,
            scope: request.scope.clone(),
            org_id: org,
            redirect_uri: Some(request.redirect_uri.clone()),
            nonce: request.nonce.clone(),
            code_challenge: Some(request.code_challenge.clone()),
            expires_at,
            family_expires_at: now + Duration::days(FAMILY_DAYS),
        })
        .await?;
    let mut parameters = vec![("code", code.secret.as_str())];
    if let Some(state) = &request.state {
        parameters.push(("state", state));
    }
    parameters.push(("iss", &realm.issuer));
    with_parameters(&request.redirect_uri, &parameters)
}

// ----------------------------------------------------------------------------- token

/// An error of the token endpoint (RFC 6749 §5.2).
fn oauth_error(status: StatusCode, error: &str, description: &str) -> Response {
    let mut response = (
        status,
        Json(json!({ "error": error, "error_description": description })),
    )
        .into_response();
    if status == StatusCode::UNAUTHORIZED {
        response.headers_mut().insert(
            header::WWW_AUTHENTICATE,
            HeaderValue::from_static("Basic realm=\"opngw\""),
        );
    }
    response
}

fn bad(error: &str, description: &str) -> Response {
    oauth_error(StatusCode::BAD_REQUEST, error, description)
}

/// Client id and secret from the `Authorization` header or the form.
fn client_credentials(
    headers: &HeaderMap,
    form: &HashMap<String, String>,
) -> Option<(Uuid, Option<String>)> {
    let basic = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split_once(' '))
        .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("basic"));
    if let Some((_, value)) = basic {
        // Only one way to authenticate per request.
        if form.contains_key("client_secret") {
            return None;
        }
        let decoded = STANDARD.decode(value.trim()).ok()?;
        let decoded = String::from_utf8(decoded).ok()?;
        let (id, secret) = decoded.split_once(':')?;
        let decode = |text: &str| {
            url::form_urlencoded::parse(format!("v={text}").as_bytes())
                .next()
                .map(|(_, v)| v.into_owned())
        };
        return Some((decode(id)?.parse().ok()?, Some(decode(secret)?)));
    }
    let id = form.get("client_id")?.parse().ok()?;
    Some((id, form.get("client_secret").cloned()))
}

/// The authenticated application; applications without a secret only name themselves (PKCE and
/// redirect addresses protect them).
async fn authenticate(
    state: &AppState,
    realm: &Realm,
    headers: &HeaderMap,
    form: &HashMap<String, String>,
) -> ApiResult<Option<Client>> {
    let Some((id, secret)) = client_credentials(headers, form) else {
        return Ok(None);
    };
    let Some(client) = state.realms.realm_client(realm.id, id).await? else {
        return Ok(None);
    };
    if !client.kind.confidential() {
        return Ok(secret.is_none().then_some(client));
    }
    let expected = state.realms.realm_client_secret(id).await?;
    let given = secret.map(|s| auth::hash_token(&s));
    Ok((given.is_some() && given == expected).then_some(client))
}

/// Lets pages of a browser application read the answer.
fn cors(headers: &HeaderMap, client: Option<&Client>, mut response: Response) -> Response {
    if let Some(origin) = headers.get(header::ORIGIN)
        && let Ok(text) = origin.to_str()
        && client.is_some_and(|c| c.allows_origin(text))
    {
        response
            .headers_mut()
            .insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, origin.clone());
    }
    response
        .headers_mut()
        .append(header::VARY, HeaderValue::from_static("Origin"));
    response
}

/// Preflight of browser applications; the answer itself names the allowed origin.
pub(in crate::api) async fn preflight(
    State(state): State<AppStateRef>,
    headers: HeaderMap,
) -> ApiResult<Response> {
    let realm = realm(&state, &headers).await?;
    let mut response = StatusCode::NO_CONTENT.into_response();
    let Some(origin) = headers.get(header::ORIGIN) else {
        return Ok(response);
    };
    let text = origin.to_str().unwrap_or_default();
    let allowed = state
        .realms
        .realm_clients(realm.id)
        .await?
        .iter()
        .any(|c| c.allows_origin(text));
    if allowed {
        let out = response.headers_mut();
        out.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, origin.clone());
        out.insert(
            header::ACCESS_CONTROL_ALLOW_METHODS,
            HeaderValue::from_static("GET, POST"),
        );
        out.insert(
            header::ACCESS_CONTROL_ALLOW_HEADERS,
            HeaderValue::from_static("authorization, content-type"),
        );
        out.insert(
            header::ACCESS_CONTROL_MAX_AGE,
            HeaderValue::from_static("600"),
        );
    }
    response
        .headers_mut()
        .append(header::VARY, HeaderValue::from_static("Origin"));
    Ok(response)
}

pub(in crate::api) async fn token(
    State(state): State<AppStateRef>,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<Response> {
    let realm = realm(&state, &headers).await?;
    let Some(form) = std::str::from_utf8(&body).ok().and_then(parameters) else {
        return Ok(bad("invalid_request", "the form is not readable"));
    };
    let Some(client) = authenticate(&state, &realm, &headers, &form).await? else {
        return Ok(oauth_error(
            StatusCode::UNAUTHORIZED,
            "invalid_client",
            "unknown application or wrong secret",
        ));
    };
    let response = match form.get("grant_type").map(String::as_str) {
        Some("authorization_code") => code_grant(&state, &realm, &client, &form).await?,
        Some("refresh_token") => refresh_grant(&state, &realm, &client, &form).await?,
        Some("client_credentials") => service_grant(&state, &realm, &client, &form).await?,
        _ => bad("unsupported_grant_type", "unknown grant_type"),
    };
    Ok(cors(&headers, Some(&client), response))
}

async fn code_grant(
    state: &AppState,
    realm: &Realm,
    client: &Client,
    form: &HashMap<String, String>,
) -> ApiResult<Response> {
    let invalid = || bad("invalid_grant", "the code is not valid");
    let now = clock::now();
    let code = field(form, "code");
    let Some((grant, used)) = state
        .realms
        .use_realm_grant(&auth::hash_token(code), now)
        .await?
    else {
        return Ok(invalid());
    };
    if !grant.code || grant.client_id != client.id {
        return Ok(invalid());
    }
    if used.is_some() {
        // Somebody has the code twice: everything that came from it ends (RFC 6749 §4.1.2).
        tracing::warn!(realm = %realm.id, client = %client.id, "authorization code used twice");
        state.realms.revoke_realm_family(grant.family).await?;
        return Ok(invalid());
    }
    let verifier = field(form, "code_verifier");
    let verifier_ok = (43..=128).contains(&verifier.len())
        && grant.code_challenge.as_deref() == Some(challenge(verifier).as_str());
    if (realm.require_mfa && !grant.method.is_mfa())
        || grant.expires_at <= now
        || form.get("redirect_uri") != grant.redirect_uri.as_ref()
        || !verifier_ok
    {
        return Ok(invalid());
    }
    let Some(person) = active(state, realm, grant.user_id).await? else {
        return Ok(invalid());
    };
    answer(
        state,
        realm,
        client,
        &grant,
        &person,
        grant.nonce.as_deref(),
    )
    .await
}

/// Whether a refresh token that was used before is a sign of theft. Servers of an application renew at
/// the same time, e.g. for parallel requests of one browser; they are authenticated, so within moments
/// it is none.
fn stolen(kind: ClientKind, used: Option<OffsetDateTime>, now: OffsetDateTime) -> bool {
    used.is_some_and(|at| !kind.confidential() || now - at >= Duration::seconds(REFRESH_GRACE))
}

async fn refresh_grant(
    state: &AppState,
    realm: &Realm,
    client: &Client,
    form: &HashMap<String, String>,
) -> ApiResult<Response> {
    let invalid = || bad("invalid_grant", "the refresh token is not valid");
    let now = clock::now();
    let secret = field(form, "refresh_token");
    let Some((mut grant, used)) = state
        .realms
        .use_realm_grant(&auth::hash_token(secret), now)
        .await?
    else {
        return Ok(invalid());
    };
    if grant.code || grant.client_id != client.id {
        return Ok(invalid());
    }
    if stolen(client.kind, used, now) {
        // A rotated token came back: it was stolen before or after (RFC 9700 §4.14).
        tracing::warn!(realm = %realm.id, client = %client.id, "refresh token used twice");
        state.realms.revoke_realm_family(grant.family).await?;
        return Ok(invalid());
    }
    if (realm.require_mfa && !grant.method.is_mfa())
        || grant.expires_at <= now
        || grant.family_expires_at <= now
    {
        return Ok(invalid());
    }
    let Some(person) = active(state, realm, grant.user_id).await? else {
        return Ok(invalid());
    };
    // The application may have lost scopes since, and may ask for fewer.
    let still = client.grant(&grant.scope);
    let wanted = match form.get("scope") {
        None => still,
        Some(scope) => {
            let wanted: Vec<String> = scope.split_ascii_whitespace().map(str::to_owned).collect();
            if wanted.iter().any(|s| !still.contains(s)) {
                return Ok(bad("invalid_scope", "a scope was not granted"));
            }
            wanted
        }
    };
    grant.scope = wanted.join(" ");
    answer(state, realm, client, &grant, &person, None).await
}

async fn service_grant(
    state: &AppState,
    realm: &Realm,
    client: &Client,
    form: &HashMap<String, String>,
) -> ApiResult<Response> {
    if client.kind != ClientKind::Service {
        return Ok(bad(
            "unauthorized_client",
            "only services use client credentials",
        ));
    }
    let requested = field(form, "scope");
    let scopes: Vec<String> = if requested.trim().is_empty() {
        client.scopes.clone()
    } else {
        requested
            .split_ascii_whitespace()
            .map(str::to_owned)
            .collect()
    };
    if scopes.iter().any(|s| !client.scopes.contains(s)) {
        return Ok(bad("invalid_scope", "a scope is not allowed"));
    }
    let scope = scopes.join(" ");
    let now = clock::now().unix_timestamp();
    let claims = json!({
        "iss": realm.issuer,
        "sub": client.id,
        "aud": realm.audience,
        "client_id": client.id,
        "scope": scope,
        "iat": now,
        "exp": now + ACCESS_TTL,
        "jti": Uuid::now_v7(),
    });
    let token = signing_key(state, realm)
        .await?
        .sign("at+jwt", &claims)
        .map_err(|e| ApiError::internal(&e))?;
    Ok(Json(
        json!({ "access_token": token, "token_type": "Bearer", "expires_in": ACCESS_TTL,
        "scope": scope }),
    )
    .into_response())
}

async fn active(state: &AppState, realm: &Realm, user: Uuid) -> ApiResult<Option<RealmUser>> {
    Ok(state
        .realms
        .realm_user(realm.id, user)
        .await?
        .filter(|u| u.disabled_at.is_none()))
}

/// Claims about a person that the scopes allow.
fn claims_of(user: &RealmUser, scopes: &[&str]) -> serde_json::Map<String, Value> {
    let mut claims = serde_json::Map::new();
    if scopes.contains(&"profile") {
        claims.insert("name".into(), user.display_name.as_str().into());
    }
    if scopes.contains(&"email") {
        claims.insert("email".into(), user.email.as_str().into());
        claims.insert("email_verified".into(), user.email_verified.into());
    }
    claims
}

/// Access token, ID token and (with `offline_access`) the next refresh token.
async fn answer(
    state: &AppState,
    realm: &Realm,
    client: &Client,
    grant: &Grant,
    user: &RealmUser,
    nonce: Option<&str>,
) -> ApiResult<Response> {
    let key = signing_key(state, realm).await?;
    let now = clock::now();
    let (iat, exp) = (now.unix_timestamp(), now.unix_timestamp() + ACCESS_TTL);
    let scopes: Vec<&str> = grant.scope.split_ascii_whitespace().collect();
    let groups = if scopes.contains(&"groups") && client.scopes.iter().any(|s| s == "groups") {
        Some(json!(
            state
                .realm_orgs
                .realm_user_groups(realm.id, user.id)
                .await?
        ))
    } else {
        None
    };
    // Membership and roles are those of now, also when a token is refreshed.
    let Some(standing) = state
        .realm_orgs
        .realm_standing(user.id, grant.org_id)
        .await?
    else {
        return Ok(bad("invalid_grant", "not a member of the organization"));
    };
    let org = match grant.org_id {
        Some(id) => state.realm_orgs.realm_org(realm.id, id).await?,
        None => None,
    };
    let sign =
        |typ: &str, claims: &Value| key.sign(typ, claims).map_err(|e| ApiError::internal(&e));
    let mut claims = json!({
        "iss": realm.issuer,
        "sub": user.id,
        "aud": realm.audience,
        "client_id": client.id,
        "scope": grant.scope,
        "sid": grant.session_id,
        "auth_time": grant.auth_time.unix_timestamp(),
        "amr": grant.method.amr(),
        "iat": iat,
        "exp": exp,
        "jti": Uuid::now_v7(),
    });
    if let Some(object) = claims.as_object_mut() {
        if let Some(groups) = &groups {
            object.insert("groups".into(), groups.clone());
        }
        if let Some(org) = &org {
            object.insert("org_id".into(), json!(org.id));
        }
        if !standing.permissions.is_empty() {
            object.insert("permissions".into(), json!(standing.permissions));
        }
        if !standing.roles.is_empty() {
            object.insert("roles".into(), json!(standing.roles));
        }
    }
    let access = sign("at+jwt", &claims)?;
    let mut body = json!({ "access_token": access, "token_type": "Bearer",
        "expires_in": ACCESS_TTL, "scope": grant.scope });
    if scopes.contains(&"openid") {
        let mut claims = json!({
            "iss": realm.issuer,
            "sub": user.id,
            "aud": client.id,
            "sid": grant.session_id,
            "auth_time": grant.auth_time.unix_timestamp(),
            "amr": grant.method.amr(),
            "at_hash": token::at_hash(&access),
            "iat": iat,
            "exp": exp,
        });
        if let Some(object) = claims.as_object_mut() {
            object.extend(claims_of(user, &scopes));
            if let Some(groups) = groups {
                object.insert("groups".into(), groups);
            }
            if let Some(org) = &org {
                object.insert("org_id".into(), json!(org.id));
                object.insert("org_name".into(), json!(org.name));
            }
            if !standing.roles.is_empty() {
                object.insert("roles".into(), json!(standing.roles));
            }
            if let Some(nonce) = nonce {
                object.insert("nonce".into(), nonce.into());
            }
        }
        body["id_token"] = sign("JWT", &claims)?.into();
    }
    if scopes.contains(&"offline_access") {
        body["refresh_token"] = issue_refresh(state, grant, now).await?.into();
    }
    Ok(Json(body).into_response())
}

/// Creates the next refresh token without extending the lifetime of its family.
async fn issue_refresh(state: &AppState, grant: &Grant, now: OffsetDateTime) -> ApiResult<String> {
    let refresh = Token::generate();
    let next = Grant {
        token_hash: refresh.hash,
        code: false,
        redirect_uri: None,
        nonce: None,
        code_challenge: None,
        expires_at: (now + Duration::days(REFRESH_DAYS)).min(grant.family_expires_at),
        ..grant.clone()
    };
    state.realms.create_realm_grant(&next).await?;
    Ok(refresh.secret)
}

// ----------------------------------------------------------------------------- user info

/// Claims of an access token of this realm.
async fn access_claims(
    state: &AppState,
    realm: &Realm,
    headers: &HeaderMap,
) -> ApiResult<Option<Value>> {
    let Some(secret) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split_once(' '))
        .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("bearer"))
        .map(|(_, token)| token.trim())
    else {
        return Ok(None);
    };
    let now = u64::try_from(clock::now().unix_timestamp()).unwrap_or_default();
    Ok(verified(
        state,
        realm,
        secret,
        std::slice::from_ref(&realm.audience),
        Some(now),
    )
    .await?
    // ID tokens are no access tokens.
    .filter(|c| c["client_id"].is_string()))
}

/// Verifies a token of this realm; without `now` its lifetime is not checked.
async fn verified(
    state: &AppState,
    realm: &Realm,
    secret: &str,
    audiences: &[String],
    now: Option<u64>,
) -> ApiResult<Option<Value>> {
    let keys: Vec<Value> = state
        .realms
        .realm_keys(realm.id)
        .await?
        .iter()
        .map(|k| k.public.jwk())
        .collect();
    let keys: JwkSet =
        serde_json::from_value(json!({ "keys": keys })).map_err(|e| ApiError::internal(&e))?;
    let Ok(token) = jwt::decode(secret) else {
        return Ok(None);
    };
    let Some(key) = jwt::select_key(&keys, token.kid.as_deref()) else {
        return Ok(None);
    };
    if jwt::verify_signature(&token, key).is_err() {
        return Ok(None);
    }
    let now = now.unwrap_or_else(|| {
        // Any moment within the lifetime.
        token.claims()["iat"].as_u64().unwrap_or_default()
    });
    Ok(jwt::validate_claims(&token, &realm.issuer, audiences, now)
        .is_ok()
        .then(|| token.claims().clone()))
}

pub(in crate::api) async fn userinfo(
    State(state): State<AppStateRef>,
    headers: HeaderMap,
) -> ApiResult<Response> {
    let realm = realm(&state, &headers).await?;
    let unauthorized = || {
        let mut response = StatusCode::UNAUTHORIZED.into_response();
        response.headers_mut().insert(
            header::WWW_AUTHENTICATE,
            HeaderValue::from_static("Bearer error=\"invalid_token\""),
        );
        response
    };
    let Some(claims) = access_claims(&state, &realm, &headers).await? else {
        return Ok(unauthorized());
    };
    let client = match claims["client_id"].as_str().and_then(|id| id.parse().ok()) {
        Some(id) => state.realms.realm_client(realm.id, id).await?,
        None => None,
    };
    let scopes: Vec<&str> = claims["scope"]
        .as_str()
        .unwrap_or_default()
        .split_ascii_whitespace()
        .collect();
    let user = match claims["sub"].as_str().and_then(|id| id.parse().ok()) {
        Some(id) if scopes.contains(&"openid") => active(&state, &realm, id).await?,
        _ => None,
    };
    let Some(user) = user else {
        return Ok(cors(&headers, client.as_ref(), unauthorized()));
    };
    let mut info = claims_of(&user, &scopes);
    if let Some(groups) = claims.get("groups") {
        info.insert("groups".into(), groups.clone());
    }
    info.insert("sub".into(), json!(user.id));
    Ok(cors(
        &headers,
        client.as_ref(),
        Json(Value::Object(info)).into_response(),
    ))
}

/// Revokes a refresh token with everything of its family (RFC 7009). Access tokens expire soon.
pub(in crate::api) async fn revoke(
    State(state): State<AppStateRef>,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<Response> {
    let realm = realm(&state, &headers).await?;
    let Some(form) = std::str::from_utf8(&body).ok().and_then(parameters) else {
        return Ok(bad("invalid_request", "the form is not readable"));
    };
    let Some(client) = authenticate(&state, &realm, &headers, &form).await? else {
        return Ok(oauth_error(
            StatusCode::UNAUTHORIZED,
            "invalid_client",
            "unknown application or wrong secret",
        ));
    };
    if let Some(secret) = form.get("token")
        && let Some((grant, _)) = state
            .realms
            .use_realm_grant(&auth::hash_token(secret), clock::now())
            .await?
        && grant.client_id == client.id
    {
        state.realms.revoke_realm_family(grant.family).await?;
    }
    Ok(cors(
        &headers,
        Some(&client),
        StatusCode::OK.into_response(),
    ))
}

// ----------------------------------------------------------------------------- sign-out

/// Where people go after signing out: a registered address of a known application.
pub(super) fn logout_target(
    client: Option<&Client>,
    uri: Option<&str>,
    state: Option<&str>,
) -> ApiResult<Option<String>> {
    let Some(uri) = uri
        .filter(|uri| client.is_some_and(|c| c.logout_uris.iter().any(|allowed| allowed == uri)))
    else {
        return Ok(None);
    };
    match state {
        Some(state) => with_parameters(uri, &[("state", state)]).map(Some),
        None => Ok(Some(uri.to_owned())),
    }
}

/// Sign-out started by an application. With the ID token of the current session it happens at once;
/// otherwise people confirm it, so no page can sign them out.
pub(in crate::api) async fn logout(
    State(state): State<AppStateRef>,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
) -> ApiResult<Response> {
    let realm = realm(&state, &headers).await?;
    let Some(p) = parameters(query.as_deref().unwrap_or_default()) else {
        return Ok(error_page("invalid_request"));
    };
    let hint = match p.get("id_token_hint") {
        Some(token) => {
            let clients: Vec<String> = state
                .realms
                .realm_clients(realm.id)
                .await?
                .iter()
                .map(|c| c.id.to_string())
                .collect();
            verified(&state, &realm, token, &clients, None).await?
        }
        None => None,
    };
    let client_id = hint
        .as_ref()
        .and_then(|h| h["aud"].as_str())
        .or_else(|| p.get("client_id").map(String::as_str))
        .and_then(|id| id.parse().ok());
    let client = match client_id {
        Some(id) => state.realms.realm_client(realm.id, id).await?,
        None => None,
    };
    // Only registered addresses, and only of a known application.
    let uri = p.get("post_logout_redirect_uri").map(String::as_str);
    let target = logout_target(client.as_ref(), uri, p.get("state").map(String::as_str))?;
    let current = session(&state, &realm, &headers).await?;
    let proven = match (&current, &hint) {
        (Some((s, _)), Some(h)) => h["sid"].as_str() == Some(s.id.to_string().as_str()),
        _ => false,
    };
    if current.is_some() && !proven {
        // The page passes these back, and they are checked again.
        let mut page = String::from("/sign-out");
        if let (Some(client), Some(uri), Some(_)) = (&client, uri, &target) {
            let mut query = url::form_urlencoded::Serializer::new(String::new());
            query.append_pair("client_id", &client.id.to_string());
            query.append_pair("uri", uri);
            if let Some(state) = p.get("state") {
                query.append_pair("state", state);
            }
            page = format!("{page}?{}", query.finish());
        }
        return Ok(redirect(&page));
    }
    if let Some((session, _)) = current {
        state
            .realms
            .end_realm_session(session.user_id, session.id)
            .await?;
    }
    let mut response = redirect(target.as_deref().unwrap_or("/signed-out"));
    if let Some(value) = set_cookie(&realm, SESSION, "", Some(0)) {
        response.headers_mut().append(header::SET_COOKIE, value);
    }
    Ok(response)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn used_refresh_tokens() {
        let now = clock::now();
        let ago = |seconds| Some(now - Duration::seconds(seconds));
        for (kind, used, expected) in [
            (ClientKind::Web, None, false),
            (ClientKind::Web, ago(0), false),
            (ClientKind::Web, ago(29), false),
            (ClientKind::Web, ago(30), true),
            (ClientKind::Spa, None, false),
            (ClientKind::Spa, ago(0), true),
            (ClientKind::Native, ago(1), true),
        ] {
            assert_eq!(stolen(kind, used, now), expected, "{kind:?} {used:?}");
        }
    }
}
