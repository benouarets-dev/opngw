//! Enterprise SSO on the sign-in pages (ADR-0109): home realm discovery, the provider's answers
//! (OIDC callback, SAML assertion consumer service and its continuation), the test sign-in, and
//! the setup link of the customer's IT.

use std::collections::BTreeMap;

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::signin::{self, Destination, Next, pending};
use super::{
    ApiError, ApiResult, AppState, AppStateRef, BROWSER, cookie, realm, refused, set_cookie,
};
use crate::api::realm_sso::{self as manage, ConnectionInput, DomainInput, Editor, ScimTokenInput};
use crate::auth::{self, Token};
use crate::clock;
use crate::domain::normalize_email;
use crate::realm::attributes::{AttributeKind, AttributeValue};
use crate::realm::sso::{Connection, Enforcement, TestResult, domain_of};
use crate::realm::{Method, Realm};
use crate::sso::ProviderConfig;
use crate::sso::oidc::{self, AuthRequest};
use crate::store::{SsoAccount, SsoRequest, SsoSignIn};

/// What a provider said about a person, as kept between the SAML answer and its continuation.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Verified {
    subject: String,
    email: Option<String>,
    name: Option<String>,
    groups: Option<Vec<String>>,
    attributes: BTreeMap<String, Vec<String>>,
}

impl From<oidc::Identity> for Verified {
    fn from(identity: oidc::Identity) -> Self {
        Self {
            subject: identity.subject,
            email: identity.email,
            name: identity.name,
            groups: identity.groups,
            attributes: identity.attributes,
        }
    }
}

fn sso_required() -> ApiError {
    ApiError::new(
        StatusCode::FORBIDDEN,
        "sso_required",
        "sign in with your organization's single sign-on",
    )
}

fn failed(request: Option<Uuid>) -> Response {
    let redirect = request.map_or_else(
        || "/sign-in?sso=failed".to_owned(),
        |id| format!("/sign-in?sso=failed&request={id}"),
    );
    Json(Next { redirect }).into_response()
}

fn tested(ok: bool) -> Response {
    let redirect = if ok {
        "/sign-in?sso=tested"
    } else {
        "/sign-in?sso=failed"
    };
    Json(Next {
        redirect: redirect.to_owned(),
    })
    .into_response()
}

/// The enabled connection that owns an address's domain.
async fn connection_for(
    state: &AppState,
    realm: &Realm,
    email: &str,
) -> ApiResult<Option<Connection>> {
    let Some(domain) = domain_of(email) else {
        return Ok(None);
    };
    Ok(state
        .realm_sso
        .sso_by_domain(realm.id, domain)
        .await?
        .filter(|c| c.enabled))
}

/// Refuses other ways of signing in for addresses of an organization that enforces SSO.
pub(super) async fn check_enforcement(
    state: &AppState,
    realm: &Realm,
    email: &str,
) -> ApiResult<()> {
    match connection_for(state, realm, email).await? {
        Some(c) if c.enforcement == Enforcement::SsoOnly => Err(sso_required()),
        _ => Ok(()),
    }
}

// ----------------------------------------------------------------------------- discovery

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct DiscoverBody {
    email: String,
    request: Option<Uuid>,
}

#[derive(Serialize)]
struct Discovered {
    redirect: String,
    /// Whether the organization allows no other way.
    enforced: bool,
}

/// Home realm discovery: the provider of the address's organization, or `204`.
pub(super) async fn discover(
    State(state): State<AppStateRef>,
    headers: HeaderMap,
    Json(body): Json<DiscoverBody>,
) -> ApiResult<Response> {
    let realm = realm(&state, &headers).await?;
    let Some(email) = normalize_email(&body.email) else {
        return Ok(StatusCode::NO_CONTENT.into_response());
    };
    let Some(connection) = connection_for(&state, &realm, &email).await? else {
        return Ok(StatusCode::NO_CONTENT.into_response());
    };
    let request = match body.request {
        Some(id) => match pending(&state, &realm, &headers, Some(id)).await? {
            Some(_) => Some(id),
            None => return Err(refused()),
        },
        None => None,
    };
    let browser =
        cookie(&realm, &headers, BROWSER).map_or_else(|| Token::generate().secret, str::to_owned);
    let pending = manage::new_request(&connection, request);
    let state_token = Token::generate();
    let redirect = manage::authorization_url(
        &state,
        &realm,
        &connection,
        &pending,
        &state_token.secret,
        &email,
    )
    .await?;
    state
        .realm_sso
        .start_sso(
            realm.id,
            &state_token.hash,
            &auth::hash_token(&browser),
            &pending,
        )
        .await?;
    let mut response = Json(Discovered {
        redirect,
        enforced: connection.enforcement == Enforcement::SsoOnly,
    })
    .into_response();
    if let Some(value) = set_cookie(&realm, BROWSER, &browser, None) {
        response.headers_mut().append(header::SET_COOKIE, value);
    }
    Ok(response)
}

// ----------------------------------------------------------------------------- test sign-in

#[derive(Deserialize)]
pub(super) struct TestQuery {
    state: String,
    key: String,
}

/// Opens a test sign-in started by the tenant or a setup link: binds this browser and sends it on.
pub(super) async fn test(
    State(state): State<AppStateRef>,
    headers: HeaderMap,
    Query(query): Query<TestQuery>,
) -> ApiResult<Response> {
    let realm = realm(&state, &headers).await?;
    if query.state.len() > 100 || query.key.len() > 100 {
        return Err(ApiError::not_found());
    }
    let state_hash = auth::hash_token(&query.state);
    let request = state
        .realm_sso
        .pending_sso(realm.id, &state_hash)
        .await?
        .filter(|r| r.test)
        .ok_or_else(ApiError::not_found)?;
    let (connection, _) = state
        .realm_sso
        .sso_connection_by_id(realm.id, request.connection)
        .await?
        .ok_or_else(ApiError::not_found)?;
    let redirect =
        manage::authorization_url(&state, &realm, &connection, &request, &query.state, "").await?;
    let mut response = Json(Next { redirect }).into_response();
    if let Some(value) = set_cookie(&realm, BROWSER, &query.key, None) {
        response.headers_mut().append(header::SET_COOKIE, value);
    }
    Ok(response)
}

// ----------------------------------------------------------------------------- answers

#[derive(Deserialize)]
pub(super) struct Callback {
    state: Option<String>,
    code: Option<String>,
}

/// OIDC: the provider sends the browser back with a code.
pub(super) async fn callback(
    State(state): State<AppStateRef>,
    headers: HeaderMap,
    Query(input): Query<Callback>,
) -> ApiResult<Response> {
    let realm = realm(&state, &headers).await?;
    let Some(request) = take(&state, &realm, &headers, input.state.as_deref()).await? else {
        return Ok(failed(None));
    };
    let Some((connection, sealed)) = state
        .realm_sso
        .sso_connection_by_id(realm.id, request.connection)
        .await?
    else {
        return Ok(failed(request.request));
    };
    let identity = async {
        let ProviderConfig::Oidc(config) = &connection.config else {
            return Err("not an OpenID Connect connection".to_owned());
        };
        let code = input
            .code
            .as_deref()
            .filter(|c| !c.is_empty() && c.len() <= 4096)
            .ok_or_else(|| "no code".to_owned())?;
        let discovery = manage::discover(&state, config)
            .await
            .map_err(|e| e.message().to_owned())?;
        let secret = manage::open_secret(&state, &connection, sealed.as_deref())
            .map_err(|e| e.message().to_owned())?;
        let redirect_uri = manage::service(&realm, connection.org_id).redirect_uri;
        let auth = AuthRequest {
            redirect_uri: &redirect_uri,
            state: input.state.as_deref().unwrap_or_default(),
            nonce: &request.nonce,
            verifier: &request.verifier,
            login_hint: "",
        };
        state
            .oidc
            .finish(
                &discovery,
                config,
                secret.as_deref(),
                code,
                &auth,
                u64::try_from(clock::now().unix_timestamp()).unwrap_or_default(),
            )
            .await
            .map(Verified::from)
            .map_err(|e| e.to_string())
    }
    .await;
    answer(&state, &realm, &headers, &request, &connection, identity).await
}

/// The pending sign-in of this browser.
async fn take(
    state: &AppState,
    realm: &Realm,
    headers: &HeaderMap,
    token: Option<&str>,
) -> ApiResult<Option<SsoRequest>> {
    let (Some(token), Some(browser)) = (
        token.filter(|t| !t.is_empty() && t.len() <= 100),
        cookie(realm, headers, BROWSER),
    ) else {
        return Ok(None);
    };
    state
        .realm_sso
        .take_sso(
            realm.id,
            &auth::hash_token(token),
            &auth::hash_token(browser),
        )
        .await
        .map_err(Into::into)
}

/// The SAML answer, forwarded by the sign-in pages.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct AcsBody {
    saml_response: String,
    relay_state: String,
}

/// SAML: verifies the response (a cross-site POST, without the browser's cookie) and keeps the
/// identity for the continuation in the browser that started the sign-in.
pub(super) async fn acs(
    State(state): State<AppStateRef>,
    headers: HeaderMap,
    Json(body): Json<AcsBody>,
) -> ApiResult<Response> {
    let realm = realm(&state, &headers).await?;
    if body.relay_state.is_empty() || body.relay_state.len() > 100 {
        return Ok(failed(None));
    }
    let state_hash = auth::hash_token(&body.relay_state);
    let Some(request) = state.realm_sso.pending_sso(realm.id, &state_hash).await? else {
        return Ok(failed(None));
    };
    let Some((connection, _)) = state
        .realm_sso
        .sso_connection_by_id(realm.id, request.connection)
        .await?
    else {
        return Ok(failed(request.request));
    };
    let ProviderConfig::Saml(config) = &connection.config else {
        return Ok(failed(request.request));
    };
    let service = manage::service(&realm, connection.org_id);
    let verified = config
        .identity(
            &body.saml_response,
            &manage::saml_request_id(&request),
            &service.entity_id,
            &service.acs_url,
            clock::now().unix_timestamp(),
        )
        .map(Verified::from);
    let identity = match verified {
        Ok(identity) => identity,
        Err(e) => {
            tracing::info!(connection = %connection.id, error = %e, "SAML response refused");
            if request.test {
                let result = failure(&e.to_string());
                manage::record_test(&state, &realm, &connection, result).await?;
                return Ok(tested(false));
            }
            refuse(&state, &realm, &connection, &e.to_string()).await?;
            return Ok(failed(request.request));
        }
    };
    let text = serde_json::to_string(&identity).map_err(|e| ApiError::internal(&e))?;
    if !state
        .realm_sso
        .attach_sso_identity(realm.id, &state_hash, &text)
        .await?
    {
        return Ok(failed(request.request));
    }
    Ok(Json(Next {
        redirect: format!("/sso/continue?state={}", body.relay_state),
    })
    .into_response())
}

#[derive(Deserialize)]
pub(super) struct ContinueQuery {
    state: Option<String>,
}

/// SAML: completes the sign-in in the browser that started it.
pub(super) async fn resume(
    State(state): State<AppStateRef>,
    headers: HeaderMap,
    Query(query): Query<ContinueQuery>,
) -> ApiResult<Response> {
    let realm = realm(&state, &headers).await?;
    let Some(request) = take(&state, &realm, &headers, query.state.as_deref()).await? else {
        return Ok(failed(None));
    };
    let Some(identity) = request
        .identity
        .as_deref()
        .and_then(|text| serde_json::from_str::<Verified>(text).ok())
    else {
        return Ok(failed(request.request));
    };
    let Some((connection, _)) = state
        .realm_sso
        .sso_connection_by_id(realm.id, request.connection)
        .await?
    else {
        return Ok(failed(request.request));
    };
    answer(
        &state,
        &realm,
        &headers,
        &request,
        &connection,
        Ok(identity),
    )
    .await
}

fn failure(error: &str) -> TestResult {
    TestResult {
        at: clock::now(),
        ok: false,
        subject: None,
        email: None,
        groups: None,
        attributes: Vec::new(),
        error: Some(error.chars().take(300).collect()),
    }
}

async fn refuse(
    state: &AppState,
    realm: &Realm,
    connection: &Connection,
    reason: &str,
) -> ApiResult<()> {
    let audit = manage::system_entry(state, realm, connection.org_id, "realm_sso.refused")
        .await?
        .after(serde_json::json!({ "reason": reason.chars().take(300).collect::<String>() }));
    state.store.record_audit(audit).await?;
    Ok(())
}

/// Ends a sign-in with what the provider said.
async fn answer(
    state: &AppState,
    realm: &Realm,
    headers: &HeaderMap,
    request: &SsoRequest,
    connection: &Connection,
    identity: Result<Verified, String>,
) -> ApiResult<Response> {
    if request.test {
        let result = match identity {
            Ok(identity) => TestResult {
                at: clock::now(),
                ok: true,
                subject: Some(identity.subject),
                email: identity.email,
                groups: identity.groups,
                attributes: identity.attributes.into_keys().collect(),
                error: None,
            },
            Err(error) => failure(&error),
        };
        let ok = result.ok;
        manage::record_test(state, realm, connection, result).await?;
        return Ok(tested(ok));
    }
    let identity = match identity {
        Ok(identity) => identity,
        Err(error) => {
            tracing::info!(connection = %connection.id, %error, "SSO answer refused");
            refuse(state, realm, connection, &error).await?;
            return Ok(failed(request.request));
        }
    };
    match sign_in(state, realm, headers, request, connection, identity).await {
        Ok(response) => Ok(response),
        Err(error) => {
            refuse(state, realm, connection, error.message()).await?;
            Ok(failed(request.request))
        }
    }
}

async fn sign_in(
    state: &AppState,
    realm: &Realm,
    headers: &HeaderMap,
    request: &SsoRequest,
    connection: &Connection,
    identity: Verified,
) -> ApiResult<Response> {
    if !connection.enabled {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "disabled",
            "the connection is switched off",
        ));
    }
    if identity.subject.is_empty()
        || identity.subject.len() > 255
        || identity.subject.chars().any(char::is_control)
    {
        return Err(refused());
    }
    let org = connection.org_id;
    let mut email = identity.email.as_deref().and_then(normalize_email);
    if let Some(address) = &email {
        let owned = match domain_of(address) {
            Some(domain) => state.realm_sso.sso_owns(org, domain).await?,
            None => false,
        };
        if !owned {
            email = None;
        }
    }
    let name = identity
        .name
        .as_deref()
        .map(str::trim)
        .filter(|n| !n.is_empty() && !n.chars().any(char::is_control));
    let mapped = match connection.roles_for(identity.groups.as_deref()) {
        Some(names) => Some(manage::resolve_roles(state, realm.id, &names).await?),
        None => None,
    };
    let defaults = manage::resolve_roles(state, realm.id, &connection.default_roles).await?;
    let audit = manage::system_entry(state, realm, org, "realm_sso.sign_in")
        .await?
        .after(serde_json::json!({ "subject": identity.subject, "email": email }));
    let account = state
        .realm_sso
        .sso_account(
            &SsoSignIn {
                realm: realm.id,
                org,
                connection: connection.id,
                subject: &identity.subject,
                email: email.as_deref(),
                name,
                jit: connection.jit,
                roles: mapped.as_deref(),
                default_roles: &defaults,
            },
            audit,
        )
        .await?
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::FORBIDDEN,
                "no_account",
                "no account for this person, and just-in-time provisioning is off",
            )
        })?;
    if !matches!(account, SsoAccount::Existing(_)) {
        let action = if matches!(account, SsoAccount::Created(_)) {
            "realm_sso.jit"
        } else {
            "realm_sso.linked"
        };
        let audit = manage::system_entry(state, realm, org, action)
            .await?
            .after(serde_json::json!({ "user": account.user(), "subject": identity.subject }));
        state.store.record_audit(audit).await?;
    }
    map_attributes(state, realm, connection, account.user(), &identity).await?;
    let user = state
        .realms
        .realm_user(realm.id, account.user())
        .await?
        .ok_or_else(refused)?;
    signin::complete(
        state,
        realm,
        headers,
        Destination::account(request.request),
        &user,
        Method::Sso,
        false,
    )
    .await
}

/// Writes the mapped attributes when they changed.
async fn map_attributes(
    state: &AppState,
    realm: &Realm,
    connection: &Connection,
    user: Uuid,
    identity: &Verified,
) -> ApiResult<()> {
    if connection.attributes.is_empty() {
        return Ok(());
    }
    let schema = state.realm_attributes.realm_attributes(realm.id).await?;
    let current = state
        .realm_attributes
        .realm_user_attributes(realm.id, user)
        .await?;
    let mut values = current.clone();
    for (key, claim) in &connection.attributes {
        let (Some(field), Some(text)) = (
            schema.iter().find(|a| &a.key == key),
            identity.attributes.get(claim).and_then(|v| v.first()),
        ) else {
            continue;
        };
        let value = match field.kind {
            AttributeKind::Text => Some(AttributeValue::Text(text.chars().take(500).collect())),
            AttributeKind::Integer => text.trim().parse().ok().map(AttributeValue::Integer),
            AttributeKind::Boolean => match text.trim().to_ascii_lowercase().as_str() {
                "true" | "1" | "yes" => Some(AttributeValue::Boolean(true)),
                "false" | "0" | "no" => Some(AttributeValue::Boolean(false)),
                _ => None,
            },
        };
        if let Some(value) = value.filter(AttributeValue::valid) {
            values.insert(key.clone(), value);
        }
    }
    let same = serde_json::to_value(&values).ok() == serde_json::to_value(&current).ok();
    if same {
        return Ok(());
    }
    let audit = manage::system_entry(state, realm, connection.org_id, "realm_sso.attributes")
        .await?
        .after(serde_json::json!({ "user": user, "keys": connection.attributes.keys().collect::<Vec<_>>() }));
    state
        .realm_attributes
        .set_realm_user_attributes(realm.id, user, &values, audit)
        .await?;
    Ok(())
}

// ----------------------------------------------------------------------------- setup link

/// The organization a setup link is for.
async fn setup_link(state: &AppState, headers: &HeaderMap) -> ApiResult<(Realm, Uuid, Uuid)> {
    let realm = realm(state, headers).await?;
    let unauthorized = || {
        ApiError::new(
            StatusCode::UNAUTHORIZED,
            "invalid_link",
            "the link is invalid or has expired",
        )
    };
    let secret = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(str::trim)
        .filter(|s| s.starts_with(manage::SETUP_PREFIX) && s.len() <= 200)
        .ok_or_else(unauthorized)?;
    let (link, link_realm, org) = state
        .realm_sso
        .setup_link(&auth::hash_token(secret))
        .await?
        .ok_or_else(unauthorized)?;
    if link_realm != realm.id {
        return Err(unauthorized());
    }
    Ok((realm, org, link))
}

/// What a setup link shows: the organization's name and its SSO (without links).
#[derive(Serialize)]
pub(super) struct SetupView {
    organization: String,
    #[serde(flatten)]
    sso: manage::SsoView,
}

pub(super) async fn setup_view(
    State(state): State<AppStateRef>,
    headers: HeaderMap,
) -> ApiResult<Json<SetupView>> {
    let (realm, org, _) = setup_link(&state, &headers).await?;
    let organization = state
        .realm_orgs
        .realm_org(realm.id, org)
        .await?
        .ok_or_else(ApiError::not_found)?
        .name;
    Ok(Json(SetupView {
        organization,
        sso: manage::sso_view(&state, &realm, org, false).await?,
    }))
}

pub(super) async fn setup_save(
    State(state): State<AppStateRef>,
    headers: HeaderMap,
    Json(input): Json<ConnectionInput>,
) -> ApiResult<Json<manage::SsoView>> {
    let (realm, org, link) = setup_link(&state, &headers).await?;
    Ok(Json(
        manage::save_connection(&state, &realm, org, &Editor::Setup(link), input).await?,
    ))
}

pub(super) async fn setup_add_domain(
    State(state): State<AppStateRef>,
    headers: HeaderMap,
    Json(input): Json<DomainInput>,
) -> ApiResult<Response> {
    let (realm, org, link) = setup_link(&state, &headers).await?;
    let domain = manage::claim_domain(&state, &realm, org, &Editor::Setup(link), &input).await?;
    Ok((StatusCode::CREATED, Json(domain)).into_response())
}

pub(super) async fn setup_verify_domain(
    State(state): State<AppStateRef>,
    headers: HeaderMap,
    Path(domain): Path<String>,
) -> ApiResult<Response> {
    let (realm, org, link) = setup_link(&state, &headers).await?;
    let domain = manage::check_domain(&state, &realm, org, &Editor::Setup(link), &domain).await?;
    Ok(Json(domain).into_response())
}

pub(super) async fn setup_remove_domain(
    State(state): State<AppStateRef>,
    headers: HeaderMap,
    Path(domain): Path<String>,
) -> ApiResult<StatusCode> {
    let (realm, org, link) = setup_link(&state, &headers).await?;
    manage::drop_domain(&state, &realm, org, &Editor::Setup(link), &domain).await
}

pub(super) async fn setup_test(
    State(state): State<AppStateRef>,
    headers: HeaderMap,
) -> ApiResult<Json<manage::TestStarted>> {
    let (realm, org, _) = setup_link(&state, &headers).await?;
    Ok(Json(manage::start_test(&state, &realm, org).await?))
}

pub(super) async fn setup_scim_token(
    State(state): State<AppStateRef>,
    headers: HeaderMap,
    Json(input): Json<ScimTokenInput>,
) -> ApiResult<Response> {
    let (realm, org, link) = setup_link(&state, &headers).await?;
    let created = manage::new_scim_token(&state, &realm, org, &Editor::Setup(link), &input).await?;
    Ok((StatusCode::CREATED, Json(created)).into_response())
}
