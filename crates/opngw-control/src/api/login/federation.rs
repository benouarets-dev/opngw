//! Directory federation resumes the original browser-bound authorization request.

use axum::extract::{Query, State};
use axum::http::{HeaderMap, header};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use uuid::Uuid;

use std::fmt::Write as _;

use super::super::realm_federation::{allowed, secret_context, valid_subject};
use super::signin::{self, Destination, Next, pending};
use super::{
    ApiError, ApiResult, AppState, AppStateRef, BROWSER, Ceremony, cookie, realm, refused,
    set_cookie,
};
use crate::auth::{self, Token};
use crate::clock;
use crate::domain::normalize_email;
use crate::realm::federation::{Link, Provider};
use crate::realm::{Method, Realm};
use crate::sso::oidc::{self, Discovery};
use crate::store::FederationRequest;
use axum::Json;

const CALLBACK: &str = "/federation/callback";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Start {
    provider: Uuid,
    request: Option<Uuid>,
    invitation: Option<String>,
}

pub(super) async fn start(
    State(state): State<AppStateRef>,
    headers: HeaderMap,
    Json(input): Json<Start>,
) -> ApiResult<Response> {
    let realm = realm(&state, &headers).await?;
    let pending = pending(&state, &realm, &headers, input.request).await?;
    if input.request.is_some() && pending.is_none() {
        return Err(refused());
    }
    let (provider, _) = state
        .realm_federation
        .provider(realm.id, input.provider)
        .await?
        .ok_or_else(ApiError::not_found)?;
    let config = provider.config();
    let discovery = discover(&state, &realm, &provider).await?;
    let state_token = Token::generate();
    let invitation = if let Some(token) = input.invitation.as_deref() {
        if token.len() > 100 {
            return Err(refused());
        }
        signin::link(&state, &realm, token, &signin::JOINING).await?;
        let vault = state.vault.as_ref().ok_or_else(refused)?;
        Some(vault.seal(&invitation_context(&state_token.secret), token.as_bytes())?)
    } else {
        None
    };
    let browser =
        cookie(&realm, &headers, BROWSER).map_or_else(|| Token::generate().secret, str::to_owned);
    let request = FederationRequest {
        provider: provider.id,
        request: input.request,
        nonce: oidc::random(),
        verifier: oidc::random(),
        invitation,
        expires_at: clock::now() + time::Duration::minutes(5),
    };
    let auth = oidc::AuthRequest {
        redirect_uri: &format!("{}{CALLBACK}", realm.issuer),
        state: &state_token.secret,
        nonce: &request.nonce,
        verifier: &request.verifier,
        login_hint: pending
            .as_ref()
            .and_then(|(r, _)| r.login_hint.as_deref())
            .unwrap_or_default(),
    };
    let redirect = oidc::authorization_url(&discovery, &config, &auth).map_err(|_| refused())?;
    state
        .realm_federation
        .start_federation(
            realm.id,
            &state_token.hash,
            &auth::hash_token(&browser),
            &request,
        )
        .await?;
    let mut response = Json(Next { redirect }).into_response();
    if let Some(value) = set_cookie(&realm, BROWSER, &browser, None) {
        response.headers_mut().append(header::SET_COOKIE, value);
    }
    Ok(response)
}

async fn discover(state: &AppState, realm: &Realm, provider: &Provider) -> ApiResult<Discovery> {
    let unreachable = || ApiError::unavailable("the identity provider is not reachable");
    if !allowed(state, realm, &provider.issuer) {
        return Err(unreachable());
    }
    let discovery = state
        .oidc
        .discover(&provider.config())
        .await
        .map_err(|_| unreachable())?;
    if [
        &discovery.authorization_endpoint,
        &discovery.token_endpoint,
        &discovery.jwks_uri,
    ]
    .into_iter()
    .any(|address| !allowed(state, realm, address))
    {
        return Err(unreachable());
    }
    Ok(discovery)
}

#[derive(Deserialize)]
pub(super) struct Callback {
    state: Option<String>,
    code: Option<String>,
}

pub(super) async fn callback(
    State(state): State<AppStateRef>,
    headers: HeaderMap,
    Query(input): Query<Callback>,
) -> ApiResult<Response> {
    let realm = realm(&state, &headers).await?;
    let Some(browser) = cookie(&realm, &headers, BROWSER) else {
        return Ok(failed(None));
    };
    let Some(token) = input.state.as_deref().filter(|value| value.len() <= 100) else {
        return Ok(failed(None));
    };
    let browser_hash = auth::hash_token(browser);
    let Some(request) = state
        .realm_federation
        .take_federation(realm.id, &auth::hash_token(token), &browser_hash)
        .await?
    else {
        return Ok(failed(None));
    };
    if request.request.is_some()
        && pending(&state, &realm, &headers, request.request)
            .await?
            .is_none()
    {
        return Ok(failed(None));
    }
    let Some(code) = input
        .code
        .as_deref()
        .filter(|value| !value.is_empty() && value.len() <= 4096)
    else {
        return Ok(failed(request.request));
    };
    match complete(
        &state,
        &realm,
        &headers,
        &request,
        token,
        code,
        browser_hash,
    )
    .await
    {
        Ok(response) => Ok(response),
        Err(_) => Ok(failed(request.request)),
    }
}

fn failed(request: Option<Uuid>) -> Response {
    let redirect = query_path("/sign-in?federation=failed", request);
    Json(Next { redirect }).into_response()
}

fn query_path(path: &str, request: Option<Uuid>) -> String {
    request.map_or_else(|| path.to_owned(), |id| format!("{path}&request={id}"))
}

fn invitation_context(state: &str) -> String {
    format!("realm-federation-invitation:{state}")
}

async fn read_invitation(
    state: &AppState,
    realm: &Realm,
    token: &str,
    sealed: Option<&[u8]>,
) -> ApiResult<Option<(String, String)>> {
    let Some(sealed) = sealed else {
        return Ok(None);
    };
    let vault = state.vault.as_ref().ok_or_else(refused)?;
    let invitation = String::from_utf8(vault.open(&invitation_context(token), sealed)?)
        .map_err(|_| refused())?;
    let link = signin::link(state, realm, &invitation, &signin::JOINING).await?;
    Ok(Some((invitation, link.email)))
}

async fn verify_identity(
    state: &AppState,
    realm: &Realm,
    request: &FederationRequest,
    token: &str,
    code: &str,
) -> ApiResult<oidc::Identity> {
    let (provider, sealed) = state
        .realm_federation
        .provider(realm.id, request.provider)
        .await?
        .ok_or_else(refused)?;
    let discovery = discover(state, realm, &provider).await?;
    let auth = oidc::AuthRequest {
        redirect_uri: &format!("{}{CALLBACK}", realm.issuer),
        state: token,
        nonce: &request.nonce,
        verifier: &request.verifier,
        login_hint: "",
    };
    let secret = if let Some(sealed) = sealed {
        let vault = state.vault.as_ref().ok_or_else(refused)?;
        Some(
            String::from_utf8(vault.open(&secret_context(provider.id), &sealed)?)
                .map_err(|_| refused())?,
        )
    } else {
        None
    };
    state
        .oidc
        .finish(
            &discovery,
            &provider.config(),
            secret.as_deref(),
            code,
            &auth,
            u64::try_from(clock::now().unix_timestamp()).unwrap_or_default(),
        )
        .await
        .map_err(|_| refused())
}

async fn complete(
    state: &AppState,
    realm: &Realm,
    headers: &HeaderMap,
    request: &FederationRequest,
    token: &str,
    code: &str,
    browser_hash: Vec<u8>,
) -> ApiResult<Response> {
    let identity = verify_identity(state, realm, request, token, code).await?;
    let now = clock::now();
    if !valid_subject(&identity.subject) {
        return Err(refused());
    }
    let invitation = read_invitation(state, realm, token, request.invitation.as_deref()).await?;
    let email = identity
        .email
        .as_deref()
        .filter(|_| identity.verified_email)
        .and_then(normalize_email)
        .filter(|email| {
            invitation
                .as_ref()
                .is_none_or(|(_, invited)| invited == email)
        });
    let profile = email.as_deref().map(|email| {
        let name = identity
            .name
            .as_deref()
            .filter(|name| !name.chars().any(char::is_control));
        (email, name.unwrap_or(email))
    });
    let link = Link {
        provider: request.provider,
        subject: identity.subject,
    };
    let id = state
        .realm_federation
        .federated_user(realm.id, &link, profile)
        .await?
        .ok_or_else(refused)?;
    let user = state
        .realms
        .realm_user(realm.id, id)
        .await?
        .filter(|u| u.disabled_at.is_none() && u.locked_until.is_none_or(|until| until <= now))
        .ok_or_else(refused)?;
    if invitation
        .as_ref()
        .is_some_and(|(_, email)| email != &user.email)
    {
        return Err(refused());
    }
    let invitation = invitation.map(|(token, _)| token);
    if user.totp {
        let step = state.realm_ceremonies.insert(Ceremony::SecondStep {
            realm: realm.id,
            user: id,
            request: request.request,
            remember: false,
            provider: Some((request.provider, browser_hash)),
        })?;
        let mut redirect = query_path(&format!("/code?step={step}"), request.request);
        if let Some(invitation) = invitation {
            let _ = write!(redirect, "&invitation={invitation}");
        }
        return Ok(Json(Next { redirect }).into_response());
    }
    let mut destination = Destination::account(request.request);
    destination.provider = Some(request.provider);
    destination.fallback = invitation.map(|token| format!("/invitation?token={token}"));
    signin::complete(
        state,
        realm,
        headers,
        destination,
        &user,
        Method::Federated,
        false,
    )
    .await
}
