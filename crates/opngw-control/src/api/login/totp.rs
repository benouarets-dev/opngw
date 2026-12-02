//! Second factor of people who sign in with a password: an authenticator app (RFC 6238).

use axum::Json;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::mailed::notice;
use super::signin::{self, LOCK_MINUTES};
use super::{account, realm, refused};
use crate::api::{ApiError, ApiResult, AppState, AppStateRef};
use crate::clock;
use crate::realm::mail::Kind;
use crate::realm::{Method, RealmUser, password, totp};

fn context(user: Uuid) -> String {
    format!("realm-totp:{user}")
}

/// Whether `input` is a code of the person that was not used yet. `confirmed`: whether the second
/// factor must be set up already.
async fn valid(state: &AppState, user: Uuid, input: &str, confirmed: bool) -> ApiResult<bool> {
    let Some(stored) = state
        .realms
        .realm_totp(user)
        .await?
        .filter(|t| t.confirmed == confirmed)
    else {
        return Ok(false);
    };
    let vault = state
        .vault
        .as_ref()
        .ok_or_else(|| ApiError::unavailable("the key store is not configured"))?;
    let secret = vault.open(&context(user), &stored.secret)?;
    let now = clock::now().unix_timestamp();
    match totp::verify(&secret, input, now, stored.last_step) {
        Some(step) => Ok(state.realms.use_realm_totp(user, step).await?),
        None => Ok(false),
    }
}

/// The second step of a password sign-in.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct SecondStep {
    ceremony_id: Uuid,
    code: String,
}

pub(super) async fn second_step(
    State(state): State<AppStateRef>,
    headers: HeaderMap,
    Json(body): Json<SecondStep>,
) -> ApiResult<Response> {
    let realm = realm(&state, &headers).await?;
    let Some(first_factor) = state.realm_ceremonies.second_step(
        body.ceremony_id,
        super::cookie(&realm, &headers, super::BROWSER),
    ) else {
        return Err(expired());
    };
    if first_factor.realm != realm.id {
        return Err(expired());
    }
    let now = clock::now();
    let user = state
        .realms
        .realm_user(realm.id, first_factor.user)
        .await?
        .filter(|u| u.locked_until.is_none_or(|until| until <= now))
        .ok_or_else(expired)?;
    if !valid(&state, user.id, &body.code, true).await? {
        failed(&state, &user).await?;
        return Err(refused());
    }
    // Only now is it used up: a mistyped code may be corrected.
    if state.realm_ceremonies.take(body.ceremony_id).is_none() {
        return Err(expired());
    }
    let mut destination = signin::Destination::account(first_factor.request);
    destination.provider = first_factor.provider;
    let method = if first_factor.provider.is_some() {
        Method::FederatedTotp
    } else {
        Method::PasswordTotp
    };
    signin::complete(
        &state,
        &realm,
        &headers,
        destination,
        &user,
        method,
        first_factor.remember,
    )
    .await
}

fn expired() -> ApiError {
    ApiError::new(
        StatusCode::UNAUTHORIZED,
        "start_again",
        "sign in with the password again",
    )
}

/// Wrong codes count like wrong passwords.
async fn failed(state: &AppState, user: &RealmUser) -> ApiResult<()> {
    let until = clock::now() + time::Duration::minutes(LOCK_MINUTES);
    Ok(state
        .realms
        .realm_password_failed(user.id, password::MAX_FAILURES, until)
        .await?)
}

/// Secret for the authenticator app.
#[derive(Serialize)]
pub(super) struct Secret {
    secret: String,
    uri: String,
}

/// Starts setting up the second factor.
pub(super) async fn start(
    State(state): State<AppStateRef>,
    headers: HeaderMap,
) -> ApiResult<Json<Secret>> {
    let (realm, _, user) = account::recently(&state, &headers).await?;
    let vault = state
        .vault
        .as_ref()
        .ok_or_else(|| ApiError::unavailable("the key store is not configured"))?;
    let secret = totp::generate().map_err(|e| ApiError::internal(&e))?;
    let sealed = vault.seal(&context(user.id), &secret)?;
    state.realms.set_realm_totp(user.id, &sealed).await?;
    let issuer = realm.branding.title.as_deref().unwrap_or(&realm.name);
    Ok(Json(Secret {
        secret: totp::base32(&secret),
        uri: totp::uri(issuer, &user.email, &secret),
    }))
}

/// The first code.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Code {
    code: String,
}

/// Switches the second factor on.
pub(super) async fn finish(
    State(state): State<AppStateRef>,
    headers: HeaderMap,
    Json(body): Json<Code>,
) -> ApiResult<StatusCode> {
    let (realm, _, user) = account::recently(&state, &headers).await?;
    if !valid(&state, user.id, &body.code, false).await? {
        return Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "wrong_code",
            "the code is wrong",
        ));
    }
    notice(&state, &realm, &headers, &user, Kind::TotpOn);
    Ok(StatusCode::NO_CONTENT)
}

/// Switches the second factor off.
pub(super) async fn remove(
    State(state): State<AppStateRef>,
    headers: HeaderMap,
) -> ApiResult<StatusCode> {
    let (realm, _, user) = account::recently(&state, &headers).await?;
    state.realms.delete_realm_totp(user.id, None).await?;
    if user.totp {
        notice(&state, &realm, &headers, &user, Kind::TotpOff);
    }
    Ok(StatusCode::NO_CONTENT)
}
