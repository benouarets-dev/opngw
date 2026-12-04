//! What people do with their own account in a realm.

use axum::Json;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use uuid::Uuid;
use webauthn_rs::prelude::CredentialID;

use super::mailed::notice;
use super::oauth;
use super::signin::{Next, Registered, Started, discoverable, normalize_code, stored, weak};
use super::{Ceremony, SESSION, realm, refused, session, set_cookie, signed_in, webauthn};
use crate::api::realms::{PersonExport, person_export};
use crate::api::{ApiError, ApiResult, AppStateRef};
use crate::audit::AuditEntry;
use crate::auth;
use crate::clock;
use crate::realm::mail::Kind;
use crate::realm::{Method, RealmUser, password};

/// Recovery codes per account.
const RECOVERY_CODES: usize = 10;
/// Passkeys per account.
const MAX_PASSKEYS: usize = 20;
/// Changing how one signs in needs a sign-in this recent.
const RECENT: time::Duration = time::Duration::minutes(15);

/// Where the person goes afterwards (from an application's sign-out).
#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(super) struct SignOut {
    client_id: Option<Uuid>,
    uri: Option<String>,
    state: Option<String>,
}

/// Ends the session of this browser.
pub(super) async fn sign_out(
    State(state): State<AppStateRef>,
    headers: HeaderMap,
    Json(body): Json<SignOut>,
) -> ApiResult<Response> {
    let realm = realm(&state, &headers).await?;
    let client = match body.client_id {
        Some(id) => state.realms.realm_client(realm.id, id).await?,
        None => None,
    };
    let target = oauth::logout_target(client.as_ref(), body.uri.as_deref(), body.state.as_deref())?;
    if let Some((session, _)) = session(&state, &realm, &headers).await? {
        state
            .realms
            .end_realm_session(session.user_id, session.id)
            .await?;
    }
    let redirect = target.unwrap_or_else(|| "/signed-out".to_owned());
    let mut response = Json(Next { redirect }).into_response();
    if let Some(value) = set_cookie(&realm, SESSION, "", Some(0)) {
        response.headers_mut().append(header::SET_COOKIE, value);
    }
    Ok(response)
}

/// A passkey of the account.
#[derive(Serialize)]
pub(super) struct PasskeyView {
    id: Uuid,
    name: String,
    #[serde(with = "time::serde::rfc3339")]
    created_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339::option")]
    last_used_at: Option<OffsetDateTime>,
}

/// A session of the account.
#[derive(Serialize)]
pub(super) struct SessionView {
    id: Uuid,
    current: bool,
    method: Method,
    #[serde(with = "time::serde::rfc3339")]
    created_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    last_seen_at: OffsetDateTime,
}

/// The own account.
#[derive(Serialize)]
pub(super) struct Me {
    user: RealmUser,
    passwords: bool,
    /// Whether the address can be changed (by a confirmed mail).
    mail: bool,
    passkeys: Vec<PasskeyView>,
    sessions: Vec<SessionView>,
    recovery_codes: i64,
    /// Whether sign-in methods can be changed without signing in again.
    recent: bool,
    /// The next step when MFA is needed to use applications.
    mfa: Option<MfaAction>,
}

#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
enum MfaAction {
    Enroll,
    SignIn,
}

pub(super) async fn me(
    State(state): State<AppStateRef>,
    headers: HeaderMap,
) -> ApiResult<Json<Me>> {
    let realm = realm(&state, &headers).await?;
    let (current, user) = signed_in(&state, &realm, &headers).await?;
    let passkeys = state
        .realms
        .realm_passkeys(user.id)
        .await?
        .into_iter()
        .map(|p| PasskeyView {
            id: p.id,
            name: p.name,
            created_at: p.created_at,
            last_used_at: p.last_used_at,
        })
        .collect();
    let sessions = state
        .realms
        .realm_sessions(user.id)
        .await?
        .into_iter()
        .map(|s| SessionView {
            id: s.id,
            current: s.id == current.id,
            method: s.method,
            created_at: s.created_at,
            last_seen_at: s.last_seen_at,
        })
        .collect();
    let mfa = (realm.require_mfa && !current.method.is_mfa()).then_some(
        if user.totp || user.passkeys > 0 {
            MfaAction::SignIn
        } else {
            MfaAction::Enroll
        },
    );
    Ok(Json(Me {
        recovery_codes: state.realms.realm_recovery_codes(user.id).await?,
        recent: clock::now() - current.auth_time < RECENT,
        mfa,
        user,
        passwords: realm.passwords,
        mail: state.mail.is_some(),
        passkeys,
        sessions,
    }))
}

/// Changes of the own account.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Update {
    display_name: String,
}

pub(super) async fn update(
    State(state): State<AppStateRef>,
    headers: HeaderMap,
    Json(body): Json<Update>,
) -> ApiResult<StatusCode> {
    let realm = realm(&state, &headers).await?;
    let (_, mut user) = signed_in(&state, &realm, &headers).await?;
    let name = body.display_name.trim();
    if name.is_empty() || name.chars().count() > 100 || name.chars().any(char::is_control) {
        return Err(ApiError::bad_request("name must have 1–100 characters"));
    }
    name.clone_into(&mut user.display_name);
    state.realms.update_realm_user(&user, None).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// The signed-in person, if the sign-in is recent enough to change how they sign in.
pub(super) async fn recently(
    state: &AppStateRef,
    headers: &HeaderMap,
) -> ApiResult<(crate::realm::Realm, crate::store::RealmSession, RealmUser)> {
    let realm = realm(state, headers).await?;
    let (session, user) = signed_in(state, &realm, headers).await?;
    if user.totp || user.passkeys > 0 {
        require_mfa(&realm, session.method)?;
    }
    if clock::now() - session.auth_time >= RECENT {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "sign_in_again",
            "sign in again to change how you sign in",
        ));
    }
    Ok((realm, session, user))
}

pub(super) fn require_mfa(realm: &crate::realm::Realm, method: Method) -> ApiResult<()> {
    if realm.require_mfa && !method.is_mfa() {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "mfa_required",
            "sign in with a passkey or a password and an authenticator code",
        ));
    }
    Ok(())
}

/// Everything stored about the signed-in person (GDPR Art. 15 and 20).
pub(super) async fn export(
    State(state): State<AppStateRef>,
    headers: HeaderMap,
) -> ApiResult<Json<PersonExport>> {
    let realm = realm(&state, &headers).await?;
    let (_, user) = signed_in(&state, &realm, &headers).await?;
    Ok(Json(person_export(&state, &realm, user).await?))
}

/// Confirmation of the deletion: the own address.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Erase {
    email: String,
}

/// Deletes the own account (GDPR Art. 17).
pub(super) async fn erase(
    State(state): State<AppStateRef>,
    headers: HeaderMap,
    Json(body): Json<Erase>,
) -> ApiResult<StatusCode> {
    let (realm, _, user) = recently(&state, &headers).await?;
    if crate::domain::normalize_email(&body.email).as_deref() != Some(user.email.as_str()) {
        return Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "wrong_email",
            "the address is not the one of the account",
        ));
    }
    if state.realm_orgs.realm_sole_manager(user.id).await? {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "last_manager",
            "somebody must be able to manage the organization",
        ));
    }
    let org = state
        .store
        .tenant(realm.tenant_id)
        .await?
        .ok_or_else(ApiError::not_found)?
        .organization_id;
    let audit = AuditEntry::new(None, "realm.user_erased", format!("realm_user:{}", user.id))
        .org(org)
        .tenant(realm.tenant_id);
    state
        .realms
        .delete_realm_user(realm.id, user.id, audit)
        .await?;
    crate::api::config::zero_trust_revoked(&state).await;
    notice(&state, &realm, &headers, &user, Kind::Deleted);
    Ok(StatusCode::NO_CONTENT)
}

/// A new password.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct NewPassword {
    password: String,
}

pub(super) async fn set_password(
    State(state): State<AppStateRef>,
    headers: HeaderMap,
    Json(body): Json<NewPassword>,
) -> ApiResult<StatusCode> {
    let (realm, session, user) = recently(&state, &headers).await?;
    if !realm.passwords {
        return Err(refused());
    }
    password::check(&body.password, &user.email).map_err(weak)?;
    let hash = password::hash(body.password)
        .await
        .map_err(|e| ApiError::internal(&e))?;
    state
        .realms
        .set_realm_password(user.id, Some(&hash), Some(session.id))
        .await?;
    notice(&state, &realm, &headers, &user, Kind::PasswordChanged);
    Ok(StatusCode::NO_CONTENT)
}

/// New recovery codes, shown once.
#[derive(Serialize)]
pub(super) struct RecoveryCodes {
    codes: Vec<String>,
}

pub(super) async fn recovery_codes(
    State(state): State<AppStateRef>,
    headers: HeaderMap,
) -> ApiResult<Json<RecoveryCodes>> {
    let (_, _, user) = recently(&state, &headers).await?;
    let codes: Vec<String> = (0..RECOVERY_CODES).map(|_| auth::recovery_code()).collect();
    let hashes: Vec<Vec<u8>> = codes
        .iter()
        .map(|c| auth::hash_token(&normalize_code(c)))
        .collect();
    state
        .realms
        .set_realm_recovery_codes(user.id, &hashes)
        .await?;
    Ok(Json(RecoveryCodes { codes }))
}

/// Label of a new passkey.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct PasskeyName {
    name: String,
}

pub(super) async fn passkey_start(
    State(state): State<AppStateRef>,
    headers: HeaderMap,
    Json(body): Json<PasskeyName>,
) -> ApiResult<Json<Started>> {
    let (realm, _, user) = recently(&state, &headers).await?;
    let name: String = body.name.trim().chars().take(60).collect();
    let existing = state.realms.realm_passkeys(user.id).await?;
    if existing.len() >= MAX_PASSKEYS {
        return Err(ApiError::bad_request(format!(
            "at most {MAX_PASSKEYS} passkeys"
        )));
    }
    let exclude: Vec<CredentialID> = existing
        .iter()
        .filter_map(|p| serde_json::from_str::<webauthn_rs::prelude::Passkey>(&p.credential).ok())
        .map(|k| k.cred_id().clone())
        .collect();
    let (challenge, registration) = webauthn(&realm)?.start_passkey_registration(
        user.id,
        &user.email,
        &user.display_name,
        Some(exclude),
    )?;
    let ceremony_id = state.realm_ceremonies.insert(Ceremony::Add {
        realm: realm.id,
        state: Box::new(registration),
        user: user.id,
        name: if name.is_empty() {
            "Passkey".into()
        } else {
            name
        },
    })?;
    Ok(Json(Started {
        ceremony_id,
        options: discoverable(challenge)?,
    }))
}

pub(super) async fn passkey_finish(
    State(state): State<AppStateRef>,
    headers: HeaderMap,
    Json(body): Json<Registered>,
) -> ApiResult<StatusCode> {
    let (realm, _, user) = recently(&state, &headers).await?;
    let Some(Ceremony::Add {
        realm: of,
        state: started,
        user: owner,
        name,
    }) = state.realm_ceremonies.take(body.ceremony_id)
    else {
        return Err(refused());
    };
    if of != realm.id || owner != user.id {
        return Err(refused());
    }
    let passkey = webauthn(&realm)?.finish_passkey_registration(&body.credential, &started)?;
    state
        .realms
        .add_realm_passkey(&stored(user.id, name, &passkey)?)
        .await?;
    notice(&state, &realm, &headers, &user, Kind::PasskeyAdded);
    Ok(StatusCode::CREATED)
}

pub(super) async fn passkey_delete(
    State(state): State<AppStateRef>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    let (realm, _, user) = recently(&state, &headers).await?;
    if user.passkeys <= 1 && !(user.has_password && realm.passwords) {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "last_method",
            "the last way to sign in cannot be removed",
        ));
    }
    state.realms.delete_realm_passkey(user.id, id).await?;
    notice(&state, &realm, &headers, &user, Kind::PasskeyRemoved);
    Ok(StatusCode::NO_CONTENT)
}

pub(super) async fn session_delete(
    State(state): State<AppStateRef>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    let realm = realm(&state, &headers).await?;
    let (_, user) = signed_in(&state, &realm, &headers).await?;
    state.realms.end_realm_session(user.id, id).await?;
    Ok(StatusCode::NO_CONTENT)
}
