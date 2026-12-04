//! What goes through the mailbox of a person (ADR-0049): creating an account, regaining access,
//! changing the address. Answers never tell whether an account exists.

use axum::Json;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::Response;
use serde::{Deserialize, Serialize};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use super::signin::{
    self, Context, LinkQuery, Registered, Started, discoverable, link, stored, weak,
};
use super::{Ceremony, account, realm, refused, webauthn};
use crate::api::{ApiError, ApiResult, AppState, AppStateRef};
use crate::auth::Token;
use crate::clock;
use crate::domain::normalize_email;
use crate::realm::mail::{Content, Kind, Language, compose};
use crate::realm::{Client, Realm, RealmUser, password};
use crate::store::{AuthRequest, LinkKind, RealmLink, StoreError};

/// How long links work.
pub(in crate::api) const SIGN_UP_HOURS: i64 = 24;
pub(in crate::api) const RESET_HOURS: i64 = 1;
const EMAIL_HOURS: i64 = 24;
/// The next mail of a kind to an address is sent after this time at the earliest.
const COOLDOWN: Duration = Duration::minutes(5);

/// Language of the pages (the sign-in application passes the one it shows).
pub(super) fn language(headers: &HeaderMap) -> Language {
    headers
        .get(header::ACCEPT_LANGUAGE)
        .and_then(|v| v.to_str().ok())
        .map_or_else(Language::default, Language::of)
}

/// A mail in the look of the realm (or application).
pub(in crate::api) struct Letter<'a> {
    pub(in crate::api) kind: Kind,
    pub(in crate::api) to: &'a str,
    pub(in crate::api) language: Language,
    /// Path on the sign-in pages.
    pub(in crate::api) path: &'a str,
    pub(in crate::api) until: Option<OffsetDateTime>,
    /// Organization of an invitation.
    pub(in crate::api) organization: Option<&'a str>,
    /// Who invites.
    pub(in crate::api) by: Option<&'a str>,
}

/// Queues a mail; `false` without a mail server.
pub(in crate::api) fn send(
    state: &AppState,
    realm: &Realm,
    client: Option<&Client>,
    letter: &Letter<'_>,
) -> bool {
    let Some(mailer) = &state.mail else {
        return false;
    };
    let branding = client.map_or_else(
        || realm.branding.clone(),
        |c| c.branding.clone().over(&realm.branding),
    );
    let name = client.map_or_else(
        || branding.title.as_deref().unwrap_or(&realm.name),
        |c| c.name.as_str(),
    );
    mailer.send(compose(&Content {
        to: letter.to,
        kind: letter.kind,
        language: letter.language,
        name,
        organization: letter.organization,
        by: letter.by,
        branding: &branding,
        link: &format!("{}{}", realm.issuer, letter.path),
        until: letter.until,
    }))
}

/// Tells a person that something about their account changed.
pub(super) fn notice(
    state: &AppState,
    realm: &Realm,
    headers: &HeaderMap,
    user: &RealmUser,
    kind: Kind,
) {
    send(
        state,
        realm,
        None,
        &Letter {
            kind,
            to: &user.email,
            language: language(headers),
            path: "/account",
            until: None,
            organization: None,
            by: None,
        },
    );
}

/// A link for `email`, unless one was sent just now.
async fn create_link(
    state: &AppState,
    realm: &Realm,
    kind: LinkKind,
    email: &str,
    user: Option<Uuid>,
    pending: Option<&(AuthRequest, Client)>,
    hours: i64,
) -> ApiResult<Option<(String, OffsetDateTime)>> {
    let now = clock::now();
    let token = Token::generate();
    let expires_at = now + Duration::hours(hours);
    let link = RealmLink {
        token_hash: token.hash,
        realm_id: realm.id,
        kind,
        email: email.to_owned(),
        user_id: user,
        client_id: pending.map(|(_, client)| client.id),
        request_id: pending.map(|(request, _)| request.id),
        org_id: None,
        roles: Vec::new(),
        created_by: None,
        created_at: now,
        expires_at,
    };
    let created = state
        .realms
        .create_realm_link_unless_since(&link, now - COOLDOWN)
        .await?;
    Ok(created.then_some((token.secret, expires_at)))
}

/// An address, and the pending request of the page.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct AddressBody {
    email: String,
    #[serde(default)]
    request: Option<Uuid>,
}

/// Runs `work` after the answer, so that its duration tells nothing.
fn afterwards(work: impl Future<Output = ApiResult<()>> + Send + 'static) {
    tokio::spawn(async move {
        if let Err(error) = work.await {
            tracing::error!(?error, "link by mail");
        }
    });
}

/// Starts the creation of an account.
pub(super) async fn sign_up(
    State(state): State<AppStateRef>,
    headers: HeaderMap,
    Json(body): Json<AddressBody>,
) -> ApiResult<StatusCode> {
    let realm = realm(&state, &headers).await?;
    if !realm.sign_up || state.mail.is_none() {
        return Err(refused());
    }
    let email =
        normalize_email(&body.email).ok_or_else(|| ApiError::bad_request("an e-mail address"))?;
    let pending = signin::pending(&state, &realm, &headers, body.request).await?;
    let language = language(&headers);
    afterwards(async move {
        let user = state.realms.realm_user_by_email(realm.id, &email).await?;
        let kind = if user.is_some() {
            Kind::Exists
        } else {
            Kind::SignUp
        };
        let created = create_link(
            &state,
            &realm,
            LinkKind::SignUp,
            &email,
            user.as_ref().map(|u| u.id),
            pending.as_ref(),
            SIGN_UP_HOURS,
        )
        .await?;
        if let Some((token, until)) = created {
            let path = if user.is_some() {
                "/sign-in".to_owned()
            } else {
                format!("/invitation?token={token}")
            };
            send(
                &state,
                &realm,
                pending.as_ref().map(|(_, client)| client),
                &Letter {
                    kind,
                    to: &email,
                    language,
                    path: &path,
                    until: Some(until),
                    organization: None,
                    by: None,
                },
            );
        }
        Ok(())
    });
    Ok(StatusCode::NO_CONTENT)
}

/// Asks for a link to regain access.
pub(super) async fn reset_request(
    State(state): State<AppStateRef>,
    headers: HeaderMap,
    Json(body): Json<AddressBody>,
) -> ApiResult<StatusCode> {
    let realm = realm(&state, &headers).await?;
    if state.mail.is_none() {
        return Err(refused());
    }
    let email =
        normalize_email(&body.email).ok_or_else(|| ApiError::bad_request("an e-mail address"))?;
    let language = language(&headers);
    afterwards(async move {
        let Some(user) = state
            .realms
            .realm_user_by_email(realm.id, &email)
            .await?
            .filter(|u| u.disabled_at.is_none())
        else {
            return Ok(());
        };
        let created = create_link(
            &state,
            &realm,
            LinkKind::Reset,
            &email,
            Some(user.id),
            None,
            RESET_HOURS,
        )
        .await?;
        if let Some((token, until)) = created {
            send(
                &state,
                &realm,
                None,
                &Letter {
                    kind: Kind::Reset,
                    to: &email,
                    language,
                    path: &format!("/reset?token={token}"),
                    until: Some(until),
                    organization: None,
                    by: None,
                },
            );
        }
        Ok(())
    });
    Ok(StatusCode::NO_CONTENT)
}

/// Whom a link to regain access belongs to.
#[derive(Serialize)]
pub(super) struct ResetView {
    email: String,
    /// Whether a new passkey can be set (not past a second factor).
    passkey: bool,
    context: Context,
}

/// The link and its account, if it can be used.
async fn reset_link(
    state: &AppState,
    realm: &Realm,
    token: &str,
) -> ApiResult<(RealmLink, RealmUser)> {
    let link = link(state, realm, token, &[LinkKind::Reset]).await?;
    let user = match link.user_id {
        Some(id) => state.realms.realm_user(realm.id, id).await?,
        None => None,
    };
    // The address may have been changed since.
    let user = user
        .filter(|u| u.disabled_at.is_none() && u.email == link.email)
        .ok_or_else(ApiError::not_found)?;
    Ok((link, user))
}

pub(super) async fn reset_view(
    State(state): State<AppStateRef>,
    headers: HeaderMap,
    Query(query): Query<LinkQuery>,
) -> ApiResult<Json<ResetView>> {
    let realm = realm(&state, &headers).await?;
    let (link, user) = reset_link(&state, &realm, &query.token).await?;
    Ok(Json(ResetView {
        passkey: may_reset_passkey(&realm, &link, &user),
        email: user.email,
        context: signin::view(&state, &realm, None, None, None).await?,
    }))
}

/// An ordinary mail link cannot replace an enrolled factor when MFA is required.
fn may_reset_passkey(realm: &Realm, link: &RealmLink, user: &RealmUser) -> bool {
    !user.totp && (!realm.require_mfa || user.passkeys == 0 || link.created_by.is_some())
}

/// A new password with a link.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ResetPassword {
    token: String,
    password: String,
}

/// Sets a new password, confirms the address and ends all sessions; a second factor stays.
pub(super) async fn reset_password(
    State(state): State<AppStateRef>,
    headers: HeaderMap,
    Json(body): Json<ResetPassword>,
) -> ApiResult<StatusCode> {
    let realm = realm(&state, &headers).await?;
    if !realm.passwords {
        return Err(refused());
    }
    let (link, user) = reset_link(&state, &realm, &body.token).await?;
    password::check(&body.password, &user.email).map_err(weak)?;
    let hash = password::hash(body.password)
        .await
        .map_err(|e| ApiError::internal(&e))?;
    let user = confirmed(&state, &link, user).await?;
    state
        .realms
        .set_realm_password(user.id, Some(&hash), None)
        .await?;
    // Whoever had the account until now loses its Zero Trust sessions too (ADR-0112).
    state.realms.end_realm_sessions(user.id, None).await?;
    crate::api::config::zero_trust_revoked(&state).await;
    notice(&state, &realm, &headers, &user, Kind::PasswordChanged);
    Ok(StatusCode::NO_CONTENT)
}

/// Uses up the link; whoever has it reads the mails of the address.
async fn confirmed(
    state: &AppState,
    link: &RealmLink,
    mut user: RealmUser,
) -> ApiResult<RealmUser> {
    if !state.realms.take_realm_link(&link.token_hash).await? {
        return Err(ApiError::not_found());
    }
    if !user.email_verified {
        user.email_verified = true;
        state.realms.update_realm_user(&user, None).await?;
    }
    Ok(user)
}

/// The token of a link.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct TokenBody {
    token: String,
}

pub(super) async fn reset_passkey_start(
    State(state): State<AppStateRef>,
    headers: HeaderMap,
    Json(body): Json<TokenBody>,
) -> ApiResult<Json<Started>> {
    let realm = realm(&state, &headers).await?;
    let (link, user) = reset_link(&state, &realm, &body.token).await?;
    if !may_reset_passkey(&realm, &link, &user) {
        return Err(refused());
    }
    let (challenge, registration) = webauthn(&realm)?.start_passkey_registration(
        user.id,
        &user.email,
        &user.display_name,
        None,
    )?;
    let ceremony_id = state.realm_ceremonies.insert(Ceremony::Reset {
        realm: realm.id,
        state: Box::new(registration),
        link: link.token_hash,
        user: user.id,
    })?;
    Ok(Json(Started {
        ceremony_id,
        options: discoverable(challenge)?,
    }))
}

/// Adds the new passkey and ends all sessions.
pub(super) async fn reset_passkey_finish(
    State(state): State<AppStateRef>,
    headers: HeaderMap,
    Json(body): Json<Registered>,
) -> ApiResult<Response> {
    let realm = realm(&state, &headers).await?;
    let Some(Ceremony::Reset {
        realm: of,
        state: started,
        link,
        user,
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
    let found = state
        .realms
        .realm_user(realm.id, user)
        .await?
        .filter(|u| {
            may_reset_passkey(&realm, &link, u) && u.disabled_at.is_none() && u.email == link.email
        })
        .ok_or_else(refused)?;
    let user = confirmed(&state, &link, found).await?;
    state.realms.end_realm_sessions(user.id, None).await?;
    crate::api::config::zero_trust_revoked(&state).await;
    state
        .realms
        .add_realm_passkey(&stored(user.id, "Passkey".into(), &passkey)?)
        .await?;
    notice(&state, &realm, &headers, &user, Kind::PasskeyAdded);
    signin::complete(
        &state,
        &realm,
        &headers,
        signin::Destination::account(None),
        &user,
        crate::realm::Method::Passkey,
        false,
    )
    .await
}

/// Asks to change the own address: the new one gets a link.
pub(super) async fn email_request(
    State(state): State<AppStateRef>,
    headers: HeaderMap,
    Json(body): Json<AddressBody>,
) -> ApiResult<StatusCode> {
    let (realm, _, user) = account::recently(&state, &headers).await?;
    if state.mail.is_none() {
        return Err(refused());
    }
    let email =
        normalize_email(&body.email).ok_or_else(|| ApiError::bad_request("an e-mail address"))?;
    let language = language(&headers);
    afterwards(async move {
        if state
            .realms
            .realm_user_by_email(realm.id, &email)
            .await?
            .is_some()
        {
            return Ok(());
        }
        let created = create_link(
            &state,
            &realm,
            LinkKind::Email,
            &email,
            Some(user.id),
            None,
            EMAIL_HOURS,
        )
        .await?;
        if let Some((token, until)) = created {
            send(
                &state,
                &realm,
                None,
                &Letter {
                    kind: Kind::Email,
                    to: &email,
                    language,
                    path: &format!("/email?token={token}"),
                    until: Some(until),
                    organization: None,
                    by: None,
                },
            );
        }
        Ok(())
    });
    Ok(StatusCode::NO_CONTENT)
}

/// The address a link confirms.
#[derive(Serialize)]
pub(super) struct EmailView {
    email: String,
}

pub(super) async fn email_view(
    State(state): State<AppStateRef>,
    headers: HeaderMap,
    Query(query): Query<LinkQuery>,
) -> ApiResult<Json<EmailView>> {
    let realm = realm(&state, &headers).await?;
    let link = link(&state, &realm, &query.token, &[LinkKind::Email]).await?;
    Ok(Json(EmailView { email: link.email }))
}

/// Confirms the new address; the old one is told.
pub(super) async fn email_confirm(
    State(state): State<AppStateRef>,
    headers: HeaderMap,
    Json(body): Json<TokenBody>,
) -> ApiResult<StatusCode> {
    let realm = realm(&state, &headers).await?;
    let link = link(&state, &realm, &body.token, &[LinkKind::Email]).await?;
    let user = match link.user_id {
        Some(id) => state.realms.realm_user(realm.id, id).await?,
        None => None,
    };
    let old = user
        .filter(|u| u.disabled_at.is_none())
        .ok_or_else(ApiError::not_found)?;
    if !state.realms.take_realm_link(&link.token_hash).await? {
        return Err(ApiError::not_found());
    }
    let mut user = old.clone();
    user.email = link.email;
    user.email_verified = true;
    match state.realms.update_realm_user(&user, None).await {
        Ok(()) => {}
        // Somebody took the address since; do not tell.
        Err(StoreError::Conflict) => return Err(ApiError::not_found()),
        Err(e) => return Err(e.into()),
    }
    notice(&state, &realm, &headers, &old, Kind::EmailChanged);
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    #[test]
    fn languages_come_from_the_header() {
        use super::{Language, language};
        let mut headers = axum::http::HeaderMap::new();
        assert_eq!(language(&headers), Language::En);
        headers.insert("accept-language", "de".parse().unwrap());
        assert_eq!(language(&headers), Language::De);
    }
}
