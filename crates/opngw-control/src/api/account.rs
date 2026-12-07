//! Setup, sign-in with passkeys, sessions and the own account.

use axum::Json;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use utoipa::ToSchema;
use uuid::Uuid;
use webauthn_rs::prelude::{
    CredentialID, Passkey, PublicKeyCredential, RegisterPublicKeyCredential,
};

use super::{ApiError, ApiResult, AppState, AppStateRef, Authed};
use crate::audit::AuditEntry;
use crate::auth::{self, Ceremony, Token};
use crate::clock;
use crate::domain::{
    Actor, OrgRole, Organization, Permission, Scope, Surface, Tenant, TenantRole, User,
    normalize_email,
};
use crate::store::{Bootstrap, Session, SessionMfa, StoredPasskey};

// ----------------------------------------------------------------------------- DTOs

/// Whether the installation still needs its initial setup.
#[derive(Serialize, ToSchema)]
pub struct SetupStatus {
    /// `true` until the first user exists.
    pub required: bool,
}

/// Start of the initial setup.
#[derive(Deserialize, ToSchema)]
pub struct SetupStart {
    /// One-time setup token logged by `opngw-control` when it was created (first start) or
    /// printed by `opngw-control setup-token --rotate`.
    pub token: String,
    /// E-mail of the first user (super admin).
    pub email: String,
    /// Display name.
    pub display_name: String,
    /// Name of the first organization.
    pub organization_name: String,
}

/// A started WebAuthn ceremony.
#[derive(Serialize, ToSchema)]
pub struct CeremonyStarted {
    /// Pass back to the matching `finish` endpoint.
    pub ceremony_id: Uuid,
    /// `PublicKeyCredentialCreationOptions` or `…RequestOptions` for `navigator.credentials`.
    #[schema(value_type = Object)]
    pub options: serde_json::Value,
}

/// Completion of a registration ceremony.
#[derive(Deserialize, ToSchema)]
pub struct RegistrationFinish {
    /// From [`CeremonyStarted`].
    pub ceremony_id: Uuid,
    /// Result of `navigator.credentials.create()`.
    #[schema(value_type = Object)]
    pub credential: RegisterPublicKeyCredential,
}

/// Start of a sign-in.
#[derive(Deserialize, ToSchema)]
pub struct LoginStart {
    /// E-mail address.
    pub email: String,
    /// Passkey fallback for platform admins bound to the platform IdP (`/login/passkey`).
    #[serde(default)]
    pub fallback: bool,
    /// "Stay signed in": long session lifetimes (`[sessions] persistent_*`).
    #[serde(default)]
    pub stay_signed_in: bool,
}

/// How the sign-in continues.
#[derive(Serialize, ToSchema)]
#[serde(tag = "method", rename_all = "snake_case")]
pub enum LoginStarted {
    /// Passkey ceremony: call `navigator.credentials.get` and `/auth/login/finish`.
    Passkey {
        /// Pass back to `/auth/login/finish`.
        ceremony_id: Uuid,
        /// `PublicKeyCredentialRequestOptions`.
        #[schema(value_type = Object)]
        options: serde_json::Value,
    },
    /// The account must sign in with its identity provider: send the browser there.
    Sso {
        /// Authorization URL of the IdP.
        redirect: String,
        /// Keep in the browser (an HTTP-only cookie) and pass back as `browser` when finishing.
        state: String,
    },
}

/// Whether an account bound to `idp` may use passkeys: platform-bound accounts only through the
/// fallback link; tenant-bound accounts never.
async fn passkeys_allowed(state: &AppState, user: &User, fallback: bool) -> ApiResult<bool> {
    let Some(idp) = user.sso_idp_id else {
        return Ok(true);
    };
    let platform = state
        .sso
        .idp(idp)
        .await?
        .is_some_and(|(i, _)| i.tenant_id.is_none());
    Ok(fallback && platform)
}

/// Completion of a sign-in.
#[derive(Deserialize, ToSchema)]
pub struct LoginFinish {
    /// From [`CeremonyStarted`].
    pub ceremony_id: Uuid,
    /// Result of `navigator.credentials.get()`.
    #[schema(value_type = Object)]
    pub credential: PublicKeyCredential,
}

/// Start of an additional passkey registration.
#[derive(Deserialize, ToSchema)]
pub struct PasskeyStart {
    /// Label, e.g. "MacBook" or "YubiKey".
    pub name: String,
}

/// A registered passkey.
#[derive(Serialize, ToSchema)]
pub struct PasskeyInfo {
    /// Id.
    pub id: Uuid,
    /// Label.
    pub name: String,
    /// Registration time.
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    /// Last sign-in with this passkey.
    #[serde(with = "time::serde::rfc3339::option")]
    pub last_used_at: Option<OffsetDateTime>,
}

/// A tenant visible to the user, with the effective role.
#[derive(Serialize, ToSchema)]
pub struct MeTenant {
    /// Tenant.
    pub tenant: Tenant,
    /// Effective role (explicit or through the organization); `None` for read-only org roles.
    pub role: Option<TenantRole>,
}

/// An organization visible to the user.
#[derive(Serialize, ToSchema)]
pub struct MeOrganization {
    /// Organization.
    pub organization: Organization,
    /// Role in the organization, if any.
    pub role: Option<OrgRole>,
    /// Tenants the user can open.
    pub tenants: Vec<MeTenant>,
}

/// The signed-in user (drives the tenant switcher).
#[derive(Serialize, ToSchema)]
pub struct Me {
    /// User.
    pub user: User,
    /// Organizations and tenants.
    pub organizations: Vec<MeOrganization>,
}

// ----------------------------------------------------------------------------- helpers

fn options(value: impl Serialize) -> ApiResult<serde_json::Value> {
    serde_json::to_value(value).map_err(|_| ApiError::bad_request("cannot encode options"))
}

fn store_ceremony(state: &AppState, ceremony: Ceremony) -> ApiResult<Uuid> {
    state
        .ceremonies
        .insert(ceremony)
        .ok_or_else(|| ApiError::unavailable("too many pending sign-ins, retry later"))
}

fn text(value: &str, field: &str) -> ApiResult<String> {
    let value = value.trim();
    if value.is_empty() || value.chars().count() > 100 {
        return Err(ApiError::bad_request(format!(
            "{field} must have 1–100 characters"
        )));
    }
    Ok(value.to_owned())
}

/// Derives a slug from a name (`"Acme GmbH"` → `"acme-gmbh"`).
pub(super) fn slugify(name: &str) -> String {
    let mut slug = String::new();
    for c in name.to_lowercase().chars() {
        if c.is_ascii_alphanumeric() {
            slug.push(c);
        } else if !slug.ends_with('-') && !slug.is_empty() {
            slug.push('-');
        }
    }
    let slug = slug.trim_end_matches('-');
    let slug: String = slug.chars().take(63).collect();
    if slug.is_empty() {
        "org".to_owned()
    } else {
        slug.trim_end_matches('-').to_owned()
    }
}

pub(super) fn stored_passkey(
    user: Uuid,
    name: &str,
    passkey: &Passkey,
) -> ApiResult<StoredPasskey> {
    Ok(StoredPasskey {
        id: Uuid::now_v7(),
        user_id: user,
        name: name.to_owned(),
        credential_id: URL_SAFE_NO_PAD.encode(passkey.cred_id()),
        credential: serde_json::to_string(passkey)
            .map_err(|_| ApiError::bad_request("cannot encode passkey"))?,
        created_at: clock::now(),
        last_used_at: None,
    })
}

/// Creates a session and returns the response headers that set its cookie, and its MFA state
/// (ADR-0163 §5): an enrolled account waits for the app's approval (unless `recovery`), a required
/// one without an app may only enroll.
pub(super) async fn start_session(
    state: &AppState,
    user: Uuid,
    persistent: bool,
    request: &HeaderMap,
    recovery: bool,
) -> ApiResult<(HeaderMap, Option<SessionMfa>)> {
    let mfa = super::mfa::session_state(state, user, recovery).await?;
    let token = Token::generate();
    let now = clock::now();
    let (lifetime, _) = state.sessions.limits(persistent);
    state
        .store
        .create_session(
            &Session {
                token_hash: token.hash.clone(),
                user_id: user,
                expires_at: now + lifetime,
                last_seen_at: now,
                created_at: now,
                persistent,
                surface: state.surface,
                mfa,
            },
            AuditEntry::new(Some(user), "session.create", format!("user:{user}")).after(
                serde_json::json!({ "persistent": persistent, "mfa": mfa.map(SessionMfa::as_str) }),
            ),
        )
        .await?;
    if mfa == Some(SessionMfa::Challenge) {
        super::mfa::start(state, user, &token.hash, request).await?;
    }
    let mut headers = HeaderMap::new();
    let cookie = auth::session_cookie(&token.secret, lifetime.whole_seconds());
    if let Ok(value) = HeaderValue::from_str(&cookie) {
        headers.insert(header::SET_COOKIE, value);
    }
    Ok((headers, mfa))
}

/// The answer of a sign-in: the account, and `"mfa": "challenge" | "enroll"` while the session is
/// incomplete.
#[derive(Serialize)]
struct SignedIn {
    #[serde(flatten)]
    me: Me,
    #[serde(skip_serializing_if = "Option::is_none")]
    mfa: Option<&'static str>,
}

/// Starts a session and answers with the account (ADR-0163 §5: and its MFA state).
pub(super) async fn signed_in(
    state: &AppState,
    user: Uuid,
    persistent: bool,
    request: &HeaderMap,
    recovery: bool,
) -> ApiResult<Response> {
    let (headers, mfa) = start_session(state, user, persistent, request, recovery).await?;
    let body = SignedIn {
        me: me_view(state, user).await?,
        mfa: mfa.map(SessionMfa::as_str),
    };
    Ok((headers, Json(body)).into_response())
}

/// Builds the [`Me`] view of an actor.
pub(super) async fn me_of(state: &AppState, actor: &Actor) -> ApiResult<Me> {
    let orgs = if actor.is_platform_admin() {
        state.store.organizations().await?
    } else {
        let mut ids: Vec<Uuid> = actor.orgs.iter().map(|m| m.organization_id).collect();
        ids.extend(actor.tenants.iter().map(|m| m.organization_id));
        ids.sort_unstable();
        ids.dedup();
        let mut orgs = Vec::with_capacity(ids.len());
        for id in ids {
            if let Some(org) = state.store.organization(id).await? {
                orgs.push(org);
            }
        }
        orgs
    };
    let mut organizations = Vec::with_capacity(orgs.len());
    for organization in orgs {
        let org = organization.id;
        let all = actor.can(Permission::ConfigRead, Scope::Org(org));
        let tenants = state
            .store
            .tenants(org)
            .await?
            .into_iter()
            .filter_map(|tenant| {
                let role = actor.tenant_role(org, tenant.id);
                (all || role.is_some()).then_some(MeTenant { tenant, role })
            })
            .collect();
        organizations.push(MeOrganization {
            role: actor.org_role(org),
            organization,
            tenants,
        });
    }
    Ok(Me {
        user: actor.user.clone(),
        organizations,
    })
}

/// [`Me`] of a user id (after sign-in).
pub(super) async fn me_view(state: &AppState, user: Uuid) -> ApiResult<Me> {
    let (user, orgs, tenants) = state
        .store
        .user_with_memberships(user)
        .await?
        .ok_or_else(ApiError::not_found)?;
    me_of(
        state,
        &Actor {
            platform: state.surface == Surface::Platform,
            user,
            orgs,
            tenants,
            grant: None,
        },
    )
    .await
}

// ----------------------------------------------------------------------------- setup

/// Whether the initial setup is still required.
#[utoipa::path(get, path = "/api/v1/setup", tag = "account", responses((status = 200, body = SetupStatus)))]
pub async fn setup_status(State(state): State<AppStateRef>) -> ApiResult<Json<SetupStatus>> {
    Ok(Json(SetupStatus {
        required: state.store.user_count().await? == 0,
    }))
}

/// Starts the initial setup: validates the setup token and returns passkey creation options.
#[utoipa::path(post, path = "/api/v1/setup/start", tag = "account", request_body = SetupStart,
    responses((status = 200, body = CeremonyStarted), (status = 403, body = super::ErrorBody)))]
pub async fn setup_start(
    State(state): State<AppStateRef>,
    Json(body): Json<SetupStart>,
) -> ApiResult<Json<CeremonyStarted>> {
    // Only the token's hash is stored (it survives restarts); a timing difference of the
    // comparison can only reveal a prefix of the hash.
    let presented = auth::hash_token(body.token.trim());
    let valid = state
        .store
        .setup_token()
        .await?
        .is_some_and(|(hash, _)| hash == presented);
    if !valid || state.store.user_count().await? != 0 {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "setup",
            "setup is not possible",
        ));
    }
    let email =
        normalize_email(&body.email).ok_or_else(|| ApiError::bad_request("invalid e-mail"))?;
    let display_name = text(&body.display_name, "display_name")?;
    let organization_name = text(&body.organization_name, "organization_name")?;
    let user_id = Uuid::now_v7();
    let (challenge, reg) =
        state
            .webauthn
            .start_passkey_registration(user_id, &email, &display_name, None)?;
    let ceremony_id = store_ceremony(
        &state,
        Ceremony::Setup {
            state: reg,
            user_id,
            email,
            display_name,
            organization_name,
        },
    )?;
    Ok(Json(CeremonyStarted {
        ceremony_id,
        options: options(challenge)?,
    }))
}

/// Completes the setup: creates user, organization, default tenant and signs the user in.
#[utoipa::path(post, path = "/api/v1/setup/finish", tag = "account", request_body = RegistrationFinish,
    responses((status = 200, body = Me, description = "Signed in; sets the session cookie")))]
pub async fn setup_finish(
    State(state): State<AppStateRef>,
    request: HeaderMap,
    Json(body): Json<RegistrationFinish>,
) -> ApiResult<Response> {
    let Some(Ceremony::Setup {
        state: reg,
        user_id,
        email,
        display_name,
        organization_name,
    }) = state.ceremonies.take(body.ceremony_id)
    else {
        return Err(ApiError::bad_request("unknown or expired ceremony"));
    };
    let passkey = state
        .webauthn
        .finish_passkey_registration(&body.credential, &reg)?;
    let now = clock::now();
    let organization = Organization {
        id: Uuid::now_v7(),
        slug: slugify(&organization_name),
        name: organization_name,
        created_at: now,
    };
    let data = Bootstrap {
        passkey: stored_passkey(user_id, "Initial passkey", &passkey)?,
        tenant: Tenant {
            id: Uuid::now_v7(),
            organization_id: organization.id,
            name: "Default".to_owned(),
            slug: "default".to_owned(),
            created_at: now,
            region: None,
        },
        organization,
        user: User {
            id: user_id,
            email,
            display_name,
            super_admin: true,
            platform_admin: true,
            sso_idp_id: None,
            created_at: now,
        },
    };
    // Also deletes the setup token.
    state.store.bootstrap(&data).await?;
    tracing::info!(user = %data.user.id, "initial setup completed");
    signed_in(&state, user_id, true, &request, false).await
}

// ----------------------------------------------------------------------------- sign-in

fn parse_passkeys(stored: &[StoredPasskey]) -> Vec<(Uuid, Passkey)> {
    stored
        .iter()
        .filter_map(|p| serde_json::from_str(&p.credential).ok().map(|k| (p.id, k)))
        .collect()
}

/// Starts a passkey sign-in for an e-mail address.
#[utoipa::path(post, path = "/api/v1/auth/login/start", tag = "account", request_body = LoginStart,
    responses((status = 200, body = LoginStarted), (status = 401, body = super::ErrorBody)))]
pub async fn login_start(
    State(state): State<AppStateRef>,
    Json(body): Json<LoginStart>,
) -> ApiResult<Json<LoginStarted>> {
    let email = normalize_email(&body.email).ok_or_else(ApiError::sign_in_failed)?;
    let Some(user) = state.store.user_by_email(&email).await? else {
        // An unknown address of a verified domain with a home tenant signs in through that
        // tenant's IdP and becomes a member (ADR-0043); others get the neutral answer.
        if state.surface == Surface::Tenant
            && let Some(idp) = home_idp(&state, &email).await?
        {
            let (redirect, state) =
                super::sso::start(&state, None, &email, idp, body.stay_signed_in).await?;
            return Ok(Json(LoginStarted::Sso { redirect, state }));
        }
        return Err(ApiError::sign_in_failed());
    };
    // The platform console is for platform admins only.
    if state.surface == Surface::Platform && !user.platform_admin {
        return Err(ApiError::sign_in_failed());
    }
    if let Some(idp) = user.sso_idp_id
        && !passkeys_allowed(&state, &user, body.fallback).await?
    {
        let (redirect, state) =
            super::sso::start(&state, Some(user.id), &email, idp, body.stay_signed_in).await?;
        return Ok(Json(LoginStarted::Sso { redirect, state }));
    }
    let keys: Vec<Passkey> = parse_passkeys(&state.store.passkeys(user.id).await?)
        .into_iter()
        .map(|(_, k)| k)
        .collect();
    if keys.is_empty() {
        return Err(ApiError::sign_in_failed());
    }
    let (challenge, auth_state) = state.webauthn.start_passkey_authentication(&keys)?;
    let ceremony_id = store_ceremony(
        &state,
        Ceremony::Login {
            state: auth_state,
            user_id: user.id,
            persistent: body.stay_signed_in,
        },
    )?;
    Ok(Json(LoginStarted::Passkey {
        ceremony_id,
        options: options(challenge)?,
    }))
}

/// The IdP of the home tenant of the address's verified domain, if just-in-time members are set
/// up for it.
async fn home_idp(state: &AppState, email: &str) -> ApiResult<Option<Uuid>> {
    let Some(domain) = crate::domains::of_email(email) else {
        return Ok(None);
    };
    let Some(tenant) = state
        .store
        .verified_domain(domain)
        .await?
        .filter(|d| d.tenant_role.is_some())
        .and_then(|d| d.tenant_id)
    else {
        return Ok(None);
    };
    Ok(state.sso.idp_of(Some(tenant)).await?.map(|idp| idp.id))
}

/// Completes a sign-in (user verification is required, so a passkey counts as MFA).
#[utoipa::path(post, path = "/api/v1/auth/login/finish", tag = "account", request_body = LoginFinish,
    responses((status = 200, body = Me, description = "Signed in; sets the session cookie"),
              (status = 401, body = super::ErrorBody)))]
pub async fn login_finish(
    State(state): State<AppStateRef>,
    request: HeaderMap,
    Json(body): Json<LoginFinish>,
) -> ApiResult<Response> {
    let Some(Ceremony::Login {
        state: auth_state,
        user_id,
        persistent,
    }) = state.ceremonies.take(body.ceremony_id)
    else {
        return Err(ApiError::sign_in_failed());
    };
    let result = state
        .webauthn
        .finish_passkey_authentication(&body.credential, &auth_state)
        .map_err(|_| ApiError::sign_in_failed())?;
    let stored = state.store.passkeys(user_id).await?;
    let (id, mut key) = parse_passkeys(&stored)
        .into_iter()
        .find(|(_, k)| k.cred_id() == result.cred_id())
        .ok_or_else(ApiError::sign_in_failed)?;
    key.update_credential(&result);
    let credential = serde_json::to_string(&key).map_err(|_| ApiError::sign_in_failed())?;
    state
        .store
        .update_passkey(id, &credential, clock::now())
        .await?;
    signed_in(&state, user_id, persistent, &request, false).await
}

/// Signs out the current session.
#[utoipa::path(post, path = "/api/v1/auth/logout", tag = "account", responses((status = 204)))]
pub async fn logout(State(state): State<AppStateRef>, authed: Authed) -> ApiResult<Response> {
    state.store.delete_session(&authed.token_hash).await?;
    Ok(cleared())
}

/// Signs out all sessions of the current user.
#[utoipa::path(post, path = "/api/v1/auth/logout-everywhere", tag = "account", responses((status = 204)))]
pub async fn logout_everywhere(
    State(state): State<AppStateRef>,
    authed: Authed,
) -> ApiResult<Response> {
    let user = authed.actor.user.id;
    state
        .store
        .delete_user_sessions(
            user,
            AuditEntry::new(Some(user), "session.revoke_all", format!("user:{user}")),
        )
        .await?;
    Ok(cleared())
}

fn cleared() -> Response {
    let mut response = StatusCode::NO_CONTENT.into_response();
    if let Ok(value) = HeaderValue::from_str(&auth::clear_session_cookie()) {
        response.headers_mut().insert(header::SET_COOKIE, value);
    }
    response
}

// ----------------------------------------------------------------------------- account

/// The signed-in user with organizations and tenants.
#[utoipa::path(get, path = "/api/v1/me", tag = "account", responses((status = 200, body = Me)))]
pub async fn me(State(state): State<AppStateRef>, authed: Authed) -> ApiResult<Json<Me>> {
    Ok(Json(me_of(&state, &authed.actor).await?))
}

/// Passkeys of the signed-in user.
#[utoipa::path(get, path = "/api/v1/me/passkeys", tag = "account", responses((status = 200, body = Vec<PasskeyInfo>)))]
pub async fn passkeys(
    State(state): State<AppStateRef>,
    authed: Authed,
) -> ApiResult<Json<Vec<PasskeyInfo>>> {
    let keys = state.store.passkeys(authed.actor.user.id).await?;
    Ok(Json(
        keys.into_iter()
            .map(|k| PasskeyInfo {
                id: k.id,
                name: k.name,
                created_at: k.created_at,
                last_used_at: k.last_used_at,
            })
            .collect(),
    ))
}

/// Starts registering an additional passkey.
#[utoipa::path(post, path = "/api/v1/me/passkeys/start", tag = "account", request_body = PasskeyStart,
    responses((status = 200, body = CeremonyStarted)))]
pub async fn passkey_start(
    State(state): State<AppStateRef>,
    authed: Authed,
    Json(body): Json<PasskeyStart>,
) -> ApiResult<Json<CeremonyStarted>> {
    let user = &authed.actor.user;
    let name = text(&body.name, "name")?;
    let exclude: Vec<CredentialID> = parse_passkeys(&state.store.passkeys(user.id).await?)
        .into_iter()
        .map(|(_, k)| k.cred_id().clone())
        .collect();
    let (challenge, reg) = state.webauthn.start_passkey_registration(
        user.id,
        &user.email,
        &user.display_name,
        Some(exclude),
    )?;
    let ceremony_id = store_ceremony(
        &state,
        Ceremony::AddPasskey {
            state: reg,
            user_id: user.id,
            name,
        },
    )?;
    Ok(Json(CeremonyStarted {
        ceremony_id,
        options: options(challenge)?,
    }))
}

/// Completes registering an additional passkey.
#[utoipa::path(post, path = "/api/v1/me/passkeys/finish", tag = "account", request_body = RegistrationFinish,
    responses((status = 200, body = PasskeyInfo)))]
pub async fn passkey_finish(
    State(state): State<AppStateRef>,
    authed: Authed,
    Json(body): Json<RegistrationFinish>,
) -> ApiResult<Json<PasskeyInfo>> {
    let user = authed.actor.user.id;
    let Some(Ceremony::AddPasskey {
        state: reg,
        user_id,
        name,
    }) = state.ceremonies.take(body.ceremony_id)
    else {
        return Err(ApiError::bad_request("unknown or expired ceremony"));
    };
    if user_id != user {
        return Err(ApiError::forbidden());
    }
    let passkey = state
        .webauthn
        .finish_passkey_registration(&body.credential, &reg)?;
    let stored = stored_passkey(user, &name, &passkey)?;
    state
        .store
        .add_passkey(
            &stored,
            AuditEntry::new(Some(user), "passkey.add", format!("passkey:{}", stored.id)),
        )
        .await?;
    Ok(Json(PasskeyInfo {
        id: stored.id,
        name: stored.name,
        created_at: stored.created_at,
        last_used_at: None,
    }))
}

/// Removes a passkey (not the last one).
#[utoipa::path(delete, path = "/api/v1/me/passkeys/{id}", tag = "account",
    params(("id" = Uuid, Path)), responses((status = 204), (status = 422, body = super::ErrorBody)))]
pub async fn passkey_delete(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    let user = authed.actor.user.id;
    state
        .store
        .delete_passkey(
            user,
            id,
            AuditEntry::new(Some(user), "passkey.remove", format!("passkey:{id}")),
        )
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::slugify;

    #[test]
    fn slugs() {
        assert_eq!(slugify("Acme GmbH"), "acme-gmbh");
        assert_eq!(slugify("  Ümlaut & Co. "), "mlaut-co");
        assert_eq!(slugify("!!!"), "org");
    }
}

// ----------------------------------------------------------------------------- recovery codes

/// Number of codes per set.
const RECOVERY_CODES: usize = 10;

/// A fresh set of recovery codes, shown exactly once.
#[derive(Serialize, ToSchema)]
pub struct RecoveryCodes {
    /// Codes in the form `XXXX-XXXX-XXXX-XXXX`; each works once.
    pub codes: Vec<String>,
}

/// Remaining recovery codes.
#[derive(Serialize, ToSchema)]
pub struct RecoveryStatus {
    /// Unused codes.
    pub remaining: i64,
}

/// Sign-in with a recovery code.
#[derive(Deserialize, ToSchema)]
pub struct RecoveryLogin {
    /// E-mail address.
    pub email: String,
    /// One of the recovery codes (dashes and case are ignored).
    pub code: String,
    /// "Stay signed in".
    #[serde(default)]
    pub stay_signed_in: bool,
}

fn normalize_code(code: &str) -> String {
    code.chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|c| c.to_ascii_uppercase())
        .collect()
}

/// Generates a new set of recovery codes; previous codes stop working.
#[utoipa::path(post, path = "/api/v1/me/recovery-codes", tag = "account",
    responses((status = 200, body = RecoveryCodes)))]
pub async fn generate_recovery_codes(
    State(state): State<AppStateRef>,
    authed: Authed,
) -> ApiResult<Json<RecoveryCodes>> {
    let user = authed.actor.user.id;
    let codes: Vec<String> = (0..RECOVERY_CODES).map(|_| auth::recovery_code()).collect();
    let hashes: Vec<Vec<u8>> = codes
        .iter()
        .map(|c| auth::hash_token(&normalize_code(c)))
        .collect();
    let entry = AuditEntry::new(
        Some(user),
        "recovery_codes.generate",
        format!("user:{user}"),
    );
    state
        .store
        .replace_recovery_codes(user, &hashes, entry)
        .await?;
    Ok(Json(RecoveryCodes { codes }))
}

/// How many recovery codes are left.
#[utoipa::path(get, path = "/api/v1/me/recovery-codes", tag = "account",
    responses((status = 200, body = RecoveryStatus)))]
pub async fn recovery_status(
    State(state): State<AppStateRef>,
    authed: Authed,
) -> ApiResult<Json<RecoveryStatus>> {
    Ok(Json(RecoveryStatus {
        remaining: state
            .store
            .recovery_codes_left(authed.actor.user.id)
            .await?,
    }))
}

/// Signs in with a recovery code (for a lost passkey); the code is used up.
#[utoipa::path(post, path = "/api/v1/auth/recovery", tag = "account", request_body = RecoveryLogin,
    responses((status = 200, body = Me, description = "Signed in; sets the session cookie"),
              (status = 401, body = super::ErrorBody)))]
pub async fn recovery_login(
    State(state): State<AppStateRef>,
    request: HeaderMap,
    Json(body): Json<RecoveryLogin>,
) -> ApiResult<Response> {
    let email = normalize_email(&body.email).ok_or_else(ApiError::sign_in_failed)?;
    let user = state
        .store
        .user_by_email(&email)
        .await?
        .ok_or_else(ApiError::sign_in_failed)?;
    // Recovery codes are a passkey fallback; accounts bound to a tenant IdP recover there.
    if !passkeys_allowed(&state, &user, true).await?
        || (state.surface == Surface::Platform && !user.platform_admin)
    {
        return Err(ApiError::sign_in_failed());
    }
    let hash = auth::hash_token(&normalize_code(&body.code));
    let entry = AuditEntry::new(
        Some(user.id),
        "session.recovery",
        format!("user:{}", user.id),
    );
    if !state.store.use_recovery_code(user.id, &hash, entry).await? {
        return Err(ApiError::sign_in_failed());
    }
    tracing::warn!(user = %user.id, "signed in with a recovery code");
    signed_in(&state, user.id, body.stay_signed_in, &request, true).await
}

#[cfg(test)]
mod recovery_tests {
    use super::normalize_code;
    use crate::auth;

    #[test]
    fn codes_are_random_and_normalized() {
        let (a, b) = (auth::recovery_code(), auth::recovery_code());
        assert_ne!(a, b);
        assert_eq!(a.len(), 19);
        assert_eq!(
            normalize_code(&a.to_lowercase().replace('-', " ")),
            a.replace('-', "")
        );
    }
}

// ----------------------------------------------------------------------------- sessions

/// An active session of the current user.
#[derive(Serialize, ToSchema)]
pub struct SessionInfo {
    /// Identifier for revoking (hash of the token, not the token).
    pub id: String,
    /// Start.
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: time::OffsetDateTime,
    /// Last activity.
    #[serde(with = "time::serde::rfc3339")]
    pub last_seen_at: time::OffsetDateTime,
    /// Absolute expiry.
    #[serde(with = "time::serde::rfc3339")]
    pub expires_at: time::OffsetDateTime,
    /// "Stay signed in".
    pub persistent: bool,
    /// The session of this request.
    pub current: bool,
}

/// Active sessions of the current user.
#[utoipa::path(get, path = "/api/v1/account/sessions", tag = "account", responses((status = 200, body = Vec<SessionInfo>)))]
pub async fn sessions(
    State(state): State<AppStateRef>,
    authed: Authed,
) -> ApiResult<Json<Vec<SessionInfo>>> {
    let sessions = state.store.user_sessions(authed.actor.user.id).await?;
    Ok(Json(
        sessions
            .into_iter()
            .map(|s| SessionInfo {
                id: crate::audit::hex(&s.token_hash),
                created_at: s.created_at,
                last_seen_at: s.last_seen_at,
                expires_at: s.expires_at,
                persistent: s.persistent,
                current: s.token_hash == authed.token_hash,
            })
            .collect(),
    ))
}

/// Ends one of the current user's sessions (e.g. on a lost device).
#[utoipa::path(delete, path = "/api/v1/account/sessions/{id}", tag = "account",
    params(("id" = String, Path)), responses((status = 204)))]
pub async fn revoke_session(
    State(state): State<AppStateRef>,
    authed: Authed,
    axum::extract::Path(id): axum::extract::Path<String>,
) -> ApiResult<StatusCode> {
    let hash = (0..id.len())
        .step_by(2)
        .map(|i| {
            id.get(i..i + 2)
                .and_then(|b| u8::from_str_radix(b, 16).ok())
        })
        .collect::<Option<Vec<u8>>>()
        .filter(|h| h.len() == 32)
        .ok_or_else(ApiError::not_found)?;
    let user = authed.actor.user.id;
    let entry = AuditEntry::new(Some(user), "session.revoke", format!("user:{user}"));
    state.store.delete_user_session(user, &hash, entry).await?;
    Ok(StatusCode::NO_CONTENT)
}
