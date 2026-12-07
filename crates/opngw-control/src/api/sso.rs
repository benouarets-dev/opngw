//! Console single sign-on (PLAN §4.5): identity providers of the platform and of tenants,
//! bindings ("enforce"), and the end of an SSO sign-in.

use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::Response;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use super::account::signed_in;
use super::{ApiError, ApiResult, AppState, AppStateRef, Authed};
use crate::audit::AuditEntry;
use crate::clock;
use crate::domain::{OrgRole, Permission, Scope};
use crate::sso::oidc::{self, AuthRequest};
use crate::sso::saml::CertificateInfo;
use crate::sso::{
    BindResult, GroupDecision, GroupRole, IdentityProvider, ProviderConfig, SsoRequest,
};
use crate::store::BindTarget;

/// How long a started SSO sign-in stays valid.
const REQUEST_LIFETIME: time::Duration = time::Duration::minutes(10);

/// Identity provider settings as shown to admins.
#[derive(Debug, Serialize, ToSchema)]
pub struct IdpView {
    /// The configured IdP, if any.
    pub idp: Option<IdentityProvider>,
    /// Redirect URI to register at the IdP.
    pub redirect_uri: String,
    /// What a SAML identity provider has to know about opngw.
    pub saml: SamlService,
    /// Signing certificates of a SAML identity provider.
    pub certificates: Vec<CertificateInfo>,
}

/// opngw as SAML service provider.
#[derive(Debug, Serialize, ToSchema)]
pub struct SamlService {
    /// Entity id (audience).
    pub entity_id: String,
    /// Assertion consumer service URL (POST binding).
    pub acs_url: String,
    /// The same as metadata (XML).
    pub metadata: String,
}

/// Create or change the identity provider.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct IdpInput {
    /// Display name, e.g. "Entra ID".
    pub name: String,
    /// Protocol settings.
    pub config: ProviderConfig,
    /// Metadata of a SAML identity provider (XML); fills `entity_id`, `sso_url` and `certificates`.
    pub saml_metadata: Option<String>,
    /// OIDC client secret: absent = keep, empty = remove, otherwise replace.
    pub client_secret: Option<String>,
    /// Bind new members / new platform admins automatically.
    #[serde(default)]
    pub enforce_new: bool,
}

/// Which accounts to bind.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct BindInput {
    /// One account …
    pub user_id: Option<Uuid>,
    /// … or all members (all platform admins for the platform IdP).
    #[serde(default)]
    pub all: bool,
}

/// End of an SSO sign-in (from the console's callback).
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SsoFinish {
    /// `state` from the callback.
    pub state: String,
    /// The `state` the browser kept since the start (a cookie the console set): a sign-in
    /// started by someone else cannot be completed in this browser.
    pub browser: String,
    /// Authorization code.
    pub code: String,
}

/// End of a SAML sign-in (from the console's assertion consumer service).
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SamlFinish {
    /// `RelayState`.
    pub state: String,
    /// The `state` the browser kept since the start (see [`SsoFinish::browser`]).
    pub browser: String,
    /// `SAMLResponse`.
    pub response: String,
}

/// opngw as service provider of a tenant's (or the platform's) identity provider. The entity id does
/// not depend on the identity provider, so it can be registered before anything is saved.
fn saml_service(state: &AppState, tenant: Option<Uuid>) -> SamlService {
    let entity_id = match tenant {
        Some(tenant) => format!("{}/auth/saml/{tenant}", state.origin),
        None => format!("{}/auth/saml/platform", state.origin),
    };
    let acs_url = format!("{}/auth/saml/acs", state.origin);
    SamlService {
        metadata: opngw_saml::metadata::write(&entity_id, &acs_url),
        entity_id,
        acs_url,
    }
}

async fn idp_view(state: &AppState, tenant: Option<Uuid>) -> ApiResult<Json<IdpView>> {
    let idp = state.sso.idp_of(tenant).await?;
    let certificates = match idp.as_ref().map(|i| &i.config) {
        Some(ProviderConfig::Saml(config)) => config.certificate_infos(),
        _ => Vec::new(),
    };
    Ok(Json(IdpView {
        idp,
        redirect_uri: redirect_uri(state),
        saml: saml_service(state, tenant),
        certificates,
    }))
}

pub(super) fn redirect_uri(state: &AppState) -> String {
    format!("{}/auth/sso/callback", state.origin)
}

/// Permission check: tenant IdPs need member management, the platform IdP platform rights.
pub(super) async fn scope(
    state: &AppState,
    authed: &Authed,
    tenant: Option<Uuid>,
) -> ApiResult<(Option<Uuid>, Scope)> {
    let (org, scope) = match tenant {
        Some(t) => {
            let tenant = state
                .store
                .tenant(t)
                .await?
                .ok_or_else(ApiError::not_found)?;
            (
                Some(tenant.organization_id),
                Scope::Tenant {
                    org: tenant.organization_id,
                    tenant: t,
                },
            )
        }
        None => (None, Scope::Platform),
    };
    let permission = if tenant.is_some() {
        Permission::MembersManage
    } else {
        Permission::PlatformManage
    };
    authed.require(permission, scope)?;
    Ok((org, scope))
}

pub(super) fn entry(
    authed: &Authed,
    org: Option<Uuid>,
    tenant: Option<Uuid>,
    action: &'static str,
    subject: String,
) -> AuditEntry {
    let mut entry = AuditEntry::new(Some(authed.actor.user.id), action, subject);
    if let Some(org) = org {
        entry = entry.org(org);
    }
    if let Some(tenant) = tenant {
        entry = entry.tenant(tenant);
    }
    entry
}

async fn view(state: &AppState, authed: &Authed, tenant: Option<Uuid>) -> ApiResult<Json<IdpView>> {
    scope(state, authed, tenant).await?;
    idp_view(state, tenant).await
}

async fn save(
    state: &AppState,
    authed: &Authed,
    tenant: Option<Uuid>,
    mut input: IdpInput,
) -> ApiResult<Json<IdpView>> {
    let (org, _) = scope(state, authed, tenant).await?;
    let name = input.name.trim().to_owned();
    if name.is_empty() || name.len() > 64 {
        return Err(ApiError::bad_request("name must have 1 to 64 characters"));
    }
    if let ProviderConfig::Saml(config) = &mut input.config {
        if let Some(xml) = input
            .saml_metadata
            .as_deref()
            .filter(|x| !x.trim().is_empty())
        {
            let metadata = opngw_saml::metadata::read(xml)
                .map_err(|e| ApiError::bad_request(format!("metadata: {e}")))?;
            config.entity_id = metadata.entity_id;
            config.sso_url = metadata.sso_url;
            config.certificates = metadata.certificates;
        }
        config.normalize();
    }
    input.config.validate().map_err(ApiError::bad_request)?;
    let existing = state.sso.idp_of(tenant).await?;
    let id = existing.as_ref().map_or_else(Uuid::now_v7, |i| i.id);
    let secret = match input.client_secret.as_deref().map(str::trim) {
        None => None,
        Some("") => Some(None),
        Some(secret) => {
            let vault = state.vault.as_ref().ok_or_else(|| {
                ApiError::bad_request(
                    "storing client secrets needs [pki] master_key in control.toml",
                )
            })?;
            Some(Some(
                vault.seal(&format!("idp-secret:{id}"), secret.as_bytes())?,
            ))
        }
    };
    let now = clock::now();
    let idp = IdentityProvider {
        id,
        tenant_id: tenant,
        name,
        config: input.config,
        has_secret: false,
        enforce_new: input.enforce_new,
        created_at: existing.as_ref().map_or(now, |i| i.created_at),
        updated_at: now,
    };
    let audit = entry(authed, org, tenant, "sso.idp_save", format!("idp:{id}"))
        .after(serde_json::json!({ "name": idp.name, "protocol": idp.config.protocol(), "enforce_new": idp.enforce_new }));
    // Subjects of another identity provider mean other people: they are linked again.
    let reset_links = existing
        .as_ref()
        .is_some_and(|e| e.config.issuer() != idp.config.issuer());
    state.sso.save_idp(&idp, secret, reset_links, audit).await?;
    idp_view(state, tenant).await
}

async fn remove(state: &AppState, authed: &Authed, tenant: Option<Uuid>) -> ApiResult<StatusCode> {
    let (org, _) = scope(state, authed, tenant).await?;
    let idp = state
        .sso
        .idp_of(tenant)
        .await?
        .ok_or_else(ApiError::not_found)?;
    state
        .sso
        .delete_idp(
            idp.id,
            entry(
                authed,
                org,
                tenant,
                "sso.idp_delete",
                format!("idp:{}", idp.id),
            ),
        )
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn bind(
    state: &AppState,
    authed: &Authed,
    tenant: Option<Uuid>,
    input: BindInput,
) -> ApiResult<Json<BindResult>> {
    let (org, _) = scope(state, authed, tenant).await?;
    let idp = state
        .sso
        .idp_of(tenant)
        .await?
        .ok_or_else(ApiError::not_found)?;
    let target = match (input.user_id, input.all) {
        (Some(user), false) => BindTarget::User(user),
        (None, true) => BindTarget::All,
        _ => return Err(ApiError::bad_request("give either user_id or all")),
    };
    let audit = entry(authed, org, tenant, "sso.bind", format!("idp:{}", idp.id));
    Ok(Json(state.sso.bind(&idp, target, audit).await?))
}

async fn unbind(
    state: &AppState,
    authed: &Authed,
    tenant: Option<Uuid>,
    user: Uuid,
) -> ApiResult<StatusCode> {
    let (org, _) = scope(state, authed, tenant).await?;
    let idp = state
        .sso
        .idp_of(tenant)
        .await?
        .ok_or_else(ApiError::not_found)?;
    state
        .sso
        .unbind(
            idp.id,
            user,
            entry(authed, org, tenant, "sso.unbind", format!("user:{user}")),
        )
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Platform identity provider (for platform admins).
#[utoipa::path(get, path = "/api/v1/platform/idp", tag = "sso", responses((status = 200, body = IdpView)))]
pub async fn platform_idp(
    State(state): State<AppStateRef>,
    authed: Authed,
) -> ApiResult<Json<IdpView>> {
    view(&state, &authed, None).await
}

/// Creates or changes the platform identity provider.
#[utoipa::path(put, path = "/api/v1/platform/idp", tag = "sso", request_body = IdpInput, responses((status = 200, body = IdpView)))]
pub async fn save_platform_idp(
    State(state): State<AppStateRef>,
    authed: Authed,
    Json(input): Json<IdpInput>,
) -> ApiResult<Json<IdpView>> {
    save(&state, &authed, None, input).await
}

/// Removes the platform identity provider; bound admins fall back to passkeys.
#[utoipa::path(delete, path = "/api/v1/platform/idp", tag = "sso", responses((status = 204)))]
pub async fn delete_platform_idp(
    State(state): State<AppStateRef>,
    authed: Authed,
) -> ApiResult<StatusCode> {
    remove(&state, &authed, None).await
}

/// Forces platform admins (one or all, never the super admin) to sign in with the platform IdP.
#[utoipa::path(post, path = "/api/v1/platform/idp/bind", tag = "sso", request_body = BindInput, responses((status = 200, body = BindResult)))]
pub async fn bind_platform(
    State(state): State<AppStateRef>,
    authed: Authed,
    Json(input): Json<BindInput>,
) -> ApiResult<Json<BindResult>> {
    bind(&state, &authed, None, input).await
}

/// Releases a platform admin from the platform IdP.
#[utoipa::path(delete, path = "/api/v1/platform/idp/bindings/{user}", tag = "sso", params(("user" = Uuid, Path)), responses((status = 204)))]
pub async fn unbind_platform(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(user): Path<Uuid>,
) -> ApiResult<StatusCode> {
    unbind(&state, &authed, None, user).await
}

/// Identity provider of a tenant.
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/idp", tag = "sso", params(("tenant" = Uuid, Path)), responses((status = 200, body = IdpView)))]
pub async fn tenant_idp(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
) -> ApiResult<Json<IdpView>> {
    view(&state, &authed, Some(tenant)).await
}

/// Creates or changes the identity provider of a tenant.
#[utoipa::path(put, path = "/api/v1/tenants/{tenant}/idp", tag = "sso", request_body = IdpInput,
    params(("tenant" = Uuid, Path)), responses((status = 200, body = IdpView)))]
pub async fn save_tenant_idp(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
    Json(input): Json<IdpInput>,
) -> ApiResult<Json<IdpView>> {
    save(&state, &authed, Some(tenant), input).await
}

/// Removes the identity provider of a tenant; bound members fall back to passkeys.
#[utoipa::path(delete, path = "/api/v1/tenants/{tenant}/idp", tag = "sso", params(("tenant" = Uuid, Path)), responses((status = 204)))]
pub async fn delete_tenant_idp(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
) -> ApiResult<StatusCode> {
    remove(&state, &authed, Some(tenant)).await
}

/// Forces members (one or all, never the super admin) to sign in with the tenant's IdP.
#[utoipa::path(post, path = "/api/v1/tenants/{tenant}/idp/bind", tag = "sso", request_body = BindInput,
    params(("tenant" = Uuid, Path)), responses((status = 200, body = BindResult)))]
pub async fn bind_tenant(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
    Json(input): Json<BindInput>,
) -> ApiResult<Json<BindResult>> {
    bind(&state, &authed, Some(tenant), input).await
}

/// Releases a member from the tenant's IdP.
#[utoipa::path(delete, path = "/api/v1/tenants/{tenant}/idp/bindings/{user}", tag = "sso",
    params(("tenant" = Uuid, Path), ("user" = Uuid, Path)), responses((status = 204)))]
pub async fn unbind_tenant(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, user)): Path<(Uuid, Uuid)>,
) -> ApiResult<StatusCode> {
    unbind(&state, &authed, Some(tenant), user).await
}

/// Starts an SSO sign-in for a bound account, or (`user` = `None`) for an unknown address of a
/// verified domain (just-in-time, ADR-0043); returns the IdP URL for the browser.
pub(super) async fn start(
    state: &AppState,
    user: Option<Uuid>,
    email: &str,
    idp_id: Uuid,
    persistent: bool,
) -> ApiResult<(String, String)> {
    let (idp, _) = state
        .sso
        .idp(idp_id)
        .await?
        .ok_or_else(ApiError::sign_in_failed)?;
    let request = SsoRequest {
        state: oidc::random(),
        idp_id: idp.id,
        user_id: user,
        email: user.is_none().then(|| email.to_owned()),
        nonce: oidc::random(),
        verifier: oidc::random(),
        expires_at: clock::now() + REQUEST_LIFETIME,
        persistent,
    };
    let url = match &idp.config {
        ProviderConfig::Oidc(config) => {
            let discovery = state.oidc.discover(config).await.map_err(|e| {
                tracing::warn!(idp = %idp.id, error = %e, "identity provider discovery failed");
                ApiError::unavailable("the identity provider is not reachable")
            })?;
            let auth = AuthRequest {
                redirect_uri: &redirect_uri(state),
                state: &request.state,
                nonce: &request.nonce,
                verifier: &request.verifier,
                login_hint: email,
            };
            oidc::authorization_url(&discovery, config, &auth)
                .map_err(|_| ApiError::sign_in_failed())?
        }
        ProviderConfig::Saml(config) => {
            let service = saml_service(state, idp.tenant_id);
            let message = opngw_saml::authn_request(
                &saml_request_id(&request),
                clock::now(),
                &config.sso_url,
                &service.entity_id,
                &service.acs_url,
            );
            let mut url =
                url::Url::parse(&config.sso_url).map_err(|_| ApiError::sign_in_failed())?;
            url.query_pairs_mut()
                .append_pair("SAMLRequest", &opngw_saml::redirect_parameter(&message))
                .append_pair("RelayState", &request.state);
            url.into()
        }
    };
    state.sso.create_sso_request(&request).await?;
    Ok((url, request.state))
}

/// Group → role mapping of the tenant's identity provider, in order (the first match decides).
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/idp/groups", tag = "sso",
    params(("tenant" = Uuid, Path)), responses((status = 200, body = Vec<GroupRole>)))]
pub async fn group_roles(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
) -> ApiResult<Json<Vec<GroupRole>>> {
    scope(&state, &authed, Some(tenant)).await?;
    let idp = state
        .sso
        .idp_of(Some(tenant))
        .await?
        .ok_or_else(ApiError::not_found)?;
    Ok(Json(state.sso.group_roles(idp.id).await?))
}

/// Replaces the group → role mapping. While it is not empty, groups decide the tenant role at every
/// SSO sign-in, and people without a mapped group are refused.
#[utoipa::path(put, path = "/api/v1/tenants/{tenant}/idp/groups", tag = "sso",
    request_body = Vec<GroupRole>, params(("tenant" = Uuid, Path)),
    responses((status = 200, body = Vec<GroupRole>), (status = 400, body = super::ErrorBody)))]
pub async fn set_group_roles(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
    Json(mut roles): Json<Vec<GroupRole>>,
) -> ApiResult<Json<Vec<GroupRole>>> {
    let (org, _) = scope(&state, &authed, Some(tenant)).await?;
    let idp = state
        .sso
        .idp_of(Some(tenant))
        .await?
        .ok_or_else(ApiError::not_found)?;
    crate::sso::check_group_roles(&mut roles).map_err(ApiError::bad_request)?;
    let audit = entry(
        &authed,
        org,
        Some(tenant),
        "sso.groups_save",
        format!("idp:{}", idp.id),
    )
    .before(serde_json::json!(state.sso.group_roles(idp.id).await?))
    .after(serde_json::json!(roles));
    state.sso.set_group_roles(idp.id, &roles, audit).await?;
    if let Some(org) = org {
        // Provisioned people get their new roles right away, the others at their next sign-in.
        super::scim::sync_all(&state, &idp, tenant, org).await?;
    }
    Ok(Json(roles))
}

/// Completes an SSO sign-in: exchanges the code, validates the ID token and starts a session.
///
/// The first sign-in links the IdP subject to the account that started it, but only if the token
/// names the account's e-mail address; later sign-ins must come from the same subject.
#[utoipa::path(post, path = "/api/v1/auth/sso/finish", tag = "account", request_body = SsoFinish,
    responses((status = 200, body = super::account::Me), (status = 401, body = super::ErrorBody)))]
pub async fn finish(
    State(state): State<AppStateRef>,
    headers: axum::http::HeaderMap,
    Json(body): Json<SsoFinish>,
) -> ApiResult<Response> {
    let (request, idp, sealed) = take_request(&state, &body.state, &body.browser).await?;
    let ProviderConfig::Oidc(config) = &idp.config else {
        return Err(rejected(&idp, "not an OpenID Connect provider"));
    };
    let secret = match (&sealed, &state.vault) {
        (Some(sealed), Some(vault)) => Some(
            String::from_utf8(
                vault
                    .open(&format!("idp-secret:{}", idp.id), sealed)
                    .map_err(|_| ApiError::sign_in_failed())?,
            )
            .map_err(|_| ApiError::sign_in_failed())?,
        ),
        _ => None,
    };
    let failed = |e: &dyn std::fmt::Display| rejected(&idp, &e.to_string());
    let discovery = state.oidc.discover(config).await.map_err(|e| failed(&e))?;
    let redirect = redirect_uri(&state);
    let auth = AuthRequest {
        redirect_uri: &redirect,
        state: &request.state,
        nonce: &request.nonce,
        verifier: &request.verifier,
        login_hint: "",
    };
    let now = u64::try_from(clock::now().unix_timestamp()).unwrap_or_default();
    let identity = state
        .oidc
        .finish(
            &discovery,
            config,
            secret.as_deref(),
            &body.code,
            &auth,
            now,
        )
        .await
        .map_err(|e| failed(&e))?;
    complete(&state, &request, &idp, &identity, &headers).await
}

/// Completes a SAML sign-in: verifies the response and starts a session, under the same rules as
/// for OpenID Connect.
#[utoipa::path(post, path = "/api/v1/auth/saml/finish", tag = "account", request_body = SamlFinish,
    responses((status = 200, body = super::account::Me), (status = 401, body = super::ErrorBody)))]
pub async fn finish_saml(
    State(state): State<AppStateRef>,
    headers: axum::http::HeaderMap,
    Json(body): Json<SamlFinish>,
) -> ApiResult<Response> {
    let (request, idp, _) = take_request(&state, &body.state, &body.browser).await?;
    let ProviderConfig::Saml(config) = &idp.config else {
        return Err(rejected(&idp, "not a SAML provider"));
    };
    let service = saml_service(&state, idp.tenant_id);
    let identity = config
        .identity(
            &body.response,
            &saml_request_id(&request),
            &service.entity_id,
            &service.acs_url,
            clock::now().unix_timestamp(),
        )
        .map_err(|e| rejected(&idp, &e.to_string()))?;
    complete(&state, &request, &idp, &identity, &headers).await
}

/// Id of the authentication request (an XML name cannot start with a digit).
fn saml_request_id(request: &SsoRequest) -> String {
    format!("_{}", request.nonce)
}

/// The pending sign-in (single use) and its identity provider.
async fn take_request(
    state: &AppState,
    id: &str,
    browser: &str,
) -> ApiResult<(SsoRequest, IdentityProvider, Option<Vec<u8>>)> {
    // Login CSRF: someone's own callback link, opened in another person's browser, would sign
    // that person in to the wrong account.
    // (Both values travel through the browser; no secret is compared.)
    if id.is_empty() || id != browser {
        return Err(ApiError::sign_in_failed());
    }
    let request = state
        .sso
        .take_sso_request(id)
        .await?
        .ok_or_else(ApiError::sign_in_failed)?;
    let (idp, sealed) = state
        .sso
        .idp(request.idp_id)
        .await?
        .ok_or_else(ApiError::sign_in_failed)?;
    Ok((request, idp, sealed))
}

/// Finds or creates the account of a verified person, applies groups and starts the session.
async fn complete(
    state: &AppState,
    request: &SsoRequest,
    idp: &IdentityProvider,
    identity: &oidc::Identity,
    headers: &axum::http::HeaderMap,
) -> ApiResult<Response> {
    let roles = state.sso.group_roles(idp.id).await?;
    let mut decision = crate::sso::decide(&roles, identity.groups.as_deref());
    let user_id = match request.user_id {
        Some(user) => link_account(state, idp, identity, user).await?,
        None => jit_member(state, idp, identity, request.email.as_deref(), decision).await?,
    };
    if let Some(person) = state.scim.scim_user_of(idp.id, user_id).await? {
        if !person.attributes.active {
            return Err(rejected(idp, "the person is deactivated (SCIM)"));
        }
        // Provisioned groups are newer than those in the token.
        match super::scim::group_decision(state, idp.id, &person).await? {
            GroupDecision::Unknown => {}
            provisioned => decision = provisioned,
        }
    }
    apply_groups(state, idp, user_id, decision).await?;
    if state.surface == crate::domain::Surface::Platform {
        let (user, _, _) = state
            .store
            .user_with_memberships(user_id)
            .await?
            .ok_or_else(ApiError::sign_in_failed)?;
        if !user.platform_admin {
            return Err(rejected(
                idp,
                "the platform console is for platform admins only",
            ));
        }
    }
    tracing::info!(user = %user_id, idp = %idp.id, "signed in with SSO");
    signed_in(state, user_id, request.persistent, headers, false).await
}

/// Rejects an SSO sign-in (the reason is logged, the browser learns nothing).
fn rejected(idp: &IdentityProvider, reason: &str) -> ApiError {
    tracing::warn!(idp = %idp.id, error = reason, "SSO sign-in rejected");
    ApiError::sign_in_failed()
}

/// Brings the person's role in the IdP's tenant in line with their groups (ADR-0045). Without a mapped
/// group the membership ends and the sign-in is refused; owners and admins of the organization keep
/// their way in, so a wrong mapping cannot lock an organization out.
async fn apply_groups(
    state: &AppState,
    idp: &IdentityProvider,
    user: Uuid,
    decision: GroupDecision,
) -> ApiResult<()> {
    let Some(tenant) = idp.tenant_id else {
        return Ok(());
    };
    let wanted = match decision {
        GroupDecision::Unmanaged => return Ok(()),
        GroupDecision::Role(role) => Some(role),
        GroupDecision::NoAccess | GroupDecision::Unknown => None,
    };
    let org = state
        .store
        .tenant(tenant)
        .await?
        .ok_or_else(ApiError::sign_in_failed)?
        .organization_id;
    let (_, orgs, tenants) = state
        .store
        .user_with_memberships(user)
        .await?
        .ok_or_else(ApiError::sign_in_failed)?;
    let manages = orgs
        .iter()
        .any(|m| m.organization_id == org && matches!(m.role, OrgRole::Owner | OrgRole::Admin));
    let current = tenants
        .iter()
        .find(|m| m.tenant_id == tenant)
        .map(|m| m.role);
    let entry = |action: &'static str| {
        AuditEntry::new(Some(user), action, format!("user:{user}"))
            .org(org)
            .tenant(tenant)
            .before(serde_json::json!({ "role": current }))
            .after(serde_json::json!({ "role": wanted, "idp": idp.id }))
    };
    match wanted {
        Some(role) if current == Some(role) => Ok(()),
        Some(role) => state
            .store
            .set_tenant_member(tenant, user, role, entry("member.role_by_group"))
            .await
            .map_err(|e| match e {
                crate::store::StoreError::Rejected(reason) => rejected(idp, reason),
                e => e.into(),
            }),
        None if manages => Ok(()),
        None => {
            if decision == GroupDecision::NoAccess && current.is_some() {
                state
                    .store
                    .remove_tenant_member(tenant, user, entry("member.removed_by_group"))
                    .await?;
            }
            Err(rejected(
                idp,
                if decision == GroupDecision::Unknown {
                    "the ID token has no groups (claim missing, or too many groups)"
                } else {
                    "none of the person's groups is mapped to a role"
                },
            ))
        }
    }
}

/// The account that started the sign-in, linked to the IdP subject on its first SSO sign-in (only
/// if the token names the account's address); later sign-ins must come from the same subject.
async fn link_account(
    state: &AppState,
    idp: &IdentityProvider,
    identity: &oidc::Identity,
    user: Uuid,
) -> ApiResult<Uuid> {
    match state.sso.identity(idp.id, &identity.subject).await? {
        Some(linked) if linked == user => Ok(user),
        Some(_) => Err(rejected(
            idp,
            "the IdP account belongs to another console account",
        )),
        None => {
            let (account, _, _) = state
                .store
                .user_with_memberships(user)
                .await?
                .ok_or_else(ApiError::sign_in_failed)?;
            if !identity.emails.contains(&account.email) {
                return Err(rejected(
                    idp,
                    "the IdP account does not name the e-mail address of the console account",
                ));
            }
            match state
                .sso
                .link_identity(idp.id, &identity.subject, user)
                .await
            {
                Ok(()) => Ok(user),
                Err(crate::store::StoreError::Conflict) => Err(rejected(
                    idp,
                    "the console account is linked to another IdP account",
                )),
                Err(e) => Err(e.into()),
            }
        }
    }
}

/// Creates a member on the first SSO sign-in of an unknown address (ADR-0043): the IdP must vouch
/// for exactly that address (`email` claim, not marked unverified), its domain must be verified,
/// and the domain's home tenant must be the tenant of this IdP.
async fn jit_member(
    state: &AppState,
    idp: &IdentityProvider,
    identity: &oidc::Identity,
    email: Option<&str>,
    decision: GroupDecision,
) -> ApiResult<Uuid> {
    let email = email.ok_or_else(ApiError::sign_in_failed)?;
    if identity.email.as_deref() != Some(email) {
        return Err(rejected(
            idp,
            "the IdP does not vouch for the address entered",
        ));
    }
    let domain = crate::domains::of_email(email).ok_or_else(ApiError::sign_in_failed)?;
    let home = state
        .store
        .verified_domain(domain)
        .await?
        .and_then(|d| Some((d.organization_id, d.tenant_id?, d.tenant_role?)));
    let Some((org, tenant, role)) = home.filter(|(_, t, _)| idp.tenant_id == Some(*t)) else {
        return Err(rejected(
            idp,
            "the address is not in a verified domain of this tenant",
        ));
    };
    // The person has an account under another address (changed at the IdP). Links outlive the
    // binding, so an account taken off this IdP must not be reachable through it.
    if let Some(linked) = state.sso.identity(idp.id, &identity.subject).await? {
        let bound = state
            .store
            .user_with_memberships(linked)
            .await?
            .is_some_and(|(user, _, _)| user.sso_idp_id == Some(idp.id));
        return if bound {
            Ok(linked)
        } else {
            Err(rejected(
                idp,
                "the linked console account is not bound to this IdP",
            ))
        };
    }
    let role = match decision {
        GroupDecision::Unmanaged => role,
        GroupDecision::Role(role) => role,
        GroupDecision::NoAccess | GroupDecision::Unknown => {
            return Err(rejected(
                idp,
                "none of the person's groups is mapped to a role",
            ));
        }
    };
    let user = crate::domain::User {
        id: Uuid::now_v7(),
        email: email.to_owned(),
        display_name: identity
            .name
            .clone()
            .unwrap_or_else(|| email.split('@').next().unwrap_or(email).to_owned()),
        super_admin: false,
        platform_admin: false,
        sso_idp_id: Some(idp.id),
        created_at: clock::now(),
    };
    let entry =
        crate::audit::AuditEntry::new(Some(user.id), "user.jit", format!("user:{}", user.id))
            .org(org)
            .tenant(tenant)
            .after(serde_json::json!({ "email": email, "role": role, "idp": idp.id }));
    let member = crate::store::JitMember {
        user,
        organization_id: org,
        tenant_id: tenant,
        role,
        idp_id: idp.id,
        subject: identity.subject.clone(),
    };
    match state.store.create_jit_member(&member, entry).await {
        Ok(()) => {
            tracing::info!(user = %member.user.id, %tenant, "just-in-time member created");
            Ok(member.user.id)
        }
        Err(crate::store::StoreError::Conflict) => {
            Err(rejected(idp, "the address or IdP account exists"))
        }
        Err(e) => Err(e.into()),
    }
}
