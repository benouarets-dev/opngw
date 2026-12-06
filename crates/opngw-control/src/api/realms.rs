//! User directories of a tenant: realms, applications, people, look of the sign-in pages (ADR-0048).

use axum::Json;
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post, put};
use axum::{Router, routing::MethodRouter};
use serde::{Deserialize, Serialize};
use time::{Duration, OffsetDateTime};
use utoipa::ToSchema;
use uuid::Uuid;

use super::config::{audit, issuers, republish, tenant_scope};
use super::login::mailed::{self, Letter, send};
use super::login::org::{Invite, create_invitation, org_roles};
use super::{ApiError, ApiResult, AppState, AppStateRef, Authed};
use crate::audit::AuditEntry;
use crate::auth::{self, Token};
use crate::clock;
use crate::domain::{Permission, Scope, normalize_email};
use crate::realm::brand::{self, Branding};
use crate::realm::mail::{Kind, Language};
use crate::realm::{
    Client, ClientInput, ClientKind, MAX_CLIENTS, MAX_REALMS, Method, Realm, RealmUser,
    normalize_domain, origin, token,
};
use crate::store::{Asset, LinkKind, RealmKey, RealmLink};

/// Tokens signed with a retired key have expired by then.
const KEY_OVERLAP: Duration = Duration::hours(24);

/// Vault context of a signing key.
pub(super) fn key_context(kid: &str) -> String {
    format!("realm-key:{kid}")
}

/// Routes of the management API.
pub(super) fn routes() -> Router<AppStateRef> {
    let asset: MethodRouter<AppStateRef> = put(set_asset)
        .delete(delete_asset)
        .layer(DefaultBodyLimit::max(brand::MAX_ASSET + 1024));
    Router::new()
        .route("/tenants/{tenant}/realms", get(list).post(create))
        .route(
            "/tenants/{tenant}/realms/{realm}",
            get(read).put(update).delete(remove),
        )
        .route(
            "/tenants/{tenant}/realms/{realm}/verify-domain",
            post(verify_domain),
        )
        .route(
            "/tenants/{tenant}/realms/{realm}/rotate-key",
            post(rotate_key),
        )
        .route("/tenants/{tenant}/realms/{realm}/branding", put(branding))
        .route(
            "/tenants/{tenant}/realms/{realm}/assets/{owner}/{kind}",
            asset,
        )
        .route(
            "/tenants/{tenant}/realms/{realm}/clients",
            get(clients).post(create_client),
        )
        .route(
            "/tenants/{tenant}/realms/{realm}/clients/{client}",
            get(client).put(update_client).delete(delete_client),
        )
        .route(
            "/tenants/{tenant}/realms/{realm}/clients/{client}/secret",
            post(new_secret),
        )
        .route(
            "/tenants/{tenant}/realms/{realm}/clients/{client}/branding",
            put(client_branding),
        )
        .route("/tenants/{tenant}/realms/{realm}/users", get(users))
        .route(
            "/tenants/{tenant}/realms/{realm}/users/{user}",
            get(user).put(update_user).delete(delete_user),
        )
        .route(
            "/tenants/{tenant}/realms/{realm}/users/{user}/sign-out",
            post(sign_out_user),
        )
        .route(
            "/tenants/{tenant}/realms/{realm}/users/{user}/export",
            get(export_user),
        )
        .route(
            "/tenants/{tenant}/realms/{realm}/users/{user}/recovery",
            post(recover_user),
        )
        .route(
            "/tenants/{tenant}/realms/{realm}/users/{user}/totp",
            delete(remove_totp),
        )
        .route(
            "/tenants/{tenant}/realms/{realm}/invitations",
            get(invitations).post(invite),
        )
        .route(
            "/tenants/{tenant}/realms/{realm}/invitations/{email}",
            delete(withdraw),
        )
}

// ----------------------------------------------------------------------------- realms

/// Settings of a user directory.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct RealmInput {
    /// Name, unique in the tenant (also among its token issuers).
    pub name: String,
    /// Host of the sign-in pages, e.g. `id.example.com`; cannot be changed later (it is the issuer).
    #[serde(default)]
    pub domain: Option<String>,
    /// `aud` of access tokens (default: derived from the id).
    #[serde(default)]
    pub audience: Option<String>,
    /// Whether people can create accounts themselves.
    #[serde(default)]
    pub sign_up: bool,
    /// Whether passwords are offered next to passkeys.
    #[serde(default = "yes")]
    pub passwords: bool,
    /// Whether applications require MFA. An update that omits it keeps the current policy.
    #[serde(default)]
    pub require_mfa: Option<bool>,
}

const fn yes() -> bool {
    true
}

pub(super) fn entry(
    authed: &Authed,
    org: Uuid,
    tenant: Uuid,
    action: &'static str,
    realm: Uuid,
) -> AuditEntry {
    audit(authed, org, tenant, action, format!("realm:{realm}"))
}

/// A realm of the tenant; `None` as permission is reading. Tokens for people need not read the
/// configuration.
pub(super) async fn find(
    state: &AppState,
    authed: &Authed,
    tenant: Uuid,
    realm: Uuid,
    permission: Option<Permission>,
) -> ApiResult<(Uuid, Realm)> {
    let org = state
        .store
        .tenant(tenant)
        .await?
        .ok_or_else(ApiError::not_found)?
        .organization_id;
    let scope = Scope::Tenant { org, tenant };
    let sees = [Permission::ConfigRead, Permission::PeopleRead]
        .into_iter()
        .any(|p| authed.actor.can(p, scope));
    if !sees {
        return Err(ApiError::not_found());
    }
    if let Some(permission) = permission {
        authed.require(permission, scope)?;
    }
    // An application's management token reaches its own directory only (ADR-0138).
    if authed
        .actor
        .grant
        .as_ref()
        .and_then(|g| g.directory)
        .is_some_and(|d| d != realm)
    {
        return Err(ApiError::not_found());
    }
    let realm = state
        .realms
        .realm(realm)
        .await?
        .filter(|r| r.tenant_id == tenant)
        .ok_or_else(ApiError::not_found)?;
    Ok((org, realm))
}

fn name(input: &str) -> ApiResult<String> {
    let name = input.trim().to_owned();
    if name.is_empty() || name.chars().count() > 100 {
        return Err(ApiError::bad_request("name must have 1–100 characters"));
    }
    Ok(name)
}

fn audience(input: Option<&str>, default: String) -> ApiResult<String> {
    match input.map(str::trim).filter(|a| !a.is_empty()) {
        None => Ok(default),
        Some(a) if a.len() <= 256 && a.bytes().all(|b| b.is_ascii_graphic()) => Ok(a.to_owned()),
        Some(_) => Err(ApiError::bad_request(
            "audience has at most 256 characters without spaces",
        )),
    }
}

/// Routes name issuers, so names are unique among token issuers and user directories.
async fn check_name(
    state: &AppState,
    tenant: Uuid,
    name: &str,
    own: Option<Uuid>,
) -> ApiResult<()> {
    let taken = issuers(state, tenant)
        .await?
        .iter()
        .any(|d| d.name == name && Some(d.id) != own);
    if taken {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "conflict",
            "a token issuer or user directory has this name",
        ));
    }
    Ok(())
}

fn new_key(state: &AppState) -> ApiResult<RealmKey> {
    let vault = state.vault.as_ref().ok_or_else(|| {
        ApiError::bad_request("user directories need [pki] in control.toml (keys are sealed)")
    })?;
    let (pkcs8, public) = token::generate().map_err(|e| ApiError::internal(&e))?;
    Ok(RealmKey {
        sealed: vault.seal(&key_context(&public.kid), &pkcs8)?,
        public,
        created_at: clock::now(),
        retired_at: None,
    })
}

/// User directories of a tenant.
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/realms", tag = "user directories",
    params(("tenant" = Uuid, Path)), responses((status = 200, body = Vec<Realm>)))]
pub async fn list(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
) -> ApiResult<Json<Vec<Realm>>> {
    tenant_scope(&state, &authed, tenant).await?;
    Ok(Json(state.realms.realms(tenant).await?))
}

/// Creates a user directory.
#[utoipa::path(post, path = "/api/v1/tenants/{tenant}/realms", tag = "user directories",
    request_body = RealmInput, params(("tenant" = Uuid, Path)),
    responses((status = 201, body = Realm), (status = 409, body = super::ErrorBody)))]
pub async fn create(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
    Json(input): Json<RealmInput>,
) -> ApiResult<Response> {
    let (org, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigWrite, scope)?;
    let realm = new_realm(&state, tenant, input, |id| {
        entry(&authed, org, tenant, "realm.create", id)
    })
    .await?;
    Ok((StatusCode::CREATED, Json(realm)).into_response())
}

/// Creates a user directory (API and application provisioning, ADR-0076): checks name, domain and
/// limits, generates its key; the domain counts as verified when the tenant's organization has
/// verified it or a parent domain.
pub(crate) async fn new_realm(
    state: &AppState,
    tenant: Uuid,
    input: RealmInput,
    audit: impl FnOnce(Uuid) -> crate::audit::AuditEntry,
) -> ApiResult<Realm> {
    create_realm(state, tenant, input, None, audit).await
}

/// Creates a preview's own user directory (ADR-0120 addendum): outside the tenant's limit of
/// directories (the branch quota bounds them), its domain verified when the base directory's is.
pub(crate) async fn new_preview_realm(
    state: &AppState,
    tenant: Uuid,
    input: RealmInput,
    verified: bool,
    audit: impl FnOnce(Uuid) -> crate::audit::AuditEntry,
) -> ApiResult<Realm> {
    create_realm(state, tenant, input, Some(verified), audit).await
}

async fn create_realm(
    state: &AppState,
    tenant: Uuid,
    input: RealmInput,
    preview: Option<bool>,
    audit: impl FnOnce(Uuid) -> crate::audit::AuditEntry,
) -> ApiResult<Realm> {
    if !state.login.enabled {
        return Err(ApiError::bad_request(
            "sign-in pages need [login] in control.toml",
        ));
    }
    if preview.is_none() {
        // Previews' own directories do not count (ADR-0120 addendum).
        let previews = state.databases.preview_directories(tenant).await?;
        let own = state
            .realms
            .realms(tenant)
            .await?
            .iter()
            .filter(|r| !previews.contains(&r.id))
            .count();
        if own >= MAX_REALMS {
            return Err(ApiError::bad_request(format!(
                "at most {MAX_REALMS} user directories per tenant"
            )));
        }
    }
    let name = name(&input.name)?;
    check_name(state, tenant, &name, None).await?;
    let domain = normalize_domain(
        input.domain.as_deref().unwrap_or_default(),
        state.login.allow_localhost,
    )
    .ok_or_else(|| ApiError::bad_request("a domain like id.example.com"))?;
    super::reserved::check_tenant(state, tenant, [domain.as_str()]).await?;
    let id = Uuid::now_v7();
    let now = clock::now();
    let domain_token = crate::sso::oidc::random();
    let trusted = crate::domains::trusted_by(&domain, &state.trusted_domains);
    let verified = crate::realm::is_localhost(&domain)
        || trusted.is_some()
        || match preview {
            Some(true) => true,
            Some(false) | None => org_verified(state, tenant, &domain).await?,
        };
    let realm = Realm {
        id,
        tenant_id: tenant,
        name,
        issuer: origin(&domain),
        record_name: crate::domains::record_name(&domain),
        record_value: crate::domains::record_value(&domain_token),
        domain_verified_at: verified.then_some(now),
        domain,
        audience: audience(input.audience.as_deref(), format!("urn:opngw:realm:{id}"))?,
        sign_up: input.sign_up,
        passwords: input.passwords,
        require_mfa: input.require_mfa.unwrap_or(false),
        branding: Branding::default(),
        created_at: now,
        updated_at: now,
    };
    let key = new_key(state)?;
    let audit = audit(id).after(
        serde_json::json!({ "name": realm.name, "domain": realm.domain,
        "require_mfa": realm.require_mfa, "domain_verified": verified,
        "verified_by": trusted.map(|s| format!("installation trust (suffix {s})")) }),
    );
    state
        .realms
        .create_realm(&realm, &domain_token, &key, audit)
        .await?;
    republish(state, None).await?;
    if !verified && let Some(t) = state.store.tenant(tenant).await? {
        // The verification record through the tenant's DNS provider (ADR-0115); the background
        // pass verifies the domain once it resolves.
        let pending = super::dns_records::Pending::realm(&realm);
        super::dns_records::publish_verification(state, tenant, t.organization_id, None, &pending)
            .await;
    }
    Ok(realm)
}

/// Whether the organization of `tenant` has verified `domain` or one of its parent domains.
async fn org_verified(state: &AppState, tenant: Uuid, domain: &str) -> ApiResult<bool> {
    let Some(org) = state.store.tenant(tenant).await?.map(|t| t.organization_id) else {
        return Ok(false);
    };
    let mut candidate = domain;
    loop {
        if let Some(found) = state.store.verified_domain(candidate).await?
            && found.organization_id == org
        {
            return Ok(true);
        }
        match candidate.split_once('.') {
            Some((_, parent)) if parent.contains('.') => candidate = parent,
            _ => return Ok(false),
        }
    }
}

/// A user directory with the kinds of its pictures.
#[derive(Debug, Serialize, ToSchema)]
pub struct RealmView {
    /// The directory.
    #[serde(flatten)]
    pub realm: Realm,
    /// Kinds of its pictures.
    pub assets: Vec<String>,
    /// Whether mails can be sent (`[mail]`): invitations, sign-up, regaining access.
    pub mail: bool,
}

/// A user directory.
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/realms/{realm}", tag = "user directories",
    params(("tenant" = Uuid, Path), ("realm" = Uuid, Path)), responses((status = 200, body = RealmView)))]
pub async fn read(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, realm)): Path<(Uuid, Uuid)>,
) -> ApiResult<Json<RealmView>> {
    let (_, realm) = find(&state, &authed, tenant, realm, None).await?;
    let assets = state.realms.realm_assets(realm.id, realm.id).await?;
    Ok(Json(RealmView {
        realm,
        assets: assets.into_iter().map(|(kind, _)| kind).collect(),
        mail: state.mail.is_some(),
    }))
}

/// Changes a user directory (everything but the domain).
#[utoipa::path(put, path = "/api/v1/tenants/{tenant}/realms/{realm}", tag = "user directories",
    request_body = RealmInput, params(("tenant" = Uuid, Path), ("realm" = Uuid, Path)),
    responses((status = 200, body = Realm)))]
pub async fn update(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, realm)): Path<(Uuid, Uuid)>,
    Json(input): Json<RealmInput>,
) -> ApiResult<Json<Realm>> {
    let (org, mut realm) = find(
        &state,
        &authed,
        tenant,
        realm,
        Some(Permission::ConfigWrite),
    )
    .await?;
    if input.domain.as_deref().is_some_and(|d| d != realm.domain) {
        return Err(ApiError::bad_request(
            "the domain is the issuer of all tokens and cannot be changed",
        ));
    }
    let name = name(&input.name)?;
    check_name(&state, tenant, &name, Some(realm.id)).await?;
    let before = serde_json::json!({ "name": realm.name, "audience": realm.audience,
        "sign_up": realm.sign_up, "passwords": realm.passwords, "require_mfa": realm.require_mfa });
    realm.name = name;
    realm.audience = audience(input.audience.as_deref(), realm.audience)?;
    realm.sign_up = input.sign_up;
    realm.passwords = input.passwords;
    let mut after = serde_json::json!({ "name": realm.name, "audience": realm.audience,
        "sign_up": realm.sign_up, "passwords": realm.passwords });
    if let Some(required) = input.require_mfa {
        after["require_mfa"] = required.into();
    }
    let audit = entry(&authed, org, tenant, "realm.update", realm.id)
        .before(before)
        .after(after);
    realm.require_mfa = state
        .realms
        .update_realm(&realm, input.require_mfa, audit)
        .await?;
    republish(&state, None).await?;
    Ok(Json(realm))
}

/// Deletes a user directory with all its people and applications.
#[utoipa::path(delete, path = "/api/v1/tenants/{tenant}/realms/{realm}", tag = "user directories",
    params(("tenant" = Uuid, Path), ("realm" = Uuid, Path)), responses((status = 204)))]
pub async fn remove(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, realm)): Path<(Uuid, Uuid)>,
) -> ApiResult<StatusCode> {
    let (org, realm) = find(
        &state,
        &authed,
        tenant,
        realm,
        Some(Permission::MembersManage),
    )
    .await?;
    let used = state.config.draft(tenant).await?.routes.iter().any(|r| {
        r.access
            .oauth
            .as_ref()
            .is_some_and(|o| o.directory == realm.id.to_string())
    });
    if used {
        return Err(ApiError::bad_request(
            "the user directory is still used by routes",
        ));
    }
    let audit = entry(&authed, org, tenant, "realm.delete", realm.id)
        .before(serde_json::json!({ "name": realm.name, "domain": realm.domain }));
    state.realms.delete_realm(realm.id, audit).await?;
    republish(&state, None).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Looks for the TXT record of the domain; from then on the sign-in pages are reachable.
#[utoipa::path(post, path = "/api/v1/tenants/{tenant}/realms/{realm}/verify-domain",
    tag = "user directories", params(("tenant" = Uuid, Path), ("realm" = Uuid, Path)),
    responses((status = 200, body = Realm), (status = 422, body = super::ErrorBody)))]
pub async fn verify_domain(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id)): Path<(Uuid, Uuid)>,
) -> ApiResult<Json<Realm>> {
    let (org, realm) = find(&state, &authed, tenant, id, Some(Permission::ConfigWrite)).await?;
    let (record, value) = (&realm.record_name, &realm.record_value);
    let trusted = crate::domains::trusted_by(&realm.domain, &state.trusted_domains);
    if trusted.is_none() && !super::dns_records::txt_found(&state, record, value).await? {
        // Through the tenant's DNS provider when one serves the zone (ADR-0115).
        let pending = super::dns_records::Pending::realm(&realm);
        let auto = super::dns_records::publish_verification(
            &state,
            tenant,
            org,
            Some(authed.actor.user.id),
            &pending,
        )
        .await;
        let published = matches!(auto, super::dns_records::AutoDns::Published { .. });
        if !published || !super::dns_records::txt_found(&state, record, value).await? {
            return Err(ApiError::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "not_found",
                format!(
                    "no TXT record {record} = \"{value}\" yet (DNS changes can take a while){}",
                    auto.note()
                ),
            ));
        }
    }
    let mut audit = entry(&authed, org, tenant, "realm.verify_domain", realm.id);
    if let Some(suffix) = trusted {
        audit = audit.after(crate::domains::trust_detail(suffix));
    }
    confirm_domain(&state, &realm, audit).await?;
    let (_, realm) = find(&state, &authed, tenant, id, None).await?;
    Ok(Json(realm))
}

/// Marks the domain of a user directory verified (its TXT record was found) and republishes.
///
/// # Errors
///
/// `409` when another user directory verified the domain first.
pub(crate) async fn confirm_domain(
    state: &AppState,
    realm: &Realm,
    audit: crate::audit::AuditEntry,
) -> ApiResult<()> {
    match state.realms.verify_realm_domain(realm.id, audit).await {
        Ok(()) | Err(crate::store::StoreError::NotFound) => {}
        Err(crate::store::StoreError::Conflict) => {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                "conflict",
                "another user directory uses this domain",
            ));
        }
        Err(e) => return Err(e.into()),
    }
    republish(state, None).await?;
    Ok(())
}

/// Replaces the signing key; the old one stays published until its tokens have expired.
#[utoipa::path(post, path = "/api/v1/tenants/{tenant}/realms/{realm}/rotate-key",
    tag = "user directories", params(("tenant" = Uuid, Path), ("realm" = Uuid, Path)),
    responses((status = 204)))]
pub async fn rotate_key(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, realm)): Path<(Uuid, Uuid)>,
) -> ApiResult<StatusCode> {
    let (org, realm) = find(
        &state,
        &authed,
        tenant,
        realm,
        Some(Permission::ConfigWrite),
    )
    .await?;
    let key = new_key(&state)?;
    let audit = entry(&authed, org, tenant, "realm.rotate_key", realm.id)
        .after(serde_json::json!({ "kid": key.public.kid }));
    state
        .realms
        .rotate_realm_key(realm.id, &key, clock::now() - KEY_OVERLAP, audit)
        .await?;
    republish(&state, None).await?;
    Ok(StatusCode::NO_CONTENT)
}

// ----------------------------------------------------------------------------- look

/// Changes the look of the sign-in pages.
#[utoipa::path(put, path = "/api/v1/tenants/{tenant}/realms/{realm}/branding",
    tag = "user directories", request_body = Branding,
    params(("tenant" = Uuid, Path), ("realm" = Uuid, Path)), responses((status = 200, body = Branding)))]
pub async fn branding(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, realm)): Path<(Uuid, Uuid)>,
    Json(mut input): Json<Branding>,
) -> ApiResult<Json<Branding>> {
    let (org, mut realm) = find(
        &state,
        &authed,
        tenant,
        realm,
        Some(Permission::ConfigWrite),
    )
    .await?;
    input.check().map_err(ApiError::bad_request)?;
    let audit = entry(&authed, org, tenant, "realm.branding", realm.id)
        .before(&realm.branding)
        .after(&input);
    realm.branding = input.clone();
    state.realms.update_realm(&realm, None, audit).await?;
    Ok(Json(input))
}

/// Changes the look of the sign-in pages for one application.
#[utoipa::path(put, path = "/api/v1/tenants/{tenant}/realms/{realm}/clients/{client}/branding",
    tag = "user directories", request_body = Branding,
    params(("tenant" = Uuid, Path), ("realm" = Uuid, Path), ("client" = Uuid, Path)),
    responses((status = 200, body = Branding)))]
pub async fn client_branding(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, realm, client)): Path<(Uuid, Uuid, Uuid)>,
    Json(mut input): Json<Branding>,
) -> ApiResult<Json<Branding>> {
    let (org, realm, mut client) = find_client(
        &state,
        &authed,
        tenant,
        realm,
        client,
        Some(Permission::ConfigWrite),
    )
    .await?;
    input.check().map_err(ApiError::bad_request)?;
    let audit = entry(&authed, org, tenant, "realm.client_branding", realm.id)
        .before(&client.branding)
        .after(&input);
    client.branding = input.clone();
    state.realms.save_realm_client(&client, audit).await?;
    Ok(Json(input))
}

/// Checks who owns a picture: the realm or one of its applications.
async fn asset_owner(state: &AppState, realm: &Realm, owner: Uuid, kind: &str) -> ApiResult<()> {
    let known = owner == realm.id || state.realms.realm_client(realm.id, owner).await?.is_some();
    if known && brand::ASSETS.contains(&kind) {
        Ok(())
    } else {
        Err(ApiError::not_found())
    }
}

/// Uploads a picture (PNG, JPEG, WebP or ICO, at most 512 KiB). `owner` is the id of the directory or
/// of one of its applications, `kind` one of `logo`, `logo_dark`, `background`, `favicon`.
#[utoipa::path(put, path = "/api/v1/tenants/{tenant}/realms/{realm}/assets/{owner}/{kind}",
    tag = "user directories", params(("tenant" = Uuid, Path), ("realm" = Uuid, Path),
    ("owner" = Uuid, Path), ("kind" = String, Path)), responses((status = 204)))]
pub async fn set_asset(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, realm, owner, kind)): Path<(Uuid, Uuid, Uuid, String)>,
    bytes: Bytes,
) -> ApiResult<StatusCode> {
    let (org, realm) = find(
        &state,
        &authed,
        tenant,
        realm,
        Some(Permission::ConfigWrite),
    )
    .await?;
    asset_owner(&state, &realm, owner, &kind).await?;
    if bytes.len() > brand::MAX_ASSET {
        return Err(ApiError::bad_request("pictures have at most 512 KiB"));
    }
    let content_type = brand::image_type(&bytes)
        .ok_or_else(|| ApiError::bad_request("pictures are PNG, JPEG, WebP or ICO"))?;
    let asset = Asset {
        content_type: content_type.to_owned(),
        sha256: opngw_core::audit::hex(
            ring::digest::digest(&ring::digest::SHA256, &bytes).as_ref(),
        ),
        bytes: bytes.to_vec(),
    };
    let audit = entry(&authed, org, tenant, "realm.asset", realm.id)
        .after(serde_json::json!({ "owner": owner, "kind": kind, "sha256": asset.sha256 }));
    state
        .realms
        .set_realm_asset(realm.id, owner, &kind, Some(&asset), audit)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Removes a picture.
#[utoipa::path(delete, path = "/api/v1/tenants/{tenant}/realms/{realm}/assets/{owner}/{kind}",
    tag = "user directories", params(("tenant" = Uuid, Path), ("realm" = Uuid, Path),
    ("owner" = Uuid, Path), ("kind" = String, Path)), responses((status = 204)))]
pub async fn delete_asset(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, realm, owner, kind)): Path<(Uuid, Uuid, Uuid, String)>,
) -> ApiResult<StatusCode> {
    let (org, realm) = find(
        &state,
        &authed,
        tenant,
        realm,
        Some(Permission::ConfigWrite),
    )
    .await?;
    asset_owner(&state, &realm, owner, &kind).await?;
    let audit = entry(&authed, org, tenant, "realm.asset", realm.id)
        .after(serde_json::json!({ "owner": owner, "kind": kind, "removed": true }));
    state
        .realms
        .set_realm_asset(realm.id, owner, &kind, None, audit)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

// ----------------------------------------------------------------------------- applications

/// An application with its pictures.
#[derive(Debug, Serialize, ToSchema)]
pub struct ClientView {
    /// The application.
    #[serde(flatten)]
    pub client: Client,
    /// Kinds of its pictures.
    pub assets: Vec<String>,
}

/// A created application; `secret` is shown once.
#[derive(Debug, Serialize, ToSchema)]
pub struct ClientCreated {
    /// The application.
    pub client: Client,
    /// Secret of confidential applications.
    pub secret: Option<String>,
}

async fn find_client(
    state: &AppState,
    authed: &Authed,
    tenant: Uuid,
    realm: Uuid,
    client: Uuid,
    permission: Option<Permission>,
) -> ApiResult<(Uuid, Realm, Client)> {
    let (org, realm) = find(state, authed, tenant, realm, permission).await?;
    let client = state
        .realms
        .realm_client(realm.id, client)
        .await?
        .ok_or_else(ApiError::not_found)?;
    Ok((org, realm, client))
}

/// Applications of a user directory.
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/realms/{realm}/clients", tag = "user directories",
    params(("tenant" = Uuid, Path), ("realm" = Uuid, Path)), responses((status = 200, body = Vec<Client>)))]
pub async fn clients(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, realm)): Path<(Uuid, Uuid)>,
) -> ApiResult<Json<Vec<Client>>> {
    let (_, realm) = find(&state, &authed, tenant, realm, None).await?;
    Ok(Json(state.realms.realm_clients(realm.id).await?))
}

/// An application.
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/realms/{realm}/clients/{client}",
    tag = "user directories", params(("tenant" = Uuid, Path), ("realm" = Uuid, Path),
    ("client" = Uuid, Path)), responses((status = 200, body = ClientView)))]
pub async fn client(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, realm, client)): Path<(Uuid, Uuid, Uuid)>,
) -> ApiResult<Json<ClientView>> {
    let (_, realm, client) = find_client(&state, &authed, tenant, realm, client, None).await?;
    let assets = state.realms.realm_assets(realm.id, client.id).await?;
    Ok(Json(ClientView {
        client,
        assets: assets.into_iter().map(|(kind, _)| kind).collect(),
    }))
}

/// Registers an application; the secret is returned once.
#[utoipa::path(post, path = "/api/v1/tenants/{tenant}/realms/{realm}/clients", tag = "user directories",
    request_body = ClientInput, params(("tenant" = Uuid, Path), ("realm" = Uuid, Path)),
    responses((status = 201, body = ClientCreated), (status = 400, body = super::ErrorBody)))]
pub async fn create_client(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, realm)): Path<(Uuid, Uuid)>,
    Json(input): Json<ClientInput>,
) -> ApiResult<Response> {
    let (org, realm) = find(
        &state,
        &authed,
        tenant,
        realm,
        Some(Permission::ConfigWrite),
    )
    .await?;
    let (client, secret) = new_client(&state, &realm, input, |action| {
        entry(&authed, org, tenant, action, realm.id)
    })
    .await?;
    Ok((StatusCode::CREATED, Json(ClientCreated { client, secret })).into_response())
}

/// Registers an application of a user directory (API and application provisioning); returns the
/// secret of a confidential one, once.
pub(crate) async fn new_client(
    state: &AppState,
    realm: &Realm,
    mut input: ClientInput,
    audit: impl Fn(&'static str) -> crate::audit::AuditEntry,
) -> ApiResult<(Client, Option<String>)> {
    input.check().map_err(ApiError::bad_request)?;
    if state.realms.realm_clients(realm.id).await?.len() >= MAX_CLIENTS {
        return Err(ApiError::bad_request(format!(
            "at most {MAX_CLIENTS} applications"
        )));
    }
    let now = clock::now();
    let mut client = Client {
        id: Uuid::new_v4(),
        realm_id: realm.id,
        name: input.name,
        kind: input.kind,
        has_secret: false,
        redirect_uris: input.redirect_uris,
        logout_uris: input.logout_uris,
        scopes: input.scopes,
        home_url: input.home_url,
        organizations: input.organizations,
        branding: Branding::default(),
        created_at: now,
        updated_at: now,
    };
    let entry = audit("realm.client_create").after(
        serde_json::json!({ "client": client.id, "name": client.name, "kind": client.kind,
            "redirect_uris": client.redirect_uris }),
    );
    state.realms.save_realm_client(&client, entry).await?;
    let secret = if client.kind.confidential() {
        client.has_secret = true;
        Some(issue_secret(state, &client, audit("realm.client_secret")).await?)
    } else {
        None
    };
    Ok((client, secret))
}

/// Replaces the secret of a confidential application; the new one is returned once.
pub(crate) async fn issue_secret(
    state: &AppState,
    client: &Client,
    audit: crate::audit::AuditEntry,
) -> ApiResult<String> {
    let secret = format!("opngw_cs_{}", Token::generate().secret);
    let audit = audit.after(serde_json::json!({ "client": client.id }));
    state
        .realms
        .set_realm_client_secret(
            client.realm_id,
            client.id,
            &auth::hash_token(&secret),
            audit,
        )
        .await?;
    Ok(secret)
}

/// Changes an application (everything but its kind).
#[utoipa::path(put, path = "/api/v1/tenants/{tenant}/realms/{realm}/clients/{client}",
    tag = "user directories", request_body = ClientInput, params(("tenant" = Uuid, Path),
    ("realm" = Uuid, Path), ("client" = Uuid, Path)), responses((status = 200, body = Client)))]
pub async fn update_client(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, realm, client)): Path<(Uuid, Uuid, Uuid)>,
    Json(mut input): Json<ClientInput>,
) -> ApiResult<Json<Client>> {
    let (org, realm, mut client) = find_client(
        &state,
        &authed,
        tenant,
        realm,
        client,
        Some(Permission::ConfigWrite),
    )
    .await?;
    if input.kind != client.kind {
        return Err(ApiError::bad_request("the kind cannot be changed"));
    }
    if crate::realm::zero_trust::is_client(realm.id, client.id) {
        return Err(ApiError::bad_request(
            "the Zero Trust client is managed by opngw (ADR-0112)",
        ));
    }
    input.check().map_err(ApiError::bad_request)?;
    let audit = entry(&authed, org, tenant, "realm.client_update", realm.id)
        .before(
            serde_json::json!({ "client": client.id, "redirect_uris": client.redirect_uris,
            "scopes": client.scopes }),
        )
        .after(serde_json::json!({ "redirect_uris": input.redirect_uris, "scopes": input.scopes }));
    client.name = input.name;
    client.redirect_uris = input.redirect_uris;
    client.logout_uris = input.logout_uris;
    client.scopes = input.scopes;
    client.home_url = input.home_url;
    client.organizations = input.organizations;
    state.realms.save_realm_client(&client, audit).await?;
    Ok(Json(client))
}

/// Replaces the secret of an application at once.
#[utoipa::path(post, path = "/api/v1/tenants/{tenant}/realms/{realm}/clients/{client}/secret",
    tag = "user directories", params(("tenant" = Uuid, Path), ("realm" = Uuid, Path),
    ("client" = Uuid, Path)), responses((status = 201, body = ClientCreated)))]
pub async fn new_secret(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, realm, client)): Path<(Uuid, Uuid, Uuid)>,
) -> ApiResult<Response> {
    let (org, _, client) = find_client(
        &state,
        &authed,
        tenant,
        realm,
        client,
        Some(Permission::ConfigWrite),
    )
    .await?;
    if !client.kind.confidential() {
        return Err(ApiError::bad_request("this application has no secret"));
    }
    let audit = entry(&authed, org, tenant, "realm.client_secret", client.realm_id);
    let secret = Some(issue_secret(&state, &client, audit).await?);
    Ok((StatusCode::CREATED, Json(ClientCreated { client, secret })).into_response())
}

/// Deletes an application; its refresh tokens end.
#[utoipa::path(delete, path = "/api/v1/tenants/{tenant}/realms/{realm}/clients/{client}",
    tag = "user directories", params(("tenant" = Uuid, Path), ("realm" = Uuid, Path),
    ("client" = Uuid, Path)), responses((status = 204)))]
pub async fn delete_client(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, realm, client)): Path<(Uuid, Uuid, Uuid)>,
) -> ApiResult<StatusCode> {
    let (org, realm, client) = find_client(
        &state,
        &authed,
        tenant,
        realm,
        client,
        Some(Permission::ConfigWrite),
    )
    .await?;
    let audit = entry(&authed, org, tenant, "realm.client_delete", realm.id)
        .before(serde_json::json!({ "client": client.id, "name": client.name }));
    state
        .realms
        .delete_realm_client(realm.id, client.id, audit)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

// ----------------------------------------------------------------------------- people

/// Page of a list of people.
#[derive(Debug, Default, Deserialize, utoipa::IntoParams)]
#[serde(default)]
pub struct PageQuery {
    /// Part of the name (or address).
    pub q: String,
    /// Entries to skip.
    pub offset: i64,
    /// At most this many (default 50, at most 200).
    pub limit: Option<i64>,
}

impl PageQuery {
    /// Offset and limit.
    pub(super) fn range(&self) -> (i64, i64) {
        (self.offset.max(0), self.limit.unwrap_or(50).clamp(1, 200))
    }
}

/// A page of people.
#[derive(Debug, Serialize, ToSchema)]
pub struct UserPage {
    /// People, by address.
    pub users: Vec<RealmUser>,
    /// How many there are in all.
    pub total: i64,
}

/// Changes of a person.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct UserUpdate {
    /// Name.
    pub display_name: String,
    /// A disabled account cannot sign in; its sessions and tokens end.
    pub disabled: bool,
}

/// People of a user directory.
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/realms/{realm}/users", tag = "user directories",
    params(("tenant" = Uuid, Path), ("realm" = Uuid, Path), PageQuery),
    responses((status = 200, body = UserPage)))]
pub async fn users(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, realm)): Path<(Uuid, Uuid)>,
    Query(query): Query<PageQuery>,
) -> ApiResult<Json<UserPage>> {
    let (_, realm) = find(&state, &authed, tenant, realm, Some(Permission::PeopleRead)).await?;
    let (offset, limit) = query.range();
    let (users, total) = state
        .realms
        .realm_users(realm.id, &query.q, offset, limit)
        .await?;
    Ok(Json(UserPage { users, total }))
}

pub(super) async fn find_user(
    state: &AppState,
    authed: &Authed,
    tenant: Uuid,
    realm: Uuid,
    user: Uuid,
    permission: Permission,
) -> ApiResult<(Uuid, Realm, RealmUser)> {
    let (org, realm) = find(state, authed, tenant, realm, Some(permission)).await?;
    let user = state
        .realms
        .realm_user(realm.id, user)
        .await?
        .ok_or_else(ApiError::not_found)?;
    Ok((org, realm, user))
}

/// A person.
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/realms/{realm}/users/{user}",
    tag = "user directories", params(("tenant" = Uuid, Path), ("realm" = Uuid, Path),
    ("user" = Uuid, Path)), responses((status = 200, body = RealmUser)))]
pub async fn user(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, realm, user)): Path<(Uuid, Uuid, Uuid)>,
) -> ApiResult<Json<RealmUser>> {
    let (_, _, user) =
        find_user(&state, &authed, tenant, realm, user, Permission::PeopleRead).await?;
    Ok(Json(user))
}

/// An address for the audit log, which cannot be erased: `a…@example.com`.
fn masked(email: &str) -> String {
    let (local, domain) = email.split_once('@').unwrap_or((email, ""));
    let first = local.chars().next().map_or_else(String::new, String::from);
    format!("{first}…@{domain}")
}

pub(super) fn user_entry(
    authed: &Authed,
    org: Uuid,
    tenant: Uuid,
    action: &'static str,
    user: Uuid,
) -> AuditEntry {
    audit(authed, org, tenant, action, format!("realm_user:{user}"))
}

/// Changes a person, disables or enables the account.
#[utoipa::path(put, path = "/api/v1/tenants/{tenant}/realms/{realm}/users/{user}",
    tag = "user directories", request_body = UserUpdate, params(("tenant" = Uuid, Path),
    ("realm" = Uuid, Path), ("user" = Uuid, Path)), responses((status = 200, body = RealmUser)))]
pub async fn update_user(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, realm, user)): Path<(Uuid, Uuid, Uuid)>,
    Json(input): Json<UserUpdate>,
) -> ApiResult<Json<RealmUser>> {
    let (org, realm, mut user) = find_user(
        &state,
        &authed,
        tenant,
        realm,
        user,
        Permission::PeopleManage,
    )
    .await?;
    let name = name(&input.display_name)?;
    if name != user.display_name {
        user.display_name = name;
        let audit = user_entry(&authed, org, tenant, "realm.user_update", user.id);
        state.realms.update_realm_user(&user, Some(audit)).await?;
    }
    if input.disabled != user.disabled_at.is_some() {
        let action = if input.disabled {
            "realm.user_disable"
        } else {
            "realm.user_enable"
        };
        let audit = user_entry(&authed, org, tenant, action, user.id);
        state
            .realms
            .set_realm_user_disabled(realm.id, user.id, input.disabled, audit)
            .await?;
        if input.disabled {
            super::config::zero_trust_revoked(&state).await;
        }
    }
    let (_, _, user) = find_user(
        &state,
        &authed,
        tenant,
        realm.id,
        user.id,
        Permission::PeopleManage,
    )
    .await?;
    Ok(Json(user))
}

/// Ends all sessions and refresh tokens of a person.
#[utoipa::path(post, path = "/api/v1/tenants/{tenant}/realms/{realm}/users/{user}/sign-out",
    tag = "user directories", params(("tenant" = Uuid, Path), ("realm" = Uuid, Path),
    ("user" = Uuid, Path)), responses((status = 204)))]
pub async fn sign_out_user(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, realm, user)): Path<(Uuid, Uuid, Uuid)>,
) -> ApiResult<StatusCode> {
    let (org, _, user) = find_user(
        &state,
        &authed,
        tenant,
        realm,
        user,
        Permission::PeopleManage,
    )
    .await?;
    let audit = user_entry(&authed, org, tenant, "realm.user_sign_out", user.id);
    state
        .realms
        .end_realm_sessions(user.id, Some(audit))
        .await?;
    super::config::zero_trust_revoked(&state).await;
    Ok(StatusCode::NO_CONTENT)
}

/// Deletes a person with everything of them (cannot be undone).
#[utoipa::path(delete, path = "/api/v1/tenants/{tenant}/realms/{realm}/users/{user}",
    tag = "user directories", params(("tenant" = Uuid, Path), ("realm" = Uuid, Path),
    ("user" = Uuid, Path)), responses((status = 204)))]
pub async fn delete_user(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, realm, user)): Path<(Uuid, Uuid, Uuid)>,
) -> ApiResult<StatusCode> {
    let (org, realm, user) = find_user(
        &state,
        &authed,
        tenant,
        realm,
        user,
        Permission::PeopleManage,
    )
    .await?;
    let audit = user_entry(&authed, org, tenant, "realm.user_delete", user.id);
    state
        .realms
        .delete_realm_user(realm.id, user.id, audit)
        .await?;
    super::config::zero_trust_revoked(&state).await;
    Ok(StatusCode::NO_CONTENT)
}

/// A passkey in an export.
#[derive(Debug, Serialize, ToSchema)]
pub struct ExportedPasskey {
    /// Label.
    pub name: String,
    /// Registration.
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    /// Last sign-in with it.
    #[serde(with = "time::serde::rfc3339::option")]
    pub last_used_at: Option<OffsetDateTime>,
}

/// A session in an export.
#[derive(Debug, Serialize, ToSchema)]
pub struct ExportedSession {
    /// How the person signed in.
    pub method: Method,
    /// Start.
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    /// Last use.
    #[serde(with = "time::serde::rfc3339")]
    pub last_seen_at: OffsetDateTime,
}

/// An organization in an export.
#[derive(Debug, Serialize, ToSchema)]
pub struct ExportedOrganization {
    /// Name.
    pub name: String,
    /// Names of the roles.
    pub roles: Vec<String>,
}

/// Everything stored about a person (GDPR Art. 15 and 20).
#[derive(Debug, Serialize, ToSchema)]
pub struct PersonExport {
    /// Time of the export.
    #[serde(with = "time::serde::rfc3339")]
    pub exported_at: OffsetDateTime,
    /// Issuer of the directory.
    pub issuer: String,
    /// Account.
    pub user: RealmUser,
    /// Roles everywhere in the directory.
    pub roles: Vec<String>,
    /// Groups in the directory.
    pub groups: Vec<String>,
    /// Values of directory-defined profile fields.
    pub attributes: crate::realm::attributes::AttributeValues,
    /// External identities linked to the account.
    pub external_identities: Vec<crate::realm::federation::Link>,
    /// Organizations.
    pub organizations: Vec<ExportedOrganization>,
    /// Passkeys.
    pub passkeys: Vec<ExportedPasskey>,
    /// Sessions.
    pub sessions: Vec<ExportedSession>,
    /// Unused recovery codes.
    pub recovery_codes: i64,
}

/// Collects everything stored about a person.
pub(super) async fn person_export(
    state: &AppState,
    realm: &Realm,
    user: RealmUser,
) -> ApiResult<PersonExport> {
    let mut organizations = Vec::new();
    let everywhere = state
        .realm_orgs
        .realm_standing(user.id, None)
        .await?
        .unwrap_or_default();
    for org in state.realm_orgs.realm_orgs_of(user.id).await? {
        let standing = state
            .realm_orgs
            .realm_standing(user.id, Some(org.id))
            .await?
            .unwrap_or_default();
        organizations.push(ExportedOrganization {
            name: org.name,
            roles: standing.roles,
        });
    }
    let passkeys = state.realms.realm_passkeys(user.id).await?;
    let sessions = state.realms.realm_sessions(user.id).await?;
    Ok(PersonExport {
        exported_at: clock::now(),
        issuer: realm.issuer.clone(),
        roles: everywhere.roles,
        groups: state
            .realm_orgs
            .realm_user_groups(realm.id, user.id)
            .await?,
        attributes: state
            .realm_attributes
            .realm_user_attributes(realm.id, user.id)
            .await?,
        external_identities: state
            .realm_federation
            .federation_links(realm.id, user.id)
            .await?,
        organizations,
        passkeys: passkeys
            .into_iter()
            .map(|p| ExportedPasskey {
                name: p.name,
                created_at: p.created_at,
                last_used_at: p.last_used_at,
            })
            .collect(),
        sessions: sessions
            .into_iter()
            .map(|s| ExportedSession {
                method: s.method,
                created_at: s.created_at,
                last_seen_at: s.last_seen_at,
            })
            .collect(),
        recovery_codes: state.realms.realm_recovery_codes(user.id).await?,
        user,
    })
}

/// Everything stored about a person (GDPR Art. 15 and 20).
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/realms/{realm}/users/{user}/export",
    tag = "user directories", params(("tenant" = Uuid, Path), ("realm" = Uuid, Path),
    ("user" = Uuid, Path)), responses((status = 200, body = PersonExport)))]
pub async fn export_user(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, realm, user)): Path<(Uuid, Uuid, Uuid)>,
) -> ApiResult<Json<PersonExport>> {
    let (_, realm, user) = find_user(
        &state,
        &authed,
        tenant,
        realm,
        user,
        Permission::PeopleManage,
    )
    .await?;
    Ok(Json(person_export(&state, &realm, user).await?))
}

/// Language of a mail.
#[derive(Debug, Default, Deserialize, ToSchema)]
#[serde(default, deny_unknown_fields)]
pub struct RecoveryInput {
    /// `en` (default) or `de`.
    pub language: String,
    /// `true`: no mail, the link is passed on by hand.
    pub show: bool,
}

/// A link to regain access; `link` only if it was asked for or there is no mail server.
#[derive(Debug, Serialize, ToSchema)]
pub struct RecoveryCreated {
    /// Link to pass on, shown once.
    pub link: Option<String>,
    /// Whether it is sent by mail.
    pub mailed: bool,
}

/// Creates a link with which a person sets a new password or passkey.
#[utoipa::path(post, path = "/api/v1/tenants/{tenant}/realms/{realm}/users/{user}/recovery",
    tag = "user directories", request_body = RecoveryInput,
    params(("tenant" = Uuid, Path), ("realm" = Uuid, Path), ("user" = Uuid, Path)),
    responses((status = 201, body = RecoveryCreated)))]
pub async fn recover_user(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, realm, user)): Path<(Uuid, Uuid, Uuid)>,
    Json(input): Json<RecoveryInput>,
) -> ApiResult<Response> {
    let (org, realm, user) = find_user(
        &state,
        &authed,
        tenant,
        realm,
        user,
        Permission::MembersManage,
    )
    .await?;
    if user.disabled_at.is_some() {
        return Err(ApiError::bad_request("the person is disabled"));
    }
    let token = Token::generate();
    let now = clock::now();
    let link = RealmLink {
        token_hash: token.hash,
        realm_id: realm.id,
        kind: LinkKind::Reset,
        email: user.email.clone(),
        user_id: Some(user.id),
        client_id: None,
        request_id: None,
        org_id: None,
        roles: Vec::new(),
        created_by: Some(authed.actor.user.id.to_string()),
        created_at: now,
        expires_at: now + Duration::hours(mailed::SIGN_UP_HOURS),
    };
    let audit = user_entry(&authed, org, tenant, "realm.user_recovery", user.id);
    state.realms.create_realm_link(&link, Some(audit)).await?;
    let path = format!("/reset?token={}", token.secret);
    let sent = !input.show
        && send(
            &state,
            &realm,
            None,
            &Letter {
                kind: Kind::Reset,
                to: &user.email,
                language: Language::of(&input.language),
                path: &path,
                until: Some(link.expires_at),
                organization: None,
                by: None,
            },
        );
    let created = RecoveryCreated {
        link: (!sent).then(|| format!("{}{path}", realm.issuer)),
        mailed: sent,
    };
    Ok((StatusCode::CREATED, Json(created)).into_response())
}

/// Removes the second factor of a person who lost it.
#[utoipa::path(delete, path = "/api/v1/tenants/{tenant}/realms/{realm}/users/{user}/totp",
    tag = "user directories", params(("tenant" = Uuid, Path), ("realm" = Uuid, Path),
    ("user" = Uuid, Path)), responses((status = 204)))]
pub async fn remove_totp(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, realm, user)): Path<(Uuid, Uuid, Uuid)>,
) -> ApiResult<StatusCode> {
    let (org, _, user) = find_user(
        &state,
        &authed,
        tenant,
        realm,
        user,
        Permission::MembersManage,
    )
    .await?;
    let audit = user_entry(&authed, org, tenant, "realm.user_totp_removed", user.id);
    state.realms.delete_realm_totp(user.id, Some(audit)).await?;
    Ok(StatusCode::NO_CONTENT)
}

// ----------------------------------------------------------------------------- invitations

/// An open invitation.
#[derive(Debug, Serialize, ToSchema)]
pub struct RealmInvitation {
    /// Address.
    pub email: String,
    /// Application the person is invited to.
    pub client_id: Option<Uuid>,
    /// Organization the person becomes a member of.
    pub organization_id: Option<Uuid>,
    /// Roles in it.
    pub roles: Vec<Uuid>,
    /// Creation.
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    /// End.
    #[serde(with = "time::serde::rfc3339")]
    pub expires_at: OffsetDateTime,
}

impl From<RealmLink> for RealmInvitation {
    fn from(l: RealmLink) -> Self {
        Self {
            email: l.email,
            client_id: l.client_id,
            organization_id: l.org_id,
            roles: l.roles,
            created_at: l.created_at,
            expires_at: l.expires_at,
        }
    }
}

/// Whom to invite.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct InviteInput {
    /// Address.
    pub email: String,
    /// Application the person goes to afterwards.
    #[serde(default)]
    pub client_id: Option<Uuid>,
    /// Organization the person becomes a member of; people with an account can be invited too.
    #[serde(default)]
    pub organization_id: Option<Uuid>,
    /// Roles in it.
    #[serde(default)]
    pub roles: Vec<Uuid>,
    /// Language of the mail: `en` (default) or `de`.
    #[serde(default)]
    pub language: String,
    /// `false`: no mail, the link is passed on by hand.
    #[serde(default = "yes")]
    pub mail: bool,
}

/// A created invitation; `link` is shown once.
#[derive(Debug, Serialize, ToSchema)]
pub struct InviteCreated {
    /// The invitation.
    pub invitation: RealmInvitation,
    /// Link to pass on.
    pub link: String,
    /// Whether it is sent by mail.
    pub mailed: bool,
}

/// Open invitations.
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/realms/{realm}/invitations",
    tag = "user directories", params(("tenant" = Uuid, Path), ("realm" = Uuid, Path)),
    responses((status = 200, body = Vec<RealmInvitation>)))]
pub async fn invitations(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, realm)): Path<(Uuid, Uuid)>,
) -> ApiResult<Json<Vec<RealmInvitation>>> {
    let (_, realm) = find(&state, &authed, tenant, realm, Some(Permission::PeopleRead)).await?;
    let links = state
        .realms
        .realm_links(realm.id, LinkKind::Invite, clock::now())
        .await?;
    Ok(Json(links.into_iter().map(RealmInvitation::from).collect()))
}

/// Invites a person; an earlier invitation to the address ends.
#[utoipa::path(post, path = "/api/v1/tenants/{tenant}/realms/{realm}/invitations",
    tag = "user directories", request_body = InviteInput,
    params(("tenant" = Uuid, Path), ("realm" = Uuid, Path)),
    responses((status = 201, body = InviteCreated), (status = 409, body = super::ErrorBody)))]
pub async fn invite(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, realm)): Path<(Uuid, Uuid)>,
    Json(input): Json<InviteInput>,
) -> ApiResult<Response> {
    let (org, realm) = find(
        &state,
        &authed,
        tenant,
        realm,
        Some(Permission::PeopleManage),
    )
    .await?;
    let email =
        normalize_email(&input.email).ok_or_else(|| ApiError::bad_request("an e-mail address"))?;
    let organization = match input.organization_id {
        None => None,
        Some(id) => Some(
            state
                .realm_orgs
                .realm_org(realm.id, id)
                .await?
                .ok_or_else(|| ApiError::bad_request("unknown organization"))?,
        ),
    };
    if organization.is_none() && !input.roles.is_empty() {
        return Err(ApiError::bad_request(
            "roles are given in an organization only",
        ));
    }
    let roles = org_roles(&state, &realm, &input.roles).await?;
    let user = state.realms.realm_user_by_email(realm.id, &email).await?;
    if organization.is_none() && user.is_some() {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "conflict",
            "an account with this address exists",
        ));
    }
    let client = match input.client_id {
        None => None,
        Some(client) => Some(
            state
                .realms
                .realm_client(realm.id, client)
                .await?
                .filter(|c| c.kind != ClientKind::Service)
                .ok_or_else(|| ApiError::bad_request("unknown application"))?,
        ),
    };
    let audit = entry(&authed, org, tenant, "realm.invite", realm.id).after(serde_json::json!({
        "email": masked(&email), "client": input.client_id, "organization": input.organization_id,
        "roles": roles }));
    let (link, token, mailed) = create_invitation(
        &state,
        &realm,
        Invite {
            client: client.as_ref(),
            org: organization.as_ref(),
            roles,
            email: &email,
            by: authed.actor.user.id.to_string(),
            by_name: None,
            language: Language::of(&input.language),
            mail: input.mail,
        },
        Some(audit),
    )
    .await?;
    let created = InviteCreated {
        link: format!("{}/invitation?token={token}", realm.issuer),
        mailed,
        invitation: link.into(),
    };
    Ok((StatusCode::CREATED, Json(created)).into_response())
}

/// Which invitation of an address.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct WithdrawQuery {
    /// Organization it is for.
    pub organization_id: Option<Uuid>,
}

/// Withdraws an invitation.
#[utoipa::path(delete, path = "/api/v1/tenants/{tenant}/realms/{realm}/invitations/{email}",
    tag = "user directories", params(("tenant" = Uuid, Path), ("realm" = Uuid, Path),
    ("email" = String, Path), ("organization_id" = Option<Uuid>, Query)), responses((status = 204)))]
pub async fn withdraw(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, realm, email)): Path<(Uuid, Uuid, String)>,
    Query(query): Query<WithdrawQuery>,
) -> ApiResult<StatusCode> {
    let (org, realm) = find(
        &state,
        &authed,
        tenant,
        realm,
        Some(Permission::PeopleManage),
    )
    .await?;
    let audit = entry(&authed, org, tenant, "realm.invite_withdraw", realm.id)
        .after(serde_json::json!({ "email": masked(&email) }));
    state
        .realms
        .delete_realm_links(
            realm.id,
            LinkKind::Invite,
            &email,
            query.organization_id,
            Some(audit),
        )
        .await?;
    Ok(StatusCode::NO_CONTENT)
}
