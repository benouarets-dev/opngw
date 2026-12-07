//! Organizations, tenants, memberships, invitations and audit log.
//!
//! Objects the actor cannot see answer 404 (no existence leak); visible objects without the
//! required permission answer 403.

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use base64::Engine;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

use super::account::{CeremonyStarted, Me, RegistrationFinish, me_view, signed_in, stored_passkey};
use super::{ApiError, ApiResult, AppState, AppStateRef, Authed};
use crate::audit::{AuditEntry, AuditRecord};
use crate::auth::{self, Ceremony, Token};
use crate::clock;
use crate::domain::{
    OrgRole, Organization, Permission, Scope, Tenant, TenantRole, User, is_valid_slug,
    normalize_email,
};
use crate::store::{AuditFilter, AuditScope, Invitation};

const INVITATION_DAYS: i64 = 7;

// ----------------------------------------------------------------------------- DTOs

/// New organization or tenant.
#[derive(Deserialize, ToSchema)]
pub struct CreateNamed {
    /// Display name.
    pub name: String,
    /// URL-safe identifier (`a-z`, `0-9`, `-`).
    pub slug: String,
}

/// Rename.
#[derive(Deserialize, ToSchema)]
pub struct Rename {
    /// New display name.
    pub name: String,
}

/// A member with its role.
#[derive(Serialize, ToSchema)]
pub struct Member<R: ToSchema> {
    /// User.
    pub user: User,
    /// Role.
    pub role: R,
}

/// Organization member.
pub type OrgMember = Member<OrgRole>;
/// Tenant member.
pub type TenantMember = Member<TenantRole>;

/// Role assignment.
#[derive(Deserialize, ToSchema)]
pub struct SetRole<R> {
    /// New role.
    pub role: R,
}

/// New invitation.
#[derive(Deserialize, ToSchema)]
pub struct Invite {
    /// E-mail of the invited person.
    pub email: String,
    /// Role in the organization.
    pub org_role: OrgRole,
    /// Optional tenant to join.
    pub tenant_id: Option<Uuid>,
    /// Role in that tenant (required with `tenant_id`).
    pub tenant_role: Option<TenantRole>,
}

/// A created invitation; the link is shown exactly once.
#[derive(Serialize, ToSchema)]
pub struct InvitationCreated {
    /// Link to send to the invited person.
    pub url: String,
    /// Expiry.
    #[serde(with = "time::serde::rfc3339")]
    pub expires_at: OffsetDateTime,
}

/// A pending invitation (without token).
#[derive(Serialize, ToSchema)]
pub struct InvitationInfo {
    /// Invited e-mail.
    pub email: String,
    /// Role in the organization.
    pub org_role: OrgRole,
    /// Tenant.
    pub tenant_id: Option<Uuid>,
    /// Role in the tenant.
    pub tenant_role: Option<TenantRole>,
    /// Expiry.
    #[serde(with = "time::serde::rfc3339")]
    pub expires_at: OffsetDateTime,
}

/// What an invited person sees before accepting.
#[derive(Serialize, ToSchema)]
pub struct InvitationPreview {
    /// Organization name.
    pub organization_name: String,
    /// Invited e-mail.
    pub email: String,
    /// Whether an account with this e-mail exists (then sign in and accept).
    pub existing_user: bool,
    /// Expiry.
    #[serde(with = "time::serde::rfc3339")]
    pub expires_at: OffsetDateTime,
}

/// Start of an invitation for a new user.
#[derive(Deserialize, ToSchema)]
pub struct InvitationStart {
    /// Display name of the new user.
    pub display_name: String,
}

/// Paging of the audit log.
#[derive(Deserialize, IntoParams)]
pub struct AuditQuery {
    /// Return records after this sequence number.
    #[serde(default)]
    pub after: i64,
    /// Maximum number of records (1–500, default 100).
    pub limit: Option<i64>,
    /// Only records with this action, e.g. `retention.delete`.
    pub action: Option<String>,
    /// `true`: the newest records, newest first (`after` is ignored).
    #[serde(default)]
    pub newest: bool,
    /// Only records before this sequence number (the next page with `newest`).
    pub before: Option<i64>,
}

impl AuditQuery {
    fn filter(&self) -> AuditFilter {
        AuditFilter {
            action: self.action.clone().filter(|a| !a.is_empty()),
            newest: self.newest,
            before: self.before,
        }
    }
}

/// Result of the chain verification.
#[derive(Serialize, ToSchema)]
pub struct AuditVerification {
    /// `true` if the whole chain is intact and every checkpoint matches.
    pub ok: bool,
    /// First record whose hash does not match.
    pub broken_at_seq: Option<i64>,
    /// Records checked.
    pub records: usize,
    /// Checkpoints whose signature and record hash match.
    pub checkpoints: usize,
    /// First problem found (chain or checkpoint).
    pub problem: Option<String>,
    /// Newest checkpoint: sequence number and time.
    pub last_checkpoint: Option<CheckpointInfo>,
    /// Public key (Ed25519, base64) the checkpoints are verified with; pin it for
    /// `opngw audit verify --public-key`.
    pub public_key: String,
}

/// A signed checkpoint.
#[derive(Serialize, ToSchema)]
pub struct CheckpointInfo {
    /// Sequence number of the newest record covered.
    pub seq: i64,
    /// Time of the signature.
    #[serde(with = "time::serde::rfc3339")]
    pub at: time::OffsetDateTime,
}

// ----------------------------------------------------------------------------- helpers

pub(super) async fn visible_org(
    state: &AppState,
    authed: &Authed,
    id: Uuid,
) -> ApiResult<Organization> {
    match state.store.organization(id).await? {
        Some(org) if authed.actor.sees_org(org.id) => Ok(org),
        _ => Err(ApiError::not_found()),
    }
}

async fn visible_tenant(state: &AppState, authed: &Authed, id: Uuid) -> ApiResult<(Tenant, Scope)> {
    let tenant = state
        .store
        .tenant(id)
        .await?
        .ok_or_else(ApiError::not_found)?;
    let org = tenant.organization_id;
    let sees = authed.actor.can(Permission::ConfigRead, Scope::Org(org))
        || authed.actor.can(Permission::AuditRead, Scope::Org(org))
        || authed.actor.tenant_role(org, tenant.id).is_some();
    if !sees {
        return Err(ApiError::not_found());
    }
    let scope = Scope::Tenant {
        org,
        tenant: tenant.id,
    };
    Ok((tenant, scope))
}

pub(super) fn name(value: &str) -> ApiResult<String> {
    let value = value.trim();
    if value.is_empty() || value.chars().count() > 100 {
        return Err(ApiError::bad_request("name must have 1–100 characters"));
    }
    Ok(value.to_owned())
}

pub(super) fn slug(value: &str) -> ApiResult<String> {
    if !is_valid_slug(value) {
        return Err(ApiError::bad_request(
            "slug must be 1–63 characters a-z, 0-9 and '-'",
        ));
    }
    Ok(value.to_owned())
}

/// Only owners may grant, change or revoke the owner role.
fn guard_owner_change(
    authed: &Authed,
    org: Uuid,
    from: Option<OrgRole>,
    to: Option<OrgRole>,
) -> ApiResult<()> {
    let touches_owner = from == Some(OrgRole::Owner) || to == Some(OrgRole::Owner);
    let is_owner =
        authed.actor.is_platform_admin() || authed.actor.org_role(org) == Some(OrgRole::Owner);
    if touches_owner && !is_owner {
        return Err(ApiError::forbidden());
    }
    Ok(())
}

/// Tenant admins cannot change or remove their own tenant role (they would lock themselves out);
/// organization owners and admins can, as they keep access through the organization.
fn guard_self(authed: &Authed, org: Uuid, user: Uuid) -> ApiResult<()> {
    if user == authed.actor.user.id && !authed.actor.can(Permission::MembersManage, Scope::Org(org))
    {
        return Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "rejected",
            "you cannot change your own tenant role; ask another admin",
        ));
    }
    Ok(())
}

/// The explicit role of `user` in `tenant`.
async fn tenant_role(
    state: &AppStateRef,
    tenant: Uuid,
    user: Uuid,
) -> ApiResult<Option<TenantRole>> {
    Ok(state
        .store
        .tenant_members(tenant)
        .await?
        .into_iter()
        .find(|(u, _)| u.id == user)
        .map(|(_, r)| r))
}

fn subject(kind: &str, id: Uuid) -> String {
    format!("{kind}:{id}")
}

// ----------------------------------------------------------------------------- organizations

/// Organizations visible to the user.
#[utoipa::path(get, path = "/api/v1/organizations", tag = "organizations",
    responses((status = 200, body = Vec<Organization>)))]
pub async fn list(
    State(state): State<AppStateRef>,
    authed: Authed,
) -> ApiResult<Json<Vec<Organization>>> {
    let orgs = state.store.organizations().await?;
    Ok(Json(
        orgs.into_iter()
            .filter(|o| authed.actor.sees_org(o.id))
            .collect(),
    ))
}

/// Creates an organization; the creator becomes owner. Platform admins on the platform surface
/// always may; on the tenant surface people signed in themselves (a session or the command line
/// tool's login, not a management token) may when `[organizations] self_service` is on, up to
/// `max_per_user` organizations they own (ADR-0165).
#[utoipa::path(post, path = "/api/v1/organizations", tag = "organizations", request_body = CreateNamed,
    responses((status = 201, body = Organization), (status = 403, body = super::ErrorBody),
        (status = 409, body = super::ErrorBody)))]
pub async fn create(
    State(state): State<AppStateRef>,
    authed: Authed,
    Json(body): Json<CreateNamed>,
) -> ApiResult<Response> {
    if state.surface == crate::domain::Surface::Platform {
        authed.require(Permission::PlatformManage, Scope::Platform)?;
    } else {
        self_service(&state, &authed)?;
    }
    let org = Organization {
        id: Uuid::now_v7(),
        name: name(&body.name)?,
        slug: slug(&body.slug)?,
        created_at: clock::now(),
    };
    let actor = authed.actor.user.id;
    let entry = AuditEntry::new(
        Some(actor),
        "organization.create",
        subject("organization", org.id),
    )
    .org(org.id)
    .after(&org);
    state.store.create_organization(&org, actor, entry).await?;
    Ok((StatusCode::CREATED, Json(org)).into_response())
}

/// Whether the caller may create an organization on the tenant surface (ADR-0165).
fn self_service(state: &AppState, authed: &Authed) -> ApiResult<()> {
    if authed.actor.grant.is_some() {
        return Err(ApiError::forbidden());
    }
    let config = state.organizations;
    if !config.self_service {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "self_service_disabled",
            "this installation does not let people create organizations; a platform \
             administrator creates them in the platform console",
        ));
    }
    if let Some(max) = config.max_per_user {
        let owned = authed
            .actor
            .orgs
            .iter()
            .filter(|m| m.role == OrgRole::Owner)
            .count();
        if owned >= usize::try_from(max).unwrap_or(usize::MAX) {
            return Err(ApiError::new(
                StatusCode::FORBIDDEN,
                "organization_limit",
                format!("you own {owned} organizations; this installation allows {max} per person"),
            ));
        }
    }
    Ok(())
}

/// One organization.
#[utoipa::path(get, path = "/api/v1/organizations/{org}", tag = "organizations",
    params(("org" = Uuid, Path)), responses((status = 200, body = Organization)))]
pub async fn get(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(org): Path<Uuid>,
) -> ApiResult<Json<Organization>> {
    Ok(Json(visible_org(&state, &authed, org).await?))
}

/// Renames an organization.
#[utoipa::path(patch, path = "/api/v1/organizations/{org}", tag = "organizations", request_body = Rename,
    params(("org" = Uuid, Path)), responses((status = 200, body = Organization)))]
pub async fn rename(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(org): Path<Uuid>,
    Json(body): Json<Rename>,
) -> ApiResult<Json<Organization>> {
    let before = visible_org(&state, &authed, org).await?;
    authed.require(Permission::OrgManage, Scope::Org(org))?;
    let new_name = name(&body.name)?;
    let entry = AuditEntry::new(
        Some(authed.actor.user.id),
        "organization.rename",
        subject("organization", org),
    )
    .org(org)
    .before(serde_json::json!({ "name": before.name }))
    .after(serde_json::json!({ "name": new_name }));
    state
        .store
        .rename_organization(org, &new_name, entry)
        .await?;
    Ok(Json(Organization {
        name: new_name,
        ..before
    }))
}

// ----------------------------------------------------------------------------- tenants

/// Tenants of an organization the user can open.
#[utoipa::path(get, path = "/api/v1/organizations/{org}/tenants", tag = "organizations",
    params(("org" = Uuid, Path)), responses((status = 200, body = Vec<Tenant>)))]
pub async fn tenants(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(org): Path<Uuid>,
) -> ApiResult<Json<Vec<Tenant>>> {
    visible_org(&state, &authed, org).await?;
    let all = authed.actor.can(Permission::ConfigRead, Scope::Org(org));
    let tenants = state.store.tenants(org).await?;
    Ok(Json(
        tenants
            .into_iter()
            .filter(|t| all || authed.actor.tenant_role(org, t.id).is_some())
            .collect(),
    ))
}

/// Creates a tenant.
#[utoipa::path(post, path = "/api/v1/organizations/{org}/tenants", tag = "organizations", request_body = CreateNamed,
    params(("org" = Uuid, Path)), responses((status = 201, body = Tenant), (status = 409, body = super::ErrorBody)))]
pub async fn create_tenant(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(org): Path<Uuid>,
    Json(body): Json<CreateNamed>,
) -> ApiResult<Response> {
    visible_org(&state, &authed, org).await?;
    authed.require(Permission::OrgManage, Scope::Org(org))?;
    let tenant = Tenant {
        id: Uuid::now_v7(),
        organization_id: org,
        name: name(&body.name)?,
        slug: slug(&body.slug)?,
        created_at: clock::now(),
        region: None,
    };
    let entry = AuditEntry::new(
        Some(authed.actor.user.id),
        "tenant.create",
        subject("tenant", tenant.id),
    )
    .org(org)
    .tenant(tenant.id)
    .after(&tenant);
    state.store.create_tenant(&tenant, entry).await?;
    Ok((StatusCode::CREATED, Json(tenant)).into_response())
}

/// The data region of a tenant.
#[derive(Deserialize, ToSchema)]
pub struct SetRegion {
    /// A region with at least one approved gateway.
    pub region: String,
}

/// Regions with at least one approved gateway (candidates for a tenant's data region).
#[utoipa::path(get, path = "/api/v1/regions", tag = "organizations",
    responses((status = 200, body = Vec<String>)))]
pub async fn regions(
    State(state): State<AppStateRef>,
    _authed: Authed,
) -> ApiResult<Json<Vec<String>>> {
    Ok(Json(state.store.gateway_regions().await?))
}

/// Pins a tenant to a data region (once; ADR-0042): only gateways of the region serve its routes,
/// and its traffic records and security events stay there. Every route needs a host, so edges can
/// send requests to the region.
#[utoipa::path(put, path = "/api/v1/organizations/{org}/tenants/{tenant}/region",
    tag = "organizations", request_body = SetRegion,
    params(("org" = Uuid, Path), ("tenant" = Uuid, Path)),
    responses((status = 200, body = Tenant), (status = 409, body = super::ErrorBody)))]
pub async fn set_region(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((org, tenant)): Path<(Uuid, Uuid)>,
    Json(input): Json<SetRegion>,
) -> ApiResult<Json<Tenant>> {
    visible_org(&state, &authed, org).await?;
    authed.require(Permission::OrgManage, Scope::Org(org))?;
    let current = state
        .store
        .tenant(tenant)
        .await?
        .filter(|t| t.organization_id == org)
        .ok_or_else(ApiError::not_found)?;
    // Gateways learn their region from their node identity; without it a pinned tenant would be
    // refused everywhere (pinning fails closed).
    if !state
        .pki
        .authorities()
        .await?
        .iter()
        .any(|ca| ca.id == super::pki::INFRA_CA)
    {
        return Err(ApiError::bad_request(
            "data regions need the PKI (node identities); set up the certificate authority first",
        ));
    }
    let region = input.region.trim().to_owned();
    if !state.store.gateway_regions().await?.contains(&region) {
        return Err(ApiError::bad_request(format!(
            "no approved gateway in region {region:?}"
        )));
    }
    if state
        .config
        .routes(tenant)
        .await?
        .iter()
        .any(|r| r.host.is_none())
    {
        return Err(ApiError::bad_request(
            "every route of a pinned tenant needs a host (edges send requests to the region by host)",
        ));
    }
    let entry = AuditEntry::new(
        Some(authed.actor.user.id),
        "tenant.region.set",
        subject("tenant", tenant),
    )
    .org(org)
    .tenant(tenant)
    .after(serde_json::json!({ "region": region }));
    state
        .store
        .set_tenant_region(tenant, &region, entry)
        .await
        .map_err(|e| match e {
            crate::store::StoreError::Conflict => ApiError::new(
                StatusCode::CONFLICT,
                "conflict",
                "the tenant already has a data region; it cannot be changed",
            ),
            e => e.into(),
        })?;
    super::config::republish(&state, None).await?;
    Ok(Json(Tenant {
        region: Some(region),
        ..current
    }))
}

// ----------------------------------------------------------------------------- members

/// Members of an organization.
#[utoipa::path(get, path = "/api/v1/organizations/{org}/members", tag = "organizations",
    params(("org" = Uuid, Path)), responses((status = 200, body = Vec<OrgMember>)))]
pub async fn members(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(org): Path<Uuid>,
) -> ApiResult<Json<Vec<OrgMember>>> {
    visible_org(&state, &authed, org).await?;
    authed.require(Permission::OrgRead, Scope::Org(org))?;
    let members = state.store.org_members(org).await?;
    Ok(Json(
        members
            .into_iter()
            .map(|(user, role)| Member { user, role })
            .collect(),
    ))
}

/// Adds an existing user to an organization or changes the role.
#[utoipa::path(put, path = "/api/v1/organizations/{org}/members/{user}", tag = "organizations",
    request_body = SetRole<OrgRole>, params(("org" = Uuid, Path), ("user" = Uuid, Path)),
    responses((status = 204), (status = 422, body = super::ErrorBody)))]
pub async fn set_member(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((org, user)): Path<(Uuid, Uuid)>,
    Json(body): Json<SetRole<OrgRole>>,
) -> ApiResult<StatusCode> {
    visible_org(&state, &authed, org).await?;
    authed.require(Permission::MembersManage, Scope::Org(org))?;
    let current = state
        .store
        .org_members(org)
        .await?
        .into_iter()
        .find(|(u, _)| u.id == user)
        .map(|(_, r)| r);
    guard_owner_change(&authed, org, current, Some(body.role))?;
    let entry = AuditEntry::new(
        Some(authed.actor.user.id),
        "organization.member.set",
        subject("user", user),
    )
    .org(org)
    .before(current)
    .after(body.role);
    state
        .store
        .set_org_member(org, user, body.role, entry)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Removes a member from the organization and all its tenants.
#[utoipa::path(delete, path = "/api/v1/organizations/{org}/members/{user}", tag = "organizations",
    params(("org" = Uuid, Path), ("user" = Uuid, Path)), responses((status = 204), (status = 422, body = super::ErrorBody)))]
pub async fn remove_member(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((org, user)): Path<(Uuid, Uuid)>,
) -> ApiResult<StatusCode> {
    visible_org(&state, &authed, org).await?;
    authed.require(Permission::MembersManage, Scope::Org(org))?;
    let current = state
        .store
        .org_members(org)
        .await?
        .into_iter()
        .find(|(u, _)| u.id == user)
        .map(|(_, r)| r)
        .ok_or_else(ApiError::not_found)?;
    guard_owner_change(&authed, org, Some(current), None)?;
    let entry = AuditEntry::new(
        Some(authed.actor.user.id),
        "organization.member.remove",
        subject("user", user),
    )
    .org(org)
    .before(current);
    state.store.remove_org_member(org, user, entry).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Explicit members of a tenant.
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/members", tag = "organizations",
    params(("tenant" = Uuid, Path)), responses((status = 200, body = Vec<TenantMember>)))]
pub async fn tenant_members(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
) -> ApiResult<Json<Vec<TenantMember>>> {
    let (_, scope) = visible_tenant(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigRead, scope)?;
    let members = state.store.tenant_members(tenant).await?;
    Ok(Json(
        members
            .into_iter()
            .map(|(user, role)| Member { user, role })
            .collect(),
    ))
}

/// Adds an organization member to a tenant or changes the role.
#[utoipa::path(put, path = "/api/v1/tenants/{tenant}/members/{user}", tag = "organizations",
    request_body = SetRole<TenantRole>, params(("tenant" = Uuid, Path), ("user" = Uuid, Path)),
    responses((status = 204), (status = 422, body = super::ErrorBody)))]
pub async fn set_tenant_member(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, user)): Path<(Uuid, Uuid)>,
    Json(body): Json<SetRole<TenantRole>>,
) -> ApiResult<StatusCode> {
    let (t, scope) = visible_tenant(&state, &authed, tenant).await?;
    authed.require(Permission::MembersManage, scope)?;
    guard_self(&authed, t.organization_id, user)?;
    let current = tenant_role(&state, tenant, user).await?;
    let entry = AuditEntry::new(
        Some(authed.actor.user.id),
        "tenant.member.set",
        subject("user", user),
    )
    .org(t.organization_id)
    .tenant(tenant)
    .before(current)
    .after(body.role);
    state
        .store
        .set_tenant_member(tenant, user, body.role, entry)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Removes a tenant member.
#[utoipa::path(delete, path = "/api/v1/tenants/{tenant}/members/{user}", tag = "organizations",
    params(("tenant" = Uuid, Path), ("user" = Uuid, Path)), responses((status = 204)))]
pub async fn remove_tenant_member(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, user)): Path<(Uuid, Uuid)>,
) -> ApiResult<StatusCode> {
    let (t, scope) = visible_tenant(&state, &authed, tenant).await?;
    authed.require(Permission::MembersManage, scope)?;
    guard_self(&authed, t.organization_id, user)?;
    let current = tenant_role(&state, tenant, user).await?;
    let entry = AuditEntry::new(
        Some(authed.actor.user.id),
        "tenant.member.remove",
        subject("user", user),
    )
    .org(t.organization_id)
    .tenant(tenant)
    .before(current);
    state
        .store
        .remove_tenant_member(tenant, user, entry)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

// ----------------------------------------------------------------------------- invitations

/// Invites a person by e-mail. Tenant admins may invite into their tenant as organization members.
#[utoipa::path(post, path = "/api/v1/organizations/{org}/invitations", tag = "organizations", request_body = Invite,
    params(("org" = Uuid, Path)), responses((status = 201, body = InvitationCreated)))]
pub async fn invite(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(org): Path<Uuid>,
    Json(body): Json<Invite>,
) -> ApiResult<Response> {
    visible_org(&state, &authed, org).await?;
    let email =
        normalize_email(&body.email).ok_or_else(|| ApiError::bad_request("invalid e-mail"))?;
    let org_level = authed.actor.can(Permission::MembersManage, Scope::Org(org));
    match (body.tenant_id, body.tenant_role) {
        (Some(tenant), Some(_)) => {
            let t = state
                .store
                .tenant(tenant)
                .await?
                .filter(|t| t.organization_id == org);
            let t = t.ok_or_else(|| {
                ApiError::bad_request("tenant does not belong to the organization")
            })?;
            let tenant_level = authed.actor.can(
                Permission::MembersManage,
                Scope::Tenant { org, tenant: t.id },
            );
            let tenant_invite = tenant_level && body.org_role == OrgRole::Member;
            if !org_level && !tenant_invite {
                return Err(ApiError::forbidden());
            }
        }
        (None, None) if org_level => {}
        (None, None) => return Err(ApiError::forbidden()),
        _ => {
            return Err(ApiError::bad_request(
                "tenant_id and tenant_role go together",
            ));
        }
    }
    guard_owner_change(&authed, org, None, Some(body.org_role))?;

    let token = Token::generate();
    let now = clock::now();
    let invitation = Invitation {
        token_hash: token.hash,
        email,
        organization_id: org,
        org_role: body.org_role,
        tenant_id: body.tenant_id,
        tenant_role: body.tenant_role,
        invited_by: authed.actor.user.id,
        created_at: now,
        expires_at: now + time::Duration::days(INVITATION_DAYS),
        accepted_at: None,
    };
    let entry = AuditEntry::new(
        Some(authed.actor.user.id),
        "invitation.create",
        format!("invitation:{}", invitation.email),
    )
    .org(org)
    .after(serde_json::json!({
        "email": invitation.email,
        "org_role": invitation.org_role,
        "tenant_id": invitation.tenant_id,
        "tenant_role": invitation.tenant_role,
    }));
    state.store.create_invitation(&invitation, entry).await?;
    let created = InvitationCreated {
        url: format!("{}/invite/{}", state.tenant_origin, token.secret),
        expires_at: invitation.expires_at,
    };
    Ok((StatusCode::CREATED, Json(created)).into_response())
}

/// Pending invitations of an organization.
#[utoipa::path(get, path = "/api/v1/organizations/{org}/invitations", tag = "organizations",
    params(("org" = Uuid, Path)), responses((status = 200, body = Vec<InvitationInfo>)))]
pub async fn invitations(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(org): Path<Uuid>,
) -> ApiResult<Json<Vec<InvitationInfo>>> {
    visible_org(&state, &authed, org).await?;
    authed.require(Permission::MembersManage, Scope::Org(org))?;
    let list = state.store.invitations(org).await?;
    Ok(Json(
        list.into_iter()
            .map(|i| InvitationInfo {
                email: i.email,
                org_role: i.org_role,
                tenant_id: i.tenant_id,
                tenant_role: i.tenant_role,
                expires_at: i.expires_at,
            })
            .collect(),
    ))
}

async fn pending_invitation(state: &AppState, token: &str) -> ApiResult<Invitation> {
    let invitation = state.store.invitation(&auth::hash_token(token)).await?;
    invitation
        .filter(|i| i.accepted_at.is_none() && i.expires_at > clock::now())
        .ok_or_else(ApiError::not_found)
}

/// What the invitation link shows (no sign-in required; the token is the secret).
#[utoipa::path(get, path = "/api/v1/invitations/{token}", tag = "organizations",
    params(("token" = String, Path)), responses((status = 200, body = InvitationPreview)))]
pub async fn invitation_preview(
    State(state): State<AppStateRef>,
    Path(token): Path<String>,
) -> ApiResult<Json<InvitationPreview>> {
    let invitation = pending_invitation(&state, &token).await?;
    let org = state
        .store
        .organization(invitation.organization_id)
        .await?
        .ok_or_else(ApiError::not_found)?;
    let existing_user = state
        .store
        .user_by_email(&invitation.email)
        .await?
        .is_some();
    Ok(Json(InvitationPreview {
        organization_name: org.name,
        email: invitation.email,
        existing_user,
        expires_at: invitation.expires_at,
    }))
}

/// Starts creating a new account from an invitation (passkey registration).
#[utoipa::path(post, path = "/api/v1/invitations/{token}/start", tag = "organizations", request_body = InvitationStart,
    params(("token" = String, Path)), responses((status = 200, body = CeremonyStarted)))]
pub async fn invitation_start(
    State(state): State<AppStateRef>,
    Path(token): Path<String>,
    Json(body): Json<InvitationStart>,
) -> ApiResult<Json<CeremonyStarted>> {
    let invitation = pending_invitation(&state, &token).await?;
    if state
        .store
        .user_by_email(&invitation.email)
        .await?
        .is_some()
    {
        return Err(ApiError::bad_request(
            "an account exists; sign in and accept the invitation",
        ));
    }
    let display_name = name(&body.display_name)?;
    let user_id = Uuid::now_v7();
    let (challenge, reg) = state.webauthn.start_passkey_registration(
        user_id,
        &invitation.email,
        &display_name,
        None,
    )?;
    let ceremony_id = state
        .ceremonies
        .insert(Ceremony::Invitation {
            state: reg,
            user_id,
            token_hash: invitation.token_hash,
            display_name,
        })
        .ok_or_else(|| ApiError::unavailable("too many pending sign-ins, retry later"))?;
    Ok(Json(CeremonyStarted {
        ceremony_id,
        options: serde_json::to_value(challenge)
            .map_err(|_| ApiError::bad_request("cannot encode options"))?,
    }))
}

/// Completes the invitation for a new account and signs the user in.
#[utoipa::path(post, path = "/api/v1/invitations/{token}/finish", tag = "organizations", request_body = RegistrationFinish,
    params(("token" = String, Path)), responses((status = 200, body = Me)))]
pub async fn invitation_finish(
    State(state): State<AppStateRef>,
    Path(token): Path<String>,
    headers: axum::http::HeaderMap,
    Json(body): Json<RegistrationFinish>,
) -> ApiResult<Response> {
    let invitation = pending_invitation(&state, &token).await?;
    let Some(Ceremony::Invitation {
        state: reg,
        user_id,
        token_hash,
        display_name,
    }) = state.ceremonies.take(body.ceremony_id)
    else {
        return Err(ApiError::bad_request("unknown or expired ceremony"));
    };
    if token_hash != invitation.token_hash {
        return Err(ApiError::bad_request(
            "ceremony belongs to another invitation",
        ));
    }
    let passkey = state
        .webauthn
        .finish_passkey_registration(&body.credential, &reg)?;
    let user = User {
        id: user_id,
        email: invitation.email.clone(),
        display_name,
        super_admin: false,
        platform_admin: false,
        sso_idp_id: None,
        created_at: clock::now(),
    };
    let stored = stored_passkey(user_id, "Initial passkey", &passkey)?;
    let entry = AuditEntry::new(Some(user_id), "invitation.accept", subject("user", user_id))
        .org(invitation.organization_id)
        .after(serde_json::json!({ "email": user.email, "new_user": true }));
    state
        .store
        .accept_invitation(
            &invitation.token_hash,
            user_id,
            Some((&user, &stored)),
            entry,
        )
        .await?;
    signed_in(&state, user_id, true, &headers, false).await
}

/// Accepts an invitation with the signed-in account (e-mail must match).
#[utoipa::path(post, path = "/api/v1/invitations/{token}/accept", tag = "organizations",
    params(("token" = String, Path)), responses((status = 200, body = Me)))]
pub async fn invitation_accept(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(token): Path<String>,
) -> ApiResult<Json<Me>> {
    let invitation = pending_invitation(&state, &token).await?;
    let user = authed.actor.user.id;
    if invitation.email != authed.actor.user.email {
        return Err(ApiError::forbidden());
    }
    let entry = AuditEntry::new(Some(user), "invitation.accept", subject("user", user))
        .org(invitation.organization_id)
        .after(serde_json::json!({ "email": invitation.email, "new_user": false }));
    state
        .store
        .accept_invitation(&invitation.token_hash, user, None, entry)
        .await?;
    Ok(Json(me_view(&state, user).await?))
}

// ----------------------------------------------------------------------------- audit

fn limit(q: &AuditQuery) -> i64 {
    q.limit.unwrap_or(100).clamp(1, 500)
}

/// Audit log of an organization (including its tenants).
#[utoipa::path(get, path = "/api/v1/organizations/{org}/audit", tag = "organizations",
    params(("org" = Uuid, Path), AuditQuery), responses((status = 200, body = Vec<AuditRecord>)))]
pub async fn org_audit(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(org): Path<Uuid>,
    Query(q): Query<AuditQuery>,
) -> ApiResult<Json<Vec<AuditRecord>>> {
    visible_org(&state, &authed, org).await?;
    authed.require(Permission::AuditRead, Scope::Org(org))?;
    Ok(Json(
        state
            .store
            .audit_records(AuditScope::Org(org), q.after, limit(&q), &q.filter())
            .await?,
    ))
}

/// Audit log of a tenant.
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/audit", tag = "organizations",
    params(("tenant" = Uuid, Path), AuditQuery), responses((status = 200, body = Vec<AuditRecord>)))]
pub async fn tenant_audit(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
    Query(q): Query<AuditQuery>,
) -> ApiResult<Json<Vec<AuditRecord>>> {
    let (_, scope) = visible_tenant(&state, &authed, tenant).await?;
    authed.require(Permission::AuditRead, scope)?;
    Ok(Json(
        state
            .store
            .audit_records(AuditScope::Tenant(tenant), q.after, limit(&q), &q.filter())
            .await?,
    ))
}

/// Verifies the hash chain of the whole audit log (platform administrators).
#[utoipa::path(get, path = "/api/v1/audit/verify", tag = "organizations",
    responses((status = 200, body = AuditVerification)))]
pub async fn verify_audit(
    State(state): State<AppStateRef>,
    authed: Authed,
) -> ApiResult<Json<AuditVerification>> {
    authed.require(Permission::PlatformManage, Scope::Platform)?;
    let broken = state.store.verify_audit_chain().await?;
    let lines = audit_export_lines(&state, None).await?;
    let result = opngw_core::audit::verify_export(
        lines.iter().map(String::as_str),
        Some(&state.signer.public_key()),
    )
    .map_err(|e| ApiError::internal(&e))?;
    let last = state.store.audit_checkpoints().await?.pop();
    Ok(Json(AuditVerification {
        ok: broken.is_none() && result.problem.is_none(),
        broken_at_seq: broken,
        records: result.records,
        checkpoints: result.checkpoints,
        problem: result.problem,
        last_checkpoint: last.map(|c| CheckpointInfo {
            seq: c.seq,
            at: c.at,
        }),
        public_key: state.signer.public_key(),
    }))
}

/// The export as JSON Lines (ADR-0037): header, records as stored, and – for the whole log – the
/// checkpoints after signing the newest record.
async fn audit_export_lines(state: &AppState, scope: Option<AuditScope>) -> ApiResult<Vec<String>> {
    use opngw_core::audit::{ExportCheckpoint, ExportHeader, ExportLine, ExportScope};
    let export_scope = match scope {
        None => ExportScope::Platform,
        Some(AuditScope::Org(_)) => ExportScope::Organization,
        Some(AuditScope::Tenant(_)) => ExportScope::Tenant,
    };
    let checkpoints = if scope.is_none() {
        crate::audit::checkpoint(state.store.as_ref(), &state.signer).await?;
        state.store.audit_checkpoints().await?
    } else {
        Vec::new()
    };
    let rfc3339 = |at: time::OffsetDateTime| {
        at.format(&time::format_description::well_known::Rfc3339)
            .unwrap_or_default()
    };
    let header = ExportLine::Header(ExportHeader {
        format: 1,
        scope: export_scope,
        public_key: state.signer.public_key(),
        exported_at: rfc3339(crate::clock::now()),
    });
    let records = state
        .store
        .audit_export(scope)
        .await?
        .into_iter()
        .map(ExportLine::Record);
    let checkpoints = checkpoints.into_iter().map(|c| {
        ExportLine::Checkpoint(ExportCheckpoint {
            seq: c.seq,
            hash: crate::audit::hex(&c.hash),
            at: rfc3339(c.at),
            signature: base64::engine::general_purpose::STANDARD.encode(&c.signature),
        })
    });
    std::iter::once(header)
        .chain(records)
        .chain(checkpoints)
        .map(|line| serde_json::to_string(&line).map_err(|e| ApiError::internal(&e)))
        .collect()
}

/// JSON Lines download.
fn ndjson(lines: &[String], name: &str) -> Response {
    let mut body = lines.join("\n");
    body.push('\n');
    (
        [
            (header::CONTENT_TYPE, "application/x-ndjson".to_owned()),
            (
                header::CONTENT_DISPOSITION,
                format!("attachment; filename=\"{name}\""),
            ),
        ],
        body,
    )
        .into_response()
}

/// Export of the whole audit log with signed checkpoints, verifiable offline with
/// `opngw audit verify` (platform administrators).
#[utoipa::path(get, path = "/api/v1/audit/export", tag = "organizations",
    responses((status = 200, content_type = "application/x-ndjson", body = String)))]
pub async fn export_audit(State(state): State<AppStateRef>, authed: Authed) -> ApiResult<Response> {
    authed.require(Permission::PlatformManage, Scope::Platform)?;
    let lines = audit_export_lines(&state, None).await?;
    Ok(ndjson(&lines, "opngw-audit.jsonl"))
}

/// Export of a tenant's audit records with their hashes (JSON Lines).
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/audit/export", tag = "organizations",
    params(("tenant" = Uuid, Path)),
    responses((status = 200, content_type = "application/x-ndjson", body = String)))]
pub async fn export_tenant_audit(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
) -> ApiResult<Response> {
    let (t, scope) = visible_tenant(&state, &authed, tenant).await?;
    authed.require(Permission::AuditRead, scope)?;
    let lines = audit_export_lines(&state, Some(AuditScope::Tenant(tenant))).await?;
    Ok(ndjson(&lines, &format!("opngw-audit-{}.jsonl", t.slug)))
}
