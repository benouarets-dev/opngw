//! Management of organizations, roles and permissions of user directories (ADR-0050).

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, put};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use super::login::org::org_roles;
use super::realms::{PageQuery, entry, find, find_user, user_entry};
use super::{ApiError, ApiResult, AppState, AppStateRef, Authed};
use crate::clock;
use crate::domain::{Permission, is_valid_slug};
use crate::realm::Realm;
use crate::realm::org::{Group, ManagedBy, OrgMember, Organization, Role, RoleInput, RoleKind};
use crate::store::StoreError;

/// Roles of a directory at most.
const MAX_ROLES: usize = 100;

pub(super) fn routes() -> Router<AppStateRef> {
    Router::new()
        .route(
            "/tenants/{tenant}/realms/{realm}/roles",
            get(roles).post(create_role),
        )
        .route(
            "/tenants/{tenant}/realms/{realm}/roles/{role}",
            put(update_role).delete(delete_role),
        )
        .route(
            "/tenants/{tenant}/realms/{realm}/users/{user}/roles",
            get(user_roles).put(set_user_roles),
        )
        .route(
            "/tenants/{tenant}/realms/{realm}/groups",
            get(groups).post(create_group),
        )
        .route(
            "/tenants/{tenant}/realms/{realm}/groups/{group}",
            delete(delete_group),
        )
        .route(
            "/tenants/{tenant}/realms/{realm}/users/{user}/groups",
            get(user_groups).put(set_user_groups),
        )
        .route(
            "/tenants/{tenant}/realms/{realm}/organizations",
            get(organizations).post(create_organization),
        )
        .route(
            "/tenants/{tenant}/realms/{realm}/organizations/{org}",
            get(organization)
                .put(update_organization)
                .delete(delete_organization),
        )
        .route(
            "/tenants/{tenant}/realms/{realm}/organizations/{org}/members",
            get(members),
        )
        .route(
            "/tenants/{tenant}/realms/{realm}/organizations/{org}/members/{user}",
            put(set_member).delete(remove_member),
        )
}

// ----------------------------------------------------------------------------- groups

/// `409 managed_by_manifest`: a deployment of the application's manifest defines the entry, so
/// only a change of that manifest changes or removes it (ADR-0076 addendum "directory schema").
pub(super) fn managed_by_manifest(what: &str, by: &ManagedBy) -> ApiError {
    ApiError::new(
        StatusCode::CONFLICT,
        "managed_by_manifest",
        format!(
            "the {what} is defined by resource {} in the manifest of application {}; change the \
             manifest and deploy",
            by.resource, by.application
        ),
    )
}

/// `?details=true`: groups as objects with `managed_by` instead of names.
#[derive(Debug, Deserialize, utoipa::IntoParams)]
pub struct GroupsQuery {
    /// Answer `[{name, managed_by}]` instead of names.
    #[serde(default)]
    details: bool,
}

/// The groups of a directory: names, or with `details` objects.
#[derive(Debug, Serialize, ToSchema)]
#[serde(untagged)]
pub enum GroupList {
    /// Names.
    Names(Vec<String>),
    /// Groups with the application resource that manages each.
    Details(Vec<Group>),
}

/// Names of the groups in a directory; with `details=true` each with `managed_by`.
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/realms/{realm}/groups", tag = "user directories",
    params(("tenant" = Uuid, Path), ("realm" = Uuid, Path), GroupsQuery),
    responses((status = 200, body = GroupList)))]
pub async fn groups(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, realm)): Path<(Uuid, Uuid)>,
    Query(query): Query<GroupsQuery>,
) -> ApiResult<Json<GroupList>> {
    let (_, realm) = find(&state, &authed, tenant, realm, Some(Permission::PeopleRead)).await?;
    Ok(Json(if query.details {
        GroupList::Details(state.realm_orgs.realm_group_entries(realm.id).await?)
    } else {
        GroupList::Names(state.realm_orgs.realm_groups(realm.id).await?)
    }))
}

/// A group's stable name, used in tokens.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct GroupInput {
    name: String,
}

/// Creates an empty group.
#[utoipa::path(post, path = "/api/v1/tenants/{tenant}/realms/{realm}/groups", tag = "user directories",
    params(("tenant" = Uuid, Path), ("realm" = Uuid, Path)),
    request_body = GroupInput, responses((status = 201, body = String)))]
pub async fn create_group(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, realm)): Path<(Uuid, Uuid)>,
    Json(input): Json<GroupInput>,
) -> ApiResult<Response> {
    let (org, realm) = find(
        &state,
        &authed,
        tenant,
        realm,
        Some(Permission::MembersManage),
    )
    .await?;
    if !is_valid_slug(&input.name) {
        return Err(ApiError::bad_request("group name must be a slug"));
    }
    let audit = entry(&authed, org, tenant, "realm.group_create", realm.id)
        .after(serde_json::json!({ "group": input.name }));
    state
        .realm_orgs
        .create_realm_group(realm.id, &input.name, audit)
        .await?;
    Ok((StatusCode::CREATED, Json(input.name)).into_response())
}

/// Deletes a group and its memberships.
#[utoipa::path(delete, path = "/api/v1/tenants/{tenant}/realms/{realm}/groups/{group}",
    tag = "user directories", params(("tenant" = Uuid, Path), ("realm" = Uuid, Path),
    ("group" = String, Path)), responses((status = 204)))]
pub async fn delete_group(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, realm, group)): Path<(Uuid, Uuid, String)>,
) -> ApiResult<StatusCode> {
    let (org, realm) = find(
        &state,
        &authed,
        tenant,
        realm,
        Some(Permission::MembersManage),
    )
    .await?;
    if let Some(by) = state
        .realm_orgs
        .realm_group_entries(realm.id)
        .await?
        .into_iter()
        .find(|g| g.name == group)
        .and_then(|g| g.managed_by)
    {
        return Err(managed_by_manifest("group", &by));
    }
    let audit = entry(&authed, org, tenant, "realm.group_delete", realm.id)
        .before(serde_json::json!({ "group": group }));
    state
        .realm_orgs
        .delete_realm_group(realm.id, &group, audit)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Names of the person's groups.
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/realms/{realm}/users/{user}/groups",
    tag = "user directories", params(("tenant" = Uuid, Path), ("realm" = Uuid, Path),
    ("user" = Uuid, Path)), responses((status = 200, body = Vec<String>)))]
pub async fn user_groups(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, realm, user)): Path<(Uuid, Uuid, Uuid)>,
) -> ApiResult<Json<Vec<String>>> {
    find_user(&state, &authed, tenant, realm, user, Permission::PeopleRead).await?;
    Ok(Json(state.realm_orgs.realm_user_groups(realm, user).await?))
}

/// The complete list of groups a person should belong to.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct GroupsInput {
    groups: Vec<String>,
}

/// Replaces the person's group membership.
#[utoipa::path(put, path = "/api/v1/tenants/{tenant}/realms/{realm}/users/{user}/groups",
    tag = "user directories", params(("tenant" = Uuid, Path), ("realm" = Uuid, Path),
    ("user" = Uuid, Path)), request_body = GroupsInput, responses((status = 204)))]
pub async fn set_user_groups(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, realm, user)): Path<(Uuid, Uuid, Uuid)>,
    Json(mut input): Json<GroupsInput>,
) -> ApiResult<StatusCode> {
    let (org, _, _) = find_user(
        &state,
        &authed,
        tenant,
        realm,
        user,
        Permission::PeopleManage,
    )
    .await?;
    input.groups.sort_unstable();
    input.groups.dedup();
    if input.groups.len() > 25 || input.groups.iter().any(|name| !is_valid_slug(name)) {
        return Err(ApiError::bad_request("at most 25 group names, each a slug"));
    }
    let audit = user_entry(&authed, org, tenant, "realm.user_groups", user)
        .after(serde_json::json!({ "groups": input.groups }));
    match state
        .realm_orgs
        .set_realm_user_groups(realm, user, &input.groups, audit)
        .await
    {
        Ok(()) => Ok(StatusCode::NO_CONTENT),
        Err(StoreError::NotFound) => Err(ApiError::bad_request("unknown group")),
        Err(error) => Err(error.into()),
    }
}

// ----------------------------------------------------------------------------- roles

/// Roles, by name.
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/realms/{realm}/roles", tag = "user directories",
    params(("tenant" = Uuid, Path), ("realm" = Uuid, Path)), responses((status = 200, body = Vec<Role>)))]
pub async fn roles(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, realm)): Path<(Uuid, Uuid)>,
) -> ApiResult<Json<Vec<Role>>> {
    let (_, realm) = find(&state, &authed, tenant, realm, None).await?;
    Ok(Json(state.realm_orgs.realm_roles(realm.id).await?))
}

/// Creates a role.
#[utoipa::path(post, path = "/api/v1/tenants/{tenant}/realms/{realm}/roles", tag = "user directories",
    request_body = RoleInput, params(("tenant" = Uuid, Path), ("realm" = Uuid, Path)),
    responses((status = 201, body = Role)))]
pub async fn create_role(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, realm)): Path<(Uuid, Uuid)>,
    Json(mut input): Json<RoleInput>,
) -> ApiResult<Response> {
    let (org, realm) = find(
        &state,
        &authed,
        tenant,
        realm,
        Some(Permission::MembersManage),
    )
    .await?;
    input.check().map_err(ApiError::bad_request)?;
    if state.realm_orgs.realm_roles(realm.id).await?.len() >= MAX_ROLES {
        return Err(ApiError::bad_request(format!("at most {MAX_ROLES} roles")));
    }
    let role = Role {
        id: Uuid::now_v7(),
        realm_id: realm.id,
        name: input.name,
        description: input.description,
        kind: input.kind,
        permissions: input.permissions,
        manage_members: input.manage_members,
        created_at: clock::now(),
        managed_by: None,
    };
    let audit = entry(&authed, org, tenant, "realm.role_create", realm.id)
        .after(serde_json::json!({ "role": role.id, "name": role.name,
            "permissions": role.permissions, "manage_members": role.manage_members }));
    state.realm_orgs.save_realm_role(&role, audit).await?;
    Ok((StatusCode::CREATED, Json(role)).into_response())
}

/// Changes a role (not where it is given); counts from the next token on.
#[utoipa::path(put, path = "/api/v1/tenants/{tenant}/realms/{realm}/roles/{role}",
    tag = "user directories", request_body = RoleInput, params(("tenant" = Uuid, Path),
    ("realm" = Uuid, Path), ("role" = Uuid, Path)), responses((status = 200, body = Role)))]
pub async fn update_role(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, realm, role)): Path<(Uuid, Uuid, Uuid)>,
    Json(mut input): Json<RoleInput>,
) -> ApiResult<Json<Role>> {
    let (org, realm) = find(
        &state,
        &authed,
        tenant,
        realm,
        Some(Permission::MembersManage),
    )
    .await?;
    let old = state
        .realm_orgs
        .realm_roles(realm.id)
        .await?
        .into_iter()
        .find(|r| r.id == role)
        .ok_or_else(ApiError::not_found)?;
    if let Some(by) = &old.managed_by {
        return Err(managed_by_manifest("role", by));
    }
    input.check().map_err(ApiError::bad_request)?;
    if input.kind != old.kind {
        return Err(ApiError::bad_request("kind cannot be changed"));
    }
    let role = Role {
        name: input.name,
        description: input.description,
        permissions: input.permissions,
        manage_members: input.manage_members,
        ..old.clone()
    };
    let audit = entry(&authed, org, tenant, "realm.role_update", realm.id)
        .before(serde_json::json!(old))
        .after(serde_json::json!(role));
    state.realm_orgs.save_realm_role(&role, audit).await?;
    Ok(Json(role))
}

/// Deletes a role; nobody has it any more.
#[utoipa::path(delete, path = "/api/v1/tenants/{tenant}/realms/{realm}/roles/{role}",
    tag = "user directories", params(("tenant" = Uuid, Path), ("realm" = Uuid, Path),
    ("role" = Uuid, Path)), responses((status = 204)))]
pub async fn delete_role(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, realm, role)): Path<(Uuid, Uuid, Uuid)>,
) -> ApiResult<StatusCode> {
    let (org, realm) = find(
        &state,
        &authed,
        tenant,
        realm,
        Some(Permission::MembersManage),
    )
    .await?;
    if let Some(by) = state
        .realm_orgs
        .realm_roles(realm.id)
        .await?
        .into_iter()
        .find(|r| r.id == role)
        .and_then(|r| r.managed_by)
    {
        return Err(managed_by_manifest("role", &by));
    }
    let audit = entry(&authed, org, tenant, "realm.role_delete", realm.id)
        .before(serde_json::json!({ "role": role }));
    state
        .realm_orgs
        .delete_realm_role(realm.id, role, audit)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Ids of roles.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct RoleIds {
    /// Ids.
    pub roles: Vec<Uuid>,
}

/// Roles a person has everywhere in the directory.
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/realms/{realm}/users/{user}/roles",
    tag = "user directories", params(("tenant" = Uuid, Path), ("realm" = Uuid, Path),
    ("user" = Uuid, Path)), responses((status = 200, body = RoleIds)))]
pub async fn user_roles(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, realm, user)): Path<(Uuid, Uuid, Uuid)>,
) -> ApiResult<Json<RoleIds>> {
    let (_, _, user) =
        find_user(&state, &authed, tenant, realm, user, Permission::PeopleRead).await?;
    Ok(Json(RoleIds {
        roles: state.realm_orgs.realm_user_roles(user.id).await?,
    }))
}

/// Replaces them (roles of the kind `directory`).
#[utoipa::path(put, path = "/api/v1/tenants/{tenant}/realms/{realm}/users/{user}/roles",
    tag = "user directories", request_body = RoleIds, params(("tenant" = Uuid, Path),
    ("realm" = Uuid, Path), ("user" = Uuid, Path)), responses((status = 204)))]
pub async fn set_user_roles(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, realm, user)): Path<(Uuid, Uuid, Uuid)>,
    Json(input): Json<RoleIds>,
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
    let known = state.realm_orgs.realm_roles(realm.id).await?;
    let mut ids = input.roles;
    ids.sort_unstable();
    ids.dedup();
    if !ids.iter().all(|id| {
        known
            .iter()
            .any(|r| r.id == *id && r.kind == RoleKind::Directory)
    }) {
        return Err(ApiError::bad_request("unknown role"));
    }
    let audit = user_entry(&authed, org, tenant, "realm.user_roles", user.id)
        .after(serde_json::json!({ "roles": ids }));
    state
        .realm_orgs
        .set_realm_user_roles(user.id, &ids, audit)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

// ----------------------------------------------------------------------------- organizations

/// A page of organizations.
#[derive(Debug, Serialize, ToSchema)]
pub struct OrganizationPage {
    /// Organizations, by name.
    pub organizations: Vec<Organization>,
    /// How many there are in all.
    pub total: i64,
}

/// Organizations.
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/realms/{realm}/organizations",
    tag = "user directories", params(("tenant" = Uuid, Path), ("realm" = Uuid, Path),
    PageQuery),
    responses((status = 200, body = OrganizationPage)))]
pub async fn organizations(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, realm)): Path<(Uuid, Uuid)>,
    Query(query): Query<PageQuery>,
) -> ApiResult<Json<OrganizationPage>> {
    let (_, realm) = find(&state, &authed, tenant, realm, Some(Permission::PeopleRead)).await?;
    let (offset, limit) = query.range();
    let (organizations, total) = state
        .realm_orgs
        .realm_orgs(realm.id, &query.q, offset, limit)
        .await?;
    Ok(Json(OrganizationPage {
        organizations,
        total,
    }))
}

/// Settings of an organization.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct OrganizationInput {
    /// Name, unique in the directory.
    pub name: String,
    /// Whether tokens for it are refused.
    #[serde(default)]
    pub disabled: bool,
}

impl OrganizationInput {
    fn name(&self) -> ApiResult<String> {
        let name = self.name.trim();
        if name.is_empty() || name.chars().count() > 100 || name.chars().any(char::is_control) {
            return Err(ApiError::bad_request("name must have 1–100 characters"));
        }
        Ok(name.to_owned())
    }
}

/// Creates an organization.
#[utoipa::path(post, path = "/api/v1/tenants/{tenant}/realms/{realm}/organizations",
    tag = "user directories", request_body = OrganizationInput, params(("tenant" = Uuid, Path),
    ("realm" = Uuid, Path)), responses((status = 201, body = Organization)))]
pub async fn create_organization(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, realm)): Path<(Uuid, Uuid)>,
    Json(input): Json<OrganizationInput>,
) -> ApiResult<Response> {
    let (org, realm) = find(
        &state,
        &authed,
        tenant,
        realm,
        Some(Permission::PeopleManage),
    )
    .await?;
    let now = clock::now();
    let organization = Organization {
        id: Uuid::now_v7(),
        realm_id: realm.id,
        name: input.name()?,
        members: 0,
        disabled_at: input.disabled.then_some(now),
        created_at: now,
    };
    let audit = entry(&authed, org, tenant, "realm.org_create", realm.id)
        .after(serde_json::json!({ "organization": organization.id, "name": organization.name }));
    state
        .realm_orgs
        .save_realm_org(&organization, audit)
        .await?;
    Ok((StatusCode::CREATED, Json(organization)).into_response())
}

async fn find_org(
    state: &AppState,
    authed: &Authed,
    tenant: Uuid,
    realm: Uuid,
    org: Uuid,
    permission: Permission,
) -> ApiResult<(Uuid, Realm, Organization)> {
    let (owner, realm) = find(state, authed, tenant, realm, Some(permission)).await?;
    let org = state
        .realm_orgs
        .realm_org(realm.id, org)
        .await?
        .ok_or_else(ApiError::not_found)?;
    Ok((owner, realm, org))
}

/// An organization.
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/realms/{realm}/organizations/{org}",
    tag = "user directories", params(("tenant" = Uuid, Path), ("realm" = Uuid, Path),
    ("org" = Uuid, Path)), responses((status = 200, body = Organization)))]
pub async fn organization(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, realm, org)): Path<(Uuid, Uuid, Uuid)>,
) -> ApiResult<Json<Organization>> {
    let (_, _, org) = find_org(&state, &authed, tenant, realm, org, Permission::PeopleRead).await?;
    Ok(Json(org))
}

/// Changes, disables or enables an organization.
#[utoipa::path(put, path = "/api/v1/tenants/{tenant}/realms/{realm}/organizations/{org}",
    tag = "user directories", request_body = OrganizationInput, params(("tenant" = Uuid, Path),
    ("realm" = Uuid, Path), ("org" = Uuid, Path)), responses((status = 200, body = Organization)))]
pub async fn update_organization(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, realm, org)): Path<(Uuid, Uuid, Uuid)>,
    Json(input): Json<OrganizationInput>,
) -> ApiResult<Json<Organization>> {
    let (owner, realm, old) = find_org(
        &state,
        &authed,
        tenant,
        realm,
        org,
        Permission::PeopleManage,
    )
    .await?;
    let organization = Organization {
        name: input.name()?,
        disabled_at: input
            .disabled
            .then(|| old.disabled_at.unwrap_or_else(clock::now)),
        ..old.clone()
    };
    let audit = entry(&authed, owner, tenant, "realm.org_update", realm.id)
        .before(serde_json::json!(old))
        .after(serde_json::json!(organization));
    state
        .realm_orgs
        .save_realm_org(&organization, audit)
        .await?;
    Ok(Json(organization))
}

/// Deletes an organization with its memberships; the people stay.
#[utoipa::path(delete, path = "/api/v1/tenants/{tenant}/realms/{realm}/organizations/{org}",
    tag = "user directories", params(("tenant" = Uuid, Path), ("realm" = Uuid, Path),
    ("org" = Uuid, Path)), responses((status = 204)))]
pub async fn delete_organization(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, realm, org)): Path<(Uuid, Uuid, Uuid)>,
) -> ApiResult<StatusCode> {
    let (owner, realm, org) = find_org(
        &state,
        &authed,
        tenant,
        realm,
        org,
        Permission::PeopleManage,
    )
    .await?;
    let audit =
        entry(&authed, owner, tenant, "realm.org_delete", realm.id).before(serde_json::json!(org));
    state
        .realm_orgs
        .delete_realm_org(realm.id, org.id, audit)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// A page of members.
#[derive(Debug, Serialize, ToSchema)]
pub struct MemberPage {
    /// Members, by address.
    pub members: Vec<OrgMember>,
    /// How many there are in all.
    pub total: i64,
}

/// Members of an organization. People are invited with `invitations` (`organization_id`).
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/realms/{realm}/organizations/{org}/members",
    tag = "user directories", params(("tenant" = Uuid, Path), ("realm" = Uuid, Path),
    ("org" = Uuid, Path), PageQuery), responses((status = 200, body = MemberPage)))]
pub async fn members(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, realm, org)): Path<(Uuid, Uuid, Uuid)>,
    Query(query): Query<PageQuery>,
) -> ApiResult<Json<MemberPage>> {
    let (_, _, org) = find_org(&state, &authed, tenant, realm, org, Permission::PeopleRead).await?;
    let (offset, limit) = query.range();
    let (members, total) = state
        .realm_orgs
        .realm_org_members(org.id, &query.q, offset, limit)
        .await?;
    Ok(Json(MemberPage { members, total }))
}

/// Adds a person to an organization or replaces the roles in it.
#[utoipa::path(put, path = "/api/v1/tenants/{tenant}/realms/{realm}/organizations/{org}/members/{user}",
    tag = "user directories", request_body = RoleIds, params(("tenant" = Uuid, Path),
    ("realm" = Uuid, Path), ("org" = Uuid, Path), ("user" = Uuid, Path)), responses((status = 204)))]
pub async fn set_member(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, realm, org, user)): Path<(Uuid, Uuid, Uuid, Uuid)>,
    Json(input): Json<RoleIds>,
) -> ApiResult<StatusCode> {
    let (owner, realm, org) = find_org(
        &state,
        &authed,
        tenant,
        realm,
        org,
        Permission::PeopleManage,
    )
    .await?;
    let user = state
        .realms
        .realm_user(realm.id, user)
        .await?
        .ok_or_else(ApiError::not_found)?;
    let roles = org_roles(&state, &realm, &input.roles).await?;
    let audit = user_entry(&authed, owner, tenant, "realm.org_member", user.id)
        .after(serde_json::json!({ "organization": org.id, "roles": roles }));
    state
        .realm_orgs
        .save_realm_org_member(org.id, user.id, &roles, false, Some(audit))
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Removes a person from an organization; tokens for it cannot be refreshed.
#[utoipa::path(delete, path = "/api/v1/tenants/{tenant}/realms/{realm}/organizations/{org}/members/{user}",
    tag = "user directories", params(("tenant" = Uuid, Path), ("realm" = Uuid, Path),
    ("org" = Uuid, Path), ("user" = Uuid, Path)), responses((status = 204)))]
pub async fn remove_member(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, realm, org, user)): Path<(Uuid, Uuid, Uuid, Uuid)>,
) -> ApiResult<StatusCode> {
    let (owner, _, org) = find_org(
        &state,
        &authed,
        tenant,
        realm,
        org,
        Permission::PeopleManage,
    )
    .await?;
    let audit = user_entry(&authed, owner, tenant, "realm.org_member_remove", user)
        .before(serde_json::json!({ "organization": org.id }));
    state
        .realm_orgs
        .remove_realm_org_member(org.id, user, false, Some(audit))
        .await?;
    Ok(StatusCode::NO_CONTENT)
}
