//! SCIM 2.0 server of a tenant's identity provider (RFC 7644, ADR-0046) under `/scim/v2/{tenant}`,
//! and the tokens it is reached with (managed in the console).
//!
//! A token controls people of its own identity provider only: new accounts need an address in a
//! verified domain whose home is the tenant, existing accounts must be bound to the identity
//! provider, and access ends and begins in this tenant alone.

use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use time::{Duration, OffsetDateTime};
use utoipa::ToSchema;
use uuid::Uuid;

use super::{ApiError, ApiResult, AppState, AppStateRef, Authed};
use crate::audit::AuditEntry;
use crate::auth::{self, Token};
use crate::clock;
use crate::domain::{OrgRole, Surface, TenantRole, User};
use crate::scim::{self, Invalid, ScimGroup, ScimUser, UserAttributes};
use crate::sso::{GroupDecision, IdentityProvider};
use crate::store::{AccountChange, GroupFilter, ScimAccount, ScimToken, StoreError, UserFilter};

/// Prefix of every SCIM token (lets secret scanners recognize them).
const PREFIX: &str = "opngw_scim_";
/// Tokens per identity provider (two allow rotation, a few more do no harm).
const MAX_TOKENS: usize = 5;
/// Longest lifetime in days.
const MAX_DAYS: i64 = 365;
/// People per identity provider.
const MAX_USERS: usize = 20_000;
/// Groups per identity provider.
const MAX_GROUPS: usize = 1_000;
/// Largest request (groups with many members).
pub(super) const MAX_BODY: usize = 1024 * 1024;

/// Routes of the SCIM server.
pub(super) fn router() -> Router<AppStateRef> {
    Router::new()
        .route("/scim/v2/{tenant}/ServiceProviderConfig", get(config))
        .route("/scim/v2/{tenant}/ResourceTypes", get(resource_types))
        .route("/scim/v2/{tenant}/Schemas", get(schemas))
        .route("/scim/v2/{tenant}/Users", get(users).post(create_user))
        .route(
            "/scim/v2/{tenant}/Users/{id}",
            get(user)
                .put(replace_user)
                .patch(patch_user)
                .delete(delete_user),
        )
        .route("/scim/v2/{tenant}/Groups", get(groups).post(create_group))
        .route(
            "/scim/v2/{tenant}/Groups/{id}",
            get(group)
                .put(replace_group)
                .patch(patch_group)
                .delete(delete_group),
        )
        .layer(DefaultBodyLimit::max(MAX_BODY))
}

// ----------------------------------------------------------------------------- answers

/// An error answer of RFC 7644 §3.12.
#[derive(Debug)]
pub(super) struct ScimError {
    pub(super) status: StatusCode,
    pub(super) kind: Option<&'static str>,
    pub(super) detail: String,
}

pub(super) type ScimResult<T> = Result<T, ScimError>;

impl ScimError {
    pub(super) fn new(status: StatusCode, detail: impl Into<String>) -> Self {
        Self {
            status,
            kind: None,
            detail: detail.into(),
        }
    }
    pub(super) fn not_found() -> Self {
        Self::new(StatusCode::NOT_FOUND, "no such resource")
    }
    pub(super) fn uniqueness(detail: &str) -> Self {
        Self {
            status: StatusCode::CONFLICT,
            kind: Some("uniqueness"),
            detail: detail.to_owned(),
        }
    }
}

impl From<Invalid> for ScimError {
    fn from(e: Invalid) -> Self {
        Self {
            status: StatusCode::BAD_REQUEST,
            kind: Some(e.kind),
            detail: e.detail,
        }
    }
}

impl From<StoreError> for ScimError {
    fn from(e: StoreError) -> Self {
        match e {
            StoreError::Conflict => Self::uniqueness("already exists"),
            StoreError::NotFound => Self::not_found(),
            StoreError::Rejected(message) => Self {
                status: StatusCode::BAD_REQUEST,
                kind: Some("invalidValue"),
                detail: message.to_owned(),
            },
            e => {
                tracing::error!(error = %e, "SCIM store failure");
                Self::new(StatusCode::INTERNAL_SERVER_ERROR, "internal error")
            }
        }
    }
}

impl IntoResponse for ScimError {
    fn into_response(self) -> Response {
        let mut body = serde_json::json!({
            "schemas": [scim::ERROR],
            "status": self.status.as_u16().to_string(),
            "detail": self.detail,
        });
        if let Some(kind) = self.kind {
            body["scimType"] = kind.into();
        }
        let mut response = answer(self.status, &body);
        if self.status == StatusCode::UNAUTHORIZED {
            response
                .headers_mut()
                .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
        }
        response
    }
}

pub(super) fn answer(status: StatusCode, body: &Value) -> Response {
    let mut response = (status, body.to_string()).into_response();
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/scim+json"),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    if let Some(location) = body["meta"]["location"]
        .as_str()
        .and_then(|l| HeaderValue::from_str(l).ok())
    {
        headers.insert(header::LOCATION, location);
    }
    response
}

pub(super) fn ok(body: &Value) -> Response {
    answer(StatusCode::OK, body)
}

pub(super) fn body(bytes: &Bytes) -> ScimResult<Value> {
    serde_json::from_slice(bytes).map_err(|_| ScimError {
        status: StatusCode::BAD_REQUEST,
        kind: Some("invalidSyntax"),
        detail: "the body is not JSON".into(),
    })
}

pub(super) fn id(text: &str) -> ScimResult<Uuid> {
    text.parse().map_err(|_| ScimError::not_found())
}

// ----------------------------------------------------------------------------- caller

/// The identity provider a token provisions for.
struct Caller {
    token: ScimToken,
    idp: IdentityProvider,
    tenant: Uuid,
    org: Uuid,
    base: String,
}

impl Caller {
    fn entry(&self, action: &'static str, subject: String) -> AuditEntry {
        AuditEntry::new(None, action, subject)
            .org(self.org)
            .tenant(self.tenant)
    }
}

/// Base URL of a tenant's SCIM server.
fn base_url(state: &AppState, tenant: Uuid) -> Option<String> {
    state
        .pki_public_url
        .as_ref()
        .map(|url| format!("{url}/scim/v2/{tenant}"))
}

async fn caller(state: &AppState, headers: &HeaderMap, tenant: &str) -> ScimResult<Caller> {
    let unauthorized = || ScimError::new(StatusCode::UNAUTHORIZED, "a valid token is required");
    let secret = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split_once(' '))
        .filter(|(scheme, secret)| {
            scheme.eq_ignore_ascii_case("bearer") && secret.trim().starts_with(PREFIX)
        })
        .map(|(_, secret)| secret.trim())
        .ok_or_else(unauthorized)?;
    let token = state
        .scim
        .scim_token(&auth::hash_token(secret))
        .await?
        .ok_or_else(unauthorized)?;
    let now = clock::now();
    if token.expires_at <= now {
        return Err(unauthorized());
    }
    let (idp, _) = state
        .sso
        .idp(token.idp_id)
        .await?
        .ok_or_else(unauthorized)?;
    // The token names the tenant; the path only has to agree.
    let tenant = idp
        .tenant_id
        .filter(|t| tenant.parse() == Ok(*t))
        .ok_or_else(unauthorized)?;
    let org = state
        .store
        .tenant(tenant)
        .await?
        .ok_or_else(unauthorized)?
        .organization_id;
    if token
        .last_used_at
        .is_none_or(|at| now - at > Duration::minutes(1))
    {
        state.scim.touch_scim_token(token.id, now).await?;
    }
    Ok(Caller {
        token,
        idp,
        tenant,
        org,
        base: base_url(state, tenant).unwrap_or_else(|| format!("/scim/v2/{tenant}")),
    })
}

// ----------------------------------------------------------------------------- discovery

async fn config(
    State(state): State<AppStateRef>,
    headers: HeaderMap,
    Path(tenant): Path<String>,
) -> ScimResult<Response> {
    let caller = caller(&state, &headers, &tenant).await?;
    Ok(ok(&scim::service_provider_config(&caller.base)))
}

async fn resource_types(
    State(state): State<AppStateRef>,
    headers: HeaderMap,
    Path(tenant): Path<String>,
) -> ScimResult<Response> {
    let caller = caller(&state, &headers, &tenant).await?;
    let types = scim::resource_types(&caller.base);
    Ok(ok(&scim::list_json(&types, types.len(), 1)))
}

async fn schemas(
    State(state): State<AppStateRef>,
    headers: HeaderMap,
    Path(tenant): Path<String>,
) -> ScimResult<Response> {
    let caller = caller(&state, &headers, &tenant).await?;
    let schemas = scim::schemas(&caller.base);
    Ok(ok(&scim::list_json(&schemas, schemas.len(), 1)))
}

// ----------------------------------------------------------------------------- lists

/// Query of a list.
#[derive(Debug, Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub(super) struct ListQuery {
    pub(super) filter: Option<String>,
    start_index: Option<i64>,
    count: Option<i64>,
    excluded_attributes: Option<String>,
}

impl ListQuery {
    /// 1-based start and page size (RFC 7644 §3.4.2.4).
    pub(super) fn page(&self) -> (i64, i64) {
        let max = i64::try_from(scim::MAX_RESULTS).unwrap_or(i64::MAX);
        (
            self.start_index.unwrap_or(1).max(1),
            self.count.unwrap_or(max).clamp(0, max),
        )
    }
    pub(super) fn with_members(&self) -> bool {
        !self.excluded_attributes.as_deref().is_some_and(|e| {
            e.split(',')
                .any(|a| a.trim().eq_ignore_ascii_case("members"))
        })
    }
}

pub(super) fn list(resources: &[Value], total: usize, start: i64) -> Response {
    ok(&scim::list_json(
        resources,
        total,
        usize::try_from(start).unwrap_or(1),
    ))
}

async fn user_view(state: &AppState, caller: &Caller, user: &ScimUser) -> ScimResult<Value> {
    let groups: Vec<(Uuid, String)> = state
        .scim
        .scim_groups_of(user.id)
        .await?
        .into_iter()
        .map(|(id, name, _)| (id, name))
        .collect();
    Ok(scim::user_json(user, &groups, &caller.base))
}

async fn users(
    State(state): State<AppStateRef>,
    headers: HeaderMap,
    Path(tenant): Path<String>,
    Query(query): Query<ListQuery>,
) -> ScimResult<Response> {
    let caller = caller(&state, &headers, &tenant).await?;
    let (start, count) = query.page();
    let filter = match query
        .filter
        .as_deref()
        .map(scim::parse_filter)
        .transpose()?
    {
        None => None,
        Some(f) => Some(match f.attribute.as_str() {
            "id" => match f.value.parse() {
                Ok(id) => UserFilter::Id(id),
                Err(_) => return Ok(list(&[], 0, start)),
            },
            "username" => UserFilter::UserName(f.value.to_lowercase()),
            "externalid" => UserFilter::ExternalId(f.value),
            "emails" | "emails.value" => UserFilter::Email(f.value.to_lowercase()),
            other => {
                return Err(Invalid {
                    kind: "invalidFilter",
                    detail: format!("cannot filter by {other}"),
                }
                .into());
            }
        }),
    };
    let (found, total) = state
        .scim
        .scim_users(caller.idp.id, filter.as_ref(), start - 1, count)
        .await?;
    let mut resources = Vec::with_capacity(found.len());
    for user in &found {
        resources.push(user_view(&state, &caller, user).await?);
    }
    Ok(list(&resources, total, start))
}

async fn groups(
    State(state): State<AppStateRef>,
    headers: HeaderMap,
    Path(tenant): Path<String>,
    Query(query): Query<ListQuery>,
) -> ScimResult<Response> {
    let caller = caller(&state, &headers, &tenant).await?;
    let (start, count) = query.page();
    let filter = match query
        .filter
        .as_deref()
        .map(scim::parse_filter)
        .transpose()?
    {
        None => None,
        Some(f) => Some(match f.attribute.as_str() {
            "id" => match f.value.parse() {
                Ok(id) => GroupFilter::Id(id),
                Err(_) => return Ok(list(&[], 0, start)),
            },
            "displayname" => GroupFilter::DisplayName(f.value),
            "externalid" => GroupFilter::ExternalId(f.value),
            other => {
                return Err(Invalid {
                    kind: "invalidFilter",
                    detail: format!("cannot filter by {other}"),
                }
                .into());
            }
        }),
    };
    let (found, total) = state
        .scim
        .scim_groups(caller.idp.id, filter.as_ref(), start - 1, count)
        .await?;
    let resources: Vec<Value> = found
        .iter()
        .map(|g| scim::group_json(g, &caller.base, query.with_members()))
        .collect();
    Ok(list(&resources, total, start))
}

// ----------------------------------------------------------------------------- people

async fn find_user(state: &AppState, caller: &Caller, user: &str) -> ScimResult<ScimUser> {
    state
        .scim
        .scim_user(caller.idp.id, id(user)?)
        .await?
        .ok_or_else(ScimError::not_found)
}

/// The role people of a domain get, if the domain is verified and its home is the caller's tenant.
async fn home_role(
    state: &AppState,
    caller: &Caller,
    email: &str,
) -> ScimResult<Option<TenantRole>> {
    let Some(domain) = crate::domains::of_email(email) else {
        return Ok(None);
    };
    Ok(state
        .store
        .verified_domain(domain)
        .await?
        .filter(|d| d.organization_id == caller.org && d.tenant_id == Some(caller.tenant))
        .and_then(|d| d.tenant_role))
}

/// What the groups of a person say about their role; `Unknown` while the identity provider
/// provisions no groups (then the ID token decides at the sign-in).
pub(super) async fn group_decision(
    state: &AppState,
    idp: Uuid,
    user: &ScimUser,
) -> Result<GroupDecision, StoreError> {
    let roles = state.sso.group_roles(idp).await?;
    let (_, total) = state.scim.scim_groups(idp, None, 0, 0).await?;
    let names = if total == 0 {
        None
    } else {
        Some(
            state
                .scim
                .scim_groups_of(user.id)
                .await?
                .into_iter()
                .flat_map(|(_, name, external)| std::iter::once(name).chain(external))
                .collect::<Vec<_>>(),
        )
    };
    Ok(crate::sso::decide(&roles, names.as_deref()))
}

/// Brings the person's access to the tenant in line with `active` and their groups. `changed` tells
/// whether the person was just created, activated or deactivated.
async fn sync_access(
    state: &AppState,
    idp: &IdentityProvider,
    tenant: Uuid,
    org: Uuid,
    user: &ScimUser,
    changed: bool,
) -> Result<(), StoreError> {
    let Some((account, orgs, tenants)) = state.store.user_with_memberships(user.user_id).await?
    else {
        return Ok(());
    };
    // Taken off the identity provider: it decides nothing about the account any more.
    if account.sso_idp_id != Some(idp.id) {
        return Ok(());
    }
    let current = tenants
        .iter()
        .find(|m| m.tenant_id == tenant)
        .map(|m| m.role);
    let manages = orgs
        .iter()
        .any(|m| m.organization_id == org && matches!(m.role, OrgRole::Owner | OrgRole::Admin));
    let wanted = if user.attributes.active {
        match group_decision(state, idp.id, user).await? {
            GroupDecision::Role(role) => Some(role),
            GroupDecision::NoAccess if !manages => None,
            GroupDecision::Unmanaged if changed && current.is_none() => {
                let domain = crate::domains::of_email(&user.attributes.email).unwrap_or_default();
                state
                    .store
                    .verified_domain(domain)
                    .await?
                    .filter(|d| d.organization_id == org && d.tenant_id == Some(tenant))
                    .and_then(|d| d.tenant_role)
            }
            _ => current,
        }
    } else {
        None
    };
    let entry = |action: &'static str| {
        AuditEntry::new(None, action, format!("user:{}", account.id))
            .org(org)
            .tenant(tenant)
            .before(serde_json::json!({ "role": current }))
            .after(serde_json::json!({ "role": wanted, "idp": idp.id }))
    };
    match (current, wanted) {
        (current, Some(role)) if current != Some(role) => {
            match state
                .store
                .set_tenant_member(tenant, account.id, role, entry("member.role_by_group"))
                .await
            {
                // Taken out of the organization by its admins: provisioning does not undo that.
                Err(StoreError::Rejected(reason)) => {
                    tracing::info!(user = %account.id, reason, "SCIM role not applied");
                }
                result => result?,
            }
        }
        (Some(_), None) => {
            state
                .store
                .remove_tenant_member(tenant, account.id, entry("member.removed_by_scim"))
                .await?;
        }
        _ => {}
    }
    if changed && !user.attributes.active {
        state
            .store
            .delete_user_sessions(account.id, entry("session.revoke_by_scim"))
            .await?;
    }
    Ok(())
}

/// Applies a changed group mapping to everyone who was provisioned.
pub(super) async fn sync_all(
    state: &AppState,
    idp: &IdentityProvider,
    tenant: Uuid,
    org: Uuid,
) -> Result<(), StoreError> {
    let mut offset = 0;
    loop {
        let (page, _) = state.scim.scim_users(idp.id, None, offset, 200).await?;
        for user in &page {
            sync_access(state, idp, tenant, org, user, false).await?;
        }
        if page.len() < 200 {
            return Ok(());
        }
        offset += 200;
    }
}

async fn sync_members(state: &AppState, caller: &Caller, members: &[Uuid]) -> ScimResult<()> {
    for member in members {
        if let Some(user) = state.scim.scim_user(caller.idp.id, *member).await? {
            sync_access(state, &caller.idp, caller.tenant, caller.org, &user, false).await?;
        }
    }
    Ok(())
}

fn user_audit(
    caller: &Caller,
    action: &'static str,
    account: Uuid,
    a: &UserAttributes,
) -> AuditEntry {
    caller
        .entry(action, format!("user:{account}"))
        .after(serde_json::json!({ "email": a.email, "active": a.active,
            "external_id": a.external_id, "token": caller.token.id }))
}

async fn user(
    State(state): State<AppStateRef>,
    headers: HeaderMap,
    Path((tenant, user)): Path<(String, String)>,
) -> ScimResult<Response> {
    let caller = caller(&state, &headers, &tenant).await?;
    let user = find_user(&state, &caller, &user).await?;
    Ok(ok(&user_view(&state, &caller, &user).await?))
}

async fn create_user(
    State(state): State<AppStateRef>,
    headers: HeaderMap,
    Path(tenant): Path<String>,
    bytes: Bytes,
) -> ScimResult<Response> {
    let caller = caller(&state, &headers, &tenant).await?;
    let attributes = scim::read_user(&body(&bytes)?)?;
    let (_, total) = state.scim.scim_users(caller.idp.id, None, 0, 0).await?;
    if total >= MAX_USERS {
        return Err(ScimError::new(
            StatusCode::FORBIDDEN,
            format!("at most {MAX_USERS} users"),
        ));
    }
    let account = match state.store.user_by_email(&attributes.email).await? {
        Some(account) if account.sso_idp_id == Some(caller.idp.id) => {
            ScimAccount::Existing(account.id)
        }
        Some(_) => {
            return Err(ScimError::uniqueness(
                "an account with this address exists and is not bound to this identity provider",
            ));
        }
        None => {
            let Some(role) = home_role(&state, &caller, &attributes.email).await? else {
                return Err(Invalid {
                    kind: "invalidValue",
                    detail: "the address is not in a verified domain whose home is this tenant"
                        .into(),
                }
                .into());
            };
            // With a mapping the groups give the role, which are provisioned after the person.
            let mapped = !state.sso.group_roles(caller.idp.id).await?.is_empty();
            ScimAccount::New {
                user: User {
                    id: Uuid::now_v7(),
                    email: attributes.email.clone(),
                    display_name: attributes.display_name.chars().take(100).collect(),
                    super_admin: false,
                    platform_admin: false,
                    sso_idp_id: Some(caller.idp.id),
                    created_at: clock::now(),
                },
                organization_id: caller.org,
                tenant: (attributes.active && !mapped).then_some((caller.tenant, role)),
            }
        }
    };
    let account_id = match &account {
        ScimAccount::Existing(id) => *id,
        ScimAccount::New { user, .. } => user.id,
    };
    let resource = Uuid::now_v7();
    state
        .scim
        .create_scim_user(
            caller.idp.id,
            resource,
            &attributes,
            &account,
            user_audit(&caller, "scim.user_create", account_id, &attributes),
        )
        .await?;
    let user = find_user(&state, &caller, &resource.to_string()).await?;
    sync_access(&state, &caller.idp, caller.tenant, caller.org, &user, true).await?;
    Ok(answer(
        StatusCode::CREATED,
        &user_view(&state, &caller, &user).await?,
    ))
}

async fn update_user(
    state: &AppState,
    caller: &Caller,
    user: &ScimUser,
    attributes: UserAttributes,
) -> ScimResult<Response> {
    let before = &user.attributes;
    if *before != attributes {
        let mut account = AccountChange {
            user: user.user_id,
            display_name: (before.display_name != attributes.display_name)
                .then(|| attributes.display_name.chars().take(100).collect()),
            email: None,
        };
        // The sign-in address moves between domains of the tenant only; otherwise a provisioned
        // address could claim an account it does not own.
        if before.email != attributes.email
            && home_role(state, caller, &before.email).await?.is_some()
        {
            if home_role(state, caller, &attributes.email).await?.is_none() {
                return Err(Invalid {
                    kind: "invalidValue",
                    detail: "the address is not in a verified domain whose home is this tenant"
                        .into(),
                }
                .into());
            }
            account.email = Some(attributes.email.clone());
        }
        let audit = user_audit(caller, "scim.user_update", user.user_id, &attributes)
            .before(serde_json::json!({ "email": before.email, "active": before.active }));
        state
            .scim
            .update_scim_user(caller.idp.id, user.id, &attributes, &account, audit)
            .await?;
    }
    let updated = find_user(state, caller, &user.id.to_string()).await?;
    let changed = before.active != updated.attributes.active;
    sync_access(
        state,
        &caller.idp,
        caller.tenant,
        caller.org,
        &updated,
        changed,
    )
    .await?;
    Ok(ok(&user_view(state, caller, &updated).await?))
}

async fn replace_user(
    State(state): State<AppStateRef>,
    headers: HeaderMap,
    Path((tenant, user)): Path<(String, String)>,
    bytes: Bytes,
) -> ScimResult<Response> {
    let caller = caller(&state, &headers, &tenant).await?;
    let user = find_user(&state, &caller, &user).await?;
    let attributes = scim::read_user(&body(&bytes)?)?;
    update_user(&state, &caller, &user, attributes).await
}

async fn patch_user(
    State(state): State<AppStateRef>,
    headers: HeaderMap,
    Path((tenant, user)): Path<(String, String)>,
    bytes: Bytes,
) -> ScimResult<Response> {
    let caller = caller(&state, &headers, &tenant).await?;
    let user = find_user(&state, &caller, &user).await?;
    let attributes = scim::patch_user(&user.attributes, &body(&bytes)?)?;
    update_user(&state, &caller, &user, attributes).await
}

async fn delete_user(
    State(state): State<AppStateRef>,
    headers: HeaderMap,
    Path((tenant, user)): Path<(String, String)>,
) -> ScimResult<Response> {
    let caller = caller(&state, &headers, &tenant).await?;
    let mut user = find_user(&state, &caller, &user).await?;
    // Access ends first, so a failure in between leaves no access behind.
    user.attributes.active = false;
    sync_access(&state, &caller.idp, caller.tenant, caller.org, &user, true).await?;
    let audit = user_audit(&caller, "scim.user_delete", user.user_id, &user.attributes);
    state
        .scim
        .delete_scim_user(caller.idp.id, user.id, audit)
        .await?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

// ----------------------------------------------------------------------------- groups

async fn find_group(state: &AppState, caller: &Caller, group: &str) -> ScimResult<ScimGroup> {
    state
        .scim
        .scim_group(caller.idp.id, id(group)?)
        .await?
        .ok_or_else(ScimError::not_found)
}

fn group_audit(caller: &Caller, action: &'static str, id: Uuid, name: &str) -> AuditEntry {
    caller
        .entry(action, format!("scim_group:{id}"))
        .after(serde_json::json!({ "name": name, "token": caller.token.id }))
}

async fn group(
    State(state): State<AppStateRef>,
    headers: HeaderMap,
    Path((tenant, group)): Path<(String, String)>,
    Query(query): Query<ListQuery>,
) -> ScimResult<Response> {
    let caller = caller(&state, &headers, &tenant).await?;
    let group = find_group(&state, &caller, &group).await?;
    Ok(ok(&scim::group_json(
        &group,
        &caller.base,
        query.with_members(),
    )))
}

async fn create_group(
    State(state): State<AppStateRef>,
    headers: HeaderMap,
    Path(tenant): Path<String>,
    bytes: Bytes,
) -> ScimResult<Response> {
    let caller = caller(&state, &headers, &tenant).await?;
    let (attributes, members) = scim::read_group(&body(&bytes)?)?;
    let (_, total) = state.scim.scim_groups(caller.idp.id, None, 0, 0).await?;
    if total >= MAX_GROUPS {
        return Err(ScimError::new(
            StatusCode::FORBIDDEN,
            format!("at most {MAX_GROUPS} groups"),
        ));
    }
    let resource = Uuid::now_v7();
    let audit = group_audit(
        &caller,
        "scim.group_create",
        resource,
        &attributes.display_name,
    );
    state
        .scim
        .create_scim_group(caller.idp.id, resource, &attributes, &members, audit)
        .await?;
    sync_members(&state, &caller, &members).await?;
    let group = find_group(&state, &caller, &resource.to_string()).await?;
    Ok(answer(
        StatusCode::CREATED,
        &scim::group_json(&group, &caller.base, true),
    ))
}

async fn replace_group(
    State(state): State<AppStateRef>,
    headers: HeaderMap,
    Path((tenant, group)): Path<(String, String)>,
    bytes: Bytes,
) -> ScimResult<Response> {
    let caller = caller(&state, &headers, &tenant).await?;
    let group = find_group(&state, &caller, &group).await?;
    let (attributes, members) = scim::read_group(&body(&bytes)?)?;
    let changes = [scim::MemberChange::Replace(members)];
    change_group(&state, &caller, &group, &attributes, &changes).await
}

async fn patch_group(
    State(state): State<AppStateRef>,
    headers: HeaderMap,
    Path((tenant, group)): Path<(String, String)>,
    bytes: Bytes,
) -> ScimResult<Response> {
    let caller = caller(&state, &headers, &tenant).await?;
    let group = find_group(&state, &caller, &group).await?;
    let (attributes, changes) = scim::patch_group(&group.attributes, &body(&bytes)?)?;
    change_group(&state, &caller, &group, &attributes, &changes).await
}

async fn change_group(
    state: &AppState,
    caller: &Caller,
    group: &ScimGroup,
    attributes: &scim::GroupAttributes,
    changes: &[scim::MemberChange],
) -> ScimResult<Response> {
    let audit = group_audit(
        caller,
        "scim.group_update",
        group.id,
        &attributes.display_name,
    );
    let affected = state
        .scim
        .update_scim_group(caller.idp.id, group.id, attributes, changes, audit)
        .await?;
    sync_members(state, caller, &affected).await?;
    let group = find_group(state, caller, &group.id.to_string()).await?;
    Ok(ok(&scim::group_json(&group, &caller.base, true)))
}

async fn delete_group(
    State(state): State<AppStateRef>,
    headers: HeaderMap,
    Path((tenant, group)): Path<(String, String)>,
) -> ScimResult<Response> {
    let caller = caller(&state, &headers, &tenant).await?;
    let group = find_group(&state, &caller, &group).await?;
    let audit = group_audit(
        &caller,
        "scim.group_delete",
        group.id,
        &group.attributes.display_name,
    );
    let affected = state
        .scim
        .delete_scim_group(caller.idp.id, group.id, audit)
        .await?;
    sync_members(&state, &caller, &affected).await?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

// ----------------------------------------------------------------------------- management

/// A SCIM token (the secret is only shown once).
#[derive(Debug, Serialize, ToSchema)]
pub struct ScimTokenInfo {
    /// Id.
    pub id: Uuid,
    /// Label.
    pub name: String,
    /// Creation time.
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    /// Expiry.
    #[serde(with = "time::serde::rfc3339")]
    pub expires_at: OffsetDateTime,
    /// Last request made with it.
    #[serde(with = "time::serde::rfc3339::option")]
    pub last_used_at: Option<OffsetDateTime>,
}

impl From<ScimToken> for ScimTokenInfo {
    fn from(t: ScimToken) -> Self {
        Self {
            id: t.id,
            name: t.name,
            created_at: t.created_at,
            expires_at: t.expires_at,
            last_used_at: t.last_used_at,
        }
    }
}

/// SCIM provisioning of a tenant.
#[derive(Debug, Serialize, ToSchema)]
pub struct ScimView {
    /// URL to enter at the identity provider; `null` without `pki.public_url`.
    pub base_url: Option<String>,
    /// Tokens.
    pub tokens: Vec<ScimTokenInfo>,
    /// Provisioned people.
    pub users: usize,
    /// Provisioned groups.
    pub groups: Vec<ScimGroupInfo>,
}

/// A provisioned group.
#[derive(Debug, Serialize, ToSchema)]
pub struct ScimGroupInfo {
    /// Name.
    pub name: String,
    /// Members.
    pub members: usize,
}

/// A SCIM token to create.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ScimTokenInput {
    /// Label, e.g. `Entra ID`.
    pub name: String,
    /// Lifetime in days (1–365).
    pub expires_in_days: i64,
}

/// A created SCIM token; `secret` is shown exactly once.
#[derive(Debug, Serialize, ToSchema)]
pub struct ScimTokenCreated {
    /// The token.
    pub token: ScimTokenInfo,
    /// `opngw_scim_…`.
    pub secret: String,
}

async fn tenant_idp(state: &AppState, tenant: Uuid) -> ApiResult<IdentityProvider> {
    state
        .sso
        .idp_of(Some(tenant))
        .await?
        .ok_or_else(ApiError::not_found)
}

/// SCIM provisioning of the tenant's identity provider.
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/idp/scim", tag = "sso",
    params(("tenant" = Uuid, Path)), responses((status = 200, body = ScimView)))]
pub async fn view(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
) -> ApiResult<Json<ScimView>> {
    super::sso::scope(&state, &authed, Some(tenant)).await?;
    let idp = tenant_idp(&state, tenant).await?;
    let (_, users) = state.scim.scim_users(idp.id, None, 0, 0).await?;
    let (groups, _) = state.scim.scim_groups(idp.id, None, 0, 1_000).await?;
    Ok(Json(ScimView {
        base_url: base_url(&state, tenant),
        tokens: state
            .scim
            .scim_tokens(idp.id)
            .await?
            .into_iter()
            .map(ScimTokenInfo::from)
            .collect(),
        users,
        groups: groups
            .into_iter()
            .map(|g| ScimGroupInfo {
                name: g.attributes.display_name,
                members: g.members.len(),
            })
            .collect(),
    }))
}

/// Creates a SCIM token; the secret is returned once.
#[utoipa::path(post, path = "/api/v1/tenants/{tenant}/idp/scim/tokens", tag = "sso",
    request_body = ScimTokenInput, params(("tenant" = Uuid, Path)),
    responses((status = 201, body = ScimTokenCreated), (status = 400, body = super::ErrorBody)))]
pub async fn create_token(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
    Json(input): Json<ScimTokenInput>,
) -> ApiResult<Response> {
    let (org, _) = super::sso::scope(&state, &authed, Some(tenant)).await?;
    let idp = tenant_idp(&state, tenant).await?;
    let name = input.name.trim().to_owned();
    if name.is_empty() || name.chars().count() > 100 {
        return Err(ApiError::bad_request("name must have 1–100 characters"));
    }
    if !(1..=MAX_DAYS).contains(&input.expires_in_days) {
        return Err(ApiError::bad_request(format!(
            "expires_in_days must be 1–{MAX_DAYS}"
        )));
    }
    if state.surface == Surface::Tenant && base_url(&state, tenant).is_none() {
        return Err(ApiError::bad_request(
            "SCIM needs [pki] public_url in control.toml (the address identity providers reach)",
        ));
    }
    if state.scim.scim_tokens(idp.id).await?.len() >= MAX_TOKENS {
        return Err(ApiError::bad_request(format!(
            "at most {MAX_TOKENS} SCIM tokens"
        )));
    }
    let secret = format!("{PREFIX}{}", Token::generate().secret);
    let now = clock::now();
    let token = ScimToken {
        id: Uuid::now_v7(),
        idp_id: idp.id,
        name,
        created_at: now,
        expires_at: now + Duration::days(input.expires_in_days),
        last_used_at: None,
    };
    let audit = super::sso::entry(
        &authed,
        org,
        Some(tenant),
        "scim.token_create",
        format!("scim_token:{}", token.id),
    )
    .after(
        serde_json::json!({ "name": token.name, "expires_at": clock::format(token.expires_at) }),
    );
    state
        .scim
        .create_scim_token(&token, &auth::hash_token(&secret), audit)
        .await?;
    let created = ScimTokenCreated {
        token: token.into(),
        secret,
    };
    Ok((StatusCode::CREATED, Json(created)).into_response())
}

/// Revokes a SCIM token.
#[utoipa::path(delete, path = "/api/v1/tenants/{tenant}/idp/scim/tokens/{id}", tag = "sso",
    params(("tenant" = Uuid, Path), ("id" = Uuid, Path)), responses((status = 204)))]
pub async fn delete_token(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, token)): Path<(Uuid, Uuid)>,
) -> ApiResult<StatusCode> {
    let (org, _) = super::sso::scope(&state, &authed, Some(tenant)).await?;
    let idp = tenant_idp(&state, tenant).await?;
    let audit = super::sso::entry(
        &authed,
        org,
        Some(tenant),
        "scim.token_delete",
        format!("scim_token:{token}"),
    );
    state.scim.delete_scim_token(idp.id, token, audit).await?;
    Ok(StatusCode::NO_CONTENT)
}
