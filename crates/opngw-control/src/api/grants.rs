//! Management access of applications (ADR-0138): the grants of `kind: management_access`
//! resources, their approval by a person (which resumes the waiting deployment), rotation and
//! revocation of their tokens, and the token's own authentication: the application's
//! environment, limited to the people of one user directory.

use std::collections::BTreeMap;

use axum::Json;
use axum::Router;
use axum::extract::{Path, Query, State};
use axum::http::{Method, StatusCode};
use axum::routing::{get, post};
use serde::{Deserialize, Serialize};
use time::Duration;
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

use super::config::{audit, tenant_scope};
use super::hosting::{DeployInput, Deployer};
use super::{ApiError, ApiResult, AppState, AppStateRef, Authed};
use crate::auth;
use crate::clock;
use crate::domain::{
    Actor, Permission, Scope, Surface, TenantMembership, TenantRole, TokenGrant, TokenScope, User,
};
use crate::hosting::PendingApproval;
use crate::management_access::{self, approval_url};
use crate::store::{GrantFilter, ManagementGrant};

pub(super) fn routes() -> Router<AppStateRef> {
    Router::new()
        .route("/tenants/{tenant}/grants", get(list))
        .route("/tenants/{tenant}/grants/{id}", get(read).delete(revoke))
        .route("/tenants/{tenant}/grants/{id}/approve", post(approve))
        .route("/tenants/{tenant}/grants/{id}/deny", post(deny))
        .route("/tenants/{tenant}/grants/{id}/rotate", post(rotate))
        .route("/grant-codes/{code}", get(by_code))
}

// ----------------------------------------------------------------------------- the token

/// People endpoints of the granted directory, and the list of its profile fields; nothing else.
fn reachable(path: &str, tenant: Uuid, realm: Uuid) -> bool {
    let path = path.strip_prefix("/api/v1").unwrap_or(path);
    let prefix = format!("/tenants/{tenant}/realms/{realm}/");
    path.strip_prefix(prefix.as_str()).is_some_and(|rest| {
        matches!(
            rest.split('/').next(),
            Some("users" | "organizations" | "invitations" | "groups" | "roles")
        ) || rest == "attributes"
    })
}

/// Resolves an `opngw_mgmt_…` bearer to its grant: the application's environment as a tenant
/// admin, limited to the grant's scopes and directory. State-changing requests are audited
/// under the application.
pub(super) async fn authenticate(
    state: &AppStateRef,
    method: &Method,
    path: &str,
    secret: &str,
) -> ApiResult<Authed> {
    if state.surface != Surface::Tenant {
        return Err(ApiError::unauthorized());
    }
    let token_hash = auth::hash_token(secret);
    let grant = state
        .store
        .management_grant_by_token(&token_hash)
        .await?
        .ok_or_else(ApiError::unauthorized)?;
    let Some(realm) = grant.realm_id.filter(|_| !grant.scopes.is_empty()) else {
        return Err(ApiError::unauthorized());
    };
    if !reachable(path, grant.tenant_id, realm) {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "management_access_scope",
            "an application's management token reaches only the people, organizations, \
             invitations, groups, roles and profile fields of its user directory",
        ));
    }
    let tenant = state
        .store
        .tenant(grant.tenant_id)
        .await?
        .ok_or_else(ApiError::unauthorized)?;
    let app = state
        .applications
        .application(grant.tenant_id, grant.application_id)
        .await?
        .ok_or_else(ApiError::unauthorized)?;
    let now = clock::now();
    if grant
        .last_used_at
        .is_none_or(|at| now - at > Duration::minutes(1))
    {
        state.store.touch_management_grant(grant.id, now).await?;
    }
    if !matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS) {
        let entry =
            management_access::entry(&grant, "application.management_access.use", Some(grant.id))
                .org(tenant.organization_id)
                .after(serde_json::json!({
                    "grant": grant.id,
                    "environment": grant.environment,
                    "resource": grant.resource,
                    "method": method.as_str(),
                    "path": path,
                }));
        state.store.record_audit(entry).await?;
    }
    let scopes = grant
        .scopes
        .iter()
        .filter_map(|s| serde_json::from_value::<TokenScope>(serde_json::json!(s)).ok())
        .collect();
    Ok(Authed {
        actor: Actor {
            platform: false,
            user: User {
                id: grant.id,
                email: String::new(),
                display_name: app.name,
                super_admin: false,
                platform_admin: false,
                sso_idp_id: None,
                created_at: grant.created_at,
            },
            orgs: Vec::new(),
            tenants: vec![TenantMembership {
                tenant_id: tenant.id,
                organization_id: tenant.organization_id,
                role: TenantRole::Admin,
            }],
            grant: Some(TokenGrant {
                token: grant.id,
                org: tenant.organization_id,
                tenant: tenant.id,
                scopes,
                github: None,
                directory: Some(realm),
            }),
        },
        token_hash,
        app_login: None,
        via: super::Via::Token,
    })
}

// ----------------------------------------------------------------------------- waiting

/// What a waiting deployment is started with once its grants are approved.
#[derive(Debug, Serialize, Deserialize)]
struct Resume {
    environment: String,
    images: BTreeMap<String, String>,
    /// The repository reference of a preview's deployment (ADR-0100).
    reference: Option<String>,
    /// The manifest as the deployment had it.
    manifest: String,
}

/// Records on every pending grant the deployment that waits on it and answers
/// `422 approval_required` with the approval links (also in `diagnostics.approvals`).
pub(super) async fn await_approval(
    state: &AppStateRef,
    (requested_by, manifest): (Option<Uuid>, &str),
    input: &DeployInput,
    reference: Option<&str>,
    pending: Vec<PendingApproval>,
) -> ApiError {
    let resume = serde_json::to_value(Resume {
        environment: input.environment.clone(),
        images: input.images.clone(),
        reference: reference.map(str::to_owned),
        manifest: manifest.to_owned(),
    })
    .ok();
    for approval in &pending {
        let Ok(Some(mut grant)) = state.store.management_grant(approval.grant).await else {
            continue;
        };
        if let Some(request) = grant.request.as_mut() {
            request.resume.clone_from(&resume);
            if requested_by.is_some() {
                request.requested_by = requested_by;
            }
            if let Err(e) = state.store.save_management_grant(&grant, None).await {
                return ApiError::internal(&e);
            }
        }
    }
    let approvals: Vec<serde_json::Value> = pending
        .iter()
        .map(|p| {
            serde_json::json!({
                "grant": p.grant,
                "code": p.code,
                "url": approval_url(&state.tenant_origin, &p.code),
                "summary": p.summary,
            })
        })
        .collect();
    let mut message: Vec<&str> = pending.iter().map(|p| p.summary.as_str()).collect();
    message.push("the deployment starts once a person of the tenant approves");
    ApiError::new(
        StatusCode::UNPROCESSABLE_ENTITY,
        "approval_required",
        message.join("\n"),
    )
    .with_diagnostics(serde_json::json!({ "approvals": approvals }))
}

// ----------------------------------------------------------------------------- views

/// A pending request of a grant.
#[derive(Debug, Serialize, ToSchema)]
pub struct GrantRequestView {
    /// Requested scopes.
    pub scopes: Vec<String>,
    /// The sign-in resource whose user directory is asked for.
    pub directory: String,
    pub realm_id: Uuid,
    /// The user directory's name.
    pub realm_name: Option<String>,
    /// `ABCD-EFGH`.
    pub code: String,
    /// The console page that approves it.
    pub approval_url: String,
    /// The person whose deployment asked; none for pushes and the control plane.
    pub requested_by: Option<Uuid>,
    /// RFC 3339.
    pub requested_at: String,
    /// A deployment waits on it and starts once it is approved.
    pub waiting_deployment: bool,
}

/// The management access of one resource in one environment.
#[derive(Debug, Serialize, ToSchema)]
pub struct GrantView {
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub application_id: Uuid,
    /// The application's name.
    pub application: Option<String>,
    pub environment: String,
    /// The `kind: management_access` resource.
    pub resource: String,
    /// `pending` (a request waits), `approved` or `denied` (nothing approved).
    pub status: &'static str,
    /// Approved scopes.
    pub scopes: Vec<String>,
    /// Approved sign-in resource and its user directory.
    pub directory: Option<String>,
    pub realm_id: Option<Uuid>,
    pub realm_name: Option<String>,
    pub approved_by: Option<Uuid>,
    pub approved_at: Option<String>,
    pub request: Option<GrantRequestView>,
    pub denied_by: Option<Uuid>,
    pub denied_at: Option<String>,
    /// The deployment started when the last request was approved.
    pub resumed_deployment: Option<Uuid>,
    /// Why that deployment could not start.
    pub resume_error: Option<String>,
    /// When the current token was issued; none before the first deployment after approval.
    pub token_created_at: Option<String>,
    /// Last request made with the token (recorded at most once a minute).
    pub last_used_at: Option<String>,
    pub created_at: String,
}

/// A page of grants.
#[derive(Debug, Serialize, ToSchema)]
pub struct GrantPage {
    pub grants: Vec<GrantView>,
    pub total: i64,
}

/// A rotated token.
#[derive(Debug, Serialize, ToSchema)]
pub struct RotateView {
    pub grant: GrantView,
    /// The deployment that injects the new token; none when it could not start.
    pub deployment: Option<Uuid>,
    /// Why it could not start.
    pub deployment_error: Option<String>,
}

/// Filter and page of the grant list.
#[derive(Debug, Default, Deserialize, IntoParams)]
#[serde(default)]
pub struct GrantQuery {
    /// `pending`, `approved` or `denied`.
    pub status: Option<String>,
    /// One application.
    pub application: Option<Uuid>,
    /// Entries to skip.
    pub offset: i64,
    /// At most this many (default 50, at most 200).
    pub limit: Option<i64>,
}

async fn realm_name(state: &AppState, realm: Option<Uuid>) -> Option<String> {
    let realm = realm?;
    state
        .realms
        .realm(realm)
        .await
        .ok()
        .flatten()
        .map(|r| r.name)
}

async fn view(state: &AppState, g: ManagementGrant) -> GrantView {
    let fmt = |t: Option<time::OffsetDateTime>| t.map(clock::format);
    let application = state
        .applications
        .application(g.tenant_id, g.application_id)
        .await
        .ok()
        .flatten()
        .map(|a| a.name);
    let request = match g.request.clone() {
        Some(r) => Some(GrantRequestView {
            realm_name: realm_name(state, Some(r.realm_id)).await,
            approval_url: approval_url(&state.tenant_origin, &r.user_code),
            waiting_deployment: r.resume.is_some(),
            scopes: r.scopes,
            directory: r.directory,
            realm_id: r.realm_id,
            code: r.user_code,
            requested_by: r.requested_by,
            requested_at: clock::format(r.requested_at),
        }),
        None => None,
    };
    GrantView {
        id: g.id,
        tenant_id: g.tenant_id,
        application_id: g.application_id,
        application,
        status: g.status(),
        realm_name: realm_name(state, g.realm_id).await,
        environment: g.environment,
        resource: g.resource,
        scopes: g.scopes,
        directory: g.directory,
        realm_id: g.realm_id,
        approved_by: g.approved_by,
        approved_at: fmt(g.approved_at),
        request,
        denied_by: g.denied_by,
        denied_at: fmt(g.denied_at),
        resumed_deployment: g.resumed_deployment,
        resume_error: g.resume_error,
        token_created_at: fmt(g.token_created_at),
        last_used_at: fmt(g.last_used_at),
        created_at: clock::format(g.created_at),
    }
}

async fn find(state: &AppState, tenant: Uuid, id: Uuid) -> ApiResult<ManagementGrant> {
    state
        .store
        .management_grant(id)
        .await?
        .filter(|g| g.tenant_id == tenant)
        .ok_or_else(ApiError::not_found)
}

/// The permissions behind a request's scopes.
fn permissions(scopes: &[String]) -> Vec<Permission> {
    scopes
        .iter()
        .filter_map(|s| serde_json::from_value::<TokenScope>(serde_json::json!(s)).ok())
        .filter_map(TokenScope::permission)
        .collect()
}

/// Approving and denying are a person's decision: no token, and every requested scope held in
/// the tenant (a grant never exceeds its approver).
fn decide(authed: &Authed, scope: Scope, scopes: &[String]) -> ApiResult<()> {
    if authed.actor.grant.is_some() {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "person_required",
            "management access is approved by a person: in the console or after opngw login",
        ));
    }
    for permission in permissions(scopes) {
        if !authed.actor.can(permission, scope) {
            return Err(ApiError::new(
                StatusCode::FORBIDDEN,
                "forbidden",
                format!("approving needs {} in this tenant", scopes.join(", ")),
            ));
        }
    }
    Ok(())
}

// ----------------------------------------------------------------------------- handlers

/// The tenant's management grants, newest request first.
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/grants", tag = "applications",
    params(("tenant" = Uuid, Path), GrantQuery),
    responses((status = 200, body = GrantPage)))]
pub async fn list(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
    Query(query): Query<GrantQuery>,
) -> ApiResult<Json<GrantPage>> {
    tenant_scope(&state, &authed, tenant).await?;
    if let Some(status) = &query.status
        && !matches!(status.as_str(), "pending" | "approved" | "denied")
    {
        return Err(ApiError::bad_request(
            "status is pending, approved or denied",
        ));
    }
    let filter = GrantFilter {
        status: query.status.clone(),
        application: query.application,
    };
    let (grants, total) = state
        .store
        .management_grants(
            tenant,
            &filter,
            query.offset.max(0),
            query.limit.unwrap_or(50).clamp(1, 200),
        )
        .await?;
    let mut views = Vec::with_capacity(grants.len());
    for g in grants {
        views.push(view(&state, g).await);
    }
    Ok(Json(GrantPage {
        grants: views,
        total,
    }))
}

/// One grant.
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/grants/{id}", tag = "applications",
    params(("tenant" = Uuid, Path), ("id" = Uuid, Path)),
    responses((status = 200, body = GrantView)))]
pub async fn read(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id)): Path<(Uuid, Uuid)>,
) -> ApiResult<Json<GrantView>> {
    tenant_scope(&state, &authed, tenant).await?;
    let grant = find(&state, tenant, id).await?;
    Ok(Json(view(&state, grant).await))
}

/// The grant whose pending request has this code (the console's approval page).
#[utoipa::path(get, path = "/api/v1/grant-codes/{code}", tag = "applications",
    params(("code" = String, Path, description = "`ABCD-EFGH`")),
    responses((status = 200, body = GrantView), (status = 404, body = super::ErrorBody)))]
pub async fn by_code(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(code): Path<String>,
) -> ApiResult<Json<GrantView>> {
    let code = crate::cli_login::normalize_user_code(&code);
    let grant = state
        .store
        .management_grant_by_code(&code)
        .await?
        .ok_or_else(ApiError::not_found)?;
    tenant_scope(&state, &authed, grant.tenant_id).await?;
    Ok(Json(view(&state, grant).await))
}

/// Starts the deployment that waited on the grant; the outcome is kept on the grant.
async fn resume(state: &AppStateRef, id: Uuid, waiting: Option<serde_json::Value>) {
    let Some(resume) = waiting.and_then(|v| serde_json::from_value::<Resume>(v).ok()) else {
        return;
    };
    let Ok(Some(grant)) = state.store.management_grant(id).await else {
        return;
    };
    let outcome = match state
        .applications
        .application(grant.tenant_id, grant.application_id)
        .await
    {
        Ok(Some(app)) => {
            let input = DeployInput {
                environment: resume.environment,
                images: resume.images,
            };
            let deployer = Deployer::System {
                reason: "management access approved (ADR-0138)",
            };
            super::hosting::start_at(
                state,
                &deployer,
                &app,
                &resume.manifest,
                input,
                resume.reference.as_deref(),
            )
            .await
            .map(|d| d.id)
            .map_err(|e| e.message().to_owned())
        }
        Ok(None) => Err("the application was removed".to_owned()),
        Err(e) => Err(e.to_string()),
    };
    // Read again: the deployment issued the token on the grant.
    let Ok(Some(mut grant)) = state.store.management_grant(id).await else {
        return;
    };
    match outcome {
        Ok(deployment) => {
            grant.resumed_deployment = Some(deployment);
            grant.resume_error = None;
        }
        Err(e) => {
            grant.resumed_deployment = None;
            grant.resume_error = Some(e);
        }
    }
    if let Err(e) = state.store.save_management_grant(&grant, None).await {
        tracing::warn!(grant = %id, error = %e, "recording the resumed deployment failed");
    }
}

/// Approves the pending request: the grant takes its scopes and directory, and the deployment
/// that waited on it starts.
#[utoipa::path(post, path = "/api/v1/tenants/{tenant}/grants/{id}/approve", tag = "applications",
    params(("tenant" = Uuid, Path), ("id" = Uuid, Path)),
    responses((status = 200, body = GrantView), (status = 409, body = super::ErrorBody)))]
pub async fn approve(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id)): Path<(Uuid, Uuid)>,
) -> ApiResult<Json<GrantView>> {
    let (org, scope) = tenant_scope(&state, &authed, tenant).await?;
    let mut grant = find(&state, tenant, id).await?;
    let Some(request) = grant.request.take() else {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "nothing_pending",
            "the grant has no pending request",
        ));
    };
    decide(&authed, scope, &request.scopes)?;
    let before = serde_json::json!({ "scopes": grant.scopes, "directory": grant.directory,
        "realm": grant.realm_id });
    grant.scopes.clone_from(&request.scopes);
    grant.directory = Some(request.directory.clone());
    grant.realm_id = Some(request.realm_id);
    grant.approved_by = Some(authed.actor.user.id);
    grant.approved_at = Some(clock::now());
    grant.denied_by = None;
    grant.denied_at = None;
    let entry = audit(
        &authed,
        org,
        tenant,
        "application.management_access.approve",
        format!("application:{}", grant.application_id),
    )
    .before(before)
    .after(
        serde_json::json!({ "grant": grant.id, "environment": grant.environment,
        "resource": grant.resource, "scopes": grant.scopes, "directory": grant.directory,
        "realm": grant.realm_id, "code": request.user_code }),
    );
    state
        .store
        .save_management_grant(&grant, Some(entry))
        .await?;
    resume(&state, id, request.resume).await;
    let grant = find(&state, tenant, id).await?;
    Ok(Json(view(&state, grant).await))
}

/// Denies the pending request; an earlier approval stays, and the next deployment asks again.
#[utoipa::path(post, path = "/api/v1/tenants/{tenant}/grants/{id}/deny", tag = "applications",
    params(("tenant" = Uuid, Path), ("id" = Uuid, Path)),
    responses((status = 200, body = GrantView), (status = 409, body = super::ErrorBody)))]
pub async fn deny(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id)): Path<(Uuid, Uuid)>,
) -> ApiResult<Json<GrantView>> {
    let (org, scope) = tenant_scope(&state, &authed, tenant).await?;
    let mut grant = find(&state, tenant, id).await?;
    let Some(request) = grant.request.take() else {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "nothing_pending",
            "the grant has no pending request",
        ));
    };
    if !authed.actor.can(Permission::ConfigDeploy, scope) {
        decide(&authed, scope, &request.scopes)?;
    }
    grant.denied_by = Some(authed.actor.user.id);
    grant.denied_at = Some(clock::now());
    let entry = audit(
        &authed,
        org,
        tenant,
        "application.management_access.deny",
        format!("application:{}", grant.application_id),
    )
    .after(
        serde_json::json!({ "grant": grant.id, "environment": grant.environment,
        "resource": grant.resource, "scopes": request.scopes, "directory": request.directory,
        "realm": request.realm_id, "code": request.user_code }),
    );
    state
        .store
        .save_management_grant(&grant, Some(entry))
        .await?;
    Ok(Json(view(&state, grant).await))
}

/// Issues a new token (the previous one works for ten more minutes) and redeploys the
/// environment so its components get it.
#[utoipa::path(post, path = "/api/v1/tenants/{tenant}/grants/{id}/rotate", tag = "applications",
    params(("tenant" = Uuid, Path), ("id" = Uuid, Path)),
    responses((status = 200, body = RotateView), (status = 409, body = super::ErrorBody)))]
pub async fn rotate(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id)): Path<(Uuid, Uuid)>,
) -> ApiResult<Json<RotateView>> {
    let (_, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigDeploy, scope)?;
    let mut grant = find(&state, tenant, id).await?;
    if grant.token_hash.is_none() {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "no_token",
            "the grant has no token yet; it is issued at the first deployment after the approval",
        ));
    }
    management_access::issue(&state, &mut grant, "rotate", Some(authed.actor.user.id))
        .await
        .map_err(|e| match e {
            crate::hosting::PrepareError::NoVault => {
                ApiError::unavailable("the vault is not configured")
            }
            crate::hosting::PrepareError::Internal(e) => ApiError::internal(&e),
            other => ApiError::internal(&format!("{other:?}")),
        })?;
    let redeploy = super::hosting::redeploy_environment(
        &state,
        (tenant, grant.application_id),
        &grant.environment,
        "management access token rotated (ADR-0138)",
    )
    .await;
    let grant = find(&state, tenant, id).await?;
    let (deployment, deployment_error) = match redeploy {
        Ok(d) => (Some(d), None),
        Err(e) => (None, Some(e.message().to_owned())),
    };
    Ok(Json(RotateView {
        grant: view(&state, grant).await,
        deployment,
        deployment_error,
    }))
}

/// Revokes the grant and its token; the environment's next deployment asks again.
#[utoipa::path(delete, path = "/api/v1/tenants/{tenant}/grants/{id}", tag = "applications",
    params(("tenant" = Uuid, Path), ("id" = Uuid, Path)),
    responses((status = 204)))]
pub async fn revoke(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id)): Path<(Uuid, Uuid)>,
) -> ApiResult<StatusCode> {
    let (_, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigDeploy, scope)?;
    let grant = find(&state, tenant, id).await?;
    management_access::revoke(&state, &grant, Some(authed.actor.user.id), "revoked")
        .await
        .map_err(|e| ApiError::internal(&format!("{e:?}")))?;
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens_reach_the_people_of_their_directory_only() {
        let tenant = Uuid::now_v7();
        let realm = Uuid::now_v7();
        let other = Uuid::now_v7();
        let base = format!("/api/v1/tenants/{tenant}/realms/{realm}");
        for (path, ok) in [
            (format!("{base}/organizations"), true),
            (format!("{base}/organizations/{other}/members"), true),
            (format!("{base}/users"), true),
            (format!("{base}/invitations"), true),
            (format!("{base}/groups"), true),
            (format!("{base}/roles"), true),
            (base.clone(), false),
            (format!("{base}/clients"), false),
            (format!("{base}/sso"), false),
            (format!("{base}/branding"), false),
            (
                format!("/api/v1/tenants/{tenant}/realms/{other}/users"),
                false,
            ),
            (format!("/api/v1/tenants/{tenant}/realms"), false),
            (format!("/api/v1/tenants/{tenant}/grants"), false),
            (format!("/api/v1/tenants/{tenant}/config"), false),
            ("/api/v1/me/tokens".to_owned(), false),
            ("/api/v1/token".to_owned(), false),
        ] {
            assert_eq!(reachable(&path, tenant, realm), ok, "{path}");
        }
    }
}
