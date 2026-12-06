//! Manual database branches (ADR-0120 addendum 2026-12-06): list, create and remove branches of
//! an application's SQLite database or PostgreSQL instance without a preview. Reading needs
//! `config:read`, creating and removing `config:write` (as creating a database).

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::routing::{delete, get};
use axum::{Json, Router};
use opngw_core::manifest::BranchMode;
use serde::{Deserialize, Serialize};
use serde_json::json;
use utoipa::ToSchema;
use uuid::Uuid;

use super::config::{audit, tenant_scope};
use super::{ApiError, ApiResult, AppStateRef, Authed};
use crate::branches::{MAX_BRANCHED_PREVIEWS, PlanError, manual};
use crate::domain::{Permission, Scope};
use crate::store::DatabaseBranch;

pub(super) fn routes() -> Router<AppStateRef> {
    Router::new()
        .route(
            "/tenants/{tenant}/databases/{id}/branches",
            get(sqlite_list).post(sqlite_create),
        )
        .route(
            "/tenants/{tenant}/databases/{id}/branches/{name}",
            delete(sqlite_delete),
        )
        .route(
            "/tenants/{tenant}/postgres/{instance}/branches",
            get(postgres_list).post(postgres_create),
        )
        .route(
            "/tenants/{tenant}/postgres/{instance}/branches/{name}",
            delete(postgres_delete),
        )
}

/// A new manual branch.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ManualBranchInput {
    /// 1–30 lowercase letters, digits and `-`, starting with a letter; unique per application.
    /// A PostgreSQL branch's standalone database is named after it (unique in the tenant).
    pub name: String,
    /// `schema` (default: the schema and the migration history), `copy` (everything; PostgreSQL
    /// at most 5 GiB) or `empty`.
    #[serde(default)]
    pub mode: Option<String>,
}

/// A manual branch of a database.
#[derive(Debug, Serialize, ToSchema)]
pub struct ManualBranchView {
    pub name: String,
    /// `sqlite` or `postgres`.
    pub kind: String,
    /// `schema`, `copy` or `empty`.
    pub mode: &'static str,
    /// `pending`, `copying`, `ready` or `failed`.
    pub status: String,
    /// Progress, or why it failed.
    pub message: Option<String>,
    /// The base: its application, environment, resource and database (SQLite database id or
    /// PostgreSQL workload id).
    pub application_id: Uuid,
    pub source_environment: String,
    pub resource: String,
    pub source: String,
    pub created_at: String,
    /// When its data was taken from the base.
    pub branched_at: Option<String>,
    /// Size of the copied dump (PostgreSQL).
    pub bytes: Option<u64>,
    /// SQLite: the branch's database (editor `…/databases/{id}/editor`, tokens, bindings by id).
    pub database_id: Option<Uuid>,
    /// PostgreSQL: the branch's standalone database (editor `…/postgres/{instance}/editor`,
    /// `POST …/postgres/{instance}/connection`).
    pub postgres_instance: Option<String>,
    /// PostgreSQL: its name, for a binding `{ kind: postgres, database: <name> }`.
    pub postgres_database: Option<String>,
}

/// The manual branches of a database, by name.
#[derive(Debug, Serialize, ToSchema)]
pub struct ManualBranchPage {
    pub branches: Vec<ManualBranchView>,
}

fn mode(text: Option<&str>) -> ApiResult<BranchMode> {
    Ok(match text.unwrap_or("schema") {
        "schema" => BranchMode::Schema,
        "copy" => BranchMode::Copy,
        "empty" => BranchMode::Empty,
        _ => {
            return Err(ApiError::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "invalid",
                "mode is schema, copy or empty",
            ));
        }
    })
}

fn plan_error(error: PlanError) -> ApiError {
    match error {
        PlanError::Quota => ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "branch_quota",
            format!(
                "at most {MAX_BRANCHED_PREVIEWS} previews and manual branches of an application \
                 have database branches; remove one first"
            ),
        ),
        PlanError::Taken | PlanError::Removing => ApiError::new(
            StatusCode::CONFLICT,
            "conflict",
            "the application has a branch of this name",
        ),
        PlanError::Unsupported(message) => {
            ApiError::new(StatusCode::UNPROCESSABLE_ENTITY, "invalid", message)
        }
        PlanError::Internal(message) => ApiError::internal(&message),
    }
}

fn not_supported(message: &str) -> ApiError {
    ApiError::new(StatusCode::UNPROCESSABLE_ENTITY, "not_supported", message)
}

async fn view(state: &AppStateRef, b: DatabaseBranch) -> ApiResult<ManualBranchView> {
    let (database_id, postgres) = if b.kind == "postgres" {
        (None, manual::postgres_instance(state, &b).await?)
    } else {
        (manual::sqlite_database(state, &b).await?, None)
    };
    Ok(ManualBranchView {
        name: manual::name_of(&b.environment)
            .unwrap_or_default()
            .to_owned(),
        kind: b.kind,
        mode: b.mode.as_str(),
        status: b.status,
        message: b.message,
        application_id: b.application_id,
        source_environment: b.source_environment,
        resource: b.resource,
        source: b.source_id.unwrap_or_default(),
        created_at: crate::clock::format(b.created_at),
        branched_at: b.branched_at.map(crate::clock::format),
        bytes: b.bytes,
        database_id,
        postgres_instance: postgres.as_ref().map(|p| p.workload_id.clone()),
        postgres_database: postgres.map(|p| p.name),
    })
}

async fn page(state: &AppStateRef, branches: Vec<DatabaseBranch>) -> ApiResult<ManualBranchPage> {
    let mut out = Vec::with_capacity(branches.len());
    for b in branches {
        out.push(view(state, b).await?);
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(ManualBranchPage { branches: out })
}

async fn find(
    state: &AppStateRef,
    application: Uuid,
    source: &str,
    name: &str,
) -> ApiResult<DatabaseBranch> {
    manual::of_base(state, application, source)
        .await?
        .into_iter()
        .find(|b| manual::name_of(&b.environment) == Some(name))
        .ok_or_else(ApiError::not_found)
}

// ---- SQLite ----

/// The tenant's database and the application resource it belongs to, if any.
async fn sqlite_base(
    state: &AppStateRef,
    authed: &Authed,
    tenant: Uuid,
    id: Uuid,
) -> ApiResult<(Uuid, Scope, Option<(Uuid, String, String)>)> {
    let (org, scope) = tenant_scope(state, authed, tenant).await?;
    authed.require(Permission::ConfigRead, scope)?;
    state
        .databases
        .database(tenant, id)
        .await?
        .ok_or_else(ApiError::not_found)?;
    Ok((org, scope, state.databases.database_resource(id).await?))
}

/// The manual branches of an application's SQLite database.
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/databases/{id}/branches", tag = "databases",
    params(("tenant" = Uuid, Path), ("id" = Uuid, Path)),
    responses((status = 200, body = ManualBranchPage), (status = 404, body = super::ErrorBody)))]
pub async fn sqlite_list(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id)): Path<(Uuid, Uuid)>,
) -> ApiResult<Json<ManualBranchPage>> {
    let (_, _, link) = sqlite_base(&state, &authed, tenant, id).await?;
    let branches = match link {
        Some((application, ..)) => manual::of_base(&state, application, &id.to_string()).await?,
        None => Vec::new(),
    };
    Ok(Json(page(&state, branches).await?))
}

/// Creates a manual branch of an application's SQLite database: a new database linked to the
/// environment `branch-<name>`, copied by the database node (`copy`), given the base's schema
/// and migration history (`schema`, default) or empty. It is ready within seconds; `GET` shows
/// its status.
#[utoipa::path(post, path = "/api/v1/tenants/{tenant}/databases/{id}/branches", tag = "databases",
    request_body = ManualBranchInput, params(("tenant" = Uuid, Path), ("id" = Uuid, Path)),
    responses((status = 201, body = ManualBranchView),
        (status = 409, description = "a branch of this name exists"),
        (status = 422, description = "invalid, not_supported (a standalone database or a branch) or branch_quota")))]
pub async fn sqlite_create(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id)): Path<(Uuid, Uuid)>,
    Json(input): Json<ManualBranchInput>,
) -> ApiResult<(StatusCode, Json<ManualBranchView>)> {
    let (org, scope, link) = sqlite_base(&state, &authed, tenant, id).await?;
    authed.require(Permission::ConfigWrite, scope)?;
    let (application, environment, resource) = link.ok_or_else(|| {
        not_supported(
            "only a database of an application environment can be branched; copy a standalone \
             database with an export and an import",
        )
    })?;
    let plan = manual::Plan {
        tenant,
        application,
        base: (environment, resource.clone()),
        kind: "sqlite",
        source_id: id.to_string(),
        name: input.name.trim().to_owned(),
        mode: mode(input.mode.as_deref())?,
    };
    manual::check(&state, &plan).await.map_err(plan_error)?;
    let app = state
        .applications
        .application(tenant, application)
        .await?
        .ok_or_else(ApiError::not_found)?;
    let subject = format!("application:{application}");
    let entry = audit(
        &authed,
        org,
        tenant,
        "application.database.branch",
        subject.clone(),
    );
    let branch = manual::record(&state, &plan, None, entry).await?;
    // The database and its link come after the branch record, so a node never sees a branch
    // without its base.
    let made = crate::provision::bind_database(
        &state,
        (tenant, application, &branch.environment, &resource),
        (&app.name, &resource, "sqlite"),
        None,
        &|action| audit(&authed, org, tenant, action, subject.clone()),
    )
    .await;
    if let Err(error) = made {
        state
            .databases
            .delete_branches(application, &branch.environment)
            .await?;
        return Err(match error {
            crate::hosting::PrepareError::Refused(message) => {
                ApiError::new(StatusCode::CONFLICT, "conflict", message)
            }
            other => ApiError::internal(&format!("{other:?}")),
        });
    }
    Ok((StatusCode::CREATED, Json(view(&state, branch).await?)))
}

/// Removes a manual branch of a SQLite database with its database (the node deletes the file
/// and its backups).
#[utoipa::path(delete, path = "/api/v1/tenants/{tenant}/databases/{id}/branches/{name}",
    tag = "databases",
    params(("tenant" = Uuid, Path), ("id" = Uuid, Path), ("name" = String, Path)),
    responses((status = 204), (status = 404, body = super::ErrorBody)))]
pub async fn sqlite_delete(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id, name)): Path<(Uuid, Uuid, String)>,
) -> ApiResult<StatusCode> {
    let (org, scope, link) = sqlite_base(&state, &authed, tenant, id).await?;
    authed.require(Permission::ConfigWrite, scope)?;
    let (application, ..) = link.ok_or_else(ApiError::not_found)?;
    let branch = find(&state, application, &id.to_string(), &name).await?;
    let entry = audit(
        &authed,
        org,
        tenant,
        "application.database.unbranch",
        format!("application:{application}"),
    );
    state
        .databases
        .remove_environment_databases(tenant, application, &branch.environment, entry)
        .await?;
    // A branch whose database was never linked has its record left.
    state
        .databases
        .delete_branches(application, &branch.environment)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

// ---- PostgreSQL ----

async fn postgres_base(
    state: &AppStateRef,
    authed: &Authed,
    tenant: Uuid,
    id: &str,
) -> ApiResult<(Uuid, Scope, crate::postgres::Instance)> {
    let (org, scope) = tenant_scope(state, authed, tenant).await?;
    authed.require(Permission::ConfigRead, scope)?;
    let instance = crate::postgres::tenant_instances(state, tenant)
        .await?
        .into_iter()
        .find(|i| i.workload_id == id)
        .ok_or_else(ApiError::not_found)?;
    Ok((org, scope, instance))
}

/// The manual branches of an application's PostgreSQL instance.
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/postgres/{instance}/branches",
    tag = "databases", params(("tenant" = Uuid, Path), ("instance" = String, Path)),
    responses((status = 200, body = ManualBranchPage), (status = 404, body = super::ErrorBody)))]
pub async fn postgres_list(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id)): Path<(Uuid, String)>,
) -> ApiResult<Json<ManualBranchPage>> {
    let (_, _, instance) = postgres_base(&state, &authed, tenant, &id).await?;
    let branches = match instance.application() {
        Some((application, ..)) => manual::of_base(&state, application, &id).await?,
        None => Vec::new(),
    };
    Ok(Json(page(&state, branches).await?))
}

/// Creates a manual branch of an application's PostgreSQL instance: a standalone database named
/// `name` (same major version and grants) on the runner with the fewest workloads, filled from
/// the base by an export and an import job (`schema` by default, `copy` up to 5 GiB, or `empty`);
/// the base's roles exist there for its policies. `GET` shows its status.
#[utoipa::path(post, path = "/api/v1/tenants/{tenant}/postgres/{instance}/branches",
    tag = "databases", request_body = ManualBranchInput,
    params(("tenant" = Uuid, Path), ("instance" = String, Path)),
    responses((status = 201, body = ManualBranchView),
        (status = 409, description = "a branch or standalone database of this name exists, no_runner, not_configured"),
        (status = 422, description = "invalid, not_supported (a standalone database) or branch_quota")))]
pub async fn postgres_create(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id)): Path<(Uuid, String)>,
    Json(input): Json<ManualBranchInput>,
) -> ApiResult<(StatusCode, Json<ManualBranchView>)> {
    let (org, scope, instance) = postgres_base(&state, &authed, tenant, &id).await?;
    authed.require(Permission::ConfigWrite, scope)?;
    let (application, _, environment) = instance.application().ok_or_else(|| {
        not_supported(
            "only an application's PostgreSQL instance can be branched; copy a standalone \
             database with an export and an import",
        )
    })?;
    let plan = manual::Plan {
        tenant,
        application,
        base: (environment.to_owned(), instance.resource.clone()),
        kind: "postgres",
        source_id: id.clone(),
        name: input.name.trim().to_owned(),
        mode: mode(input.mode.as_deref())?,
    };
    manual::check(&state, &plan).await.map_err(plan_error)?;
    let standalone = super::postgres::new_standalone(
        &state,
        tenant,
        (
            &plan.name,
            &instance.version,
            instance.grants,
            opngw_core::manifest::Owner::Default,
        ),
        Some(authed.actor.user.id),
    )
    .await?;
    let entry = audit(
        &authed,
        org,
        tenant,
        "postgres.create",
        format!("postgres:{}", standalone.workload_id),
    )
    .after(json!({
        "name": standalone.name,
        "version": standalone.version,
        "grants": standalone.grants,
        "node": standalone.node_id,
        "branch_of": id,
    }));
    state
        .databases
        .create_postgres_instance(&standalone, entry)
        .await
        .map_err(|e| match e {
            crate::store::StoreError::Conflict => ApiError::new(
                StatusCode::CONFLICT,
                "conflict",
                "the tenant has a PostgreSQL database of this name",
            ),
            e => e.into(),
        })?;
    let entry = audit(
        &authed,
        org,
        tenant,
        "application.database.branch",
        format!("application:{application}"),
    );
    let branch = match manual::record(&state, &plan, Some(standalone.id), entry).await {
        Ok(branch) => branch,
        Err(error) => {
            let undo = crate::audit::AuditEntry::new(
                None,
                "postgres.delete",
                format!("postgres:{}", standalone.workload_id),
            )
            .tenant(tenant)
            .before(json!({ "reason": "the branch could not be recorded" }));
            let _ = state
                .databases
                .delete_postgres_instance(tenant, standalone.id, undo)
                .await;
            return Err(error.into());
        }
    };
    state.runner_hub.notify();
    Ok((StatusCode::CREATED, Json(view(&state, branch).await?)))
}

/// Removes a manual branch of a PostgreSQL instance with its standalone database (its runner
/// stops it; backups stay for their seven days, as for every removed standalone database). A
/// branch an environment binds cannot be removed (`409 in_use`).
#[utoipa::path(delete, path = "/api/v1/tenants/{tenant}/postgres/{instance}/branches/{name}",
    tag = "databases",
    params(("tenant" = Uuid, Path), ("instance" = String, Path), ("name" = String, Path)),
    responses((status = 204), (status = 404, body = super::ErrorBody),
        (status = 409, description = "in_use")))]
pub async fn postgres_delete(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id, name)): Path<(Uuid, String, String)>,
) -> ApiResult<StatusCode> {
    let (org, scope, instance) = postgres_base(&state, &authed, tenant, &id).await?;
    authed.require(Permission::ConfigWrite, scope)?;
    let (application, ..) = instance.application().ok_or_else(ApiError::not_found)?;
    let branch = find(&state, application, &id, &name).await?;
    if let Some(standalone) = manual::postgres_instance(&state, &branch).await? {
        let bound = state.databases.instance_bindings(standalone.id).await?;
        if let Some(first) = bound.first() {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                "in_use",
                format!(
                    "{} ({}) binds this branch as {}; remove the binding from its manifest first",
                    first.application_name, first.environment, first.resource
                ),
            ));
        }
        let entry = audit(
            &authed,
            org,
            tenant,
            "postgres.delete",
            format!("postgres:{}", standalone.workload_id),
        )
        .before(json!({ "name": standalone.name, "branch_of": id }));
        state
            .databases
            .delete_postgres_instance(tenant, standalone.id, entry)
            .await?;
    }
    let entry = audit(
        &authed,
        org,
        tenant,
        "application.database.unbranch",
        format!("application:{application}"),
    )
    .after(json!({ "environment": branch.environment, "resource": branch.resource }));
    state.store.record_audit(entry).await?;
    state
        .databases
        .delete_branches(application, &branch.environment)
        .await?;
    state.runner_hub.notify();
    Ok(StatusCode::NO_CONTENT)
}
