//! Minor upgrades of managed PostgreSQL instances (ADR-0106): which image runs, which one is
//! configured for the major version, and planned upgrades with a backup first and a rollback
//! when the new image does not come up.

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::routing::{delete, get};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use super::config::tenant_scope;
use super::{ApiError, ApiResult, AppStateRef, Authed};
use crate::domain::Permission;
use crate::postgres::Instance;
use crate::store::PostgresUpgrade;

/// Furthest an upgrade can be planned ahead.
const MAX_AHEAD_DAYS: i64 = 30;

pub(super) fn routes() -> Router<AppStateRef> {
    Router::new()
        .route(
            "/tenants/{tenant}/postgres/{instance}/upgrades",
            get(upgrades).post(schedule),
        )
        .route(
            "/tenants/{tenant}/postgres/{instance}/upgrades/{upgrade}",
            delete(cancel),
        )
}

/// An upgrade of an instance.
#[derive(Debug, Serialize, ToSchema)]
pub struct PostgresUpgradeView {
    pub id: Uuid,
    pub from_image: String,
    pub to_image: String,
    /// `scheduled`, `backing_up`, `switching`, `succeeded`, `rolled_back`, `failed` or
    /// `cancelled`.
    pub status: String,
    pub scheduled_at: String,
    /// The export taken before the switch (download it like any export).
    pub backup_job: Option<Uuid>,
    pub switched_at: Option<String>,
    pub finished_at: Option<String>,
    pub message: Option<String>,
    pub created_at: String,
}

/// The images of an instance and its upgrades.
#[derive(Debug, Serialize, ToSchema)]
pub struct PostgresUpgradesView {
    /// Major version.
    pub version: String,
    /// The image it runs; none before its first deployment.
    pub current_image: Option<String>,
    /// The image `[hosting] postgres_images` names for the version.
    pub configured_image: Option<String>,
    /// Whether an upgrade to the configured image is possible.
    pub upgrade_available: bool,
    /// Newest first (up to 20).
    pub upgrades: Vec<PostgresUpgradeView>,
}

/// A planned upgrade to the configured image.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct PostgresUpgradeInput {
    /// The resource or database name, typed by the person: the database restarts.
    pub confirm: String,
    /// When to start (RFC 3339, within 30 days); default now.
    #[serde(default)]
    pub at: Option<String>,
}

fn view(u: PostgresUpgrade) -> PostgresUpgradeView {
    PostgresUpgradeView {
        id: u.id,
        from_image: u.from_image,
        to_image: u.to_image,
        status: u.status,
        scheduled_at: crate::clock::format(u.scheduled_at),
        backup_job: u.backup_job,
        switched_at: u.switched_at.map(crate::clock::format),
        finished_at: u.finished_at.map(crate::clock::format),
        message: u.message,
        created_at: crate::clock::format(u.created_at),
    }
}

async fn instance(state: &AppStateRef, tenant: Uuid, id: &str) -> ApiResult<Instance> {
    crate::postgres::tenant_instances(state, tenant)
        .await?
        .into_iter()
        .find(|i| i.workload_id == id)
        .ok_or_else(ApiError::not_found)
}

/// The images of an instance and its upgrades.
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/postgres/{instance}/upgrades",
    tag = "databases", params(("tenant" = Uuid, Path), ("instance" = String, Path)),
    responses((status = 200, body = PostgresUpgradesView)))]
pub async fn upgrades(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id)): Path<(Uuid, String)>,
) -> ApiResult<Json<PostgresUpgradesView>> {
    tenant_scope(&state, &authed, tenant).await?;
    let found = instance(&state, tenant, &id).await?;
    let current_image = crate::postgres_upgrade::current_image(&state, &found).await?;
    let configured_image = crate::postgres_upgrade::configured_image(&state, &found);
    let list = state
        .databases
        .postgres_upgrades(tenant, &found.workload_id, 20)
        .await?;
    Ok(Json(PostgresUpgradesView {
        version: found.version,
        upgrade_available: current_image.is_some()
            && configured_image.is_some()
            && current_image != configured_image,
        current_image,
        configured_image,
        upgrades: list.into_iter().map(view).collect(),
    }))
}

/// Plans an upgrade to the configured image of the instance's major version: an export first,
/// then the new image on the same volume; if it does not come up, the old image runs again.
#[utoipa::path(post, path = "/api/v1/tenants/{tenant}/postgres/{instance}/upgrades",
    tag = "databases", request_body = PostgresUpgradeInput,
    params(("tenant" = Uuid, Path), ("instance" = String, Path)),
    responses((status = 201, body = PostgresUpgradeView),
        (status = 409, description = "already current, or another upgrade is planned")))]
pub async fn schedule(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id)): Path<(Uuid, String)>,
    Json(input): Json<PostgresUpgradeInput>,
) -> ApiResult<(StatusCode, Json<PostgresUpgradeView>)> {
    let (org, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigDeploy, scope)?;
    let found = instance(&state, tenant, &id).await?;
    if input.confirm.trim() != found.resource {
        return Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "confirmation_required",
            "confirm with the resource name: the database restarts",
        ));
    }
    let now = crate::clock::now();
    let scheduled_at = match input.at.as_deref().map(str::trim).filter(|a| !a.is_empty()) {
        Some(at) => {
            let at =
                time::OffsetDateTime::parse(at, &time::format_description::well_known::Rfc3339)
                    .map_err(|_| ApiError::bad_request("at is an RFC 3339 time"))?;
            if at > now + time::Duration::days(MAX_AHEAD_DAYS) {
                return Err(ApiError::bad_request(
                    "an upgrade can be planned up to 30 days ahead",
                ));
            }
            at.max(now)
        }
        None => now,
    };
    let current = crate::postgres_upgrade::current_image(&state, &found)
        .await?
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::CONFLICT,
                "not_deployed",
                "the database has not run yet",
            )
        })?;
    let configured =
        crate::postgres_upgrade::configured_image(&state, &found).ok_or_else(|| {
            ApiError::new(
                StatusCode::CONFLICT,
                "not_configured",
                format!(
                    "PostgreSQL {} is not configured ([hosting] postgres_images)",
                    found.version
                ),
            )
        })?;
    if current == configured {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "current",
            "the database runs the configured image already",
        ));
    }
    let upgrade = PostgresUpgrade {
        id: Uuid::new_v4(),
        tenant_id: tenant,
        workload_id: found.workload_id.clone(),
        application: found
            .application()
            .map(|(id, _, environment)| (id, environment.to_owned())),
        resource: found.resource.clone(),
        from_image: current,
        to_image: configured,
        status: "scheduled".to_owned(),
        scheduled_at,
        backup_job: None,
        old_fingerprint: None,
        deployment_id: None,
        switched_at: None,
        finished_at: None,
        message: None,
        requested_by: Some(authed.actor.user.id),
        created_at: now,
    };
    let entry =
        crate::postgres_upgrade::audit(&upgrade, Some(authed.actor.user.id), "schedule").org(org);
    state
        .databases
        .create_postgres_upgrade(&upgrade, entry)
        .await
        .map_err(|e| match e {
            crate::store::StoreError::Conflict => ApiError::new(
                StatusCode::CONFLICT,
                "busy",
                "another upgrade of this database is planned or running",
            ),
            e => e.into(),
        })?;
    state.runner_hub.notify();
    Ok((StatusCode::CREATED, Json(view(upgrade))))
}

/// Cancels a planned upgrade that has not started.
#[utoipa::path(delete, path = "/api/v1/tenants/{tenant}/postgres/{instance}/upgrades/{upgrade}",
    tag = "databases",
    params(("tenant" = Uuid, Path), ("instance" = String, Path), ("upgrade" = Uuid, Path)),
    responses((status = 204), (status = 409, description = "it started already")))]
pub async fn cancel(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id, upgrade)): Path<(Uuid, String, Uuid)>,
) -> ApiResult<StatusCode> {
    let (org, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigDeploy, scope)?;
    let found = instance(&state, tenant, &id).await?;
    let mut planned = state
        .databases
        .postgres_upgrades(tenant, &found.workload_id, 20)
        .await?
        .into_iter()
        .find(|u| u.id == upgrade)
        .ok_or_else(ApiError::not_found)?;
    if planned.status != "scheduled" {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "started",
            "only an upgrade that has not started can be cancelled",
        ));
    }
    "cancelled".clone_into(&mut planned.status);
    planned.finished_at = Some(crate::clock::now());
    planned.message = Some("cancelled".to_owned());
    let entry =
        crate::postgres_upgrade::audit(&planned, Some(authed.actor.user.id), "cancel").org(org);
    if !state
        .databases
        .advance_postgres_upgrade(&planned, "scheduled", Some(entry))
        .await?
    {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "started",
            "only an upgrade that has not started can be cancelled",
        ));
    }
    Ok(StatusCode::NO_CONTENT)
}
