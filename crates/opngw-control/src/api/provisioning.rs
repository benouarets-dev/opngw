//! Platform-only provisioning jobs (ADR-0119 §3): gateways, edges and runners per click.

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use opngw_core::NodeRole;
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

use super::{ApiError, ApiResult, AppStateRef, Authed};
use crate::audit::AuditEntry;
use crate::domain::{Permission, Scope};
use crate::store::{JobState, ProvisioningJob};

/// Most nodes per request.
const MAX_COUNT: u32 = 20;

/// Nodes to create.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ProvisioningInput {
    pub provider_id: Uuid,
    /// `gateway`, `edge` or `runner`.
    #[schema(value_type = String)]
    pub role: NodeRole,
    /// Region of the nodes (`a-z`, `0-9`, `-`).
    #[serde(default)]
    pub region: Option<String>,
    /// Provider location (Docker: `local`).
    pub location: String,
    /// Server type or size preset.
    pub size: String,
    /// 1–20 (default 1).
    #[serde(default)]
    pub count: Option<u32>,
}

/// Paging of the job list.
#[derive(Debug, Deserialize, IntoParams)]
pub struct JobPageQuery {
    /// Entries to skip.
    pub offset: Option<u64>,
    /// 1–100 (default 25).
    pub limit: Option<u64>,
}

/// A page of provisioning jobs, newest first.
#[derive(Debug, Serialize, ToSchema)]
pub struct JobPage {
    pub jobs: Vec<ProvisioningJob>,
    pub total: u64,
}

/// Checks a provider-side name (location, size): 1–63 characters `a-z`, `0-9`, `-`, `_`, `.`.
pub(super) fn provider_value(value: &str, what: &str) -> ApiResult<String> {
    let value = value.trim();
    if value.is_empty()
        || value.len() > 63
        || !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
    {
        return Err(ApiError::bad_request(format!(
            "{what} must be 1–63 characters a-z, 0-9, '-', '_' and '.'"
        )));
    }
    Ok(value.to_owned())
}

/// New `requested` jobs; checked like a request.
pub(crate) fn new_jobs(
    provider_id: Uuid,
    pool_id: Option<Uuid>,
    role: NodeRole,
    region: Option<&str>,
    location: &str,
    size: &str,
    count: u32,
) -> Vec<ProvisioningJob> {
    let now = crate::clock::now();
    (0..count)
        .map(|_| {
            let id = Uuid::now_v7();
            ProvisioningJob {
                id,
                provider_id,
                pool_id,
                role,
                name: crate::provisioning::job_name(role, region, id),
                region: region.map(str::to_owned),
                location: location.to_owned(),
                size: size.to_owned(),
                state: JobState::Requested,
                setup_key_id: None,
                machine_id: None,
                node_id: None,
                error: None,
                attempts: 0,
                drain_until: None,
                created_at: now,
                updated_at: now,
            }
        })
        .collect()
}

/// Checks the role and the provider of a request.
pub(super) async fn check_target(
    state: &AppStateRef,
    provider_id: Uuid,
    role: NodeRole,
) -> ApiResult<()> {
    if !matches!(role, NodeRole::Gateway | NodeRole::Edge | NodeRole::Runner) {
        return Err(ApiError::bad_request(
            "role must be gateway, edge or runner",
        ));
    }
    let Some(provider) = state
        .infrastructure
        .infrastructure_provider(provider_id)
        .await?
    else {
        return Err(ApiError::bad_request("provider_id does not exist"));
    };
    if provider.kind == crate::providers::ProviderKind::Proxmox {
        return Err(ApiError::bad_request(
            "Proxmox VE machine provisioning is not available yet",
        ));
    }
    Ok(())
}

/// Requests nodes; the provisioning worker creates them in the background.
#[utoipa::path(post, path = "/api/v1/platform/infrastructure/provisioning-jobs", tag = "platform",
    request_body = ProvisioningInput,
    responses((status = 202, body = Vec<ProvisioningJob>), (status = 400, body = super::ErrorBody)))]
pub async fn create(
    State(state): State<AppStateRef>,
    authed: Authed,
    Json(input): Json<ProvisioningInput>,
) -> ApiResult<(StatusCode, Json<Vec<ProvisioningJob>>)> {
    authed.require(Permission::PlatformManage, Scope::Platform)?;
    let count = input.count.unwrap_or(1);
    if !(1..=MAX_COUNT).contains(&count) {
        return Err(ApiError::bad_request("count must be 1–20"));
    }
    let region = super::nodes::region(input.region.as_deref())?;
    let location = provider_value(&input.location, "location")?;
    let size = provider_value(&input.size, "size")?;
    check_target(&state, input.provider_id, input.role).await?;
    let jobs = new_jobs(
        input.provider_id,
        None,
        input.role,
        region.as_deref(),
        &location,
        &size,
        count,
    );
    let audit = AuditEntry::new(
        Some(authed.actor.user.id),
        "provisioning_job.request",
        format!("infrastructure_provider:{}", input.provider_id),
    )
    .after(serde_json::json!({
        "jobs": jobs.iter().map(|job| job.id).collect::<Vec<_>>(),
        "role": input.role.as_str(),
        "location": location,
        "size": size,
    }));
    state
        .infrastructure
        .create_provisioning_jobs(&jobs, audit)
        .await?;
    Ok((StatusCode::ACCEPTED, Json(jobs)))
}

/// Provisioning jobs, newest first.
#[utoipa::path(get, path = "/api/v1/platform/infrastructure/provisioning-jobs", tag = "platform",
    params(JobPageQuery), responses((status = 200, body = JobPage)))]
pub async fn list(
    State(state): State<AppStateRef>,
    authed: Authed,
    Query(page): Query<JobPageQuery>,
) -> ApiResult<Json<JobPage>> {
    authed.require(Permission::PlatformManage, Scope::Platform)?;
    let (jobs, total) = state
        .infrastructure
        .provisioning_jobs(
            page.offset.unwrap_or(0),
            page.limit.unwrap_or(25).clamp(1, 100),
        )
        .await?;
    Ok(Json(JobPage { jobs, total }))
}

/// One provisioning job.
#[utoipa::path(get, path = "/api/v1/platform/infrastructure/provisioning-jobs/{id}", tag = "platform",
    params(("id" = Uuid, Path)), responses((status = 200, body = ProvisioningJob)))]
pub async fn read(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<ProvisioningJob>> {
    authed.require(Permission::PlatformManage, Scope::Platform)?;
    state
        .infrastructure
        .provisioning_job(id)
        .await?
        .map(Json)
        .ok_or_else(ApiError::not_found)
}

/// Decommissions a job's node: a ready node drains first (ADR-0119 §5), any other active job
/// fails and is cleaned up.
#[utoipa::path(delete, path = "/api/v1/platform/infrastructure/provisioning-jobs/{id}", tag = "platform",
    params(("id" = Uuid, Path)), responses((status = 202, body = ProvisioningJob), (status = 409, body = super::ErrorBody)))]
pub async fn delete(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(id): Path<Uuid>,
) -> ApiResult<(StatusCode, Json<ProvisioningJob>)> {
    authed.require(Permission::PlatformManage, Scope::Platform)?;
    let Some(job) = state.infrastructure.provisioning_job(id).await? else {
        return Err(ApiError::not_found());
    };
    if job.pool_id.is_some() {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "pool_member",
            "the job belongs to a node pool; change the pool's desired count instead",
        ));
    }
    let job = crate::provisioning::decommission(&state, job, Some(authed.actor.user.id), 300)
        .await
        .map_err(|message| ApiError::new(StatusCode::CONFLICT, "conflict", message))?;
    Ok((StatusCode::ACCEPTED, Json(job)))
}
