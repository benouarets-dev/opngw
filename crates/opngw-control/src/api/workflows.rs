//! Workflow instances and cron fires of hosted applications (ADR-0087).

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use opngw_core::manifest::ComponentKind;
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

use super::config::{audit, tenant_scope};
use super::{ApiError, ApiResult, AppStateRef, Authed};
use crate::domain::Permission;
use crate::store::{WorkflowInstance, WorkflowStep};

pub(super) fn routes() -> Router<AppStateRef> {
    let base =
        "/tenants/{tenant}/applications/{id}/environments/{environment}/workflows/{workflow}";
    Router::new()
        .route(&format!("{base}/instances"), get(instances).post(create))
        .route(&format!("{base}/instances/{{instance}}"), get(instance))
        .route(
            &format!("{base}/instances/{{instance}}/events"),
            post(event),
        )
        .route(
            &format!("{base}/instances/{{instance}}/terminate"),
            post(terminate),
        )
        .route(&format!("{base}/instances/{{instance}}/pause"), post(pause))
        .route(
            &format!("{base}/instances/{{instance}}/resume"),
            post(resume),
        )
        .route(
            &format!("{base}/instances/{{instance}}/restart"),
            post(restart),
        )
        .route(
            "/tenants/{tenant}/applications/{id}/triggers",
            get(triggers),
        )
}

/// A new instance.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct InstanceInput {
    /// The instance's id (1–100 characters of `[A-Za-z0-9_-]`, unique per workflow and
    /// environment); default: its UUID.
    #[serde(default)]
    pub id: Option<String>,
    /// Parameters the workflow gets as `event.payload` (JSON, at most 1 MiB).
    #[serde(default)]
    pub params: serde_json::Value,
}

/// An event for an instance that waits for it (`step.waitForEvent`).
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct EventInput {
    /// The event type the workflow waits for.
    #[serde(rename = "type")]
    pub kind: String,
    /// JSON the waiting step returns (at most 1 MiB).
    #[serde(default)]
    pub payload: serde_json::Value,
}

/// A step of an instance.
#[derive(Debug, Serialize, ToSchema)]
pub struct StepView {
    pub name: String,
    /// `complete`, `failed`, `sleeping` or `waiting`.
    pub status: String,
    pub output: Option<serde_json::Value>,
    pub error: Option<String>,
    pub attempts: u32,
    pub started_at: String,
    pub finished_at: Option<String>,
}

/// A workflow instance.
#[derive(Debug, Serialize, ToSchema)]
pub struct InstanceView {
    pub id: Uuid,
    /// The id code gave it (ADR-0091); its UUID otherwise.
    pub name: String,
    pub workflow: String,
    pub environment: String,
    /// `queued`, `running`, `sleeping`, `waiting`, `retrying`, `complete`, `errored` or
    /// `terminated`.
    pub status: String,
    /// The status in Cloudflare Workflows' words, as the workflow bindings report it: `queued`,
    /// `running`, `waiting`, `paused`, `waitingForPause`, `complete`, `errored` or
    /// `terminated`.
    pub state: String,
    /// Since when it is paused.
    pub paused_at: Option<String>,
    pub params: serde_json::Value,
    pub output: Option<serde_json::Value>,
    pub error: Option<String>,
    /// Failed calls of the current piece of work.
    pub attempt: u32,
    /// When the engine calls it next.
    pub next_at: Option<String>,
    /// The event type it waits for.
    pub waiting_for: Option<String>,
    pub created_at: String,
    pub updated_at: String,
    pub finished_at: Option<String>,
    /// Its steps (single reads only).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub steps: Option<Vec<StepView>>,
}

/// A page of instances.
#[derive(Debug, Serialize, ToSchema)]
pub struct InstancePage {
    pub instances: Vec<InstanceView>,
    pub total: i64,
}

/// Paging and an optional status.
#[derive(Debug, Deserialize, IntoParams)]
#[serde(default)]
#[into_params(parameter_in = Query)]
#[derive(Default)]
pub struct InstanceQuery {
    /// Only instances in this status.
    pub status: Option<String>,
    /// Entries to skip.
    pub offset: i64,
    /// At most this many (default 50, at most 200).
    pub limit: Option<i64>,
}

/// A fire of a cron trigger.
#[derive(Debug, Serialize, ToSchema)]
pub struct CronRunView {
    pub environment: String,
    pub component: String,
    pub cron: String,
    /// The minute it fired for.
    pub scheduled_at: String,
    /// `running`, `succeeded` or `failed`.
    pub status: String,
    pub started_at: String,
    pub finished_at: Option<String>,
    pub duration_ms: Option<u64>,
    /// The component's answer.
    pub http_status: Option<u16>,
    pub error: Option<String>,
    /// The workflow instance a fire of a workflow started.
    pub instance: Option<Uuid>,
}

/// A page of cron fires.
#[derive(Debug, Serialize, ToSchema)]
pub struct CronRunPage {
    pub runs: Vec<CronRunView>,
    pub total: i64,
}

/// Paging.
#[derive(Debug, Deserialize, IntoParams, Default)]
#[serde(default)]
#[into_params(parameter_in = Query)]
pub struct RunQuery {
    /// Entries to skip.
    pub offset: i64,
    /// At most this many (default 50, at most 200).
    pub limit: Option<i64>,
}

fn json(text: Option<&str>) -> Option<serde_json::Value> {
    text.and_then(|t| serde_json::from_str(t).ok())
}

fn view(i: WorkflowInstance, steps: Option<Vec<WorkflowStep>>) -> InstanceView {
    let format = crate::clock::format;
    let state = crate::workflows::public_status(&i, crate::clock::now()).to_owned();
    InstanceView {
        id: i.id,
        name: i.name.clone(),
        state,
        paused_at: i.paused_at.map(format),
        workflow: i.workflow,
        environment: i.environment,
        status: i.status.clone(),
        params: json(Some(&i.params)).unwrap_or_default(),
        output: json(i.output.as_deref()),
        error: i.error,
        attempt: i.attempt,
        next_at: i
            .next_at
            .filter(|_| !matches!(i.status.as_str(), "complete" | "errored" | "terminated"))
            .map(format),
        waiting_for: i.wait_event.filter(|_| i.status == "waiting"),
        created_at: format(i.created_at),
        updated_at: format(i.updated_at),
        finished_at: i.finished_at.map(format),
        steps: steps.map(|steps| {
            steps
                .into_iter()
                .map(|s| StepView {
                    name: s.name,
                    status: s.status,
                    output: json(s.output.as_deref()),
                    error: s.error,
                    attempts: s.attempts,
                    started_at: format(s.started_at),
                    finished_at: s.finished_at.map(format),
                })
                .collect()
        }),
    }
}

/// The application of the tenant and its live deployment in `environment`, with the workflow's
/// settings checked.
async fn live(
    state: &AppStateRef,
    (tenant, id, environment, workflow): (Uuid, Uuid, &str, &str),
) -> ApiResult<(crate::store::AppDeployment, bool)> {
    state
        .applications
        .application(tenant, id)
        .await?
        .ok_or_else(ApiError::not_found)?;
    let d = state
        .hosting
        .live_app_deployment(id, environment)
        .await?
        .ok_or_else(ApiError::not_found)?;
    let manifest = opngw_core::manifest::parse(&d.manifest)
        .map_err(|_| ApiError::bad_request("the deployed manifest is not valid for this opngw"))?;
    let component = manifest
        .components
        .iter()
        .find(|c| c.name == workflow && c.kind == ComponentKind::Workflow)
        .ok_or_else(ApiError::not_found)?;
    let api = component.workflow.as_ref().is_some_and(|w| w.api);
    Ok((d, api))
}

/// An instance of an environment's workflow by its UUID or by the id code gave it.
pub(crate) async fn instance_of(
    state: &crate::api::AppState,
    (id, environment, workflow, instance): (Uuid, &str, &str, &str),
) -> ApiResult<WorkflowInstance> {
    let by_uuid = match instance.parse::<Uuid>() {
        Ok(uuid) => state.runners.workflow_instance(uuid).await?.filter(|i| {
            i.application == id && i.environment == environment && i.workflow == workflow
        }),
        Err(_) => None,
    };
    match by_uuid {
        Some(found) => Ok(found),
        None => state
            .runners
            .workflow_instance_named((id, environment, workflow), instance)
            .await?
            .ok_or_else(ApiError::not_found),
    }
}

/// The answer to a taken or invalid id, or a failure, of [`crate::workflows::create`].
pub(crate) fn create_error(error: crate::workflows::CreateError) -> ApiError {
    match error {
        crate::workflows::CreateError::Exists => ApiError::new(
            StatusCode::CONFLICT,
            "instance_exists",
            "the workflow already has an instance with this id",
        ),
        crate::workflows::CreateError::Invalid(message) => ApiError::bad_request(message),
        crate::workflows::CreateError::Internal(message) => ApiError::internal(&message),
    }
}

/// Starts an instance of a workflow (`workflow.api: true`) in an environment's live version.
#[utoipa::path(post,
    path = "/api/v1/tenants/{tenant}/applications/{id}/environments/{environment}/workflows/{workflow}/instances",
    tag = "applications", request_body = InstanceInput,
    params(("tenant" = Uuid, Path), ("id" = Uuid, Path), ("environment" = String, Path),
        ("workflow" = String, Path)),
    responses((status = 201, body = InstanceView)))]
pub async fn create(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id, environment, workflow)): Path<(Uuid, Uuid, String, String)>,
    Json(input): Json<InstanceInput>,
) -> ApiResult<(StatusCode, Json<InstanceView>)> {
    let (org, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigDeploy, scope)?;
    let (d, api) = live(&state, (tenant, id, &environment, &workflow)).await?;
    if !api {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "api_disabled",
            "the workflow does not take instances from the API (workflow.api: false)",
        ));
    }
    let created = crate::workflows::create(
        &state,
        &d,
        (&workflow, input.id.as_deref()),
        &input.params,
        Some(authed.actor.user.id),
    )
    .await
    .map_err(create_error)?;
    let entry = audit(
        &authed,
        org,
        tenant,
        "application.workflow.create",
        format!("application:{id}"),
    )
    .after(serde_json::json!({
        "environment": environment,
        "workflow": workflow,
        "instance": created,
    }));
    state.store.record_audit(entry).await?;
    let instance = instance_of(&state, (id, &environment, &workflow, &created.to_string())).await?;
    Ok((StatusCode::CREATED, Json(view(instance, Some(Vec::new())))))
}

/// Instances of a workflow, newest first.
#[utoipa::path(get,
    path = "/api/v1/tenants/{tenant}/applications/{id}/environments/{environment}/workflows/{workflow}/instances",
    tag = "applications",
    params(("tenant" = Uuid, Path), ("id" = Uuid, Path), ("environment" = String, Path),
        ("workflow" = String, Path), InstanceQuery),
    responses((status = 200, body = InstancePage)))]
pub async fn instances(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id, environment, workflow)): Path<(Uuid, Uuid, String, String)>,
    Query(query): Query<InstanceQuery>,
) -> ApiResult<Json<InstancePage>> {
    tenant_scope(&state, &authed, tenant).await?;
    state
        .applications
        .application(tenant, id)
        .await?
        .ok_or_else(ApiError::not_found)?;
    let range = (query.offset.max(0), query.limit.unwrap_or(50).clamp(1, 200));
    let (instances, total) = state
        .runners
        .workflow_instances(
            (id, &environment, &workflow),
            query.status.as_deref().filter(|s| !s.is_empty()),
            range,
        )
        .await?;
    Ok(Json(InstancePage {
        instances: instances.into_iter().map(|i| view(i, None)).collect(),
        total,
    }))
}

/// One instance with its steps.
#[utoipa::path(get,
    path = "/api/v1/tenants/{tenant}/applications/{id}/environments/{environment}/workflows/{workflow}/instances/{instance}",
    tag = "applications",
    params(("tenant" = Uuid, Path), ("id" = Uuid, Path), ("environment" = String, Path),
        ("workflow" = String, Path), ("instance" = String, Path)),
    responses((status = 200, body = InstanceView)))]
pub async fn instance(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id, environment, workflow, instance)): Path<(Uuid, Uuid, String, String, String)>,
) -> ApiResult<Json<InstanceView>> {
    tenant_scope(&state, &authed, tenant).await?;
    state
        .applications
        .application(tenant, id)
        .await?
        .ok_or_else(ApiError::not_found)?;
    let found = instance_of(&state, (id, &environment, &workflow, &instance)).await?;
    let steps = state.runners.workflow_steps(found.id).await?;
    Ok(Json(view(found, Some(steps))))
}

/// Sends an event to an instance; a step waiting for its type continues with the payload.
#[utoipa::path(post,
    path = "/api/v1/tenants/{tenant}/applications/{id}/environments/{environment}/workflows/{workflow}/instances/{instance}/events",
    tag = "applications", request_body = EventInput,
    params(("tenant" = Uuid, Path), ("id" = Uuid, Path), ("environment" = String, Path),
        ("workflow" = String, Path), ("instance" = String, Path)),
    responses((status = 202)))]
pub async fn event(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id, environment, workflow, instance)): Path<(Uuid, Uuid, String, String, String)>,
    Json(input): Json<EventInput>,
) -> ApiResult<StatusCode> {
    let (_, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigDeploy, scope)?;
    state
        .applications
        .application(tenant, id)
        .await?
        .ok_or_else(ApiError::not_found)?;
    let found = instance_of(&state, (id, &environment, &workflow, &instance)).await?;
    if found.finished() {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "finished",
            "the instance has ended",
        ));
    }
    let kind = input.kind.trim();
    if kind.is_empty() || kind.len() > crate::workflows::MAX_STEP_NAME {
        return Err(ApiError::bad_request("type has 1–256 characters"));
    }
    let payload = input.payload.to_string();
    if payload.len() > crate::workflows::MAX_JSON {
        return Err(ApiError::bad_request("payload is larger than 1 MiB"));
    }
    state
        .runners
        .add_event(found.id, kind, &payload, crate::clock::now())
        .await?;
    state.runner_hub.kick();
    Ok(StatusCode::ACCEPTED)
}

/// Ends an instance that has not ended; a call in flight finishes but changes nothing.
#[utoipa::path(post,
    path = "/api/v1/tenants/{tenant}/applications/{id}/environments/{environment}/workflows/{workflow}/instances/{instance}/terminate",
    tag = "applications",
    params(("tenant" = Uuid, Path), ("id" = Uuid, Path), ("environment" = String, Path),
        ("workflow" = String, Path), ("instance" = String, Path)),
    responses((status = 200, body = InstanceView)))]
pub async fn terminate(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id, environment, workflow, instance)): Path<(Uuid, Uuid, String, String, String)>,
) -> ApiResult<Json<InstanceView>> {
    let (org, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigDeploy, scope)?;
    state
        .applications
        .application(tenant, id)
        .await?
        .ok_or_else(ApiError::not_found)?;
    let found = instance_of(&state, (id, &environment, &workflow, &instance)).await?;
    if state
        .runners
        .terminate_instance(found.id, crate::clock::now())
        .await?
    {
        let entry = audit(
            &authed,
            org,
            tenant,
            "application.workflow.terminate",
            format!("application:{id}"),
        )
        .after(serde_json::json!({
            "environment": environment,
            "workflow": workflow,
            "instance": found.id,
        }));
        state.store.record_audit(entry).await?;
    }
    let found = instance_of(&state, (id, &environment, &workflow, &instance)).await?;
    let steps = state.runners.workflow_steps(found.id).await?;
    Ok(Json(view(found, Some(steps))))
}

/// What a pause, resume or restart does to an instance.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Action {
    Pause,
    Resume,
    Restart,
}

impl Action {
    const fn audit(self) -> &'static str {
        match self {
            Self::Pause => "application.workflow.pause",
            Self::Resume => "application.workflow.resume",
            Self::Restart => "application.workflow.restart",
        }
    }
}

/// Pauses, resumes or restarts an instance (ADR-0091); returns whether it changed.
///
/// # Errors
///
/// `409 instance_finished` for a pause or resume of an instance that ended, `409 busy` for a
/// restart while a call holds it.
pub(crate) async fn act(
    state: &crate::api::AppState,
    found: &WorkflowInstance,
    action: Action,
) -> ApiResult<bool> {
    let now = crate::clock::now();
    if action != Action::Restart && found.finished() {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "instance_finished",
            "the instance has ended",
        ));
    }
    let changed = match action {
        Action::Pause => state.runners.pause_instance(found.id, now).await?,
        Action::Resume => state.runners.resume_instance(found.id, now).await?,
        Action::Restart => match state.runners.restart_instance(found.id, now).await? {
            crate::store::WorkflowRestart::Restarted => true,
            crate::store::WorkflowRestart::Busy => {
                return Err(ApiError::new(
                    StatusCode::CONFLICT,
                    "busy",
                    "a call of the instance is in flight; try again when it has finished",
                ));
            }
            crate::store::WorkflowRestart::NotFound => return Err(ApiError::not_found()),
        },
    };
    if changed && action != Action::Pause {
        state.runner_hub.kick();
    }
    Ok(changed)
}

async fn steer(
    state: &AppStateRef,
    authed: &Authed,
    (tenant, id, environment, workflow, instance): (Uuid, Uuid, String, String, String),
    action: Action,
) -> ApiResult<Json<InstanceView>> {
    let (org, scope) = tenant_scope(state, authed, tenant).await?;
    authed.require(Permission::ConfigDeploy, scope)?;
    state
        .applications
        .application(tenant, id)
        .await?
        .ok_or_else(ApiError::not_found)?;
    let found = instance_of(state, (id, &environment, &workflow, &instance)).await?;
    if act(state, &found, action).await? {
        let entry = audit(
            authed,
            org,
            tenant,
            action.audit(),
            format!("application:{id}"),
        )
        .after(serde_json::json!({
            "environment": environment,
            "workflow": workflow,
            "instance": found.id,
        }));
        state.store.record_audit(entry).await?;
    }
    let found = instance_of(state, (id, &environment, &workflow, &instance)).await?;
    let steps = state.runners.workflow_steps(found.id).await?;
    Ok(Json(view(found, Some(steps))))
}

/// Pauses an instance: the engine does not call it until it is resumed; a call in flight
/// finishes first (`state` is `waitingForPause` meanwhile).
#[utoipa::path(post,
    path = "/api/v1/tenants/{tenant}/applications/{id}/environments/{environment}/workflows/{workflow}/instances/{instance}/pause",
    tag = "applications",
    params(("tenant" = Uuid, Path), ("id" = Uuid, Path), ("environment" = String, Path),
        ("workflow" = String, Path), ("instance" = String, Path)),
    responses((status = 200, body = InstanceView)))]
pub async fn pause(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(path): Path<(Uuid, Uuid, String, String, String)>,
) -> ApiResult<Json<InstanceView>> {
    steer(&state, &authed, path, Action::Pause).await
}

/// Resumes a paused instance; a sleep or retry whose time has passed runs at once.
#[utoipa::path(post,
    path = "/api/v1/tenants/{tenant}/applications/{id}/environments/{environment}/workflows/{workflow}/instances/{instance}/resume",
    tag = "applications",
    params(("tenant" = Uuid, Path), ("id" = Uuid, Path), ("environment" = String, Path),
        ("workflow" = String, Path), ("instance" = String, Path)),
    responses((status = 200, body = InstanceView)))]
pub async fn resume(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(path): Path<(Uuid, Uuid, String, String, String)>,
) -> ApiResult<Json<InstanceView>> {
    steer(&state, &authed, path, Action::Resume).await
}

/// Starts an instance again from its first step with its params (also after it ended); its
/// steps and events are dropped. Refused with `409 busy` while a call holds it.
#[utoipa::path(post,
    path = "/api/v1/tenants/{tenant}/applications/{id}/environments/{environment}/workflows/{workflow}/instances/{instance}/restart",
    tag = "applications",
    params(("tenant" = Uuid, Path), ("id" = Uuid, Path), ("environment" = String, Path),
        ("workflow" = String, Path), ("instance" = String, Path)),
    responses((status = 200, body = InstanceView)))]
pub async fn restart(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(path): Path<(Uuid, Uuid, String, String, String)>,
) -> ApiResult<Json<InstanceView>> {
    steer(&state, &authed, path, Action::Restart).await
}

/// Fires of the application's cron triggers, newest first (the 100 newest per trigger are
/// kept).
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/applications/{id}/triggers",
    tag = "applications", params(("tenant" = Uuid, Path), ("id" = Uuid, Path), RunQuery),
    responses((status = 200, body = CronRunPage)))]
pub async fn triggers(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id)): Path<(Uuid, Uuid)>,
    Query(query): Query<RunQuery>,
) -> ApiResult<Json<CronRunPage>> {
    tenant_scope(&state, &authed, tenant).await?;
    state
        .applications
        .application(tenant, id)
        .await?
        .ok_or_else(ApiError::not_found)?;
    let (runs, total) = state
        .runners
        .cron_runs(
            id,
            query.offset.max(0),
            query.limit.unwrap_or(50).clamp(1, 200),
        )
        .await?;
    let format = crate::clock::format;
    Ok(Json(CronRunPage {
        runs: runs
            .into_iter()
            .map(|r| CronRunView {
                environment: r.environment,
                component: r.component,
                cron: r.cron,
                scheduled_at: format(r.scheduled_at),
                status: r.status,
                started_at: format(r.started_at),
                finished_at: r.finished_at.map(format),
                duration_ms: r.duration_ms,
                http_status: r.http_status,
                error: r.error,
                instance: r.instance,
            })
            .collect(),
        total,
    }))
}
