//! Durable Object storage of hosted environments (ADR-0091), its backups (ADR-0092) and its
//! object hosts (ADR-0121). The restore is [`super::hosting::restore_objects`]: it rolls the
//! environment out again.

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::routing::get;
use axum::{Json, Router};
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

use super::config::{audit, tenant_scope};
use super::{ApiError, ApiResult, AppStateRef, Authed};
use crate::domain::Permission;

pub(super) fn routes() -> Router<AppStateRef> {
    let base = "/tenants/{tenant}/applications/{id}/environments/{environment}/objects";
    Router::new()
        .route(base, get(storage))
        .route(&format!("{base}/hosts"), get(hosts))
        .route(
            &format!("{base}/backups"),
            get(backups).post(request_backup),
        )
        .route(
            &format!("{base}/restore"),
            axum::routing::post(super::hosting::restore_objects),
        )
}

/// The runner that holds an environment's Durable Objects.
#[derive(Debug, Serialize, ToSchema)]
pub struct ObjectRunnerView {
    pub id: Uuid,
    /// The node's name; `null` when the node was removed.
    pub name: Option<String>,
    /// An approved runner: deployments go there. Otherwise the environment can only be restored
    /// onto another runner.
    pub available: bool,
}

/// The environment's last restore (ADR-0092): carried by every later deployment while it is
/// pending, applied once; an applied or failed one stays here until the next request.
#[derive(Debug, Serialize, ToSchema)]
pub struct ObjectRestoreView {
    pub id: Uuid,
    /// The backup's id.
    pub backup: String,
    pub requested_at: String,
    pub state: ObjectRestoreStateView,
    /// Why the runner could not put the backup in place (`failed`).
    pub error: Option<String>,
    /// When the runner reported it applied or failed; `null` while pending.
    pub finished_at: Option<String>,
}

/// Where a restore of Durable Objects stands: `pending` until the runner reports it, `applied`
/// once the backup is in place, `failed` when it could not be (the current data is untouched and
/// the deployment that carried it failed).
#[derive(Debug, Clone, Copy, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = ObjectRestoreState)]
pub enum ObjectRestoreStateView {
    Pending,
    Applied,
    Failed,
}

impl From<crate::store::ObjectRestoreState> for ObjectRestoreStateView {
    fn from(state: crate::store::ObjectRestoreState) -> Self {
        match state {
            crate::store::ObjectRestoreState::Pending => Self::Pending,
            crate::store::ObjectRestoreState::Applied => Self::Applied,
            crate::store::ObjectRestoreState::Failed => Self::Failed,
        }
    }
}

/// An environment's Durable Object storage and the state of its backups.
#[derive(Debug, Serialize, ToSchema)]
pub struct ObjectBackupStatusView {
    pub runner: ObjectRunnerView,
    /// Minutes between scheduled backups; `0`: on request only.
    pub backup_minutes: u32,
    /// The runner's last answer to a due backup (written, unchanged, or failed).
    pub last_check_at: Option<String>,
    /// The last backup's error, if it failed.
    pub last_error: Option<String>,
    /// A requested backup the runner has not answered yet.
    pub backup_requested_at: Option<String>,
    /// The last restore requested, with its outcome.
    pub restore: Option<ObjectRestoreView>,
    pub created_at: String,
}

/// A backup of an environment's Durable Objects.
#[derive(Debug, Serialize, ToSchema)]
pub struct ObjectBackupView {
    /// Unix milliseconds of the backup; what a restore names.
    pub id: String,
    pub taken_at: String,
    /// The runner that wrote it.
    pub runner: Uuid,
    /// Database files in it: the objects and each namespace's alarms.
    pub files: u64,
    pub bytes: u64,
    /// What was uploaded for it; files of objects unchanged since an earlier backup are shared.
    pub uploaded_bytes: u64,
    /// The request it answered; `null` for a scheduled backup.
    pub request: Option<Uuid>,
}

/// Backups, newest first, a page at a time.
#[derive(Debug, Serialize, ToSchema)]
pub struct ObjectBackupList {
    pub backups: Vec<ObjectBackupView>,
    /// The next page's cursor; `null` on the last page.
    pub cursor: Option<String>,
}

/// A recorded backup request.
#[derive(Debug, Serialize, ToSchema)]
pub struct ObjectBackupRequested {
    pub id: Uuid,
    pub requested_at: String,
}

/// A page at a time.
#[derive(Debug, Deserialize, IntoParams, Default)]
#[serde(default)]
#[into_params(parameter_in = Query)]
pub struct ObjectBackupQuery {
    /// 1–100, default 50.
    pub limit: Option<u32>,
    /// The `cursor` of the previous page.
    pub cursor: Option<String>,
}

/// The time of a backup id (unix milliseconds).
pub(super) fn backup_time(id: i64) -> String {
    time::OffsetDateTime::from_unix_timestamp_nanos(i128::from(id) * 1_000_000)
        .map_or_else(|_| String::new(), crate::clock::format)
}

/// The object storage of an environment of the tenant's application; 404 without one.
async fn found(
    state: &AppStateRef,
    (tenant, id, environment): (Uuid, Uuid, &str),
) -> ApiResult<crate::store::ObjectStorage> {
    state
        .applications
        .application(tenant, id)
        .await?
        .ok_or_else(ApiError::not_found)?;
    state
        .runners
        .object_storage_info(id, environment)
        .await?
        .ok_or_else(ApiError::not_found)
}

/// Where an environment's Durable Objects are and how their backups stand (ADR-0092); 404 when
/// the environment never had Durable Objects.
#[utoipa::path(get,
    path = "/api/v1/tenants/{tenant}/applications/{id}/environments/{environment}/objects",
    tag = "applications",
    params(("tenant" = Uuid, Path), ("id" = Uuid, Path), ("environment" = String, Path)),
    responses((status = 200, body = ObjectBackupStatusView)))]
pub async fn storage(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id, environment)): Path<(Uuid, Uuid, String)>,
) -> ApiResult<Json<ObjectBackupStatusView>> {
    tenant_scope(&state, &authed, tenant).await?;
    let storage = found(&state, (tenant, id, &environment)).await?;
    let node = state.config.node(storage.node).await?;
    let format = crate::clock::format;
    Ok(Json(ObjectBackupStatusView {
        runner: ObjectRunnerView {
            id: storage.node,
            available: node
                .as_ref()
                .is_some_and(|n| n.role == opngw_core::NodeRole::Runner && n.approved),
            name: node.map(|n| n.name),
        },
        backup_minutes: state
            .hosting_config
            .as_ref()
            .and_then(crate::config::HostingConfig::objects_backup_interval)
            .map_or(0, |i| u32::try_from(i.whole_minutes()).unwrap_or(0)),
        last_check_at: storage.backup_checked_at.map(format),
        last_error: storage.backup_error,
        backup_requested_at: storage.backup_request.map(|(_, at)| format(at)),
        restore: storage.restore.map(|r| ObjectRestoreView {
            id: r.id,
            backup: r.backup.to_string(),
            requested_at: format(r.requested_at),
            state: r.state.into(),
            error: r.error,
            finished_at: r.finished_at.map(format),
        }),
        created_at: format(storage.created_at),
    }))
}

/// Where the objects of a namespace live (ADR-0121 §1).
#[derive(Debug, Clone, Copy, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ObjectRuntimeView {
    /// workerd's object host (classes of `kind: isolate` components).
    Isolate,
    /// The class host of a container component.
    Container,
}

/// How an object host is doing.
#[derive(Debug, Clone, Copy, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ObjectHostStateView {
    Starting,
    Running,
    /// The environment sleeps; the host is kept warm or for an alarm.
    Asleep,
    Stopped,
    /// See `message`.
    Failed,
}

/// One object host of an environment, as its runner last reported it (ADR-0121 §16).
#[derive(Debug, Serialize, ToSchema)]
pub struct ObjectHostView {
    pub runtime: ObjectRuntimeView,
    /// The component of a class host; `null` for workerd's object host (every isolate class of
    /// the environment).
    pub component: Option<String>,
    /// `javascript` (workerd), or what a class host's SDK reported: `typescript`, `go`,
    /// `python`, `rust`; `null` while unknown.
    pub language: Option<String>,
    pub sdk_version: Option<String>,
    /// The classes it serves (a class host: the classes its SDK registered).
    pub classes: Vec<String>,
    pub state: ObjectHostStateView,
    /// Why it failed.
    pub message: Option<String>,
    pub runner: ObjectRunnerView,
    pub updated_at: String,
}

/// The object hosts of an environment.
#[derive(Debug, Serialize, ToSchema)]
pub struct ObjectHostList {
    pub hosts: Vec<ObjectHostView>,
}

/// The object hosts of an environment (ADR-0121 §16): workerd's for its isolate classes and a
/// class host per container component with classes; empty before the runner reported one.
#[utoipa::path(get,
    path = "/api/v1/tenants/{tenant}/applications/{id}/environments/{environment}/objects/hosts",
    tag = "applications",
    params(("tenant" = Uuid, Path), ("id" = Uuid, Path), ("environment" = String, Path)),
    responses((status = 200, body = ObjectHostList)))]
pub async fn hosts(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id, environment)): Path<(Uuid, Uuid, String)>,
) -> ApiResult<Json<ObjectHostList>> {
    tenant_scope(&state, &authed, tenant).await?;
    state
        .applications
        .application(tenant, id)
        .await?
        .ok_or_else(ApiError::not_found)?;
    let mut hosts = Vec::new();
    for host in state.runners.object_hosts(id, &environment).await? {
        let node = state.config.node(host.node).await?;
        hosts.push(ObjectHostView {
            runtime: if host.runtime == "isolate" {
                ObjectRuntimeView::Isolate
            } else {
                ObjectRuntimeView::Container
            },
            component: host.component,
            language: host.language,
            sdk_version: host.sdk_version,
            classes: host.classes,
            state: match host.state.as_str() {
                "starting" => ObjectHostStateView::Starting,
                "running" => ObjectHostStateView::Running,
                "asleep" => ObjectHostStateView::Asleep,
                "failed" => ObjectHostStateView::Failed,
                _ => ObjectHostStateView::Stopped,
            },
            message: host.message,
            runner: ObjectRunnerView {
                id: host.node,
                available: node
                    .as_ref()
                    .is_some_and(|n| n.role == opngw_core::NodeRole::Runner && n.approved),
                name: node.map(|n| n.name),
            },
            updated_at: crate::clock::format(host.updated_at),
        });
    }
    Ok(Json(ObjectHostList { hosts }))
}

/// Backups of an environment's Durable Objects, newest first (kept seven days, the two newest
/// always).
#[utoipa::path(get,
    path = "/api/v1/tenants/{tenant}/applications/{id}/environments/{environment}/objects/backups",
    tag = "applications",
    params(("tenant" = Uuid, Path), ("id" = Uuid, Path), ("environment" = String, Path),
        ObjectBackupQuery),
    responses((status = 200, body = ObjectBackupList)))]
pub async fn backups(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id, environment)): Path<(Uuid, Uuid, String)>,
    Query(query): Query<ObjectBackupQuery>,
) -> ApiResult<Json<ObjectBackupList>> {
    tenant_scope(&state, &authed, tenant).await?;
    found(&state, (tenant, id, &environment)).await?;
    let limit = query.limit.unwrap_or(50);
    if !(1..=100).contains(&limit) {
        return Err(ApiError::bad_request("limit is 1 to 100"));
    }
    let before = match query.cursor.as_deref().filter(|c| !c.is_empty()) {
        None => None,
        Some(cursor) => Some(
            base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(cursor)
                .ok()
                .and_then(|b| String::from_utf8(b).ok())
                .and_then(|t| t.parse::<i64>().ok())
                .ok_or_else(|| ApiError::bad_request("not a cursor of this list"))?,
        ),
    };
    let mut found = state
        .runners
        .object_backups((id, &environment), before, i64::from(limit) + 1)
        .await?;
    let next = (found.len() > limit as usize).then(|| {
        found.truncate(limit as usize);
        found
            .last()
            .map(|b| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b.id.to_string()))
    });
    Ok(Json(ObjectBackupList {
        backups: found
            .into_iter()
            .map(|b| ObjectBackupView {
                id: b.id.to_string(),
                taken_at: backup_time(b.id),
                runner: b.node,
                files: b.files,
                bytes: b.bytes,
                uploaded_bytes: b.uploaded_bytes,
                request: b.request,
            })
            .collect(),
        cursor: next.flatten(),
    }))
}

/// Backs up an environment's Durable Objects now (ADR-0092): the runner takes the request
/// within 15 seconds and writes a backup that lists its id in `request` (files of objects
/// unchanged since an earlier backup are shared, not uploaded again).
#[utoipa::path(post,
    path = "/api/v1/tenants/{tenant}/applications/{id}/environments/{environment}/objects/backups",
    tag = "applications",
    params(("tenant" = Uuid, Path), ("id" = Uuid, Path), ("environment" = String, Path)),
    responses((status = 202, body = ObjectBackupRequested)))]
pub async fn request_backup(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id, environment)): Path<(Uuid, Uuid, String)>,
) -> ApiResult<(StatusCode, Json<ObjectBackupRequested>)> {
    let (org, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigDeploy, scope)?;
    found(&state, (tenant, id, &environment)).await?;
    let request = Uuid::new_v4();
    let now = crate::clock::now();
    let entry = audit(
        &authed,
        org,
        tenant,
        "application.objects.backup",
        format!("application:{id}"),
    )
    .after(serde_json::json!({ "environment": environment, "request": request }));
    state
        .runners
        .request_object_backup((id, &environment), (request, now), entry)
        .await?;
    Ok((
        StatusCode::ACCEPTED,
        Json(ObjectBackupRequested {
            id: request,
            requested_at: crate::clock::format(now),
        }),
    ))
}
