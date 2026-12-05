//! Database change streams of an application environment (ADR-0128 §7): their state and the
//! events still in the source. The pump in the hosting loop reads the streams
//! ([`crate::changes`]); this API only looks.

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine as _;
use opngw_core::manifest::{Manifest, WebhookTarget};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

use super::config::{audit, tenant_scope};
use super::{ApiError, ApiResult, AppStateRef, Authed};
use crate::changes::ReadError;
use crate::domain::Permission;

pub(super) fn routes() -> Router<AppStateRef> {
    let base = "/tenants/{tenant}/applications/{id}/environments/{environment}";
    Router::new()
        .route(&format!("{base}/changes"), get(streams))
        .route(&format!("{base}/changes/{{resource}}/events"), get(events))
        .route(
            &format!("{base}/changes/{{resource}}/webhooks/{{webhook}}/deliveries"),
            get(deliveries),
        )
        .route(
            &format!("{base}/changes/{{resource}}/webhooks/{{webhook}}/retry"),
            post(retry),
        )
}

/// The change streams of an environment's live deployment.
#[derive(Debug, Serialize, ToSchema)]
pub struct ChangeStreamList {
    pub streams: Vec<ChangeStreamView>,
}

/// A database resource's change stream and what its last pass saw.
#[derive(Debug, Serialize, ToSchema)]
pub struct ChangeStreamView {
    pub resource: String,
    /// `sqlite` or `postgres`.
    pub engine: String,
    /// Captured tables; empty: every table.
    pub tables: Vec<String>,
    pub retention_seconds: u64,
    /// `starting`, `active`, `reset` (the source lost events, see `reset_at`) or `error`.
    pub status: String,
    pub error: Option<String>,
    pub reset_at: Option<String>,
    /// The newest cursor in the source.
    pub head: Option<String>,
    /// Events in the source.
    pub pending: u64,
    pub oldest_pending_at: Option<String>,
    pub updated_at: Option<String>,
    pub webhooks: Vec<DatabaseWebhookView>,
}

/// A database webhook and where it stands.
#[derive(Debug, Serialize, ToSchema)]
pub struct DatabaseWebhookView {
    pub name: String,
    /// The queue it writes to, or none.
    pub queue: Option<String>,
    /// The workflow it starts, or none.
    pub workflow: Option<String>,
    /// Tables; empty: every captured table.
    pub tables: Vec<String>,
    /// `insert`, `update`, `delete`, `truncate`; empty: all.
    pub events: Vec<String>,
    /// The last event it read (delivered or skipped by its filters).
    pub cursor: Option<String>,
    pub delivered: u64,
    /// Events that left the source before it could deliver them.
    pub dropped: u64,
    /// Failed attempts since the last success.
    pub attempts: u32,
    pub next_attempt_at: Option<String>,
    pub last_error: Option<String>,
    pub last_delivery_at: Option<String>,
}

/// Batches of a webhook, newest first.
#[derive(Debug, Serialize, ToSchema)]
pub struct DatabaseWebhookDeliveryList {
    pub deliveries: Vec<DatabaseWebhookDeliveryView>,
    /// Pass it as `cursor` for the next page; null on the last.
    pub cursor: Option<String>,
}

/// One batch of a webhook.
#[derive(Debug, Serialize, ToSchema)]
pub struct DatabaseWebhookDeliveryView {
    pub started_at: String,
    pub duration_ms: u64,
    pub events: u64,
    /// `delivered`, `failed` or `dropped`.
    pub status: String,
    pub first_cursor: Option<String>,
    pub last_cursor: Option<String>,
    pub error: Option<String>,
}

#[derive(Debug, Deserialize, IntoParams)]
pub struct WebhookDeliveryQuery {
    /// 1–100, default 50.
    pub limit: Option<u32>,
    /// The `cursor` of the previous page.
    pub cursor: Option<String>,
}

/// Events of a stream, oldest first.
#[derive(Debug, Serialize, ToSchema)]
pub struct ChangeEventList {
    /// Events as webhooks deliver them (ADR-0128 §2).
    #[schema(value_type = Vec<Object>)]
    pub events: Vec<Value>,
    /// Pass it as `after` for the next page; null when no more events follow.
    pub cursor: Option<String>,
}

#[derive(Debug, Deserialize, IntoParams)]
pub struct ChangeEventQuery {
    /// Events after this cursor; none: from the oldest.
    pub after: Option<String>,
    /// 1–100, default 50.
    pub limit: Option<u32>,
}

fn unavailable(message: impl Into<String>) -> ApiError {
    ApiError::new(StatusCode::BAD_GATEWAY, "unavailable", message)
}

/// The application's live manifest in `environment`, for a member with `config:read`.
async fn live_manifest(
    state: &AppStateRef,
    authed: &Authed,
    (tenant, id, environment): (Uuid, Uuid, &str),
) -> ApiResult<Manifest> {
    let (_, scope) = tenant_scope(state, authed, tenant).await?;
    authed.require(Permission::ConfigRead, scope)?;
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
    opngw_core::manifest::parse(&d.manifest)
        .map_err(|_| ApiError::bad_request("the deployed manifest is not valid for this opngw"))
}

/// The change streams of an environment's live deployment with their state.
#[utoipa::path(get,
    path = "/api/v1/tenants/{tenant}/applications/{id}/environments/{environment}/changes",
    tag = "applications",
    params(("tenant" = Uuid, Path), ("id" = Uuid, Path), ("environment" = String, Path)),
    responses((status = 200, body = ChangeStreamList)))]
pub async fn streams(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id, env)): Path<(Uuid, Uuid, String)>,
) -> ApiResult<Json<ChangeStreamList>> {
    let manifest = live_manifest(&state, &authed, (tenant, id, &env)).await?;
    let stored = state.runners.change_streams(id, &env).await?;
    let mut streams = Vec::new();
    for (resource, spec, engine) in crate::changes::streams_of(&manifest) {
        let positions = state.runners.webhook_states((id, &env, &resource)).await?;
        let webhooks = spec
            .webhooks
            .iter()
            .map(|w| {
                let p = positions.iter().find(|p| p.webhook == w.name);
                let (queue, workflow) = match &w.target {
                    WebhookTarget::Queue(q) => (Some(q.clone()), None),
                    WebhookTarget::Workflow(f) => (None, Some(f.clone())),
                };
                DatabaseWebhookView {
                    name: w.name.clone(),
                    queue,
                    workflow,
                    tables: w.tables.clone(),
                    events: w.events.clone(),
                    cursor: p.and_then(|p| p.cursor.clone()),
                    delivered: p.map_or(0, |p| p.delivered),
                    dropped: p.map_or(0, |p| p.dropped),
                    attempts: p.map_or(0, |p| p.attempts),
                    next_attempt_at: p.and_then(|p| p.next_attempt_at).map(crate::clock::format),
                    last_error: p.and_then(|p| p.last_error.clone()),
                    last_delivery_at: p.and_then(|p| p.last_delivery_at).map(crate::clock::format),
                }
            })
            .collect();
        let s = stored.iter().find(|s| s.resource == resource);
        streams.push(ChangeStreamView {
            engine: engine.as_str().to_owned(),
            tables: spec.tables.clone(),
            retention_seconds: spec.retention_seconds,
            status: s.map_or_else(|| "starting".to_owned(), |s| s.status.clone()),
            error: s.and_then(|s| s.error.clone()),
            reset_at: s.and_then(|s| s.reset_at).map(crate::clock::format),
            head: s.and_then(|s| s.head.clone()),
            pending: s.map_or(0, |s| s.pending),
            oldest_pending_at: s
                .and_then(|s| s.oldest_pending_at)
                .map(crate::clock::format),
            updated_at: s.map(|s| crate::clock::format(s.updated_at)),
            webhooks,
            resource,
        });
    }
    Ok(Json(ChangeStreamList { streams }))
}

/// Events still in a stream's source, oldest first, a page at a time; reading consumes nothing.
#[utoipa::path(get,
    path = "/api/v1/tenants/{tenant}/applications/{id}/environments/{environment}/changes/{resource}/events",
    tag = "applications",
    params(("tenant" = Uuid, Path), ("id" = Uuid, Path), ("environment" = String, Path),
        ("resource" = String, Path), ChangeEventQuery),
    responses((status = 200, body = ChangeEventList)))]
pub async fn events(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id, env, resource)): Path<(Uuid, Uuid, String, String)>,
    Query(query): Query<ChangeEventQuery>,
) -> ApiResult<Json<ChangeEventList>> {
    let limit = query.limit.unwrap_or(50);
    if !(1..=100).contains(&limit) {
        return Err(ApiError::bad_request("limit is 1 to 100"));
    }
    let manifest = live_manifest(&state, &authed, (tenant, id, &env)).await?;
    let mut events = Vec::new();
    let mut after = query.after.filter(|a| !a.is_empty());
    let limit = limit as usize;
    // Changes of tables the stream does not capture are skipped: read on until the page is
    // full or the source ends.
    let next = loop {
        let batch = crate::changes::read_events(
            &state,
            (id, &manifest),
            (&env, &resource),
            (after.as_deref(), limit),
        )
        .await
        .map_err(|e| match e {
            ReadError::NotFound => ApiError::not_found(),
            ReadError::NotRunning => ApiError::new(
                StatusCode::CONFLICT,
                "not_running",
                "the database is not running",
            ),
            ReadError::Invalid(message) => ApiError::bad_request(message),
            ReadError::Unavailable(message) => unavailable(message),
        })?;
        let read_all = batch.last.is_none() || batch.last == batch.newest;
        for event in batch.events {
            if events.len() == limit {
                break;
            }
            events.push(event);
        }
        if events.len() == limit {
            break events
                .last()
                .and_then(|e| e["cursor"].as_str().map(str::to_owned))
                .filter(|c| batch.newest.as_deref() != Some(c.as_str()));
        }
        if read_all {
            break None;
        }
        after = batch.last;
    };
    Ok(Json(ChangeEventList {
        events,
        cursor: next,
    }))
}

/// A webhook of a stream of the live manifest.
fn webhook_of(manifest: &Manifest, resource: &str, webhook: &str) -> ApiResult<()> {
    crate::changes::streams_of(manifest)
        .into_iter()
        .find(|(r, ..)| r == resource)
        .filter(|(_, spec, _)| spec.webhooks.iter().any(|w| w.name == webhook))
        .map(|_| ())
        .ok_or_else(ApiError::not_found)
}

/// Batches of a database webhook, newest first, a page at a time (the 100 newest are kept).
#[utoipa::path(get,
    path = "/api/v1/tenants/{tenant}/applications/{id}/environments/{environment}/changes/{resource}/webhooks/{webhook}/deliveries",
    tag = "applications",
    params(("tenant" = Uuid, Path), ("id" = Uuid, Path), ("environment" = String, Path),
        ("resource" = String, Path), ("webhook" = String, Path), WebhookDeliveryQuery),
    responses((status = 200, body = DatabaseWebhookDeliveryList)))]
pub async fn deliveries(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id, env, resource, webhook)): Path<(Uuid, Uuid, String, String, String)>,
    Query(query): Query<WebhookDeliveryQuery>,
) -> ApiResult<Json<DatabaseWebhookDeliveryList>> {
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
    let manifest = live_manifest(&state, &authed, (tenant, id, &env)).await?;
    webhook_of(&manifest, &resource, &webhook)?;
    let mut found = state
        .runners
        .webhook_deliveries(
            (id, &env, &resource),
            &webhook,
            (before, i64::from(limit) + 1),
        )
        .await?;
    let next = (found.len() > limit as usize).then(|| {
        found.truncate(limit as usize);
        found
            .last()
            .map(|d| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(d.id.to_string()))
    });
    Ok(Json(DatabaseWebhookDeliveryList {
        deliveries: found
            .into_iter()
            .map(|d| DatabaseWebhookDeliveryView {
                started_at: crate::clock::format(d.started_at),
                duration_ms: d.duration_ms,
                events: d.events,
                status: d.status,
                first_cursor: d.first_cursor,
                last_cursor: d.last_cursor,
                error: d.error,
            })
            .collect(),
        cursor: next.flatten(),
    }))
}

/// Lets a failing database webhook try again at the next pass instead of after its backoff.
#[utoipa::path(post,
    path = "/api/v1/tenants/{tenant}/applications/{id}/environments/{environment}/changes/{resource}/webhooks/{webhook}/retry",
    tag = "applications",
    params(("tenant" = Uuid, Path), ("id" = Uuid, Path), ("environment" = String, Path),
        ("resource" = String, Path), ("webhook" = String, Path)),
    responses((status = 204)))]
pub async fn retry(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id, env, resource, webhook)): Path<(Uuid, Uuid, String, String, String)>,
) -> ApiResult<StatusCode> {
    let (org, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigDeploy, scope)?;
    let manifest = live_manifest(&state, &authed, (tenant, id, &env)).await?;
    webhook_of(&manifest, &resource, &webhook)?;
    if !state
        .runners
        .retry_webhook((id, &env, &resource), &webhook)
        .await?
    {
        return Err(ApiError::not_found());
    }
    let entry = audit(
        &authed,
        org,
        tenant,
        "application.changes.retry",
        format!("application:{id}"),
    )
    .after(serde_json::json!({ "environment": env, "resource": resource, "webhook": webhook }));
    state.store.record_audit(entry).await?;
    Ok(StatusCode::NO_CONTENT)
}
