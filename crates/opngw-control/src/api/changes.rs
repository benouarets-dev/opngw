//! Database change streams of an application environment (ADR-0128 §7): their state and the
//! events still in the source. The pump in the hosting loop reads the streams
//! ([`crate::changes`]); this API only looks.

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::routing::get;
use axum::{Json, Router};
use opngw_core::manifest::Manifest;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

use super::config::tenant_scope;
use super::{ApiError, ApiResult, AppStateRef, Authed};
use crate::changes::ReadError;
use crate::domain::Permission;

pub(super) fn routes() -> Router<AppStateRef> {
    let base = "/tenants/{tenant}/applications/{id}/environments/{environment}";
    Router::new()
        .route(&format!("{base}/changes"), get(streams))
        .route(&format!("{base}/changes/{{resource}}/events"), get(events))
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
pub struct EventQuery {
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
    let streams = crate::changes::streams_of(&manifest)
        .into_iter()
        .map(|(resource, spec, engine)| {
            let s = stored.iter().find(|s| s.resource == resource);
            ChangeStreamView {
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
                resource,
            }
        })
        .collect();
    Ok(Json(ChangeStreamList { streams }))
}

/// Events still in a stream's source, oldest first, a page at a time; reading consumes nothing.
#[utoipa::path(get,
    path = "/api/v1/tenants/{tenant}/applications/{id}/environments/{environment}/changes/{resource}/events",
    tag = "applications",
    params(("tenant" = Uuid, Path), ("id" = Uuid, Path), ("environment" = String, Path),
        ("resource" = String, Path), EventQuery),
    responses((status = 200, body = ChangeEventList)))]
pub async fn events(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id, env, resource)): Path<(Uuid, Uuid, String, String)>,
    Query(query): Query<EventQuery>,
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
