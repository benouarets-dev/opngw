//! Real-time metrics of a tenant (ADR-0041): one snapshot, or a WebSocket that sends a snapshot
//! every two seconds.

use std::time::Duration;

use axum::Json;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Path, Query, State};
use axum::response::Response;
use serde::Deserialize;
use uuid::Uuid;

use super::config::tenant_scope;
use super::{ApiError, ApiResult, AppState, AppStateRef, Authed};
use crate::domain::Permission;
use crate::live::LiveSnapshot;

/// How often the WebSocket sends a snapshot.
const PUSH: Duration = Duration::from_secs(2);
/// A WebSocket is closed after this time; clients reconnect (and are authorized again).
const MAX_CONNECTION: Duration = Duration::from_secs(3600);

/// Window of the metrics.
#[derive(Debug, Deserialize, utoipa::IntoParams)]
pub struct LiveQuery {
    /// Seconds up to now, 10–300 (default 60).
    pub window: Option<i64>,
}

async fn authorize(state: &AppState, authed: &Authed, tenant: Uuid) -> ApiResult<()> {
    let (_, scope) = tenant_scope(state, authed, tenant).await?;
    if authed.actor.can(Permission::ConfigRead, scope)
        || authed.actor.can(Permission::AuditRead, scope)
    {
        Ok(())
    } else {
        Err(ApiError::forbidden())
    }
}

/// The snapshot with node names instead of ids.
async fn snapshot(state: &AppState, tenant: Uuid, window: i64) -> LiveSnapshot {
    let now = crate::clock::now().unix_timestamp();
    let mut snapshot = state.hub.live().snapshot(tenant, now, window);
    if let Ok(nodes) = state.config.nodes().await {
        for group in &mut snapshot.nodes {
            if let Some(node) = nodes.iter().find(|n| n.id.to_string() == group.key) {
                group.key.clone_from(&node.name);
            }
        }
    }
    snapshot
}

/// Requests per second, error rates and latency of the tenant, overall, per route and per node.
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/live", tag = "logs",
    params(("tenant" = Uuid, Path), LiveQuery), responses((status = 200, body = LiveSnapshot)))]
pub async fn live(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
    Query(query): Query<LiveQuery>,
) -> ApiResult<Json<LiveSnapshot>> {
    authorize(&state, &authed, tenant).await?;
    Ok(Json(
        snapshot(&state, tenant, query.window.unwrap_or(60)).await,
    ))
}

/// The same as a WebSocket: a JSON snapshot every two seconds (closed after an hour).
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/live/ws", tag = "logs",
    params(("tenant" = Uuid, Path), LiveQuery), responses((status = 101)))]
pub async fn live_ws(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
    Query(query): Query<LiveQuery>,
    upgrade: WebSocketUpgrade,
) -> ApiResult<Response> {
    authorize(&state, &authed, tenant).await?;
    let window = query.window.unwrap_or(60);
    Ok(upgrade.on_upgrade(move |socket| push(state, tenant, window, socket)))
}

async fn push(state: AppStateRef, tenant: Uuid, window: i64, mut socket: WebSocket) {
    let deadline = tokio::time::Instant::now() + MAX_CONNECTION;
    let mut tick = tokio::time::interval(PUSH);
    while tokio::time::Instant::now() < deadline {
        tokio::select! {
            _ = tick.tick() => {}
            message = socket.recv() => match message {
                Some(Ok(Message::Close(_)) | Err(_)) | None => return,
                Some(Ok(_)) => continue,
            },
        }
        let Ok(text) = serde_json::to_string(&snapshot(&state, tenant, window).await) else {
            return;
        };
        if socket.send(Message::Text(text.into())).await.is_err() {
            return;
        }
    }
    let _ = socket.send(Message::Close(None)).await;
}
