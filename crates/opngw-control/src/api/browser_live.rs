//! Browser sessions of an environment and Live View (ADR-0130 addendum L1–L3): the sessions the
//! runners report, closing one, and the viewer's WebSocket, which the control plane relays to a
//! tunnel the session's runner opens. A WebSocket request is always upgraded; failures are close
//! codes (4401, 4403, 4404, 4410, 1008, 1011).

use std::time::{Duration, Instant};

use axum::Json;
use axum::extract::ws::rejection::WebSocketUpgradeRejection;
use axum::extract::ws::{CloseFrame, Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use opngw_proto::runner::{BrowserCommand, LiveViewMessage};
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

use super::browser::application_of;
use super::config::{audit, tenant_scope};
use super::{ApiError, ApiResult, AppStateRef, Authed};
use crate::audit::AuditEntry;
use crate::browser::BrowserLimits;
use crate::browser_live::{Grant, TokenError, now_ms};
use crate::domain::Permission;

/// The server pings this often; a viewer silent for [`SILENT`] is closed.
const PING: Duration = Duration::from_secs(20);
const SILENT: Duration = Duration::from_secs(60);

/// A page target of a session.
#[derive(Debug, Serialize, ToSchema)]
pub struct BrowserTargetView {
    #[serde(rename = "targetId")]
    pub target_id: String,
    pub r#type: String,
    pub url: String,
    pub title: String,
}

/// An open session (Cloudflare's shape plus viewers and targets).
#[derive(Debug, Serialize, ToSchema)]
pub struct BrowserSessionView {
    #[serde(rename = "sessionId")]
    pub session_id: String,
    /// Unix milliseconds.
    #[serde(rename = "startTime")]
    pub start_time: u64,
    #[serde(rename = "connectionId", skip_serializing_if = "Option::is_none")]
    pub connection_id: Option<String>,
    #[serde(
        rename = "connectionStartTime",
        skip_serializing_if = "Option::is_none"
    )]
    pub connection_start_time: Option<u64>,
    /// Live View viewers connected now.
    pub viewers: u32,
    pub targets: Vec<BrowserTargetView>,
}

/// A closed session.
#[derive(Debug, Serialize, ToSchema)]
pub struct BrowserHistoryView {
    #[serde(rename = "sessionId")]
    pub session_id: String,
    #[serde(rename = "startTime")]
    pub start_time: u64,
    #[serde(rename = "endTime")]
    pub end_time: u64,
    /// 1 `NormalClosure`, 2 `BrowserIdle`, 3 `BrowserCrashed`, 4 `SessionEvicted`.
    #[serde(rename = "closeReason")]
    pub close_reason: u32,
    #[serde(rename = "closeReasonText")]
    pub close_reason_text: String,
}

/// The environment's browser sessions, its recent history and the tenant's limits.
#[derive(Debug, Serialize, ToSchema)]
pub struct BrowserSessionsView {
    pub sessions: Vec<BrowserSessionView>,
    pub history: Vec<BrowserHistoryView>,
    pub limits: BrowserLimits,
}

/// Which target and how (`view` or `interactive`).
#[derive(Debug, Default, Deserialize, IntoParams)]
pub struct LiveQuery {
    pub target: Option<String>,
    pub mode: Option<String>,
}

fn key(id: Uuid, environment: &str) -> String {
    format!("{id}/{environment}")
}

/// Sessions of the environment's `browser` bindings with their targets (in the order they were
/// opened), the history and the tenant's limits (readable with the configuration permission).
#[utoipa::path(get,
    path = "/api/v1/tenants/{tenant}/applications/{id}/environments/{environment}/browser/sessions",
    tag = "browser",
    params(("tenant" = Uuid, Path), ("id" = Uuid, Path), ("environment" = String, Path)),
    responses((status = 200, body = BrowserSessionsView)))]
pub async fn sessions(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id, environment)): Path<(Uuid, Uuid, String)>,
) -> ApiResult<Json<BrowserSessionsView>> {
    let (_, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigRead, scope)?;
    application_of(&state, tenant, id).await?;
    let (sessions, history) = state
        .runner_hub
        .browsers
        .environment(tenant, &key(id, &environment));
    Ok(Json(BrowserSessionsView {
        sessions: sessions
            .into_iter()
            .map(|l| {
                let s = l.session;
                BrowserSessionView {
                    connection_id: (!s.connection_id.is_empty()).then_some(s.connection_id),
                    connection_start_time: (s.connection_start_time != 0)
                        .then_some(s.connection_start_time),
                    session_id: s.session_id,
                    start_time: s.start_time,
                    viewers: s.viewers,
                    targets: s
                        .targets
                        .into_iter()
                        .map(|t| BrowserTargetView {
                            target_id: t.target_id,
                            r#type: t.r#type,
                            url: t.url,
                            title: t.title,
                        })
                        .collect(),
                }
            })
            .collect(),
        history: history
            .into_iter()
            .map(|h| BrowserHistoryView {
                session_id: h.session_id,
                start_time: h.start_time,
                end_time: h.end_time,
                close_reason: h.close_reason,
                close_reason_text: h.close_reason_text,
            })
            .collect(),
        limits: state.config.browser_limits(tenant).await?,
    }))
}

/// Closes a session (`NormalClosure`); needs the deploy permission, audited
/// `browser.session.close`.
#[utoipa::path(delete,
    path = "/api/v1/tenants/{tenant}/applications/{id}/environments/{environment}/browser/sessions/{session}",
    tag = "browser",
    params(("tenant" = Uuid, Path), ("id" = Uuid, Path), ("environment" = String, Path),
        ("session" = String, Path)),
    responses((status = 200, description = "{\"status\": \"closing\"}"), (status = 404, body = super::ErrorBody)))]
pub async fn close(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id, environment, session)): Path<(Uuid, Uuid, String, String)>,
) -> ApiResult<Json<serde_json::Value>> {
    let (org, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigDeploy, scope)?;
    application_of(&state, tenant, id).await?;
    let browsers = &state.runner_hub.browsers;
    let found = browsers
        .find(tenant, &key(id, &environment), &session)
        .ok_or_else(ApiError::not_found)?;
    browsers
        .command(
            found.node,
            BrowserCommand {
                tenant: tenant.to_string(),
                session_id: session.clone(),
                close_session: true,
                ..Default::default()
            },
        )
        .await
        .map_err(|_| {
            ApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "runner_unavailable",
                "the session's runner is not connected",
            )
        })?;
    state
        .store
        .record_audit(
            audit(
                &authed,
                org,
                tenant,
                "browser.session.close",
                format!("application:{id}/{environment}/browser/{session}"),
            )
            .after(serde_json::json!({ "session": session })),
        )
        .await?;
    Ok(Json(serde_json::json!({ "status": "closing" })))
}

/// A signed Live View URL for the console's own Live View panel (the browser never carries the
/// console's session to the API, ADR-0009): `view` needs the configuration permission,
/// `interactive` the deploy permission and is audited `browser.live_view.url`.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct LiveUrlInput {
    #[serde(default)]
    pub target: Option<String>,
    /// `view` (default) or `interactive`.
    #[serde(default)]
    pub mode: Option<String>,
    /// How long it may be used to connect, ms (default 300 000, at most 3 600 000).
    #[serde(default)]
    pub expires_in_ms: Option<u64>,
}

/// The signed URL: the console's page and the WebSocket path below `/api/v1`.
#[derive(Debug, Serialize, ToSchema)]
pub struct LiveUrlView {
    #[serde(rename = "liveViewUrl")]
    pub live_view_url: String,
    #[serde(rename = "devtoolsFrontendUrl")]
    pub devtools_frontend_url: String,
    /// `/api/v1/browser/live/<token>` on the console's or the control plane's host.
    #[serde(rename = "webSocketPath")]
    pub web_socket_path: String,
    /// Unix milliseconds until which it may be used to connect.
    #[serde(rename = "expiresAt")]
    pub expires_at: u64,
}

/// Signs a Live View URL of a session for the signed-in user.
#[utoipa::path(post,
    path = "/api/v1/tenants/{tenant}/applications/{id}/environments/{environment}/browser/sessions/{session}/live_url",
    tag = "browser", request_body = LiveUrlInput,
    params(("tenant" = Uuid, Path), ("id" = Uuid, Path), ("environment" = String, Path),
        ("session" = String, Path)),
    responses((status = 200, body = LiveUrlView), (status = 404, body = super::ErrorBody)))]
pub async fn live_url(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id, environment, session)): Path<(Uuid, Uuid, String, String)>,
    Json(input): Json<LiveUrlInput>,
) -> ApiResult<Json<LiveUrlView>> {
    let (org, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigRead, scope)?;
    let mode = input.mode.unwrap_or_else(|| "view".into());
    match mode.as_str() {
        "view" => {}
        "interactive" => authed.require(Permission::ConfigDeploy, scope)?,
        _ => return Err(ApiError::bad_request("mode is view or interactive")),
    }
    if input
        .expires_in_ms
        .is_some_and(|ms| ms == 0 || ms > crate::browser_live::MAX_URL_LIFETIME_MS)
    {
        return Err(ApiError::bad_request("expires_in_ms is 1 to 3 600 000"));
    }
    application_of(&state, tenant, id).await?;
    let environment_key = key(id, &environment);
    let browsers = &state.runner_hub.browsers;
    browsers
        .find(tenant, &environment_key, &session)
        .ok_or_else(ApiError::not_found)?;
    let target = input.target.unwrap_or_default();
    let (url, expires_at) = browsers
        .sign(
            Grant {
                tenant: tenant.to_string(),
                environment: environment_key,
                session: session.clone(),
                target: target.clone(),
                mode: mode.clone(),
                expires: 0,
                nonce: String::new(),
            },
            input.expires_in_ms.unwrap_or_default(),
        )
        .map_err(|e| ApiError::new(StatusCode::SERVICE_UNAVAILABLE, "unavailable", e))?;
    if mode == "interactive" {
        state
            .store
            .record_audit(
                audit(
                    &authed,
                    org,
                    tenant,
                    "browser.live_view.url",
                    format!("application:{id}/{environment}/browser/{session}"),
                )
                .after(serde_json::json!({ "session": session, "target": target, "mode": mode, "expires_at": expires_at })),
            )
            .await?;
    }
    let token = url.rsplit('/').next().unwrap_or_default().to_owned();
    Ok(Json(LiveUrlView {
        devtools_frontend_url: url.clone(),
        live_view_url: url,
        web_socket_path: format!("/api/v1/browser/live/{token}"),
        expires_at,
    }))
}

/// A refusal: an HTTP status for plain requests, `error` and a close code after the upgrade.
#[derive(Debug, Clone)]
struct Refusal {
    status: StatusCode,
    close: u16,
    code: &'static str,
    message: String,
}

impl Refusal {
    fn new(status: StatusCode, close: u16, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status,
            close,
            code,
            message: message.into(),
        }
    }

    fn unauthorized() -> Self {
        Self::new(
            StatusCode::UNAUTHORIZED,
            4401,
            "unauthorized",
            "sign in or use a signed URL",
        )
    }

    fn respond(self, upgrade: Option<WebSocketUpgrade>) -> Response {
        match upgrade {
            Some(upgrade) => upgrade.on_upgrade(move |mut socket| async move {
                let _ = socket
                    .send(Message::Text(
                        serde_json::json!({ "type": "error", "code": self.code, "message": self.message })
                            .to_string()
                            .into(),
                    ))
                    .await;
                let _ = socket
                    .send(Message::Close(Some(CloseFrame {
                        code: self.close,
                        reason: self.message.chars().take(100).collect::<String>().into(),
                    })))
                    .await;
            }),
            None => ApiError::new(self.status, self.code, self.message).into_response(),
        }
    }
}

/// What a viewer may do once connected.
struct Viewer {
    tenant: Uuid,
    environment: String,
    session: String,
    target: String,
    interactive: bool,
    /// The audit entry of an interactive view (its end is recorded with the duration).
    audit: Option<AuditEntry>,
}

/// Live View of a session over a WebSocket with the user's session cookie or a bearer token;
/// `view` needs the configuration permission, `interactive` the deploy permission and is
/// audited `browser.live_view.interactive`.
#[utoipa::path(get,
    path = "/api/v1/tenants/{tenant}/applications/{id}/environments/{environment}/browser/sessions/{session}/live",
    tag = "browser",
    params(("tenant" = Uuid, Path), ("id" = Uuid, Path), ("environment" = String, Path),
        ("session" = String, Path), LiveQuery),
    responses((status = 101, description = "WebSocket of ADR-0130 L3"),
        (status = 401, body = super::ErrorBody), (status = 403, body = super::ErrorBody),
        (status = 404, body = super::ErrorBody)))]
pub async fn live(
    State(state): State<AppStateRef>,
    authed: Result<Authed, ApiError>,
    Path((tenant, id, environment, session)): Path<(Uuid, Uuid, String, String)>,
    Query(query): Query<LiveQuery>,
    upgrade: Result<WebSocketUpgrade, WebSocketUpgradeRejection>,
) -> Response {
    let upgrade = upgrade.ok();
    let viewer = async {
        let authed = authed.map_err(|_| Refusal::unauthorized())?;
        let interactive = match query.mode.as_deref() {
            None | Some("view") => false,
            Some("interactive") => true,
            Some(_) => {
                return Err(Refusal::new(
                    StatusCode::BAD_REQUEST,
                    1008,
                    "invalid",
                    "mode is view or interactive",
                ));
            }
        };
        let denied = |_| {
            Refusal::new(
                StatusCode::FORBIDDEN,
                4403,
                "forbidden",
                "permission denied",
            )
        };
        let (org, scope) = tenant_scope(&state, &authed, tenant).await.map_err(|_| {
            Refusal::new(StatusCode::NOT_FOUND, 4404, "not_found", "no such session")
        })?;
        authed
            .require(Permission::ConfigRead, scope)
            .map_err(denied)?;
        if interactive {
            authed
                .require(Permission::ConfigDeploy, scope)
                .map_err(denied)?;
        }
        application_of(&state, tenant, id).await.map_err(|_| {
            Refusal::new(StatusCode::NOT_FOUND, 4404, "not_found", "no such session")
        })?;
        let subject = format!("application:{id}/{environment}/browser/{session}");
        let entry = interactive.then(|| {
            audit(
                &authed,
                org,
                tenant,
                "browser.live_view.interactive",
                subject,
            )
            .after(serde_json::json!({
                "session": session,
                "target": query.target,
                "start": now_ms(),
            }))
        });
        Ok::<_, Refusal>(Viewer {
            tenant,
            environment: key(id, &environment),
            session: session.clone(),
            target: query.target.clone().unwrap_or_default(),
            interactive,
            audit: entry,
        })
    }
    .await;
    serve(state, viewer, upgrade)
}

/// Live View by a signed URL (no sign-in; the token is the credential).
#[utoipa::path(get, path = "/api/v1/browser/live/{token}", tag = "browser",
    params(("token" = String, Path)),
    responses((status = 101, description = "WebSocket of ADR-0130 L3"),
        (status = 401, body = super::ErrorBody), (status = 410, body = super::ErrorBody)))]
pub async fn live_signed(
    State(state): State<AppStateRef>,
    Path(token): Path<String>,
    upgrade: Result<WebSocketUpgrade, WebSocketUpgradeRejection>,
) -> Response {
    let upgrade = upgrade.ok();
    let viewer = match state.runner_hub.browsers.verify(&token) {
        Ok(grant) => signed_viewer(grant),
        Err(TokenError::Expired) => Err(Refusal::new(
            StatusCode::GONE,
            4410,
            "expired",
            "the Live View URL expired",
        )),
        Err(TokenError::Invalid) => Err(Refusal::unauthorized()),
    };
    serve(state, viewer, upgrade)
}

fn signed_viewer(grant: Grant) -> Result<Viewer, Refusal> {
    let tenant: Uuid = grant.tenant.parse().map_err(|_| Refusal::unauthorized())?;
    let interactive = grant.mode == "interactive";
    let entry = interactive.then(|| {
        // The binding's environment is the actor (ADR-0130 L2).
        AuditEntry::new(
            None,
            "browser.live_view.interactive",
            format!(
                "environment:{}/browser/{}",
                grant.environment, grant.session
            ),
        )
        .tenant(tenant)
        .after(serde_json::json!({
            "session": grant.session,
            "target": grant.target,
            "start": now_ms(),
            "signed_url": true,
            "environment": grant.environment,
        }))
    });
    Ok(Viewer {
        tenant,
        environment: grant.environment,
        session: grant.session,
        target: grant.target,
        interactive,
        audit: entry,
    })
}

fn serve(
    state: AppStateRef,
    viewer: Result<Viewer, Refusal>,
    upgrade: Option<WebSocketUpgrade>,
) -> Response {
    let viewer = match viewer {
        Ok(viewer) => viewer,
        Err(refusal) => return refusal.respond(upgrade),
    };
    let Some(found) =
        state
            .runner_hub
            .browsers
            .find(viewer.tenant, &viewer.environment, &viewer.session)
    else {
        return Refusal::new(StatusCode::NOT_FOUND, 4404, "not_found", "no such session")
            .respond(upgrade);
    };
    let Some(upgrade) = upgrade else {
        return ApiError::new(
            StatusCode::BAD_REQUEST,
            "websocket_required",
            "Live View is a WebSocket",
        )
        .into_response();
    };
    upgrade.on_upgrade(move |socket| relay(state, viewer, found.node, socket))
}

async fn close_socket(socket: &mut WebSocket, code: u16, reason: &str) {
    let _ = socket
        .send(Message::Close(Some(CloseFrame {
            code,
            reason: reason.chars().take(100).collect::<String>().into(),
        })))
        .await;
}

/// Opens the runner's tunnel and relays text frames both ways until either side ends.
#[allow(clippy::too_many_lines)] // one loop over both sockets and the ping
async fn relay(state: AppStateRef, mut viewer: Viewer, node: Uuid, mut socket: WebSocket) {
    let browsers = &state.runner_hub.browsers;
    let opened = browsers
        .open(
            node,
            BrowserCommand {
                tenant: viewer.tenant.to_string(),
                session_id: viewer.session.clone(),
                target_id: viewer.target.clone(),
                mode: if viewer.interactive {
                    "interactive"
                } else {
                    "view"
                }
                .into(),
                ..Default::default()
            },
        )
        .await;
    let Ok(mut tunnel) = opened else {
        let _ = socket
            .send(Message::Text(
                serde_json::json!({ "type": "error", "code": "unavailable", "message": "the runner is not reachable" })
                    .to_string()
                    .into(),
            ))
            .await;
        close_socket(&mut socket, 1011, "the runner is not reachable").await;
        return;
    };
    let started = Instant::now();
    if let Some(entry) = viewer.audit.clone() {
        let _ = state.store.record_audit(entry).await;
    }
    let mut ping = tokio::time::interval(PING);
    let mut heard = Instant::now();
    loop {
        tokio::select! {
            message = tunnel.from_runner.recv() => match message {
                Some(m) if m.close_code != 0 => {
                    close_socket(&mut socket, u16::try_from(m.close_code).unwrap_or(1011), &m.close_reason).await;
                    break;
                }
                Some(m) => {
                    if socket.send(Message::Text(m.text.into())).await.is_err() {
                        break;
                    }
                }
                None => {
                    close_socket(&mut socket, 1011, "the tunnel was lost").await;
                    break;
                }
            },
            message = socket.recv() => {
                heard = Instant::now();
                match message {
                    Some(Ok(Message::Text(text))) => {
                        let sent = tunnel
                            .to_runner
                            .send(LiveViewMessage { text: text.to_string(), ..Default::default() })
                            .await;
                        if sent.is_err() {
                            close_socket(&mut socket, 1011, "the tunnel was lost").await;
                            break;
                        }
                    }
                    Some(Ok(Message::Binary(_))) => {
                        close_socket(&mut socket, 1008, "frames are JSON text").await;
                        break;
                    }
                    Some(Ok(Message::Close(_)) | Err(_)) | None => break,
                    Some(Ok(_)) => {}
                }
            },
            _ = ping.tick() => {
                if heard.elapsed() >= SILENT {
                    close_socket(&mut socket, 1008, "the viewer was silent for 60 s").await;
                    break;
                }
                if socket.send(Message::Ping(Vec::new().into())).await.is_err() {
                    break;
                }
            }
        }
    }
    let _ = tunnel
        .to_runner
        .send(LiveViewMessage {
            close_code: 1000,
            close_reason: "the viewer left".into(),
            ..Default::default()
        })
        .await;
    if let Some(entry) = viewer.audit.take() {
        let end = AuditEntry {
            action: "browser.live_view.interactive.end",
            ..entry
        }
        .after(serde_json::json!({
            "session": viewer.session,
            "duration_ms": u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
        }));
        let _ = state.store.record_audit(end).await;
    }
}
