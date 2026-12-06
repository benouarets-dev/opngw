//! Realtime SFU (ADR-0155): apps of a tenant, their open sessions, and Cloudflare Realtime SFU's
//! API under `/realtime/v1/apps/{app}/…`, forwarded to the app's media node.

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use utoipa::ToSchema;
use uuid::Uuid;

use super::config::{audit, tenant_scope};
use super::realms::PageQuery;
use super::{ApiError, ApiResult, AppState, AppStateRef, Authed};
use crate::auth::{self, Token};
use crate::clock;
use crate::domain::Permission;
use crate::media::CallError;
use crate::store::RealtimeApp;

/// Prefix of an app's secret.
const SECRET_PREFIX: &str = "opngw_rtc_";

/// A realtime app, in Cloudflare's shape.
#[derive(Debug, Serialize, ToSchema)]
pub struct RealtimeAppView {
    pub uid: Uuid,
    pub name: String,
    pub created: String,
    pub modified: String,
}

/// A new app with its secret, shown once.
#[derive(Debug, Serialize, ToSchema)]
pub struct CreatedRealtimeApp {
    #[serde(flatten)]
    pub info: RealtimeAppView,
    /// Bearer token of the SFU API.
    pub secret: String,
}

/// A page of apps.
#[derive(Debug, Serialize, ToSchema)]
pub struct RealtimeAppPage {
    pub apps: Vec<RealtimeAppView>,
    pub total: i64,
}

/// A new app or a new name.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct RealtimeAppInput {
    pub name: String,
}

/// An open SFU session as the media nodes report it.
#[derive(Debug, Serialize, ToSchema)]
pub struct RealtimeSessionView {
    pub id: String,
    pub app: String,
    pub node: String,
    pub created: String,
    /// `{location, mid, trackName}`.
    #[schema(value_type = Vec<Object>)]
    pub tracks: Vec<Value>,
}

/// A page of open sessions.
#[derive(Debug, Serialize, ToSchema)]
pub struct RealtimeSessionPage {
    pub sessions: Vec<RealtimeSessionView>,
    pub total: i64,
}

fn view(app: RealtimeApp) -> RealtimeAppView {
    RealtimeAppView {
        uid: app.id,
        name: app.name,
        created: clock::format(app.created_at),
        modified: clock::format(app.updated_at),
    }
}

fn valid_name(name: &str) -> ApiResult<String> {
    let name = name.trim();
    if name.is_empty() || name.chars().count() > 100 {
        return Err(ApiError::bad_request("name must have 1–100 characters"));
    }
    Ok(name.to_owned())
}

/// The tenant's realtime apps.
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/realtime/apps", tag = "realtime",
    params(("tenant" = Uuid, Path), PageQuery), responses((status = 200, body = RealtimeAppPage)))]
pub async fn apps(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
    Query(query): Query<PageQuery>,
) -> ApiResult<Json<RealtimeAppPage>> {
    let (_, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigRead, scope)?;
    let (offset, limit) = query.range();
    let (apps, total) = state.config.realtime_apps(tenant, offset, limit).await?;
    Ok(Json(RealtimeAppPage {
        apps: apps.into_iter().map(view).collect(),
        total,
    }))
}

/// Creates a realtime app; its secret is not shown again.
#[utoipa::path(post, path = "/api/v1/tenants/{tenant}/realtime/apps", tag = "realtime",
    request_body = RealtimeAppInput, params(("tenant" = Uuid, Path)),
    responses((status = 201, body = CreatedRealtimeApp), (status = 400, body = super::ErrorBody)))]
pub async fn create_app(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
    Json(input): Json<RealtimeAppInput>,
) -> ApiResult<(StatusCode, Json<CreatedRealtimeApp>)> {
    let (org, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigWrite, scope)?;
    let name = valid_name(&input.name)?;
    let secret = format!("{SECRET_PREFIX}{}", Token::generate().secret);
    let now = clock::now();
    let app = RealtimeApp {
        id: Uuid::now_v7(),
        tenant_id: tenant,
        application_id: None,
        environment: None,
        name,
        secret_hash: auth::hash_token(&secret),
        created_at: now,
        updated_at: now,
    };
    let entry = audit(
        &authed,
        org,
        tenant,
        "realtime.app.create",
        format!("realtime-app:{}", app.id),
    )
    .after(json!({ "name": app.name }));
    state.config.create_realtime_app(&app, entry).await?;
    Ok((
        StatusCode::CREATED,
        Json(CreatedRealtimeApp {
            info: view(app),
            secret,
        }),
    ))
}

async fn tenant_app(state: &AppState, tenant: Uuid, id: Uuid) -> ApiResult<RealtimeApp> {
    state
        .config
        .realtime_app(id)
        .await?
        .filter(|a| a.tenant_id == tenant)
        .ok_or_else(ApiError::not_found)
}

/// Renames a realtime app.
#[utoipa::path(patch, path = "/api/v1/tenants/{tenant}/realtime/apps/{id}", tag = "realtime",
    request_body = RealtimeAppInput, params(("tenant" = Uuid, Path), ("id" = Uuid, Path)),
    responses((status = 200, body = RealtimeAppView), (status = 404, body = super::ErrorBody)))]
pub async fn update_app(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id)): Path<(Uuid, Uuid)>,
    Json(input): Json<RealtimeAppInput>,
) -> ApiResult<Json<RealtimeAppView>> {
    let (org, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigWrite, scope)?;
    let name = valid_name(&input.name)?;
    let before = tenant_app(&state, tenant, id).await?;
    let entry = audit(
        &authed,
        org,
        tenant,
        "realtime.app.update",
        format!("realtime-app:{id}"),
    )
    .before(json!({ "name": before.name }))
    .after(json!({ "name": name }));
    state
        .config
        .rename_realtime_app(tenant, id, &name, entry)
        .await?;
    Ok(Json(view(tenant_app(&state, tenant, id).await?)))
}

/// Deletes a realtime app; its open sessions end when their clients leave.
#[utoipa::path(delete, path = "/api/v1/tenants/{tenant}/realtime/apps/{id}", tag = "realtime",
    params(("tenant" = Uuid, Path), ("id" = Uuid, Path)),
    responses((status = 204), (status = 404, body = super::ErrorBody)))]
pub async fn delete_app(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id)): Path<(Uuid, Uuid)>,
) -> ApiResult<StatusCode> {
    let (org, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigWrite, scope)?;
    let app = tenant_app(&state, tenant, id).await?;
    let entry = audit(
        &authed,
        org,
        tenant,
        "realtime.app.delete",
        format!("realtime-app:{id}"),
    )
    .before(json!({ "name": app.name }));
    state.config.delete_realtime_app(tenant, id, entry).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Open SFU sessions of the tenant's apps, newest first (from the media nodes' reports).
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/realtime/sessions", tag = "realtime",
    params(("tenant" = Uuid, Path), PageQuery), responses((status = 200, body = RealtimeSessionPage)))]
pub async fn sessions(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
    Query(query): Query<PageQuery>,
) -> ApiResult<Json<RealtimeSessionPage>> {
    let (_, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigRead, scope)?;
    let (offset, limit) = query.range();
    let all = state.realtime.media.sessions(&tenant.to_string());
    let total = i64::try_from(all.len()).unwrap_or(i64::MAX);
    let sessions = all
        .into_iter()
        .skip(usize::try_from(offset).unwrap_or(0))
        .take(usize::try_from(limit).unwrap_or(50))
        .map(|(node, s)| RealtimeSessionView {
            id: s.id,
            app: s.app,
            node,
            created: time::OffsetDateTime::from_unix_timestamp(s.created_ms / 1000)
                .map_or_else(|_| String::new(), clock::format),
            tracks: s
                .tracks
                .into_iter()
                .map(|t| json!({ "location": t.location, "mid": t.mid, "trackName": t.track_name }))
                .collect(),
        })
        .collect();
    Ok(Json(RealtimeSessionPage { sessions, total }))
}

/// The tenant routes.
pub fn routes() -> Router<AppStateRef> {
    Router::new()
        .route(
            "/tenants/{tenant}/realtime/apps",
            get(apps).post(create_app),
        )
        .route(
            "/tenants/{tenant}/realtime/apps/{id}",
            axum::routing::patch(update_app).delete(delete_app),
        )
        .route("/tenants/{tenant}/realtime/sessions", get(sessions))
}

// ------------------------------------------------------------------------------ SFU API

/// An error in Cloudflare's shape.
fn sfu_error(status: StatusCode, code: &str, description: &str) -> (StatusCode, Json<Value>) {
    (
        status,
        Json(json!({ "errorCode": code, "errorDescription": description })),
    )
}

/// A JSON request body as Cloudflare's API takes it: empty (also with a JSON content type) is
/// `{}`, so `sessions/new` needs no body.
pub struct SfuBody(pub Value);

impl<S: Send + Sync> axum::extract::FromRequest<S> for SfuBody {
    type Rejection = (StatusCode, Json<Value>);

    async fn from_request(req: axum::extract::Request, state: &S) -> Result<Self, Self::Rejection> {
        let bytes = axum::body::Bytes::from_request(req, state)
            .await
            .map_err(|_| {
                sfu_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    "unreadable body",
                )
            })?;
        if bytes.iter().all(u8::is_ascii_whitespace) {
            return Ok(Self(json!({})));
        }
        serde_json::from_slice(&bytes).map(Self).map_err(|_| {
            sfu_error(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "the body is not JSON",
            )
        })
    }
}

type SfuResult = Result<(StatusCode, Json<Value>), (StatusCode, Json<Value>)>;

/// The app named in the path, if the bearer token is its secret.
async fn bearer_app(
    state: &AppState,
    headers: &HeaderMap,
    id: &str,
) -> Result<RealtimeApp, (StatusCode, Json<Value>)> {
    let denied = || {
        sfu_error(
            StatusCode::UNAUTHORIZED,
            "unauthorized",
            "invalid app secret",
        )
    };
    let token = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .ok_or_else(denied)?;
    let id: Uuid = id.parse().map_err(|_| denied())?;
    let app = state
        .config
        .realtime_app(id)
        .await
        .map_err(|_| {
            sfu_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal",
                "internal error",
            )
        })?
        .ok_or_else(denied)?;
    // Hashes of 256-bit secrets: comparing them reveals nothing useful about the secret.
    if auth::hash_token(token) != app.secret_hash {
        return Err(denied());
    }
    Ok(app)
}

/// Forwards one call to the session's media node.
pub(crate) async fn forward(
    state: &AppState,
    app: &RealtimeApp,
    op: &str,
    session: &str,
    body: &Value,
) -> SfuResult {
    let answer = state
        .realtime
        .media
        .call(
            (&app.id.to_string(), &app.tenant_id.to_string()),
            op,
            session,
            body,
        )
        .await;
    match answer {
        Ok((status, body)) => Ok((
            StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_GATEWAY),
            Json(body),
        )),
        Err(CallError::NoNode) => Err(sfu_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "no_media_node",
            "no media node is connected",
        )),
        Err(CallError::Gone) => Err(sfu_error(
            StatusCode::GONE,
            "session_gone",
            "the session's media node is gone",
        )),
        Err(CallError::Timeout) => Err(sfu_error(
            StatusCode::GATEWAY_TIMEOUT,
            "timeout",
            "the media node did not answer",
        )),
    }
}

/// `POST /realtime/v1/apps/{app}/sessions/new`.
pub async fn new_session(
    State(state): State<AppStateRef>,
    headers: HeaderMap,
    Path(app): Path<String>,
    body: SfuBody,
) -> SfuResult {
    let app = bearer_app(&state, &headers, &app).await?;
    let region = state
        .store
        .tenant(app.tenant_id)
        .await
        .ok()
        .flatten()
        .and_then(|t| t.region);
    let session = state
        .realtime
        .media
        .new_session_id(&app.id.to_string(), region.as_deref())
        .map_err(|_| {
            sfu_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "no_media_node",
                "no media node is connected",
            )
        })?;
    let body = body.0;
    forward(&state, &app, "sessions/new", &session, &body).await
}

async fn session_call(
    state: &AppState,
    headers: &HeaderMap,
    (app, session): (&str, &str),
    op: &str,
    body: SfuBody,
) -> SfuResult {
    let app = bearer_app(state, headers, app).await?;
    let body = body.0;
    forward(state, &app, op, session, &body).await
}

/// `POST …/sessions/{session}/tracks/new`.
pub async fn new_tracks(
    State(state): State<AppStateRef>,
    headers: HeaderMap,
    Path((app, session)): Path<(String, String)>,
    body: SfuBody,
) -> SfuResult {
    session_call(&state, &headers, (&app, &session), "tracks/new", body).await
}

/// `PUT …/sessions/{session}/renegotiate`.
pub async fn renegotiate(
    State(state): State<AppStateRef>,
    headers: HeaderMap,
    Path((app, session)): Path<(String, String)>,
    body: SfuBody,
) -> SfuResult {
    session_call(&state, &headers, (&app, &session), "renegotiate", body).await
}

/// `PUT …/sessions/{session}/tracks/close`.
pub async fn close_tracks(
    State(state): State<AppStateRef>,
    headers: HeaderMap,
    Path((app, session)): Path<(String, String)>,
    body: SfuBody,
) -> SfuResult {
    session_call(&state, &headers, (&app, &session), "tracks/close", body).await
}

/// `PUT …/sessions/{session}/tracks/update`.
pub async fn update_tracks(
    State(state): State<AppStateRef>,
    headers: HeaderMap,
    Path((app, session)): Path<(String, String)>,
    body: SfuBody,
) -> SfuResult {
    session_call(&state, &headers, (&app, &session), "tracks/update", body).await
}

/// `POST …/sessions/{session}/datachannels/new`.
pub async fn new_datachannels(
    State(state): State<AppStateRef>,
    headers: HeaderMap,
    Path((app, session)): Path<(String, String)>,
    body: SfuBody,
) -> SfuResult {
    session_call(&state, &headers, (&app, &session), "datachannels/new", body).await
}

/// Starts recording a session's pushed tracks into a bucket of the tenant (opngw's, ADR-0155 §4):
/// one object per track, `<prefix><session>/<trackName>-<start>.ogg|ivf|h264`.
pub(crate) async fn start_recording(
    state: &AppState,
    app: &RealtimeApp,
    session: &str,
    body: &Value,
) -> SfuResult {
    let bucket = body["bucket"].as_str().unwrap_or_default().to_owned();
    if bucket.is_empty() {
        return Err(sfu_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "bucket is required",
        ));
    }
    let prefix = body["prefix"].as_str().unwrap_or("recordings/").to_owned();
    if prefix.len() > 200 || prefix.contains("..") {
        return Err(sfu_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "invalid prefix",
        ));
    }
    let client = super::bucket_objects::client(state, app.tenant_id, &bucket)
        .await
        .map_err(|e| sfu_error(e.status(), "bucket_not_found", e.message()))?;
    let id = Uuid::now_v7().to_string();
    let started = clock::now().unix_timestamp().to_string();
    state.realtime.media.recordings.lock().await.insert(
        id.clone(),
        crate::media::Recording {
            client,
            bucket: bucket.clone(),
            prefix: format!("{prefix}{session}/"),
            started,
            tracks: std::collections::HashMap::new(),
        },
    );
    let call =
        json!({ "recording": id, "tracks": body.get("tracks").cloned().unwrap_or(json!([])) });
    let answer = forward(state, app, "recordings/start", session, &call).await;
    match &answer {
        Ok((status, _)) if status.is_success() => {}
        _ => {
            state.realtime.media.recordings.lock().await.remove(&id);
        }
    }
    let (status, Json(mut out)) = answer?;
    out["bucket"] = json!(bucket);
    out["prefix"] = json!(format!("{prefix}{session}/"));
    Ok((status, Json(out)))
}

/// `POST …/sessions/{session}/recordings {bucket, prefix?, tracks?}`.
pub async fn new_recording(
    State(state): State<AppStateRef>,
    headers: HeaderMap,
    Path((app, session)): Path<(String, String)>,
    body: SfuBody,
) -> SfuResult {
    let app = bearer_app(&state, &headers, &app).await?;
    let body = body.0;
    start_recording(&state, &app, &session, &body).await
}

/// `DELETE …/sessions/{session}/recordings/{recording}`: stops; the objects complete.
pub async fn stop_recording(
    State(state): State<AppStateRef>,
    headers: HeaderMap,
    Path((app, session, recording)): Path<(String, String, String)>,
) -> SfuResult {
    let app = bearer_app(&state, &headers, &app).await?;
    forward(
        &state,
        &app,
        "recordings/stop",
        &session,
        &json!({ "recording": recording }),
    )
    .await
}

/// `GET …/sessions/{session}`.
pub async fn get_session(
    State(state): State<AppStateRef>,
    headers: HeaderMap,
    Path((app, session)): Path<(String, String)>,
) -> SfuResult {
    session_call(
        &state,
        &headers,
        (&app, &session),
        "get",
        SfuBody(json!({})),
    )
    .await
}

/// The SFU API without a session (the app's secret authenticates).
pub fn public_router() -> Router<AppStateRef> {
    let base = "/realtime/v1/apps/{app}/sessions";
    Router::new()
        .route(&format!("{base}/new"), post(new_session))
        .route(&format!("{base}/{{session}}"), get(get_session))
        .route(&format!("{base}/{{session}}/tracks/new"), post(new_tracks))
        .route(&format!("{base}/{{session}}/renegotiate"), put(renegotiate))
        .route(
            &format!("{base}/{{session}}/tracks/close"),
            put(close_tracks),
        )
        .route(
            &format!("{base}/{{session}}/tracks/update"),
            put(update_tracks),
        )
        .route(
            &format!("{base}/{{session}}/datachannels/new"),
            post(new_datachannels),
        )
        .route(
            &format!("{base}/{{session}}/recordings"),
            post(new_recording),
        )
        .route(
            &format!("{base}/{{session}}/recordings/{{recording}}"),
            axum::routing::delete(stop_recording),
        )
}
