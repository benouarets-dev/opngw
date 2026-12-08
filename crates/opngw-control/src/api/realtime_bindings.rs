//! The bindings API of `realtime` bindings (ADR-0156 §4): TURN credentials, SFU calls and
//! meetings for the environment's own TURN key and SFU app, created on first use. The runner's
//! bindings proxy names the environment in the path and proves it with the environment's realtime
//! token (`opngw-realtime-token`, which only the proxy holds).
//!
//! Under `/v1/environments/{application}/{environment}/realtime/{name}/`:
//! - `POST turn/ice-servers {ttl?}` → `{iceServers}`
//! - `POST sfu/sessions/new`, `POST sfu/sessions/{id}/tracks/new`, `PUT …/renegotiate`,
//!   `PUT …/tracks/close`, `PUT …/tracks/update`, `POST …/datachannels/new`,
//!   `GET sfu/sessions/{id}` (Cloudflare's bodies)
//! - `POST changes/tokens {claims, ttl?}` → `{token, expires_at, public_key}` (ADR-0170)
//! - `POST meetings {title?}` → the meeting; `GET meetings/{id}`;
//!   `POST meetings/{id}/participants {name, preset_name, custom_participant_id, picture?}` →
//!   `{id, …, token}`; `POST meetings/{id}/participants/{pid}/token` → a new token

// Early answers are complete responses in the bindings RPC's shape, returned as errors.
#![allow(clippy::result_large_err)]

use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Path, State};
use axum::http::{HeaderMap, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::any;
use axum::{Json, Router};
use opngw_core::manifest::ResourceKind;
use serde_json::{Value, json};
use uuid::Uuid;

use super::{AppState, AppStateRef};
use crate::audit::AuditEntry;
use crate::auth::{self, Token};
use crate::clock;
use crate::store::{Meeting, Participant, RealtimeApp, TurnKey};

/// The environment's realtime token: the bindings proxy sends it; no component receives it.
pub const REALTIME_SECRET: &str = "opngw-realtime-token";
const ERROR_HEADER: &str = "x-opngw-error";

/// The routes (merged into the bindings API's router).
pub fn router(state: AppStateRef) -> Router {
    Router::new()
        .route(
            "/v1/environments/{application}/{environment}/realtime/{name}/{*rest}",
            any(call),
        )
        .layer(DefaultBodyLimit::max(256 << 10))
        .with_state(state)
}

fn failure(status: StatusCode, code: &'static str, message: impl Into<String>) -> Response {
    (
        status,
        [(ERROR_HEADER, code)],
        Json(json!({ "error": { "code": code, "message": message.into() } })),
    )
        .into_response()
}

/// Checks the token and the live deployment's binding; answers the tenant.
async fn binding(
    state: &AppState,
    headers: &HeaderMap,
    (application, environment, name): (Uuid, &str, &str),
) -> Result<Uuid, Response> {
    let denied = || {
        failure(
            StatusCode::UNAUTHORIZED,
            "denied",
            "the environment's realtime token was not accepted; redeploy the environment",
        )
    };
    let given = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .ok_or_else(denied)?;
    let vault = state.vault.as_ref().ok_or_else(denied)?;
    let (sealed, _) = state
        .hosting
        .app_secret_value(application, environment, REALTIME_SECRET)
        .await
        .ok()
        .flatten()
        .ok_or_else(denied)?;
    let expected =
        crate::hosting::open_secret(vault, application, environment, REALTIME_SECRET, &sealed)
            .ok()
            .and_then(|v| String::from_utf8(v).ok())
            .ok_or_else(denied)?;
    if auth::hash_token(given) != auth::hash_token(&expected) {
        return Err(denied());
    }
    let not_found = || {
        failure(
            StatusCode::NOT_FOUND,
            "binding_not_found",
            format!("{environment} has no live deployment with the realtime binding {name}"),
        )
    };
    let d = state
        .hosting
        .live_app_deployment(application, environment)
        .await
        .ok()
        .flatten()
        .ok_or_else(not_found)?;
    let manifest = opngw_core::manifest::parse(&d.manifest).map_err(|_| not_found())?;
    manifest
        .resources
        .get(name)
        .filter(|spec| spec.kind == ResourceKind::Realtime)
        .ok_or_else(not_found)?;
    Ok(d.tenant_id)
}

fn system(action: &'static str, subject: String, tenant: Uuid) -> AuditEntry {
    AuditEntry::new(None, action, subject).tenant(tenant)
}

/// The environment's TURN key, created on first use.
async fn turn_key(
    state: &AppState,
    tenant: Uuid,
    (application, environment): (Uuid, &str),
) -> Result<TurnKey, Response> {
    let internal = |e: &dyn std::fmt::Display| {
        failure(StatusCode::INTERNAL_SERVER_ERROR, "internal", e.to_string())
    };
    if let Some(key) = state
        .config
        .environment_turn_key(application, environment)
        .await
        .map_err(|e| internal(&e))?
    {
        return Ok(key);
    }
    let now = clock::now();
    let key = TurnKey {
        id: Uuid::now_v7(),
        tenant_id: tenant,
        application_id: Some(application),
        environment: Some(environment.to_owned()),
        name: format!("realtime binding of {environment}"),
        // Never used as a bearer token: calls come through the binding.
        token_hash: auth::hash_token(&Token::generate().secret),
        created_at: now,
        updated_at: now,
    };
    let entry = system(
        "realtime.turn_key.create",
        format!("turn-key:{}", key.id),
        tenant,
    );
    state
        .config
        .create_turn_key(&key, Some(entry))
        .await
        .map_err(|e| internal(&e))?;
    super::realtime::master(state)
        .await
        .map_err(|e| internal(&e.message().to_owned()))?;
    super::republish(state, None)
        .await
        .map_err(|e| internal(&e.message().to_owned()))?;
    Ok(key)
}

/// The environment's SFU app, created on first use.
async fn app(
    state: &AppState,
    tenant: Uuid,
    (application, environment): (Uuid, &str),
) -> Result<RealtimeApp, Response> {
    let internal = |e: &dyn std::fmt::Display| {
        failure(StatusCode::INTERNAL_SERVER_ERROR, "internal", e.to_string())
    };
    if let Some(app) = state
        .config
        .environment_realtime_app(application, environment)
        .await
        .map_err(|e| internal(&e))?
    {
        state
            .config
            .ensure_kit_presets(app.id, tenant)
            .await
            .map_err(|e| internal(&e))?;
        return Ok(app);
    }
    let now = clock::now();
    let app = RealtimeApp {
        id: Uuid::now_v7(),
        tenant_id: tenant,
        application_id: Some(application),
        environment: Some(environment.to_owned()),
        name: format!("realtime binding of {environment}"),
        secret_hash: auth::hash_token(&Token::generate().secret),
        created_at: now,
        updated_at: now,
    };
    let entry = system(
        "realtime.app.create",
        format!("realtime-app:{}", app.id),
        tenant,
    );
    state
        .config
        .create_realtime_app(&app, entry)
        .await
        .map_err(|e| internal(&e))?;
    state
        .config
        .ensure_kit_presets(app.id, tenant)
        .await
        .map_err(|e| internal(&e))?;
    Ok(app)
}

fn sfu_response(result: Result<(StatusCode, Json<Value>), (StatusCode, Json<Value>)>) -> Response {
    match result {
        Ok(ok) => ok.into_response(),
        Err(err) => err.into_response(),
    }
}

async fn call(
    State(state): State<AppStateRef>,
    method: Method,
    headers: HeaderMap,
    Path((application, environment, name, rest)): Path<(Uuid, String, String, String)>,
    body: Bytes,
) -> Response {
    let tenant = match binding(&state, &headers, (application, &environment, &name)).await {
        Ok(tenant) => tenant,
        Err(response) => return response,
    };
    let body: Value = if body.is_empty() {
        json!({})
    } else {
        match serde_json::from_slice(&body) {
            Ok(v) => v,
            Err(e) => {
                return failure(
                    StatusCode::BAD_REQUEST,
                    "invalid",
                    format!("the body is not JSON: {e}"),
                );
            }
        }
    };
    let env = (application, environment.as_str());
    let parts: Vec<&str> = rest.split('/').collect();
    match (method.as_str(), parts.as_slice()) {
        ("POST", ["changes", "tokens"]) => changes_token(&state, tenant, env, &body).await,
        ("POST", ["turn", "ice-servers"]) => {
            let key = match turn_key(&state, tenant, env).await {
                Ok(k) => k,
                Err(r) => return r,
            };
            match super::realtime::issue(&state, &key, body["ttl"].as_i64()).await {
                Ok(ice_servers) => {
                    (StatusCode::OK, Json(json!({ "iceServers": ice_servers }))).into_response()
                }
                Err(e) => failure(e.status(), "turn_unavailable", e.message().to_owned()),
            }
        }
        (m, ["sfu", "sessions", rest @ ..]) => {
            let app = match app(&state, tenant, env).await {
                Ok(a) => a,
                Err(r) => return r,
            };
            match (m, rest) {
                ("POST", ["new"]) => {
                    let Ok(session) = state
                        .realtime
                        .media
                        .new_session_id(&app.id.to_string(), None)
                    else {
                        return failure(
                            StatusCode::SERVICE_UNAVAILABLE,
                            "no_media_node",
                            "no media node is connected",
                        );
                    };
                    sfu_response(
                        super::realtime_sfu::forward(&state, &app, "sessions/new", &session, &body)
                            .await,
                    )
                }
                ("GET", [session]) => sfu_response(
                    super::realtime_sfu::forward(&state, &app, "get", session, &body).await,
                ),
                ("POST", [session, "tracks", "new"]) => sfu_response(
                    super::realtime_sfu::forward(&state, &app, "tracks/new", session, &body).await,
                ),
                ("PUT", [session, "renegotiate"]) => sfu_response(
                    super::realtime_sfu::forward(&state, &app, "renegotiate", session, &body).await,
                ),
                ("PUT", [session, "tracks", "close"]) => sfu_response(
                    super::realtime_sfu::forward(&state, &app, "tracks/close", session, &body)
                        .await,
                ),
                ("PUT", [session, "tracks", "update"]) => sfu_response(
                    super::realtime_sfu::forward(&state, &app, "tracks/update", session, &body)
                        .await,
                ),
                ("POST", [session, "datachannels", "new"]) => sfu_response(
                    super::realtime_sfu::forward(&state, &app, "datachannels/new", session, &body)
                        .await,
                ),
                _ => failure(StatusCode::NOT_FOUND, "unknown_call", "no such call"),
            }
        }
        (m, ["meetings", rest @ ..]) => {
            let app = match app(&state, tenant, env).await {
                Ok(a) => a,
                Err(r) => return r,
            };
            meetings(&state, &app, m, rest, &body).await
        }
        _ => failure(StatusCode::NOT_FOUND, "unknown_call", "no such call"),
    }
}

#[allow(clippy::too_many_lines)] // one arm per meetings call
async fn meetings(
    state: &AppState,
    app: &RealtimeApp,
    method: &str,
    rest: &[&str],
    body: &Value,
) -> Response {
    let internal = |e: &dyn std::fmt::Display| {
        failure(StatusCode::INTERNAL_SERVER_ERROR, "internal", e.to_string())
    };
    let meeting_of = |id: &str| {
        let id = id.to_owned();
        async move {
            state
                .config
                .kit_meeting(&id)
                .await
                .ok()
                .flatten()
                .filter(|m| m.app_id == app.id.to_string())
        }
    };
    match (method, rest) {
        ("POST", []) => {
            let now = clock::format(clock::now());
            let meeting = Meeting {
                id: Uuid::now_v7().to_string(),
                app_id: app.id.to_string(),
                tenant_id: app.tenant_id.to_string(),
                title: body["title"]
                    .as_str()
                    .unwrap_or_default()
                    .chars()
                    .take(200)
                    .collect(),
                status: "ACTIVE".into(),
                record_on_start: body["record_on_start"].as_bool().unwrap_or(false),
                created_at: now.clone(),
                updated_at: now,
            };
            let entry = system(
                "realtime.meeting.create",
                format!("meeting:{}", meeting.id),
                app.tenant_id,
            );
            if let Err(e) = state.config.put_kit_meeting(&meeting, entry).await {
                return internal(&e);
            }
            (StatusCode::CREATED, Json(meeting)).into_response()
        }
        ("GET", [id]) => match meeting_of(id).await {
            Some(m) => Json(m).into_response(),
            None => failure(
                StatusCode::NOT_FOUND,
                "meeting_not_found",
                "no such meeting",
            ),
        },
        ("POST", [id, "participants"]) => {
            let Some(meeting) = meeting_of(id).await else {
                return failure(
                    StatusCode::NOT_FOUND,
                    "meeting_not_found",
                    "no such meeting",
                );
            };
            let preset = body["preset_name"]
                .as_str()
                .unwrap_or("group_call_participant");
            let presets = state.config.kit_presets(app.id).await.unwrap_or_default();
            if !presets.iter().any(|p| p.name == preset) {
                return failure(
                    StatusCode::BAD_REQUEST,
                    "invalid",
                    format!("unknown preset {preset}"),
                );
            }
            let name = body["name"].as_str().unwrap_or_default().trim();
            if name.is_empty() || name.chars().count() > 100 {
                return failure(StatusCode::BAD_REQUEST, "invalid", "name: 1–100 characters");
            }
            let participant = Participant {
                id: Uuid::now_v7().to_string(),
                meeting_id: meeting.id,
                tenant_id: app.tenant_id.to_string(),
                name: name.to_owned(),
                picture: body["picture"].as_str().map(str::to_owned),
                preset_name: preset.to_owned(),
                custom_participant_id: body["custom_participant_id"]
                    .as_str()
                    .unwrap_or_default()
                    .chars()
                    .take(200)
                    .collect(),
                token_version: 1,
                created_at: clock::format(clock::now()),
            };
            if let Err(e) = state.config.add_kit_participant(&participant).await {
                return internal(&e);
            }
            token_answer(state, app, participant, StatusCode::CREATED).await
        }
        ("POST", [id, "participants", pid, "token"]) => {
            let participant = state
                .config
                .kit_participant(pid)
                .await
                .ok()
                .flatten()
                .filter(|p| p.meeting_id == *id);
            let (Some(mut participant), Some(_)) = (participant, meeting_of(id).await) else {
                return failure(
                    StatusCode::NOT_FOUND,
                    "participant_not_found",
                    "no such participant",
                );
            };
            match state.config.bump_kit_token(pid).await {
                Ok(Some(v)) => participant.token_version = v,
                _ => {
                    return failure(
                        StatusCode::NOT_FOUND,
                        "participant_not_found",
                        "no such participant",
                    );
                }
            }
            token_answer(state, app, participant, StatusCode::OK).await
        }
        _ => failure(StatusCode::NOT_FOUND, "unknown_call", "no such call"),
    }
}

/// `POST changes/tokens {claims, ttl?}` (ADR-0170 §1, `createChangesToken`): a changes token
/// of the environment for the claims its browser subscriber's checks run with, and the public
/// key the browser connects with.
async fn changes_token(
    state: &AppState,
    tenant: Uuid,
    (application, environment): (Uuid, &str),
    body: &Value,
) -> Response {
    use crate::realtime_changes::auth;
    let (claims, ttl) = match auth::changes_request(&body["claims"], body["ttl"].as_i64()) {
        Ok(request) => request,
        Err(message) => return failure(StatusCode::BAD_REQUEST, "invalid", message),
    };
    if !body["ttl"].is_null() && !body["ttl"].is_i64() {
        return failure(
            StatusCode::BAD_REQUEST,
            "invalid",
            "ttl is a number of seconds",
        );
    }
    let key = match auth::environment_key(state, (tenant, application, environment)).await {
        Ok(key) => key,
        Err(e) => return failure(StatusCode::INTERNAL_SERVER_ERROR, "internal", e),
    };
    let master = match super::realtime::master(state).await {
        Ok(m) => m,
        Err(e) => return failure(e.status(), "unavailable", e.message().to_owned()),
    };
    let now = clock::now().unix_timestamp();
    let (token, exp) = auth::changes_token(&master, &key, claims, (now, ttl));
    let expires_at = time::OffsetDateTime::from_unix_timestamp(exp)
        .map_or_else(|_| String::new(), clock::format);
    (
        StatusCode::OK,
        Json(json!({ "token": token, "expires_at": expires_at, "public_key": key.public_key })),
    )
        .into_response()
}

async fn token_answer(
    state: &AppState,
    app: &RealtimeApp,
    participant: Participant,
    status: StatusCode,
) -> Response {
    let master = match super::realtime::master(state).await {
        Ok(m) => m,
        Err(e) => return failure(e.status(), "unavailable", e.message().to_owned()),
    };
    let claims = crate::kit::Claims {
        app: app.id.to_string(),
        tenant: app.tenant_id.to_string(),
        meeting: participant.meeting_id.clone(),
        participant: participant.id.clone(),
        version: participant.token_version,
        exp: clock::now().unix_timestamp() + crate::kit::TOKEN_SECONDS,
    };
    let mut out = serde_json::to_value(&participant).unwrap_or_default();
    out["token"] = json!(crate::kit::token(&master, &claims));
    (status, Json(out)).into_response()
}
