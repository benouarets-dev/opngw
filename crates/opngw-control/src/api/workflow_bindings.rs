//! The control plane's bindings API (ADR-0091): workflows started and steered from code.
//!
//! The runners' bindings proxies reach it through the gateways' bindings listener (SNI
//! `<binding>.binding.opngw`, which only the environment that has the binding may name) at
//! `[hosting.bindings] control`; the listener (`[hosting.bindings] control_listen`) serves
//! nothing else. Each call names the environment in its path and carries the environment's
//! workflows token (`opngw-workflows-token`, which only the proxy holds) as a bearer token.
//! Answers and errors are in the bindings RPC's shape (ADR-0083), so the proxy passes them on
//! unchanged.

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use opngw_core::manifest::ResourceKind;
use serde::Deserialize;
use serde_json::{Value, json};
use uuid::Uuid;

use super::workflows::{Action, act, create_error, instance_of};
use super::{ApiError, AppStateRef};
use crate::store::{AppDeployment, WorkflowInstance};

/// Header that carries the error code (ADR-0083).
const ERROR_HEADER: &str = "x-opngw-error";
/// Largest request body (params or an event payload of 1 MiB, with room for the JSON around).
const MAX_BODY: usize = (1 << 20) + (16 << 10);

/// The bindings API's routes.
pub fn router(state: AppStateRef) -> Router {
    let base = "/v1/environments/{application}/{environment}/workflows/{name}/instances";
    Router::new()
        .route(base, post(create))
        .route(&format!("{base}/{{instance}}"), get(status))
        .route(&format!("{base}/{{instance}}/events"), post(event))
        .route(&format!("{base}/{{instance}}/pause"), post(pause))
        .route(&format!("{base}/{{instance}}/resume"), post(resume))
        .route(&format!("{base}/{{instance}}/terminate"), post(terminate))
        .route(&format!("{base}/{{instance}}/restart"), post(restart))
        .fallback(unknown)
        .layer(axum::extract::DefaultBodyLimit::max(MAX_BODY))
        .with_state(state)
}

/// An error answer of the bindings RPC: `{"error": {"code", "message"}}` and `x-opngw-error`.
#[derive(Debug)]
pub struct Failure {
    status: StatusCode,
    code: &'static str,
    message: String,
}

impl Failure {
    fn new(status: StatusCode, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status,
            code,
            message: message.into(),
        }
    }
}

impl From<ApiError> for Failure {
    fn from(e: ApiError) -> Self {
        let code = match e.code {
            "not_found" => "instance_not_found",
            "bad_request" => "invalid",
            other => other,
        };
        Self {
            status: e.status,
            code,
            message: e.message,
        }
    }
}

impl From<crate::store::StoreError> for Failure {
    fn from(e: crate::store::StoreError) -> Self {
        Self::from(ApiError::from(e))
    }
}

impl IntoResponse for Failure {
    fn into_response(self) -> Response {
        (
            self.status,
            [(ERROR_HEADER, self.code)],
            Json(json!({ "error": { "code": self.code, "message": self.message } })),
        )
            .into_response()
    }
}

type Answer<T> = Result<T, Failure>;

async fn unknown() -> Failure {
    Failure::new(
        StatusCode::NOT_FOUND,
        "unknown_call",
        "no such call in the bindings API",
    )
}

/// A digest to compare tokens without leaking where they differ.
fn digest(text: &str) -> ring::digest::Digest {
    ring::digest::digest(&ring::digest::SHA256, text.as_bytes())
}

/// Checks the caller's token and returns the environment's live deployment and the workflow the
/// binding `name` starts.
async fn binding(
    state: &AppStateRef,
    headers: &HeaderMap,
    (application, environment, name): (Uuid, &str, &str),
) -> Answer<(AppDeployment, String)> {
    let denied = || {
        Failure::new(
            StatusCode::UNAUTHORIZED,
            "denied",
            "the environment's workflows token was not accepted; redeploy the environment",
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
        .app_secret_value(application, environment, crate::provision::WORKFLOWS_SECRET)
        .await?
        .ok_or_else(denied)?;
    let expected = crate::hosting::open_secret(
        vault,
        application,
        environment,
        crate::provision::WORKFLOWS_SECRET,
        &sealed,
    )
    .ok()
    .and_then(|v| String::from_utf8(v).ok())
    .ok_or_else(denied)?;
    if digest(given).as_ref() != digest(&expected).as_ref() {
        return Err(denied());
    }
    let not_found = || {
        Failure::new(
            StatusCode::NOT_FOUND,
            "workflow_not_found",
            format!("{environment} has no live deployment with the workflow binding {name}"),
        )
    };
    let d = state
        .hosting
        .live_app_deployment(application, environment)
        .await?
        .ok_or_else(not_found)?;
    let manifest = opngw_core::manifest::parse(&d.manifest).map_err(|_| not_found())?;
    let workflow = manifest
        .resources
        .get(name)
        .filter(|spec| spec.kind == ResourceKind::Workflow)
        .and_then(|spec| spec.workflow.clone())
        .ok_or_else(not_found)?;
    Ok((d, workflow))
}

/// `{"id", "status", "output"?, "error"?: {"name", "message"}}` in Cloudflare's words.
fn view(instance: &WorkflowInstance) -> Value {
    let mut out = json!({
        "id": instance.name,
        "status": crate::workflows::public_status(instance, crate::clock::now()),
    });
    if let Some(output) = instance
        .output
        .as_deref()
        .and_then(|o| serde_json::from_str::<Value>(o).ok())
    {
        out["output"] = output;
    }
    if instance.status == "errored"
        && let Some(error) = &instance.error
    {
        out["error"] = json!({ "name": "Error", "message": error });
    }
    out
}

/// The body as JSON (an empty body is `{}`).
fn body(bytes: &[u8]) -> Answer<Value> {
    if bytes.iter().all(u8::is_ascii_whitespace) {
        return Ok(json!({}));
    }
    serde_json::from_slice::<Value>(bytes)
        .ok()
        .filter(Value::is_object)
        .ok_or_else(|| {
            Failure::new(
                StatusCode::BAD_REQUEST,
                "invalid",
                "the body is not a JSON object",
            )
        })
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateInput {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    params: Value,
}

/// `POST …/instances` `{"id"?, "params"?}` → `201 {"id", "status"}`.
async fn create(
    State(state): State<AppStateRef>,
    headers: HeaderMap,
    Path((application, environment, name)): Path<(Uuid, String, String)>,
    bytes: axum::body::Bytes,
) -> Answer<(StatusCode, Json<Value>)> {
    let (d, workflow) = binding(&state, &headers, (application, &environment, &name)).await?;
    let input: CreateInput = serde_json::from_value(body(&bytes)?)
        .map_err(|e| Failure::new(StatusCode::BAD_REQUEST, "invalid", e.to_string()))?;
    let created = crate::workflows::create(
        &state,
        &d,
        (&workflow, input.id.as_deref()),
        &input.params,
        None,
    )
    .await
    .map_err(create_error)?;
    let found = instance_of(
        &state,
        (application, &environment, &workflow, &created.to_string()),
    )
    .await?;
    Ok((StatusCode::CREATED, Json(view(&found))))
}

type InstancePath = Path<(Uuid, String, String, String)>;

/// The instance a call names, after the token check.
async fn found(
    state: &AppStateRef,
    headers: &HeaderMap,
    (application, environment, name, instance): (Uuid, String, String, String),
) -> Answer<(String, WorkflowInstance)> {
    let (_, workflow) = binding(state, headers, (application, &environment, &name)).await?;
    let found = state
        .runners
        .workflow_instance_named((application, &environment, &workflow), &instance)
        .await?
        .ok_or_else(|| {
            Failure::new(
                StatusCode::NOT_FOUND,
                "instance_not_found",
                format!("{workflow} has no instance {instance}"),
            )
        })?;
    Ok((workflow, found))
}

/// `GET …/instances/{id}`.
async fn status(
    State(state): State<AppStateRef>,
    headers: HeaderMap,
    Path(path): InstancePath,
) -> Answer<Json<Value>> {
    let (_, found) = found(&state, &headers, path).await?;
    Ok(Json(view(&found)))
}

/// Pause, resume, terminate or restart, then the instance as it is now.
async fn steer(
    state: &AppStateRef,
    headers: &HeaderMap,
    path: (Uuid, String, String, String),
    action: Option<Action>,
) -> Answer<Json<Value>> {
    let (application, environment) = (path.0, path.1.clone());
    let (workflow, instance) = found(state, headers, path).await?;
    match action {
        Some(action) => {
            act(state, &instance, action).await?;
        }
        None => {
            state
                .runners
                .terminate_instance(instance.id, crate::clock::now())
                .await?;
        }
    }
    let now = state
        .runners
        .workflow_instance(instance.id)
        .await?
        .filter(|i| i.application == application && i.environment == environment)
        .ok_or_else(|| {
            Failure::new(
                StatusCode::NOT_FOUND,
                "instance_not_found",
                format!("{workflow} has no instance {}", instance.name),
            )
        })?;
    Ok(Json(view(&now)))
}

async fn pause(
    State(state): State<AppStateRef>,
    headers: HeaderMap,
    Path(path): InstancePath,
) -> Answer<Json<Value>> {
    steer(&state, &headers, path, Some(Action::Pause)).await
}

async fn resume(
    State(state): State<AppStateRef>,
    headers: HeaderMap,
    Path(path): InstancePath,
) -> Answer<Json<Value>> {
    steer(&state, &headers, path, Some(Action::Resume)).await
}

async fn restart(
    State(state): State<AppStateRef>,
    headers: HeaderMap,
    Path(path): InstancePath,
) -> Answer<Json<Value>> {
    steer(&state, &headers, path, Some(Action::Restart)).await
}

async fn terminate(
    State(state): State<AppStateRef>,
    headers: HeaderMap,
    Path(path): InstancePath,
) -> Answer<Json<Value>> {
    steer(&state, &headers, path, None).await
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct EventInput {
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    payload: Value,
}

/// `POST …/instances/{id}/events` `{"type", "payload"?}` → `204`.
async fn event(
    State(state): State<AppStateRef>,
    headers: HeaderMap,
    Path(path): InstancePath,
    bytes: axum::body::Bytes,
) -> Answer<StatusCode> {
    let (_, instance) = found(&state, &headers, path).await?;
    let input: EventInput = serde_json::from_value(body(&bytes)?)
        .map_err(|e| Failure::new(StatusCode::BAD_REQUEST, "invalid", e.to_string()))?;
    if instance.finished() {
        return Err(Failure::new(
            StatusCode::CONFLICT,
            "instance_finished",
            "the instance has ended",
        ));
    }
    let kind = input.kind.trim();
    if kind.is_empty() || kind.len() > crate::workflows::MAX_STEP_NAME {
        return Err(Failure::new(
            StatusCode::BAD_REQUEST,
            "invalid",
            "type has 1–256 characters",
        ));
    }
    let payload = input.payload.to_string();
    if payload.len() > crate::workflows::MAX_JSON {
        return Err(Failure::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            "too_large",
            "payload is larger than 1 MiB",
        ));
    }
    state
        .runners
        .add_event(instance.id, kind, &payload, crate::clock::now())
        .await?;
    state.runner_hub.kick();
    Ok(StatusCode::NO_CONTENT)
}
