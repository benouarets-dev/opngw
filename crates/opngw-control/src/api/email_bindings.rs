//! The control plane's bindings API for `email` bindings (ADR-0108 §8), next to the workflow
//! bindings of ADR-0091 on the bindings listener. The runner's bindings proxy names the
//! environment in the path and proves it with the environment's email token
//! (`opngw-email-token`, which only the proxy holds); the binding's limits come from the
//! environment's live deployment. Messages go through the send core of the HTTPS API. Answers
//! and errors are in the bindings RPC's shape (ADR-0083).

use axum::extract::{DefaultBodyLimit, Path, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use opngw_core::manifest::{EmailPolicy, ResourceKind};
use ring::digest::{SHA256, digest};
use serde_json::{Value, json};
use uuid::Uuid;

use super::email::{
    Accepted, Content, Origin, Refused, SendInput, deprecated, idempotency_key, legacy_refusal,
    message_view, submit,
};
use super::email_sending::{SendRawInput, cause_of, send_result};
use super::{ApiError, AppStateRef};
use crate::store::EventQuery;

/// Header that carries the error code (ADR-0083).
const ERROR_HEADER: &str = "x-opngw-error";
/// The environment's email token: the bindings proxy sends it; no component receives it.
pub const EMAIL_SECRET: &str = "opngw-email-token";

/// The email bindings' routes (merged into the bindings API's router).
pub fn router(state: AppStateRef) -> Router {
    let root = "/v1/environments/{application}/{environment}/email/{name}";
    let base = "/v1/environments/{application}/{environment}/email/{name}/messages";
    Router::new()
        .route(&format!("{root}/send"), post(send_builder))
        .route(&format!("{root}/send_raw"), post(send_raw))
        .route(base, post(send))
        .route(&format!("{base}/{{id}}"), get(status))
        .layer(DefaultBodyLimit::max(2 * crate::email::MAX_MESSAGE_BYTES))
        .with_state(state)
}

/// An error answer of the bindings RPC: `{"error": {"code", "message"}}` and `x-opngw-error`.
#[derive(Debug)]
struct Failure {
    status: StatusCode,
    code: &'static str,
    message: String,
    retry_after: Option<u64>,
}

impl Failure {
    fn new(status: StatusCode, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status,
            code,
            message: message.into(),
            retry_after: None,
        }
    }
}

impl From<ApiError> for Failure {
    fn from(e: ApiError) -> Self {
        let code = match e.code {
            "bad_request" => "invalid",
            "not_found" => "message_not_found",
            other => other,
        };
        Self {
            status: e.status,
            code,
            message: e.message,
            retry_after: None,
        }
    }
}

impl From<Refused> for Failure {
    fn from(r: Refused) -> Self {
        let mut failure = Self::from(r.error);
        failure.retry_after = r.retry_after;
        failure
    }
}

impl From<crate::store::StoreError> for Failure {
    fn from(e: crate::store::StoreError) -> Self {
        Self::from(ApiError::from(e))
    }
}

impl IntoResponse for Failure {
    fn into_response(self) -> Response {
        let mut response = (
            self.status,
            [(ERROR_HEADER, self.code)],
            Json(json!({ "error": { "code": self.code, "message": self.message } })),
        )
            .into_response();
        if let Some(after) = self.retry_after
            && let Ok(value) = HeaderValue::from_str(&after.to_string())
        {
            response.headers_mut().insert(header::RETRY_AFTER, value);
        }
        response
    }
}

fn digest_of(text: &str) -> ring::digest::Digest {
    digest(&SHA256, text.as_bytes())
}

/// Checks the caller's token; the tenant and the binding's limits from the live deployment.
async fn binding(
    state: &AppStateRef,
    headers: &HeaderMap,
    (application, environment, name): (Uuid, &str, &str),
) -> Result<(Uuid, EmailPolicy), Failure> {
    let denied = || {
        Failure::new(
            StatusCode::UNAUTHORIZED,
            "denied",
            "the environment's email token was not accepted; redeploy the environment",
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
        .app_secret_value(application, environment, EMAIL_SECRET)
        .await?
        .ok_or_else(denied)?;
    let expected =
        crate::hosting::open_secret(vault, application, environment, EMAIL_SECRET, &sealed)
            .ok()
            .and_then(|v| String::from_utf8(v).ok())
            .ok_or_else(denied)?;
    if digest_of(given).as_ref() != digest_of(&expected).as_ref() {
        return Err(denied());
    }
    let not_found = || {
        Failure::new(
            StatusCode::NOT_FOUND,
            "binding_not_found",
            format!("{environment} has no live deployment with the email binding {name}"),
        )
    };
    let d = state
        .hosting
        .live_app_deployment(application, environment)
        .await?
        .ok_or_else(not_found)?;
    let manifest = opngw_core::manifest::parse(&d.manifest).map_err(|_| not_found())?;
    let policy = manifest
        .resources
        .get(name)
        .filter(|spec| spec.kind == ResourceKind::Email)
        .map(|spec| spec.email.clone().unwrap_or_default())
        .ok_or_else(not_found)?;
    Ok((d.tenant_id, policy))
}

/// The binding's error of a refused send: Cloudflare's `E_…` code (ADR-0117 §3, §4).
fn binding_failure(refused: Refused) -> Failure {
    let cause = cause_of(&refused.error);
    let Refused { error, retry_after } = refused;
    Failure {
        status: cause.status,
        code: cause.binding,
        message: error.message,
        retry_after,
    }
}

/// `200 {"message_id", "queued", "suppressed_recipients"}` (`Idempotent-Replayed: true` on a
/// replay).
fn sent(accepted: &Accepted) -> Response {
    let result = send_result(accepted);
    let mut response = Json(json!({
        "message_id": result.message_id,
        "queued": result.queued,
        "suppressed_recipients": result.suppressed_recipients,
    }))
    .into_response();
    if accepted.replayed {
        response
            .headers_mut()
            .insert("idempotent-replayed", HeaderValue::from_static("true"));
    }
    response
}

async fn send_as_binding(
    state: &AppStateRef,
    headers: &HeaderMap,
    (application, environment, name): (Uuid, &str, &str),
    content: impl FnOnce() -> Result<Content, Failure>,
    bytes: &[u8],
) -> Result<Response, Failure> {
    let (tenant, policy) = binding(state, headers, (application, environment, name)).await?;
    let content = content()?;
    let idempotency = idempotency_key(headers).map_err(|e| binding_failure(e.into()))?;
    let org = state
        .store
        .tenant(tenant)
        .await?
        .ok_or_else(|| Failure::new(StatusCode::NOT_FOUND, "binding_not_found", "no tenant"))?
        .organization_id;
    let accepted = submit(
        state,
        (tenant, org),
        Origin::Binding {
            application,
            environment,
            binding: name,
            policy: &policy,
        },
        content,
        (idempotency, digest(&SHA256, bytes).as_ref().to_vec()),
    )
    .await
    .map_err(binding_failure)?;
    Ok(sent(&accepted))
}

fn validation(message: String) -> Failure {
    Failure::new(StatusCode::BAD_REQUEST, "E_VALIDATION_ERROR", message)
}

/// `POST …/send`: Cloudflare's builder (ADR-0117 §1, §4) → `200 {"message_id", …}`; errors
/// carry Cloudflare's `E_…` codes.
async fn send_builder(
    State(state): State<AppStateRef>,
    headers: HeaderMap,
    Path((application, environment, name)): Path<(Uuid, String, String)>,
    bytes: axum::body::Bytes,
) -> Result<Response, Failure> {
    let content = || {
        let input: SendInput = serde_json::from_slice(&bytes)
            .map_err(|e| validation(format!("invalid message: {e}")))?;
        if input.raw.is_some() {
            return Err(validation(
                "raw is not a field of send; use send_raw".into(),
            ));
        }
        Ok(Content::Input(Box::new(input)))
    };
    send_as_binding(
        &state,
        &headers,
        (application, &environment, &name),
        content,
        &bytes,
    )
    .await
}

/// `POST …/send_raw`: `{from, recipients, mime_message}` (Cloudflare's `EmailMessage`).
async fn send_raw(
    State(state): State<AppStateRef>,
    headers: HeaderMap,
    Path((application, environment, name)): Path<(Uuid, String, String)>,
    bytes: axum::body::Bytes,
) -> Result<Response, Failure> {
    let content = || {
        let input: SendRawInput = serde_json::from_slice(&bytes)
            .map_err(|e| validation(format!("invalid message: {e}")))?;
        Ok(Content::Raw {
            from: input.from,
            to: input.recipients,
            raw: input.mime_message.into_bytes(),
        })
    };
    send_as_binding(
        &state,
        &headers,
        (application, &environment, &name),
        content,
        &bytes,
    )
    .await
}

/// Deprecated (removed in 0.3.0; `…/send` and `…/send_raw`): `POST …/messages`: the send API's
/// body or a raw message (`from`, `to`, `raw`), optionally with `Idempotency-Key` → `202`
/// (`200` on a replay) with the message.
async fn send(
    State(state): State<AppStateRef>,
    headers: HeaderMap,
    Path((application, environment, name)): Path<(Uuid, String, String)>,
    bytes: axum::body::Bytes,
) -> Result<Response, Failure> {
    let (tenant, policy) = binding(&state, &headers, (application, &environment, &name)).await?;
    let input: SendInput = serde_json::from_slice(&bytes).map_err(|e| {
        Failure::new(
            StatusCode::BAD_REQUEST,
            "invalid",
            format!("invalid message: {e}"),
        )
    })?;
    let idempotency = idempotency_key(&headers)?;
    let org = state
        .store
        .tenant(tenant)
        .await?
        .ok_or_else(|| Failure::new(StatusCode::NOT_FOUND, "binding_not_found", "no tenant"))?
        .organization_id;
    let accepted = submit(
        &state,
        (tenant, org),
        Origin::Binding {
            application,
            environment: &environment,
            binding: &name,
            policy: &policy,
        },
        Content::Input(Box::new(input)),
        (idempotency, digest(&SHA256, &bytes).as_ref().to_vec()),
    )
    .await
    .map_err(legacy_refusal)?;
    Ok(deprecated(
        super::email::accepted_response(accepted),
        &format!("/v1/environments/{application}/{environment}/email/{name}/send"),
    ))
}

/// `GET …/messages/{id}`: a message this binding sent, with its delivery events.
async fn status(
    State(state): State<AppStateRef>,
    headers: HeaderMap,
    Path((application, environment, name, id)): Path<(Uuid, String, String, String)>,
) -> Result<Json<Value>, Failure> {
    let (tenant, _) = binding(&state, &headers, (application, &environment, &name)).await?;
    let missing = || {
        Failure::new(
            StatusCode::NOT_FOUND,
            "message_not_found",
            format!("no message {id}"),
        )
    };
    let id: Uuid = id.parse().map_err(|_| missing())?;
    let email = state
        .email
        .as_deref()
        .ok_or_else(|| ApiError::unavailable("email sending is not configured ([email])"))?;
    let found = email
        .store
        .email_message(tenant, id)
        .await?
        .filter(|m| {
            m.application_id == Some(application)
                && m.environment.as_deref() == Some(environment.as_str())
                && m.binding.as_deref() == Some(name.as_str())
        })
        .ok_or_else(missing)?;
    let (events, _) = email
        .store
        .email_events(
            tenant,
            &EventQuery {
                message: Some(id),
                ..EventQuery::default()
            },
            0,
            100,
        )
        .await?;
    let mut value = serde_json::to_value(message_view(found))
        .map_err(|e| Failure::new(StatusCode::INTERNAL_SERVER_ERROR, "internal", e.to_string()))?;
    value["events"] = events
        .into_iter()
        .rev()
        .map(|e| {
            json!({
                "id": e.id,
                "type": e.kind,
                "recipient": e.recipient,
                "detail": e.detail,
                "created_at": crate::clock::format(e.created_at),
            })
        })
        .collect();
    Ok(Json(value))
}
