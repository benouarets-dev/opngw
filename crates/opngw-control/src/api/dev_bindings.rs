//! The bindings of a real environment for `opngw dev --remote` (ADR-0124 §10): one call of the
//! bindings RPC (version 1) is relayed over the `BindingCalls` stream to the runner of the
//! environment's live deployment, which sends it to its bindings proxy on the environment's socket
//! as an isolate of the environment would. The proxy holds the credentials; the caller gets the
//! proxy's answer and never a credential.
//!
//! The caller needs the deploy permission (with it they could deploy code that makes the same
//! calls). `production` is only used when the caller names it explicitly (`--remote-env
//! production` sends [`ALLOW_PRODUCTION`]). Durable Objects and containers stay local, and the
//! PostgreSQL accessor is refused (its connection values are the environment's, for its own
//! network). Every error carries its code in `x-opngw-error`, so a client tells this endpoint's
//! `404` apart from an installation without it.

use std::time::{Duration, Instant};

use axum::Router;
use axum::body::Body;
use axum::extract::{Path, Request, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::any;
use http_body_util::BodyExt;
use opngw_proto::runner::{BindingCall, BindingHeader};
use serde_json::json;
use uuid::Uuid;

use super::config::{audit, tenant_scope};
use super::{ApiError, AppStateRef, Authed};
use crate::domain::Permission;

/// Largest body of a call, each way.
pub const MAX_BODY: usize = 4 << 20;
/// The longest a call may take on the runner (a media transform takes up to 120 s).
const CALL_TIMEOUT: Duration = Duration::from_secs(120);
/// What the control plane waits beyond it for the runner's answer.
const ANSWER_GRACE: Duration = Duration::from_secs(10);
/// Most headers passed on, and the longest value.
const MAX_HEADERS: usize = 64;
const MAX_HEADER_VALUE: usize = 8 * 1024;
/// Header of the caller that names `production` explicitly.
pub const ALLOW_PRODUCTION: &str = "x-opngw-allow-production";
/// Header that carries the error code of every error answer (also of `HEAD`, which has no body).
const ERROR_HEADER: &str = "x-opngw-error";
/// Paths the relay never passes on: Durable Objects and their containers stay local, and the
/// PostgreSQL accessor answers with connection values.
const LOCAL_ONLY: [&str; 3] = ["objects", "containers", "postgres"];
/// Request headers never passed on: hop-by-hop, the caller's credentials and the proxies' own.
const DROPPED: [&str; 16] = [
    "host",
    "authorization",
    "cookie",
    "connection",
    "keep-alive",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "content-length",
    "forwarded",
    "x-real-ip",
    "origin",
    ALLOW_PRODUCTION,
];
/// Answer headers never passed back.
const DROPPED_ANSWER: [&str; 6] = [
    "connection",
    "keep-alive",
    "transfer-encoding",
    "upgrade",
    "content-length",
    "trailer",
];

pub(super) fn routes() -> Router<AppStateRef> {
    Router::new().route(
        "/tenants/{tenant}/applications/{id}/environments/{environment}/bindings/v1/{*rest}",
        any(relay),
    )
}

/// An error answer in the bindings RPC's form, `{"error": {"code", "message"}}`, with the code in
/// `x-opngw-error`.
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
    fn from(error: ApiError) -> Self {
        Self {
            status: error.status,
            code: error.code,
            message: error.message,
        }
    }
}

impl From<crate::store::StoreError> for Failure {
    fn from(error: crate::store::StoreError) -> Self {
        ApiError::from(error).into()
    }
}

impl IntoResponse for Failure {
    fn into_response(self) -> Response {
        let mut response = (
            self.status,
            axum::Json(json!({ "error": { "code": self.code, "message": self.message } })),
        )
            .into_response();
        response
            .headers_mut()
            .insert(ERROR_HEADER, HeaderValue::from_static(self.code));
        response
    }
}

/// Relays one call of the bindings RPC (`/v1/{rest}` with its query) to the environment's
/// bindings proxy; needs the deploy permission, audited `application.binding_call`.
#[utoipa::path(
    method(get, head, post, put, patch, delete),
    path = "/api/v1/tenants/{tenant}/applications/{id}/environments/{environment}/bindings/v1/{rest}",
    tag = "applications",
    params(("tenant" = Uuid, Path), ("id" = Uuid, Path), ("environment" = String, Path),
        ("rest" = String, Path, description = "The bindings RPC path after `/v1/`, e.g. `bindings` or `kv/CACHE/keys/a`"),
        ("x-opngw-allow-production" = Option<String>, Header, description = "`1`: the caller names `production` explicitly (`opngw dev --remote-env production`)")),
    request_body(content = Vec<u8>, description = "The call's body, at most 4 MiB", content_type = "application/octet-stream"),
    responses(
        (status = 200, description = "The bindings proxy's answer, whatever its status, headers and body (at most 4 MiB)"),
        (status = 403, description = "forbidden, csrf (a console session from another origin), or production_not_named"),
        (status = 404, description = "not_found: the application (x-opngw-error carries the code of every error)"),
        (status = 409, description = "not_deployed (no live deployment) or not_bound (no bindings on its runner)"),
        (status = 413, description = "too_large"),
        (status = 501, description = "not_supported: Durable Objects, containers and the PostgreSQL accessor stay local"),
        (status = 502, description = "unavailable (the runner could not reach its bindings proxy) or too_large (the answer)"),
        (status = 503, description = "runner_unavailable: the runner takes no binding calls (not connected, or an older agent)"),
        (status = 504, description = "timeout")))]
pub async fn relay(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id, environment, rest)): Path<(Uuid, Uuid, String, String)>,
    request: Request,
) -> Response {
    match relay_call(&state, &authed, (tenant, id, &environment, &rest), request).await {
        Ok(response) => response,
        Err(failure) => failure.into_response(),
    }
}

async fn relay_call(
    state: &AppStateRef,
    authed: &Authed,
    (tenant, id, environment, rest): (Uuid, Uuid, &str, &str),
    request: Request,
) -> Result<Response, Failure> {
    let (org, scope) = tenant_scope(state, authed, tenant).await?;
    authed.require(Permission::ConfigDeploy, scope)?;
    state
        .applications
        .application(tenant, id)
        .await?
        .ok_or_else(ApiError::not_found)?;
    let (parts, body) = request.into_parts();
    // Some calls of the bindings RPC change state with GET (a queue's pull leases messages): a
    // console session counts only from the console's own origin, whatever the method.
    if !bearer(&parts.headers) && !same_origin(state, &parts.headers) {
        return Err(Failure::new(
            StatusCode::FORBIDDEN,
            "csrf",
            "cross-origin request rejected",
        ));
    }
    if environment == "production" && !named(&parts.headers) {
        return Err(Failure::new(
            StatusCode::FORBIDDEN,
            "production_not_named",
            "production's bindings are used only when it is named explicitly \
             (opngw dev --remote --remote-env production)",
        ));
    }
    let kind = rest.split('/').next().unwrap_or_default();
    if LOCAL_ONLY.contains(&kind) || rest.split('/').any(|s| s == ".." || s == ".") {
        return Err(Failure::new(
            StatusCode::NOT_IMPLEMENTED,
            "not_supported",
            format!("/v1/{kind} stays local with --remote (opngw ADR-0124 §10)"),
        ));
    }
    let deployment = state
        .hosting
        .live_app_deployment(id, environment)
        .await?
        .ok_or_else(|| {
            Failure::new(
                StatusCode::CONFLICT,
                "not_deployed",
                format!("{environment} has no live deployment"),
            )
        })?;
    let body = http_body_util::Limited::new(body, MAX_BODY)
        .collect()
        .await
        .map_err(|_| {
            Failure::new(
                StatusCode::PAYLOAD_TOO_LARGE,
                "too_large",
                "a binding call's body has at most 4 MiB",
            )
        })?
        .to_bytes();
    let path = match query(parts.uri.query()) {
        Some(query) => format!("/v1/{rest}?{query}"),
        None => format!("/v1/{rest}"),
    };
    let call = BindingCall {
        id: String::new(),
        application: id.to_string(),
        environment: environment.to_owned(),
        method: parts.method.as_str().to_owned(),
        path,
        headers: headers(&parts.headers),
        body: body.to_vec(),
        timeout_ms: u64::try_from(CALL_TIMEOUT.as_millis()).unwrap_or(u64::MAX),
    };
    let started = Instant::now();
    let outcome = answer(state, deployment.node_id, call, &parts.method).await;
    let (status, code) = match &outcome {
        Ok(response) => (response.status().as_u16(), None),
        Err(failure) => (failure.status.as_u16(), Some(failure.code)),
    };
    let entry = audit(
        authed,
        org,
        tenant,
        "application.binding_call",
        format!("application:{id}/{environment}/bindings/{}", binding(rest)),
    )
    .after(json!({
        "method": parts.method.as_str(),
        "path": format!("/v1/{rest}").chars().take(256).collect::<String>(),
        "status": status,
        "error": code,
        "duration_ms": u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
    }));
    state.store.record_audit(entry).await?;
    outcome
}

fn bearer(headers: &HeaderMap) -> bool {
    headers
        .get(axum::http::header::AUTHORIZATION)
        .is_some_and(|v| v.as_bytes().starts_with(b"Bearer "))
}

fn same_origin(state: &AppStateRef, headers: &HeaderMap) -> bool {
    headers
        .get(axum::http::header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|o| o == state.origin)
}

/// `--remote-env production` sends `x-opngw-allow-production: 1`.
fn named(headers: &HeaderMap) -> bool {
    headers
        .get(ALLOW_PRODUCTION)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| matches!(v.trim(), "1" | "true"))
}

/// `{kind}/{name}` of a call (`bindings` for the discovery).
fn binding(rest: &str) -> String {
    let mut segments = rest.split('/');
    let kind = segments.next().unwrap_or_default();
    match segments.next() {
        Some(name) if !name.is_empty() => format!("{kind}/{name}"),
        _ => kind.to_owned(),
    }
    .chars()
    .take(200)
    .collect()
}

/// The query without the management API's own `api-version`.
fn query(query: Option<&str>) -> Option<String> {
    let kept: Vec<&str> = query?
        .split('&')
        .filter(|pair| {
            !pair.is_empty() && *pair != "api-version" && !pair.starts_with("api-version=")
        })
        .collect();
    (!kept.is_empty()).then(|| kept.join("&"))
}

fn headers(headers: &HeaderMap) -> Vec<BindingHeader> {
    headers
        .iter()
        .filter(|(name, value)| {
            let name = name.as_str();
            !DROPPED.contains(&name)
                && !name.starts_with("x-forwarded-")
                && !name.starts_with("sec-")
                && value.len() <= MAX_HEADER_VALUE
        })
        .filter_map(|(name, value)| {
            Some(BindingHeader {
                name: name.as_str().to_owned(),
                value: value.to_str().ok()?.to_owned(),
            })
        })
        .take(MAX_HEADERS)
        .collect()
}

/// Sends the call to the runner and turns its answer into the response.
async fn answer(
    state: &AppStateRef,
    node: Uuid,
    call: BindingCall,
    method: &Method,
) -> Result<Response, Failure> {
    let answer = state
        .runner_hub
        .binding_call(node, call, CALL_TIMEOUT + ANSWER_GRACE)
        .await
        .map_err(|e| {
            if e == crate::runner::BINDING_CALLS_MISSING {
                Failure::new(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "runner_unavailable",
                    "the environment's runner takes no binding calls (not connected, or an agent \
                     without BindingCalls)",
                )
            } else if e.contains("in time") {
                Failure::new(StatusCode::GATEWAY_TIMEOUT, "timeout", e)
            } else {
                Failure::new(StatusCode::SERVICE_UNAVAILABLE, "runner_unavailable", e)
            }
        })?;
    if !answer.error.is_empty() || answer.status == 0 {
        return Err(runner_error(&answer.error));
    }
    if answer.body.len() > MAX_BODY {
        return Err(Failure::new(
            StatusCode::BAD_GATEWAY,
            "too_large",
            "the answer has more than 4 MiB",
        ));
    }
    let status = u16::try_from(answer.status)
        .ok()
        .and_then(|s| StatusCode::from_u16(s).ok())
        .ok_or_else(|| Failure::new(StatusCode::BAD_GATEWAY, "unavailable", "invalid status"))?;
    let mut response = if *method == Method::HEAD {
        Response::new(Body::empty())
    } else {
        Response::new(Body::from(answer.body))
    };
    *response.status_mut() = status;
    for header in answer.headers {
        if DROPPED_ANSWER.contains(&header.name.to_ascii_lowercase().as_str()) {
            continue;
        }
        if let (Ok(name), Ok(value)) = (
            HeaderName::from_bytes(header.name.as_bytes()),
            HeaderValue::from_str(&header.value),
        ) {
            response.headers_mut().append(name, value);
        }
    }
    Ok(response)
}

/// The runner's error as an answer.
fn runner_error(error: &str) -> Failure {
    match error {
        "not_bound" => Failure::new(
            StatusCode::CONFLICT,
            "not_bound",
            "the environment has no bindings on its runner yet",
        ),
        "unsupported" => Failure::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "runner_unavailable",
            "the environment's runner has no bindings proxy",
        ),
        "timeout" => Failure::new(
            StatusCode::GATEWAY_TIMEOUT,
            "timeout",
            "the bindings proxy did not answer in time",
        ),
        "too_large" => Failure::new(
            StatusCode::BAD_GATEWAY,
            "too_large",
            "the answer has more than 4 MiB",
        ),
        "" => Failure::new(StatusCode::BAD_GATEWAY, "unavailable", "no answer"),
        other => Failure::new(StatusCode::BAD_GATEWAY, "unavailable", other),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_management_version_is_not_passed_on() {
        assert_eq!(query(None), None);
        assert_eq!(query(Some("api-version=1")), None);
        assert_eq!(
            query(Some("api-version=1&prefix=a%2F&limit=2")).as_deref(),
            Some("prefix=a%2F&limit=2")
        );
        assert_eq!(query(Some("cursor=x")).as_deref(), Some("cursor=x"));
    }

    #[test]
    fn credentials_and_hop_by_hop_headers_stay_behind() {
        let mut map = HeaderMap::new();
        for (name, value) in [
            ("authorization", "Bearer secret"),
            ("cookie", "s=1"),
            ("host", "control"),
            ("x-forwarded-for", "10.0.0.1"),
            ("x-opngw-allow-production", "1"),
            ("content-type", "application/json"),
            ("x-opngw-session", "abc"),
        ] {
            map.insert(
                HeaderName::from_static(name),
                HeaderValue::from_static(value),
            );
        }
        let kept: Vec<(String, String)> = headers(&map)
            .into_iter()
            .map(|h| (h.name, h.value))
            .collect();
        assert_eq!(
            kept,
            vec![
                ("content-type".to_owned(), "application/json".to_owned()),
                ("x-opngw-session".to_owned(), "abc".to_owned()),
            ]
        );
    }

    #[test]
    fn calls_are_audited_by_binding() {
        assert_eq!(binding("bindings"), "bindings");
        assert_eq!(binding("kv/CACHE/keys/a"), "kv/CACHE");
        assert_eq!(binding("sqlite/DB/query"), "sqlite/DB");
    }

    #[test]
    fn production_needs_its_name() {
        let mut map = HeaderMap::new();
        assert!(!named(&map));
        map.insert(ALLOW_PRODUCTION, HeaderValue::from_static("0"));
        assert!(!named(&map));
        map.insert(ALLOW_PRODUCTION, HeaderValue::from_static("1"));
        assert!(named(&map));
    }

    #[test]
    fn runner_errors_keep_their_codes() {
        assert_eq!(runner_error("not_bound").status, StatusCode::CONFLICT);
        assert_eq!(runner_error("timeout").status, StatusCode::GATEWAY_TIMEOUT);
        assert_eq!(runner_error("unreachable: gone").code, "unavailable");
    }
}
