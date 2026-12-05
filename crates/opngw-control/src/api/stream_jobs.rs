//! The transcoders' job API (ADR-0131 §5): a running job's container reads its input and writes
//! its files and outcome with the job's token (`Authorization: Bearer`, only the SHA-256 is
//! stored; it stops working when the job ends).
//!
//! - `GET …/jobs/{id}/input`, `GET …/jobs/{id}/watermark`
//! - `PUT …/jobs/{id}/files/{path}`: `manifest/<file>` and `thumbnail.jpg` (transcode),
//!   `downloads/default.mp4` (download), `media/output` (media)
//! - `POST …/jobs/{id}/progress` `{"pct"}`, `POST …/jobs/{id}/result` `{"ok", …}`

use axum::body::Body;
use axum::extract::{DefaultBodyLimit, Path, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use serde_json::Value;

use super::AppStateRef;
use crate::store::stream::{Job, StreamDb};
use crate::stream::{self as core};

/// The public job routes (nested below `/api/v1`).
pub(super) fn public_routes() -> Router<AppStateRef> {
    Router::new()
        .route("/stream/jobs/{id}/input", get(input))
        .route("/stream/jobs/{id}/watermark", get(watermark))
        .route(
            "/stream/jobs/{id}/files/{*path}",
            put(file).layer(DefaultBodyLimit::disable()),
        )
        .route("/stream/jobs/{id}/progress", post(progress))
        .route("/stream/jobs/{id}/result", post(result))
}

fn denied() -> Response {
    (StatusCode::UNAUTHORIZED, "the job token was not accepted").into_response()
}

#[allow(clippy::result_large_err)] // the refusal is the answer
/// The running job the token belongs to.
async fn job(
    state: &AppStateRef,
    id: &str,
    headers: &HeaderMap,
) -> Result<(StreamDb, Job), Response> {
    let token = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .ok_or_else(denied)?;
    let db = core::db(state).map_err(|_| denied())?;
    let job = db
        .job(id)
        .await
        .ok()
        .flatten()
        .filter(|j| j.state == "running")
        .ok_or_else(denied)?;
    let given = core::digest_hex(token);
    if !subtle_eq(given.as_bytes(), job.token_hash.as_bytes()) {
        return Err(denied());
    }
    Ok((db, job))
}

fn subtle_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Streams an object of the job's tenant.
async fn object(state: &AppStateRef, job: &Job, key: &str) -> Response {
    let Ok((client, bucket)) = core::bucket(state, job.tenant).await else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    match client.get(&bucket, key).await {
        Ok(Some(response)) => {
            let length = response.headers().get(header::CONTENT_LENGTH).cloned();
            let mut answer = Response::new(Body::new(response.into_body()));
            if let Some(length) = length {
                answer.headers_mut().insert(header::CONTENT_LENGTH, length);
            }
            answer
        }
        Ok(None) => StatusCode::NOT_FOUND.into_response(),
        Err(_) => StatusCode::BAD_GATEWAY.into_response(),
    }
}

async fn input(
    State(state): State<AppStateRef>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Response {
    let (_, job) = match job(&state, &id, &headers).await {
        Ok(found) => found,
        Err(response) => return response,
    };
    let Some(key) = job.input.get("source").and_then(Value::as_str) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    object(&state, &job, key).await
}

async fn watermark(
    State(state): State<AppStateRef>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Response {
    let (_, job) = match job(&state, &id, &headers).await {
        Ok(found) => found,
        Err(response) => return response,
    };
    let Some(uid) = job.input.get("watermark").and_then(Value::as_str) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    object(&state, &job, &format!("watermarks/{uid}")).await
}

/// Where a job may write `path`.
fn target(job: &Job, path: &str) -> Option<String> {
    let file_ok = |f: &str| {
        !f.is_empty()
            && f.len() <= 128
            && !f.starts_with('.')
            && f.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    };
    match (job.kind.as_str(), path) {
        ("media", "media/output") => Some(format!("media/{}/output", job.id)),
        ("download", "downloads/default.mp4") => {
            Some(core::object_key(job.video_uid.as_deref()?, path))
        }
        ("transcode", "thumbnail.jpg") => Some(core::object_key(job.video_uid.as_deref()?, path)),
        ("transcode", _) => {
            let file = path.strip_prefix("manifest/")?;
            file_ok(file)
                .then(|| core::object_key(job.video_uid.as_deref().unwrap_or_default(), path))
        }
        _ => None,
    }
}

async fn file(
    State(state): State<AppStateRef>,
    Path((id, path)): Path<(String, String)>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    let (_, job) = match job(&state, &id, &headers).await {
        Ok(found) => found,
        Err(response) => return response,
    };
    let Some(key) = target(&job, &path) else {
        return (StatusCode::FORBIDDEN, "the job may not write this file").into_response();
    };
    let Ok((client, bucket)) = core::bucket(&state, job.tenant).await else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let content_type = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    match core::worker::store_body(
        &client,
        &bucket,
        &key,
        content_type.as_deref(),
        body,
        core::MAX_VIDEO_BYTES,
    )
    .await
    {
        Ok(_) => StatusCode::NO_CONTENT.into_response(),
        Err(e) => (StatusCode::BAD_GATEWAY, e).into_response(),
    }
}

async fn progress(
    State(state): State<AppStateRef>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    let (db, job) = match job(&state, &id, &headers).await {
        Ok(found) => found,
        Err(response) => return response,
    };
    let pct = body.get("pct").and_then(Value::as_f64).unwrap_or(0.0);
    match core::jobs::progress(&db, &job, pct).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

async fn result(
    State(state): State<AppStateRef>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    let (db, job) = match job(&state, &id, &headers).await {
        Ok(found) => found,
        Err(response) => return response,
    };
    match core::jobs::finish(&state, &db, &job, &body).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}
