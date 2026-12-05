//! The control plane's bindings API for `stream` and `media` bindings (ADR-0131 §7), next to the
//! email and images bindings on the bindings listener. The runner's bindings proxy names the
//! environment in the path; `stream` calls reach the tenant's videos and carry the environment's
//! Stream token (`opngw-stream-token`, which only the proxy holds); `media` calls reach no
//! stored data. Answers are in the shape of Cloudflare's Workers bindings; errors in the bindings
//! RPC's shape (`{"error": {"code", "message", "status"}}`, `x-opngw-error`), with Cloudflare's
//! numeric code in `status`.
//!
//! `stream` (below `…/stream/{name}`):
//! - `POST upload` `{url, …}`, `POST direct_upload`, `POST clip` `{id, startTimeSeconds,
//!   endTimeSeconds}`, `GET videos` (`limit`, `before`, `beforeComp`, `after`, `afterComp`)
//! - `GET|POST|DELETE videos/{id}`, `POST videos/{id}/token`, `GET|POST|DELETE
//!   videos/{id}/downloads`, `GET videos/{id}/captions`, `PUT|GET|DELETE
//!   videos/{id}/captions/{language}` (WebVTT bodies), `POST
//!   videos/{id}/captions/{language}/generate`
//! - `GET|POST watermarks` (multipart `file` and settings), `GET|DELETE watermarks/{id}`
//!
//! `media`: `POST …/media/{name}/transform`, multipart `options` (`{"transform", "output"}`)
//! and `input` (at most 100 MB) → the output with its content type, after a transcoder job of at
//! most 60 seconds.
// Cloudflare's numbers are JSON floats; seconds and minutes fit an i64.
#![allow(clippy::cast_possible_truncation, clippy::doc_markdown)]

use std::collections::HashMap;
use std::time::Duration;

use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Multipart, Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, post};
use axum::{Json, Router};
use opngw_core::manifest::ResourceKind;
use ring::digest::{SHA256, digest};
use serde_json::{Map, Value, json};
use uuid::Uuid;

use super::AppStateRef;
use super::stream::{self as rest, StreamError};
use crate::stream::{self as core, Video};

/// The environment's Stream token: the bindings proxy sends it; no component receives it.
pub const STREAM_SECRET: &str = "opngw-stream-token";
/// Header that carries the error code (ADR-0083).
const ERROR_HEADER: &str = "x-opngw-error";
/// Largest media input (Cloudflare's 100 MB).
pub const MAX_MEDIA_INPUT: usize = 100 * 1000 * 1000;
/// Time for a media transformation.
const MEDIA_TIMEOUT: Duration = Duration::from_secs(90);

/// The stream and media bindings' routes (merged into the bindings API's router).
pub fn router(state: AppStateRef) -> Router {
    let stream = "/v1/environments/{application}/{environment}/stream/{name}";
    Router::new()
        .route(&format!("{stream}/{{*rest}}"), any(stream_call))
        .route(
            "/v1/environments/{application}/{environment}/media/{name}/transform",
            post(media_transform),
        )
        .layer(DefaultBodyLimit::max(MAX_MEDIA_INPUT + (4 << 20)))
        .with_state(state)
}

/// An error answer of the bindings RPC.
#[derive(Debug)]
struct Failure {
    status: StatusCode,
    code: String,
    message: String,
    number: u32,
}

impl Failure {
    fn new(status: StatusCode, code: &str, number: u32, message: impl Into<String>) -> Self {
        Self {
            status,
            code: code.to_owned(),
            message: message.into(),
            number,
        }
    }
}

impl From<StreamError> for Failure {
    fn from(e: StreamError) -> Self {
        let code = match e.status {
            StatusCode::BAD_REQUEST => "stream_bad_request",
            StatusCode::NOT_FOUND => "stream_not_found",
            StatusCode::FORBIDDEN | StatusCode::UNAUTHORIZED => "stream_forbidden",
            StatusCode::PAYLOAD_TOO_LARGE => "stream_max_file_size",
            StatusCode::TOO_MANY_REQUESTS => "stream_rate_limited",
            _ => "stream_internal",
        };
        Self::new(e.status, code, e.code, e.message)
    }
}

impl From<crate::store::StoreError> for Failure {
    fn from(e: crate::store::StoreError) -> Self {
        StreamError::from(e).into()
    }
}

impl IntoResponse for Failure {
    fn into_response(self) -> Response {
        let mut response = (
            self.status,
            Json(json!({ "error": {
                "code": self.code, "message": self.message, "status": self.number,
            }})),
        )
            .into_response();
        if let Ok(value) = HeaderValue::from_str(&self.code) {
            response.headers_mut().insert(ERROR_HEADER, value);
        }
        response
    }
}

fn not_found_binding(environment: &str, kind: &str, name: &str) -> Failure {
    Failure::new(
        StatusCode::NOT_FOUND,
        "binding_not_found",
        10005,
        format!("{environment} has no live deployment with the {kind} binding {name}"),
    )
}

/// The tenant (and its organization) whose live deployment has the binding `name` of `kind`.
async fn binding(
    state: &AppStateRef,
    (application, environment, name): (Uuid, &str, &str),
    kind: ResourceKind,
) -> Result<(Uuid, Uuid), Failure> {
    let label = if kind == ResourceKind::Stream {
        "stream"
    } else {
        "media"
    };
    let d = state
        .hosting
        .live_app_deployment(application, environment)
        .await?
        .ok_or_else(|| not_found_binding(environment, label, name))?;
    let manifest = opngw_core::manifest::parse(&d.manifest)
        .map_err(|_| not_found_binding(environment, label, name))?;
    if !manifest
        .resources
        .get(name)
        .is_some_and(|spec| spec.kind == kind)
    {
        return Err(not_found_binding(environment, label, name));
    }
    let org = state
        .store
        .tenant(d.tenant_id)
        .await?
        .map(|t| t.organization_id)
        .ok_or_else(|| not_found_binding(environment, label, name))?;
    Ok((d.tenant_id, org))
}

/// Checks the proxy's Stream token.
async fn check_token(
    state: &AppStateRef,
    headers: &HeaderMap,
    (application, environment): (Uuid, &str),
) -> Result<(), Failure> {
    let denied = || {
        Failure::new(
            StatusCode::UNAUTHORIZED,
            "denied",
            10000,
            "the environment's Stream token was not accepted; redeploy the environment",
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
        .app_secret_value(application, environment, STREAM_SECRET)
        .await?
        .ok_or_else(denied)?;
    let expected =
        crate::hosting::open_secret(vault, application, environment, STREAM_SECRET, &sealed)
            .ok()
            .and_then(|v| String::from_utf8(v).ok())
            .ok_or_else(denied)?;
    if digest(&SHA256, given.as_bytes()).as_ref() != digest(&SHA256, expected.as_bytes()).as_ref() {
        return Err(denied());
    }
    Ok(())
}

fn object(body: &Bytes) -> Result<Map<String, Value>, Failure> {
    if body.iter().all(u8::is_ascii_whitespace) {
        return Ok(Map::new());
    }
    match serde_json::from_slice::<Value>(body) {
        Ok(Value::Object(map)) => Ok(map),
        _ => Err(StreamError::bad_request("the body must be a JSON object").into()),
    }
}

fn base(state: &AppStateRef) -> String {
    core::config(state).playback_base(&state.tenant_origin)
}

fn video_answer(state: &AppStateRef, video: &Video) -> Response {
    Json(video.binding_view(&base(state))).into_response()
}

/// The binding's params use `watermarkId`/`watermark` strings and `expiry` like REST.
fn binding_params(body: &Map<String, Value>) -> Map<String, Value> {
    let mut out = body.clone();
    if let Some(id) = out.remove("watermarkId") {
        out.insert("watermark".into(), id);
    }
    out
}

#[allow(clippy::too_many_lines)] // one dispatch over the binding's calls
async fn stream_call(
    State(state): State<AppStateRef>,
    Path((application, environment, name, path)): Path<(Uuid, String, String, String)>,
    method: Method,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    request: axum::extract::Request,
) -> Response {
    let run = async {
        check_token(&state, &headers, (application, &environment)).await?;
        let (tenant, org) = binding(
            &state,
            (application, &environment, &name),
            ResourceKind::Stream,
        )
        .await?;
        let parts: Vec<&str> = path.split('/').collect();
        let multipart = headers
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|t| t.starts_with("multipart/form-data"));
        if multipart {
            // Only watermarks take a form.
            if method != Method::POST || parts.as_slice() != ["watermarks"] {
                return Err(StreamError::bad_request("only watermarks take a form").into());
            }
            let mut form =
                <Multipart as axum::extract::FromRequest<_>>::from_request(request, &state)
                    .await
                    .map_err(|_| StreamError::bad_request("an invalid form"))?;
            let mut fields = HashMap::new();
            let mut image = None;
            while let Some(field) = form
                .next_field()
                .await
                .map_err(|e| StreamError::bad_request(e.to_string()))?
            {
                let field_name = field.name().unwrap_or_default().to_owned();
                let bytes = field
                    .bytes()
                    .await
                    .map_err(|e| StreamError::bad_request(e.to_string()))?;
                if field_name == "file" {
                    image = Some(bytes);
                } else {
                    fields.insert(field_name, String::from_utf8_lossy(&bytes).into_owned());
                }
            }
            let image =
                image.ok_or_else(|| StreamError::bad_request("the form has no file part"))?;
            let w = rest::make_watermark(&state, tenant, &fields, image, None).await?;
            return Ok(Json(watermark_answer(&w)).into_response());
        }
        let body = axum::body::to_bytes(request.into_body(), 4 << 20)
            .await
            .map_err(|_| StreamError::too_large("the request is too large"))?;
        let db = core::db(&state).map_err(StreamError::from)?;
        let answer = match (&method, parts.as_slice()) {
            (&Method::POST, ["upload"]) => {
                let mut map = binding_params(&object(&body)?);
                if let Some(url) = map.remove("url") {
                    map.insert("input".into(), url);
                }
                let video = rest::create_copy(&state, tenant, &map, None, None, org).await?;
                video_answer(&state, &video)
            }
            (&Method::POST, ["direct_upload"]) => {
                let map = binding_params(&object(&body)?);
                let (result, video) =
                    rest::create_direct_upload(&state, tenant, &map, None, None, org).await?;
                Json(json!({
                    "uploadURL": result["uploadURL"],
                    "id": video.uid,
                    "watermark": result["watermark"],
                    "scheduledDeletion": result["scheduledDeletion"],
                }))
                .into_response()
            }
            (&Method::POST, ["clip"]) => {
                let mut map = binding_params(&object(&body)?);
                if let Some(id) = map.remove("id") {
                    map.insert("clippedFromVideoUID".into(), id);
                }
                let video = rest::create_clip(&state, tenant, &map, None, None, org).await?;
                video_answer(&state, &video)
            }
            (&Method::GET, ["videos"]) => {
                let videos = list(&db, tenant, &query).await?;
                Json(Value::Array(
                    videos
                        .iter()
                        .map(|v| v.binding_view(&base(&state)))
                        .collect(),
                ))
                .into_response()
            }
            (&Method::GET, ["videos", id]) => {
                let video = db
                    .tenant_video(tenant, id)
                    .await?
                    .ok_or_else(|| StreamError::not_found("video"))?;
                video_answer(&state, &video)
            }
            (&Method::POST, ["videos", id]) => {
                let map = binding_params(&object(&body)?);
                let video = rest::change_video(&state, tenant, id, &map, None).await?;
                video_answer(&state, &video)
            }
            (&Method::DELETE, ["videos", id]) => {
                rest::remove_video(&state, tenant, id, None).await?;
                Json(json!({})).into_response()
            }
            (&Method::POST, ["videos", id, "token"]) => {
                let map = object(&body)?;
                let mut options = Map::new();
                if let Some(key) = map.get("signingKey").and_then(Value::as_object) {
                    for field in ["id", "pem"] {
                        if let Some(v) = key.get(field) {
                            options.insert(field.into(), v.clone());
                        }
                    }
                }
                for (from, to) in [("expiresAt", "exp"), ("notBefore", "nbf")] {
                    if let Some(v) = map.get(from).filter(|v| !v.is_null()) {
                        options.insert(to.into(), epoch(v)?);
                    }
                }
                for field in ["downloadable", "accessRules", "flags"] {
                    if let Some(v) = map.get(field) {
                        options.insert(field.into(), v.clone());
                    }
                }
                let token = rest::sign_token(&state, tenant, id, &options).await?;
                Json(json!({ "token": token })).into_response()
            }
            (&Method::GET, ["videos", id, "downloads"]) => {
                let video = db
                    .tenant_video(tenant, id)
                    .await?
                    .ok_or_else(|| StreamError::not_found("video"))?;
                Json(downloads(&state, &video)).into_response()
            }
            (&Method::POST, ["videos", id, "downloads"]) => {
                let map = object(&body)?;
                if map
                    .get("type")
                    .and_then(Value::as_str)
                    .is_some_and(|t| t != "default")
                {
                    return Err(
                        StreamError::bad_request("only the default (MP4) download exists").into(),
                    );
                }
                let video = rest::start_download(&state, tenant, id).await?;
                Json(downloads(&state, &video)).into_response()
            }
            (&Method::DELETE, ["videos", id, "downloads"]) => {
                rest::remove_download(&state, tenant, id).await?;
                Json(json!({})).into_response()
            }
            (&Method::GET, ["videos", id, "captions"]) => {
                let mut list = rest::caption_list(&state, tenant, id).await?;
                if let Some(language) = query.get("language") {
                    list.retain(|l| l == language);
                }
                Json(Value::Array(list.iter().map(|l| caption(l)).collect())).into_response()
            }
            (&Method::PUT, ["videos", id, "captions", language]) => {
                rest::store_caption(&state, tenant, id, language, body).await?;
                Json(caption(language)).into_response()
            }
            (
                &Method::GET,
                ["videos", id, "captions", language] | ["videos", id, "captions", language, "vtt"],
            ) => {
                let bytes = rest::caption_bytes(&state, tenant, id, language).await?;
                ([(header::CONTENT_TYPE, "text/vtt")], bytes).into_response()
            }
            (&Method::DELETE, ["videos", id, "captions", language]) => {
                rest::remove_caption(&state, tenant, id, language).await?;
                Json(json!({})).into_response()
            }
            (&Method::POST, ["videos", _, "captions", _, "generate"]) => {
                return Err(StreamError::bad_request(
                    "generated captions need AI models opngw does not run; upload WebVTT instead",
                )
                .into());
            }
            (&Method::GET, ["watermarks"]) => {
                let list = db.watermarks(tenant).await?;
                Json(Value::Array(list.iter().map(watermark_answer).collect())).into_response()
            }
            (&Method::GET, ["watermarks", id]) => {
                let w = db
                    .watermark(tenant, id)
                    .await?
                    .ok_or_else(|| StreamError::not_found("watermark"))?;
                Json(watermark_answer(&w)).into_response()
            }
            (&Method::DELETE, ["watermarks", id]) => {
                db.delete_watermark(tenant, id, None)
                    .await
                    .map_err(|e| match e {
                        crate::store::StoreError::NotFound => StreamError::not_found("watermark"),
                        other => other.into(),
                    })?;
                Json(json!({})).into_response()
            }
            _ => {
                return Err(Failure::new(
                    StatusCode::NOT_FOUND,
                    "unknown_call",
                    10005,
                    "no such call in bindings RPC v1",
                ));
            }
        };
        Ok::<Response, Failure>(answer)
    };
    run.await.unwrap_or_else(IntoResponse::into_response)
}

/// Seconds since the epoch from a number (seconds) or an RFC 3339 time.
fn epoch(value: &Value) -> Result<Value, Failure> {
    if let Some(n) = value.as_f64() {
        // Milliseconds (a JavaScript Date's getTime) are larger than any date in seconds.
        let seconds = if n > 1e11 { n / 1000.0 } else { n };
        return Ok(json!(seconds.floor() as i64));
    }
    value
        .as_str()
        .and_then(|t| crate::clock::parse(t).ok())
        .map(|t| json!(t.unix_timestamp()))
        .ok_or_else(|| StreamError::bad_request("times are seconds or RFC 3339").into())
}

async fn list(
    db: &crate::store::stream::StreamDb,
    tenant: Uuid,
    query: &HashMap<String, String>,
) -> Result<Vec<Video>, Failure> {
    let time = |name: &str| -> Result<Option<time::OffsetDateTime>, Failure> {
        query
            .get(name)
            .map(|t| {
                crate::clock::parse(t).map_err(|_| {
                    StreamError::bad_request(format!("{name} must be RFC 3339")).into()
                })
            })
            .transpose()
    };
    let limit = query
        .get("limit")
        .and_then(|l| l.parse::<i64>().ok())
        .unwrap_or(1000)
        .clamp(1, 1000);
    let (before, after) = (time("before")?, time("after")?);
    let filter = crate::store::stream::VideoFilter {
        limit: 1000,
        ..Default::default()
    };
    let (videos, _) = db.videos(tenant, &filter).await?;
    let compare = |at: time::OffsetDateTime, bound: time::OffsetDateTime, op: &str| match op {
        "eq" => at == bound,
        "gt" => at > bound,
        "gte" => at >= bound,
        "lt" => at < bound,
        "lte" => at <= bound,
        _ => true,
    };
    let before_op = query.get("beforeComp").map_or("lt", String::as_str);
    let after_op = query.get("afterComp").map_or("gte", String::as_str);
    Ok(videos
        .into_iter()
        .filter(|v| before.is_none_or(|b| compare(v.created_at, b, before_op)))
        .filter(|v| after.is_none_or(|a| compare(v.created_at, a, after_op)))
        .take(usize::try_from(limit).unwrap_or(1000))
        .collect())
}

fn downloads(state: &AppStateRef, video: &Video) -> Value {
    video.download.as_ref().map_or_else(
        || json!({}),
        |status| {
            json!({ "default": {
                "status": status,
                "url": format!("{}/{}/downloads/default.mp4", base(state), video.uid),
                "percentComplete": if status == "ready" { 100.0 } else { 0.0 },
            }})
        },
    )
}

fn caption(language: &str) -> Value {
    json!({ "language": language, "label": language, "generated": false, "status": "ready" })
}

fn watermark_answer(w: &crate::store::stream::Watermark) -> Value {
    let mut value = core::watermark_json(w);
    if let Some(obj) = value.as_object_mut()
        && let Some(uid) = obj.remove("uid")
    {
        obj.insert("id".into(), uid);
    }
    value
}

// ---------------------------------------------------------------------------------- media

fn media_failure(status: StatusCode, code: u16, message: impl Into<String>) -> Failure {
    Failure::new(status, &format!("media_{code}"), u32::from(code), message)
}

/// The job's settings from the binding's `transform` and `output` (Cloudflare's limits).
fn media_input(options: &Map<String, Value>) -> Result<Map<String, Value>, Failure> {
    let bad = |m: &str| media_failure(StatusCode::BAD_REQUEST, 9401, m);
    let mut input = Map::new();
    let empty = Map::new();
    let transform = options
        .get("transform")
        .and_then(Value::as_object)
        .unwrap_or(&empty);
    for side in ["width", "height"] {
        if let Some(v) = transform.get(side).filter(|v| !v.is_null()) {
            let n = v
                .as_u64()
                .filter(|n| (10..=2000).contains(n))
                .ok_or_else(|| bad(&format!("{side} must be 10–2000")))?;
            input.insert(side.into(), json!(n));
        }
    }
    if let Some(fit) = transform.get("fit").and_then(Value::as_str) {
        if !matches!(fit, "contain" | "cover" | "scale-down") {
            return Err(bad("fit must be contain, cover or scale-down"));
        }
        input.insert("fit".into(), json!(fit));
    }
    let output = options
        .get("output")
        .and_then(Value::as_object)
        .ok_or_else(|| bad("output is required"))?;
    let mode = output
        .get("mode")
        .and_then(Value::as_str)
        .unwrap_or("video");
    if !matches!(mode, "video" | "frame" | "spritesheet" | "audio") {
        return Err(bad("mode must be video, frame, spritesheet or audio"));
    }
    input.insert("mode".into(), json!(mode));
    let seconds = |name: &str, min: f64, max: f64| -> Result<Option<f64>, Failure> {
        let Some(v) = output.get(name).filter(|v| !v.is_null()) else {
            return Ok(None);
        };
        let s = v
            .as_f64()
            .or_else(|| v.as_str().and_then(parse_duration))
            .ok_or_else(|| bad(&format!("{name} must be like 5s or 2m")))?;
        if !(min..=max).contains(&s) {
            return Err(bad(&format!("{name} is out of range")));
        }
        Ok(Some(s))
    };
    if let Some(t) = seconds("time", 0.0, 600.0)? {
        input.insert("time".into(), json!(t));
    }
    if let Some(d) = seconds("duration", 1.0, 60.0)? {
        input.insert("duration".into(), json!(d));
    }
    if let Some(count) = output.get("imageCount").filter(|v| !v.is_null()) {
        let n = count
            .as_u64()
            .filter(|n| (1..=100).contains(n))
            .ok_or_else(|| bad("imageCount must be 1–100"))?;
        input.insert("imageCount".into(), json!(n));
    }
    if let Some(format) = output.get("format").and_then(Value::as_str) {
        let ok = match mode {
            "frame" => matches!(format, "jpg" | "png"),
            "audio" => format == "m4a",
            _ => false,
        };
        if !ok {
            return Err(bad("format is jpg or png for frames and m4a for audio"));
        }
        input.insert("format".into(), json!(format));
    }
    if let Some(audio) = output.get("audio").and_then(Value::as_bool) {
        if !audio && mode == "audio" {
            return Err(bad("audio cannot be false in audio mode"));
        }
        input.insert("audio".into(), json!(audio));
    }
    Ok(input)
}

/// `5s`, `2m`, `1.5s` or plain seconds.
fn parse_duration(text: &str) -> Option<f64> {
    let text = text.trim();
    if let Some(m) = text.strip_suffix('m') {
        return m.parse::<f64>().ok().map(|m| m * 60.0);
    }
    text.strip_suffix('s').unwrap_or(text).parse().ok()
}

#[allow(clippy::too_many_lines)] // one call: input, job, wait, output
async fn media_transform(
    State(state): State<AppStateRef>,
    Path((application, environment, name)): Path<(Uuid, String, String)>,
    mut form: Multipart,
) -> Response {
    let run = async {
        let (tenant, _) = binding(
            &state,
            (application, &environment, &name),
            ResourceKind::Media,
        )
        .await?;
        let config = core::config(&state);
        if config.transcoder_image.is_none() {
            return Err(media_failure(
                StatusCode::SERVICE_UNAVAILABLE,
                9523,
                "media transformations need [hosting.stream] transcoder_image",
            ));
        }
        let mut options = None;
        let mut input = None;
        while let Some(field) = form
            .next_field()
            .await
            .map_err(|e| media_failure(StatusCode::BAD_REQUEST, 9401, e.to_string()))?
        {
            let part = field.name().unwrap_or_default().to_owned();
            let bytes = field.bytes().await.map_err(|_| {
                media_failure(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    9402,
                    "the input is larger than 100 MB",
                )
            })?;
            match part.as_str() {
                "options" => options = Some(bytes),
                "input" => input = Some(bytes),
                _ => {}
            }
        }
        let options: Map<String, Value> = options
            .and_then(|o| serde_json::from_slice(&o).ok())
            .ok_or_else(|| media_failure(StatusCode::BAD_REQUEST, 9401, "options must be JSON"))?;
        let input = input
            .ok_or_else(|| media_failure(StatusCode::BAD_REQUEST, 9401, "input is required"))?;
        if input.len() > MAX_MEDIA_INPUT {
            return Err(media_failure(
                StatusCode::PAYLOAD_TOO_LARGE,
                9402,
                "the input is larger than 100 MB",
            ));
        }
        let mut job_input = media_input(&options)?;
        let db = core::db(&state)
            .map_err(|e| media_failure(StatusCode::SERVICE_UNAVAILABLE, 9523, e.to_string()))?;
        let (client, bucket) = core::bucket(&state, tenant)
            .await
            .map_err(|e| media_failure(StatusCode::SERVICE_UNAVAILABLE, 9523, e.to_string()))?;
        let id = core::new_uid();
        let source = format!("media/{id}/input");
        client
            .put(&bucket, &source, None, input)
            .await
            .map_err(|e| media_failure(StatusCode::BAD_GATEWAY, 9523, e.to_string()))?;
        job_input.insert("source".into(), json!(source));
        let job = crate::store::stream::Job {
            id: id.clone(),
            tenant,
            video_uid: None,
            kind: "media".into(),
            state: "queued".into(),
            input: Value::Object(job_input),
            token_hash: String::new(),
            runner: None,
            attempts: 0,
            error: None,
            created_at: crate::clock::now(),
            started_at: None,
        };
        let waiting = core::jobs::await_media(&id);
        db.create_job(&job).await?;
        core::jobs::dispatch(&state).await;
        let outcome = tokio::time::timeout(MEDIA_TIMEOUT, waiting).await;
        let cleanup = |client: crate::bucket_objects::BucketClient, bucket: String, id: String| {
            tokio::spawn(async move {
                let _ = client.delete(&bucket, &format!("media/{id}/input")).await;
                let _ = client.delete(&bucket, &format!("media/{id}/output")).await;
            });
        };
        let content_type = match outcome {
            Ok(Ok(Ok(content_type))) => content_type,
            Ok(Ok(Err((code, message)))) => {
                cleanup(client, bucket, id);
                return Err(media_failure(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    code,
                    message,
                ));
            }
            _ => {
                let _ = db.finish_job(&id, "failed", Some("timed out")).await;
                cleanup(client, bucket, id);
                return Err(media_failure(
                    StatusCode::GATEWAY_TIMEOUT,
                    9523,
                    "the transformation did not finish in time",
                ));
            }
        };
        let output = match client.get(&bucket, &format!("media/{id}/output")).await {
            Ok(Some(response)) => {
                use http_body_util::BodyExt as _;
                response
                    .into_body()
                    .collect()
                    .await
                    .map(http_body_util::Collected::to_bytes)
                    .ok()
            }
            _ => None,
        };
        cleanup(client, bucket, id);
        let output = output
            .ok_or_else(|| media_failure(StatusCode::BAD_GATEWAY, 9523, "the output is gone"))?;
        Ok(([(header::CONTENT_TYPE, content_type)], output).into_response())
    };
    run.await.unwrap_or_else(IntoResponse::into_response)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn media_options_follow_cloudflare() {
        let ok = json!({"transform": {"width": 320, "fit": "cover"},
            "output": {"mode": "frame", "time": "2s", "format": "png"}});
        let input = media_input(ok.as_object().unwrap()).unwrap();
        assert_eq!(input["width"], 320);
        assert_eq!(input["time"], 2.0);
        assert_eq!(input["format"], "png");
        for bad in [
            json!({"output": {"mode": "gif"}}),
            json!({"transform": {"width": 5}, "output": {"mode": "video"}}),
            json!({"output": {"mode": "video", "duration": "2m"}}),
            json!({"output": {"mode": "audio", "audio": false}}),
            json!({"output": {"mode": "video", "format": "png"}}),
            json!({"transform": {}}),
        ] {
            assert!(media_input(bad.as_object().unwrap()).is_err(), "{bad}");
        }
        assert_eq!(parse_duration("1m"), Some(60.0));
        assert_eq!(parse_duration("1.5s"), Some(1.5));
    }
}
