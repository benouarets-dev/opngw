//! Stream's REST API (ADR-0131 §4) in Cloudflare's paths and envelope
//! (`{"result", "success", "errors", "messages"}`), under `/tenants/{tenant}/stream` and, so that
//! Cloudflare's SDKs and examples work with another base URL, `/client/v4/accounts/{tenant}/stream`.
//! Reading needs `config:read` (or a token with `stream:read`), changing `config:write` (or
//! `stream:write`); changes are audited.
// Cloudflare's numbers are JSON floats; seconds and minutes fit an i64.
#![allow(clippy::cast_possible_truncation, clippy::doc_markdown)]

use std::collections::HashMap;

use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, FromRequest, Multipart, Path, Query, Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::{Map, Value, json};
use uuid::Uuid;

use super::{ApiError, AppStateRef, Authed};
use crate::audit::AuditEntry;
use crate::clock;
use crate::domain::{Permission, Scope, TokenScope};
use crate::store::StoreError;
use crate::store::stream::{SigningKey, StreamDb, Upload, VideoFilter, Watermark};
use crate::stream::{self as core, Video, VideoParams, state as vstate, token};

/// Largest watermark image.
const MAX_WATERMARK: usize = 2 * 1024 * 1024;
/// Largest caption file.
const MAX_CAPTION: usize = 2 * 1024 * 1024;
/// Most signing keys of a tenant (Cloudflare's).
const MAX_KEYS: i64 = 1000;

/// Stream's routes below `base` (`/tenants/{tenant}/stream` or
/// `/accounts/{tenant}/stream`).
pub(super) fn routes(base: &str) -> Router<AppStateRef> {
    let upload = || DefaultBodyLimit::max(core::MAX_BASIC_UPLOAD + (1 << 20));
    Router::new()
        .route(base, get(list).post(create).layer(upload()))
        .route(&format!("{base}/copy"), post(copy))
        .route(&format!("{base}/direct_upload"), post(direct_upload))
        .route(&format!("{base}/clip"), post(clip))
        .route(&format!("{base}/keys"), get(keys).post(create_key))
        .route(
            &format!("{base}/keys/{{key}}"),
            axum::routing::delete(delete_key),
        )
        .route(
            &format!("{base}/webhook"),
            get(webhook).put(set_webhook).delete(delete_webhook),
        )
        .route(&format!("{base}/storage-usage"), get(storage_usage))
        .route(
            &format!("{base}/watermarks"),
            get(watermarks)
                .post(create_watermark)
                .layer(DefaultBodyLimit::max(MAX_WATERMARK + (64 << 10))),
        )
        .route(
            &format!("{base}/watermarks/{{watermark}}"),
            get(watermark).delete(delete_watermark),
        )
        .route(
            &format!("{base}/{{uid}}"),
            get(video).post(update_video).delete(delete_video),
        )
        .route(&format!("{base}/{{uid}}/token"), post(create_token))
        .route(
            &format!("{base}/{{uid}}/downloads"),
            get(downloads).post(create_download).delete(delete_download),
        )
        .route(&format!("{base}/{{uid}}/captions"), get(captions))
        .route(
            &format!("{base}/{{uid}}/captions/{{language}}"),
            get(caption)
                .put(put_caption)
                .delete(delete_caption)
                .layer(DefaultBodyLimit::max(MAX_CAPTION + (64 << 10))),
        )
        .route(
            &format!("{base}/{{uid}}/captions/{{language}}/vtt"),
            get(caption_vtt),
        )
}

// ------------------------------------------------------------------------------ envelope

/// An error in Cloudflare's envelope.
#[derive(Debug)]
pub struct StreamError {
    pub status: StatusCode,
    pub code: u32,
    pub message: String,
}

impl StreamError {
    pub fn new(status: StatusCode, code: u32, message: impl Into<String>) -> Self {
        Self {
            status,
            code,
            message: message.into(),
        }
    }

    pub fn bad_request(message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, 10006, message)
    }

    pub fn not_found(what: &str) -> Self {
        Self::new(StatusCode::NOT_FOUND, 10005, format!("{what} not found"))
    }

    pub fn too_large(message: impl Into<String>) -> Self {
        Self::new(StatusCode::PAYLOAD_TOO_LARGE, 10014, message)
    }

    pub fn internal(error: &dyn std::fmt::Display) -> Self {
        tracing::error!(error = %error, "stream: internal failure");
        Self::new(StatusCode::INTERNAL_SERVER_ERROR, 10002, "internal error")
    }
}

impl IntoResponse for StreamError {
    fn into_response(self) -> Response {
        (
            self.status,
            Json(json!({
                "result": null,
                "success": false,
                "errors": [{ "code": self.code, "message": self.message }],
                "messages": [],
            })),
        )
            .into_response()
    }
}

impl From<StoreError> for StreamError {
    fn from(e: StoreError) -> Self {
        match e {
            StoreError::NotFound => Self::not_found("resource"),
            StoreError::Conflict => Self::new(StatusCode::CONFLICT, 10006, "already exists"),
            other => Self::internal(&other),
        }
    }
}

impl From<ApiError> for StreamError {
    fn from(e: ApiError) -> Self {
        let code = match e.status() {
            StatusCode::NOT_FOUND => 10005,
            StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => 10000,
            StatusCode::BAD_REQUEST | StatusCode::UNPROCESSABLE_ENTITY => 10006,
            _ => 10002,
        };
        Self::new(e.status(), code, e.message().to_owned())
    }
}

impl From<core::Unavailable> for StreamError {
    fn from(e: core::Unavailable) -> Self {
        Self::new(StatusCode::SERVICE_UNAVAILABLE, 10002, e.to_string())
    }
}

impl From<crate::bucket_objects::ObjectError> for StreamError {
    fn from(e: crate::bucket_objects::ObjectError) -> Self {
        Self::new(
            StatusCode::BAD_GATEWAY,
            10002,
            format!("the object storage failed: {e}"),
        )
    }
}

type StreamResult<T> = Result<T, StreamError>;

/// `{"result": …, "success": true, …}`.
#[allow(clippy::needless_pass_by_value)] // results are built for this call
pub fn ok(result: Value) -> Response {
    Json(json!({ "result": result, "success": true, "errors": [], "messages": [] })).into_response()
}

// -------------------------------------------------------------------------------- access

/// Checks the caller's rights on the tenant's Stream; returns the organization.
pub(super) async fn access(
    state: &AppStateRef,
    authed: &Authed,
    tenant: Uuid,
    write: bool,
) -> StreamResult<Uuid> {
    let t = state
        .store
        .tenant(tenant)
        .await?
        .ok_or_else(|| StreamError::not_found("account"))?;
    let scope = Scope::Tenant {
        org: t.organization_id,
        tenant,
    };
    let permission = if write {
        Permission::ConfigWrite
    } else {
        Permission::ConfigRead
    };
    let allowed = match &authed.actor.grant {
        None => authed.actor.can(permission, scope),
        Some(grant) => {
            let scoped = grant.tenant == tenant
                && grant.scopes.iter().any(|s| match s {
                    TokenScope::StreamWrite | TokenScope::ConfigWrite => true,
                    TokenScope::StreamRead | TokenScope::ConfigRead => !write,
                    _ => false,
                });
            let mut person = authed.actor.clone();
            person.grant = None;
            scoped && person.can(permission, scope)
        }
    };
    if !allowed {
        // Who cannot see the tenant learns nothing about it.
        let mut person = authed.actor.clone();
        person.grant = None;
        return Err(if person.can(Permission::ConfigRead, scope) {
            StreamError::new(StatusCode::FORBIDDEN, 10000, "missing permission")
        } else {
            StreamError::not_found("account")
        });
    }
    Ok(t.organization_id)
}

fn audit(
    authed: &Authed,
    org: Uuid,
    tenant: Uuid,
    action: &'static str,
    subject: &str,
) -> AuditEntry {
    AuditEntry::new(Some(authed.actor.user.id), action, subject.to_owned())
        .org(org)
        .tenant(tenant)
}

fn db(state: &AppStateRef) -> StreamResult<StreamDb> {
    Ok(core::db(state)?)
}

fn base(state: &AppStateRef) -> String {
    core::config(state).playback_base(&state.tenant_origin)
}

async fn view(state: &AppStateRef, db: &StreamDb, video: &Video) -> Value {
    video.view(&base(state), core::watermark_view(db, video).await)
}

async fn tenant_video(db: &StreamDb, tenant: Uuid, uid: &str) -> StreamResult<Video> {
    db.tenant_video(tenant, uid)
        .await?
        .ok_or_else(|| StreamError::not_found("video"))
}

fn json_body(body: &Bytes) -> StreamResult<Map<String, Value>> {
    if body.iter().all(u8::is_ascii_whitespace) {
        return Ok(Map::new());
    }
    match serde_json::from_slice::<Value>(body) {
        Ok(Value::Object(map)) => Ok(map),
        _ => Err(StreamError::bad_request("the body must be a JSON object")),
    }
}

fn creator_header(headers: &HeaderMap) -> StreamResult<Option<String>> {
    headers
        .get("upload-creator")
        .map(|v| {
            v.to_str()
                .ok()
                .filter(|c| c.chars().count() <= core::MAX_CREATOR)
                .map(str::to_owned)
                .ok_or_else(|| StreamError::bad_request("Upload-Creator has at most 64 characters"))
        })
        .transpose()
}

/// Checks that a watermark named by the params exists.
async fn check_watermark(db: &StreamDb, tenant: Uuid, params: &VideoParams) -> StreamResult<()> {
    if let Some(uid) = params.watermark.as_deref().filter(|w| !w.is_empty())
        && db.watermark(tenant, uid).await?.is_none()
    {
        return Err(StreamError::bad_request(format!(
            "watermark {uid} does not exist"
        )));
    }
    Ok(())
}

// ---------------------------------------------------------------------------------- list

/// Videos of the tenant (Cloudflare's filters: `after`/`start`, `before`/`end`, `limit`,
/// `status`, `creator`, `search`, `asc`, `include_counts`).
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/stream", tag = "stream",
    params(("tenant" = Uuid, Path)),
    responses((status = 200, description = "Cloudflare's envelope with the videos, total and range")))]
pub async fn list(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
    Query(query): Query<HashMap<String, String>>,
) -> StreamResult<Response> {
    access(&state, &authed, tenant, false).await?;
    let db = db(&state)?;
    let time = |names: [&str; 2]| -> StreamResult<Option<time::OffsetDateTime>> {
        names
            .iter()
            .find_map(|n| query.get(*n))
            .map(|t| {
                clock::parse(t)
                    .map_err(|_| StreamError::bad_request(format!("{} must be RFC 3339", names[0])))
            })
            .transpose()
    };
    let limit = query
        .get("limit")
        .map(|l| l.parse::<i64>())
        .transpose()
        .map_err(|_| StreamError::bad_request("limit must be a number"))?
        .unwrap_or(1000);
    if !(1..=1000).contains(&limit) {
        return Err(StreamError::bad_request("limit must be between 1 and 1000"));
    }
    let filter = VideoFilter {
        status: query.get("status").cloned(),
        creator: query.get("creator").cloned(),
        search: query.get("search").cloned(),
        after: time(["after", "start"])?,
        before: time(["before", "end"])?,
        asc: query.get("asc").is_some_and(|a| a == "true"),
        limit,
    };
    let (videos, total) = db.videos(tenant, &filter).await?;
    let mut result = Vec::with_capacity(videos.len());
    for video in &videos {
        result.push(view(&state, &db, video).await);
    }
    let range = total - i64::try_from(videos.len()).unwrap_or(0);
    Ok(Json(json!({
        "result": result, "success": true, "errors": [], "messages": [],
        "total": total, "range": range,
    }))
    .into_response())
}

// ------------------------------------------------------------------------------- uploads

/// A basic upload (`multipart/form-data` with `file`, up to 200 MB) or the creation of a tus
/// upload (`Tus-Resumable: 1.0.0`, `Upload-Length`, `Upload-Metadata`; `direct_user=true`
/// accepted): `201` with `Location` (the upload URL, no credential needed) and
/// `stream-media-id`.
#[utoipa::path(post, path = "/api/v1/tenants/{tenant}/stream", tag = "stream",
    params(("tenant" = Uuid, Path)),
    responses((status = 200, description = "basic upload: the video"),
              (status = 201, description = "tus: Location and stream-media-id")))]
pub async fn create(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
    request: Request,
) -> StreamResult<Response> {
    let org = access(&state, &authed, tenant, true).await?;
    let headers = request.headers().clone();
    if headers.contains_key("tus-resumable") {
        return create_tus(&state, (&authed, org, tenant), &headers).await;
    }
    let multipart = Multipart::from_request(request, &state)
        .await
        .map_err(|_| {
            StreamError::bad_request("send multipart/form-data with a file part, or a tus request")
        })?;
    let (bytes, content_type) = file_part(multipart, core::MAX_BASIC_UPLOAD).await?;
    let db = db(&state)?;
    let mut video = Video::new(tenant);
    video.creator = creator_header(&headers)?;
    video.size = i64::try_from(bytes.len()).ok();
    let (client, bucket) = core::bucket(&state, tenant).await?;
    client
        .put(
            &bucket,
            &core::object_key(&video.uid, "original"),
            content_type.as_deref(),
            bytes,
        )
        .await?;
    db.put_video(
        &video,
        Some(audit(
            &authed,
            org,
            tenant,
            "stream.video.create",
            &video.uid,
        )),
    )
    .await?;
    core::jobs::queue_transcode(&db, &mut video).await?;
    Ok(ok(view(&state, &db, &video).await))
}

/// The `file` part of a multipart body (other parts are ignored) and its content type.
pub(super) async fn file_part(
    mut multipart: Multipart,
    limit: usize,
) -> StreamResult<(Bytes, Option<String>)> {
    while let Some(field) = multipart
        .next_field()
        .await
        .map_err(|e| StreamError::bad_request(e.to_string()))?
    {
        if field.name() != Some("file") {
            continue;
        }
        let content_type = field.content_type().map(str::to_owned);
        let bytes = field.bytes().await.map_err(|e| {
            if e.status() == StatusCode::PAYLOAD_TOO_LARGE {
                StreamError::too_large("the file is larger than 200 MB; use a tus upload")
            } else {
                StreamError::bad_request(e.to_string())
            }
        })?;
        if bytes.len() > limit {
            return Err(StreamError::too_large(format!(
                "the file is larger than {limit} bytes"
            )));
        }
        if bytes.is_empty() {
            return Err(StreamError::bad_request("the file is empty"));
        }
        return Ok((bytes, content_type));
    }
    Err(StreamError::bad_request("the form has no file part"))
}

/// Exposed to browsers on upload answers.
pub const EXPOSED: &str = "Location, Upload-Offset, Upload-Length, Tus-Resumable, stream-media-id";

async fn create_tus(
    state: &AppStateRef,
    (authed, org, tenant): (&Authed, Uuid, Uuid),
    headers: &HeaderMap,
) -> StreamResult<Response> {
    if headers.get("tus-resumable").and_then(|v| v.to_str().ok()) != Some("1.0.0") {
        return Err(StreamError::new(
            StatusCode::PRECONDITION_FAILED,
            10006,
            "Tus-Resumable must be 1.0.0",
        ));
    }
    let length: u64 = headers
        .get("upload-length")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse().ok())
        .ok_or_else(|| StreamError::bad_request("Upload-Length is required"))?;
    if length == 0 {
        return Err(StreamError::bad_request("Upload-Length must be positive"));
    }
    if length > core::MAX_VIDEO_BYTES {
        return Err(StreamError::too_large("a video has at most 30 GB"));
    }
    let metadata = headers
        .get("upload-metadata")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    let params = VideoParams::from_tus(metadata).map_err(StreamError::bad_request)?;
    let db = db(state)?;
    check_watermark(&db, tenant, &params).await?;
    let mut video = Video::new(tenant);
    params.apply(&mut video);
    if let Some(creator) = creator_header(headers)? {
        video.creator = Some(creator);
    }
    let expires = video
        .upload_expiry
        .unwrap_or_else(|| clock::now() + time::Duration::hours(core::TUS_HOURS));
    video.upload_expiry = Some(expires);
    video.max_size_bytes = i64::try_from(length).ok();
    let secret = core::new_uid() + &core::new_uid();
    let upload = Upload {
        id: core::digest_hex(&secret),
        video_uid: video.uid.clone(),
        tenant,
        kind: "tus".into(),
        length: i64::try_from(length).ok(),
        received: 0,
        chunk: None,
        s3_upload: None,
        parts: Vec::new(),
        expires_at: expires,
    };
    db.put_video(
        &video,
        Some(audit(
            authed,
            org,
            tenant,
            "stream.video.create",
            &video.uid,
        )),
    )
    .await?;
    db.put_upload(&upload).await?;
    let location = format!(
        "{}/{secret}",
        core::config(state).upload_base(&state.tenant_origin)
    );
    let mut response = StatusCode::CREATED.into_response();
    let h = response.headers_mut();
    for (name, value) in [
        ("location", location.as_str()),
        ("stream-media-id", video.uid.as_str()),
        ("tus-resumable", "1.0.0"),
        ("access-control-expose-headers", EXPOSED),
    ] {
        if let Ok(value) = HeaderValue::from_str(value) {
            h.insert(name, value);
        }
    }
    Ok(response)
}

/// Upload by URL (`input`, or the deprecated `url`), downloaded in the background.
#[utoipa::path(post, path = "/api/v1/tenants/{tenant}/stream/copy", tag = "stream",
    params(("tenant" = Uuid, Path)),
    responses((status = 200, description = "the video in state downloading")))]
pub async fn copy(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
    headers: HeaderMap,
    body: Bytes,
) -> StreamResult<Response> {
    let org = access(&state, &authed, tenant, true).await?;
    let body = json_body(&body)?;
    let video = create_copy(
        &state,
        tenant,
        &body,
        creator_header(&headers)?,
        Some(&authed),
        org,
    )
    .await?;
    let db = db(&state)?;
    Ok(ok(view(&state, &db, &video).await))
}

/// Creates an upload by URL and starts its download (also for the `stream` binding).
pub(super) async fn create_copy(
    state: &AppStateRef,
    tenant: Uuid,
    body: &Map<String, Value>,
    creator: Option<String>,
    authed: Option<&Authed>,
    org: Uuid,
) -> StreamResult<Video> {
    let url = body
        .get("input")
        .or_else(|| body.get("url"))
        .and_then(Value::as_str)
        .ok_or_else(|| StreamError::bad_request("input (the video's URL) is required"))?;
    let parsed =
        url::Url::parse(url).map_err(|_| StreamError::bad_request("input is not a URL"))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(StreamError::bad_request("input must be an http(s) URL"));
    }
    let params = VideoParams::from_json(body).map_err(StreamError::bad_request)?;
    let db = db(state)?;
    check_watermark(&db, tenant, &params).await?;
    let mut video = Video::new(tenant);
    params.apply(&mut video);
    if let Some(creator) = creator {
        video.creator = Some(creator);
    }
    if !video.meta.contains_key("name") {
        let name = parsed
            .path_segments()
            .and_then(|mut s| s.next_back().map(str::to_owned))
            .filter(|n| !n.is_empty())
            .unwrap_or_else(|| url.to_owned());
        video.meta.insert("name".into(), Value::String(name));
    }
    video.state = vstate::DOWNLOADING.into();
    video.source_url = Some(url.to_owned());
    let entry = authed.map_or_else(
        || {
            AuditEntry::new(None, "stream.video.create", video.uid.clone())
                .org(org)
                .tenant(tenant)
        },
        |a| audit(a, org, tenant, "stream.video.create", &video.uid),
    );
    db.put_video(&video, Some(entry)).await?;
    core::worker::start_download(state.clone(), video.clone());
    Ok(video)
}

/// A one-time upload URL for a creator (`maxDurationSeconds` required, `expiry` at most six
/// hours ahead, default 30 minutes).
#[utoipa::path(post, path = "/api/v1/tenants/{tenant}/stream/direct_upload", tag = "stream",
    params(("tenant" = Uuid, Path)),
    responses((status = 200, description = "{uploadURL, uid, scheduledDeletion, watermark}")))]
pub async fn direct_upload(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
    headers: HeaderMap,
    body: Bytes,
) -> StreamResult<Response> {
    let org = access(&state, &authed, tenant, true).await?;
    let body = json_body(&body)?;
    let (result, _) = create_direct_upload(
        &state,
        tenant,
        &body,
        creator_header(&headers)?,
        Some(&authed),
        org,
    )
    .await?;
    Ok(ok(result))
}

/// Creates a direct creator upload (also for the `stream` binding); returns the REST answer and
/// the video.
pub(super) async fn create_direct_upload(
    state: &AppStateRef,
    tenant: Uuid,
    body: &Map<String, Value>,
    creator: Option<String>,
    authed: Option<&Authed>,
    org: Uuid,
) -> StreamResult<(Value, Video)> {
    if body.get("maxDurationSeconds").is_none_or(Value::is_null) {
        return Err(StreamError::bad_request("maxDurationSeconds is required"));
    }
    let params = VideoParams::from_json(body).map_err(StreamError::bad_request)?;
    let db = db(state)?;
    check_watermark(&db, tenant, &params).await?;
    let mut video = Video::new(tenant);
    params.apply(&mut video);
    if let Some(creator) = creator {
        video.creator = Some(creator);
    }
    let now = clock::now();
    let expires = video
        .upload_expiry
        .unwrap_or(now + time::Duration::minutes(core::DIRECT_UPLOAD_MINUTES));
    if expires <= now || expires > now + time::Duration::minutes(core::DIRECT_UPLOAD_MAX_MINUTES) {
        return Err(StreamError::bad_request(
            "expiry must be in the future and at most six hours ahead",
        ));
    }
    video.upload_expiry = Some(expires);
    let secret = core::new_uid() + &core::new_uid();
    let upload = Upload {
        id: core::digest_hex(&secret),
        video_uid: video.uid.clone(),
        tenant,
        kind: "post".into(),
        length: None,
        received: 0,
        chunk: None,
        s3_upload: None,
        parts: Vec::new(),
        expires_at: expires,
    };
    let entry = authed.map_or_else(
        || {
            AuditEntry::new(None, "stream.video.create", video.uid.clone())
                .org(org)
                .tenant(tenant)
        },
        |a| audit(a, org, tenant, "stream.video.create", &video.uid),
    );
    db.put_video(&video, Some(entry)).await?;
    db.put_upload(&upload).await?;
    let url = format!(
        "{}/{secret}",
        core::config(state).upload_base(&state.tenant_origin)
    );
    let watermark = core::watermark_view(&db, &video).await;
    Ok((
        json!({
            "uploadURL": url,
            "uid": video.uid,
            "scheduledDeletion": video.scheduled_deletion.map(clock::format),
            "watermark": watermark,
        }),
        video,
    ))
}

/// A clip of a ready video (`clippedFromVideoUID`, `startTimeSeconds`, `endTimeSeconds`).
#[utoipa::path(post, path = "/api/v1/tenants/{tenant}/stream/clip", tag = "stream",
    params(("tenant" = Uuid, Path)),
    responses((status = 200, description = "the clip, queued")))]
pub async fn clip(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
    headers: HeaderMap,
    body: Bytes,
) -> StreamResult<Response> {
    let org = access(&state, &authed, tenant, true).await?;
    let body = json_body(&body)?;
    let video = create_clip(
        &state,
        tenant,
        &body,
        creator_header(&headers)?,
        Some(&authed),
        org,
    )
    .await?;
    let db = db(&state)?;
    Ok(ok(view(&state, &db, &video).await))
}

/// Creates and queues a clip (also for the `stream` binding).
pub(super) async fn create_clip(
    state: &AppStateRef,
    tenant: Uuid,
    body: &Map<String, Value>,
    creator: Option<String>,
    authed: Option<&Authed>,
    org: Uuid,
) -> StreamResult<Video> {
    let source = body
        .get("clippedFromVideoUID")
        .and_then(Value::as_str)
        .ok_or_else(|| StreamError::bad_request("clippedFromVideoUID is required"))?;
    let number = |name: &str| {
        body.get(name)
            .and_then(Value::as_f64)
            .ok_or_else(|| StreamError::bad_request(format!("{name} is required")))
    };
    let (start, end) = (number("startTimeSeconds")?, number("endTimeSeconds")?);
    let db = db(state)?;
    let source = tenant_video(&db, tenant, source).await?;
    if source.state != vstate::READY {
        return Err(StreamError::bad_request("the source video is not ready"));
    }
    if start < 0.0 || end <= start || (source.duration > 0.0 && end > source.duration + 0.5) {
        return Err(StreamError::bad_request(
            "the clip must start at 0 or later, end after its start and within the video",
        ));
    }
    let params = VideoParams::from_json(body).map_err(StreamError::bad_request)?;
    check_watermark(&db, tenant, &params).await?;
    let mut video = Video::new(tenant);
    video.meta = source.meta.clone();
    params.apply(&mut video);
    if let Some(creator) = creator {
        video.creator = Some(creator);
    }
    video.clipped_from = Some(source.uid.clone());
    video.clip = Some((start, end));
    let entry = authed.map_or_else(
        || {
            AuditEntry::new(None, "stream.video.create", video.uid.clone())
                .org(org)
                .tenant(tenant)
        },
        |a| audit(a, org, tenant, "stream.video.create", &video.uid),
    );
    db.put_video(&video, Some(entry)).await?;
    core::jobs::queue_transcode(&db, &mut video).await?;
    Ok(video)
}

// -------------------------------------------------------------------------------- videos

/// One video.
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/stream/{uid}", tag = "stream",
    params(("tenant" = Uuid, Path), ("uid" = String, Path)),
    responses((status = 200, description = "the video"), (status = 404)))]
pub async fn video(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, uid)): Path<(Uuid, String)>,
) -> StreamResult<Response> {
    access(&state, &authed, tenant, false).await?;
    let db = db(&state)?;
    let video = tenant_video(&db, tenant, &uid).await?;
    Ok(ok(view(&state, &db, &video).await))
}

/// Changes a video (`meta`, `creator`, `allowedOrigins`, `requireSignedURLs`,
/// `thumbnailTimestampPct`, `scheduledDeletion`, `maxDurationSeconds`, `uploadExpiry`).
#[utoipa::path(post, path = "/api/v1/tenants/{tenant}/stream/{uid}", tag = "stream",
    params(("tenant" = Uuid, Path), ("uid" = String, Path)),
    responses((status = 200, description = "the video"), (status = 404)))]
pub async fn update_video(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, uid)): Path<(Uuid, String)>,
    body: Bytes,
) -> StreamResult<Response> {
    let org = access(&state, &authed, tenant, true).await?;
    let body = json_body(&body)?;
    let video = change_video(&state, tenant, &uid, &body, Some((&authed, org))).await?;
    let db = db(&state)?;
    Ok(ok(view(&state, &db, &video).await))
}

/// Applies a change (also for the `stream` binding).
pub(super) async fn change_video(
    state: &AppStateRef,
    tenant: Uuid,
    uid: &str,
    body: &Map<String, Value>,
    by: Option<(&Authed, Uuid)>,
) -> StreamResult<Video> {
    let params = VideoParams::from_json(body).map_err(StreamError::bad_request)?;
    let db = db(state)?;
    check_watermark(&db, tenant, &params).await?;
    let mut video = tenant_video(&db, tenant, uid).await?;
    let before = video.view("", None);
    params.apply(&mut video);
    let entry = by.map_or_else(
        || AuditEntry::new(None, "stream.video.update", uid.to_owned()).tenant(tenant),
        |(a, org)| audit(a, org, tenant, "stream.video.update", uid),
    );
    db.put_video(
        &video,
        Some(entry.before(before).after(video.view("", None))),
    )
    .await?;
    Ok(video)
}

/// Deletes a video and its files.
#[utoipa::path(delete, path = "/api/v1/tenants/{tenant}/stream/{uid}", tag = "stream",
    params(("tenant" = Uuid, Path), ("uid" = String, Path)),
    responses((status = 200, description = "deleted"), (status = 404)))]
pub async fn delete_video(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, uid)): Path<(Uuid, String)>,
) -> StreamResult<Response> {
    let org = access(&state, &authed, tenant, true).await?;
    remove_video(&state, tenant, &uid, Some((&authed, org))).await?;
    Ok(ok(Value::String(String::new())))
}

/// Removes a video (also for the `stream` binding).
pub(super) async fn remove_video(
    state: &AppStateRef,
    tenant: Uuid,
    uid: &str,
    by: Option<(&Authed, Uuid)>,
) -> StreamResult<()> {
    let db = db(state)?;
    let video = tenant_video(&db, tenant, uid).await?;
    let entry = by.map_or_else(
        || AuditEntry::new(None, "stream.video.delete", uid.to_owned()).tenant(tenant),
        |(a, org)| audit(a, org, tenant, "stream.video.delete", uid),
    );
    db.delete_video(tenant, uid, Some(entry)).await?;
    let state = state.clone();
    tokio::spawn(async move { core::worker::remove_files(&state, &video).await });
    Ok(())
}

// --------------------------------------------------------------------------------- token

/// A signed token for a video (`id` + `pem` of a key, or the tenant's managed key; `exp` at
/// most 24 hours ahead, default 1 hour; `nbf`, `downloadable`, `accessRules`).
#[utoipa::path(post, path = "/api/v1/tenants/{tenant}/stream/{uid}/token", tag = "stream",
    params(("tenant" = Uuid, Path), ("uid" = String, Path)),
    responses((status = 200, description = "{token}"), (status = 404)))]
pub async fn create_token(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, uid)): Path<(Uuid, String)>,
    body: Bytes,
) -> StreamResult<Response> {
    access(&state, &authed, tenant, false).await?;
    let body = json_body(&body)?;
    let token = sign_token(&state, tenant, &uid, &body).await?;
    Ok(ok(json!({ "token": token })))
}

/// Signs a token for a tenant's video (also for the `stream` binding).
pub(super) async fn sign_token(
    state: &AppStateRef,
    tenant: Uuid,
    uid: &str,
    body: &Map<String, Value>,
) -> StreamResult<String> {
    let db = db(state)?;
    tenant_video(&db, tenant, uid).await?;
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let int = |name: &str| -> StreamResult<Option<i64>> {
        body.get(name)
            .filter(|v| !v.is_null())
            .map(|v| {
                v.as_f64()
                    .map(|f| f as i64)
                    .ok_or_else(|| StreamError::bad_request(format!("{name} must be a number")))
            })
            .transpose()
    };
    let access_rules: Vec<token::AccessRule> = match body.get("accessRules") {
        None | Some(Value::Null) => Vec::new(),
        Some(rules) => serde_json::from_value(rules.clone())
            .map_err(|e| StreamError::bad_request(format!("accessRules: {e}")))?,
    };
    let (key_id, pem) = (
        body.get("id").and_then(Value::as_str),
        body.get("pem").and_then(Value::as_str),
    );
    let (kid, pair) = match (key_id, pem) {
        (Some(id), Some(pem)) => (
            id.to_owned(),
            token::key_from_pem(pem).map_err(StreamError::bad_request)?,
        ),
        (None, None) => managed_key(state, &db, tenant).await?,
        _ => return Err(StreamError::bad_request("id and pem are given together")),
    };
    let claims = token::Claims {
        sub: uid.to_owned(),
        kid,
        exp: int("exp")?.unwrap_or(now + token::DEFAULT_SECONDS),
        nbf: int("nbf")?,
        downloadable: body
            .get("downloadable")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        access_rules,
        flags: body.get("flags").filter(|f| f.is_object()).cloned(),
    };
    claims.validate(now).map_err(StreamError::bad_request)?;
    token::sign(&pair, &claims).map_err(|e| StreamError::internal(&e))
}

fn key_context(id: &str) -> String {
    format!("stream-key:{id}")
}

/// The tenant's managed key, created on first use.
async fn managed_key(
    state: &AppStateRef,
    db: &StreamDb,
    tenant: Uuid,
) -> StreamResult<(String, ring::signature::RsaKeyPair)> {
    let vault = state
        .vault
        .as_deref()
        .ok_or_else(|| StreamError::internal(&"the vault is not configured"))?;
    let key = if let Some(key) = db.keys(tenant, true).await?.into_iter().next() {
        key
    } else {
        new_key(state, db, tenant, true, None).await?.0
    };
    let (_, sealed) = db
        .key(&key.id)
        .await?
        .ok_or_else(|| StreamError::internal(&"the managed key vanished"))?;
    let pkcs8 = vault
        .open(&key_context(&key.id), &sealed)
        .map_err(|e| StreamError::internal(&e))?;
    let pair =
        ring::signature::RsaKeyPair::from_pkcs8(&pkcs8).map_err(|e| StreamError::internal(&e))?;
    Ok((key.id, pair))
}

async fn new_key(
    state: &AppStateRef,
    db: &StreamDb,
    tenant: Uuid,
    managed: bool,
    audit: Option<AuditEntry>,
) -> StreamResult<(SigningKey, token::NewKey)> {
    let vault = state
        .vault
        .as_deref()
        .ok_or_else(|| StreamError::internal(&"the vault is not configured"))?;
    let id = core::new_uid();
    let kid = id.clone();
    let generated = tokio::task::spawn_blocking(move || token::generate(&kid))
        .await
        .map_err(|e| StreamError::internal(&e))?
        .map_err(|e| StreamError::internal(&e))?;
    let sealed = vault
        .seal(&key_context(&id), &generated.pkcs8)
        .map_err(|e| StreamError::internal(&e))?;
    let key = SigningKey {
        id,
        tenant,
        managed,
        n: generated.n.clone(),
        e: generated.e.clone(),
        created_at: clock::now(),
    };
    db.create_key(&key, &sealed, audit).await?;
    Ok((key, generated))
}

// ---------------------------------------------------------------------------------- keys

/// Signing keys of the tenant.
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/stream/keys", tag = "stream",
    params(("tenant" = Uuid, Path)),
    responses((status = 200, description = "[{id, created}]")))]
pub async fn keys(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
) -> StreamResult<Response> {
    access(&state, &authed, tenant, false).await?;
    let keys = db(&state)?.keys(tenant, false).await?;
    Ok(ok(Value::Array(
        keys.iter()
            .map(|k| json!({ "id": k.id, "created": clock::format(k.created_at) }))
            .collect(),
    )))
}

/// A new signing key; `pem` and `jwk` (base64) are shown only now.
#[utoipa::path(post, path = "/api/v1/tenants/{tenant}/stream/keys", tag = "stream",
    params(("tenant" = Uuid, Path)),
    responses((status = 200, description = "{id, pem, jwk, created}")))]
pub async fn create_key(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
) -> StreamResult<Response> {
    let org = access(&state, &authed, tenant, true).await?;
    let db = db(&state)?;
    if db.key_count(tenant).await? >= MAX_KEYS {
        return Err(StreamError::new(
            StatusCode::BAD_REQUEST,
            10011,
            "a tenant has at most 1,000 signing keys",
        ));
    }
    let entry = audit(&authed, org, tenant, "stream.key.create", "");
    let (key, generated) = new_key(&state, &db, tenant, false, Some(entry)).await?;
    Ok(ok(json!({
        "id": key.id,
        "pem": generated.pem,
        "jwk": generated.jwk,
        "created": clock::format(key.created_at),
    })))
}

/// Revokes a signing key; its tokens stop working.
#[utoipa::path(delete, path = "/api/v1/tenants/{tenant}/stream/keys/{key}", tag = "stream",
    params(("tenant" = Uuid, Path), ("key" = String, Path)),
    responses((status = 200, description = "\"Revoked\""), (status = 404)))]
pub async fn delete_key(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, key)): Path<(Uuid, String)>,
) -> StreamResult<Response> {
    let org = access(&state, &authed, tenant, true).await?;
    db(&state)?
        .delete_key(
            tenant,
            &key,
            Some(audit(&authed, org, tenant, "stream.key.delete", &key)),
        )
        .await
        .map_err(|e| match e {
            StoreError::NotFound => StreamError::not_found("key"),
            other => other.into(),
        })?;
    Ok(ok(Value::String("Revoked".into())))
}

// ------------------------------------------------------------------------------- webhook

fn webhook_view(state: &AppStateRef, hook: &crate::store::stream::Webhook) -> StreamResult<Value> {
    let vault = state
        .vault
        .as_deref()
        .ok_or_else(|| StreamError::internal(&"the vault is not configured"))?;
    let secret = vault
        .open(
            &core::webhook::secret_context(hook.tenant),
            &hook.sealed_secret,
        )
        .ok()
        .and_then(|s| String::from_utf8(s).ok())
        .unwrap_or_default();
    Ok(json!({
        "notificationUrl": hook.url,
        "modified": clock::format(hook.modified_at),
        "secret": secret,
        "lastStatus": hook.last_status,
        "lastError": hook.last_error,
    }))
}

/// The tenant's webhook.
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/stream/webhook", tag = "stream",
    params(("tenant" = Uuid, Path)),
    responses((status = 200, description = "{notificationUrl, modified, secret}"), (status = 404)))]
pub async fn webhook(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
) -> StreamResult<Response> {
    access(&state, &authed, tenant, true).await?;
    let hook = db(&state)?
        .webhook(tenant)
        .await?
        .ok_or_else(|| StreamError::not_found("webhook"))?;
    Ok(ok(webhook_view(&state, &hook)?))
}

/// Sets the tenant's webhook (`notificationUrl`); a new secret every time.
#[utoipa::path(put, path = "/api/v1/tenants/{tenant}/stream/webhook", tag = "stream",
    params(("tenant" = Uuid, Path)),
    responses((status = 200, description = "{notificationUrl, modified, secret}")))]
pub async fn set_webhook(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
    body: Bytes,
) -> StreamResult<Response> {
    let org = access(&state, &authed, tenant, true).await?;
    let body = json_body(&body)?;
    let url = body
        .get("notificationUrl")
        .and_then(Value::as_str)
        .ok_or_else(|| StreamError::bad_request("notificationUrl is required"))?;
    let config = core::config(&state);
    core::check_url(url, config.allow_private_addresses)
        .await
        .map_err(StreamError::bad_request)?;
    let vault = state
        .vault
        .as_deref()
        .ok_or_else(|| StreamError::internal(&"the vault is not configured"))?;
    let secret = core::new_uid() + &core::new_uid();
    let hook = crate::store::stream::Webhook {
        tenant,
        url: url.to_owned(),
        sealed_secret: vault
            .seal(&core::webhook::secret_context(tenant), secret.as_bytes())
            .map_err(|e| StreamError::internal(&e))?,
        last_status: None,
        last_error: None,
        modified_at: clock::now(),
    };
    let entry = audit(&authed, org, tenant, "stream.webhook.update", url);
    db(&state)?.set_webhook(&hook, entry).await?;
    Ok(ok(webhook_view(&state, &hook)?))
}

/// Removes the tenant's webhook.
#[utoipa::path(delete, path = "/api/v1/tenants/{tenant}/stream/webhook", tag = "stream",
    params(("tenant" = Uuid, Path)),
    responses((status = 200, description = "removed"), (status = 404)))]
pub async fn delete_webhook(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
) -> StreamResult<Response> {
    let org = access(&state, &authed, tenant, true).await?;
    db(&state)?
        .delete_webhook(
            tenant,
            audit(&authed, org, tenant, "stream.webhook.delete", ""),
        )
        .await
        .map_err(|e| match e {
            StoreError::NotFound => StreamError::not_found("webhook"),
            other => other.into(),
        })?;
    Ok(ok(Value::String(String::new())))
}

/// Videos and minutes stored (`creator` narrows it).
pub async fn storage_usage(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
    Query(query): Query<HashMap<String, String>>,
) -> StreamResult<Response> {
    access(&state, &authed, tenant, false).await?;
    let creator = query.get("creator").map(String::as_str);
    let (count, seconds) = db(&state)?.usage(tenant, creator).await?;
    Ok(ok(json!({
        "creator": creator,
        "totalStorageMinutes": (seconds / 60.0).ceil() as i64,
        "totalStorageMinutesLimit": null,
        "videoCount": count,
    })))
}

// ---------------------------------------------------------------------------- watermarks

/// Watermark profiles.
pub async fn watermarks(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
) -> StreamResult<Response> {
    access(&state, &authed, tenant, false).await?;
    let list = db(&state)?.watermarks(tenant).await?;
    Ok(ok(Value::Array(
        list.iter().map(core::watermark_json).collect(),
    )))
}

/// One watermark profile.
pub async fn watermark(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, uid)): Path<(Uuid, String)>,
) -> StreamResult<Response> {
    access(&state, &authed, tenant, false).await?;
    let w = db(&state)?
        .watermark(tenant, &uid)
        .await?
        .ok_or_else(|| StreamError::not_found("watermark"))?;
    Ok(ok(core::watermark_json(&w)))
}

/// A watermark profile from an uploaded image (`file`, `name`, `opacity`, `padding`, `scale`,
/// `position`).
pub async fn create_watermark(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
    mut multipart: Multipart,
) -> StreamResult<Response> {
    let org = access(&state, &authed, tenant, true).await?;
    let mut fields: HashMap<String, String> = HashMap::new();
    let mut image: Option<Bytes> = None;
    while let Some(field) = multipart
        .next_field()
        .await
        .map_err(|e| StreamError::bad_request(e.to_string()))?
    {
        let name = field.name().unwrap_or_default().to_owned();
        let bytes = field
            .bytes()
            .await
            .map_err(|_| StreamError::too_large("a watermark image has at most 2 MiB"))?;
        if name == "file" {
            image = Some(bytes);
        } else {
            fields.insert(name, String::from_utf8_lossy(&bytes).into_owned());
        }
    }
    let image = image.ok_or_else(|| StreamError::bad_request("the form has no file part"))?;
    let w = make_watermark(&state, tenant, &fields, image, Some((&authed, org))).await?;
    Ok(ok(core::watermark_json(&w)))
}

/// Stores a watermark profile (also for the `stream` binding).
pub(super) async fn make_watermark(
    state: &AppStateRef,
    tenant: Uuid,
    fields: &HashMap<String, String>,
    image: Bytes,
    by: Option<(&Authed, Uuid)>,
) -> StreamResult<Watermark> {
    if image.len() > MAX_WATERMARK {
        return Err(StreamError::too_large(
            "a watermark image has at most 2 MiB",
        ));
    }
    let info = opngw_images::info(&image)
        .map_err(|e| {
            StreamError::bad_request(format!("the watermark is not an image: {}", e.message))
        })?
        .to_json();
    let number = |name: &str, default: f64| -> StreamResult<f64> {
        fields.get(name).map_or(Ok(default), |v| {
            v.parse::<f64>()
                .ok()
                .filter(|n| (0.0..=1.0).contains(n))
                .ok_or_else(|| StreamError::bad_request(format!("{name} must be between 0 and 1")))
        })
    };
    let position = fields
        .get("position")
        .cloned()
        .unwrap_or_else(|| "upperRight".into());
    if !matches!(
        position.as_str(),
        "upperRight" | "upperLeft" | "lowerLeft" | "lowerRight" | "center"
    ) {
        return Err(StreamError::bad_request(
            "position must be upperRight, upperLeft, lowerLeft, lowerRight or center",
        ));
    }
    let w = Watermark {
        uid: core::new_uid(),
        tenant,
        name: fields.get("name").cloned().unwrap_or_default(),
        size: i64::try_from(image.len()).unwrap_or(0),
        width: info.get("width").and_then(Value::as_i64).unwrap_or(0),
        height: info.get("height").and_then(Value::as_i64).unwrap_or(0),
        opacity: number("opacity", 1.0)?,
        padding: number("padding", 0.05)?,
        scale: number("scale", 0.15)?,
        position,
        downloaded_from: None,
        created_at: clock::now(),
    };
    let (client, bucket) = core::bucket(state, tenant).await?;
    let content_type = info
        .get("format")
        .and_then(Value::as_str)
        .map(str::to_owned);
    client
        .put(
            &bucket,
            &format!("watermarks/{}", w.uid),
            content_type.as_deref(),
            image,
        )
        .await?;
    let entry = by.map_or_else(
        || AuditEntry::new(None, "stream.watermark.create", w.uid.clone()).tenant(tenant),
        |(a, org)| audit(a, org, tenant, "stream.watermark.create", &w.uid),
    );
    db(state)?.create_watermark(&w, Some(entry)).await?;
    Ok(w)
}

/// Removes a watermark profile (videos keep what they were made with).
pub async fn delete_watermark(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, uid)): Path<(Uuid, String)>,
) -> StreamResult<Response> {
    let org = access(&state, &authed, tenant, true).await?;
    db(&state)?
        .delete_watermark(
            tenant,
            &uid,
            Some(audit(&authed, org, tenant, "stream.watermark.delete", &uid)),
        )
        .await
        .map_err(|e| match e {
            StoreError::NotFound => StreamError::not_found("watermark"),
            other => other.into(),
        })?;
    if let Ok((client, bucket)) = core::bucket(&state, tenant).await {
        let _ = client.delete(&bucket, &format!("watermarks/{uid}")).await;
    }
    Ok(ok(Value::String(String::new())))
}

// ----------------------------------------------------------------------------- downloads

fn downloads_view(state: &AppStateRef, video: &Video) -> Value {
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

/// The video's MP4 download.
pub async fn downloads(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, uid)): Path<(Uuid, String)>,
) -> StreamResult<Response> {
    access(&state, &authed, tenant, false).await?;
    let video = tenant_video(&db(&state)?, tenant, &uid).await?;
    Ok(ok(downloads_view(&state, &video)))
}

/// Creates the MP4 download of a ready video.
pub async fn create_download(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, uid)): Path<(Uuid, String)>,
) -> StreamResult<Response> {
    access(&state, &authed, tenant, true).await?;
    let video = start_download(&state, tenant, &uid).await?;
    Ok(ok(downloads_view(&state, &video)))
}

/// Queues the MP4 download (also for the `stream` binding).
pub(super) async fn start_download(
    state: &AppStateRef,
    tenant: Uuid,
    uid: &str,
) -> StreamResult<Video> {
    let db = db(state)?;
    let mut video = tenant_video(&db, tenant, uid).await?;
    if video.state != vstate::READY {
        return Err(StreamError::bad_request("the video is not ready"));
    }
    if video.download.is_none() || video.download.as_deref() == Some("error") {
        video.download = Some("inprogress".into());
        db.put_video(&video, None).await?;
        let input = json!({
            "video": video.uid,
            "source": core::object_key(&video.uid, "original"),
            "clip": video.clip.map(|(s, e)| json!([s, e])),
            "clipped_from": video.clipped_from,
        });
        db.create_job(&core::jobs::new_job(&video, "download", input))
            .await?;
    }
    Ok(video)
}

/// Removes the MP4 download.
pub async fn delete_download(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, uid)): Path<(Uuid, String)>,
) -> StreamResult<Response> {
    access(&state, &authed, tenant, true).await?;
    remove_download(&state, tenant, &uid).await?;
    Ok(ok(Value::String(String::new())))
}

/// Removes the MP4 download (also for the `stream` binding).
pub(super) async fn remove_download(
    state: &AppStateRef,
    tenant: Uuid,
    uid: &str,
) -> StreamResult<()> {
    let db = db(state)?;
    let mut video = tenant_video(&db, tenant, uid).await?;
    video.download = None;
    db.put_video(&video, None).await?;
    if let Ok((client, bucket)) = core::bucket(state, tenant).await {
        let _ = client
            .delete(&bucket, &core::object_key(uid, "downloads/default.mp4"))
            .await;
    }
    Ok(())
}

// ------------------------------------------------------------------------------ captions

fn valid_language(language: &str) -> bool {
    (2..=35).contains(&language.len())
        && language
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

fn language_label(language: &str) -> String {
    let base = language.split('-').next().unwrap_or(language);
    match base {
        "en" => "English",
        "de" => "German",
        "fr" => "French",
        "es" => "Spanish",
        "it" => "Italian",
        "pt" => "Portuguese",
        "nl" => "Dutch",
        "pl" => "Polish",
        "ja" => "Japanese",
        "zh" => "Chinese",
        "ko" => "Korean",
        "ru" => "Russian",
        "ar" => "Arabic",
        "tr" => "Turkish",
        _ => language,
    }
    .to_owned()
}

fn caption_json(language: &str) -> Value {
    json!({
        "language": language,
        "label": language_label(language),
        "generated": false,
        "status": "ready",
    })
}

/// Caption languages of a video (also for the `stream` binding).
pub(super) async fn caption_list(
    state: &AppStateRef,
    tenant: Uuid,
    uid: &str,
) -> StreamResult<Vec<String>> {
    let db = db(state)?;
    tenant_video(&db, tenant, uid).await?;
    let (client, bucket) = core::bucket(state, tenant).await?;
    let prefix = core::object_key(uid, "captions/");
    let page = client.list(&bucket, &prefix, None, 1000, true).await?;
    Ok(page
        .objects
        .iter()
        .filter_map(|o| {
            o.key
                .strip_prefix(&prefix)?
                .strip_suffix(".vtt")
                .map(str::to_owned)
        })
        .collect())
}

/// Captions of a video.
pub async fn captions(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, uid)): Path<(Uuid, String)>,
) -> StreamResult<Response> {
    access(&state, &authed, tenant, false).await?;
    let list = caption_list(&state, tenant, &uid).await?;
    Ok(ok(Value::Array(
        list.iter().map(|l| caption_json(l)).collect(),
    )))
}

/// One caption's details.
pub async fn caption(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, uid, language)): Path<(Uuid, String, String)>,
) -> StreamResult<Response> {
    access(&state, &authed, tenant, false).await?;
    let list = caption_list(&state, tenant, &uid).await?;
    if !list.contains(&language) {
        return Err(StreamError::not_found("caption"));
    }
    Ok(ok(Value::Array(vec![caption_json(&language)])))
}

/// Uploads a WebVTT caption (`file`).
pub async fn put_caption(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, uid, language)): Path<(Uuid, String, String)>,
    multipart: Multipart,
) -> StreamResult<Response> {
    let org = access(&state, &authed, tenant, true).await?;
    let (bytes, _) = file_part(multipart, MAX_CAPTION).await?;
    let _ = org;
    store_caption(&state, tenant, &uid, &language, bytes).await?;
    Ok(ok(caption_json(&language)))
}

/// Stores a caption (also for the `stream` binding).
pub(super) async fn store_caption(
    state: &AppStateRef,
    tenant: Uuid,
    uid: &str,
    language: &str,
    bytes: Bytes,
) -> StreamResult<()> {
    if !valid_language(language) {
        return Err(StreamError::bad_request(
            "the language must be a BCP 47 tag",
        ));
    }
    if !bytes.starts_with(b"WEBVTT") && !bytes.starts_with("\u{feff}WEBVTT".as_bytes()) {
        return Err(StreamError::bad_request("captions must be WebVTT"));
    }
    let db = db(state)?;
    tenant_video(&db, tenant, uid).await?;
    let (client, bucket) = core::bucket(state, tenant).await?;
    client
        .put(
            &bucket,
            &core::object_key(uid, &format!("captions/{language}.vtt")),
            Some("text/vtt"),
            bytes,
        )
        .await?;
    Ok(())
}

/// Removes a caption.
pub async fn delete_caption(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, uid, language)): Path<(Uuid, String, String)>,
) -> StreamResult<Response> {
    access(&state, &authed, tenant, true).await?;
    remove_caption(&state, tenant, &uid, &language).await?;
    Ok(ok(Value::String(String::new())))
}

/// Removes a caption (also for the `stream` binding).
pub(super) async fn remove_caption(
    state: &AppStateRef,
    tenant: Uuid,
    uid: &str,
    language: &str,
) -> StreamResult<()> {
    if !caption_list(state, tenant, uid)
        .await?
        .iter()
        .any(|l| l == language)
    {
        return Err(StreamError::not_found("caption"));
    }
    let (client, bucket) = core::bucket(state, tenant).await?;
    client
        .delete(
            &bucket,
            &core::object_key(uid, &format!("captions/{language}.vtt")),
        )
        .await?;
    Ok(())
}

/// The caption as WebVTT.
pub async fn caption_vtt(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, uid, language)): Path<(Uuid, String, String)>,
) -> StreamResult<Response> {
    access(&state, &authed, tenant, false).await?;
    let bytes = caption_bytes(&state, tenant, &uid, &language).await?;
    Ok(([(header::CONTENT_TYPE, "text/vtt")], bytes).into_response())
}

/// A caption's WebVTT (also for the `stream` binding).
pub(super) async fn caption_bytes(
    state: &AppStateRef,
    tenant: Uuid,
    uid: &str,
    language: &str,
) -> StreamResult<Bytes> {
    use http_body_util::BodyExt as _;
    let db = db(state)?;
    tenant_video(&db, tenant, uid).await?;
    if !valid_language(language) {
        return Err(StreamError::not_found("caption"));
    }
    let (client, bucket) = core::bucket(state, tenant).await?;
    let response = client
        .get(
            &bucket,
            &core::object_key(uid, &format!("captions/{language}.vtt")),
        )
        .await?
        .ok_or_else(|| StreamError::not_found("caption"))?;
    Ok(response
        .into_body()
        .collect()
        .await
        .map_err(|e| StreamError::internal(&e))?
        .to_bytes())
}
