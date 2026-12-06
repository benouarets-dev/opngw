//! Browsing a bucket's objects (ADR-0105): listing by folder, metadata, download, presigned
//! links, uploads (single or multipart), removal and usage. The control plane speaks S3 to the
//! storage nodes with the tenant's console key; nothing is kept here.

use axum::body::{Body, Bytes};
use axum::extract::{DefaultBodyLimit, Path, Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use super::config::{audit, tenant_scope};
use super::{ApiError, ApiResult, AppStateRef, Authed};
use crate::bucket_objects::{
    BucketClient, BucketListing, BucketObjectInfo, BucketUsage, LifecycleRule, MAX_LINK_SECONDS,
    ObjectError, valid_key,
};
use crate::domain::Permission;

/// Largest body of one upload request (a single object or one part of a multipart upload).
pub const MAX_UPLOAD_REQUEST: usize = 32 * 1024 * 1024;

pub(super) fn routes() -> Router<AppStateRef> {
    let body = || DefaultBodyLimit::max(MAX_UPLOAD_REQUEST);
    Router::new()
        .route(
            "/tenants/{tenant}/storage/buckets/{name}/objects",
            get(list_objects),
        )
        .route("/tenants/{tenant}/storage/buckets/{name}/usage", get(usage))
        .route(
            "/tenants/{tenant}/storage/buckets/{name}/object",
            get(object)
                .put(put_object)
                .delete(delete_object)
                .layer(body()),
        )
        .route(
            "/tenants/{tenant}/storage/buckets/{name}/object/content",
            get(download),
        )
        .route(
            "/tenants/{tenant}/storage/buckets/{name}/object/link",
            post(link),
        )
        .route(
            "/tenants/{tenant}/storage/buckets/{name}/uploads",
            post(create_upload),
        )
        .route(
            "/tenants/{tenant}/storage/buckets/{name}/uploads/{upload}",
            axum::routing::delete(abort_upload),
        )
        .route(
            "/tenants/{tenant}/storage/buckets/{name}/uploads/{upload}/parts/{number}",
            put(upload_part).layer(body()),
        )
        .route(
            "/tenants/{tenant}/storage/buckets/{name}/uploads/{upload}/complete",
            post(complete_upload),
        )
        .route(
            "/tenants/{tenant}/storage/buckets/{name}/versioning",
            get(versioning).put(set_versioning),
        )
        .route(
            "/tenants/{tenant}/storage/buckets/{name}/lifecycle",
            get(lifecycle).put(set_lifecycle),
        )
}

/// A page of a listing.
#[derive(Debug, Default, Deserialize, utoipa::IntoParams)]
#[serde(default)]
pub struct ListQuery {
    /// Folder to list (ends in `/`, empty for the top).
    pub prefix: String,
    /// `next_token` of the previous page.
    pub token: Option<String>,
    /// At most this many entries (default 100, at most 1000).
    pub limit: Option<u32>,
}

/// The object a request is about.
#[derive(Debug, Deserialize, utoipa::IntoParams)]
pub struct KeyQuery {
    /// Object key.
    pub key: String,
}

/// A stored object.
#[derive(Debug, Serialize, ToSchema)]
pub struct StoredBucketObject {
    pub key: String,
    pub etag: String,
}

/// A short-lived link to an object.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ObjectLinkInput {
    pub key: String,
    /// Lifetime in seconds (default 300, at most 3600).
    #[serde(default)]
    pub expires_seconds: Option<u64>,
}

/// A presigned GET of an object at the public S3 endpoint.
#[derive(Debug, Serialize, ToSchema)]
pub struct BucketObjectLink {
    pub url: String,
    /// RFC 3339.
    pub expires_at: String,
}

/// A new multipart upload.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ObjectUploadInput {
    pub key: String,
    #[serde(default)]
    pub content_type: Option<String>,
}

/// A started multipart upload.
#[derive(Debug, Serialize, ToSchema)]
pub struct ObjectUploadView {
    pub upload_id: String,
    pub key: String,
}

/// A stored part.
#[derive(Debug, Serialize, ToSchema)]
pub struct ObjectPartView {
    pub number: u32,
    pub etag: String,
}

/// A part of a completed upload.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ObjectPartInput {
    pub number: u32,
    pub etag: String,
}

/// Completes a multipart upload.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ObjectUploadComplete {
    pub key: String,
    /// Every part, by ascending number.
    pub parts: Vec<ObjectPartInput>,
}

impl From<ObjectError> for ApiError {
    fn from(error: ObjectError) -> Self {
        match error {
            ObjectError::NotFound => Self::not_found(),
            ObjectError::Refused(message) => {
                Self::new(StatusCode::UNPROCESSABLE_ENTITY, "refused", message)
            }
            ObjectError::Unreachable(message) => {
                tracing::warn!(error = message, "the object storage is not reachable");
                Self::unavailable("the object storage is not reachable")
            }
        }
    }
}

fn key_of(key: &str) -> ApiResult<&str> {
    if valid_key(key) {
        Ok(key)
    } else {
        Err(ApiError::bad_request(
            "an object key has 1–1024 bytes without control characters",
        ))
    }
}

/// The tenant's bucket `name` and a client with the tenant's console key.
pub(crate) async fn client(
    state: &super::AppState,
    tenant: Uuid,
    name: &str,
) -> ApiResult<BucketClient> {
    let (list, _) = state.storage.storage_buckets(tenant, name, 0, 200).await?;
    if !list.iter().any(|b| b.name == name) {
        return Err(ApiError::not_found());
    }
    let endpoint = state
        .hosting_config
        .as_ref()
        .and_then(|h| h.backup_endpoint.clone())
        .ok_or_else(|| {
            ApiError::unavailable(
                "browsing buckets needs [hosting] backup_endpoint (the object storage as the \
                 control plane reaches it)",
            )
        })?;
    let (key, secret) = credentials(state, tenant).await?;
    BucketClient::new(&endpoint, key, secret).map_err(|e| ApiError::internal(&e))
}

async fn credentials(state: &super::AppState, tenant: Uuid) -> ApiResult<(String, String)> {
    let vault = state
        .vault
        .as_deref()
        .ok_or_else(|| ApiError::unavailable("the vault is not configured"))?;
    crate::storage::console_credentials(&*state.storage, vault, tenant)
        .await
        .map_err(|e| ApiError::internal(&e))
}

/// Objects and folders directly below a prefix.
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/storage/buckets/{name}/objects",
    tag = "storage",
    params(("tenant" = Uuid, Path), ("name" = String, Path), ListQuery),
    responses((status = 200, body = BucketListing)))]
pub async fn list_objects(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, name)): Path<(Uuid, String)>,
    Query(query): Query<ListQuery>,
) -> ApiResult<Json<BucketListing>> {
    tenant_scope(&state, &authed, tenant).await?;
    if query.prefix.len() > 1024 {
        return Err(ApiError::bad_request(
            "the prefix is longer than 1024 bytes",
        ));
    }
    let client = client(&state, tenant, &name).await?;
    let limit = query.limit.unwrap_or(100).clamp(1, 1000);
    Ok(Json(
        client
            .list(&name, &query.prefix, query.token.as_deref(), limit, false)
            .await?,
    ))
}

/// Objects and bytes of a bucket.
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/storage/buckets/{name}/usage",
    tag = "storage",
    params(("tenant" = Uuid, Path), ("name" = String, Path)),
    responses((status = 200, body = BucketUsage)))]
pub async fn usage(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, name)): Path<(Uuid, String)>,
) -> ApiResult<Json<BucketUsage>> {
    tenant_scope(&state, &authed, tenant).await?;
    let client = client(&state, tenant, &name).await?;
    Ok(Json(client.usage(&name).await?))
}

/// An object's metadata.
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/storage/buckets/{name}/object",
    tag = "storage",
    params(("tenant" = Uuid, Path), ("name" = String, Path), KeyQuery),
    responses((status = 200, body = BucketObjectInfo), (status = 404)))]
pub async fn object(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, name)): Path<(Uuid, String)>,
    Query(query): Query<KeyQuery>,
) -> ApiResult<Json<BucketObjectInfo>> {
    tenant_scope(&state, &authed, tenant).await?;
    let key = key_of(&query.key)?;
    let client = client(&state, tenant, &name).await?;
    client
        .head(&name, key)
        .await?
        .map(Json)
        .ok_or_else(ApiError::not_found)
}

/// An object's content, streamed as an attachment.
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/storage/buckets/{name}/object/content",
    tag = "storage",
    params(("tenant" = Uuid, Path), ("name" = String, Path), KeyQuery),
    responses((status = 200, description = "the object", content_type = "application/octet-stream"),
        (status = 404)))]
pub async fn download(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, name)): Path<(Uuid, String)>,
    Query(query): Query<KeyQuery>,
) -> ApiResult<Response> {
    let (org, _) = tenant_scope(&state, &authed, tenant).await?;
    let key = key_of(&query.key)?;
    let client = client(&state, tenant, &name).await?;
    let response = client
        .get(&name, key)
        .await?
        .ok_or_else(ApiError::not_found)?;
    let entry = audit(
        &authed,
        org,
        tenant,
        "storage.object.download",
        format!("bucket:{name}"),
    )
    .after(serde_json::json!({ "key": key }));
    state.store.record_audit(entry).await?;
    let file = key.rsplit('/').next().unwrap_or(key);
    let file: String = file
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || "._-".contains(c) {
                c
            } else {
                '_'
            }
        })
        .collect();
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CONTENT_TYPE,
        header::HeaderValue::from_static("application/octet-stream"),
    );
    headers.insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-store"),
    );
    headers.insert(
        "x-content-type-options",
        header::HeaderValue::from_static("nosniff"),
    );
    if let Ok(value) = format!(
        "attachment; filename=\"{}\"",
        if file.is_empty() { "object" } else { &file }
    )
    .parse()
    {
        headers.insert(header::CONTENT_DISPOSITION, value);
    }
    if let Some(length) = response.headers().get(header::CONTENT_LENGTH) {
        headers.insert(header::CONTENT_LENGTH, length.clone());
    }
    Ok((headers, Body::new(response.into_body())).into_response())
}

/// A presigned link to an object at the public S3 endpoint (`[hosting] storage_endpoint`).
#[utoipa::path(post, path = "/api/v1/tenants/{tenant}/storage/buckets/{name}/object/link",
    tag = "storage", request_body = ObjectLinkInput,
    params(("tenant" = Uuid, Path), ("name" = String, Path)),
    responses((status = 200, body = BucketObjectLink),
        (status = 409, description = "the installation has no public S3 endpoint")))]
pub async fn link(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, name)): Path<(Uuid, String)>,
    Json(input): Json<ObjectLinkInput>,
) -> ApiResult<Json<BucketObjectLink>> {
    let (org, _) = tenant_scope(&state, &authed, tenant).await?;
    let key = key_of(&input.key)?;
    let client = client(&state, tenant, &name).await?;
    if client.head(&name, key).await?.is_none() {
        return Err(ApiError::not_found());
    }
    let public = state
        .hosting_config
        .as_ref()
        .and_then(|h| h.storage_endpoint.clone())
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::CONFLICT,
                "no_public_endpoint",
                "the installation has no public S3 endpoint; download through the console",
            )
        })?;
    let seconds = input
        .expires_seconds
        .unwrap_or(300)
        .clamp(1, MAX_LINK_SECONDS);
    let (access_key, secret) = credentials(&state, tenant).await?;
    let url = crate::bucket_objects::presign(&public, &access_key, &secret, &name, key, seconds)
        .ok_or_else(|| ApiError::internal(&"the public S3 endpoint is not a URL"))?;
    let entry = audit(
        &authed,
        org,
        tenant,
        "storage.object.link",
        format!("bucket:{name}"),
    )
    .after(serde_json::json!({ "key": key, "expires_seconds": seconds }));
    state.store.record_audit(entry).await?;
    let expires =
        crate::clock::now() + time::Duration::seconds(i64::try_from(seconds).unwrap_or(0));
    Ok(Json(BucketObjectLink {
        url,
        expires_at: crate::clock::format(expires),
    }))
}

/// Stores an object in one request (up to 32 MiB; larger files go through multipart uploads).
#[utoipa::path(put, path = "/api/v1/tenants/{tenant}/storage/buckets/{name}/object",
    tag = "storage", request_body(content = Vec<u8>, content_type = "application/octet-stream"),
    params(("tenant" = Uuid, Path), ("name" = String, Path), KeyQuery),
    responses((status = 201, body = StoredBucketObject)))]
pub async fn put_object(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, name)): Path<(Uuid, String)>,
    Query(query): Query<KeyQuery>,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<(StatusCode, Json<StoredBucketObject>)> {
    let (org, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigWrite, scope)?;
    let key = key_of(&query.key)?.to_owned();
    let client = client(&state, tenant, &name).await?;
    let content_type = content_type(&headers);
    let size = body.len();
    let etag = client
        .put(&name, &key, content_type.as_deref(), body)
        .await?;
    let entry = audit(
        &authed,
        org,
        tenant,
        "storage.object.put",
        format!("bucket:{name}"),
    )
    .after(serde_json::json!({ "key": key, "size": size }));
    state.store.record_audit(entry).await?;
    Ok((StatusCode::CREATED, Json(StoredBucketObject { key, etag })))
}

fn content_type(headers: &HeaderMap) -> Option<String> {
    headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .filter(|v| !v.is_empty() && v.len() <= 255)
        .map(str::to_owned)
}

/// Removes an object.
#[utoipa::path(delete, path = "/api/v1/tenants/{tenant}/storage/buckets/{name}/object",
    tag = "storage",
    params(("tenant" = Uuid, Path), ("name" = String, Path), KeyQuery),
    responses((status = 204)))]
pub async fn delete_object(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, name)): Path<(Uuid, String)>,
    Query(query): Query<KeyQuery>,
) -> ApiResult<StatusCode> {
    let (org, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigWrite, scope)?;
    let key = key_of(&query.key)?;
    let client = client(&state, tenant, &name).await?;
    client.delete(&name, key).await?;
    let entry = audit(
        &authed,
        org,
        tenant,
        "storage.object.delete",
        format!("bucket:{name}"),
    )
    .after(serde_json::json!({ "key": key }));
    state.store.record_audit(entry).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Starts a multipart upload (parts of at least 5 MiB except the last, at most 32 MiB each).
#[utoipa::path(post, path = "/api/v1/tenants/{tenant}/storage/buckets/{name}/uploads",
    tag = "storage", request_body = ObjectUploadInput,
    params(("tenant" = Uuid, Path), ("name" = String, Path)),
    responses((status = 201, body = ObjectUploadView)))]
pub async fn create_upload(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, name)): Path<(Uuid, String)>,
    Json(input): Json<ObjectUploadInput>,
) -> ApiResult<(StatusCode, Json<ObjectUploadView>)> {
    let (_, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigWrite, scope)?;
    let key = key_of(&input.key)?.to_owned();
    let content_type = input
        .content_type
        .filter(|t| !t.is_empty() && t.len() <= 255 && !t.chars().any(char::is_control));
    let client = client(&state, tenant, &name).await?;
    let upload_id = client
        .create_upload(&name, &key, content_type.as_deref())
        .await?;
    Ok((
        StatusCode::CREATED,
        Json(ObjectUploadView { upload_id, key }),
    ))
}

/// Stores one part of a multipart upload.
#[utoipa::path(put,
    path = "/api/v1/tenants/{tenant}/storage/buckets/{name}/uploads/{upload}/parts/{number}",
    tag = "storage", request_body(content = Vec<u8>, content_type = "application/octet-stream"),
    params(("tenant" = Uuid, Path), ("name" = String, Path), ("upload" = String, Path),
        ("number" = u32, Path), KeyQuery),
    responses((status = 200, body = ObjectPartView)))]
pub async fn upload_part(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, name, upload, number)): Path<(Uuid, String, String, u32)>,
    Query(query): Query<KeyQuery>,
    body: Bytes,
) -> ApiResult<Json<ObjectPartView>> {
    let (_, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigWrite, scope)?;
    if !(1..=10_000).contains(&number) {
        return Err(ApiError::bad_request("a part number is 1–10000"));
    }
    let key = key_of(&query.key)?;
    let client = client(&state, tenant, &name).await?;
    let etag = client
        .upload_part(&name, key, &upload, number, body)
        .await?;
    Ok(Json(ObjectPartView { number, etag }))
}

/// Completes a multipart upload.
#[utoipa::path(post,
    path = "/api/v1/tenants/{tenant}/storage/buckets/{name}/uploads/{upload}/complete",
    tag = "storage", request_body = ObjectUploadComplete,
    params(("tenant" = Uuid, Path), ("name" = String, Path), ("upload" = String, Path)),
    responses((status = 201, body = StoredBucketObject)))]
pub async fn complete_upload(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, name, upload)): Path<(Uuid, String, String)>,
    Json(input): Json<ObjectUploadComplete>,
) -> ApiResult<(StatusCode, Json<StoredBucketObject>)> {
    let (org, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigWrite, scope)?;
    let key = key_of(&input.key)?.to_owned();
    if input.parts.is_empty() || input.parts.len() > 10_000 {
        return Err(ApiError::bad_request("an upload has 1–10000 parts"));
    }
    let client = client(&state, tenant, &name).await?;
    let parts: Vec<(u32, String)> = input
        .parts
        .into_iter()
        .map(|p| (p.number, p.etag))
        .collect();
    let etag = client.complete_upload(&name, &key, &upload, &parts).await?;
    let entry = audit(
        &authed,
        org,
        tenant,
        "storage.object.put",
        format!("bucket:{name}"),
    )
    .after(serde_json::json!({ "key": key, "parts": parts.len() }));
    state.store.record_audit(entry).await?;
    Ok((StatusCode::CREATED, Json(StoredBucketObject { key, etag })))
}

/// Abandons a multipart upload and its parts.
#[utoipa::path(delete, path = "/api/v1/tenants/{tenant}/storage/buckets/{name}/uploads/{upload}",
    tag = "storage",
    params(("tenant" = Uuid, Path), ("name" = String, Path), ("upload" = String, Path), KeyQuery),
    responses((status = 204)))]
pub async fn abort_upload(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, name, upload)): Path<(Uuid, String, String)>,
    Query(query): Query<KeyQuery>,
) -> ApiResult<StatusCode> {
    let (_, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigWrite, scope)?;
    let key = key_of(&query.key)?;
    let client = client(&state, tenant, &name).await?;
    client.abort_upload(&name, key, &upload).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// A bucket's versioning.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct BucketVersioning {
    /// `Enabled` or `Suspended`; none when it was never enabled (only in answers).
    pub status: Option<String>,
}

/// A bucket's lifecycle rules.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct BucketLifecycle {
    /// Empty: no rules.
    pub rules: Vec<LifecycleRule>,
}

/// A bucket's versioning (ADR-0107).
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/storage/buckets/{name}/versioning",
    tag = "storage", params(("tenant" = Uuid, Path), ("name" = String, Path)),
    responses((status = 200, body = BucketVersioning)))]
pub async fn versioning(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, name)): Path<(Uuid, String)>,
) -> ApiResult<Json<BucketVersioning>> {
    tenant_scope(&state, &authed, tenant).await?;
    let client = client(&state, tenant, &name).await?;
    Ok(Json(BucketVersioning {
        status: client.versioning(&name).await?,
    }))
}

/// Enables or suspends versioning (ADR-0107); it cannot be switched off again.
#[utoipa::path(put, path = "/api/v1/tenants/{tenant}/storage/buckets/{name}/versioning",
    tag = "storage", request_body = BucketVersioning,
    params(("tenant" = Uuid, Path), ("name" = String, Path)),
    responses((status = 200, body = BucketVersioning)))]
pub async fn set_versioning(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, name)): Path<(Uuid, String)>,
    Json(input): Json<BucketVersioning>,
) -> ApiResult<Json<BucketVersioning>> {
    let (org, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigWrite, scope)?;
    let enabled = match input.status.as_deref() {
        Some("Enabled") => true,
        Some("Suspended") => false,
        _ => return Err(ApiError::bad_request("status is Enabled or Suspended")),
    };
    let client = client(&state, tenant, &name).await?;
    client.set_versioning(&name, enabled).await?;
    let entry = audit(
        &authed,
        org,
        tenant,
        "storage.bucket.versioning",
        format!("bucket:{name}"),
    )
    .after(serde_json::json!({ "status": input.status }));
    state.store.record_audit(entry).await?;
    Ok(Json(input))
}

/// A bucket's lifecycle rules (ADR-0107).
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/storage/buckets/{name}/lifecycle",
    tag = "storage", params(("tenant" = Uuid, Path), ("name" = String, Path)),
    responses((status = 200, body = BucketLifecycle)))]
pub async fn lifecycle(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, name)): Path<(Uuid, String)>,
) -> ApiResult<Json<BucketLifecycle>> {
    tenant_scope(&state, &authed, tenant).await?;
    let client = client(&state, tenant, &name).await?;
    Ok(Json(BucketLifecycle {
        rules: client.lifecycle(&name).await?,
    }))
}

/// Replaces a bucket's lifecycle rules (ADR-0107); an empty list removes them.
#[utoipa::path(put, path = "/api/v1/tenants/{tenant}/storage/buckets/{name}/lifecycle",
    tag = "storage", request_body = BucketLifecycle,
    params(("tenant" = Uuid, Path), ("name" = String, Path)),
    responses((status = 200, body = BucketLifecycle)))]
pub async fn set_lifecycle(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, name)): Path<(Uuid, String)>,
    Json(input): Json<BucketLifecycle>,
) -> ApiResult<Json<BucketLifecycle>> {
    let (org, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigWrite, scope)?;
    if input.rules.len() > 100 {
        return Err(ApiError::bad_request(
            "a bucket has at most 100 lifecycle rules",
        ));
    }
    for (i, rule) in input.rules.iter().enumerate() {
        if rule.id.chars().count() > 255 || rule.prefix.len() > 1024 {
            return Err(ApiError::bad_request(
                "an id has at most 255 characters, a prefix 1024 bytes",
            )
            .at(format!("rules[{i}]")));
        }
        let days = [
            rule.expiration_days,
            rule.noncurrent_days,
            rule.abort_upload_days,
        ];
        if days.iter().all(Option::is_none) {
            return Err(
                ApiError::bad_request("a rule needs at least one action").at(format!("rules[{i}]"))
            );
        }
        if days.iter().flatten().any(|d| *d == 0) {
            return Err(ApiError::bad_request("days are at least 1").at(format!("rules[{i}]")));
        }
    }
    let client = client(&state, tenant, &name).await?;
    client.set_lifecycle(&name, &input.rules).await?;
    let entry = audit(
        &authed,
        org,
        tenant,
        "storage.bucket.lifecycle",
        format!("bucket:{name}"),
    )
    .after(serde_json::json!({ "rules": input.rules }));
    state.store.record_audit(entry).await?;
    Ok(Json(input))
}
