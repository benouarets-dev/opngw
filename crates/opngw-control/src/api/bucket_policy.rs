//! Bucket policies and signed URLs (ADR-0127 addendum), modelled on Cloudflare R2 and S3: the
//! policy decides which keys the public hosts serve, which signed URLs the control plane issues
//! and the bucket's CORS rule; signed URLs are presigned S3 requests at the public S3 endpoint,
//! signed with the bucket's signing key, and `…/revoke` replaces that key.

use axum::extract::{Path, State};
use axum::http::{Method, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use super::config::{audit, republish, tenant_scope};
use super::{ApiError, ApiResult, AppState, AppStateRef, Authed};
use crate::bucket_objects::valid_key;
use crate::bucket_policy::BucketPolicy;
use crate::domain::Permission;
use crate::store::BucketPublic;

pub(super) fn routes() -> Router<AppStateRef> {
    Router::new()
        .route(
            "/tenants/{tenant}/storage/buckets/{name}/policy",
            get(policy).put(set_policy),
        )
        .route(
            "/tenants/{tenant}/storage/buckets/{name}/signed-urls",
            post(sign),
        )
        .route(
            "/tenants/{tenant}/storage/buckets/{name}/signed-urls/revoke",
            post(revoke),
        )
}

/// A bucket's policy with its signing key's state.
#[derive(Debug, Serialize, ToSchema)]
pub struct BucketPolicyView {
    pub bucket: String,
    pub policy: BucketPolicy,
    /// The signing key's generation; `…/signed-urls/revoke` raises it.
    pub signing_generation: u32,
    /// RFC 3339; absent while the bucket has the default policy.
    pub updated_at: Option<String>,
}

/// A signed URL to issue.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SignedUrlInput {
    /// `GET`, `HEAD`, `PUT` or `DELETE`.
    #[serde(default = "get_method")]
    pub method: String,
    /// The object key (1–1024 bytes).
    pub key: String,
    /// Lifetime in seconds (default 3600, at most the policy's `max_expires_seconds`).
    #[serde(default = "hour")]
    pub expires_seconds: u32,
}

fn get_method() -> String {
    "GET".into()
}
const fn hour() -> u32 {
    3600
}

/// A signed URL: anyone holding it may send `method` to it until it expires or the signing key
/// is replaced.
#[derive(Debug, Serialize, ToSchema)]
pub struct SignedUrlView {
    pub url: String,
    pub method: String,
    pub key: String,
    /// RFC 3339.
    pub expires_at: String,
}

/// The new signing key's generation.
#[derive(Debug, Serialize, ToSchema)]
pub struct SigningKeyView {
    pub signing_generation: u32,
}

async fn bucket(state: &AppState, tenant: Uuid, name: &str) -> ApiResult<BucketPublic> {
    state
        .storage
        .bucket_public(tenant, name)
        .await?
        .ok_or_else(ApiError::not_found)
}

async fn view(state: &AppState, bucket: &BucketPublic) -> ApiResult<BucketPolicyView> {
    let stored = state.storage.bucket_policy(bucket.id).await?;
    Ok(BucketPolicyView {
        bucket: bucket.name.clone(),
        policy: BucketPolicy::parse(stored.as_ref().map(|s| s.policy.as_str())),
        signing_generation: stored.as_ref().map_or(0, |s| s.signing_generation),
        updated_at: stored.map(|s| crate::clock::format(s.updated_at)),
    })
}

/// Storage nodes (signing keys) and gateways (public prefixes, CORS) follow a change.
async fn publish(state: &AppState) -> ApiResult<()> {
    state.storage_hub.notify();
    republish(state, None).await.map(|_| ())
}

/// The bucket's policy: public prefixes, signed URLs and CORS.
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/storage/buckets/{name}/policy",
    tag = "storage", params(("tenant" = Uuid, Path), ("name" = String, Path)),
    responses((status = 200, body = BucketPolicyView), (status = 404, body = super::ErrorBody)))]
pub async fn policy(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, name)): Path<(Uuid, String)>,
) -> ApiResult<Json<BucketPolicyView>> {
    tenant_scope(&state, &authed, tenant).await?;
    let bucket = bucket(&state, tenant, &name).await?;
    Ok(Json(view(&state, &bucket).await?))
}

/// Replaces the bucket's policy.
///
/// `public_prefixes` limits what the managed URL and custom domains serve; `signed_urls` limits
/// the signed URLs `…/signed-urls` issues (turning them off withdraws the signing key, so issued
/// URLs stop working); `cors` applies on the public hosts (reads) and on the S3 endpoint.
#[utoipa::path(put, path = "/api/v1/tenants/{tenant}/storage/buckets/{name}/policy",
    tag = "storage", request_body = BucketPolicy,
    params(("tenant" = Uuid, Path), ("name" = String, Path)),
    responses((status = 200, body = BucketPolicyView), (status = 400, body = super::ErrorBody),
              (status = 404, body = super::ErrorBody)))]
pub async fn set_policy(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, name)): Path<(Uuid, String)>,
    Json(input): Json<BucketPolicy>,
) -> ApiResult<Json<BucketPolicyView>> {
    let (org, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigWrite, scope)?;
    input.validate().map_err(ApiError::bad_request)?;
    let bucket = bucket(&state, tenant, &name).await?;
    let text = serde_json::to_string(&input).map_err(|e| ApiError::internal(&e))?;
    let entry = audit(
        &authed,
        org,
        tenant,
        "storage.bucket.policy.update",
        format!("bucket:{name}"),
    )
    .after(serde_json::to_value(&input).unwrap_or_default());
    state
        .storage
        .set_bucket_policy(bucket.id, &text, input.signed_urls.enabled, entry)
        .await?;
    publish(&state).await?;
    Ok(Json(view(&state, &bucket).await?))
}

/// Issues a signed URL for one object.
///
/// A presigned S3 request at the installation's public S3 endpoint, signed with the bucket's
/// signing key; the policy decides the methods, keys and the longest lifetime. Only an audit
/// entry is kept, never the URL.
#[utoipa::path(post, path = "/api/v1/tenants/{tenant}/storage/buckets/{name}/signed-urls",
    tag = "storage", request_body = SignedUrlInput,
    params(("tenant" = Uuid, Path), ("name" = String, Path)),
    responses((status = 201, body = SignedUrlView), (status = 400, body = super::ErrorBody),
              (status = 403, body = super::ErrorBody, description = "the policy refuses it"),
              (status = 404, body = super::ErrorBody),
              (status = 409, description = "the installation has no public S3 endpoint")))]
pub async fn sign(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, name)): Path<(Uuid, String)>,
    Json(input): Json<SignedUrlInput>,
) -> ApiResult<(StatusCode, Json<SignedUrlView>)> {
    let (org, scope) = tenant_scope(&state, &authed, tenant).await?;
    // A signed URL hands out access to the object: reading needs reading, the others writing.
    let write = input.method != "GET" && input.method != "HEAD";
    authed.require(
        if write {
            Permission::ConfigWrite
        } else {
            Permission::ConfigRead
        },
        scope,
    )?;
    let method = match input.method.as_str() {
        "GET" => Method::GET,
        "HEAD" => Method::HEAD,
        "PUT" => Method::PUT,
        "DELETE" => Method::DELETE,
        _ => return Err(ApiError::bad_request("method is GET, HEAD, PUT or DELETE")),
    };
    if !valid_key(&input.key) {
        return Err(ApiError::bad_request(
            "an object key has 1–1024 bytes without control characters",
        ));
    }
    let bucket = bucket(&state, tenant, &name).await?;
    let stored = state.storage.bucket_policy(bucket.id).await?;
    let policy = BucketPolicy::parse(stored.as_ref().map(|s| s.policy.as_str()));
    policy
        .allows_signed(&input.method, &input.key, input.expires_seconds)
        .map_err(|message| ApiError::new(StatusCode::FORBIDDEN, "policy", message))?;
    let endpoint = state
        .hosting_config
        .as_ref()
        .and_then(|h| h.storage_endpoint.clone())
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::CONFLICT,
                "no_public_endpoint",
                "the installation has no public S3 endpoint ([hosting] storage_endpoint)",
            )
        })?;
    let vault = state
        .vault
        .as_deref()
        .ok_or_else(|| ApiError::unavailable("the vault is not configured"))?;
    let generation = stored.map_or(0, |s| s.signing_generation);
    let secret =
        crate::storage::signing_secret(state.storage.as_ref(), vault, bucket.id, generation)
            .await
            .map_err(|e| ApiError::internal(&e))?;
    let url = crate::bucket_objects::presign_method(
        &endpoint,
        &method,
        (
            &crate::storage::signing_key_id(bucket.id, generation),
            &secret,
        ),
        (&bucket.name, &input.key),
        u64::from(input.expires_seconds),
    )
    .ok_or_else(|| ApiError::internal(&"the public S3 endpoint is not a URL"))?;
    let entry = audit(
        &authed,
        org,
        tenant,
        "storage.bucket.signed_url",
        format!("bucket:{name}"),
    )
    .after(serde_json::json!({
        "method": input.method, "key": input.key, "expires_seconds": input.expires_seconds,
    }));
    state.store.record_audit(entry).await?;
    let expires = crate::clock::now() + time::Duration::seconds(i64::from(input.expires_seconds));
    Ok((
        StatusCode::CREATED,
        Json(SignedUrlView {
            url,
            method: input.method,
            key: input.key,
            expires_at: crate::clock::format(expires),
        }),
    ))
}

/// Revokes every signed URL of the bucket by replacing its signing key.
#[utoipa::path(post, path = "/api/v1/tenants/{tenant}/storage/buckets/{name}/signed-urls/revoke",
    tag = "storage", params(("tenant" = Uuid, Path), ("name" = String, Path)),
    responses((status = 200, body = SigningKeyView), (status = 404, body = super::ErrorBody)))]
pub async fn revoke(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, name)): Path<(Uuid, String)>,
) -> ApiResult<Json<SigningKeyView>> {
    let (org, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigWrite, scope)?;
    let bucket = bucket(&state, tenant, &name).await?;
    let entry = audit(
        &authed,
        org,
        tenant,
        "storage.bucket.signed_urls.revoke",
        format!("bucket:{name}"),
    );
    let signing_generation = state
        .storage
        .rotate_bucket_signing(bucket.id, entry)
        .await?;
    state.storage_hub.notify();
    Ok(Json(SigningKeyView { signing_generation }))
}
