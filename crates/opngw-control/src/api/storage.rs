//! Buckets and access keys of the object storage (M19, ADR-0061). A key's secret is shown once,
//! when it is created; data keys never leave the control plane except to storage nodes.

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::routing::{delete, get};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use super::config::{audit, tenant_scope};
use super::realms::PageQuery;
use super::{ApiError, ApiResult, AppStateRef, Authed};
use crate::domain::Permission;
use crate::store::{StorageBucket, StorageKey};

/// Most buckets one access key may list.
const MAX_KEY_BUCKETS: usize = 100;

pub(super) fn routes() -> Router<AppStateRef> {
    Router::new()
        .route(
            "/tenants/{tenant}/storage/buckets",
            get(buckets).post(create_bucket),
        )
        .route(
            "/tenants/{tenant}/storage/buckets/{name}",
            delete(delete_bucket),
        )
        .route("/tenants/{tenant}/storage/keys", get(keys).post(create_key))
        .route("/tenants/{tenant}/storage/keys/{id}", delete(delete_key))
}

/// A bucket.
#[derive(Debug, Serialize, ToSchema)]
pub struct BucketView {
    pub id: Uuid,
    pub name: String,
    pub created_at: String,
}

/// A page of buckets by name.
#[derive(Debug, Serialize, ToSchema)]
pub struct BucketPage {
    pub buckets: Vec<BucketView>,
    pub total: i64,
}

/// A new bucket.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct BucketInput {
    /// 3–63 lowercase letters, digits and hyphens, beginning and ending with a letter or digit;
    /// unique in the installation.
    pub name: String,
}

/// An access key without its secret.
#[derive(Debug, Serialize, ToSchema)]
pub struct KeyView {
    /// The access key id.
    pub id: String,
    pub name: String,
    /// Whether it may write (otherwise read and list only).
    pub write: bool,
    /// Whether it reaches every bucket of the tenant, including later ones.
    pub all_buckets: bool,
    /// The buckets it reaches otherwise.
    pub buckets: Vec<String>,
    pub created_at: String,
}

/// A page of access keys by name.
#[derive(Debug, Serialize, ToSchema)]
pub struct KeyPage {
    pub keys: Vec<KeyView>,
    pub total: i64,
}

/// A new access key.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct KeyInput {
    /// 1–100 characters.
    pub name: String,
    #[serde(default)]
    pub write: bool,
    /// Bucket names; empty: every bucket of the tenant, including later ones.
    #[serde(default)]
    pub buckets: Vec<String>,
}

/// A created access key with its secret (shown only now).
#[derive(Serialize, ToSchema)]
pub struct CreatedKey {
    #[serde(flatten)]
    pub key: KeyView,
    pub secret: String,
}

impl std::fmt::Debug for CreatedKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CreatedKey")
            .field("key", &self.key)
            .finish_non_exhaustive()
    }
}

fn bucket_view(b: StorageBucket) -> BucketView {
    BucketView {
        id: b.id,
        name: b.name,
        created_at: crate::clock::format(b.created_at),
    }
}

fn key_view(k: StorageKey) -> KeyView {
    KeyView {
        id: k.id,
        name: k.name,
        write: k.write,
        all_buckets: k.all_buckets,
        buckets: k.buckets,
        created_at: crate::clock::format(k.created_at),
    }
}

/// The tenant's buckets.
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/storage/buckets", tag = "storage",
    params(("tenant" = Uuid, Path), PageQuery),
    responses((status = 200, body = BucketPage)))]
pub async fn buckets(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
    Query(query): Query<PageQuery>,
) -> ApiResult<Json<BucketPage>> {
    tenant_scope(&state, &authed, tenant).await?;
    let (offset, limit) = query.range();
    let (list, total) = state
        .storage
        .storage_buckets(tenant, query.q.trim(), offset, limit)
        .await?;
    Ok(Json(BucketPage {
        buckets: list.into_iter().map(bucket_view).collect(),
        total,
    }))
}

/// Creates a bucket.
#[utoipa::path(post, path = "/api/v1/tenants/{tenant}/storage/buckets", tag = "storage",
    request_body = BucketInput, params(("tenant" = Uuid, Path)),
    responses((status = 201, body = BucketView), (status = 409, description = "name taken")))]
pub async fn create_bucket(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
    Json(input): Json<BucketInput>,
) -> ApiResult<(StatusCode, Json<BucketView>)> {
    let (org, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigWrite, scope)?;
    if !crate::storage::valid_bucket_name(&input.name) {
        return Err(ApiError::bad_request(
            "a bucket name has 3–63 lowercase letters, digits and single hyphens, \
             beginning and ending with a letter or digit",
        ));
    }
    let vault = state
        .vault
        .as_ref()
        .ok_or_else(|| ApiError::unavailable("the vault is not configured"))?;
    let id = Uuid::new_v4();
    let bucket = StorageBucket {
        id,
        tenant_id: tenant,
        name: input.name,
        sealed_key: crate::storage::new_data_key(vault, id).map_err(|e| ApiError::internal(&e))?,
        created_at: crate::clock::now(),
    };
    let entry = audit(
        &authed,
        org,
        tenant,
        "storage.bucket.create",
        format!("bucket:{}", bucket.name),
    );
    state.storage.create_storage_bucket(&bucket, entry).await?;
    state.storage_hub.notify();
    Ok((StatusCode::CREATED, Json(bucket_view(bucket))))
}

/// Removes a bucket; storage nodes delete its objects.
#[utoipa::path(delete, path = "/api/v1/tenants/{tenant}/storage/buckets/{name}", tag = "storage",
    params(("tenant" = Uuid, Path), ("name" = String, Path)),
    responses((status = 204)))]
pub async fn delete_bucket(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, name)): Path<(Uuid, String)>,
) -> ApiResult<StatusCode> {
    let (org, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigWrite, scope)?;
    // A public bucket's hosts leave the gateways' configuration with it (ADR-0127).
    let public = match state.storage.bucket_public(tenant, &name).await? {
        Some(bucket) => {
            bucket.public_url
                || state
                    .storage
                    .bucket_domains(bucket.id)
                    .await?
                    .iter()
                    .any(crate::store::BucketDomain::active)
        }
        None => false,
    };
    let entry = audit(
        &authed,
        org,
        tenant,
        "storage.bucket.delete",
        format!("bucket:{name}"),
    );
    state
        .storage
        .delete_storage_bucket(tenant, &name, entry)
        .await?;
    state.storage_hub.notify();
    if public {
        super::config::republish(&state, None).await?;
    }
    Ok(StatusCode::NO_CONTENT)
}

/// The tenant's access keys (without secrets).
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/storage/keys", tag = "storage",
    params(("tenant" = Uuid, Path), PageQuery),
    responses((status = 200, body = KeyPage)))]
pub async fn keys(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
    Query(query): Query<PageQuery>,
) -> ApiResult<Json<KeyPage>> {
    tenant_scope(&state, &authed, tenant).await?;
    let (offset, limit) = query.range();
    let (list, total) = state
        .storage
        .storage_keys(tenant, query.q.trim(), offset, limit)
        .await?;
    Ok(Json(KeyPage {
        keys: list.into_iter().map(key_view).collect(),
        total,
    }))
}

/// Creates an access key; the response holds the secret, which is not shown again.
#[utoipa::path(post, path = "/api/v1/tenants/{tenant}/storage/keys", tag = "storage",
    request_body = KeyInput, params(("tenant" = Uuid, Path)),
    responses((status = 201, body = CreatedKey)))]
pub async fn create_key(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
    Json(input): Json<KeyInput>,
) -> ApiResult<(StatusCode, Json<CreatedKey>)> {
    let (org, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigWrite, scope)?;
    let name = input.name.trim().to_owned();
    if name.is_empty() || name.chars().count() > 100 {
        return Err(ApiError::bad_request("name must have 1–100 characters"));
    }
    let mut buckets = input.buckets;
    buckets.sort();
    buckets.dedup();
    if buckets.len() > MAX_KEY_BUCKETS {
        return Err(ApiError::bad_request(
            "an access key lists at most 100 buckets",
        ));
    }
    let vault = state
        .vault
        .as_ref()
        .ok_or_else(|| ApiError::unavailable("the vault is not configured"))?;
    let (id, secret, sealed_secret) =
        crate::storage::new_access_key(vault).map_err(|e| ApiError::internal(&e))?;
    let key = StorageKey {
        id,
        tenant_id: tenant,
        name,
        sealed_secret,
        write: input.write,
        all_buckets: buckets.is_empty(),
        buckets,
        created_at: crate::clock::now(),
    };
    let entry = audit(
        &authed,
        org,
        tenant,
        "storage.key.create",
        format!("storage-key:{}", key.id),
    )
    .after(serde_json::json!({
        "name": key.name,
        "write": key.write,
        "buckets": key.buckets,
    }));
    state.storage.create_storage_key(&key, entry).await?;
    state.storage_hub.notify();
    Ok((
        StatusCode::CREATED,
        Json(CreatedKey {
            key: key_view(key),
            secret,
        }),
    ))
}

/// Revokes an access key.
#[utoipa::path(delete, path = "/api/v1/tenants/{tenant}/storage/keys/{id}", tag = "storage",
    params(("tenant" = Uuid, Path), ("id" = String, Path)),
    responses((status = 204)))]
pub async fn delete_key(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id)): Path<(Uuid, String)>,
) -> ApiResult<StatusCode> {
    let (org, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigWrite, scope)?;
    let entry = audit(
        &authed,
        org,
        tenant,
        "storage.key.delete",
        format!("storage-key:{id}"),
    );
    state.storage.delete_storage_key(tenant, &id, entry).await?;
    state.storage_hub.notify();
    Ok(StatusCode::NO_CONTENT)
}
