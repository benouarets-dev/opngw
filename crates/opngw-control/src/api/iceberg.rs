//! The Iceberg REST catalog of a bucket (ADR-0159 §5) under
//! `/tenants/{tenant}/iceberg/{bucket}/v1/…`, and enabling it in Cloudflare's R2 Data Catalog
//! paths (`/r2-catalog/{bucket}`, `basin-catalog` too, under `/tenants/{tenant}` and
//! `/client/v4/accounts/{tenant}`). Reading needs `config:read`, changing `config:write`.

use std::collections::HashMap;

use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::{Map, Value, json};
use uuid::Uuid;

use super::stream::{StreamError, ok};
use super::{AppStateRef, Authed};
use crate::audit::AuditEntry;
use crate::clock;
use crate::domain::{Permission, Scope};
use crate::pipelines::catalog::{self, CatalogError, Ctx, SEPARATOR};
use crate::store::StoreError;
use crate::store::pipelines::Catalog;

/// The REST catalog's routes.
pub(super) fn routes() -> Router<AppStateRef> {
    let base = "/tenants/{tenant}/iceberg/{bucket}/v1";
    Router::new()
        .route(&format!("{base}/config"), get(config))
        .route(
            &format!("{base}/namespaces"),
            get(list_namespaces).post(create_namespace),
        )
        .route(
            &format!("{base}/namespaces/{{ns}}"),
            get(load_namespace)
                .head(namespace_exists)
                .delete(drop_namespace),
        )
        .route(
            &format!("{base}/namespaces/{{ns}}/properties"),
            post(namespace_properties),
        )
        .route(
            &format!("{base}/namespaces/{{ns}}/tables"),
            get(list_tables).post(create_table),
        )
        .route(
            &format!("{base}/namespaces/{{ns}}/register"),
            post(register_table),
        )
        .route(
            &format!("{base}/namespaces/{{ns}}/tables/{{table}}"),
            get(load_table)
                .head(table_exists)
                .post(commit_table)
                .delete(drop_table),
        )
        .route(
            &format!("{base}/namespaces/{{ns}}/tables/{{table}}/metrics"),
            post(metrics),
        )
        .route(&format!("{base}/tables/rename"), post(rename_table))
}

/// Enabling catalogs below `base` (`/tenants/{tenant}` or `/accounts/{tenant}`).
pub(super) fn management_routes(base: &str) -> Router<AppStateRef> {
    let mut router = Router::new();
    for name in ["r2-catalog", "basin-catalog"] {
        router = router
            .route(&format!("{base}/{name}"), get(list_catalogs))
            .route(&format!("{base}/{name}/{{bucket}}"), get(get_catalog))
            .route(&format!("{base}/{name}/{{bucket}}/enable"), post(enable))
            .route(&format!("{base}/{name}/{{bucket}}/disable"), post(disable));
    }
    router
}

/// R2 SQL below `base` (`/tenants/{tenant}`, `/accounts/{tenant}`: R2 SQL's own host shape
/// `/api/v1/accounts/{account}/r2-sql/query/{bucket}`, and Cloudflare's `/client/v4` paths).
pub(super) fn sql_routes(base: &str) -> Router<AppStateRef> {
    let mut router = Router::new();
    for name in ["r2-sql", "basin-sql"] {
        router = router.route(
            &format!("{base}/{name}/query/{{bucket}}"),
            post(sql_query).layer(axum::extract::DefaultBodyLimit::max(1024 * 1024)),
        );
    }
    router
}

// ------------------------------------------------------------------------------- errors

/// An error in the REST catalog's shape (`{"error": {"message", "type", "code"}}`).
pub struct IcebergError(StatusCode, &'static str, String);

impl IntoResponse for IcebergError {
    fn into_response(self) -> Response {
        (
            self.0,
            Json(
                json!({ "error": { "message": self.2, "type": self.1, "code": self.0.as_u16() } }),
            ),
        )
            .into_response()
    }
}

impl From<CatalogError> for IcebergError {
    fn from(e: CatalogError) -> Self {
        match e {
            CatalogError::NotFound(t, m) => Self(StatusCode::NOT_FOUND, t, m),
            CatalogError::Conflict(t, m) => Self(StatusCode::CONFLICT, t, m),
            CatalogError::Invalid(m) => Self(StatusCode::BAD_REQUEST, "BadRequestException", m),
            CatalogError::TooLarge(m) => {
                Self(StatusCode::PAYLOAD_TOO_LARGE, "BadRequestException", m)
            }
            CatalogError::Unsupported(m) => Self(
                StatusCode::UNPROCESSABLE_ENTITY,
                "UnsupportedOperationException",
                m,
            ),
            CatalogError::Unavailable(m) => Self(
                StatusCode::SERVICE_UNAVAILABLE,
                "ServiceUnavailableException",
                m,
            ),
        }
    }
}

impl From<StoreError> for IcebergError {
    fn from(e: StoreError) -> Self {
        CatalogError::from(e).into()
    }
}

type Result<T> = std::result::Result<T, IcebergError>;

/// Opens the catalog after checking the caller's rights on the tenant.
async fn open(
    state: &AppStateRef,
    authed: &Authed,
    tenant: Uuid,
    bucket: &str,
    write: bool,
) -> Result<Ctx> {
    let t = state.store.tenant(tenant).await?.ok_or_else(|| {
        IcebergError(
            StatusCode::NOT_FOUND,
            "NoSuchWarehouseException",
            "no such account".into(),
        )
    })?;
    let scope = Scope::Tenant {
        org: t.organization_id,
        tenant,
    };
    let permission = if write {
        Permission::ConfigWrite
    } else {
        Permission::ConfigRead
    };
    if !authed.actor.can(permission, scope) {
        let mut person = authed.actor.clone();
        person.grant = None;
        return Err(if person.can(Permission::ConfigRead, scope) {
            IcebergError(
                StatusCode::FORBIDDEN,
                "ForbiddenException",
                "missing permission".into(),
            )
        } else {
            IcebergError(
                StatusCode::NOT_FOUND,
                "NoSuchWarehouseException",
                "no such account".into(),
            )
        });
    }
    Ok(Ctx::open(state, tenant, bucket).await?)
}

fn body(bytes: &Bytes) -> Result<Map<String, Value>> {
    match serde_json::from_slice(bytes) {
        Ok(Value::Object(o)) => Ok(o),
        _ => Err(IcebergError(
            StatusCode::BAD_REQUEST,
            "BadRequestException",
            "the body must be a JSON object".into(),
        )),
    }
}

/// A namespace from its path form (levels separated by U+001F) or a JSON array of levels.
fn namespace(levels: &[String]) -> Result<String> {
    if levels.is_empty()
        || levels
            .iter()
            .any(|l| l.is_empty() || l.contains(SEPARATOR) || l.len() > 128)
    {
        return Err(IcebergError(
            StatusCode::BAD_REQUEST,
            "BadRequestException",
            "invalid namespace".into(),
        ));
    }
    Ok(levels.join(&SEPARATOR.to_string()))
}

fn path_namespace(raw: &str) -> Result<String> {
    namespace(&raw.split(SEPARATOR).map(str::to_owned).collect::<Vec<_>>())
}

fn levels(ns: &str) -> Value {
    json!(ns.split(SEPARATOR).collect::<Vec<_>>())
}

fn valid_table(name: &str) -> Result<()> {
    if name.is_empty() || name.len() > 128 || name.contains('/') {
        return Err(IcebergError(
            StatusCode::BAD_REQUEST,
            "BadRequestException",
            "invalid table name".into(),
        ));
    }
    Ok(())
}

/// The public S3 endpoint Iceberg clients reach the table's files through
/// (`[hosting] storage_endpoint`, `install.sh --public-storage`). The internal endpoint of the
/// installation's own services (`backup_endpoint`, e.g. `http://storage:9000`) is never handed
/// out: clients outside cannot resolve it. Without a public endpoint the requests that hand out
/// S3 settings (create, register, load) answer `422` before they change anything.
fn public_endpoint(state: &AppStateRef) -> Result<String> {
    state
        .hosting_config
        .as_ref()
        .and_then(|h| h.storage_endpoint.clone())
        .filter(|e| !e.is_empty())
        .ok_or_else(|| {
            IcebergError(
                StatusCode::UNPROCESSABLE_ENTITY,
                "UnprocessableEntityException",
                "this installation publishes no S3 endpoint for the table files, so Iceberg \
                 clients cannot read them; the operator enables it with `install.sh \
                 --public-storage` ([hosting] storage_endpoint). R2 SQL and pipelines work \
                 without it"
                    .into(),
            )
        })
}

/// The S3 settings Iceberg clients read and write the table's files with.
fn storage_config(state: &AppStateRef, catalog: &Catalog, endpoint: &str) -> Value {
    let mut config = json!({
        "s3.endpoint": endpoint, "s3.region": "auto", "s3.path-style-access": "true",
        "client.region": "auto",
    });
    if let Some(vault) = state.vault.as_deref()
        && let Ok(secret) =
            crate::storage::open_access_key(vault, &catalog.key_id, &catalog.sealed_secret)
    {
        config["s3.access-key-id"] = json!(catalog.key_id);
        config["s3.secret-access-key"] = json!(secret);
    }
    config
}

fn load_result(
    state: &AppStateRef,
    ctx: &Ctx,
    endpoint: &str,
    (location, metadata): (String, Value),
) -> Response {
    Json(json!({
        "metadata-location": location, "metadata": metadata,
        "config": storage_config(state, &ctx.catalog, endpoint),
    }))
    .into_response()
}

// ------------------------------------------------------------------------- REST catalog

/// The catalog's configuration (no prefix, no overrides).
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/iceberg/{bucket}/v1/config", tag = "iceberg",
    params(("tenant" = Uuid, Path), ("bucket" = String, Path)),
    responses((status = 200, description = "the catalog's configuration")))]
pub async fn config(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, bucket)): Path<(Uuid, String)>,
) -> Result<Response> {
    let ctx = open(&state, &authed, tenant, &bucket, false).await?;
    Ok(Json(json!({
        "defaults": {}, "overrides": { "warehouse": catalog::warehouse(tenant, &ctx.catalog.bucket) },
    }))
    .into_response())
}

/// Lists namespaces (top level, or below `parent`).
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/iceberg/{bucket}/v1/namespaces", tag = "iceberg",
    params(("tenant" = Uuid, Path), ("bucket" = String, Path)),
    responses((status = 200, description = "the namespaces")))]
pub async fn list_namespaces(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, bucket)): Path<(Uuid, String)>,
    Query(query): Query<HashMap<String, String>>,
) -> Result<Response> {
    let ctx = open(&state, &authed, tenant, &bucket, false).await?;
    let parent = query.get("parent").map(|p| path_namespace(p)).transpose()?;
    let depth = parent
        .as_ref()
        .map_or(1, |p| p.split(SEPARATOR).count() + 1);
    let namespaces: Vec<Value> = ctx
        .db
        .namespaces(&ctx.catalog.id)
        .await?
        .into_iter()
        .map(|(n, _)| n)
        .filter(|n| {
            n.split(SEPARATOR).count() == depth
                && parent
                    .as_ref()
                    .is_none_or(|p| n.starts_with(&format!("{p}{SEPARATOR}")))
        })
        .map(|n| levels(&n))
        .collect();
    Ok(Json(json!({ "namespaces": namespaces })).into_response())
}

/// Creates a namespace.
#[utoipa::path(post, path = "/api/v1/tenants/{tenant}/iceberg/{bucket}/v1/namespaces", tag = "iceberg",
    params(("tenant" = Uuid, Path), ("bucket" = String, Path)),
    responses((status = 200, description = "the namespace")))]
pub async fn create_namespace(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, bucket)): Path<(Uuid, String)>,
    bytes: Bytes,
) -> Result<Response> {
    let ctx = open(&state, &authed, tenant, &bucket, true).await?;
    let body = body(&bytes)?;
    let levels_in: Vec<String> = body
        .get("namespace")
        .and_then(|n| serde_json::from_value(n.clone()).ok())
        .unwrap_or_default();
    let ns = namespace(&levels_in)?;
    let properties = body
        .get("properties")
        .filter(|p| p.is_object())
        .cloned()
        .unwrap_or_else(|| json!({}));
    match ctx
        .db
        .create_namespace(&ctx.catalog.id, &ns, &properties)
        .await
    {
        Err(StoreError::Conflict) => Err(IcebergError(
            StatusCode::CONFLICT,
            "AlreadyExistsException",
            "namespace already exists".into(),
        )),
        other => other.map_err(IcebergError::from),
    }?;
    Ok(Json(json!({ "namespace": levels(&ns), "properties": properties })).into_response())
}

async fn namespace_or_404(ctx: &Ctx, ns: &str) -> Result<Value> {
    ctx.namespace(ns).await?.ok_or_else(|| {
        IcebergError(
            StatusCode::NOT_FOUND,
            "NoSuchNamespaceException",
            "namespace does not exist".into(),
        )
    })
}

/// A namespace with its properties.
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/iceberg/{bucket}/v1/namespaces/{ns}", tag = "iceberg",
    params(("tenant" = Uuid, Path), ("bucket" = String, Path), ("ns" = String, Path, description = "namespace levels joined with %1F")),
    responses((status = 200, description = "the namespace and its properties")))]
pub async fn load_namespace(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, bucket, ns)): Path<(Uuid, String, String)>,
) -> Result<Response> {
    let ctx = open(&state, &authed, tenant, &bucket, false).await?;
    let ns = path_namespace(&ns)?;
    let properties = namespace_or_404(&ctx, &ns).await?;
    Ok(Json(json!({ "namespace": levels(&ns), "properties": properties })).into_response())
}

/// Whether a namespace exists.
#[utoipa::path(head, path = "/api/v1/tenants/{tenant}/iceberg/{bucket}/v1/namespaces/{ns}", tag = "iceberg",
    params(("tenant" = Uuid, Path), ("bucket" = String, Path), ("ns" = String, Path, description = "namespace levels joined with %1F")),
    responses((status = 200, description = "204 when it exists")))]
pub async fn namespace_exists(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, bucket, ns)): Path<(Uuid, String, String)>,
) -> Result<StatusCode> {
    let ctx = open(&state, &authed, tenant, &bucket, false).await?;
    namespace_or_404(&ctx, &path_namespace(&ns)?).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Removes an empty namespace.
#[utoipa::path(delete, path = "/api/v1/tenants/{tenant}/iceberg/{bucket}/v1/namespaces/{ns}", tag = "iceberg",
    params(("tenant" = Uuid, Path), ("bucket" = String, Path), ("ns" = String, Path, description = "namespace levels joined with %1F")),
    responses((status = 200, description = "204; 409 while it has tables")))]
pub async fn drop_namespace(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, bucket, ns)): Path<(Uuid, String, String)>,
) -> Result<StatusCode> {
    let ctx = open(&state, &authed, tenant, &bucket, true).await?;
    let ns = path_namespace(&ns)?;
    match ctx.db.delete_namespace(&ctx.catalog.id, &ns).await {
        Err(StoreError::Conflict) => Err(IcebergError(
            StatusCode::CONFLICT,
            "NamespaceNotEmptyException",
            "namespace is not empty".into(),
        )),
        Err(StoreError::NotFound) => Err(IcebergError(
            StatusCode::NOT_FOUND,
            "NoSuchNamespaceException",
            "namespace does not exist".into(),
        )),
        other => other.map_err(IcebergError::from),
    }?;
    Ok(StatusCode::NO_CONTENT)
}

/// Updates and removes namespace properties.
#[utoipa::path(post, path = "/api/v1/tenants/{tenant}/iceberg/{bucket}/v1/namespaces/{ns}/properties", tag = "iceberg",
    params(("tenant" = Uuid, Path), ("bucket" = String, Path), ("ns" = String, Path, description = "namespace levels joined with %1F")),
    responses((status = 200, description = "updated, removed and missing keys")))]
pub async fn namespace_properties(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, bucket, ns)): Path<(Uuid, String, String)>,
    bytes: Bytes,
) -> Result<Response> {
    let ctx = open(&state, &authed, tenant, &bucket, true).await?;
    let ns = path_namespace(&ns)?;
    let body = body(&bytes)?;
    let mut properties = namespace_or_404(&ctx, &ns).await?;
    let removals: Vec<String> = body
        .get("removals")
        .and_then(|r| serde_json::from_value(r.clone()).ok())
        .unwrap_or_default();
    let updates = body
        .get("updates")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    let (mut removed, mut missing) = (Vec::new(), Vec::new());
    if let Some(p) = properties.as_object_mut() {
        for k in removals {
            if p.remove(&k).is_some() {
                removed.push(k);
            } else {
                missing.push(k);
            }
        }
        for (k, v) in &updates {
            p.insert(k.clone(), v.clone());
        }
    }
    ctx.db
        .set_namespace_properties(&ctx.catalog.id, &ns, &properties)
        .await?;
    let changed: Vec<&String> = updates.keys().collect();
    Ok(Json(json!({ "updated": changed, "removed": removed, "missing": missing })).into_response())
}

/// Lists a namespace's tables.
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/iceberg/{bucket}/v1/namespaces/{ns}/tables", tag = "iceberg",
    params(("tenant" = Uuid, Path), ("bucket" = String, Path), ("ns" = String, Path, description = "namespace levels joined with %1F")),
    responses((status = 200, description = "the table identifiers")))]
pub async fn list_tables(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, bucket, ns)): Path<(Uuid, String, String)>,
) -> Result<Response> {
    let ctx = open(&state, &authed, tenant, &bucket, false).await?;
    let ns = path_namespace(&ns)?;
    namespace_or_404(&ctx, &ns).await?;
    let identifiers: Vec<Value> = ctx
        .db
        .tables(&ctx.catalog.id, &ns)
        .await?
        .into_iter()
        .map(|t| json!({ "namespace": levels(&ns), "name": t.name }))
        .collect();
    Ok(Json(json!({ "identifiers": identifiers })).into_response())
}

/// Creates a table (or stages it: `stage-create`).
#[utoipa::path(post, path = "/api/v1/tenants/{tenant}/iceberg/{bucket}/v1/namespaces/{ns}/tables", tag = "iceberg",
    params(("tenant" = Uuid, Path), ("bucket" = String, Path), ("ns" = String, Path, description = "namespace levels joined with %1F")),
    responses((status = 200, description = "the table's metadata and storage config")))]
pub async fn create_table(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, bucket, ns)): Path<(Uuid, String, String)>,
    bytes: Bytes,
) -> Result<Response> {
    let ctx = open(&state, &authed, tenant, &bucket, true).await?;
    let endpoint = public_endpoint(&state)?;
    let ns = path_namespace(&ns)?;
    let request = Value::Object(body(&bytes)?);
    let name = request
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    valid_table(&name)?;
    let created = ctx.create(&ns, &name, &request).await?;
    Ok(load_result(&state, &ctx, &endpoint, created))
}

/// Registers an existing metadata file as a table.
#[utoipa::path(post, path = "/api/v1/tenants/{tenant}/iceberg/{bucket}/v1/namespaces/{ns}/register", tag = "iceberg",
    params(("tenant" = Uuid, Path), ("bucket" = String, Path), ("ns" = String, Path, description = "namespace levels joined with %1F")),
    responses((status = 200, description = "the table's metadata and storage config")))]
pub async fn register_table(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, bucket, ns)): Path<(Uuid, String, String)>,
    bytes: Bytes,
) -> Result<Response> {
    let ctx = open(&state, &authed, tenant, &bucket, true).await?;
    let endpoint = public_endpoint(&state)?;
    let ns = path_namespace(&ns)?;
    let body = body(&bytes)?;
    let name = body
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    valid_table(&name)?;
    let location = body
        .get("metadata-location")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let registered = ctx.register(&ns, &name, location).await?;
    Ok(load_result(&state, &ctx, &endpoint, registered))
}

/// Loads a table with the S3 settings for its files.
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/iceberg/{bucket}/v1/namespaces/{ns}/tables/{table}", tag = "iceberg",
    params(("tenant" = Uuid, Path), ("bucket" = String, Path), ("ns" = String, Path, description = "namespace levels joined with %1F"), ("table" = String, Path)),
    responses((status = 200, description = "the table's metadata and storage config")))]
pub async fn load_table(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, bucket, ns, table)): Path<(Uuid, String, String, String)>,
) -> Result<Response> {
    let ctx = open(&state, &authed, tenant, &bucket, false).await?;
    let endpoint = public_endpoint(&state)?;
    let loaded = ctx.load(&path_namespace(&ns)?, &table).await?;
    Ok(load_result(&state, &ctx, &endpoint, loaded))
}

/// Whether a table exists.
#[utoipa::path(head, path = "/api/v1/tenants/{tenant}/iceberg/{bucket}/v1/namespaces/{ns}/tables/{table}", tag = "iceberg",
    params(("tenant" = Uuid, Path), ("bucket" = String, Path), ("ns" = String, Path, description = "namespace levels joined with %1F"), ("table" = String, Path)),
    responses((status = 200, description = "204 when it exists")))]
pub async fn table_exists(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, bucket, ns, table)): Path<(Uuid, String, String, String)>,
) -> Result<StatusCode> {
    let ctx = open(&state, &authed, tenant, &bucket, false).await?;
    let ns = path_namespace(&ns)?;
    ctx.db
        .table(&ctx.catalog.id, &ns, &table)
        .await?
        .ok_or_else(|| {
            IcebergError(
                StatusCode::NOT_FOUND,
                "NoSuchTableException",
                "table does not exist".into(),
            )
        })?;
    Ok(StatusCode::NO_CONTENT)
}

/// Commits requirements and updates to a table.
#[utoipa::path(post, path = "/api/v1/tenants/{tenant}/iceberg/{bucket}/v1/namespaces/{ns}/tables/{table}", tag = "iceberg",
    params(("tenant" = Uuid, Path), ("bucket" = String, Path), ("ns" = String, Path, description = "namespace levels joined with %1F"), ("table" = String, Path)),
    responses((status = 200, description = "the new metadata; 409 when a requirement failed")))]
pub async fn commit_table(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, bucket, ns, table)): Path<(Uuid, String, String, String)>,
    bytes: Bytes,
) -> Result<Response> {
    let ctx = open(&state, &authed, tenant, &bucket, true).await?;
    let ns = path_namespace(&ns)?;
    let body = body(&bytes)?;
    let list = |k: &str| {
        body.get(k)
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default()
    };
    let (location, metadata) = ctx
        .commit(&ns, &table, &list("requirements"), &list("updates"))
        .await?;
    Ok(Json(json!({ "metadata-location": location, "metadata": metadata })).into_response())
}

/// Forgets a table; `purgeRequested=true` removes its files.
#[utoipa::path(delete, path = "/api/v1/tenants/{tenant}/iceberg/{bucket}/v1/namespaces/{ns}/tables/{table}", tag = "iceberg",
    params(("tenant" = Uuid, Path), ("bucket" = String, Path), ("ns" = String, Path, description = "namespace levels joined with %1F"), ("table" = String, Path)),
    responses((status = 200, description = "204")))]
pub async fn drop_table(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, bucket, ns, table)): Path<(Uuid, String, String, String)>,
    Query(query): Query<HashMap<String, String>>,
) -> Result<StatusCode> {
    let ctx = open(&state, &authed, tenant, &bucket, true).await?;
    let purge = query.get("purgeRequested").is_some_and(|p| p == "true");
    ctx.drop_table(&path_namespace(&ns)?, &table, purge).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Renames or moves a table.
#[utoipa::path(post, path = "/api/v1/tenants/{tenant}/iceberg/{bucket}/v1/tables/rename", tag = "iceberg",
    params(("tenant" = Uuid, Path), ("bucket" = String, Path)),
    responses((status = 200, description = "204")))]
pub async fn rename_table(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, bucket)): Path<(Uuid, String)>,
    bytes: Bytes,
) -> Result<StatusCode> {
    let ctx = open(&state, &authed, tenant, &bucket, true).await?;
    let body = body(&bytes)?;
    let identifier = |k: &str| -> Result<(String, String)> {
        let id = body.get(k).cloned().unwrap_or(Value::Null);
        let levels: Vec<String> = id
            .get("namespace")
            .and_then(|n| serde_json::from_value(n.clone()).ok())
            .unwrap_or_default();
        let name = id
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        valid_table(&name)?;
        Ok((namespace(&levels)?, name))
    };
    let (from, to) = (identifier("source")?, identifier("destination")?);
    match ctx
        .db
        .rename_table(&ctx.catalog.id, (&from.0, &from.1), (&to.0, &to.1))
        .await
    {
        Err(StoreError::NotFound) => Err(IcebergError(
            StatusCode::NOT_FOUND,
            "NoSuchTableException",
            "table or target namespace does not exist".into(),
        )),
        Err(StoreError::Conflict) => Err(IcebergError(
            StatusCode::CONFLICT,
            "AlreadyExistsException",
            "the target table exists".into(),
        )),
        other => other.map_err(IcebergError::from),
    }?;
    Ok(StatusCode::NO_CONTENT)
}

/// Accepts scan and commit reports (ignored).
#[utoipa::path(post, path = "/api/v1/tenants/{tenant}/iceberg/{bucket}/v1/namespaces/{ns}/tables/{table}/metrics", tag = "iceberg",
    params(("tenant" = Uuid, Path), ("bucket" = String, Path), ("ns" = String, Path, description = "namespace levels joined with %1F"), ("table" = String, Path)),
    responses((status = 200, description = "204")))]
pub async fn metrics(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, bucket, _ns, _table)): Path<(Uuid, String, String, String)>,
) -> Result<StatusCode> {
    open(&state, &authed, tenant, &bucket, false).await?;
    Ok(StatusCode::NO_CONTENT)
}

// ------------------------------------------------------------------------- management

async fn access(
    state: &AppStateRef,
    authed: &Authed,
    tenant: Uuid,
    write: bool,
) -> std::result::Result<Uuid, StreamError> {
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
    if !authed.actor.can(permission, scope) {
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

fn warehouse_view(state: &AppStateRef, c: &Catalog) -> Value {
    json!({
        "id": c.id, "name": catalog::warehouse(c.tenant, &c.bucket), "bucket": c.bucket,
        "status": "active",
        "catalog_uri": catalog::catalog_uri(&state.tenant_origin, c.tenant, &c.bucket),
    })
}

/// Lists the tenant's catalogs.
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/r2-catalog", tag = "iceberg",
    params(("tenant" = Uuid, Path)),
    responses((status = 200, description = "the warehouses")))]
pub async fn list_catalogs(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
) -> std::result::Result<Response, StreamError> {
    access(&state, &authed, tenant, false).await?;
    let db = crate::pipelines::db(&state)?;
    let list: Vec<Value> = db
        .catalogs(tenant)
        .await?
        .iter()
        .map(|c| warehouse_view(&state, c))
        .collect();
    Ok(ok(json!({ "warehouses": list })))
}

/// A bucket's catalog.
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/r2-catalog/{bucket}", tag = "iceberg",
    params(("tenant" = Uuid, Path), ("bucket" = String, Path)),
    responses((status = 200, description = "the warehouse")))]
pub async fn get_catalog(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, bucket)): Path<(Uuid, String)>,
) -> std::result::Result<Response, StreamError> {
    access(&state, &authed, tenant, false).await?;
    let db = crate::pipelines::db(&state)?;
    let c = db
        .catalog(tenant, &bucket)
        .await?
        .ok_or_else(|| StreamError::not_found("catalog"))?;
    Ok(ok(warehouse_view(&state, &c)))
}

/// Turns a bucket into an Iceberg warehouse: a catalog row and a storage key for its clients.
#[utoipa::path(post, path = "/api/v1/tenants/{tenant}/r2-catalog/{bucket}/enable", tag = "iceberg",
    params(("tenant" = Uuid, Path), ("bucket" = String, Path)),
    responses((status = 200, description = "the warehouse with its catalog URI")))]
pub async fn enable(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, bucket)): Path<(Uuid, String)>,
) -> std::result::Result<Response, StreamError> {
    let org = access(&state, &authed, tenant, true).await?;
    let db = crate::pipelines::db(&state)?;
    if let Some(c) = db.catalog(tenant, &bucket).await? {
        return Ok(ok(warehouse_view(&state, &c)));
    }
    if !crate::pipelines::bucket_exists(&state, tenant, &bucket)
        .await
        .map_err(|e| StreamError::internal(&e))?
    {
        return Err(StreamError::not_found("bucket"));
    }
    let vault = state.vault.as_deref().ok_or_else(|| {
        StreamError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            10002,
            "the vault is not configured",
        )
    })?;
    let (key_id, _, sealed_secret) =
        crate::storage::new_access_key(vault).map_err(|e| StreamError::internal(&e))?;
    let now = clock::now();
    let key = crate::store::StorageKey {
        id: key_id.clone(),
        tenant_id: tenant,
        name: format!("catalog {bucket}"),
        sealed_secret: sealed_secret.clone(),
        write: true,
        all_buckets: false,
        buckets: vec![bucket.clone()],
        created_at: now,
    };
    let audit = |action, subject: String| {
        AuditEntry::new(Some(authed.actor.user.id), action, subject)
            .org(org)
            .tenant(tenant)
    };
    state
        .storage
        .create_storage_key(
            &key,
            audit("storage.key.create", format!("storage-key:{key_id}")),
        )
        .await?;
    state.storage_hub.notify();
    let c = Catalog {
        id: Uuid::now_v7().to_string(),
        tenant,
        bucket: bucket.clone(),
        key_id,
        sealed_secret,
        created_at: clock::format(now),
    };
    match db
        .create_catalog(
            &c,
            audit("pipelines.catalog.enable", format!("bucket:{bucket}")),
        )
        .await
    {
        Err(StoreError::Conflict) => {
            let c = db
                .catalog(tenant, &bucket)
                .await?
                .ok_or_else(|| StreamError::not_found("catalog"))?;
            return Ok(ok(warehouse_view(&state, &c)));
        }
        other => other?,
    }
    Ok(ok(warehouse_view(&state, &c)))
}

/// Forgets a bucket's catalog and revokes its storage key; the files stay.
#[utoipa::path(post, path = "/api/v1/tenants/{tenant}/r2-catalog/{bucket}/disable", tag = "iceberg",
    params(("tenant" = Uuid, Path), ("bucket" = String, Path)),
    responses((status = 200, description = "null")))]
pub async fn disable(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, bucket)): Path<(Uuid, String)>,
) -> std::result::Result<Response, StreamError> {
    let org = access(&state, &authed, tenant, true).await?;
    let db = crate::pipelines::db(&state)?;
    let c = db
        .catalog(tenant, &bucket)
        .await?
        .ok_or_else(|| StreamError::not_found("catalog"))?;
    remove_catalog(&state, Some(authed.actor.user.id), org, &c).await?;
    Ok(ok(Value::Null))
}

/// Forgets a bucket's catalog and removes the storage key its Iceberg clients received; the
/// bucket and its files stay. Disabling a catalog and deleting an organization both end here.
///
/// # Errors
///
/// The catalog cannot be removed from the store.
pub(crate) async fn remove_catalog(
    state: &super::AppState,
    actor: Option<Uuid>,
    org: Uuid,
    c: &Catalog,
) -> std::result::Result<(), StoreError> {
    let audit = |action, subject: String| {
        AuditEntry::new(actor, action, subject)
            .org(org)
            .tenant(c.tenant)
    };
    let db = state.storage.pipelines().ok_or(StoreError::NotFound)?;
    db.delete_catalog(
        &c.id,
        audit("pipelines.catalog.disable", format!("bucket:{}", c.bucket)),
    )
    .await?;
    let _ = state
        .storage
        .delete_storage_key(
            c.tenant,
            &c.key_id,
            audit("storage.key.delete", format!("storage-key:{}", c.key_id)),
        )
        .await;
    state.storage_hub.notify();
    Ok(())
}

// --------------------------------------------------------------------------------- R2 SQL

/// Runs a statement over the bucket's catalog (ADR-0159 §6): `{ "query", "warehouse" }` answers
/// `{ request_id, schema, rows, metrics }` in Cloudflare's envelope.
#[utoipa::path(post, path = "/api/v1/tenants/{tenant}/r2-sql/query/{bucket}", tag = "iceberg",
    params(("tenant" = Uuid, Path), ("bucket" = String, Path)),
    responses((status = 200, description = "the rows, their schema and the scan's metrics")))]
pub async fn sql_query(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, bucket)): Path<(Uuid, String)>,
    bytes: Bytes,
) -> std::result::Result<Response, StreamError> {
    access(&state, &authed, tenant, false).await?;
    let body: Value = serde_json::from_slice(&bytes)
        .map_err(|_| StreamError::bad_request("the body must be { \"query\": … }"))?;
    let query = body
        .get("query")
        .and_then(Value::as_str)
        .filter(|q| !q.trim().is_empty())
        .ok_or_else(|| StreamError::bad_request("query is required"))?;
    if let Some(w) = body.get("warehouse").and_then(Value::as_str)
        && w != catalog::warehouse(tenant, &bucket)
    {
        return Err(StreamError::bad_request(format!(
            "warehouse {w:?} is not this bucket's ({})",
            catalog::warehouse(tenant, &bucket)
        )));
    }
    let sql_error = |e: CatalogError| match e {
        CatalogError::NotFound(_, m) => StreamError::new(StatusCode::NOT_FOUND, 40400, m),
        CatalogError::Conflict(_, m) | CatalogError::Invalid(m) => {
            StreamError::new(StatusCode::BAD_REQUEST, 40000, m)
        }
        CatalogError::TooLarge(m) => StreamError::new(StatusCode::PAYLOAD_TOO_LARGE, 41300, m),
        CatalogError::Unsupported(m) => {
            StreamError::new(StatusCode::UNPROCESSABLE_ENTITY, 42200, m)
        }
        CatalogError::Unavailable(m) => StreamError::new(StatusCode::SERVICE_UNAVAILABLE, 50300, m),
    };
    let ctx = Ctx::open(&state, tenant, &bucket)
        .await
        .map_err(sql_error)?;
    let answer = crate::pipelines::sql::run(&ctx, query)
        .await
        .map_err(sql_error)?;
    Ok(ok(answer.result(&Uuid::now_v7().simple().to_string())))
}
