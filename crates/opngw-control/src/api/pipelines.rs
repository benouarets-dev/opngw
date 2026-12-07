//! Pipelines' `pipelines/v1` API (ADR-0159 §1–§3) in Cloudflare's paths and envelope, under
//! `/tenants/{tenant}/pipelines/v1` and, so that Wrangler works with another base URL,
//! `/client/v4/accounts/{tenant}/pipelines/v1`; and the HTTP ingest endpoint of streams
//! (`/api/v1/pipelines/streams/{id}/ingest`, ADR-0159 §2). Reading needs `config:read`, changing
//! `config:write`; changes are audited.

use std::collections::HashMap;

use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, FromRequestParts, Path, Query, Request, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::{Map, Value, json};
use uuid::Uuid;

use super::stream::{StreamError, ok};
use super::{AppStateRef, Authed};
use crate::audit::AuditEntry;
use crate::clock;
use crate::domain::{Permission, Scope, TokenScope};
use crate::pipelines::schema::{self, Field};
use crate::pipelines::{self as core, batch, files, roller};
use crate::store::StoreError;
use crate::store::pipelines::{Kind, Object, Pipeline, PipelinesDb};

type Result<T> = std::result::Result<T, StreamError>;

/// A pipeline whose rolls failed this often in a row is `failed`.
const FAILED_AFTER: i64 = 3;

/// The routes below `base` (`/tenants/{tenant}/pipelines/v1` or
/// `/accounts/{tenant}/pipelines/v1`).
pub(super) fn routes(base: &str) -> Router<AppStateRef> {
    Router::new()
        .route(
            &format!("{base}/streams"),
            get(list_streams).post(create_stream),
        )
        .route(
            &format!("{base}/streams/{{id}}"),
            get(get_stream).patch(update_stream).delete(delete_stream),
        )
        .route(&format!("{base}/sinks"), get(list_sinks).post(create_sink))
        .route(
            &format!("{base}/sinks/{{id}}"),
            get(get_sink).delete(delete_sink),
        )
        .route(
            &format!("{base}/pipelines"),
            get(list_pipelines).post(create_pipeline),
        )
        .route(
            &format!("{base}/pipelines/{{id}}"),
            get(get_pipeline).delete(delete_pipeline),
        )
        .route(&format!("{base}/validate_sql"), post(validate_sql))
}

/// The ingest endpoint (no session; the stream decides about credentials).
pub(super) fn public_routes() -> Router<AppStateRef> {
    Router::new().route(
        "/pipelines/streams/{id}/ingest",
        post(ingest)
            .options(preflight)
            .layer(DefaultBodyLimit::max(core::MAX_INGEST)),
    )
}

// ------------------------------------------------------------------------------- helpers

impl From<core::Unavailable> for StreamError {
    fn from(e: core::Unavailable) -> Self {
        Self::new(StatusCode::SERVICE_UNAVAILABLE, 10002, e.to_string())
    }
}

fn db(state: &AppStateRef) -> Result<PipelinesDb> {
    Ok(core::db(state)?)
}

/// Checks the caller's rights on the tenant; returns the organization.
async fn access(state: &AppStateRef, authed: &Authed, tenant: Uuid, write: bool) -> Result<Uuid> {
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

fn conflict(message: &str) -> StreamError {
    StreamError::new(StatusCode::CONFLICT, 1000, message)
}

/// `page` (from 1) and `per_page` (1–1000, default 20) as offset and limit.
fn paging(query: &HashMap<String, String>) -> Result<(i64, i64, i64)> {
    let number = |k: &str, default: i64| {
        query.get(k).map_or(Ok(default), |v| {
            v.parse::<i64>()
                .map_err(|_| StreamError::bad_request(format!("{k} must be a number")))
        })
    };
    let page = number("page", 1)?.max(1);
    let per_page = number("per_page", 20)?;
    if !(1..=1000).contains(&per_page) {
        return Err(StreamError::bad_request(
            "per_page must be between 1 and 1000",
        ));
    }
    Ok((page, per_page, (page - 1) * per_page))
}

#[allow(clippy::needless_pass_by_value)] // built for this answer
fn list_answer(result: Vec<Value>, page: i64, per_page: i64, total: i64) -> Response {
    let count = result.len();
    Json(json!({
        "result": result, "success": true, "errors": [], "messages": [],
        "result_info": { "page": page, "per_page": per_page, "count": count, "total_count": total },
    }))
    .into_response()
}

fn body(bytes: &Bytes) -> Result<Map<String, Value>> {
    match serde_json::from_slice(bytes) {
        Ok(Value::Object(o)) => Ok(o),
        _ => Err(StreamError::bad_request("the body must be a JSON object")),
    }
}

fn name_of(body: &Map<String, Value>) -> Result<String> {
    let name = body.get("name").and_then(Value::as_str).unwrap_or_default();
    if !core::valid_name(name) {
        return Err(StreamError::bad_request(
            "name must be a SQL identifier ([A-Za-z_][A-Za-z0-9_]*, at most 128 characters)",
        ));
    }
    Ok(name.to_owned())
}

/// A `schema` object's fields (none: `null` or absent).
fn schema_of(body: &Map<String, Value>) -> Result<Option<Vec<Field>>> {
    let Some(schema) = body.get("schema").filter(|s| !s.is_null()) else {
        return Ok(None);
    };
    let fields: Vec<Field> = match schema.get("fields") {
        None | Some(Value::Null) => Vec::new(),
        Some(f) => serde_json::from_value(f.clone())
            .map_err(|e| StreamError::bad_request(format!("schema.fields: {e}")))?,
    };
    if fields.is_empty() {
        return Ok(None);
    }
    schema::check(&fields).map_err(StreamError::bad_request)?;
    Ok(Some(fields))
}

fn new_object(tenant: Uuid, name: String, definition: Value) -> Object {
    let now = clock::format(clock::now());
    Object {
        id: core::new_id(),
        tenant,
        name,
        definition,
        version: 1,
        created_at: now.clone(),
        modified_at: now,
    }
}

async fn object(state: &AppStateRef, kind: Kind, tenant: Uuid, id: &str) -> Result<Object> {
    db(state)?
        .get(kind, Some(tenant), id)
        .await?
        .ok_or_else(|| {
            StreamError::not_found(match kind {
                Kind::Stream => "stream",
                Kind::Sink => "sink",
            })
        })
}

// ------------------------------------------------------------------------------- streams

fn ingest_url(state: &AppStateRef, id: &str) -> String {
    format!(
        "{}/api/v1/pipelines/streams/{id}/ingest",
        state.tenant_origin.trim_end_matches('/')
    )
}

fn stream_view(state: &AppStateRef, s: &Object) -> Value {
    let d = &s.definition;
    json!({
        "id": s.id, "name": s.name, "version": s.version,
        "created_at": s.created_at, "modified_at": s.modified_at,
        "endpoint": ingest_url(state, &s.id),
        "format": d.get("format").cloned().unwrap_or_else(|| json!({ "type": "json" })),
        "schema": d.get("schema").cloned().unwrap_or(Value::Null),
        "http": d.get("http").cloned().unwrap_or(Value::Null),
        "worker_binding": d.get("worker_binding").cloned().unwrap_or(Value::Null),
    })
}

/// `http` with Cloudflare's members (enabled and authenticated unless said otherwise).
fn http_of(value: Option<&Value>) -> Result<Value> {
    let value = value
        .filter(|v| !v.is_null())
        .cloned()
        .unwrap_or_else(|| json!({}));
    let flag = |k: &str| match value.get(k) {
        None | Some(Value::Null) => Ok(true),
        Some(Value::Bool(b)) => Ok(*b),
        Some(_) => Err(StreamError::bad_request(format!(
            "http.{k} must be a boolean"
        ))),
    };
    let mut http =
        json!({ "enabled": flag("enabled")?, "authentication": flag("authentication")? });
    if let Some(cors) = value.get("cors").filter(|c| !c.is_null()) {
        let origins: Vec<String> = cors
            .get("origins")
            .map(|o| serde_json::from_value(o.clone()))
            .transpose()
            .map_err(|_| StreamError::bad_request("http.cors.origins must be strings"))?
            .unwrap_or_default();
        if origins.len() > 100 {
            return Err(StreamError::bad_request("at most 100 CORS origins"));
        }
        http["cors"] = json!({ "origins": origins });
    }
    Ok(http)
}

fn worker_binding_of(value: Option<&Value>) -> Value {
    let enabled = value
        .and_then(|v| v.get("enabled"))
        .and_then(Value::as_bool)
        .unwrap_or(true);
    json!({ "enabled": enabled })
}

/// The tenant's streams.
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/pipelines/v1/streams", tag = "pipelines",
    params(("tenant" = Uuid, Path)),
    responses((status = 200, description = "Cloudflare's envelope with the streams and result_info (page, per_page, name)")))]
pub async fn list_streams(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
    Query(query): Query<HashMap<String, String>>,
) -> Result<Response> {
    list_objects(&state, &authed, tenant, &query, Kind::Stream).await
}

/// The tenant's sinks.
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/pipelines/v1/sinks", tag = "pipelines",
    params(("tenant" = Uuid, Path)),
    responses((status = 200, description = "Cloudflare's envelope with the sinks and result_info")))]
pub async fn list_sinks(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
    Query(query): Query<HashMap<String, String>>,
) -> Result<Response> {
    list_objects(&state, &authed, tenant, &query, Kind::Sink).await
}

async fn list_objects(
    state: &AppStateRef,
    authed: &Authed,
    tenant: Uuid,
    query: &HashMap<String, String>,
    kind: Kind,
) -> Result<Response> {
    access(state, authed, tenant, false).await?;
    let (page, per_page, offset) = paging(query)?;
    let (list, total) = db(state)?
        .list(
            kind,
            tenant,
            query.get("name").map(String::as_str),
            query.get("pipeline_id").map(String::as_str),
            offset,
            per_page,
        )
        .await?;
    let result = list
        .iter()
        .map(|o| match kind {
            Kind::Stream => stream_view(state, o),
            Kind::Sink => sink_view(o),
        })
        .collect();
    Ok(list_answer(result, page, per_page, total))
}

/// Creates a stream.
#[utoipa::path(post, path = "/api/v1/tenants/{tenant}/pipelines/v1/streams", tag = "pipelines",
    params(("tenant" = Uuid, Path)),
    responses((status = 200, description = "the stream with its ingest endpoint")))]
pub async fn create_stream(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
    bytes: Bytes,
) -> Result<Response> {
    let org = access(&state, &authed, tenant, true).await?;
    let body = body(&bytes)?;
    let name = name_of(&body)?;
    let mut format = json!({ "type": "json" });
    if let Some(f) = body.get("format").filter(|f| !f.is_null()) {
        if f.get("type").and_then(Value::as_str) != Some("json") {
            return Err(StreamError::bad_request("a stream's format.type is json"));
        }
        format = f.clone();
    }
    let fields = schema_of(&body)?;
    if fields.is_some() && format.get("unstructured").and_then(Value::as_bool) == Some(true) {
        return Err(StreamError::bad_request(
            "an unstructured stream has no schema",
        ));
    }
    let definition = json!({
        "format": format,
        "schema": fields.map(|f| json!({ "fields": f })),
        "http": http_of(body.get("http"))?,
        "worker_binding": worker_binding_of(body.get("worker_binding")),
    });
    let object = new_object(tenant, name, definition);
    let entry = audit(&authed, org, tenant, "pipelines.stream.create", &object.id)
        .after(json!({ "name": object.name }));
    match db(&state)?.create(Kind::Stream, &object, entry).await {
        Err(StoreError::Conflict) => Err(conflict("a stream of that name exists")),
        other => other.map_err(StreamError::from),
    }?;
    Ok(ok(stream_view(&state, &object)))
}

/// A stream by id or name.
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/pipelines/v1/streams/{id}", tag = "pipelines",
    params(("tenant" = Uuid, Path), ("id" = String, Path, description = "id or name")),
    responses((status = 200, description = "the stream")))]
pub async fn get_stream(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id)): Path<(Uuid, String)>,
) -> Result<Response> {
    access(&state, &authed, tenant, false).await?;
    let s = object(&state, Kind::Stream, tenant, &id).await?;
    Ok(ok(stream_view(&state, &s)))
}

/// Changes a stream's `http` and `worker_binding` (the rest is fixed).
#[utoipa::path(patch, path = "/api/v1/tenants/{tenant}/pipelines/v1/streams/{id}", tag = "pipelines",
    params(("tenant" = Uuid, Path), ("id" = String, Path, description = "id or name")),
    responses((status = 200, description = "the stream with new http or worker_binding")))]
pub async fn update_stream(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id)): Path<(Uuid, String)>,
    bytes: Bytes,
) -> Result<Response> {
    let org = access(&state, &authed, tenant, true).await?;
    let body = body(&bytes)?;
    if let Some(key) = body
        .keys()
        .find(|k| !matches!(k.as_str(), "http" | "worker_binding"))
    {
        return Err(StreamError::bad_request(format!(
            "{key} of a stream cannot change; create another stream"
        )));
    }
    let mut s = object(&state, Kind::Stream, tenant, &id).await?;
    if body.contains_key("http") {
        s.definition["http"] = http_of(body.get("http"))?;
    }
    if body.contains_key("worker_binding") {
        s.definition["worker_binding"] = worker_binding_of(body.get("worker_binding"));
    }
    let now = clock::format(clock::now());
    let entry = audit(&authed, org, tenant, "pipelines.stream.update", &s.id);
    db(&state)?
        .update(Kind::Stream, tenant, &s.id, &s.definition, &now, entry)
        .await?;
    let s = object(&state, Kind::Stream, tenant, &s.id).await?;
    Ok(ok(stream_view(&state, &s)))
}

/// Removes a stream no pipeline uses.
#[utoipa::path(delete, path = "/api/v1/tenants/{tenant}/pipelines/v1/streams/{id}", tag = "pipelines",
    params(("tenant" = Uuid, Path), ("id" = String, Path, description = "id or name")),
    responses((status = 200, description = "removed (409 while a pipeline uses it)")))]
pub async fn delete_stream(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id)): Path<(Uuid, String)>,
) -> Result<Response> {
    delete_object(&state, &authed, tenant, &id, Kind::Stream).await
}

/// Removes a sink no pipeline uses.
#[utoipa::path(delete, path = "/api/v1/tenants/{tenant}/pipelines/v1/sinks/{id}", tag = "pipelines",
    params(("tenant" = Uuid, Path), ("id" = String, Path, description = "id or name")),
    responses((status = 200, description = "removed (409 while a pipeline uses it)")))]
pub async fn delete_sink(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id)): Path<(Uuid, String)>,
) -> Result<Response> {
    delete_object(&state, &authed, tenant, &id, Kind::Sink).await
}

async fn delete_object(
    state: &AppStateRef,
    authed: &Authed,
    tenant: Uuid,
    id: &str,
    kind: Kind,
) -> Result<Response> {
    let org = access(state, authed, tenant, true).await?;
    let o = object(state, kind, tenant, id).await?;
    let action = match kind {
        Kind::Stream => "pipelines.stream.delete",
        Kind::Sink => "pipelines.sink.delete",
    };
    let entry = audit(authed, org, tenant, action, &o.id).before(json!({ "name": o.name }));
    match db(state)?.delete(kind, tenant, &o.id, entry).await {
        Err(StoreError::Conflict) => Err(conflict("a pipeline uses it; delete the pipeline first")),
        other => other.map_err(StreamError::from),
    }?;
    Ok(ok(Value::Null))
}

// --------------------------------------------------------------------------------- sinks

/// A sink as the API shows it. `format` is the format its files are actually written in;
/// `warnings` names configured settings written differently (e.g. Parquet `zstd` as snappy).
fn sink_view(s: &Object) -> Value {
    let d = &s.definition;
    let kind = d.get("type").and_then(Value::as_str).unwrap_or_default();
    let (format, warnings) = files::Format::written(kind, d.get("format"));
    let mut view = json!({
        "id": s.id, "name": s.name, "version": s.version,
        "created_at": s.created_at, "modified_at": s.modified_at,
        "type": d.get("type").cloned().unwrap_or(Value::Null),
        "format": format,
        "schema": d.get("schema").cloned().unwrap_or(Value::Null),
        "config": d.get("config").cloned().unwrap_or(Value::Null),
    });
    if !warnings.is_empty() {
        view["warnings"] = json!(warnings);
    }
    view
}

/// A sink's `config` without credentials, checked.
async fn sink_config(
    state: &AppStateRef,
    tenant: Uuid,
    kind: &str,
    config: Option<&Value>,
) -> Result<Value> {
    let config = config
        .and_then(Value::as_object)
        .ok_or_else(|| StreamError::bad_request("config with a bucket is required"))?;
    let bucket = config
        .get("bucket")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if !core::bucket_exists(state, tenant, bucket)
        .await
        .map_err(|e| StreamError::internal(&e))?
    {
        return Err(StreamError::bad_request(format!(
            "config.bucket: the account has no bucket {bucket:?}"
        )));
    }
    let mut out = Map::new();
    out.insert("bucket".into(), Value::from(bucket));
    let allowed: &[&str] = match kind {
        "r2" => &["path", "partitioning", "rolling_policy", "file_naming"],
        _ => &["namespace", "table_name", "rolling_policy"],
    };
    for key in allowed {
        if let Some(v) = config.get(*key).filter(|v| !v.is_null()) {
            out.insert((*key).to_owned(), v.clone());
        }
    }
    if kind != "r2" {
        catalog_sink_config(state, tenant, bucket, &mut out).await?;
    }
    if let Some(policy) = out.get("rolling_policy") {
        for key in ["interval_seconds", "file_size_bytes", "inactivity_seconds"] {
            if policy
                .get(key)
                .is_some_and(|v| !v.is_null() && v.as_u64().is_none())
            {
                return Err(StreamError::bad_request(format!(
                    "config.rolling_policy.{key} must be a whole number"
                )));
            }
        }
        if policy.get("interval_seconds").and_then(Value::as_u64) == Some(0) {
            return Err(StreamError::bad_request(
                "config.rolling_policy.interval_seconds must be at least 1",
            ));
        }
    }
    if let Some(pattern) = pointer(&out, "/partitioning/time_pattern") {
        let pattern = pattern
            .as_str()
            .ok_or_else(|| StreamError::bad_request("partitioning.time_pattern must be text"))?;
        let mut rest = pattern;
        while let Some(i) = rest.find('%') {
            let code = rest[i + 1..].chars().next();
            if !matches!(code, Some('Y' | 'm' | 'd' | 'H' | 'M' | 'S')) {
                return Err(StreamError::bad_request(
                    "partitioning.time_pattern knows %Y %m %d %H %M %S",
                ));
            }
            rest = &rest[i + 2..];
        }
    }
    for key in ["path", "/file_naming/prefix", "/file_naming/suffix"] {
        let path = if key.starts_with('/') {
            key.to_owned()
        } else {
            format!("/{key}")
        };
        if let Some(v) = pointer(&out, &path)
            && !v
                .as_str()
                .is_some_and(|s| s.len() <= 512 && !s.contains(".."))
        {
            return Err(StreamError::bad_request(format!("config{path}: invalid")));
        }
    }
    Ok(Value::Object(out))
}

fn pointer<'a>(object: &'a Map<String, Value>, pointer: &str) -> Option<&'a Value> {
    let (first, rest) = pointer
        .trim_start_matches('/')
        .split_once('/')
        .unwrap_or((pointer.trim_start_matches('/'), ""));
    let value = object.get(first)?;
    if rest.is_empty() {
        Some(value)
    } else {
        value.pointer(&format!("/{rest}"))
    }
}

/// Checks the table of an `r2_data_catalog` sink: the bucket's catalog is enabled, the table has
/// a name and the namespace (default `default`) levels separated by dots.
async fn catalog_sink_config(
    state: &AppStateRef,
    tenant: Uuid,
    bucket: &str,
    out: &mut Map<String, Value>,
) -> Result<()> {
    if db(state)?.catalog(tenant, bucket).await?.is_none() {
        return Err(StreamError::bad_request(format!(
            "config.bucket: enable the catalog of {bucket:?} first (r2-catalog/{bucket}/enable)"
        )));
    }
    let table = out
        .get("table_name")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if table.is_empty() || table.len() > 128 || table.contains(['/', '.']) {
        return Err(StreamError::bad_request(
            "config.table_name is required (no / or .)",
        ));
    }
    let namespace = out
        .get("namespace")
        .and_then(Value::as_str)
        .unwrap_or("default");
    if namespace
        .split('.')
        .any(|l| l.is_empty() || l.len() > 128 || l.contains(['/', '\u{1f}']))
    {
        return Err(StreamError::bad_request("config.namespace: invalid"));
    }
    out.insert("namespace".into(), Value::from(namespace));
    Ok(())
}

/// Creates a sink: a bucket of the tenant and the files' format.
#[utoipa::path(post, path = "/api/v1/tenants/{tenant}/pipelines/v1/sinks", tag = "pipelines",
    params(("tenant" = Uuid, Path)),
    responses((status = 200, description = "the sink (without credentials)")))]
pub async fn create_sink(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
    bytes: Bytes,
) -> Result<Response> {
    let org = access(&state, &authed, tenant, true).await?;
    let body = body(&bytes)?;
    let name = name_of(&body)?;
    let kind = body.get("type").and_then(Value::as_str).unwrap_or_default();
    match kind {
        "r2" | "r2_data_catalog" | "basin_catalog" => {}
        _ => {
            return Err(StreamError::bad_request(
                "type must be r2 or r2_data_catalog",
            ));
        }
    }
    let format = body
        .get("format")
        .filter(|f| !f.is_null())
        .cloned()
        // Wrangler's default is zstd, which is written as snappy: the default is what is written.
        .unwrap_or_else(|| json!({ "type": "parquet", "compression": "snappy" }));
    files::Format::check(&format).map_err(StreamError::bad_request)?;
    let fields = schema_of(&body)?;
    let config = sink_config(&state, tenant, kind, body.get("config")).await?;
    let definition = json!({
        "type": kind,
        "format": format,
        "schema": fields.map(|f| json!({ "fields": f })),
        "config": config,
    });
    let object = new_object(tenant, name, definition);
    let entry = audit(&authed, org, tenant, "pipelines.sink.create", &object.id)
        .after(json!({ "name": object.name, "bucket": roller::sink_bucket(&object.definition) }));
    match db(&state)?.create(Kind::Sink, &object, entry).await {
        Err(StoreError::Conflict) => Err(conflict("a sink of that name exists")),
        other => other.map_err(StreamError::from),
    }?;
    Ok(ok(sink_view(&object)))
}

/// A sink by id or name.
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/pipelines/v1/sinks/{id}", tag = "pipelines",
    params(("tenant" = Uuid, Path), ("id" = String, Path, description = "id or name")),
    responses((status = 200, description = "the sink")))]
pub async fn get_sink(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id)): Path<(Uuid, String)>,
) -> Result<Response> {
    access(&state, &authed, tenant, false).await?;
    let s = object(&state, Kind::Sink, tenant, &id).await?;
    Ok(ok(sink_view(&s)))
}

// ----------------------------------------------------------------------------- pipelines

fn table(o: &Object, kind: &str) -> Value {
    json!({
        "id": o.id, "name": o.name, "type": kind, "version": o.version, "latest": o.version,
        "href": format!("/pipelines/v1/{kind}s/{}", o.id),
    })
}

async fn pipeline_view(state: &AppStateRef, p: &Pipeline) -> Value {
    let mut tables = Vec::new();
    if let Ok(db) = db(state) {
        for (kind, id, name) in [
            (Kind::Stream, &p.stream_id, "stream"),
            (Kind::Sink, &p.sink_id, "sink"),
        ] {
            if let Ok(Some(o)) = db.get(kind, Some(p.tenant), id).await {
                tables.push(table(&o, name));
            }
        }
    }
    let failed = p.failures >= FAILED_AFTER;
    let mut view = json!({
        "id": p.id, "name": p.name, "sql": p.sql,
        "status": if failed { "failed" } else { "running" },
        "created_at": p.created_at, "modified_at": p.modified_at,
        "tables": tables,
    });
    if let Some(reason) = p.failure_reason.as_deref().filter(|_| failed) {
        view["failure_reason"] = Value::from(reason);
    }
    view
}

/// The stream and sink a pipeline's SQL names, checked by preparing it.
async fn resolve(state: &AppStateRef, tenant: Uuid, sql: &str) -> Result<(Object, Object)> {
    if sql.len() > 64 * 1024 {
        return Err(StreamError::bad_request("sql is longer than 64 KiB"));
    }
    let statement = batch::parse(sql).map_err(StreamError::bad_request)?;
    let db = db(state)?;
    let sink = db
        .get(Kind::Sink, Some(tenant), &statement.sink)
        .await?
        .filter(|s| s.name == statement.sink)
        .ok_or_else(|| StreamError::bad_request(format!("no sink {:?}", statement.sink)))?;
    let mut streams = Vec::new();
    for source in &statement.sources {
        if let Some(s) = db
            .get(Kind::Stream, Some(tenant), source)
            .await?
            .filter(|s| &s.name == source)
        {
            streams.push(s);
        }
    }
    if streams.len() != 1 {
        return Err(StreamError::bad_request(
            "a pipeline reads exactly one stream (FROM <stream>)",
        ));
    }
    let stream = streams.remove(0);
    let fields = roller::stream_fields(&stream.definition);
    let (name, select) = (stream.name.clone(), statement.select.clone());
    tokio::task::spawn_blocking(move || batch::validate(&name, &fields, &select))
        .await
        .map_err(|e| StreamError::internal(&e))?
        .map_err(StreamError::bad_request)?;
    Ok((stream, sink))
}

/// The tenant's pipelines.
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/pipelines/v1/pipelines", tag = "pipelines",
    params(("tenant" = Uuid, Path)),
    responses((status = 200, description = "Cloudflare's envelope with the pipelines and result_info")))]
pub async fn list_pipelines(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
    Query(query): Query<HashMap<String, String>>,
) -> Result<Response> {
    access(&state, &authed, tenant, false).await?;
    let (page, per_page, offset) = paging(&query)?;
    let (list, total) = db(&state)?
        .pipelines(
            tenant,
            query.get("name").map(String::as_str),
            offset,
            per_page,
        )
        .await?;
    let mut result = Vec::with_capacity(list.len());
    for p in &list {
        result.push(pipeline_view(&state, p).await);
    }
    Ok(list_answer(result, page, per_page, total))
}

/// Creates a pipeline from its SQL (`INSERT INTO <sink> SELECT … FROM <stream>`).
#[utoipa::path(post, path = "/api/v1/tenants/{tenant}/pipelines/v1/pipelines", tag = "pipelines",
    params(("tenant" = Uuid, Path)),
    responses((status = 200, description = "the pipeline with its stream and sink as tables")))]
pub async fn create_pipeline(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
    bytes: Bytes,
) -> Result<Response> {
    let org = access(&state, &authed, tenant, true).await?;
    let body = body(&bytes)?;
    let name = name_of(&body)?;
    let sql = body
        .get("sql")
        .and_then(Value::as_str)
        .ok_or_else(|| StreamError::bad_request("sql is required"))?
        .trim()
        .to_owned();
    let (stream, sink) = resolve(&state, tenant, &sql).await?;
    let now = clock::format(clock::now());
    let pipeline = Pipeline {
        id: core::new_id(),
        tenant,
        name,
        sql,
        stream_id: stream.id,
        sink_id: sink.id,
        failures: 0,
        failure_reason: None,
        created_at: now.clone(),
        modified_at: now,
    };
    let entry = audit(
        &authed,
        org,
        tenant,
        "pipelines.pipeline.create",
        &pipeline.id,
    )
    .after(json!({ "name": pipeline.name, "sql": pipeline.sql }));
    match db(&state)?.create_pipeline(&pipeline, entry).await {
        Err(StoreError::Conflict) => Err(conflict("a pipeline of that name exists")),
        other => other.map_err(StreamError::from),
    }?;
    Ok(ok(pipeline_view(&state, &pipeline).await))
}

/// A pipeline by id or name.
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/pipelines/v1/pipelines/{id}", tag = "pipelines",
    params(("tenant" = Uuid, Path), ("id" = String, Path, description = "id or name")),
    responses((status = 200, description = "the pipeline, status running or failed")))]
pub async fn get_pipeline(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id)): Path<(Uuid, String)>,
) -> Result<Response> {
    access(&state, &authed, tenant, false).await?;
    let p = db(&state)?
        .pipeline(tenant, &id)
        .await?
        .ok_or_else(|| StreamError::not_found("pipeline"))?;
    Ok(ok(pipeline_view(&state, &p).await))
}

/// Removes a pipeline; its staged records are removed in the background.
#[utoipa::path(delete, path = "/api/v1/tenants/{tenant}/pipelines/v1/pipelines/{id}", tag = "pipelines",
    params(("tenant" = Uuid, Path), ("id" = String, Path, description = "id or name")),
    responses((status = 200, description = "removed; its staged records follow")))]
pub async fn delete_pipeline(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id)): Path<(Uuid, String)>,
) -> Result<Response> {
    let org = access(&state, &authed, tenant, true).await?;
    let db = db(&state)?;
    let p = db
        .pipeline(tenant, &id)
        .await?
        .ok_or_else(|| StreamError::not_found("pipeline"))?;
    let sink = db.get(Kind::Sink, Some(tenant), &p.sink_id).await?;
    let entry = audit(&authed, org, tenant, "pipelines.pipeline.delete", &p.id)
        .before(json!({ "name": p.name }));
    db.delete_pipeline(tenant, &p.id, entry).await?;
    if let Some(bucket) = sink
        .as_ref()
        .and_then(|s| roller::sink_bucket(&s.definition))
        .map(str::to_owned)
    {
        let state = state.clone();
        tokio::spawn(async move {
            let Ok(client) = core::bucket_client(&state, tenant).await else {
                return;
            };
            let prefix = core::incoming_prefix(&p.id);
            for _ in 0..100 {
                let Ok(page) = client.list(&bucket, &prefix, None, 1000, true).await else {
                    return;
                };
                if page.objects.is_empty() {
                    return;
                }
                for o in page.objects {
                    let _ = client.delete(&bucket, &o.key).await;
                }
            }
        });
    }
    Ok(ok(Value::Null))
}

/// Checks a pipeline's SQL against its stream.
#[utoipa::path(post, path = "/api/v1/tenants/{tenant}/pipelines/v1/validate_sql", tag = "pipelines",
    params(("tenant" = Uuid, Path)),
    responses((status = 200, description = "the stream and sink the SQL names as tables")))]
pub async fn validate_sql(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
    bytes: Bytes,
) -> Result<Response> {
    access(&state, &authed, tenant, false).await?;
    let body = body(&bytes)?;
    let sql = body
        .get("sql")
        .and_then(Value::as_str)
        .ok_or_else(|| StreamError::bad_request("sql is required"))?;
    let (stream, sink) = resolve(&state, tenant, sql).await?;
    let mut tables = Map::new();
    for (o, kind) in [(&stream, "stream"), (&sink, "sink")] {
        tables.insert(
            o.name.clone(),
            json!({ "id": o.id, "version": o.version, "type": kind, "name": o.name }),
        );
    }
    Ok(ok(json!({ "tables": tables })))
}

// -------------------------------------------------------------------------------- ingest

/// The `Access-Control-Allow-Origin` a stream gives a request's `Origin`, if any.
fn allowed_origin(stream: &Object, headers: &HeaderMap) -> Option<HeaderValue> {
    let origin = headers.get(header::ORIGIN)?;
    let origins = stream
        .definition
        .pointer("/http/cors/origins")?
        .as_array()?;
    let text = origin.to_str().ok()?;
    origins
        .iter()
        .filter_map(Value::as_str)
        .any(|o| o == "*" || o == text)
        .then(|| origin.clone())
}

fn with_cors(mut response: Response, origin: Option<HeaderValue>) -> Response {
    if let Some(origin) = origin {
        let h = response.headers_mut();
        h.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, origin);
        h.insert(header::VARY, HeaderValue::from_static("Origin"));
    }
    response
}

async fn ingest_stream(state: &AppStateRef, id: &str) -> Result<Object> {
    db(state)?
        .get(Kind::Stream, None, id)
        .await?
        .filter(|s| {
            s.definition
                .pointer("/http/enabled")
                .and_then(Value::as_bool)
                != Some(false)
        })
        .ok_or_else(|| StreamError::not_found("stream"))
}

/// CORS preflight of the ingest endpoint.
async fn preflight(
    State(state): State<AppStateRef>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Response> {
    let stream = ingest_stream(&state, &id).await?;
    let Some(origin) = allowed_origin(&stream, &headers) else {
        return Err(StreamError::new(
            StatusCode::FORBIDDEN,
            10000,
            "origin not allowed",
        ));
    };
    let mut response = StatusCode::NO_CONTENT.into_response();
    let h = response.headers_mut();
    h.insert(
        header::ACCESS_CONTROL_ALLOW_METHODS,
        HeaderValue::from_static("POST, OPTIONS"),
    );
    h.insert(
        header::ACCESS_CONTROL_ALLOW_HEADERS,
        HeaderValue::from_static("Content-Type, Authorization"),
    );
    h.insert(
        header::ACCESS_CONTROL_MAX_AGE,
        HeaderValue::from_static("86400"),
    );
    Ok(with_cors(response, Some(origin)))
}

/// Whether the request may send to the stream (ADR-0159 §2).
async fn may_send(state: &AppStateRef, request: Request, stream: &Object) -> bool {
    let (mut parts, _) = request.into_parts();
    // Tokens reach their tenant's paths only: authenticate as the tenant's stream.
    let Ok(uri) = format!(
        "/api/v1/tenants/{}/pipelines/v1/streams/{}/ingest",
        stream.tenant, stream.id
    )
    .parse() else {
        return false;
    };
    parts.uri = uri;
    let Ok(authed) = Authed::from_request_parts(&mut parts, state).await else {
        return false;
    };
    let Ok(Some(t)) = state.store.tenant(stream.tenant).await else {
        return false;
    };
    let scope = Scope::Tenant {
        org: t.organization_id,
        tenant: stream.tenant,
    };
    let mut person = authed.actor.clone();
    let grant = person.grant.take();
    let scoped = grant.is_none_or(|g| {
        g.tenant == stream.tenant
            && g.scopes
                .iter()
                .any(|s| matches!(s, TokenScope::PipelinesSend | TokenScope::ConfigWrite))
    });
    scoped && person.can(Permission::ConfigWrite, scope)
}

/// `POST` a JSON array of records to a stream: they are staged for every pipeline that reads
/// it before the answer; invalid records are dropped (Cloudflare's behaviour).
#[utoipa::path(post, path = "/api/v1/pipelines/streams/{id}/ingest", tag = "pipelines",
    params(("id" = String, Path, description = "stream id")),
    responses((status = 200, description = "{result: {committed}}; invalid records are dropped")))]
pub async fn ingest(
    State(state): State<AppStateRef>,
    Path(id): Path<String>,
    request: Request,
) -> Response {
    match ingest_inner(&state, &id, request).await {
        Ok(response) | Err(response) => response,
    }
}

#[allow(clippy::result_large_err)] // either way the answer
async fn ingest_inner(
    state: &AppStateRef,
    id: &str,
    request: Request,
) -> std::result::Result<Response, Response> {
    let stream = ingest_stream(state, id)
        .await
        .map_err(IntoResponse::into_response)?;
    let origin = allowed_origin(&stream, request.headers());
    let fail = |e: StreamError| with_cors(e.into_response(), origin.clone());
    if request.method() != Method::POST {
        return Err(fail(StreamError::new(
            StatusCode::METHOD_NOT_ALLOWED,
            10000,
            "POST only",
        )));
    }
    let (parts, body) = request.into_parts();
    let bytes = axum::body::to_bytes(body, core::MAX_INGEST)
        .await
        .map_err(|_| fail(StreamError::too_large("at most 5 MiB per request")))?;
    let authentication = stream
        .definition
        .pointer("/http/authentication")
        .and_then(Value::as_bool)
        != Some(false);
    if authentication
        && !may_send(
            state,
            Request::from_parts(parts, axum::body::Body::empty()),
            &stream,
        )
        .await
    {
        return Err(fail(StreamError::new(
            StatusCode::UNAUTHORIZED,
            10000,
            "a token with pipelines:send (or config:write) is required",
        )));
    }
    let Ok(Value::Array(records)) = serde_json::from_slice::<Value>(&bytes) else {
        return Err(fail(StreamError::bad_request(
            "the body must be a JSON array of records",
        )));
    };
    let fields = roller::stream_fields(&stream.definition);
    let unstructured = stream
        .definition
        .pointer("/schema/fields")
        .is_none_or(Value::is_null)
        || stream
            .definition
            .pointer("/format/unstructured")
            .and_then(Value::as_bool)
            == Some(true);
    let mut lines = Vec::new();
    let mut committed = 0_u64;
    for record in &records {
        if let Ok(r) = schema::record(&fields, record, unstructured) {
            serde_json::to_writer(&mut lines, &r).map_err(|e| fail(StreamError::internal(&e)))?;
            lines.push(b'\n');
            committed += 1;
        }
    }
    if committed > 0 {
        stage(state, &stream, Bytes::from(lines))
            .await
            .map_err(fail)?;
    }
    Ok(with_cors(ok(json!({ "committed": committed })), origin))
}

/// Writes one staged object per pipeline that reads the stream.
async fn stage(state: &AppStateRef, stream: &Object, lines: Bytes) -> Result<()> {
    let pipelines = db(state)?.pipelines_of_stream(&stream.id).await?;
    if pipelines.is_empty() {
        return Ok(());
    }
    let client = core::bucket_client(state, stream.tenant).await?;
    let db = db(state)?;
    let now = i64::try_from(time::OffsetDateTime::now_utc().unix_timestamp_nanos() / 1_000_000)
        .unwrap_or(0);
    for p in pipelines {
        let Some(sink) = db.get(Kind::Sink, Some(stream.tenant), &p.sink_id).await? else {
            continue;
        };
        let Some(bucket) = roller::sink_bucket(&sink.definition) else {
            continue;
        };
        let key = format!(
            "{}{now:016}-{}.ndjson",
            core::incoming_prefix(&p.id),
            core::new_id()
        );
        client
            .put(bucket, &key, Some("application/x-ndjson"), lines.clone())
            .await
            .map_err(|e| StreamError::from(core::Unavailable::from(e)))?;
    }
    Ok(())
}
