//! KV namespaces and queues of an application environment (ADR-0090): browse, change and send
//! from the console or the CLI. The data lives in the environment's databases on a database
//! node; the control plane reaches them with its editor token, as the database editor does.

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine as _;
use opngw_core::manifest::{Manifest, QUEUE_MAX_DELAY, ResourceKind};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

use super::config::{audit, tenant_scope};
use super::{ApiError, ApiResult, AppStateRef, Authed};
use crate::domain::Permission;

/// Statements that create a KV namespace's tables (version 1; as the bindings proxy).
pub(super) const KV_SCHEMA: [&str; 4] = [
    "CREATE TABLE IF NOT EXISTS opngw_meta (name TEXT PRIMARY KEY, value TEXT NOT NULL)",
    "INSERT OR IGNORE INTO opngw_meta (name, value) VALUES ('schema', 'kv/1')",
    "CREATE TABLE IF NOT EXISTS kv (key TEXT PRIMARY KEY, value BLOB NOT NULL, metadata TEXT, expiration INTEGER, updated_at INTEGER NOT NULL)",
    "CREATE INDEX IF NOT EXISTS kv_expiration ON kv (expiration) WHERE expiration IS NOT NULL",
];
const KV_MAX_KEY: usize = 512;
const KV_MAX_VALUE: usize = 2 << 20;
const KV_MAX_METADATA: usize = 1024;
const QUEUE_MAX_MESSAGE: usize = 128 << 10;

pub(super) fn routes() -> Router<AppStateRef> {
    let base = "/tenants/{tenant}/applications/{id}/environments/{environment}";
    Router::new()
        .route(&format!("{base}/kv"), get(namespaces))
        .route(&format!("{base}/kv/{{name}}/keys"), get(keys))
        .route(
            &format!("{base}/kv/{{name}}/values/{{*key}}"),
            get(value).put(put_value).delete(delete_value),
        )
        .route(&format!("{base}/queues"), get(queues))
        .route(&format!("{base}/queues/{{name}}"), get(queue))
        .route(
            &format!("{base}/queues/{{name}}/deliveries"),
            get(deliveries),
        )
        .route(
            &format!("{base}/queues/{{name}}/messages"),
            get(messages).post(send),
        )
        .route(&format!("{base}/queues/{{name}}/purge"), post(purge))
        .route(&format!("{base}/queues/{{name}}/redrive"), post(redrive))
}

/// A KV namespace of the environment.
#[derive(Debug, Serialize, ToSchema)]
pub struct NamespaceView {
    pub name: String,
    /// Its database (kind `kv`), once the environment was deployed with it.
    pub database: Option<Uuid>,
}

/// The KV namespaces of an environment's live version.
#[derive(Debug, Serialize, ToSchema)]
pub struct NamespaceList {
    pub namespaces: Vec<NamespaceView>,
}

/// A page of keys, as the bindings RPC lists them.
#[derive(Debug, Serialize, ToSchema)]
#[schema(as = KvKeyPage)]
pub struct KeyPage {
    /// `{"name", "expiration"?, "metadata"?}` in the order of their bytes.
    #[schema(value_type = Vec<Object>)]
    pub keys: Vec<Value>,
    pub list_complete: bool,
    /// The next page's cursor; `null` when the list is complete.
    pub cursor: Option<String>,
}

/// Keys by prefix, a page at a time.
#[derive(Debug, Deserialize, IntoParams, Default)]
#[serde(default)]
#[into_params(parameter_in = Query)]
pub struct KeyQuery {
    pub prefix: Option<String>,
    pub cursor: Option<String>,
    /// 1–1000, default 100.
    pub limit: Option<u32>,
}

/// A value with its metadata.
#[derive(Debug, Serialize, ToSchema)]
pub struct ValueView {
    pub key: String,
    /// The value as UTF-8 text; `null` when it is not text.
    pub text: Option<String>,
    /// The value in base64.
    pub base64: String,
    pub size: u64,
    #[schema(value_type = Option<Object>)]
    pub metadata: Option<Value>,
    /// Seconds since the epoch.
    pub expiration: Option<i64>,
}

/// A value to store: `text` or `base64`.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ValueInput {
    pub text: Option<String>,
    pub base64: Option<String>,
    /// Any JSON value, at most 1024 bytes.
    #[schema(value_type = Option<Object>)]
    pub metadata: Option<Value>,
    /// Seconds from now; at least 60. Not with `expiration`.
    pub expiration_ttl: Option<u64>,
    /// Seconds since the epoch; at least 60 seconds ahead. Not with `expiration_ttl`.
    pub expiration: Option<i64>,
}

/// A queue's consumer.
#[derive(Debug, Serialize, ToSchema)]
pub struct ConsumerView {
    pub component: String,
    pub batch_size: u32,
    pub max_wait_ms: u64,
    pub retries: u32,
    pub retry_delay_seconds: u64,
    pub dead_letter: Option<String>,
    pub concurrency: u32,
}

/// A queue with its state.
#[derive(Debug, Serialize, ToSchema)]
pub struct QueueView {
    pub name: String,
    pub consumer: Option<ConsumerView>,
    pub delivery_delay_seconds: u64,
    pub retention_seconds: u64,
    /// Messages that can be delivered now.
    pub ready: u64,
    /// Messages waiting for their delay.
    pub delayed: u64,
    /// Messages in batches being delivered.
    pub in_flight: u64,
    /// All messages and the bytes of their bodies.
    pub total: u64,
    pub bytes: u64,
    /// When the oldest message was sent.
    pub oldest_at: Option<String>,
    /// Messages that went to the dead-letter queue (or were dropped) in the recorded deliveries.
    pub dead_lettered: u64,
    /// Failed deliveries among the recorded ones.
    pub failed_deliveries: u64,
}

/// The queues of an environment's live version.
#[derive(Debug, Serialize, ToSchema)]
pub struct QueueList {
    pub queues: Vec<QueueView>,
}

/// A delivered batch.
#[derive(Debug, Serialize, ToSchema)]
pub struct DeliveryView {
    pub component: String,
    pub started_at: String,
    pub duration_ms: u64,
    pub messages: u64,
    pub acked: u64,
    pub retried: u64,
    pub dead_lettered: u64,
    pub http_status: Option<u16>,
    pub error: Option<String>,
}

/// A page of a queue's deliveries, newest first (the newest 100 are kept).
#[derive(Debug, Serialize, ToSchema)]
pub struct DeliveryList {
    pub deliveries: Vec<DeliveryView>,
    /// The next page's cursor; `null` on the last page.
    pub cursor: Option<String>,
}

/// A page at a time.
#[derive(Debug, Deserialize, IntoParams, Default)]
#[serde(default)]
#[into_params(parameter_in = Query)]
pub struct PageQuery {
    /// 1–100, default 50.
    pub limit: Option<u32>,
    /// The `cursor` of the previous page.
    pub cursor: Option<String>,
}

/// A page of a queue's messages in the order they were sent, without leasing them.
#[derive(Debug, Serialize, ToSchema)]
pub struct MessageList {
    /// `{"id", "timestamp", "attempts", "content_type", "body", "visible_at", "in_flight"}`.
    #[schema(value_type = Vec<Object>)]
    pub messages: Vec<Value>,
    /// The next page's cursor; `null` on the last page.
    pub cursor: Option<String>,
}

/// Messages to move from the queue's dead-letter queue back to it.
#[derive(Debug, Deserialize, ToSchema, Default)]
#[serde(deny_unknown_fields, default)]
pub struct RedriveInput {
    /// Message ids of the dead-letter queue (at most 1000); missing: every message, which is
    /// refused when other queues share the dead-letter queue.
    pub ids: Option<Vec<String>>,
}

/// How many messages a redrive moved.
#[derive(Debug, Serialize, ToSchema)]
pub struct RedrivenView {
    /// The dead-letter queue they came from.
    pub dead_letter: String,
    pub moved: u64,
}

/// A message to send: `body` is JSON, text or base64 by `content_type`.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct MessageInput {
    #[schema(value_type = Object)]
    pub body: Value,
    /// `json` (default), `text` or `bytes`.
    pub content_type: Option<String>,
    /// 0–43200.
    pub delay_seconds: Option<u64>,
}

/// The id of a sent message.
#[derive(Debug, Serialize, ToSchema)]
pub struct SentView {
    pub id: String,
}

/// How many messages a purge deleted.
#[derive(Debug, Serialize, ToSchema)]
pub struct PurgedView {
    pub deleted: u64,
}

pub(super) fn unavailable(message: impl Into<String>) -> ApiError {
    ApiError::new(StatusCode::BAD_GATEWAY, "unavailable", message)
}

/// The application of the tenant and its live manifest in `environment`, with the permission
/// `write` needs; returns the organization for the audit.
pub(super) async fn environment(
    state: &AppStateRef,
    authed: &Authed,
    (tenant, id, environment): (Uuid, Uuid, &str),
    write: bool,
) -> ApiResult<(Uuid, Manifest)> {
    let (org, scope) = tenant_scope(state, authed, tenant).await?;
    if write {
        authed.require(Permission::ConfigDeploy, scope)?;
    }
    state
        .applications
        .application(tenant, id)
        .await?
        .ok_or_else(ApiError::not_found)?;
    let d = state
        .hosting
        .live_app_deployment(id, environment)
        .await?
        .ok_or_else(ApiError::not_found)?;
    let manifest = opngw_core::manifest::parse(&d.manifest)
        .map_err(|_| ApiError::bad_request("the deployed manifest is not valid for this opngw"))?;
    Ok((org, manifest))
}

/// The database of a KV namespace of the manifest.
pub(super) async fn namespace(
    state: &AppStateRef,
    manifest: &Manifest,
    (id, environment, name): (Uuid, &str, &str),
) -> ApiResult<Uuid> {
    if !manifest
        .resources
        .get(name)
        .is_some_and(|spec| spec.kind == ResourceKind::Kv)
    {
        return Err(ApiError::not_found());
    }
    let (link, _) = crate::provision::kv_link(name);
    state
        .databases
        .app_database(id, environment, &link)
        .await?
        .map(|d| d.database_id)
        .ok_or_else(ApiError::not_found)
}

/// The queue database of the environment, for a queue of the manifest.
async fn queue_database(
    state: &AppStateRef,
    manifest: &Manifest,
    (id, environment, name): (Uuid, &str, &str),
) -> ApiResult<Uuid> {
    if !manifest
        .resources
        .get(name)
        .is_some_and(|spec| spec.kind == ResourceKind::Queue)
    {
        return Err(ApiError::not_found());
    }
    crate::queues::database_of(state, id, environment)
        .await
        .map_err(|e| ApiError::internal(&e))?
        .ok_or_else(ApiError::not_found)
}

pub(super) fn rows(results: &[Value], index: usize) -> Vec<Vec<Value>> {
    results
        .get(index)
        .and_then(|r| r["rows"].as_array())
        .into_iter()
        .flatten()
        .filter_map(|r| r.as_array().cloned())
        .collect()
}

pub(super) fn now_seconds() -> i64 {
    crate::clock::now().unix_timestamp()
}

/// A position in a list as an opaque cursor.
fn cursor(position: i64) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(position.to_string())
}

/// The position of a cursor from [`cursor`]; `None` without one.
fn position(cursor: Option<&str>) -> ApiResult<Option<i64>> {
    match cursor.filter(|c| !c.is_empty()) {
        None => Ok(None),
        Some(cursor) => base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(cursor)
            .ok()
            .and_then(|b| String::from_utf8(b).ok())
            .and_then(|t| t.parse().ok())
            .map(Some)
            .ok_or_else(|| ApiError::bad_request("not a cursor of this list")),
    }
}

fn page_limit(limit: Option<u32>) -> ApiResult<u32> {
    let limit = limit.unwrap_or(50);
    if !(1..=100).contains(&limit) {
        return Err(ApiError::bad_request("limit is 1 to 100"));
    }
    Ok(limit)
}

/// The KV namespaces of an environment's live version.
#[utoipa::path(get,
    path = "/api/v1/tenants/{tenant}/applications/{id}/environments/{environment}/kv",
    tag = "applications",
    params(("tenant" = Uuid, Path), ("id" = Uuid, Path), ("environment" = String, Path)),
    responses((status = 200, body = NamespaceList)))]
pub async fn namespaces(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id, env)): Path<(Uuid, Uuid, String)>,
) -> ApiResult<Json<NamespaceList>> {
    let (_, manifest) = environment(&state, &authed, (tenant, id, &env), false).await?;
    let mut out = Vec::new();
    for (name, spec) in &manifest.resources {
        if spec.kind != ResourceKind::Kv {
            continue;
        }
        let (link, _) = crate::provision::kv_link(name);
        let database = state
            .databases
            .app_database(id, &env, &link)
            .await?
            .map(|d| d.database_id);
        out.push(NamespaceView {
            name: name.clone(),
            database,
        });
    }
    Ok(Json(NamespaceList { namespaces: out }))
}

/// Keys of a KV namespace by prefix, in the order of their bytes.
#[utoipa::path(get,
    path = "/api/v1/tenants/{tenant}/applications/{id}/environments/{environment}/kv/{name}/keys",
    tag = "applications",
    params(("tenant" = Uuid, Path), ("id" = Uuid, Path), ("environment" = String, Path),
        ("name" = String, Path), KeyQuery),
    responses((status = 200, body = KeyPage)))]
pub async fn keys(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id, env, name)): Path<(Uuid, Uuid, String, String)>,
    Query(query): Query<KeyQuery>,
) -> ApiResult<Json<KeyPage>> {
    let (_, manifest) = environment(&state, &authed, (tenant, id, &env), false).await?;
    let database = namespace(&state, &manifest, (id, &env, &name)).await?;
    let limit = query.limit.unwrap_or(100);
    if !(1..=1000).contains(&limit) {
        return Err(ApiError::bad_request("limit is 1 to 1000"));
    }
    let prefix = query.prefix.unwrap_or_default();
    let after = match query.cursor.filter(|c| !c.is_empty()) {
        None => String::new(),
        Some(cursor) => base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(cursor)
            .ok()
            .and_then(|b| String::from_utf8(b).ok())
            .ok_or_else(|| ApiError::bad_request("not a cursor of this list"))?,
    };
    let results = crate::queues::query(
        &state,
        database,
        &KV_SCHEMA,
        vec![json!({
            "sql": "SELECT key, metadata, expiration FROM kv WHERE key >= ?1 AND key > ?2 AND substr(CAST(key AS BLOB), 1, ?3) = CAST(?1 AS BLOB) AND (expiration IS NULL OR expiration > ?4) ORDER BY key LIMIT ?5",
            "params": [prefix, after, prefix.len(), now_seconds(), limit + 1],
        })],
    )
    .await
    .map_err(unavailable)?;
    let found = rows(&results, 0);
    let complete = found.len() <= limit as usize;
    let keys: Vec<Value> = found
        .iter()
        .take(limit as usize)
        .map(|row| {
            let mut key = json!({ "name": row.first().cloned().unwrap_or(Value::Null) });
            if let Some(expiration) = row.get(2).and_then(Value::as_i64) {
                key["expiration"] = json!(expiration);
            }
            if let Some(metadata) = row
                .get(1)
                .and_then(Value::as_str)
                .and_then(|m| serde_json::from_str::<Value>(m).ok())
            {
                key["metadata"] = metadata;
            }
            key
        })
        .collect();
    let cursor = (!complete)
        .then(|| keys.last().and_then(|k| k["name"].as_str()))
        .flatten()
        .map(|last| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(last));
    Ok(Json(KeyPage {
        keys,
        list_complete: complete,
        cursor,
    }))
}

/// A value of a KV namespace with its metadata.
#[utoipa::path(get,
    path = "/api/v1/tenants/{tenant}/applications/{id}/environments/{environment}/kv/{name}/values/{key}",
    tag = "applications",
    params(("tenant" = Uuid, Path), ("id" = Uuid, Path), ("environment" = String, Path),
        ("name" = String, Path), ("key" = String, Path)),
    responses((status = 200, body = ValueView)))]
pub async fn value(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id, env, name, key)): Path<(Uuid, Uuid, String, String, String)>,
) -> ApiResult<Json<ValueView>> {
    let (_, manifest) = environment(&state, &authed, (tenant, id, &env), false).await?;
    let database = namespace(&state, &manifest, (id, &env, &name)).await?;
    let results = crate::queues::query(
        &state,
        database,
        &KV_SCHEMA,
        vec![json!({
            "sql": "SELECT value, metadata, expiration FROM kv WHERE key = ?1 AND (expiration IS NULL OR expiration > ?2)",
            "params": [key, now_seconds()],
        })],
    )
    .await
    .map_err(unavailable)?;
    let row = rows(&results, 0)
        .into_iter()
        .next()
        .ok_or_else(ApiError::not_found)?;
    let encoded = row
        .first()
        .and_then(|v| v["blob"].as_str())
        .unwrap_or_default()
        .to_owned();
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(&encoded)
        .unwrap_or_default();
    Ok(Json(ValueView {
        key,
        text: String::from_utf8(bytes.clone()).ok(),
        base64: encoded,
        size: bytes.len() as u64,
        metadata: row
            .get(1)
            .and_then(Value::as_str)
            .and_then(|m| serde_json::from_str(m).ok()),
        expiration: row.get(2).and_then(Value::as_i64),
    }))
}

/// Stores a value in a KV namespace.
#[utoipa::path(put,
    path = "/api/v1/tenants/{tenant}/applications/{id}/environments/{environment}/kv/{name}/values/{key}",
    tag = "applications", request_body = ValueInput,
    params(("tenant" = Uuid, Path), ("id" = Uuid, Path), ("environment" = String, Path),
        ("name" = String, Path), ("key" = String, Path)),
    responses((status = 204)))]
pub async fn put_value(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id, env, name, key)): Path<(Uuid, Uuid, String, String, String)>,
    Json(input): Json<ValueInput>,
) -> ApiResult<StatusCode> {
    let (org, manifest) = environment(&state, &authed, (tenant, id, &env), true).await?;
    let database = namespace(&state, &manifest, (id, &env, &name)).await?;
    if key.is_empty() || key.len() > KV_MAX_KEY || key.contains('\0') {
        return Err(ApiError::bad_request(
            "a key has 1 to 512 bytes and no NUL character",
        ));
    }
    let bytes = match (input.text, input.base64) {
        (Some(text), None) => text.into_bytes(),
        (None, Some(encoded)) => base64::engine::general_purpose::STANDARD
            .decode(encoded)
            .map_err(|_| ApiError::bad_request("base64 is not base64"))?,
        _ => return Err(ApiError::bad_request("give text or base64")),
    };
    if bytes.len() > KV_MAX_VALUE {
        return Err(ApiError::bad_request("a value has at most 2 MiB"));
    }
    let metadata = input.metadata.map(|m| m.to_string());
    if metadata.as_ref().is_some_and(|m| m.len() > KV_MAX_METADATA) {
        return Err(ApiError::bad_request("metadata has at most 1024 bytes"));
    }
    let now = now_seconds();
    let expiration = match (input.expiration, input.expiration_ttl) {
        (Some(_), Some(_)) => {
            return Err(ApiError::bad_request(
                "give expiration or expiration_ttl, not both",
            ));
        }
        (Some(at), None) if at < now + 60 => {
            return Err(ApiError::bad_request(
                "expiration lies at least 60 seconds ahead",
            ));
        }
        (Some(at), None) => Some(at),
        (None, Some(ttl)) if ttl < 60 => {
            return Err(ApiError::bad_request("expiration_ttl is at least 60"));
        }
        (None, Some(ttl)) => Some(now.saturating_add(i64::try_from(ttl).unwrap_or(i64::MAX))),
        (None, None) => None,
    };
    crate::queues::query(
        &state,
        database,
        &KV_SCHEMA,
        vec![json!({
            "sql": "INSERT INTO kv (key, value, metadata, expiration, updated_at) VALUES (?1, ?2, ?3, ?4, ?5) ON CONFLICT (key) DO UPDATE SET value = excluded.value, metadata = excluded.metadata, expiration = excluded.expiration, updated_at = excluded.updated_at",
            "params": [key, { "blob": base64::engine::general_purpose::STANDARD.encode(&bytes) }, metadata, expiration, now_seconds() * 1000],
        })],
    )
    .await
    .map_err(unavailable)?;
    let entry = audit(
        &authed,
        org,
        tenant,
        "application.kv.put",
        format!("application:{id}"),
    )
    .after(json!({ "environment": env, "namespace": name, "key": key, "size": bytes.len() }));
    state.store.record_audit(entry).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Deletes a key of a KV namespace.
#[utoipa::path(delete,
    path = "/api/v1/tenants/{tenant}/applications/{id}/environments/{environment}/kv/{name}/values/{key}",
    tag = "applications",
    params(("tenant" = Uuid, Path), ("id" = Uuid, Path), ("environment" = String, Path),
        ("name" = String, Path), ("key" = String, Path)),
    responses((status = 204)))]
pub async fn delete_value(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id, env, name, key)): Path<(Uuid, Uuid, String, String, String)>,
) -> ApiResult<StatusCode> {
    let (org, manifest) = environment(&state, &authed, (tenant, id, &env), true).await?;
    let database = namespace(&state, &manifest, (id, &env, &name)).await?;
    crate::queues::query(
        &state,
        database,
        &KV_SCHEMA,
        vec![json!({ "sql": "DELETE FROM kv WHERE key = ?1", "params": [key] })],
    )
    .await
    .map_err(unavailable)?;
    let entry = audit(
        &authed,
        org,
        tenant,
        "application.kv.delete",
        format!("application:{id}"),
    )
    .after(json!({ "environment": env, "namespace": name, "key": key }));
    state.store.record_audit(entry).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// A queue of the manifest with its state from `states` and its recorded deliveries.
async fn queue_view(
    state: &AppStateRef,
    (id, env): (Uuid, &str),
    (name, settings, consumer): crate::queues::ManifestQueue,
    states: &std::collections::BTreeMap<String, crate::queues::QueueState>,
) -> ApiResult<QueueView> {
    let s = states.get(&name).copied().unwrap_or_default();
    let recorded = state
        .runners
        .queue_deliveries((id, env, &name), None, crate::store::QUEUE_HISTORY)
        .await?;
    Ok(QueueView {
        consumer: consumer.map(|(component, c)| ConsumerView {
            component,
            batch_size: c.batch_size,
            max_wait_ms: c.max_wait_ms,
            retries: c.retries,
            retry_delay_seconds: c.retry_delay_seconds,
            dead_letter: c.dead_letter,
            concurrency: c.concurrency,
        }),
        name,
        delivery_delay_seconds: settings.delivery_delay_seconds,
        retention_seconds: settings.retention_seconds,
        ready: s.ready,
        delayed: s.delayed,
        in_flight: s.in_flight,
        total: s.total,
        bytes: s.bytes,
        oldest_at: s
            .oldest
            .and_then(|ms| {
                time::OffsetDateTime::from_unix_timestamp_nanos(i128::from(ms) * 1_000_000).ok()
            })
            .map(crate::clock::format),
        dead_lettered: recorded.iter().map(|d| d.dead_lettered).sum(),
        failed_deliveries: recorded.iter().filter(|d| d.error.is_some()).count() as u64,
    })
}

/// The state of the environment's queues, empty before its queue database exists.
async fn queue_states(
    state: &AppStateRef,
    (id, env): (Uuid, &str),
) -> ApiResult<std::collections::BTreeMap<String, crate::queues::QueueState>> {
    let database = crate::queues::database_of(state, id, env)
        .await
        .map_err(|e| ApiError::internal(&e))?;
    match database {
        Some(database) => crate::queues::snapshot(state, database)
            .await
            .map_err(unavailable),
        None => Ok(std::collections::BTreeMap::new()),
    }
}

/// The queues of an environment's live version with their state.
#[utoipa::path(get,
    path = "/api/v1/tenants/{tenant}/applications/{id}/environments/{environment}/queues",
    tag = "applications",
    params(("tenant" = Uuid, Path), ("id" = Uuid, Path), ("environment" = String, Path)),
    responses((status = 200, body = QueueList)))]
pub async fn queues(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id, env)): Path<(Uuid, Uuid, String)>,
) -> ApiResult<Json<QueueList>> {
    let (_, manifest) = environment(&state, &authed, (tenant, id, &env), false).await?;
    let queues = crate::queues::queues_of(&manifest);
    let states = if queues.is_empty() {
        std::collections::BTreeMap::new()
    } else {
        queue_states(&state, (id, &env)).await?
    };
    let mut out = Vec::new();
    for queue in queues {
        out.push(queue_view(&state, (id, &env), queue, &states).await?);
    }
    Ok(Json(QueueList { queues: out }))
}

/// A queue of an environment's live version with its state.
#[utoipa::path(get,
    path = "/api/v1/tenants/{tenant}/applications/{id}/environments/{environment}/queues/{name}",
    tag = "applications",
    params(("tenant" = Uuid, Path), ("id" = Uuid, Path), ("environment" = String, Path),
        ("name" = String, Path)),
    responses((status = 200, body = QueueView)))]
pub async fn queue(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id, env, name)): Path<(Uuid, Uuid, String, String)>,
) -> ApiResult<Json<QueueView>> {
    let (_, manifest) = environment(&state, &authed, (tenant, id, &env), false).await?;
    let queue = crate::queues::queues_of(&manifest)
        .into_iter()
        .find(|(n, _, _)| *n == name)
        .ok_or_else(ApiError::not_found)?;
    let states = queue_states(&state, (id, &env)).await?;
    Ok(Json(queue_view(&state, (id, &env), queue, &states).await?))
}

/// Deliveries of a queue, newest first, a page at a time.
#[utoipa::path(get,
    path = "/api/v1/tenants/{tenant}/applications/{id}/environments/{environment}/queues/{name}/deliveries",
    tag = "applications",
    params(("tenant" = Uuid, Path), ("id" = Uuid, Path), ("environment" = String, Path),
        ("name" = String, Path), PageQuery),
    responses((status = 200, body = DeliveryList)))]
pub async fn deliveries(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id, env, name)): Path<(Uuid, Uuid, String, String)>,
    Query(query): Query<PageQuery>,
) -> ApiResult<Json<DeliveryList>> {
    tenant_scope(&state, &authed, tenant).await?;
    state
        .applications
        .application(tenant, id)
        .await?
        .ok_or_else(ApiError::not_found)?;
    let limit = page_limit(query.limit)?;
    let before = position(query.cursor.as_deref())?;
    let mut found = state
        .runners
        .queue_deliveries((id, &env, &name), before, i64::from(limit) + 1)
        .await?;
    let next = (found.len() > limit as usize).then(|| {
        found.truncate(limit as usize);
        found.last().map(|d| cursor(d.id))
    });
    let deliveries = found
        .into_iter()
        .map(|d| DeliveryView {
            component: d.component,
            started_at: crate::clock::format(d.started_at),
            duration_ms: d.duration_ms,
            messages: d.messages,
            acked: d.acked,
            retried: d.retried,
            dead_lettered: d.dead_lettered,
            http_status: d.http_status,
            error: d.error,
        })
        .collect();
    Ok(Json(DeliveryList {
        deliveries,
        cursor: next.flatten(),
    }))
}

/// Messages of a queue in the order they were sent, without leasing them, a page at a time.
#[utoipa::path(get,
    path = "/api/v1/tenants/{tenant}/applications/{id}/environments/{environment}/queues/{name}/messages",
    tag = "applications",
    params(("tenant" = Uuid, Path), ("id" = Uuid, Path), ("environment" = String, Path),
        ("name" = String, Path), PageQuery),
    responses((status = 200, body = MessageList)))]
pub async fn messages(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id, env, name)): Path<(Uuid, Uuid, String, String)>,
    Query(query): Query<PageQuery>,
) -> ApiResult<Json<MessageList>> {
    let (_, manifest) = environment(&state, &authed, (tenant, id, &env), false).await?;
    let database = queue_database(&state, &manifest, (id, &env, &name)).await?;
    let limit = page_limit(query.limit)?;
    let after = position(query.cursor.as_deref())?.unwrap_or(0);
    let (messages, next) = crate::queues::peek(&state, database, &name, (after, limit))
        .await
        .map_err(unavailable)?;
    Ok(Json(MessageList {
        messages,
        cursor: next.map(cursor),
    }))
}

/// Sends a message to a queue.
#[utoipa::path(post,
    path = "/api/v1/tenants/{tenant}/applications/{id}/environments/{environment}/queues/{name}/messages",
    tag = "applications", request_body = MessageInput,
    params(("tenant" = Uuid, Path), ("id" = Uuid, Path), ("environment" = String, Path),
        ("name" = String, Path)),
    responses((status = 201, body = SentView)))]
pub async fn send(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id, env, name)): Path<(Uuid, Uuid, String, String)>,
    Json(input): Json<MessageInput>,
) -> ApiResult<(StatusCode, Json<SentView>)> {
    let (org, manifest) = environment(&state, &authed, (tenant, id, &env), true).await?;
    let database = queue_database(&state, &manifest, (id, &env, &name)).await?;
    let content_type = input.content_type.unwrap_or_else(|| "json".into());
    let bytes = match content_type.as_str() {
        "json" => input.body.to_string().into_bytes(),
        "text" => input
            .body
            .as_str()
            .ok_or_else(|| ApiError::bad_request("a text message's body is a string"))?
            .as_bytes()
            .to_vec(),
        "bytes" => input
            .body
            .as_str()
            .and_then(|t| base64::engine::general_purpose::STANDARD.decode(t).ok())
            .ok_or_else(|| ApiError::bad_request("a bytes message's body is base64"))?,
        _ => {
            return Err(ApiError::bad_request("content_type is json, text or bytes"));
        }
    };
    if bytes.len() > QUEUE_MAX_MESSAGE {
        return Err(ApiError::bad_request("a message has at most 128 KiB"));
    }
    if input.delay_seconds.is_some_and(|d| d > QUEUE_MAX_DELAY) {
        return Err(ApiError::bad_request("delay_seconds is 0 to 43200"));
    }
    let message_id = Uuid::new_v4().simple().to_string();
    let hex = bytes.iter().fold(String::new(), |mut out, b| {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
        out
    });
    crate::queues::send(
        &state,
        database,
        &name,
        &[json!({
            "id": message_id,
            "body": hex,
            "content_type": content_type,
            "delay_ms": input.delay_seconds.map(|d| d * 1000),
        })],
    )
    .await
    .map_err(unavailable)?;
    let entry = audit(
        &authed,
        org,
        tenant,
        "application.queue.send",
        format!("application:{id}"),
    )
    .after(json!({ "environment": env, "queue": name, "message": message_id }));
    state.store.record_audit(entry).await?;
    state.runner_hub.queues.sent(id, &env, None);
    Ok((StatusCode::CREATED, Json(SentView { id: message_id })))
}

/// Deletes every message of a queue.
#[utoipa::path(post,
    path = "/api/v1/tenants/{tenant}/applications/{id}/environments/{environment}/queues/{name}/purge",
    tag = "applications",
    params(("tenant" = Uuid, Path), ("id" = Uuid, Path), ("environment" = String, Path),
        ("name" = String, Path)),
    responses((status = 200, body = PurgedView)))]
pub async fn purge(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id, env, name)): Path<(Uuid, Uuid, String, String)>,
) -> ApiResult<Json<PurgedView>> {
    let (org, manifest) = environment(&state, &authed, (tenant, id, &env), true).await?;
    let database = queue_database(&state, &manifest, (id, &env, &name)).await?;
    let deleted = crate::queues::purge(&state, database, &name)
        .await
        .map_err(unavailable)?;
    let entry = audit(
        &authed,
        org,
        tenant,
        "application.queue.purge",
        format!("application:{id}"),
    )
    .after(json!({ "environment": env, "queue": name, "deleted": deleted }));
    state.store.record_audit(entry).await?;
    Ok(Json(PurgedView { deleted }))
}

/// Moves messages from a queue's dead-letter queue back to the queue, visible at once with their
/// attempts reset; messages in flight stay.
#[utoipa::path(post,
    path = "/api/v1/tenants/{tenant}/applications/{id}/environments/{environment}/queues/{name}/redrive",
    tag = "applications", request_body = RedriveInput,
    params(("tenant" = Uuid, Path), ("id" = Uuid, Path), ("environment" = String, Path),
        ("name" = String, Path)),
    responses((status = 200, body = RedrivenView)))]
pub async fn redrive(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id, env, name)): Path<(Uuid, Uuid, String, String)>,
    Json(input): Json<RedriveInput>,
) -> ApiResult<Json<RedrivenView>> {
    let (org, manifest) = environment(&state, &authed, (tenant, id, &env), true).await?;
    let database = queue_database(&state, &manifest, (id, &env, &name)).await?;
    let queues = crate::queues::queues_of(&manifest);
    let dead_letter = queues
        .iter()
        .find(|(n, _, _)| *n == name)
        .and_then(|(_, _, consumer)| consumer.as_ref())
        .and_then(|(_, c)| c.dead_letter.clone())
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::CONFLICT,
                "no_dead_letter",
                "the queue's consumer has no dead-letter queue",
            )
        })?;
    if let Some(ids) = &input.ids {
        if ids.is_empty() || ids.len() > 1000 {
            return Err(ApiError::bad_request("ids has 1 to 1000 message ids"));
        }
    } else if queues.iter().any(|(n, _, consumer)| {
        *n != name
            && consumer
                .as_ref()
                .is_some_and(|(_, c)| c.dead_letter.as_deref() == Some(&dead_letter))
    }) {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "shared_dead_letter",
            "other queues share the dead-letter queue: give the ids of the messages to move",
        ));
    }
    let moved = crate::queues::redrive(
        &state,
        database,
        (&name, &dead_letter),
        input.ids.as_deref(),
    )
    .await
    .map_err(unavailable)?;
    let entry = audit(
        &authed,
        org,
        tenant,
        "application.queue.redrive",
        format!("application:{id}"),
    )
    .after(json!({ "environment": env, "queue": name, "dead_letter": dead_letter, "moved": moved, "ids": input.ids }));
    state.store.record_audit(entry).await?;
    state.runner_hub.queues.sent(id, &env, None);
    Ok(Json(RedrivenView { dead_letter, moved }))
}
