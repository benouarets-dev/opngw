//! Dispatch namespaces (Workers for Platforms, ADR-0135 §2): the user Workers of a namespace,
//! uploaded in Cloudflare's script upload shape (`multipart/form-data` with a `metadata` part
//! and one part per module) and kept in the namespace's KV namespace (`kind: kv` resource
//! `dispatch-<namespace>`), where the dispatch Worker's runtime reads them: `scripts/<name>` the
//! head (etag, main module, compatibility, tags, times, the number of code parts) and
//! `code/<name>/<etag>/<i>` the code, JSON text (`{modules: [{name, type, content}], vars}`) in
//! parts of at most 1 MiB, written before the head, so a reader sees a whole version or the one
//! before.

use std::fmt::Write as _;

use axum::extract::{DefaultBodyLimit, Multipart, Path, Query, State};
use axum::http::StatusCode;
use axum::routing::get;
use axum::{Json, Router};
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

use super::config::audit;
use super::queues::{KV_SCHEMA, environment, namespace, now_seconds, rows, unavailable};
use super::{ApiError, ApiResult, AppStateRef, Authed};

/// The largest user Worker: its modules and variables as JSON.
pub const MAX_SCRIPT: usize = 10 << 20;
/// A part of a user Worker's code in the KV namespace (values have at most 2 MiB, ADR-0090).
const PART: usize = 1 << 20;
/// Modules of one user Worker.
const MAX_MODULES: usize = 200;
/// Variables of one user Worker.
const MAX_VARS: usize = 64;
/// Tags of one user Worker (Cloudflare's limit).
const MAX_TAGS: usize = 8;
/// Module names the runtime keeps for itself.
const RESERVED_PREFIX: &str = "__opngw";

pub(super) fn routes() -> Router<AppStateRef> {
    let base = "/tenants/{tenant}/applications/{id}/environments/{environment}/dispatch";
    Router::new()
        .route(base, get(namespaces))
        .route(&format!("{base}/{{namespace}}/scripts"), get(scripts))
        .route(
            &format!("{base}/{{namespace}}/scripts/{{script}}"),
            get(script)
                .put(upload)
                .delete(remove)
                .layer(DefaultBodyLimit::max(MAX_SCRIPT + (2 << 20))),
        )
}

/// The resource that holds a dispatch namespace's user Workers.
#[must_use]
pub fn resource(namespace: &str) -> String {
    format!("dispatch-{namespace}")
}

/// A dispatch namespace of the environment.
#[derive(Debug, Serialize, ToSchema)]
pub struct DispatchNamespaceView {
    /// The namespace as Wrangler's `dispatch_namespaces[].namespace` names it.
    pub namespace: String,
    /// Its KV namespace (`dispatch-<namespace>`).
    pub resource: String,
}

/// The dispatch namespaces of an environment's live version.
#[derive(Debug, Serialize, ToSchema)]
pub struct DispatchNamespaceList {
    pub namespaces: Vec<DispatchNamespaceView>,
}

/// A user Worker of a dispatch namespace.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct DispatchScriptView {
    /// The script's name (`env.<binding>.get(name)`).
    #[serde(default)]
    pub id: String,
    /// Changes with every upload.
    pub etag: String,
    pub main_module: String,
    pub compatibility_date: String,
    #[serde(default)]
    pub compatibility_flags: Vec<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    /// Bytes of its modules and variables as stored.
    #[serde(default)]
    pub size: u64,
    /// Parts of its code in the KV namespace.
    #[serde(default)]
    pub parts: u64,
    /// RFC 3339.
    #[serde(default)]
    pub created_on: String,
    /// RFC 3339.
    #[serde(default)]
    pub modified_on: String,
}

/// A page of user Workers, by name.
#[derive(Debug, Serialize, ToSchema)]
pub struct DispatchScriptPage {
    pub scripts: Vec<DispatchScriptView>,
    /// The name to continue after, when there are more.
    pub cursor: Option<String>,
}

/// Paging of user Workers.
#[derive(Debug, Deserialize, IntoParams)]
pub struct DispatchScriptQuery {
    /// The last name of the page before.
    pub cursor: Option<String>,
    /// 1 to 1000, default 100.
    pub limit: Option<u32>,
}

/// Whether `name` is a script name Cloudflare accepts: lowercase letters, digits, `-` and `_`,
/// at most 63.
fn script_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 63
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}

/// Whether `name` is a module name a user Worker may use.
fn module_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 256
        && !name.starts_with('/')
        && !name.starts_with(RESERVED_PREFIX)
        && !name
            .split('/')
            .any(|s| s.is_empty() || s == "." || s == "..")
        && !name.contains(['\\', '\0'])
}

/// A module's type from the content type of its part (Cloudflare's module upload types).
fn module_type(content_type: &str) -> Option<&'static str> {
    match content_type
        .split(';')
        .next()
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase()
        .as_str()
    {
        "application/javascript+module" | "text/javascript+module" => Some("esm"),
        "application/javascript" | "text/javascript" | "application/node" => Some("cjs"),
        "text/plain" => Some("text"),
        "application/json" => Some("json"),
        "application/octet-stream" => Some("data"),
        "application/wasm" => Some("wasm"),
        _ => None,
    }
}

fn date(value: &str) -> bool {
    let b = value.as_bytes();
    b.len() == 10
        && b.iter().enumerate().all(|(i, c)| {
            if i == 4 || i == 7 {
                *c == b'-'
            } else {
                c.is_ascii_digit()
            }
        })
}

/// A user Worker ready to store: its head (without times) and its code as JSON text.
#[derive(Debug)]
pub struct Upload {
    pub head: DispatchScriptView,
    pub code: String,
}

/// Builds the stored form of an upload from its `metadata` part and module parts
/// (`(name, content type, bytes)`).
///
/// # Errors
///
/// A message for the client when the upload is not one this runtime can run.
#[allow(clippy::too_many_lines)]
pub fn build(
    name: &str,
    metadata: &[u8],
    parts: Vec<(String, String, Vec<u8>)>,
) -> Result<Upload, String> {
    let metadata: Value =
        serde_json::from_slice(metadata).map_err(|e| format!("metadata is not JSON: {e}"))?;
    let meta = metadata.as_object().ok_or("metadata is a JSON object")?;
    if meta.contains_key("body_part") {
        return Err("service-worker syntax (body_part) is not supported: upload ES modules with main_module".into());
    }
    let main_module = meta
        .get("main_module")
        .and_then(Value::as_str)
        .ok_or("metadata needs main_module")?
        .to_owned();
    let compatibility_date = meta
        .get("compatibility_date")
        .and_then(Value::as_str)
        .filter(|d| date(d))
        .ok_or("metadata needs compatibility_date (YYYY-MM-DD)")?
        .to_owned();
    let strings = |key: &str, max: usize| -> Result<Vec<String>, String> {
        match meta.get(key) {
            None | Some(Value::Null) => Ok(Vec::new()),
            Some(Value::Array(a)) if a.len() <= max => a
                .iter()
                .map(|v| {
                    v.as_str()
                        .filter(|s| !s.is_empty() && s.len() <= 128)
                        .map(str::to_owned)
                        .ok_or_else(|| format!("{key} are texts of 1 to 128 characters"))
                })
                .collect(),
            Some(_) => Err(format!("{key} is a list of at most {max} texts")),
        }
    };
    let compatibility_flags = strings("compatibility_flags", 64)?;
    let tags = strings("tags", MAX_TAGS)?;
    let mut vars = serde_json::Map::new();
    for b in meta
        .get("bindings")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let kind = b.get("type").and_then(Value::as_str).unwrap_or_default();
        let var = b
            .get("name")
            .and_then(Value::as_str)
            .filter(|n| !n.is_empty() && n.len() <= 64)
            .ok_or("a binding needs a name of 1 to 64 characters")?;
        let value = match kind {
            "plain_text" | "secret_text" => b
                .get("text")
                .and_then(Value::as_str)
                .map(Value::from)
                .ok_or_else(|| format!("binding {var} needs text"))?,
            "json" => b
                .get("json")
                .cloned()
                .ok_or_else(|| format!("binding {var} needs json"))?,
            other => {
                return Err(format!(
                    "binding {var}: type {other} is not supported; user Workers get plain_text, secret_text and json bindings (ADR-0135 §2)"
                ));
            }
        };
        if vars.insert(var.to_owned(), value).is_some() {
            return Err(format!("binding {var} is given twice"));
        }
    }
    if vars.len() > MAX_VARS {
        return Err(format!("at most {MAX_VARS} bindings"));
    }
    if parts.len() > MAX_MODULES {
        return Err(format!("at most {MAX_MODULES} modules"));
    }
    let mut modules = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for (module, content_type, bytes) in parts {
        if !module_name(&module) {
            return Err(format!(
                "{module} is not a module name (relative, no . or .. segments, not starting with {RESERVED_PREFIX})"
            ));
        }
        if !seen.insert(module.clone()) {
            return Err(format!("module {module} is given twice"));
        }
        let kind = module_type(&content_type).ok_or_else(|| {
            format!("module {module}: content type {content_type} is not a module type (application/javascript+module, application/javascript, text/plain, application/json, application/octet-stream, application/wasm)")
        })?;
        let content = if matches!(kind, "data" | "wasm") {
            base64::engine::general_purpose::STANDARD.encode(&bytes)
        } else {
            String::from_utf8(bytes).map_err(|_| format!("module {module} is not UTF-8"))?
        };
        if kind == "json" && serde_json::from_str::<Value>(&content).is_err() {
            return Err(format!("module {module} is not JSON"));
        }
        modules.push(json!({ "name": module, "type": kind, "content": content }));
    }
    let main_type = modules
        .iter()
        .find(|m| m["name"] == main_module.as_str())
        .map(|m| m["type"].clone())
        .ok_or_else(|| format!("main_module {main_module} is not one of the parts"))?;
    if main_type != "esm" && main_type != "cjs" {
        return Err(format!(
            "main_module {main_module} is not a JavaScript module"
        ));
    }
    let code = json!({ "modules": modules, "vars": vars }).to_string();
    if code.len() > MAX_SCRIPT {
        return Err(format!(
            "a user Worker has at most {} MiB (modules and variables)",
            MAX_SCRIPT >> 20
        ));
    }
    let mut digest = ring::digest::Context::new(&ring::digest::SHA256);
    digest.update(code.as_bytes());
    digest.update(
        json!([main_module, compatibility_date, compatibility_flags])
            .to_string()
            .as_bytes(),
    );
    let etag = digest.finish().as_ref()[..16]
        .iter()
        .fold(String::new(), |mut out, b| {
            let _ = write!(out, "{b:02x}");
            out
        });
    Ok(Upload {
        head: DispatchScriptView {
            id: name.to_owned(),
            etag,
            main_module,
            compatibility_date,
            compatibility_flags,
            tags,
            size: code.len() as u64,
            parts: split(&code).len() as u64,
            created_on: String::new(),
            modified_on: String::new(),
        },
        code,
    })
}

/// `code` in parts of at most [`PART`] bytes, each ending on a character boundary (the runtime
/// reads every part as text).
#[must_use]
pub fn split(code: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut rest = code;
    while !rest.is_empty() {
        let mut end = rest.len().min(PART);
        while !rest.is_char_boundary(end) {
            end -= 1;
        }
        let (part, tail) = rest.split_at(end);
        parts.push(part);
        rest = tail;
    }
    parts
}

fn head_key(script: &str) -> String {
    format!("scripts/{script}")
}

fn code_key(script: &str, etag: &str, part: usize) -> String {
    format!("code/{script}/{etag}/{part}")
}

/// The statement that deletes every code part of `script` (all versions, or `etag`'s).
fn delete_code(script: &str, etag: Option<&str>) -> Value {
    let prefix = etag.map_or_else(
        || format!("code/{script}/"),
        |etag| format!("code/{script}/{etag}/"),
    );
    // Every key with the prefix: from it up to the prefix with its last byte ('/') raised.
    let end = format!("{}0", &prefix[..prefix.len() - 1]);
    json!({ "sql": "DELETE FROM kv WHERE key >= ?1 AND key < ?2", "params": [prefix, end] })
}

fn upsert(key: &str, value: &[u8]) -> Value {
    json!({
        "sql": "INSERT INTO kv (key, value, metadata, expiration, updated_at) VALUES (?1, ?2, NULL, NULL, ?3) ON CONFLICT (key) DO UPDATE SET value = excluded.value, metadata = NULL, expiration = NULL, updated_at = excluded.updated_at",
        "params": [key, { "blob": base64::engine::general_purpose::STANDARD.encode(value) }, now_seconds() * 1000],
    })
}

/// A head as stored (a KV value of `scripts/<name>`).
fn decode_head(value: &Value) -> Option<DispatchScriptView> {
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(value["blob"].as_str()?)
        .ok()?;
    serde_json::from_slice(&bytes).ok()
}

/// The database of the namespace's KV resource in the environment's live version.
async fn database(
    state: &AppStateRef,
    authed: &Authed,
    (tenant, id, env, ns): (Uuid, Uuid, &str, &str),
    write: bool,
) -> ApiResult<(Uuid, Uuid)> {
    let (org, manifest) = environment(state, authed, (tenant, id, env), write).await?;
    let database = namespace(state, &manifest, (id, env, &resource(ns))).await?;
    Ok((org, database))
}

async fn read_head(
    state: &AppStateRef,
    database: Uuid,
    script: &str,
) -> ApiResult<Option<DispatchScriptView>> {
    let results = crate::queues::query(
        state,
        database,
        &KV_SCHEMA,
        vec![json!({ "sql": "SELECT value FROM kv WHERE key = ?1", "params": [head_key(script)] })],
    )
    .await
    .map_err(unavailable)?;
    Ok(rows(&results, 0)
        .first()
        .and_then(|row| row.first())
        .and_then(decode_head))
}

/// The dispatch namespaces of an environment.
#[utoipa::path(get,
    path = "/api/v1/tenants/{tenant}/applications/{id}/environments/{environment}/dispatch",
    tag = "applications",
    params(("tenant" = Uuid, Path), ("id" = Uuid, Path), ("environment" = String, Path)),
    responses((status = 200, body = DispatchNamespaceList)))]
pub async fn namespaces(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id, env)): Path<(Uuid, Uuid, String)>,
) -> ApiResult<Json<DispatchNamespaceList>> {
    let (_, manifest) = environment(&state, &authed, (tenant, id, &env), false).await?;
    let namespaces = manifest
        .resources
        .iter()
        .filter(|(_, spec)| spec.kind == opngw_core::manifest::ResourceKind::Kv)
        .filter_map(|(name, _)| {
            Some(DispatchNamespaceView {
                namespace: name.strip_prefix("dispatch-")?.to_owned(),
                resource: name.clone(),
            })
        })
        .collect();
    Ok(Json(DispatchNamespaceList { namespaces }))
}

/// The user Workers of a dispatch namespace, by name.
#[utoipa::path(get,
    path = "/api/v1/tenants/{tenant}/applications/{id}/environments/{environment}/dispatch/{namespace}/scripts",
    tag = "applications",
    params(("tenant" = Uuid, Path), ("id" = Uuid, Path), ("environment" = String, Path),
        ("namespace" = String, Path), DispatchScriptQuery),
    responses((status = 200, body = DispatchScriptPage)))]
pub async fn scripts(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id, env, ns)): Path<(Uuid, Uuid, String, String)>,
    Query(query): Query<DispatchScriptQuery>,
) -> ApiResult<Json<DispatchScriptPage>> {
    let (_, database) = database(&state, &authed, (tenant, id, &env, &ns), false).await?;
    let limit = query.limit.unwrap_or(100);
    if !(1..=1000).contains(&limit) {
        return Err(ApiError::bad_request("limit is 1 to 1000"));
    }
    let after = head_key(query.cursor.as_deref().unwrap_or_default());
    let results = crate::queues::query(
        &state,
        database,
        &KV_SCHEMA,
        vec![json!({
            "sql": "SELECT key, value FROM kv WHERE key > ?1 AND key >= 'scripts/' AND key < 'scripts0' ORDER BY key LIMIT ?2",
            "params": [after, limit + 1],
        })],
    )
    .await
    .map_err(unavailable)?;
    let found = rows(&results, 0);
    let more = found.len() > limit as usize;
    let scripts: Vec<DispatchScriptView> = found
        .iter()
        .take(limit as usize)
        .filter_map(|row| row.get(1).and_then(decode_head))
        .collect();
    let cursor = more.then(|| scripts.last().map(|s| s.id.clone())).flatten();
    Ok(Json(DispatchScriptPage { scripts, cursor }))
}

/// A user Worker of a dispatch namespace.
#[utoipa::path(get,
    path = "/api/v1/tenants/{tenant}/applications/{id}/environments/{environment}/dispatch/{namespace}/scripts/{script}",
    tag = "applications",
    params(("tenant" = Uuid, Path), ("id" = Uuid, Path), ("environment" = String, Path),
        ("namespace" = String, Path), ("script" = String, Path)),
    responses((status = 200, body = DispatchScriptView)))]
pub async fn script(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id, env, ns, name)): Path<(Uuid, Uuid, String, String, String)>,
) -> ApiResult<Json<DispatchScriptView>> {
    let (_, database) = database(&state, &authed, (tenant, id, &env, &ns), false).await?;
    read_head(&state, database, &name)
        .await?
        .map(Json)
        .ok_or_else(ApiError::not_found)
}

/// Uploads a user Worker into a dispatch namespace (Cloudflare's script upload: a `metadata`
/// part with `main_module`, `compatibility_date`, `compatibility_flags`, `bindings` and `tags`,
/// and one part per module); the dispatch Worker runs the new version from its next call.
#[utoipa::path(put,
    path = "/api/v1/tenants/{tenant}/applications/{id}/environments/{environment}/dispatch/{namespace}/scripts/{script}",
    tag = "applications",
    params(("tenant" = Uuid, Path), ("id" = Uuid, Path), ("environment" = String, Path),
        ("namespace" = String, Path), ("script" = String, Path)),
    request_body(content_type = "multipart/form-data", content = String),
    responses((status = 200, body = DispatchScriptView)))]
pub async fn upload(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id, env, ns, name)): Path<(Uuid, Uuid, String, String, String)>,
    mut multipart: Multipart,
) -> ApiResult<Json<DispatchScriptView>> {
    let (org, database) = database(&state, &authed, (tenant, id, &env, &ns), true).await?;
    if !script_name(&name) {
        return Err(ApiError::bad_request(
            "a script name has 1 to 63 lowercase letters, digits, - and _",
        ));
    }
    let mut metadata = None;
    let mut parts = Vec::new();
    while let Some(field) = multipart
        .next_field()
        .await
        .map_err(|e| ApiError::bad_request(format!("multipart: {e}")))?
    {
        let part = field.name().unwrap_or_default().to_owned();
        let content_type = field.content_type().unwrap_or_default().to_owned();
        let bytes = field
            .bytes()
            .await
            .map_err(|e| ApiError::bad_request(format!("multipart: {e}")))?;
        if part == "metadata" {
            metadata = Some(bytes.to_vec());
        } else {
            parts.push((part, content_type, bytes.to_vec()));
        }
    }
    let metadata = metadata.ok_or_else(|| ApiError::bad_request("the metadata part is missing"))?;
    let Upload { mut head, code } =
        build(&name, &metadata, parts).map_err(ApiError::bad_request)?;
    let before = read_head(&state, database, &name).await?;
    let now = crate::clock::now()
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_default();
    head.created_on = before
        .as_ref()
        .map_or_else(|| now.clone(), |b| b.created_on.clone());
    head.modified_on = now;
    // The code first (each part in a request of its own: the database node takes 4 MiB per
    // request), then the head that names it, then the version before.
    for (i, part) in split(&code).iter().enumerate() {
        crate::queues::query(
            &state,
            database,
            &KV_SCHEMA,
            vec![upsert(&code_key(&name, &head.etag, i), part.as_bytes())],
        )
        .await
        .map_err(unavailable)?;
    }
    let text = serde_json::to_vec(&head).unwrap_or_default();
    let mut statements = vec![upsert(&head_key(&name), &text)];
    if let Some(b) = before.as_ref().filter(|b| b.etag != head.etag) {
        statements.push(delete_code(&name, Some(&b.etag)));
    }
    crate::queues::query(&state, database, &KV_SCHEMA, statements)
        .await
        .map_err(unavailable)?;
    let entry = audit(
        &authed,
        org,
        tenant,
        "application.dispatch.upload",
        format!("application:{id}"),
    )
    .after(json!({ "environment": env, "namespace": ns, "script": name, "etag": head.etag, "size": head.size }));
    state.store.record_audit(entry).await?;
    Ok(Json(head))
}

/// Deletes a user Worker of a dispatch namespace.
#[utoipa::path(delete,
    path = "/api/v1/tenants/{tenant}/applications/{id}/environments/{environment}/dispatch/{namespace}/scripts/{script}",
    tag = "applications",
    params(("tenant" = Uuid, Path), ("id" = Uuid, Path), ("environment" = String, Path),
        ("namespace" = String, Path), ("script" = String, Path)),
    responses((status = 204)))]
pub async fn remove(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id, env, ns, name)): Path<(Uuid, Uuid, String, String, String)>,
) -> ApiResult<StatusCode> {
    let (org, database) = database(&state, &authed, (tenant, id, &env, &ns), true).await?;
    if read_head(&state, database, &name).await?.is_none() {
        return Err(ApiError::not_found());
    }
    crate::queues::query(
        &state,
        database,
        &KV_SCHEMA,
        vec![
            json!({ "sql": "DELETE FROM kv WHERE key = ?1", "params": [head_key(&name)] }),
            delete_code(&name, None),
        ],
    )
    .await
    .map_err(unavailable)?;
    let entry = audit(
        &authed,
        org,
        tenant,
        "application.dispatch.delete",
        format!("application:{id}"),
    )
    .after(json!({ "environment": env, "namespace": ns, "script": name }));
    state.store.record_audit(entry).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Variables of a user Worker by name, for tests.
#[cfg(test)]
fn vars(code: &str) -> std::collections::BTreeMap<String, Value> {
    serde_json::from_str::<Value>(code).unwrap()["vars"]
        .as_object()
        .unwrap()
        .clone()
        .into_iter()
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Metadata, parts and the message an upload is refused with.
    type Case = (Vec<u8>, Vec<(String, String, Vec<u8>)>, &'static str);

    fn part(name: &str, kind: &str, content: &[u8]) -> (String, String, Vec<u8>) {
        (name.to_owned(), kind.to_owned(), content.to_vec())
    }

    #[test]
    fn uploads_become_a_head_and_code() {
        let metadata = json!({
            "main_module": "index.js",
            "compatibility_date": "2025-06-01",
            "compatibility_flags": ["nodejs_compat"],
            "tags": ["customer-1"],
            "bindings": [
                { "type": "plain_text", "name": "WHO", "text": "alice" },
                { "type": "secret_text", "name": "TOKEN", "text": "s3cret" },
                { "type": "json", "name": "LIMITS", "json": { "n": 1 } },
            ],
        })
        .to_string();
        let upload = build(
            "customer-1",
            metadata.as_bytes(),
            vec![
                part(
                    "index.js",
                    "application/javascript+module",
                    b"export default {}",
                ),
                part(
                    "lib/util.js",
                    "application/javascript+module; charset=utf-8",
                    b"export const x = 1",
                ),
                part("data.bin", "application/octet-stream", &[0, 159, 146, 150]),
                part("config.json", "application/json", b"{\"a\":1}"),
            ],
        )
        .unwrap();
        assert_eq!(upload.head.id, "customer-1");
        assert_eq!(upload.head.main_module, "index.js");
        assert_eq!(upload.head.compatibility_flags, ["nodejs_compat"]);
        assert_eq!(upload.head.tags, ["customer-1"]);
        assert_eq!(upload.head.etag.len(), 32);
        assert_eq!(upload.head.parts, 1);
        let code: Value = serde_json::from_str(&upload.code).unwrap();
        assert_eq!(
            code["modules"][1],
            json!({ "name": "lib/util.js", "type": "esm", "content": "export const x = 1" })
        );
        assert_eq!(code["modules"][2]["content"], "AJ+Slg==");
        assert_eq!(code["modules"][3]["type"], "json");
        let vars = vars(&upload.code);
        assert_eq!(vars["WHO"], "alice");
        assert_eq!(vars["TOKEN"], "s3cret");
        assert_eq!(vars["LIMITS"], json!({ "n": 1 }));
        // The same upload has the same etag; another one another.
        let again = build(
            "customer-1",
            metadata.as_bytes(),
            vec![
                part(
                    "index.js",
                    "application/javascript+module",
                    b"export default {}",
                ),
                part(
                    "lib/util.js",
                    "application/javascript+module; charset=utf-8",
                    b"export const x = 1",
                ),
                part("data.bin", "application/octet-stream", &[0, 159, 146, 150]),
                part("config.json", "application/json", b"{\"a\":1}"),
            ],
        )
        .unwrap();
        assert_eq!(again.head.etag, upload.head.etag);
        let other = build(
            "customer-1",
            metadata.as_bytes(),
            vec![part(
                "index.js",
                "application/javascript+module",
                b"export default { x: 1 }",
            )],
        )
        .unwrap();
        assert_ne!(other.head.etag, upload.head.etag);
    }

    #[test]
    fn uploads_this_runtime_cannot_run_are_refused() {
        let meta = |m: Value| m.to_string().into_bytes();
        let index = || {
            vec![part(
                "index.js",
                "application/javascript+module",
                b"export default {}",
            )]
        };
        let cases: Vec<Case> = vec![
            (b"no json".to_vec(), index(), "not JSON"),
            (
                meta(json!({ "compatibility_date": "2025-06-01" })),
                index(),
                "main_module",
            ),
            (
                meta(json!({ "main_module": "index.js" })),
                index(),
                "compatibility_date",
            ),
            (
                meta(
                    json!({ "body_part": "script", "main_module": "index.js", "compatibility_date": "2025-06-01" }),
                ),
                index(),
                "service-worker",
            ),
            (
                meta(json!({ "main_module": "other.js", "compatibility_date": "2025-06-01" })),
                index(),
                "not one of the parts",
            ),
            (
                meta(
                    json!({ "main_module": "index.js", "compatibility_date": "2025-06-01", "bindings": [{ "type": "kv_namespace", "name": "KV", "namespace_id": "x" }] }),
                ),
                index(),
                "kv_namespace is not supported",
            ),
            (
                meta(json!({ "main_module": "index.js", "compatibility_date": "2025-06-01" })),
                vec![part("../x.js", "application/javascript+module", b"")],
                "not a module name",
            ),
            (
                meta(json!({ "main_module": "index.js", "compatibility_date": "2025-06-01" })),
                vec![part(
                    "__opngw_main.js",
                    "application/javascript+module",
                    b"",
                )],
                "not a module name",
            ),
            (
                meta(json!({ "main_module": "index.js", "compatibility_date": "2025-06-01" })),
                vec![part("index.js", "text/x-python", b"")],
                "not a module type",
            ),
            (
                meta(json!({ "main_module": "index.js", "compatibility_date": "2025-06-01" })),
                vec![part("index.js", "text/plain", b"")],
                "not a JavaScript module",
            ),
            (
                meta(json!({ "main_module": "index.js", "compatibility_date": "2025-06-01" })),
                vec![part("index.js", "application/javascript+module", &[0xff])],
                "not UTF-8",
            ),
        ];
        for (metadata, parts, message) in cases {
            let error = build("x", &metadata, parts).unwrap_err();
            assert!(error.contains(message), "{error} does not say {message}");
        }
        assert!(!script_name("Upper"));
        assert!(!script_name(&"a".repeat(64)));
        assert!(script_name("customer_1-a"));
    }

    #[test]
    fn code_is_split_on_character_boundaries() {
        let code = format!("{}é{}", "a".repeat(PART - 1), "b".repeat(PART + 5));
        let parts = split(&code);
        assert_eq!(parts.len(), 3);
        assert_eq!(parts[0].len(), PART - 1);
        assert_eq!(parts.concat(), code);
        assert_eq!(split("").len(), 0);
        assert_eq!(
            delete_code("shop", Some("e1"))["params"],
            json!(["code/shop/e1/", "code/shop/e10"])
        );
        assert_eq!(
            delete_code("shop", None)["params"],
            json!(["code/shop/", "code/shop0"])
        );
    }
}
