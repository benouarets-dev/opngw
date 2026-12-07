//! The database editor (ADR-0083): browse and query a tenant's databases from the console.
//! SQLite databases are queried through the database node's query API with the control plane's
//! own token per database; their single schema is `main`. PostgreSQL statements run on the
//! instance's runner (runner call `Queries`), as the application or the owner role.

use std::time::Duration;

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

use super::config::{audit, tenant_scope};
use super::{ApiError, AppStateRef, Authed};
use crate::domain::Permission;

/// Longest statement.
const MAX_STATEMENT: usize = 64 * 1024;
/// Most rows in a result.
const MAX_ROWS: usize = 1000;
/// Most bytes of values in a result (roughly their JSON size).
const MAX_VALUES: usize = 4 << 20;
/// Longest time of one request.
const TIMEOUT: Duration = Duration::from_secs(20);
/// Largest answer read from a database node.
const MAX_ANSWER: usize = 48 << 20;
/// Statement text kept in the audit log.
pub(super) const AUDITED: usize = 1024;

pub(super) fn routes() -> Router<AppStateRef> {
    Router::new()
        .route(
            "/tenants/{tenant}/databases/{id}/editor/schemas",
            get(sqlite_schemas),
        )
        .route(
            "/tenants/{tenant}/databases/{id}/editor/tables",
            get(sqlite_tables),
        )
        .route(
            "/tenants/{tenant}/databases/{id}/editor/tables/{schema}/{table}",
            get(sqlite_table),
        )
        .route(
            "/tenants/{tenant}/databases/{id}/editor/tables/{schema}/{table}/rows",
            get(sqlite_rows),
        )
        .route(
            "/tenants/{tenant}/databases/{id}/editor/query",
            post(sqlite_query),
        )
        .route(
            "/tenants/{tenant}/postgres/{instance}/editor/schemas",
            get(pg_schemas),
        )
        .route(
            "/tenants/{tenant}/postgres/{instance}/editor/tables",
            get(pg_tables),
        )
        .route(
            "/tenants/{tenant}/postgres/{instance}/editor/tables/{schema}/{table}",
            get(pg_table),
        )
        .route(
            "/tenants/{tenant}/postgres/{instance}/editor/tables/{schema}/{table}/rows",
            get(pg_rows),
        )
        .route(
            "/tenants/{tenant}/postgres/{instance}/editor/query",
            post(pg_query),
        )
}

/// The schemas of a database (system schemas left out).
#[derive(Debug, Serialize, ToSchema)]
pub struct Schemas {
    pub schemas: Vec<String>,
}

/// A table or view.
#[derive(Debug, Serialize, ToSchema)]
pub struct TableEntry {
    pub schema: String,
    pub name: String,
    /// `table`, `view`, `materialized_view`, `foreign_table` or `partitioned_table`.
    pub kind: String,
}

/// The tables and views of a schema.
#[derive(Debug, Serialize, ToSchema)]
pub struct Tables {
    pub tables: Vec<TableEntry>,
}

/// A column of a table.
#[derive(Debug, Serialize, ToSchema)]
pub struct TableColumn {
    pub name: String,
    /// Declared type (SQLite) or type name (PostgreSQL).
    #[serde(rename = "type")]
    pub kind: Option<String>,
    pub nullable: bool,
    pub default: Option<String>,
    pub primary_key: bool,
}

/// A table with its columns.
#[derive(Debug, Serialize, ToSchema)]
pub struct Table {
    pub schema: String,
    pub name: String,
    pub kind: String,
    pub columns: Vec<TableColumn>,
}

/// A column of a result.
#[derive(Debug, Serialize, ToSchema)]
pub struct ResultColumn {
    pub name: String,
    /// The type's name where known.
    #[serde(rename = "type")]
    pub kind: Option<String>,
}

/// The result of a statement. Values: `null`, booleans, numbers (integers up to 32 bits and
/// floating point), larger integers and `numeric` as strings, JSON as JSON, everything else as
/// text; SQLite blobs as `{"blob": "<base64>"}`.
#[derive(Debug, Serialize, ToSchema)]
pub struct QueryResult {
    pub columns: Vec<ResultColumn>,
    #[schema(value_type = Vec<Vec<Object>>)]
    pub rows: Vec<Vec<Value>>,
    pub row_count: usize,
    /// More rows or values than one result holds (1000 rows, 4 MiB).
    pub truncated: bool,
    /// The statement's first keyword, e.g. `SELECT`.
    pub command: String,
    /// Rows inserted, updated or deleted.
    pub changes: u64,
    pub duration_ms: f64,
}

/// A statement for the editor.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct QueryInput {
    /// One statement, at most 64 KiB.
    pub sql: String,
    /// Commit what it changes; read-only otherwise (needs `config:deploy`).
    #[serde(default)]
    pub write: bool,
    /// PostgreSQL: `app` (default) or `owner` (needs `config:deploy`); SQLite has none.
    #[serde(default)]
    pub role: Option<String>,
}

/// Which schema to list.
#[derive(Debug, Deserialize, IntoParams)]
pub struct SchemaQuery {
    pub schema: Option<String>,
}

/// A page of rows.
#[derive(Debug, Deserialize, IntoParams)]
pub struct RowsQuery {
    /// From 1.
    pub page: Option<u32>,
    /// 1–200, default 50.
    pub per_page: Option<u32>,
}

/// An error of the editor: the API's errors, and SQL errors with their details.
#[derive(Debug)]
pub enum EditorError {
    Api(ApiError),
    Sql {
        message: String,
        sqlstate: Option<String>,
        position: Option<u32>,
    },
}

impl From<ApiError> for EditorError {
    fn from(error: ApiError) -> Self {
        Self::Api(error)
    }
}

impl From<crate::store::StoreError> for EditorError {
    fn from(error: crate::store::StoreError) -> Self {
        Self::Api(error.into())
    }
}

impl IntoResponse for EditorError {
    fn into_response(self) -> Response {
        match self {
            Self::Api(error) => error.into_response(),
            Self::Sql {
                message,
                sqlstate,
                position,
            } => {
                let mut body = json!({ "error": "sql_error", "message": message });
                if let Some(sqlstate) = sqlstate {
                    body["sqlstate"] = json!(sqlstate);
                }
                if let Some(position) = position {
                    body["position"] = json!(position);
                }
                (StatusCode::BAD_REQUEST, Json(body)).into_response()
            }
        }
    }
}

pub(super) type EditorResult<T> = Result<T, EditorError>;

fn invalid(message: impl Into<String>) -> EditorError {
    EditorError::Api(ApiError::new(StatusCode::BAD_REQUEST, "invalid", message))
}

fn unavailable(message: impl Into<String>) -> EditorError {
    EditorError::Api(ApiError::new(
        StatusCode::BAD_GATEWAY,
        "unavailable",
        message,
    ))
}

/// The statement's first keyword (after comments), upper case.
fn command(sql: &str) -> String {
    let mut rest = sql.trim_start();
    loop {
        if let Some(after) = rest.strip_prefix("--") {
            rest = after.split_once('\n').map_or("", |(_, r)| r).trim_start();
        } else if let Some(after) = rest.strip_prefix("/*") {
            rest = after.split_once("*/").map_or("", |(_, r)| r).trim_start();
        } else {
            break;
        }
    }
    rest.split(|c: char| !c.is_ascii_alphabetic())
        .next()
        .unwrap_or_default()
        .to_ascii_uppercase()
}

/// Integers beyond 32 bits as strings (no precision lost in JavaScript).
fn editor_value(value: Value) -> Value {
    match value.as_i64() {
        Some(i) if i32::try_from(i).is_err() => Value::String(i.to_string()),
        _ => value,
    }
}

/// Rows up to the limits; whether some were left out.
fn limit_rows(rows: Vec<Vec<Value>>) -> (Vec<Vec<Value>>, bool) {
    let total = rows.len();
    let mut size = 0;
    let mut out = Vec::new();
    for row in rows.into_iter().take(MAX_ROWS) {
        let row: Vec<Value> = row.into_iter().map(editor_value).collect();
        size += row.iter().map(|v| v.to_string().len()).sum::<usize>();
        if size > MAX_VALUES {
            return (out, true);
        }
        out.push(row);
    }
    let truncated = out.len() < total;
    (out, truncated)
}

/// Checks the input and the permissions it needs.
fn check(authed: &Authed, scope: crate::domain::Scope, input: &QueryInput) -> EditorResult<()> {
    authed.require(Permission::ConfigRead, scope)?;
    if input.write || input.role.as_deref() == Some("owner") {
        authed.require(Permission::ConfigDeploy, scope)?;
    }
    if input.sql.trim().is_empty() {
        return Err(invalid("the statement is empty"));
    }
    if input.sql.len() > MAX_STATEMENT {
        return Err(invalid("a statement has at most 64 KiB"));
    }
    Ok(())
}

/// The answer to a statement that would write without `write: true`.
fn read_only() -> EditorError {
    EditorError::Api(ApiError::new(
        StatusCode::FORBIDDEN,
        "read_only",
        "the statement writes; run it with write: true",
    ))
}

/// The declared types of a table's columns on the columns of a page of its rows.
fn declared_types(columns: &mut [ResultColumn], table: &Table) {
    for column in columns {
        if let Some(kind) = table
            .columns
            .iter()
            .find(|c| c.name == column.name)
            .and_then(|c| c.kind.clone())
        {
            column.kind = Some(kind);
        }
    }
}

// ---- SQLite ----

/// One request to the SQLite database's query API with the editor's token.
pub(super) async fn sqlite_call(
    state: &AppStateRef,
    database: Uuid,
    body: Value,
) -> EditorResult<Value> {
    let address = state
        .hosting_config
        .as_ref()
        .and_then(|h| h.bindings.as_ref())
        .map(|b| b.database.clone())
        .ok_or_else(|| unavailable("the database node is not configured ([hosting.bindings])"))?;
    let vault = state
        .vault
        .as_ref()
        .ok_or_else(|| unavailable("the vault is not configured"))?;
    let token = crate::storage::editor_token(state.storage.as_ref(), vault, database)
        .await
        .map_err(|e| EditorError::Api(ApiError::internal(&e)))?;
    let request = hyper::Request::post(format!("http://{address}/v1/databases/{database}/query"))
        .header(hyper::header::AUTHORIZATION, format!("Bearer {token}"))
        .header(hyper::header::CONTENT_TYPE, "application/json")
        .body(Full::new(Bytes::from(body.to_string())))
        .map_err(|e| invalid(e.to_string()))?;
    let client = hyper_util::client::legacy::Client::builder(hyper_util::rt::TokioExecutor::new())
        .build_http::<Full<Bytes>>();
    let response = tokio::time::timeout(TIMEOUT, client.request(request))
        .await
        .map_err(|_| {
            EditorError::Api(ApiError::new(
                StatusCode::GATEWAY_TIMEOUT,
                "timeout",
                "the database did not answer in time",
            ))
        })?
        .map_err(|e| unavailable(format!("the database node is not reachable: {e}")))?;
    let status = response.status();
    let bytes = http_body_util::Limited::new(response.into_body(), MAX_ANSWER)
        .collect()
        .await
        .map_err(|_| unavailable("the answer is too large"))?
        .to_bytes();
    let answer: Value = serde_json::from_slice(&bytes)
        .map_err(|_| unavailable("the database node answered no JSON"))?;
    if status.is_success() {
        return Ok(answer);
    }
    let code = answer["error"]["code"].as_str().unwrap_or_default();
    let message = answer["error"]["message"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    Err(match code {
        "sql" | "denied" => EditorError::Sql {
            message,
            sqlstate: None,
            position: None,
        },
        "invalid" | "too_large" => invalid(message),
        "timeout" => EditorError::Api(ApiError::new(
            StatusCode::GATEWAY_TIMEOUT,
            "timeout",
            message,
        )),
        // The node does not know the database or the editor's token yet.
        _ => unavailable(format!("the database node refused ({status}): {message}")),
    })
}

/// A batch on a tenant's analytics database (ADR-0140): the answer, or the HTTP status and the
/// message for the SQL API (`422` for the database's SQL errors).
pub(crate) async fn analytics_call(
    state: &AppStateRef,
    database: Uuid,
    body: Value,
) -> Result<Value, (u16, String)> {
    sqlite_call(state, database, body)
        .await
        .map_err(|e| match e {
            EditorError::Sql { message, .. } => (422, message),
            EditorError::Api(api) => (api.status.as_u16(), api.message),
        })
}

/// The first result of a query API answer: columns, rows and its counters.
pub(super) fn first_result(answer: &Value) -> (Vec<String>, Vec<Vec<Value>>, u64, f64) {
    let result = &answer["results"][0];
    let columns = result["columns"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|v| v.as_str().unwrap_or_default().to_owned())
        .collect();
    let rows = result["rows"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|r| r.as_array().cloned().unwrap_or_default())
        .collect();
    (
        columns,
        rows,
        result["meta"]["changes"].as_u64().unwrap_or(0),
        result["meta"]["duration_ms"].as_f64().unwrap_or(0.0),
    )
}

async fn sqlite_rows_of(
    state: &AppStateRef,
    database: Uuid,
    sql: &str,
    params: Vec<Value>,
) -> EditorResult<Vec<Vec<Value>>> {
    let answer = sqlite_call(state, database, json!({ "sql": sql, "params": params })).await?;
    Ok(first_result(&answer).1)
}

/// `"name"` with quotes doubled.
fn quoted(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

/// Whether a compiled SQLite statement opens a write transaction (`EXPLAIN`: a `Transaction`
/// opcode with a non-zero second operand), which is what `sqlite3_stmt_readonly` checks.
fn sqlite_writes(explained: &[String], rows: &[Vec<Value>]) -> bool {
    let opcode = explained.iter().position(|c| c == "opcode");
    let p2 = explained.iter().position(|c| c == "p2");
    let (Some(opcode), Some(p2)) = (opcode, p2) else {
        return true;
    };
    rows.iter().any(|row| {
        row.get(opcode).and_then(Value::as_str) == Some("Transaction")
            && row.get(p2).and_then(Value::as_i64).unwrap_or(1) != 0
    })
}

pub(super) async fn sqlite_database(
    state: &AppStateRef,
    authed: &Authed,
    tenant: Uuid,
    id: Uuid,
) -> EditorResult<(Uuid, crate::domain::Scope)> {
    let (org, scope) = tenant_scope(state, authed, tenant).await?;
    authed.require(Permission::ConfigRead, scope)?;
    state
        .databases
        .database(tenant, id)
        .await?
        .ok_or_else(ApiError::not_found)?;
    Ok((org, scope))
}

/// The schemas of a SQLite database: `main`.
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/databases/{id}/editor/schemas",
    tag = "databases", params(("tenant" = Uuid, Path), ("id" = Uuid, Path)),
    responses((status = 200, body = Schemas)))]
pub async fn sqlite_schemas(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id)): Path<(Uuid, Uuid)>,
) -> EditorResult<Json<Schemas>> {
    sqlite_database(&state, &authed, tenant, id).await?;
    Ok(Json(Schemas {
        schemas: vec!["main".to_owned()],
    }))
}

/// Tables and views of a SQLite database.
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/databases/{id}/editor/tables",
    tag = "databases", params(("tenant" = Uuid, Path), ("id" = Uuid, Path), SchemaQuery),
    responses((status = 200, body = Tables)))]
pub async fn sqlite_tables(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id)): Path<(Uuid, Uuid)>,
    Query(query): Query<SchemaQuery>,
) -> EditorResult<Json<Tables>> {
    sqlite_database(&state, &authed, tenant, id).await?;
    if query.schema.as_deref().is_some_and(|s| s != "main") {
        return Ok(Json(Tables { tables: Vec::new() }));
    }
    let rows = sqlite_rows_of(
        &state,
        id,
        "SELECT name, type FROM sqlite_schema WHERE type IN ('table', 'view') \
         AND name NOT LIKE 'sqlite\\_%' ESCAPE '\\' ORDER BY name",
        Vec::new(),
    )
    .await?;
    Ok(Json(Tables {
        tables: rows
            .into_iter()
            .map(|row| TableEntry {
                schema: "main".to_owned(),
                name: row
                    .first()
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned(),
                kind: row
                    .get(1)
                    .and_then(Value::as_str)
                    .unwrap_or("table")
                    .to_owned(),
            })
            .collect(),
    }))
}

/// A SQLite table's kind and columns; `None` when it does not exist.
async fn sqlite_describe(
    state: &AppStateRef,
    id: Uuid,
    schema: &str,
    table: &str,
) -> EditorResult<Option<Table>> {
    if schema != "main" {
        return Ok(None);
    }
    let kind = sqlite_rows_of(
        state,
        id,
        "SELECT type FROM sqlite_schema WHERE type IN ('table', 'view') AND name = ?",
        vec![json!(table)],
    )
    .await?;
    let Some(kind) = kind.first().and_then(|r| r.first()).and_then(Value::as_str) else {
        return Ok(None);
    };
    let kind = kind.to_owned();
    let columns = sqlite_rows_of(
        state,
        id,
        &format!("PRAGMA table_xinfo({})", quoted(table)),
        Vec::new(),
    )
    .await?;
    // cid, name, type, notnull, dflt_value, pk, hidden
    Ok(Some(Table {
        schema: "main".to_owned(),
        name: table.to_owned(),
        kind,
        columns: columns
            .into_iter()
            .filter(|c| c.get(6).and_then(Value::as_i64).unwrap_or(0) == 0)
            .map(|c| TableColumn {
                name: c
                    .get(1)
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned(),
                kind: c
                    .get(2)
                    .and_then(Value::as_str)
                    .filter(|t| !t.is_empty())
                    .map(str::to_owned),
                nullable: c.get(3).and_then(Value::as_i64).unwrap_or(0) == 0,
                default: c.get(4).and_then(|v| match v {
                    Value::Null => None,
                    Value::String(s) => Some(s.clone()),
                    other => Some(other.to_string()),
                }),
                primary_key: c.get(5).and_then(Value::as_i64).unwrap_or(0) > 0,
            })
            .collect(),
    }))
}

/// A SQLite table with its columns.
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/databases/{id}/editor/tables/{schema}/{table}",
    tag = "databases",
    params(("tenant" = Uuid, Path), ("id" = Uuid, Path), ("schema" = String, Path), ("table" = String, Path)),
    responses((status = 200, body = Table)))]
pub async fn sqlite_table(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id, schema, table)): Path<(Uuid, Uuid, String, String)>,
) -> EditorResult<Json<Table>> {
    sqlite_database(&state, &authed, tenant, id).await?;
    sqlite_describe(&state, id, &schema, &table)
        .await?
        .map(Json)
        .ok_or_else(|| ApiError::not_found().into())
}

/// A page of a SQLite table's rows, ordered by its primary key (or row id), with the columns'
/// declared types.
#[utoipa::path(get,
    path = "/api/v1/tenants/{tenant}/databases/{id}/editor/tables/{schema}/{table}/rows",
    tag = "databases",
    params(("tenant" = Uuid, Path), ("id" = Uuid, Path), ("schema" = String, Path), ("table" = String, Path), RowsQuery),
    responses((status = 200, body = QueryResult)))]
pub async fn sqlite_rows(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id, schema, table)): Path<(Uuid, Uuid, String, String)>,
    Query(query): Query<RowsQuery>,
) -> EditorResult<Json<QueryResult>> {
    sqlite_database(&state, &authed, tenant, id).await?;
    let per_page = query.per_page.unwrap_or(50);
    if !(1..=200).contains(&per_page) {
        return Err(invalid("per_page is 1 to 200"));
    }
    let page = query.page.unwrap_or(1).max(1);
    let described = sqlite_describe(&state, id, &schema, &table)
        .await?
        .ok_or_else(ApiError::not_found)?;
    let keys: Vec<String> = described
        .columns
        .iter()
        .filter(|c| c.primary_key)
        .map(|c| quoted(&c.name))
        .collect();
    let order = if !keys.is_empty() {
        format!(" ORDER BY {}", keys.join(", "))
    } else if described.kind == "table" {
        " ORDER BY rowid".to_owned()
    } else {
        String::new()
    };
    let sql = format!(
        "SELECT * FROM {}{order} LIMIT ? OFFSET ?",
        quoted(&described.name)
    );
    let offset = u64::from(page - 1) * u64::from(per_page);
    let answer = sqlite_call(
        &state,
        id,
        json!({ "sql": sql, "params": [per_page, offset] }),
    )
    .await?;
    let (columns, rows, _, duration_ms) = first_result(&answer);
    let mut columns: Vec<ResultColumn> = columns
        .into_iter()
        .map(|name| ResultColumn { name, kind: None })
        .collect();
    declared_types(&mut columns, &described);
    let (rows, truncated) = limit_rows(rows);
    Ok(Json(QueryResult {
        columns,
        row_count: rows.len(),
        rows,
        truncated,
        command: "SELECT".to_owned(),
        changes: 0,
        duration_ms,
    }))
}

/// Runs one statement on a SQLite database: read-only unless `write` (refused with
/// `403 read_only` when it would write).
#[utoipa::path(post, path = "/api/v1/tenants/{tenant}/databases/{id}/editor/query",
    tag = "databases", request_body = QueryInput,
    params(("tenant" = Uuid, Path), ("id" = Uuid, Path)),
    responses((status = 200, body = QueryResult),
        (status = 400, description = "invalid or sql_error"),
        (status = 403, description = "read_only")))]
pub async fn sqlite_query(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id)): Path<(Uuid, Uuid)>,
    Json(input): Json<QueryInput>,
) -> EditorResult<Json<QueryResult>> {
    let (org, scope) = sqlite_database(&state, &authed, tenant, id).await?;
    check(&authed, scope, &input)?;
    if input.role.is_some() {
        return Err(invalid("SQLite databases have no roles"));
    }
    let outcome = sqlite_statement(&state, id, &input).await;
    let entry = audit(
        &authed,
        org,
        tenant,
        "database.query",
        format!("database:{id}"),
    )
    .after(json!({
        "statement": input.sql.chars().take(AUDITED).collect::<String>(),
        "write": input.write,
        "role": Value::Null,
        "ok": outcome.is_ok(),
    }));
    state.store.record_audit(entry).await?;
    outcome.map(Json)
}

async fn sqlite_statement(
    state: &AppStateRef,
    id: Uuid,
    input: &QueryInput,
) -> EditorResult<QueryResult> {
    let command = command(&input.sql);
    if !input.write && command != "EXPLAIN" {
        let explained = sqlite_call(
            state,
            id,
            json!({ "sql": format!("EXPLAIN {}", input.sql), "params": [] }),
        )
        .await?;
        let (columns, rows, _, _) = first_result(&explained);
        if sqlite_writes(&columns, &rows) {
            return Err(read_only());
        }
    }
    let answer = sqlite_call(state, id, json!({ "sql": input.sql, "params": [] })).await?;
    let (columns, rows, changes, duration_ms) = first_result(&answer);
    let (rows, truncated) = limit_rows(rows);
    Ok(QueryResult {
        columns: columns
            .into_iter()
            .map(|name| ResultColumn { name, kind: None })
            .collect(),
        row_count: rows.len(),
        rows,
        truncated,
        command,
        changes,
        duration_ms,
    })
}

// ---- PostgreSQL ----

/// Time a PostgreSQL statement may run (`statement_timeout`).
const STATEMENT_TIMEOUT_MS: u32 = 10_000;

/// A PostgreSQL instance of the tenant with the runner that runs it.
pub(super) struct PgTarget {
    pub(super) org: Uuid,
    pub(super) scope: crate::domain::Scope,
    pub(super) instance: crate::postgres::Instance,
    node: Uuid,
}

pub(super) async fn pg_target(
    state: &AppStateRef,
    authed: &Authed,
    tenant: Uuid,
    id: &str,
) -> EditorResult<PgTarget> {
    let (org, scope) = tenant_scope(state, authed, tenant).await?;
    authed.require(Permission::ConfigRead, scope)?;
    let instance = crate::postgres::tenant_instances(state, tenant)
        .await?
        .into_iter()
        .find(|i| i.workload_id == id)
        .ok_or_else(ApiError::not_found)?;
    let containers = match instance.application() {
        Some((application, ..)) => state.runners.application_containers(application).await?,
        None => state.runners.standalone_containers(tenant).await?,
    };
    let node = containers
        .into_iter()
        .find(|c| {
            c.workload_id == instance.workload_id
                && c.replica == 0
                && matches!(c.state.as_str(), "running" | "healthy")
        })
        .map(|c| c.node_id)
        .ok_or_else(|| {
            EditorError::Api(ApiError::new(
                StatusCode::CONFLICT,
                "not_running",
                "the database is not running",
            ))
        })?;
    Ok(PgTarget {
        org,
        scope,
        instance,
        node,
    })
}

/// The name of a PostgreSQL type of the catalog's built-in types.
fn pg_type(oid: u32) -> Option<&'static str> {
    Some(match oid {
        16 => "bool",
        17 => "bytea",
        18 => "char",
        19 => "name",
        20 => "int8",
        21 => "int2",
        23 => "int4",
        25 => "text",
        26 => "oid",
        114 => "json",
        142 => "xml",
        650 => "cidr",
        700 => "float4",
        701 => "float8",
        829 => "macaddr",
        869 => "inet",
        1000 => "_bool",
        1005 => "_int2",
        1007 => "_int4",
        1009 => "_text",
        1015 => "_varchar",
        1016 => "_int8",
        1042 => "bpchar",
        1043 => "varchar",
        1082 => "date",
        1083 => "time",
        1114 => "timestamp",
        1184 => "timestamptz",
        1186 => "interval",
        1266 => "timetz",
        1700 => "numeric",
        2950 => "uuid",
        3802 => "jsonb",
        _ => return None,
    })
}

/// A value in PostgreSQL's text format as the editor shows it.
fn pg_value(oid: u32, value: &opngw_proto::runner::QueryValue) -> Value {
    if value.null {
        return Value::Null;
    }
    let text = &value.text;
    match oid {
        16 => Value::Bool(text == "t"),
        21 | 23 => text
            .parse::<i32>()
            .map_or_else(|_| Value::String(text.clone()), Value::from),
        700 | 701 => text
            .parse::<f64>()
            .ok()
            .filter(|f| f.is_finite())
            .map_or_else(|| Value::String(text.clone()), Value::from),
        114 | 3802 => serde_json::from_str(text).unwrap_or_else(|_| Value::String(text.clone())),
        _ => Value::String(text.clone()),
    }
}

/// `'text'` as an SQL literal.
fn literal(text: &str) -> String {
    format!("'{}'", text.replace('\'', "''"))
}

/// Runs one statement on the instance as `role` (`app` or `owner`).
pub(super) async fn pg_run(
    state: &AppStateRef,
    target: &PgTarget,
    sql: &str,
    write: bool,
    owner: bool,
) -> EditorResult<QueryResult> {
    let (owner_user, user) = target.instance.roles();
    let query = opngw_proto::runner::Query {
        workload: target.instance.workload_id.clone(),
        user: if owner { owner_user } else { user },
        database: target.instance.database.clone(),
        sql: sql.to_owned(),
        write,
        max_rows: u32::try_from(MAX_ROWS).unwrap_or(1000),
        timeout_ms: STATEMENT_TIMEOUT_MS,
        ..Default::default()
    };
    let answer = state
        .runner_hub
        .query(target.node, query, TIMEOUT)
        .await
        .map_err(unavailable)?;
    if !answer.error.is_empty() {
        return Err(if answer.error.contains("not running") {
            EditorError::Api(ApiError::new(
                StatusCode::CONFLICT,
                "not_running",
                answer.error,
            ))
        } else if answer.error.contains("in time") {
            EditorError::Api(ApiError::new(
                StatusCode::GATEWAY_TIMEOUT,
                "timeout",
                answer.error,
            ))
        } else {
            unavailable(answer.error)
        });
    }
    if !answer.sqlstate.is_empty() {
        return Err(EditorError::Sql {
            message: answer.message,
            sqlstate: Some(answer.sqlstate),
            position: (answer.position > 0).then_some(answer.position),
        });
    }
    let oids: Vec<u32> = answer.columns.iter().map(|c| c.type_oid).collect();
    let rows: Vec<Vec<Value>> = answer
        .rows
        .iter()
        .map(|row| {
            row.values
                .iter()
                .zip(&oids)
                .map(|(value, oid)| pg_value(*oid, value))
                .collect()
        })
        .collect();
    let (rows, cut) = limit_rows(rows);
    let mut words = answer.command.split_whitespace();
    let command = words.next().unwrap_or_default().to_owned();
    let changes = if matches!(
        command.as_str(),
        "INSERT" | "UPDATE" | "DELETE" | "MERGE" | "COPY"
    ) {
        words.last().and_then(|n| n.parse().ok()).unwrap_or(0)
    } else {
        0
    };
    Ok(QueryResult {
        columns: answer
            .columns
            .iter()
            .map(|c| ResultColumn {
                name: c.name.clone(),
                kind: Some(
                    pg_type(c.type_oid)
                        .map_or_else(|| format!("oid:{}", c.type_oid), str::to_owned),
                ),
            })
            .collect(),
        row_count: rows.len(),
        rows,
        truncated: answer.truncated || cut,
        command,
        changes,
        duration_ms: answer.duration_ms,
    })
}

pub(super) fn texts(result: &QueryResult) -> Vec<Vec<Option<String>>> {
    result
        .rows
        .iter()
        .map(|row| {
            row.iter()
                .map(|v| match v {
                    Value::Null => None,
                    Value::String(s) => Some(s.clone()),
                    other => Some(other.to_string()),
                })
                .collect()
        })
        .collect()
}

/// The order of a page of a PostgreSQL table's rows: its primary key, else the physical
/// position (`ctid`) of a table or materialized view, so pages neither overlap nor skip rows
/// while the table does not change (SQLite's `rowid` order).
fn pg_order(table: &Table) -> String {
    let keys: Vec<String> = table
        .columns
        .iter()
        .filter(|c| c.primary_key)
        .map(|c| quoted(&c.name))
        .collect();
    if !keys.is_empty() {
        format!(" ORDER BY {}", keys.join(", "))
    } else if matches!(table.kind.as_str(), "table" | "materialized_view") {
        " ORDER BY ctid".to_owned()
    } else {
        String::new()
    }
}

/// A statement refused by `BEGIN READ ONLY` (SQLSTATE 25006) is `403 read_only`, as on SQLite.
fn pg_read_only(error: EditorError) -> EditorError {
    match error {
        EditorError::Sql { sqlstate, .. } if sqlstate.as_deref() == Some("25006") => read_only(),
        other => other,
    }
}

fn relkind(kind: &str) -> &'static str {
    match kind {
        "v" => "view",
        "m" => "materialized_view",
        "f" => "foreign_table",
        "p" => "partitioned_table",
        _ => "table",
    }
}

/// The schemas of a PostgreSQL instance (system schemas left out).
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/postgres/{instance}/editor/schemas",
    tag = "databases", params(("tenant" = Uuid, Path), ("instance" = String, Path)),
    responses((status = 200, body = Schemas)))]
pub async fn pg_schemas(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id)): Path<(Uuid, String)>,
) -> EditorResult<Json<Schemas>> {
    let target = pg_target(&state, &authed, tenant, &id).await?;
    let result = pg_run(
        &state,
        &target,
        "SELECT nspname FROM pg_namespace WHERE nspname NOT IN \
         ('pg_catalog', 'information_schema', 'pg_toast') AND nspname NOT LIKE 'pg\\_%' \
         ORDER BY nspname",
        false,
        false,
    )
    .await?;
    Ok(Json(Schemas {
        schemas: texts(&result)
            .into_iter()
            .filter_map(|r| r.into_iter().next().flatten())
            .collect(),
    }))
}

/// Tables, views and materialized, foreign and partitioned tables of a PostgreSQL schema
/// (`public` without `schema`).
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/postgres/{instance}/editor/tables",
    tag = "databases", params(("tenant" = Uuid, Path), ("instance" = String, Path), SchemaQuery),
    responses((status = 200, body = Tables)))]
pub async fn pg_tables(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id)): Path<(Uuid, String)>,
    Query(query): Query<SchemaQuery>,
) -> EditorResult<Json<Tables>> {
    let target = pg_target(&state, &authed, tenant, &id).await?;
    let schema = query.schema.unwrap_or_else(|| "public".to_owned());
    let result = pg_run(
        &state,
        &target,
        &format!(
            "SELECT n.nspname, c.relname, c.relkind::text FROM pg_class c \
             JOIN pg_namespace n ON n.oid = c.relnamespace \
             WHERE n.nspname = {} AND c.relkind IN ('r', 'v', 'm', 'f', 'p') ORDER BY c.relname",
            literal(&schema)
        ),
        false,
        false,
    )
    .await?;
    Ok(Json(Tables {
        tables: texts(&result)
            .into_iter()
            .map(|r| TableEntry {
                schema: r.first().cloned().flatten().unwrap_or_default(),
                name: r.get(1).cloned().flatten().unwrap_or_default(),
                kind: relkind(&r.get(2).cloned().flatten().unwrap_or_default()).to_owned(),
            })
            .collect(),
    }))
}

async fn pg_describe(
    state: &AppStateRef,
    target: &PgTarget,
    schema: &str,
    table: &str,
) -> EditorResult<Option<Table>> {
    let result = pg_run(
        state,
        target,
        &format!(
            "SELECT c.relkind::text, a.attname, format_type(a.atttypid, a.atttypmod), \
             NOT a.attnotnull, pg_get_expr(d.adbin, d.adrelid), \
             COALESCE(a.attnum = ANY (i.indkey), false) \
             FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace \
             LEFT JOIN pg_attribute a ON a.attrelid = c.oid AND a.attnum > 0 \
             AND NOT a.attisdropped \
             LEFT JOIN pg_attrdef d ON d.adrelid = c.oid AND d.adnum = a.attnum \
             LEFT JOIN pg_index i ON i.indrelid = c.oid AND i.indisprimary \
             WHERE n.nspname = {} AND c.relname = {} \
             AND c.relkind IN ('r', 'v', 'm', 'f', 'p') ORDER BY a.attnum",
            literal(schema),
            literal(table)
        ),
        false,
        false,
    )
    .await?;
    let rows = texts(&result);
    let Some(first) = rows.first() else {
        return Ok(None);
    };
    let kind = relkind(&first.first().cloned().flatten().unwrap_or_default()).to_owned();
    Ok(Some(Table {
        schema: schema.to_owned(),
        name: table.to_owned(),
        kind,
        columns: rows
            .iter()
            .filter(|r| r.get(1).is_some_and(Option::is_some))
            .map(|r| TableColumn {
                name: r.get(1).cloned().flatten().unwrap_or_default(),
                kind: r.get(2).cloned().flatten(),
                nullable: r.get(3).cloned().flatten().as_deref() == Some("true"),
                default: r.get(4).cloned().flatten(),
                primary_key: r.get(5).cloned().flatten().as_deref() == Some("true"),
            })
            .collect(),
    }))
}

/// A PostgreSQL table with its columns.
#[utoipa::path(get,
    path = "/api/v1/tenants/{tenant}/postgres/{instance}/editor/tables/{schema}/{table}",
    tag = "databases",
    params(("tenant" = Uuid, Path), ("instance" = String, Path), ("schema" = String, Path), ("table" = String, Path)),
    responses((status = 200, body = Table)))]
pub async fn pg_table(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id, schema, table)): Path<(Uuid, String, String, String)>,
) -> EditorResult<Json<Table>> {
    let target = pg_target(&state, &authed, tenant, &id).await?;
    pg_describe(&state, &target, &schema, &table)
        .await?
        .map(Json)
        .ok_or_else(|| ApiError::not_found().into())
}

/// A page of a PostgreSQL table's rows, ordered by its primary key (or physical position), with
/// the columns' declared types.
#[utoipa::path(get,
    path = "/api/v1/tenants/{tenant}/postgres/{instance}/editor/tables/{schema}/{table}/rows",
    tag = "databases",
    params(("tenant" = Uuid, Path), ("instance" = String, Path), ("schema" = String, Path), ("table" = String, Path), RowsQuery),
    responses((status = 200, body = QueryResult)))]
pub async fn pg_rows(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id, schema, table)): Path<(Uuid, String, String, String)>,
    Query(query): Query<RowsQuery>,
) -> EditorResult<Json<QueryResult>> {
    let target = pg_target(&state, &authed, tenant, &id).await?;
    let per_page = query.per_page.unwrap_or(50);
    if !(1..=200).contains(&per_page) {
        return Err(invalid("per_page is 1 to 200"));
    }
    let page = query.page.unwrap_or(1).max(1);
    let described = pg_describe(&state, &target, &schema, &table)
        .await?
        .ok_or_else(ApiError::not_found)?;
    let order = pg_order(&described);
    let offset = u64::from(page - 1) * u64::from(per_page);
    let mut result = pg_run(
        &state,
        &target,
        &format!(
            "SELECT * FROM {}.{}{order} LIMIT {per_page} OFFSET {offset}",
            quoted(&schema),
            quoted(&table)
        ),
        false,
        false,
    )
    .await?;
    declared_types(&mut result.columns, &described);
    Ok(Json(result))
}

/// Runs one statement on a PostgreSQL instance: in `BEGIN READ ONLY` and rolled back unless
/// `write` (refused with `403 read_only` when it would write, as on SQLite); as the application
/// role unless `role: owner` (never the superuser).
#[utoipa::path(post, path = "/api/v1/tenants/{tenant}/postgres/{instance}/editor/query",
    tag = "databases", request_body = QueryInput,
    params(("tenant" = Uuid, Path), ("instance" = String, Path)),
    responses((status = 200, body = QueryResult),
        (status = 400, description = "invalid or sql_error (with sqlstate and position)"),
        (status = 403, description = "read_only"),
        (status = 409, description = "not_running")))]
pub async fn pg_query(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id)): Path<(Uuid, String)>,
    Json(input): Json<QueryInput>,
) -> EditorResult<Json<QueryResult>> {
    let target = pg_target(&state, &authed, tenant, &id).await?;
    check(&authed, target.scope, &input)?;
    let owner = match input.role.as_deref() {
        None | Some("app") => false,
        Some("owner") => true,
        Some(_) => return Err(invalid("role is app or owner")),
    };
    let outcome = pg_run(&state, &target, &input.sql, input.write, owner)
        .await
        .map_err(pg_read_only);
    let entry = audit(
        &authed,
        target.org,
        tenant,
        "postgres.query",
        format!("postgres:{id}"),
    )
    .after(json!({
        "statement": input.sql.chars().take(AUDITED).collect::<String>(),
        "write": input.write,
        "role": if owner { "owner" } else { "app" },
        "ok": outcome.is_ok(),
    }));
    state.store.record_audit(entry).await?;
    outcome.map(Json)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn postgres_values_keep_their_precision() {
        let value = |null: bool, text: &str| opngw_proto::runner::QueryValue {
            null,
            text: text.to_owned(),
        };
        assert_eq!(pg_value(16, &value(false, "t")), json!(true));
        assert_eq!(pg_value(23, &value(false, "42")), json!(42));
        assert_eq!(
            pg_value(20, &value(false, "9007199254740993")),
            json!("9007199254740993")
        );
        assert_eq!(pg_value(1700, &value(false, "1.10")), json!("1.10"));
        assert_eq!(pg_value(701, &value(false, "NaN")), json!("NaN"));
        assert_eq!(pg_value(701, &value(false, "1.5")), json!(1.5));
        assert_eq!(
            pg_value(3802, &value(false, r#"{"a": [1]}"#)),
            json!({ "a": [1] })
        );
        assert_eq!(pg_value(17, &value(false, r"\x00ff")), json!(r"\x00ff"));
        assert_eq!(pg_value(25, &value(true, "")), Value::Null);
        assert_eq!(pg_type(1184), Some("timestamptz"));
        assert_eq!(pg_type(99_999), None);
        assert_eq!(literal("it's"), "'it''s'");
        assert_eq!(relkind("m"), "materialized_view");
    }

    #[test]
    fn commands_and_values() {
        assert_eq!(command("  -- note\n/* x */ select 1"), "SELECT");
        assert_eq!(command("insert into t values (1)"), "INSERT");
        assert_eq!(editor_value(json!(2_147_483_647)), json!(2_147_483_647));
        assert_eq!(editor_value(json!(2_147_483_648_i64)), json!("2147483648"));
        assert_eq!(editor_value(json!(1.5)), json!(1.5));
        let (rows, truncated) = limit_rows(vec![vec![json!(1)]; MAX_ROWS + 1]);
        assert_eq!((rows.len(), truncated), (MAX_ROWS, true));
        assert_eq!(quoted("a\"b"), "\"a\"\"b\"");
    }

    fn table(kind: &str, columns: &[(&str, &str, bool)]) -> Table {
        Table {
            schema: "public".to_owned(),
            name: "items".to_owned(),
            kind: kind.to_owned(),
            columns: columns
                .iter()
                .map(|(name, kind, key)| TableColumn {
                    name: (*name).to_owned(),
                    kind: Some((*kind).to_owned()),
                    nullable: true,
                    default: None,
                    primary_key: *key,
                })
                .collect(),
        }
    }

    #[test]
    fn postgres_pages_have_a_stable_order() {
        let keyed = table("table", &[("a", "int4", true), ("b", "text", true)]);
        assert_eq!(pg_order(&keyed), r#" ORDER BY "a", "b""#);
        let plain = table("table", &[("a", "int4", false)]);
        assert_eq!(pg_order(&plain), " ORDER BY ctid");
        let view = table("materialized_view", &[("a", "int4", false)]);
        assert_eq!(pg_order(&view), " ORDER BY ctid");
        assert_eq!(pg_order(&table("view", &[("a", "int4", false)])), "");
    }

    #[test]
    fn postgres_read_only_refusals_match_sqlite() {
        let refused = pg_read_only(EditorError::Sql {
            message: "cannot execute INSERT in a read-only transaction".to_owned(),
            sqlstate: Some("25006".to_owned()),
            position: None,
        });
        let EditorError::Api(error) = refused else {
            panic!("not an API error");
        };
        assert_eq!(error.into_response().status(), StatusCode::FORBIDDEN);
        let other = pg_read_only(EditorError::Sql {
            message: "relation does not exist".to_owned(),
            sqlstate: Some("42P01".to_owned()),
            position: Some(15),
        });
        assert!(matches!(
            other,
            EditorError::Sql {
                position: Some(15),
                ..
            }
        ));
    }

    #[test]
    fn page_columns_carry_declared_types() {
        let described = table(
            "table",
            &[
                ("id", "bigint", true),
                ("tags", "character varying(20)[]", false),
            ],
        );
        let mut columns = vec![
            ResultColumn {
                name: "id".to_owned(),
                kind: Some("int8".to_owned()),
            },
            ResultColumn {
                name: "tags".to_owned(),
                kind: Some("oid:1015".to_owned()),
            },
            ResultColumn {
                name: "extra".to_owned(),
                kind: Some("text".to_owned()),
            },
        ];
        declared_types(&mut columns, &described);
        let kinds: Vec<_> = columns.iter().map(|c| c.kind.as_deref()).collect();
        assert_eq!(
            kinds,
            [
                Some("bigint"),
                Some("character varying(20)[]"),
                Some("text")
            ]
        );
    }

    #[test]
    fn writes_are_found_in_the_program() {
        let columns: Vec<String> = ["addr", "opcode", "p1", "p2", "p3", "p4", "p5", "comment"]
            .into_iter()
            .map(str::to_owned)
            .collect();
        let read = vec![
            vec![json!(0), json!("Init"), json!(0), json!(8)],
            vec![json!(1), json!("Transaction"), json!(0), json!(0)],
        ];
        assert!(!sqlite_writes(&columns, &read));
        let write = vec![vec![json!(1), json!("Transaction"), json!(0), json!(1)]];
        assert!(sqlite_writes(&columns, &write));
        assert!(sqlite_writes(&[], &[]));
    }
}
