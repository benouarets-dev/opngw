//! The database editor (ADR-0083): browse and query a tenant's databases from the console.
//! SQLite databases are queried through the database node's query API with the control plane's
//! own token per database; their single schema is `main`.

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
const AUDITED: usize = 1024;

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

type EditorResult<T> = Result<T, EditorError>;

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

// ---- SQLite ----

/// One request to the SQLite database's query API with the editor's token.
async fn sqlite_call(state: &AppStateRef, database: Uuid, body: Value) -> EditorResult<Value> {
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

/// The first result of a query API answer: columns, rows and its counters.
fn first_result(answer: &Value) -> (Vec<String>, Vec<Vec<Value>>, u64, f64) {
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

async fn sqlite_database(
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

/// A page of a SQLite table's rows, ordered by its primary key (or row id).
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
    let types: std::collections::HashMap<&str, Option<String>> = described
        .columns
        .iter()
        .map(|c| (c.name.as_str(), c.kind.clone()))
        .collect();
    let (rows, truncated) = limit_rows(rows);
    Ok(Json(QueryResult {
        columns: columns
            .into_iter()
            .map(|name| ResultColumn {
                kind: types.get(name.as_str()).cloned().flatten(),
                name,
            })
            .collect(),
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
            return Err(EditorError::Api(ApiError::new(
                StatusCode::FORBIDDEN,
                "read_only",
                "the statement writes; run it with write: true",
            )));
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

#[cfg(test)]
mod tests {
    use super::*;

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
