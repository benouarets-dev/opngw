//! The table, relation and policy editor on top of the database editor (ADR-0126 addendum
//! 2026-12-06, ADR-0083): the structure of a SQLite database or a PostgreSQL instance (tables,
//! columns, indexes, foreign keys, row level security, policies) and generated statements that
//! create, change and drop indexes, foreign keys, row level security and policies.
//!
//! Every change answers with its statements; `dry_run` only returns them (the console shows
//! them before it applies them, `config:read` is enough). Applying needs `config:deploy` (as the
//! editor's `write`), runs as one transaction (PostgreSQL: as the owner role) and is audited
//! (`database.schema`, `postgres.schema`).

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::routing::{delete, get, patch, post, put};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

use super::config::audit;
use super::editor::{
    AUDITED, EditorError, EditorResult, PgTarget, pg_run, pg_target, sqlite_call, sqlite_database,
    texts,
};
use super::{ApiError, AppStateRef, Authed};
use crate::domain::Permission;
use crate::schema::{
    self, DatabaseSchema, Engine, ForeignKeyChange, ForeignKeyInput, IndexChange, IndexInput,
    PolicyChange, PolicyInput, RowSecurityInput, SchemaRoles,
};

pub(super) fn routes() -> Router<AppStateRef> {
    Router::new()
        .route(
            "/tenants/{tenant}/databases/{id}/editor/schema",
            get(sqlite_schema),
        )
        .route(
            "/tenants/{tenant}/databases/{id}/editor/indexes",
            post(sqlite_create_index),
        )
        .route(
            "/tenants/{tenant}/databases/{id}/editor/indexes/{schema}/{name}",
            delete(sqlite_drop_index),
        )
        .route(
            "/tenants/{tenant}/postgres/{instance}/editor/schema",
            get(pg_schema),
        )
        .route(
            "/tenants/{tenant}/postgres/{instance}/editor/indexes",
            post(pg_create_index),
        )
        .route(
            "/tenants/{tenant}/postgres/{instance}/editor/indexes/{schema}/{name}",
            patch(pg_rename_index).delete(pg_drop_index),
        )
        .route(
            "/tenants/{tenant}/postgres/{instance}/editor/foreign-keys",
            post(pg_add_foreign_key),
        )
        .route(
            "/tenants/{tenant}/postgres/{instance}/editor/foreign-keys/{schema}/{table}/{name}",
            patch(pg_alter_foreign_key).delete(pg_drop_foreign_key),
        )
        .route(
            "/tenants/{tenant}/postgres/{instance}/editor/tables/{schema}/{table}/row-security",
            put(pg_row_security),
        )
        .route(
            "/tenants/{tenant}/postgres/{instance}/editor/policies",
            post(pg_create_policy),
        )
        .route(
            "/tenants/{tenant}/postgres/{instance}/editor/policies/{schema}/{table}/{name}",
            patch(pg_alter_policy).delete(pg_drop_policy),
        )
}

/// Which schema to describe, or one table of it.
#[derive(Debug, Default, Deserialize, IntoParams)]
#[serde(default)]
pub struct StructureQuery {
    /// `main` in SQLite; `public` by default in PostgreSQL.
    pub schema: Option<String>,
    /// Only this table.
    pub table: Option<String>,
}

/// Only return the statements of a removal.
#[derive(Debug, Default, Deserialize, IntoParams)]
#[serde(default)]
pub struct DryRunQuery {
    pub dry_run: bool,
}

/// The statements of a change, and whether they ran.
#[derive(Debug, Serialize, ToSchema)]
pub struct SchemaChange {
    /// The statements, one per line, as the console shows them.
    pub sql: String,
    pub statements: Vec<String>,
    pub dry_run: bool,
    /// Committed (never for a dry run).
    pub applied: bool,
    pub duration_ms: Option<f64>,
}

fn invalid(message: String) -> EditorError {
    EditorError::Api(ApiError::new(StatusCode::BAD_REQUEST, "invalid", message))
}

fn made(statements: Result<Vec<String>, String>) -> EditorResult<Vec<String>> {
    statements.map_err(invalid)
}

fn dry(statements: Vec<String>) -> Json<SchemaChange> {
    Json(SchemaChange {
        sql: schema::script(&statements),
        statements,
        dry_run: true,
        applied: false,
        duration_ms: None,
    })
}

// ---- SQLite ----

/// Rows of every statement, in batches of the query API's 100 statements.
async fn sqlite_batches(
    state: &AppStateRef,
    id: Uuid,
    statements: Vec<String>,
) -> EditorResult<Vec<Vec<Vec<Value>>>> {
    let mut out = Vec::with_capacity(statements.len());
    for chunk in statements.chunks(100) {
        let batch: Vec<Value> = chunk
            .iter()
            .map(|sql| json!({ "sql": sql, "params": [] }))
            .collect();
        let answer = sqlite_call(state, id, json!({ "batch": batch })).await?;
        for index in 0..chunk.len() {
            out.push(
                answer["results"][index]["rows"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .map(|r| r.as_array().cloned().unwrap_or_default())
                    .collect(),
            );
        }
    }
    Ok(out)
}

fn quoted(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

/// The structure of a SQLite database (`main`): tables and views with columns, indexes
/// (partial predicates from their statements) and foreign keys. SQLite has no row level
/// security.
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/databases/{id}/editor/schema",
    tag = "databases", params(("tenant" = Uuid, Path), ("id" = Uuid, Path), StructureQuery),
    responses((status = 200, body = DatabaseSchema), (status = 404, body = super::ErrorBody)))]
pub async fn sqlite_schema(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id)): Path<(Uuid, Uuid)>,
    Query(query): Query<StructureQuery>,
) -> EditorResult<Json<DatabaseSchema>> {
    sqlite_database(&state, &authed, tenant, id).await?;
    let mut out = DatabaseSchema {
        engine: "sqlite".into(),
        schema: "main".into(),
        tables: Vec::new(),
        truncated: false,
        roles: None,
    };
    if query.schema.as_deref().is_some_and(|s| s != "main") {
        return Ok(Json(out));
    }
    let answer = sqlite_call(
        &state,
        id,
        json!({ "sql": "SELECT type, name, sql FROM sqlite_schema \
                 WHERE type IN ('table', 'view', 'index') \
                 AND name NOT LIKE 'sqlite\\_%' ESCAPE '\\' ORDER BY name", "params": [] }),
    )
    .await?;
    let entries = super::editor::first_result(&answer).1;
    let text = |row: &[Value], i: usize| row.get(i).and_then(Value::as_str).map(str::to_owned);
    let mut tables: Vec<(String, String)> = entries
        .iter()
        .filter_map(|r| Some((text(r, 0)?, text(r, 1)?)))
        .filter(|(kind, name)| kind != "index" && query.table.as_ref().is_none_or(|t| t == name))
        .map(|(kind, name)| (name, kind))
        .collect();
    let index_sql: std::collections::BTreeMap<String, String> = entries
        .iter()
        .filter(|r| text(r, 0).as_deref() == Some("index"))
        .filter_map(|r| Some((text(r, 1)?, text(r, 2)?)))
        .collect();
    out.truncated = tables.len() > schema::MAX_TABLES;
    tables.truncate(schema::MAX_TABLES);
    let pragmas = tables
        .iter()
        .flat_map(|(name, _)| {
            ["table_xinfo", "foreign_key_list", "index_list"]
                .map(|pragma| format!("PRAGMA {pragma}({})", quoted(name)))
        })
        .collect();
    let rows = sqlite_batches(&state, id, pragmas).await?;
    let index_names: Vec<String> = rows
        .iter()
        .skip(2)
        .step_by(3)
        .flatten()
        .filter_map(|r| text(r, 1))
        .collect();
    let infos = sqlite_batches(
        &state,
        id,
        index_names
            .iter()
            .map(|i| format!("PRAGMA index_info({})", quoted(i)))
            .collect(),
    )
    .await?;
    let info = |name: &str| {
        let rows = index_names
            .iter()
            .position(|n| n == name)
            .and_then(|i| infos.get(i).cloned())
            .unwrap_or_default();
        (rows, index_sql.get(name).cloned())
    };
    let empty = Vec::new();
    for (i, (name, kind)) in tables.iter().enumerate() {
        let get = |n: usize| rows.get(3 * i + n).unwrap_or(&empty);
        out.tables.push(schema::sqlite_table(
            (name, kind),
            (get(0), get(1), get(2)),
            &info,
        ));
    }
    Ok(Json(out))
}

/// Runs the statements of a change on a SQLite database (one batch: one transaction) and audits
/// it.
async fn sqlite_change(
    state: &AppStateRef,
    authed: &Authed,
    (tenant, id): (Uuid, Uuid),
    operation: &'static str,
    statements: Vec<String>,
) -> EditorResult<Json<SchemaChange>> {
    let (org, scope) = sqlite_database(state, authed, tenant, id).await?;
    authed.require(Permission::ConfigDeploy, scope)?;
    let sql = schema::script(&statements);
    let batch: Vec<Value> = statements
        .iter()
        .map(|s| json!({ "sql": s, "params": [] }))
        .collect();
    let outcome = sqlite_call(state, id, json!({ "batch": batch })).await;
    let entry = audit(
        authed,
        org,
        tenant,
        "database.schema",
        format!("database:{id}"),
    )
    .after(json!({
        "operation": operation,
        "statement": sql.chars().take(AUDITED).collect::<String>(),
        "ok": outcome.is_ok(),
    }));
    state.store.record_audit(entry).await?;
    let answer = outcome?;
    let duration_ms = answer["results"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|r| r["meta"]["duration_ms"].as_f64())
        .sum();
    Ok(Json(SchemaChange {
        sql,
        statements,
        dry_run: false,
        applied: true,
        duration_ms: Some(duration_ms),
    }))
}

/// Creates an index on a SQLite table (`unique`, partial with `where`).
#[utoipa::path(post, path = "/api/v1/tenants/{tenant}/databases/{id}/editor/indexes",
    tag = "databases", request_body = IndexInput,
    params(("tenant" = Uuid, Path), ("id" = Uuid, Path)),
    responses((status = 200, body = SchemaChange),
        (status = 400, description = "invalid or sql_error"),
        (status = 403, description = "applying needs config:deploy")))]
pub async fn sqlite_create_index(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id)): Path<(Uuid, Uuid)>,
    Json(input): Json<IndexInput>,
) -> EditorResult<Json<SchemaChange>> {
    sqlite_database(&state, &authed, tenant, id).await?;
    let statements = made(schema::create_index(Engine::Sqlite, &input))?;
    if input.dry_run {
        return Ok(dry(statements));
    }
    // SQLite reads a double-quoted name it cannot resolve as a string: an unknown column would
    // make an index on a constant, so the columns are checked first.
    let answer = sqlite_call(
        &state,
        id,
        json!({ "sql": format!("PRAGMA table_xinfo({})", quoted(&input.table)), "params": [] }),
    )
    .await?;
    let known: Vec<String> = super::editor::first_result(&answer)
        .1
        .iter()
        .filter_map(|r| r.get(1).and_then(Value::as_str).map(str::to_owned))
        .collect();
    if known.is_empty() {
        return Err(EditorError::Sql {
            message: format!("no such table: {}", input.table),
            sqlstate: None,
            position: None,
        });
    }
    if let Some(missing) = input.columns.iter().find(|c| !known.contains(c)) {
        return Err(EditorError::Sql {
            message: format!("no such column: {missing}"),
            sqlstate: None,
            position: None,
        });
    }
    sqlite_change(&state, &authed, (tenant, id), "index.create", statements).await
}

/// Drops an index of a SQLite database (schema `main`).
#[utoipa::path(delete,
    path = "/api/v1/tenants/{tenant}/databases/{id}/editor/indexes/{schema}/{name}",
    tag = "databases",
    params(("tenant" = Uuid, Path), ("id" = Uuid, Path), ("schema" = String, Path), ("name" = String, Path), DryRunQuery),
    responses((status = 200, body = SchemaChange),
        (status = 400, description = "invalid or sql_error"),
        (status = 403, description = "applying needs config:deploy")))]
pub async fn sqlite_drop_index(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id, schema_name, name)): Path<(Uuid, Uuid, String, String)>,
    Query(query): Query<DryRunQuery>,
) -> EditorResult<Json<SchemaChange>> {
    sqlite_database(&state, &authed, tenant, id).await?;
    let schema_name = schema::schema_of(Engine::Sqlite, Some(&schema_name)).map_err(invalid)?;
    let statements = made(schema::drop_index(Engine::Sqlite, &schema_name, &name))?;
    if query.dry_run {
        return Ok(dry(statements));
    }
    sqlite_change(&state, &authed, (tenant, id), "index.drop", statements).await
}

// ---- PostgreSQL ----

/// The structure of a PostgreSQL schema (`public` by default): tables and views with columns,
/// indexes, foreign keys, row level security and policies, read from the catalog in one
/// read-only statement as the owner role; with the instance's roles for policies.
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/postgres/{instance}/editor/schema",
    tag = "databases", params(("tenant" = Uuid, Path), ("instance" = String, Path), StructureQuery),
    responses((status = 200, body = DatabaseSchema), (status = 404, body = super::ErrorBody),
        (status = 409, description = "not_running")))]
pub async fn pg_schema(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id)): Path<(Uuid, String)>,
    Query(query): Query<StructureQuery>,
) -> EditorResult<Json<DatabaseSchema>> {
    let target = pg_target(&state, &authed, tenant, &id).await?;
    let schema_name = query.schema.unwrap_or_else(|| "public".to_owned());
    let (tables, truncated) =
        pg_tables(&state, &target, &schema_name, query.table.as_deref()).await?;
    let (owner, app) = target.instance.roles();
    Ok(Json(DatabaseSchema {
        engine: "postgres".into(),
        schema: schema_name,
        tables,
        truncated,
        roles: Some(SchemaRoles { owner, app }),
    }))
}

/// The tables of a schema (or one table) from the catalog, as the owner role, read-only.
async fn pg_tables(
    state: &AppStateRef,
    target: &PgTarget,
    schema_name: &str,
    table: Option<&str>,
) -> EditorResult<(Vec<schema::SchemaTable>, bool)> {
    let result = pg_run(
        state,
        target,
        &schema::postgres_query(schema_name, table),
        false,
        true,
    )
    .await?;
    if result.truncated {
        return Err(invalid(
            "the schema's description is larger than one answer; ask for one table".into(),
        ));
    }
    let json = texts(&result)
        .into_iter()
        .next()
        .and_then(|r| r.into_iter().next().flatten())
        .unwrap_or_else(|| "[]".to_owned());
    schema::postgres_tables(&json)
        .map_err(|e| EditorError::Api(ApiError::new(StatusCode::BAD_GATEWAY, "unavailable", e)))
}

/// Runs the statements of a change on a PostgreSQL instance as the owner role (one statement,
/// one transaction) and audits it; a dry run only returns them.
async fn pg_change(
    state: &AppStateRef,
    authed: &Authed,
    (tenant, target): (Uuid, &PgTarget),
    operation: &'static str,
    statements: Vec<String>,
    dry_run: bool,
) -> EditorResult<Json<SchemaChange>> {
    if dry_run {
        return Ok(dry(statements));
    }
    authed.require(Permission::ConfigDeploy, target.scope)?;
    let sql = schema::script(&statements);
    let outcome = pg_run(
        state,
        target,
        &schema::one_statement(&statements),
        true,
        true,
    )
    .await;
    let entry = audit(
        authed,
        target.org,
        tenant,
        "postgres.schema",
        format!("postgres:{}", target.instance.workload_id),
    )
    .after(json!({
        "operation": operation,
        "statement": sql.chars().take(AUDITED).collect::<String>(),
        "ok": outcome.is_ok(),
    }));
    state.store.record_audit(entry).await?;
    let result = outcome?;
    Ok(Json(SchemaChange {
        sql,
        statements,
        dry_run: false,
        applied: true,
        duration_ms: Some(result.duration_ms),
    }))
}

/// Creates an index (`unique`, partial with `where`, a `method`).
#[utoipa::path(post, path = "/api/v1/tenants/{tenant}/postgres/{instance}/editor/indexes",
    tag = "databases", request_body = IndexInput,
    params(("tenant" = Uuid, Path), ("instance" = String, Path)),
    responses((status = 200, body = SchemaChange),
        (status = 400, description = "invalid or sql_error (with sqlstate)"),
        (status = 403, description = "applying needs config:deploy"),
        (status = 409, description = "not_running")))]
pub async fn pg_create_index(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id)): Path<(Uuid, String)>,
    Json(input): Json<IndexInput>,
) -> EditorResult<Json<SchemaChange>> {
    let target = pg_target(&state, &authed, tenant, &id).await?;
    let statements = made(schema::create_index(Engine::Postgres, &input))?;
    pg_change(
        &state,
        &authed,
        (tenant, &target),
        "index.create",
        statements,
        input.dry_run,
    )
    .await
}

/// Renames an index.
#[utoipa::path(patch,
    path = "/api/v1/tenants/{tenant}/postgres/{instance}/editor/indexes/{schema}/{name}",
    tag = "databases", request_body = IndexChange,
    params(("tenant" = Uuid, Path), ("instance" = String, Path), ("schema" = String, Path), ("name" = String, Path)),
    responses((status = 200, body = SchemaChange),
        (status = 400, description = "invalid or sql_error (with sqlstate)"),
        (status = 403, description = "applying needs config:deploy")))]
pub async fn pg_rename_index(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id, schema_name, name)): Path<(Uuid, String, String, String)>,
    Json(input): Json<IndexChange>,
) -> EditorResult<Json<SchemaChange>> {
    let target = pg_target(&state, &authed, tenant, &id).await?;
    let statements = made(schema::rename_index(&schema_name, &name, &input.name))?;
    pg_change(
        &state,
        &authed,
        (tenant, &target),
        "index.rename",
        statements,
        input.dry_run,
    )
    .await
}

/// Drops an index.
#[utoipa::path(delete,
    path = "/api/v1/tenants/{tenant}/postgres/{instance}/editor/indexes/{schema}/{name}",
    tag = "databases",
    params(("tenant" = Uuid, Path), ("instance" = String, Path), ("schema" = String, Path), ("name" = String, Path), DryRunQuery),
    responses((status = 200, body = SchemaChange),
        (status = 400, description = "invalid or sql_error (with sqlstate)"),
        (status = 403, description = "applying needs config:deploy")))]
pub async fn pg_drop_index(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id, schema_name, name)): Path<(Uuid, String, String, String)>,
    Query(query): Query<DryRunQuery>,
) -> EditorResult<Json<SchemaChange>> {
    let target = pg_target(&state, &authed, tenant, &id).await?;
    let statements = made(schema::drop_index(Engine::Postgres, &schema_name, &name))?;
    pg_change(
        &state,
        &authed,
        (tenant, &target),
        "index.drop",
        statements,
        query.dry_run,
    )
    .await
}

/// Adds a foreign key (a relation) with its referential actions.
#[utoipa::path(post, path = "/api/v1/tenants/{tenant}/postgres/{instance}/editor/foreign-keys",
    tag = "databases", request_body = ForeignKeyInput,
    params(("tenant" = Uuid, Path), ("instance" = String, Path)),
    responses((status = 200, body = SchemaChange),
        (status = 400, description = "invalid or sql_error (with sqlstate)"),
        (status = 403, description = "applying needs config:deploy")))]
pub async fn pg_add_foreign_key(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id)): Path<(Uuid, String)>,
    Json(input): Json<ForeignKeyInput>,
) -> EditorResult<Json<SchemaChange>> {
    let target = pg_target(&state, &authed, tenant, &id).await?;
    let statements = made(schema::add_foreign_key(&input))?;
    pg_change(
        &state,
        &authed,
        (tenant, &target),
        "foreign_key.create",
        statements,
        input.dry_run,
    )
    .await
}

/// Changes a foreign key: dropped and added with the new definition in one statement.
#[utoipa::path(patch,
    path = "/api/v1/tenants/{tenant}/postgres/{instance}/editor/foreign-keys/{schema}/{table}/{name}",
    tag = "databases", request_body = ForeignKeyChange,
    params(("tenant" = Uuid, Path), ("instance" = String, Path), ("schema" = String, Path), ("table" = String, Path), ("name" = String, Path)),
    responses((status = 200, body = SchemaChange),
        (status = 400, description = "invalid or sql_error (with sqlstate)"),
        (status = 403, description = "applying needs config:deploy")))]
pub async fn pg_alter_foreign_key(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id, schema_name, table, name)): Path<(Uuid, String, String, String, String)>,
    Json(input): Json<ForeignKeyChange>,
) -> EditorResult<Json<SchemaChange>> {
    let target = pg_target(&state, &authed, tenant, &id).await?;
    let statements = made(schema::alter_foreign_key(
        (&schema_name, &table, &name),
        &input,
    ))?;
    pg_change(
        &state,
        &authed,
        (tenant, &target),
        "foreign_key.alter",
        statements,
        input.dry_run,
    )
    .await
}

/// Drops a foreign key.
#[utoipa::path(delete,
    path = "/api/v1/tenants/{tenant}/postgres/{instance}/editor/foreign-keys/{schema}/{table}/{name}",
    tag = "databases",
    params(("tenant" = Uuid, Path), ("instance" = String, Path), ("schema" = String, Path), ("table" = String, Path), ("name" = String, Path), DryRunQuery),
    responses((status = 200, body = SchemaChange),
        (status = 400, description = "invalid or sql_error (with sqlstate)"),
        (status = 403, description = "applying needs config:deploy")))]
pub async fn pg_drop_foreign_key(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id, schema_name, table, name)): Path<(Uuid, String, String, String, String)>,
    Query(query): Query<DryRunQuery>,
) -> EditorResult<Json<SchemaChange>> {
    let target = pg_target(&state, &authed, tenant, &id).await?;
    let statements = made(schema::drop_foreign_key(&schema_name, &table, &name))?;
    pg_change(
        &state,
        &authed,
        (tenant, &target),
        "foreign_key.drop",
        statements,
        query.dry_run,
    )
    .await
}

/// Turns row level security of a table on or off, and `FORCE` for its owner.
#[utoipa::path(put,
    path = "/api/v1/tenants/{tenant}/postgres/{instance}/editor/tables/{schema}/{table}/row-security",
    tag = "databases", request_body = RowSecurityInput,
    params(("tenant" = Uuid, Path), ("instance" = String, Path), ("schema" = String, Path), ("table" = String, Path)),
    responses((status = 200, body = SchemaChange),
        (status = 400, description = "invalid or sql_error (with sqlstate)"),
        (status = 403, description = "applying needs config:deploy")))]
pub async fn pg_row_security(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id, schema_name, table)): Path<(Uuid, String, String, String)>,
    Json(input): Json<RowSecurityInput>,
) -> EditorResult<Json<SchemaChange>> {
    let target = pg_target(&state, &authed, tenant, &id).await?;
    let statements = made(schema::row_security(&schema_name, &table, &input))?;
    pg_change(
        &state,
        &authed,
        (tenant, &target),
        if input.enabled {
            "row_security.enable"
        } else {
            "row_security.disable"
        },
        statements,
        input.dry_run,
    )
    .await
}

/// Creates a row level security policy.
#[utoipa::path(post, path = "/api/v1/tenants/{tenant}/postgres/{instance}/editor/policies",
    tag = "databases", request_body = PolicyInput,
    params(("tenant" = Uuid, Path), ("instance" = String, Path)),
    responses((status = 200, body = SchemaChange),
        (status = 400, description = "invalid or sql_error (with sqlstate)"),
        (status = 403, description = "applying needs config:deploy")))]
pub async fn pg_create_policy(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id)): Path<(Uuid, String)>,
    Json(input): Json<PolicyInput>,
) -> EditorResult<Json<SchemaChange>> {
    let target = pg_target(&state, &authed, tenant, &id).await?;
    let statements = made(schema::create_policy(&input))?;
    pg_change(
        &state,
        &authed,
        (tenant, &target),
        "policy.create",
        statements,
        input.dry_run,
    )
    .await
}

/// Changes a policy: its roles, `using`, `with_check` and name. `using` and `with_check` are
/// absent (unchanged), `null` (removed) or an expression (set); a removal reads the policy from
/// the catalog and answers `DROP POLICY` and `CREATE POLICY` (one transaction), since
/// `ALTER POLICY` cannot remove an expression.
#[utoipa::path(patch,
    path = "/api/v1/tenants/{tenant}/postgres/{instance}/editor/policies/{schema}/{table}/{name}",
    tag = "databases", request_body = PolicyChange,
    params(("tenant" = Uuid, Path), ("instance" = String, Path), ("schema" = String, Path), ("table" = String, Path), ("name" = String, Path)),
    responses((status = 200, body = SchemaChange),
        (status = 400, description = "invalid or sql_error (with sqlstate)"),
        (status = 403, description = "applying needs config:deploy"),
        (status = 404, description = "unknown instance, or a removal of an unknown policy"),
        (status = 409, description = "not_running (a removal reads the policy, dry runs too)")))]
pub async fn pg_alter_policy(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id, schema_name, table, name)): Path<(Uuid, String, String, String, String)>,
    Json(input): Json<PolicyChange>,
) -> EditorResult<Json<SchemaChange>> {
    let target = pg_target(&state, &authed, tenant, &id).await?;
    let current = if input.removes() {
        let (tables, _) = pg_tables(&state, &target, &schema_name, Some(&table)).await?;
        let policy = tables
            .into_iter()
            .find(|t| t.name == table)
            .and_then(|t| t.policies.into_iter().find(|p| p.name == name))
            .ok_or_else(|| EditorError::Api(ApiError::not_found()))?;
        Some(policy)
    } else {
        None
    };
    let statements = made(schema::alter_policy(
        (&schema_name, &table, &name),
        &input,
        current.as_ref(),
    ))?;
    pg_change(
        &state,
        &authed,
        (tenant, &target),
        "policy.alter",
        statements,
        input.dry_run,
    )
    .await
}

/// Drops a policy.
#[utoipa::path(delete,
    path = "/api/v1/tenants/{tenant}/postgres/{instance}/editor/policies/{schema}/{table}/{name}",
    tag = "databases",
    params(("tenant" = Uuid, Path), ("instance" = String, Path), ("schema" = String, Path), ("table" = String, Path), ("name" = String, Path), DryRunQuery),
    responses((status = 200, body = SchemaChange),
        (status = 400, description = "invalid or sql_error (with sqlstate)"),
        (status = 403, description = "applying needs config:deploy")))]
pub async fn pg_drop_policy(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id, schema_name, table, name)): Path<(Uuid, String, String, String, String)>,
    Query(query): Query<DryRunQuery>,
) -> EditorResult<Json<SchemaChange>> {
    let target = pg_target(&state, &authed, tenant, &id).await?;
    let statements = made(schema::drop_policy(&schema_name, &table, &name))?;
    pg_change(
        &state,
        &authed,
        (tenant, &target),
        "policy.drop",
        statements,
        query.dry_run,
    )
    .await
}
