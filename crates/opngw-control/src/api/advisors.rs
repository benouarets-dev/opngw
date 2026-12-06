//! Advisors and query logs of databases (ADR-0125 addendum), modelled on Supabase: security and
//! performance findings of a SQLite database or a PostgreSQL instance, the statements a
//! PostgreSQL instance spends its time on (`pg_stat_statements`, live) and the log of slow
//! statements the control plane samples from it every five minutes.

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::routing::get;
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

use super::editor::{
    EditorError, EditorResult, first_result, pg_run, pg_target, sqlite_call, sqlite_database, texts,
};
use super::{ApiError, AppStateRef, Authed};
use crate::advisors::{Finding, SqliteTable, Statement};

/// Most tables the SQLite advisors look at.
const MAX_SQLITE_TABLES: usize = 500;

pub(super) fn routes() -> Router<AppStateRef> {
    Router::new()
        .route(
            "/tenants/{tenant}/databases/{id}/advisors",
            get(sqlite_advisors),
        )
        .route(
            "/tenants/{tenant}/postgres/{instance}/advisors",
            get(postgres_advisors),
        )
        .route(
            "/tenants/{tenant}/postgres/{instance}/query-stats",
            get(query_stats),
        )
        .route(
            "/tenants/{tenant}/postgres/{instance}/query-logs",
            get(query_logs),
        )
}

/// Which findings, and a page of them.
#[derive(Debug, Default, Deserialize, IntoParams)]
#[serde(default)]
pub struct AdvisorQuery {
    /// `security` or `performance`; absent: both.
    pub category: Option<String>,
    /// `error`, `warn` or `info`; absent: all.
    pub level: Option<String>,
    /// Findings to skip.
    pub offset: i64,
    /// At most this many (default 100, at most 500).
    pub limit: Option<i64>,
}

/// Findings of the advisors, errors first.
#[derive(Debug, Serialize, ToSchema)]
pub struct AdvisorReport {
    pub findings: Vec<Finding>,
    /// Findings matching the filters.
    pub total: i64,
}

fn page(findings: Vec<Finding>, query: &AdvisorQuery) -> EditorResult<AdvisorReport> {
    if let Some(category) = &query.category
        && !matches!(category.as_str(), "security" | "performance")
    {
        return Err(ApiError::bad_request("category is security or performance").into());
    }
    if let Some(level) = &query.level
        && !matches!(level.as_str(), "error" | "warn" | "info")
    {
        return Err(ApiError::bad_request("level is error, warn or info").into());
    }
    let matching: Vec<Finding> = findings
        .into_iter()
        .filter(|f| query.category.as_ref().is_none_or(|c| *c == f.category))
        .filter(|f| query.level.as_ref().is_none_or(|l| *l == f.level))
        .collect();
    let total = i64::try_from(matching.len()).unwrap_or(i64::MAX);
    let offset = usize::try_from(query.offset.max(0)).unwrap_or(0);
    let limit = usize::try_from(query.limit.unwrap_or(100).clamp(1, 500)).unwrap_or(100);
    Ok(AdvisorReport {
        findings: matching.into_iter().skip(offset).take(limit).collect(),
        total,
    })
}

/// Rows of one statement's result in a SQLite batch answer.
fn batch_rows(answer: &Value, index: usize) -> Vec<Vec<Value>> {
    answer["results"][index]["rows"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|r| r.as_array().cloned().unwrap_or_default())
        .collect()
}

fn text(row: &[Value], index: usize) -> Option<String> {
    row.get(index).and_then(Value::as_str).map(str::to_owned)
}

/// The advisors of a SQLite database: foreign keys without an index and duplicate indexes
/// (SQLite keeps no index statistics and has no row level security).
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/databases/{id}/advisors", tag = "databases",
    params(("tenant" = Uuid, Path), ("id" = Uuid, Path), AdvisorQuery),
    responses((status = 200, body = AdvisorReport), (status = 404, body = super::ErrorBody)))]
pub async fn sqlite_advisors(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id)): Path<(Uuid, Uuid)>,
    Query(query): Query<AdvisorQuery>,
) -> EditorResult<Json<AdvisorReport>> {
    sqlite_database(&state, &authed, tenant, id).await?;
    let answer = sqlite_call(
        &state,
        id,
        json!({ "sql": "SELECT name FROM sqlite_schema WHERE type = 'table' \
                 AND name NOT LIKE 'sqlite\\_%' ESCAPE '\\' AND name NOT LIKE '_cf\\_%' ESCAPE '\\' \
                 ORDER BY name", "params": [] }),
    )
    .await?;
    let names: Vec<String> = first_result(&answer)
        .1
        .iter()
        .filter_map(|r| text(r, 0))
        .take(MAX_SQLITE_TABLES)
        .collect();
    if names.is_empty() {
        return Ok(Json(page(Vec::new(), &query)?));
    }
    // Foreign keys and indexes of every table in one batch.
    let quoted = |name: &str| format!("\"{}\"", name.replace('"', "\"\""));
    let mut batch = Vec::new();
    for name in &names {
        batch.push(
            json!({ "sql": format!("PRAGMA foreign_key_list({})", quoted(name)), "params": [] }),
        );
        batch.push(json!({ "sql": format!("PRAGMA index_list({})", quoted(name)), "params": [] }));
    }
    let answer = sqlite_call(&state, id, json!({ "batch": batch })).await?;
    let mut tables: Vec<SqliteTable> = Vec::new();
    let mut index_names: Vec<(usize, String)> = Vec::new();
    for (i, name) in names.iter().enumerate() {
        let mut table = SqliteTable {
            name: name.clone(),
            ..SqliteTable::default()
        };
        // foreign_key_list: id, seq, table, from, to, on_update, on_delete, match.
        for row in batch_rows(&answer, 2 * i) {
            let Some(key) = row.first().and_then(Value::as_i64) else {
                continue;
            };
            let entry = table
                .foreign_keys
                .entry(key)
                .or_insert_with(|| (text(&row, 2).unwrap_or_default(), Vec::new()));
            entry.1.push(text(&row, 3).unwrap_or_default());
        }
        // index_list: seq, name, unique, origin, partial.
        for row in batch_rows(&answer, 2 * i + 1) {
            if let Some(index) = text(&row, 1) {
                index_names.push((i, index));
            }
        }
        tables.push(table);
    }
    if !index_names.is_empty() {
        let batch: Vec<Value> = index_names
            .iter()
            .map(|(_, index)| {
                json!({ "sql": format!("PRAGMA index_info({})", quoted(index)), "params": [] })
            })
            .collect();
        let answer = sqlite_call(&state, id, json!({ "batch": batch })).await?;
        for (n, (table, index)) in index_names.into_iter().enumerate() {
            // index_info: seqno, cid, name (NULL for an expression).
            let columns = batch_rows(&answer, n)
                .iter()
                .map(|row| text(row, 2))
                .collect();
            if let Some(table) = tables.get_mut(table) {
                table.indexes.push((index, columns));
            }
        }
    }
    Ok(Json(page(
        crate::advisors::sqlite_findings(&tables),
        &query,
    )?))
}

/// The advisors of a PostgreSQL instance: row level security of the tables the application
/// role reaches, policies without row level security, foreign keys without an index, unused and
/// duplicate indexes, tables without a primary key.
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/postgres/{instance}/advisors", tag = "databases",
    params(("tenant" = Uuid, Path), ("instance" = String, Path), AdvisorQuery),
    responses((status = 200, body = AdvisorReport), (status = 404, body = super::ErrorBody),
              (status = 409, description = "the database is not running")))]
pub async fn postgres_advisors(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id)): Path<(Uuid, String)>,
    Query(query): Query<AdvisorQuery>,
) -> EditorResult<Json<AdvisorReport>> {
    let target = pg_target(&state, &authed, tenant, &id).await?;
    let (_, app) = target.instance.roles();
    let result = pg_run(
        &state,
        &target,
        &crate::advisors::postgres_query(&app),
        false,
        true,
    )
    .await?;
    Ok(Json(page(
        crate::advisors::postgres_findings(&texts(&result), &app),
        &query,
    )?))
}

/// How statements are ordered, and a page of them.
#[derive(Debug, Default, Deserialize, IntoParams)]
#[serde(default)]
pub struct StatementQuery {
    /// `total` (default), `mean`, `calls` or `max`.
    pub order: Option<String>,
    pub offset: i64,
    /// At most this many (default 50, at most 200).
    pub limit: Option<i64>,
}

/// The statements of an instance since its statistics were reset.
#[derive(Debug, Serialize, ToSchema)]
pub struct StatementPage {
    pub statements: Vec<Statement>,
    /// Statements read (the 200 most expensive by the order at most).
    pub total: i64,
}

fn statements_unavailable(error: EditorError) -> EditorError {
    match error {
        EditorError::Sql { message, .. } if crate::advisors::statements_unavailable(&message) => {
            EditorError::Api(ApiError::new(
                StatusCode::CONFLICT,
                "query_stats_unavailable",
                "the instance does not collect statement statistics yet; redeploy it (opngw \
                 loads pg_stat_statements at the start of every instance)",
            ))
        }
        other => other,
    }
}

/// The statements a PostgreSQL instance spent its time on, from `pg_stat_statements`: calls,
/// total, mean and longest time and rows of the owner's and the application role's statements.
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/postgres/{instance}/query-stats",
    tag = "databases",
    params(("tenant" = Uuid, Path), ("instance" = String, Path), StatementQuery),
    responses((status = 200, body = StatementPage), (status = 404, body = super::ErrorBody),
              (status = 409, description = "not running, or statistics not collected yet")))]
pub async fn query_stats(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id)): Path<(Uuid, String)>,
    Query(query): Query<StatementQuery>,
) -> EditorResult<Json<StatementPage>> {
    let order = query.order.as_deref().unwrap_or("total");
    if !matches!(order, "total" | "mean" | "calls" | "max") {
        return Err(ApiError::bad_request("order is total, mean, calls or max").into());
    }
    let target = pg_target(&state, &authed, tenant, &id).await?;
    let (owner, app) = target.instance.roles();
    let result = pg_run(
        &state,
        &target,
        &crate::advisors::statements_query(
            (&owner, &app),
            order,
            crate::advisors::SAMPLE_STATEMENTS,
        ),
        false,
        true,
    )
    .await
    .map_err(statements_unavailable)?;
    let all = crate::advisors::statements(&texts(&result));
    let total = i64::try_from(all.len()).unwrap_or(i64::MAX);
    let offset = usize::try_from(query.offset.max(0)).unwrap_or(0);
    let limit = usize::try_from(query.limit.unwrap_or(50).clamp(1, 200)).unwrap_or(50);
    Ok(Json(StatementPage {
        statements: all.into_iter().skip(offset).take(limit).collect(),
        total,
    }))
}

/// Which logged statements, and a page of them.
#[derive(Debug, Default, Deserialize, IntoParams)]
#[serde(default)]
pub struct QueryLogQuery {
    /// Only windows whose mean time reached this (milliseconds, at least the logging threshold
    /// of 100).
    pub min_mean_ms: Option<f64>,
    /// Only windows that ended after this time (RFC 3339).
    pub since: Option<String>,
    pub offset: i64,
    /// At most this many (default 50, at most 200).
    pub limit: Option<i64>,
}

/// A page of the query log, newest first.
#[derive(Debug, Serialize, ToSchema)]
pub struct QueryLogPage {
    pub entries: Vec<crate::store::QuerySample>,
    pub total: i64,
}

/// The query log of a PostgreSQL instance: statements whose mean time within a five-minute
/// window reached 100 ms, sampled from `pg_stat_statements` and kept seven days.
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/postgres/{instance}/query-logs",
    tag = "databases",
    params(("tenant" = Uuid, Path), ("instance" = String, Path), QueryLogQuery),
    responses((status = 200, body = QueryLogPage), (status = 404, body = super::ErrorBody)))]
pub async fn query_logs(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id)): Path<(Uuid, String)>,
    Query(query): Query<QueryLogQuery>,
) -> Result<Json<QueryLogPage>, ApiError> {
    let (_, scope) = super::config::tenant_scope(&state, &authed, tenant).await?;
    authed.require(crate::domain::Permission::ConfigRead, scope)?;
    let instance = crate::postgres::tenant_instances(&state, tenant)
        .await?
        .into_iter()
        .find(|i| i.workload_id == id)
        .ok_or_else(ApiError::not_found)?;
    let since = query
        .since
        .as_deref()
        .map(|s| {
            time::OffsetDateTime::parse(s, &time::format_description::well_known::Rfc3339)
                .map_err(|_| ApiError::bad_request("since is an RFC 3339 time"))
        })
        .transpose()?;
    let min_mean = query
        .min_mean_ms
        .unwrap_or(crate::advisors::SLOW_MS)
        .max(0.0);
    let offset = query.offset.max(0);
    let limit = query.limit.unwrap_or(50).clamp(1, 200);
    let (entries, total) = state
        .databases
        .query_samples(
            tenant,
            &crate::advisors::postgres_key(&instance.workload_id),
            (min_mean, since),
            (offset, limit),
        )
        .await?;
    Ok(Json(QueryLogPage { entries, total }))
}
