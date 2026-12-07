//! Analytics Engine like Cloudflare Workers Analytics Engine (ADR-0140): the tenant's analytics
//! database on the database nodes, its SQL API and retention.

pub mod sql;

use std::sync::Arc;
use std::time::Duration;

use serde::Deserialize;
use serde_json::{Value, json};
use tokio::sync::watch;
use uuid::Uuid;

use crate::api::AppStateRef;

/// `[analytics_engine]`: retention and size of the tenants' analytics databases.
#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AnalyticsEngineConfig {
    /// Days data points are kept (Cloudflare: three months).
    #[serde(default = "default_retention_days")]
    pub retention_days: u32,
    /// Largest analytics database of a tenant, in bytes.
    #[serde(default = "default_max_bytes")]
    pub max_bytes: u64,
}

const fn default_retention_days() -> u32 {
    92
}

const fn default_max_bytes() -> u64 {
    10 * 1024 * 1024 * 1024
}

impl Default for AnalyticsEngineConfig {
    fn default() -> Self {
        Self {
            retention_days: default_retention_days(),
            max_bytes: default_max_bytes(),
        }
    }
}

impl AnalyticsEngineConfig {
    /// # Errors
    ///
    /// A value out of range.
    pub fn validate(&self) -> Result<(), String> {
        if !(1..=3650).contains(&self.retention_days) {
            return Err("analytics_engine.retention_days is 1 to 3650".into());
        }
        if self.max_bytes < 16 * 1024 * 1024 {
            return Err("analytics_engine.max_bytes is at least 16 MiB".into());
        }
        Ok(())
    }
}

/// The table of every analytics database (ADR-0140 §1). The bindings proxy sends the same
/// statements before its inserts.
pub const SCHEMA: [&str; 3] = [
    "CREATE TABLE IF NOT EXISTS data_points (dataset TEXT NOT NULL, timestamp INTEGER NOT NULL, \
     index1 TEXT NOT NULL DEFAULT '', \
     blob1 TEXT NOT NULL DEFAULT '', blob2 TEXT NOT NULL DEFAULT '', blob3 TEXT NOT NULL DEFAULT '', \
     blob4 TEXT NOT NULL DEFAULT '', blob5 TEXT NOT NULL DEFAULT '', blob6 TEXT NOT NULL DEFAULT '', \
     blob7 TEXT NOT NULL DEFAULT '', blob8 TEXT NOT NULL DEFAULT '', blob9 TEXT NOT NULL DEFAULT '', \
     blob10 TEXT NOT NULL DEFAULT '', blob11 TEXT NOT NULL DEFAULT '', blob12 TEXT NOT NULL DEFAULT '', \
     blob13 TEXT NOT NULL DEFAULT '', blob14 TEXT NOT NULL DEFAULT '', blob15 TEXT NOT NULL DEFAULT '', \
     blob16 TEXT NOT NULL DEFAULT '', blob17 TEXT NOT NULL DEFAULT '', blob18 TEXT NOT NULL DEFAULT '', \
     blob19 TEXT NOT NULL DEFAULT '', blob20 TEXT NOT NULL DEFAULT '', \
     double1 REAL NOT NULL DEFAULT 0, double2 REAL NOT NULL DEFAULT 0, double3 REAL NOT NULL DEFAULT 0, \
     double4 REAL NOT NULL DEFAULT 0, double5 REAL NOT NULL DEFAULT 0, double6 REAL NOT NULL DEFAULT 0, \
     double7 REAL NOT NULL DEFAULT 0, double8 REAL NOT NULL DEFAULT 0, double9 REAL NOT NULL DEFAULT 0, \
     double10 REAL NOT NULL DEFAULT 0, double11 REAL NOT NULL DEFAULT 0, double12 REAL NOT NULL DEFAULT 0, \
     double13 REAL NOT NULL DEFAULT 0, double14 REAL NOT NULL DEFAULT 0, double15 REAL NOT NULL DEFAULT 0, \
     double16 REAL NOT NULL DEFAULT 0, double17 REAL NOT NULL DEFAULT 0, double18 REAL NOT NULL DEFAULT 0, \
     double19 REAL NOT NULL DEFAULT 0, double20 REAL NOT NULL DEFAULT 0)",
    "CREATE INDEX IF NOT EXISTS data_points_time ON data_points (dataset, timestamp)",
    "CREATE INDEX IF NOT EXISTS data_points_index ON data_points (dataset, index1, timestamp)",
];

/// Rows retention deletes per statement.
pub const PRUNE_STEP: u64 = 50_000;
/// How often retention runs.
pub const PRUNE_INTERVAL: Duration = Duration::from_secs(3600);

/// A failed query: status and Cloudflare's plain-text message.
#[derive(Debug)]
pub struct QueryError {
    pub status: u16,
    pub message: String,
}

impl QueryError {
    fn new(status: u16, message: impl Into<String>) -> Self {
        Self {
            status,
            message: message.into(),
        }
    }
}

/// An answer of the SQL API.
#[derive(Debug)]
pub struct Answer {
    pub content_type: &'static str,
    pub body: String,
    /// Rows in the answer and before LIMIT (for paging in the console).
    pub rows: usize,
    pub before_limit: u64,
}

/// The statements of one batch on the analytics database: the schema, then `statement`.
fn batch(statement: Value) -> Value {
    let mut statements: Vec<Value> = SCHEMA
        .iter()
        .map(|s| json!({ "sql": s, "params": [] }))
        .collect();
    statements.push(statement);
    json!({ "batch": statements })
}

/// Runs one Analytics Engine SQL statement for the tenant (ADR-0140 §4).
///
/// # Errors
///
/// Cloudflare's: the query is not understood (`422`), the database is unreachable (`503`) or
/// slow (`504`).
#[allow(clippy::too_many_lines)]
pub async fn query(
    state: &AppStateRef,
    tenant: Uuid,
    text: &str,
    page: Option<(u64, u64)>,
) -> Result<Answer, QueryError> {
    let names = state
        .databases
        .analytics_dataset_names(tenant)
        .await
        .map_err(|e| QueryError::new(500, e.to_string()))?;
    let now = crate::clock::now().unix_timestamp();
    let plan = sql::translate(text, now, page, &|name| names.iter().any(|n| n == name))
        .map_err(|e| QueryError::new(422, e.message))?;
    match plan {
        sql::Plan::ShowTables(format) => {
            let rows: Vec<Vec<Value>> = names
                .iter()
                .map(|n| vec![Value::from(n.as_str())])
                .collect();
            let columns = [("dataset".to_owned(), sql::Type::String)];
            Ok(Answer {
                content_type: format.content_type(),
                body: sql::render(format, &columns, &rows, rows.len() as u64),
                rows: rows.len(),
                before_limit: rows.len() as u64,
            })
        }
        sql::Plan::Fixed {
            columns,
            rows,
            format,
        } => Ok(Answer {
            content_type: format.content_type(),
            body: sql::render(format, &columns, &rows, rows.len() as u64),
            rows: rows.len(),
            before_limit: rows.len() as u64,
        }),
        sql::Plan::Query {
            sql,
            params,
            columns,
            total,
            rust_order,
            format,
        } => {
            // Datasets are registered with the database: without one there is no data yet.
            let Some(database) = state
                .databases
                .analytics_database(tenant)
                .await
                .map_err(|e| QueryError::new(500, e.to_string()))?
            else {
                return Err(QueryError::new(
                    422,
                    "the tenant has no Analytics Engine database yet; the first deployment with a dataset creates it",
                ));
            };
            let result = run(
                state,
                database,
                batch(json!({ "sql": sql, "params": params })),
            )
            .await?;
            let results = result["results"].as_array().cloned().unwrap_or_default();
            let last = results.last().cloned().unwrap_or(Value::Null);
            let raw_rows: Vec<Vec<Value>> = last["rows"].as_array().map_or_default(|rows| {
                rows.iter()
                    .map(|r| r.as_array().cloned().unwrap_or_default())
                    .collect()
            });
            let (body, rows, before_limit) =
                sql::finish(&columns, total, rust_order, format, raw_rows)
                    .map_err(|e| QueryError::new(422, e.message))?;
            Ok(Answer {
                content_type: format.content_type(),
                body,
                rows,
                before_limit,
            })
        }
    }
}

/// Sends one request to the analytics database on its database node.
async fn run(state: &AppStateRef, database: Uuid, body: Value) -> Result<Value, QueryError> {
    crate::api::editor::analytics_call(state, database, body)
        .await
        .map_err(|(status, message)| QueryError::new(status, message))
}

/// The tenant's analytics database, created on first use (ADR-0140 §1).
///
/// # Errors
///
/// The store failed.
pub async fn ensure_database(
    state: &crate::api::AppState,
    tenant: Uuid,
) -> Result<Uuid, crate::store::StoreError> {
    if let Some(id) = state.databases.analytics_database(tenant).await? {
        return Ok(id);
    }
    let database = crate::store::HostedDatabase {
        id: Uuid::new_v4(),
        tenant_id: tenant,
        name: crate::store::analytics_engine::ANALYTICS_DATABASE.to_owned(),
        max_bytes: state.analytics_engine.max_bytes,
        created_at: crate::clock::now(),
        restore: None,
        kind: "sqlite".into(),
        read_replication: "disabled".into(),
        primary_region: None,
        replica_regions: Vec::new(),
    };
    let id = state.databases.ensure_analytics_database(&database).await?;
    state.database_hub.notify();
    Ok(id)
}

/// Deletes data points older than the retention period from every tenant's analytics database,
/// every [`PRUNE_INTERVAL`] until `stop` (ADR-0140 §5).
pub async fn run_retention(state: Arc<crate::api::AppState>, mut stop: watch::Receiver<bool>) {
    let mut tick = tokio::time::interval(PRUNE_INTERVAL);
    loop {
        tokio::select! {
            _ = tick.tick() => {}
            _ = stop.changed() => return,
        }
        let databases = match state.databases.analytics_databases().await {
            Ok(d) => d,
            Err(error) => {
                tracing::error!(%error, "analytics engine retention: listing failed");
                continue;
            }
        };
        let cutoff = crate::clock::now().unix_timestamp() * 1000
            - i64::from(state.analytics_engine.retention_days) * 86_400_000;
        for (tenant, database) in databases {
            if *stop.borrow() {
                return;
            }
            match prune(&state, database, cutoff).await {
                Ok(deleted) => {
                    if deleted > 0 {
                        tracing::info!(%tenant, deleted, "analytics engine: expired data points deleted");
                    }
                    if let Err(error) = state
                        .databases
                        .set_analytics_pruned(tenant, crate::clock::now())
                        .await
                    {
                        tracing::warn!(%tenant, %error, "analytics engine retention: not recorded");
                    }
                }
                Err(error) => {
                    tracing::warn!(%tenant, error = error.message, "analytics engine retention failed");
                }
            }
        }
    }
}

/// Deletes points before `cutoff` (Unix milliseconds) in steps of [`PRUNE_STEP`]; how many.
async fn prune(
    state: &Arc<crate::api::AppState>,
    database: Uuid,
    cutoff: i64,
) -> Result<u64, QueryError> {
    let mut deleted = 0;
    loop {
        let answer = run(
            state,
            database,
            batch(json!({
                "sql": "DELETE FROM data_points WHERE rowid IN \
                        (SELECT rowid FROM data_points WHERE timestamp < ? LIMIT ?)",
                "params": [cutoff, PRUNE_STEP],
            })),
        )
        .await?;
        let changes = answer["results"]
            .as_array()
            .and_then(|r| r.last())
            .and_then(|r| r["meta"]["changes"].as_u64())
            .unwrap_or(0);
        deleted += changes;
        if changes < PRUNE_STEP {
            return Ok(deleted);
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}
