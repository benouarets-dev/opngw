//! Analytics Engine (ADR-0140): the analytics database of each tenant and its datasets.

use std::collections::BTreeMap;

use serde::Serialize;
use time::OffsetDateTime;
use uuid::Uuid;

use super::databases::HostedDatabase;
use super::db::Db;
use super::sqlite::{map_conflict, ts, uuid};
use super::StoreResult;
use crate::clock;

/// The name of every tenant's analytics database; no API-created or provisioned database can
/// have a name starting with `_` (slugs).
pub const ANALYTICS_DATABASE: &str = "_analytics_engine";

/// Whether a database is hidden from the database API (ADR-0140 §1).
#[must_use]
pub fn hidden_database(name: &str) -> bool {
    name.starts_with('_')
}

/// A dataset of a tenant with the environments that write it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct AnalyticsDataset {
    pub name: String,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String)]
    pub created_at: OffsetDateTime,
    /// Bindings of application environments that write the dataset.
    pub writers: Vec<DatasetWriter>,
}

/// A binding that writes a dataset.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct DatasetWriter {
    pub application_id: Uuid,
    pub application: String,
    pub environment: String,
    /// The resource's name in the manifest.
    pub resource: String,
}

/// The tenant's analytics database, if it has one.
pub(super) async fn database(pool: &Db, tenant: Uuid) -> StoreResult<Option<Uuid>> {
    let id: Option<String> = sqlx::query_scalar(
        "SELECT database_id FROM analytics_engine_databases WHERE tenant_id = ?",
    )
    .bind(tenant.to_string())
    .fetch_optional(pool)
    .await?;
    id.as_deref().map(uuid).transpose()
}

/// The tenant's analytics database: the existing one, or `new` created and recorded.
pub(super) async fn ensure_database(pool: &Db, new: &HostedDatabase) -> StoreResult<Uuid> {
    let mut tx = pool.begin_write().await?;
    let existing: Option<String> = sqlx::query_scalar(
        "SELECT database_id FROM analytics_engine_databases WHERE tenant_id = ?",
    )
    .bind(new.tenant_id.to_string())
    .fetch_optional(&mut *tx)
    .await?;
    if let Some(id) = existing {
        return uuid(&id);
    }
    // A database of that name without a record (an interrupted creation) is taken over.
    let named: Option<String> =
        sqlx::query_scalar("SELECT id FROM databases WHERE tenant_id = ? AND name = ?")
            .bind(new.tenant_id.to_string())
            .bind(&new.name)
            .fetch_optional(&mut *tx)
            .await?;
    let id = match named {
        Some(id) => id,
        None => {
            sqlx::query(
                "INSERT INTO databases (id, tenant_id, name, max_bytes, created_at, kind) \
                 VALUES (?, ?, ?, ?, ?, ?)",
            )
            .bind(new.id.to_string())
            .bind(new.tenant_id.to_string())
            .bind(&new.name)
            .bind(i64::try_from(new.max_bytes).unwrap_or(i64::MAX))
            .bind(clock::format(new.created_at))
            .bind(&new.kind)
            .execute(&mut *tx)
            .await
            .map_err(map_conflict)?;
            new.id.to_string()
        }
    };
    sqlx::query(
        "INSERT INTO analytics_engine_databases (tenant_id, database_id, created_at) \
         VALUES (?, ?, ?)",
    )
    .bind(new.tenant_id.to_string())
    .bind(&id)
    .bind(clock::format(clock::now()))
    .execute(&mut *tx)
    .await
    .map_err(map_conflict)?;
    tx.commit().await?;
    uuid(&id)
}

/// Registers datasets of a tenant (known ones stay as they are).
pub(super) async fn register_datasets(
    pool: &Db,
    tenant: Uuid,
    names: &[String],
) -> StoreResult<()> {
    if names.is_empty() {
        return Ok(());
    }
    let mut tx = pool.begin_write().await?;
    let now = clock::format(clock::now());
    for name in names {
        sqlx::query(
            "INSERT INTO analytics_engine_datasets (tenant_id, name, created_at) \
             VALUES (?, ?, ?) ON CONFLICT (tenant_id, name) DO NOTHING",
        )
        .bind(tenant.to_string())
        .bind(name)
        .bind(&now)
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;
    Ok(())
}

/// The tenant's dataset names, sorted.
pub(super) async fn dataset_names(pool: &Db, tenant: Uuid) -> StoreResult<Vec<String>> {
    Ok(sqlx::query_scalar(
        "SELECT name FROM analytics_engine_datasets WHERE tenant_id = ? ORDER BY name",
    )
    .bind(tenant.to_string())
    .fetch_all(pool)
    .await?)
}

/// A page of the tenant's datasets whose name contains `query`, optionally only those an
/// application writes, with their writers, and how many match.
pub(super) async fn datasets(
    pool: &Db,
    tenant: Uuid,
    (query, application): (&str, Option<Uuid>),
    offset: i64,
    limit: i64,
) -> StoreResult<(Vec<AnalyticsDataset>, i64)> {
    // Only datasets the application writes, if one is given.
    let written_by = if application.is_some() {
        " AND d.name IN (SELECT b.target FROM environment_bindings b WHERE b.tenant_id = d.tenant_id \
         AND b.kind = 'analytics_engine' AND b.application_id = ?)"
    } else {
        ""
    };
    let app = application.map(|a| a.to_string());
    let mut rows = sqlx::query_as::<_, (String, String)>(sqlx::AssertSqlSafe(format!(
        "SELECT d.name, d.created_at FROM analytics_engine_datasets d \
         WHERE d.tenant_id = ? AND instr(lower(d.name), lower(?)) > 0{written_by} \
         ORDER BY d.name LIMIT ? OFFSET ?"
    )))
    .bind(tenant.to_string())
    .bind(query);
    if let Some(app) = &app {
        rows = rows.bind(app.clone());
    }
    let rows: Vec<(String, String)> = rows.bind(limit).bind(offset).fetch_all(pool).await?;
    let mut total = sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(format!(
        "SELECT COUNT(*) FROM analytics_engine_datasets d \
         WHERE d.tenant_id = ? AND instr(lower(d.name), lower(?)) > 0{written_by}"
    )))
    .bind(tenant.to_string())
    .bind(query);
    if let Some(app) = app {
        total = total.bind(app);
    }
    let total: i64 = total.fetch_one(pool).await?;
    let writers: Vec<(String, String, String, String, String)> = sqlx::query_as(
        "SELECT b.target, b.application_id, a.name, b.environment, b.name \
         FROM environment_bindings b JOIN applications a ON a.id = b.application_id \
         WHERE b.tenant_id = ? AND b.kind = 'analytics_engine' \
         ORDER BY a.name, b.environment, b.name",
    )
    .bind(tenant.to_string())
    .fetch_all(pool)
    .await?;
    let mut by_dataset: BTreeMap<String, Vec<DatasetWriter>> = BTreeMap::new();
    for (dataset, application_id, application, environment, resource) in writers {
        by_dataset.entry(dataset).or_default().push(DatasetWriter {
            application_id: uuid(&application_id)?,
            application,
            environment,
            resource,
        });
    }
    let datasets = rows
        .into_iter()
        .map(|(name, created_at)| {
            Ok(AnalyticsDataset {
                writers: by_dataset.remove(&name).unwrap_or_default(),
                name,
                created_at: ts(&created_at)?,
            })
        })
        .collect::<StoreResult<Vec<_>>>()?;
    Ok((datasets, total))
}

/// Every tenant's analytics database, least recently pruned first.
pub(super) async fn databases(pool: &Db) -> StoreResult<Vec<(Uuid, Uuid)>> {
    let rows: Vec<(String, String)> = sqlx::query_as(
        "SELECT tenant_id, database_id FROM analytics_engine_databases \
         ORDER BY pruned_at IS NOT NULL, pruned_at, tenant_id",
    )
    .fetch_all(pool)
    .await?;
    rows.into_iter()
        .map(|(t, d)| Ok((uuid(&t)?, uuid(&d)?)))
        .collect()
}

/// Records that retention ran for the tenant's analytics database.
pub(super) async fn set_pruned(pool: &Db, tenant: Uuid, at: OffsetDateTime) -> StoreResult<()> {
    let mut tx = pool.begin_write().await?;
    sqlx::query("UPDATE analytics_engine_databases SET pruned_at = ? WHERE tenant_id = ?")
        .bind(clock::format(at))
        .bind(tenant.to_string())
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(())
}
