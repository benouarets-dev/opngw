//! Log export destinations and the records they read (ADR-0040).

use sqlx::{FromRow, SqlitePool};
use uuid::Uuid;

use super::sqlite::{append_audit, opt_ts, ts, uuid};
use super::{StoreError, StoreResult};
use crate::audit::AuditEntry;
use crate::clock;
use crate::export::{Cursors, ExportKind, LogExport, LogStream};
use crate::gateway::{SecurityEvent, TrafficEntry};

#[derive(FromRow)]
struct Row {
    id: String,
    tenant_id: String,
    name: String,
    kind: String,
    endpoint: String,
    streams: String,
    enabled: bool,
    secret: Option<Vec<u8>>,
    cursors: String,
    created_at: String,
    last_success_at: Option<String>,
    last_error: Option<String>,
}

fn export(r: Row) -> StoreResult<LogExport> {
    let corrupt = |what: &str| StoreError::Corrupt(format!("log export {}: {what}", r.id));
    Ok(LogExport {
        id: uuid(&r.id)?,
        tenant_id: uuid(&r.tenant_id)?,
        name: r.name.clone(),
        kind: serde_json::from_value(serde_json::Value::String(r.kind.clone()))
            .map_err(|_| corrupt("kind"))?,
        endpoint: r.endpoint.clone(),
        streams: serde_json::from_str::<Vec<LogStream>>(&r.streams)
            .map_err(|_| corrupt("streams"))?,
        enabled: r.enabled,
        secret: r.secret.clone(),
        cursors: serde_json::from_str(&r.cursors).map_err(|_| corrupt("cursors"))?,
        created_at: ts(&r.created_at)?,
        last_success_at: opt_ts(r.last_success_at.as_deref())?,
        last_error: r.last_error,
    })
}

fn kind_text(kind: ExportKind) -> String {
    serde_json::to_value(kind)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_default()
}

/// Destinations of a tenant, oldest first.
pub(super) async fn list(pool: &SqlitePool, tenant: Uuid) -> StoreResult<Vec<LogExport>> {
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT id, tenant_id, name, kind, endpoint, streams, enabled, secret, cursors, created_at, \
         last_success_at, last_error FROM log_exports WHERE tenant_id = ? ORDER BY created_at, id",
    )
    .bind(tenant.to_string())
    .fetch_all(pool)
    .await?;
    rows.into_iter().map(export).collect()
}

/// All enabled destinations (the export job).
pub(super) async fn enabled(pool: &SqlitePool) -> StoreResult<Vec<LogExport>> {
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT id, tenant_id, name, kind, endpoint, streams, enabled, secret, cursors, created_at, \
         last_success_at, last_error FROM log_exports WHERE enabled = 1 ORDER BY id",
    )
    .fetch_all(pool)
    .await?;
    rows.into_iter().map(export).collect()
}

/// Stores a new destination; its cursors start at the newest records, so only new data is sent.
pub(super) async fn create(
    pool: &SqlitePool,
    export: &LogExport,
    audit: AuditEntry,
) -> StoreResult<LogExport> {
    let tenant = export.tenant_id.to_string();
    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
    let newest = |sql: &'static str| sqlx::query_scalar::<_, Option<i64>>(sql).bind(tenant.clone());
    let cursors = Cursors {
        traffic: newest("SELECT max(id) FROM traffic_log WHERE tenant_id = ?")
            .fetch_one(&mut *tx)
            .await?
            .unwrap_or(0),
        security_events: newest("SELECT max(id) FROM security_events WHERE tenant_id = ?")
            .fetch_one(&mut *tx)
            .await?
            .unwrap_or(0),
        audit: sqlx::query_scalar::<_, Option<i64>>("SELECT max(seq) FROM audit_log")
            .fetch_one(&mut *tx)
            .await?
            .unwrap_or(0),
        nodes: std::collections::BTreeMap::new(),
    };
    sqlx::query(
        "INSERT INTO log_exports (id, tenant_id, name, kind, endpoint, streams, enabled, secret, \
         cursors, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(export.id.to_string())
    .bind(&tenant)
    .bind(&export.name)
    .bind(kind_text(export.kind))
    .bind(&export.endpoint)
    .bind(serde_json::to_string(&export.streams).unwrap_or_default())
    .bind(export.enabled)
    .bind(export.secret.as_deref())
    .bind(serde_json::to_string(&cursors).unwrap_or_default())
    .bind(clock::format(export.created_at))
    .execute(&mut *tx)
    .await?;
    append_audit(&mut tx, audit).await?;
    tx.commit().await?;
    Ok(LogExport {
        cursors,
        ..export.clone()
    })
}

/// Changes name, streams and whether it is enabled.
pub(super) async fn update(
    pool: &SqlitePool,
    export: &LogExport,
    audit: AuditEntry,
) -> StoreResult<()> {
    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
    let n = sqlx::query(
        "UPDATE log_exports SET name = ?, streams = ?, enabled = ? WHERE id = ? AND tenant_id = ?",
    )
    .bind(&export.name)
    .bind(serde_json::to_string(&export.streams).unwrap_or_default())
    .bind(export.enabled)
    .bind(export.id.to_string())
    .bind(export.tenant_id.to_string())
    .execute(&mut *tx)
    .await?
    .rows_affected();
    if n == 0 {
        return Err(StoreError::NotFound);
    }
    append_audit(&mut tx, audit).await?;
    tx.commit().await?;
    Ok(())
}

/// Deletes a destination.
pub(super) async fn delete(
    pool: &SqlitePool,
    tenant: Uuid,
    id: Uuid,
    audit: AuditEntry,
) -> StoreResult<()> {
    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
    let n = sqlx::query("DELETE FROM log_exports WHERE id = ? AND tenant_id = ?")
        .bind(id.to_string())
        .bind(tenant.to_string())
        .execute(&mut *tx)
        .await?
        .rows_affected();
    if n == 0 {
        return Err(StoreError::NotFound);
    }
    append_audit(&mut tx, audit).await?;
    tx.commit().await?;
    Ok(())
}

/// Stores the progress of a run: cursors, and the error or the time of success.
pub(super) async fn record(
    pool: &SqlitePool,
    id: Uuid,
    cursors: &Cursors,
    error: Option<&str>,
) -> StoreResult<()> {
    let now = clock::format(clock::now());
    sqlx::query(
        "UPDATE log_exports SET cursors = ?, last_error = ?, \
         last_success_at = CASE WHEN ? IS NULL THEN ? ELSE last_success_at END WHERE id = ?",
    )
    .bind(serde_json::to_string(cursors).unwrap_or_default())
    .bind(error)
    .bind(error)
    .bind(now)
    .bind(id.to_string())
    .execute(pool)
    .await?;
    Ok(())
}

/// Traffic log entries of a tenant after `after`, oldest first.
pub(super) async fn traffic_after(
    pool: &SqlitePool,
    tenant: Uuid,
    after: i64,
    limit: i64,
) -> StoreResult<Vec<TrafficEntry>> {
    super::traffic::after(pool, tenant, after, limit).await
}

/// Security events of a tenant after `after`, oldest first.
pub(super) async fn security_events_after(
    pool: &SqlitePool,
    tenant: Uuid,
    after: i64,
    limit: i64,
) -> StoreResult<Vec<SecurityEvent>> {
    super::firewall::events_after(pool, tenant, after, limit).await
}
