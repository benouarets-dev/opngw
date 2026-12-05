//! Browser limits per tenant (ADR-0130 §4).

use sqlx::SqlitePool;
use uuid::Uuid;

use super::StoreResult;
use super::sqlite::append_audit;
use crate::audit::AuditEntry;
use crate::browser::BrowserLimits;
use crate::clock;

/// The tenant's browser limits (defaults without a stored row).
pub(super) async fn get(pool: &SqlitePool, tenant: Uuid) -> StoreResult<BrowserLimits> {
    let row: Option<(i64, i64, i64, i64)> = sqlx::query_as(
        "SELECT max_concurrent_sessions, new_sessions_per_minute, max_keep_alive_ms, \
         quick_actions_per_minute FROM tenant_browser_limits WHERE tenant_id = ?",
    )
    .bind(tenant.to_string())
    .fetch_optional(pool)
    .await?;
    let n = |v: i64| u32::try_from(v).unwrap_or(u32::MAX);
    Ok(
        row.map_or_else(BrowserLimits::default, |(c, s, k, q)| BrowserLimits {
            max_concurrent_sessions: n(c),
            new_sessions_per_minute: n(s),
            max_keep_alive_ms: n(k),
            quick_actions_per_minute: n(q),
        }),
    )
}

/// Stores the tenant's browser limits.
pub(super) async fn set(
    pool: &SqlitePool,
    tenant: Uuid,
    limits: &BrowserLimits,
    audit: AuditEntry,
) -> StoreResult<()> {
    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
    sqlx::query(
        "INSERT INTO tenant_browser_limits (tenant_id, max_concurrent_sessions, \
         new_sessions_per_minute, max_keep_alive_ms, quick_actions_per_minute, updated_at) \
         VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT (tenant_id) DO UPDATE SET \
         max_concurrent_sessions = excluded.max_concurrent_sessions, \
         new_sessions_per_minute = excluded.new_sessions_per_minute, \
         max_keep_alive_ms = excluded.max_keep_alive_ms, \
         quick_actions_per_minute = excluded.quick_actions_per_minute, \
         updated_at = excluded.updated_at",
    )
    .bind(tenant.to_string())
    .bind(i64::from(limits.max_concurrent_sessions))
    .bind(i64::from(limits.new_sessions_per_minute))
    .bind(i64::from(limits.max_keep_alive_ms))
    .bind(i64::from(limits.quick_actions_per_minute))
    .bind(clock::format(clock::now()))
    .execute(&mut *tx)
    .await?;
    append_audit(&mut tx, audit).await?;
    tx.commit().await?;
    Ok(())
}
