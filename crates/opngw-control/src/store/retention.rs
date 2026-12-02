//! Retention periods per tenant and the deletion of expired data with evidence (ADR-0038).

use sqlx::SqlitePool;
use time::OffsetDateTime;
use uuid::Uuid;

use super::StoreResult;
use super::sqlite::{append_audit, uuid};
use crate::audit::AuditEntry;
use crate::clock;
use crate::gateway::{Retention, RetentionRun};

/// The tenant's retention periods (defaults without a stored row).
pub(super) async fn get(pool: &SqlitePool, tenant: Uuid) -> StoreResult<Retention> {
    let row: Option<(i64, i64, i64)> = sqlx::query_as(
        "SELECT traffic_days, security_event_days, usage_days FROM tenant_retention WHERE tenant_id = ?",
    )
    .bind(tenant.to_string())
    .fetch_optional(pool)
    .await?;
    Ok(
        row.map_or_else(Retention::default, |(traffic, security, usage)| Retention {
            traffic_days: u16::try_from(traffic).unwrap_or(u16::MAX),
            security_event_days: u16::try_from(security).unwrap_or(u16::MAX),
            usage_days: u16::try_from(usage).unwrap_or(u16::MAX),
        }),
    )
}

/// Stores the tenant's retention periods.
pub(super) async fn set(
    pool: &SqlitePool,
    tenant: Uuid,
    retention: &Retention,
    audit: AuditEntry,
) -> StoreResult<()> {
    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
    sqlx::query(
        "INSERT INTO tenant_retention (tenant_id, traffic_days, security_event_days, usage_days, updated_at) \
         VALUES (?, ?, ?, ?, ?) ON CONFLICT (tenant_id) DO UPDATE SET traffic_days = excluded.traffic_days, \
         security_event_days = excluded.security_event_days, usage_days = excluded.usage_days, \
         updated_at = excluded.updated_at",
    )
    .bind(tenant.to_string())
    .bind(i64::from(retention.traffic_days))
    .bind(i64::from(retention.security_event_days))
    .bind(i64::from(retention.usage_days))
    .bind(clock::format(clock::now()))
    .execute(&mut *tx)
    .await?;
    append_audit(&mut tx, audit).await?;
    tx.commit().await?;
    Ok(())
}

/// Deletes every tenant's data older than its retention allows at `now`. Each deletion that removes
/// records is recorded in the audit log (action `retention.delete`) in the same transaction.
pub(super) async fn apply(
    pool: &SqlitePool,
    now: OffsetDateTime,
) -> StoreResult<Vec<RetentionRun>> {
    let tenants: Vec<(String, String)> =
        sqlx::query_as("SELECT id, organization_id FROM tenants ORDER BY id")
            .fetch_all(pool)
            .await?;
    let mut runs = Vec::new();
    for (id, org) in tenants {
        let tenant = uuid(&id)?;
        let retention = get(pool, tenant).await?;
        let days = |d: u16| now - time::Duration::days(i64::from(d));
        let jobs = [
            (
                "traffic_log",
                "DELETE FROM traffic_log WHERE tenant_id = ? AND at < ?",
                clock::format(days(retention.traffic_days)),
            ),
            (
                "security_events",
                "DELETE FROM security_events WHERE tenant_id = ? AND at < ?",
                clock::format(days(retention.security_event_days)),
            ),
            (
                "version_usage",
                "DELETE FROM version_usage WHERE tenant_id = ? AND day < ?",
                days(retention.usage_days).date().to_string(),
            ),
        ];
        for (kind, sql, cutoff) in jobs {
            let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
            let deleted = sqlx::query(sql)
                .bind(&id)
                .bind(&cutoff)
                .execute(&mut *tx)
                .await?
                .rows_affected();
            if deleted == 0 {
                continue;
            }
            let entry = AuditEntry::new(None, "retention.delete", format!("tenant:{id}"))
                .org(uuid(&org)?)
                .tenant(tenant)
                .after(serde_json::json!({ "kind": kind, "before": cutoff, "deleted": deleted }));
            append_audit(&mut tx, entry).await?;
            tx.commit().await?;
            runs.push(RetentionRun {
                tenant,
                kind,
                cutoff,
                deleted,
            });
        }
    }
    Ok(runs)
}
