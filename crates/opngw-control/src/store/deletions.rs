//! Scheduled deletions of tenants and organizations (ADR-0164 addendum 2026-12-07): the schedule
//! rows, their leases, suspension while they wait, and the final removal of one tenant.
//!
//! Several control plane instances look at the same rows: a deletion is claimed with a lease
//! (`UPDATE … WHERE` the row is due or its lease ran out), so only one instance runs it, and a run
//! whose instance died is claimed again after the lease and continues (every step of the cascade
//! deletes what is still there). Reminders are claimed the same way (`reminded_at` is set once).

use sqlx::FromRow;
use time::OffsetDateTime;
use uuid::Uuid;

use super::db::{Db, Flag};
use super::sqlite::{append_audit, ts, uuid};
use super::transfer::TABLES;
use super::{StoreError, StoreResult};
use crate::audit::AuditEntry;
use crate::clock;

/// Tenants suspended while they wait for their deletion: their own schedule or their
/// organization's says so. A subquery of tenant ids.
pub(super) const DELETION_SUSPENDED_TENANTS: &str = "SELECT tenant_id FROM deletion_schedules \
     WHERE suspend = 1 AND tenant_id IS NOT NULL UNION SELECT t.id FROM tenants t \
     JOIN deletion_schedules s ON s.organization_id = t.organization_id \
     WHERE s.kind = 'organization' AND s.suspend = 1";

/// A deletion waiting for its date, or running.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeletionSchedule {
    pub id: Uuid,
    /// `tenant` or `organization`.
    pub kind: String,
    pub organization_id: Uuid,
    /// The tenant of a `tenant` deletion.
    pub tenant_id: Option<Uuid>,
    pub run_at: OffsetDateTime,
    /// The tenant (or the organization's tenants) is suspended meanwhile.
    pub suspend: bool,
    /// `scheduled` or `running`.
    pub state: String,
    /// When the owners got the reminder a day before.
    pub reminded_at: Option<OffsetDateTime>,
    pub created_by: Option<Uuid>,
    pub created_at: OffsetDateTime,
    /// When the first run started.
    pub started_at: Option<OffsetDateTime>,
}

#[derive(FromRow)]
struct Row {
    id: String,
    kind: String,
    organization_id: String,
    tenant_id: Option<String>,
    run_at: String,
    #[sqlx(try_from = "Flag")]
    suspend: bool,
    state: String,
    reminded_at: Option<String>,
    created_by: Option<String>,
    created_at: String,
    started_at: Option<String>,
}

impl Row {
    fn into_schedule(self) -> StoreResult<DeletionSchedule> {
        Ok(DeletionSchedule {
            id: uuid(&self.id)?,
            kind: self.kind,
            organization_id: uuid(&self.organization_id)?,
            tenant_id: self.tenant_id.as_deref().map(uuid).transpose()?,
            run_at: ts(&self.run_at)?,
            suspend: self.suspend,
            state: self.state,
            reminded_at: self.reminded_at.as_deref().map(ts).transpose()?,
            created_by: self.created_by.as_deref().map(uuid).transpose()?,
            created_at: ts(&self.created_at)?,
            started_at: self.started_at.as_deref().map(ts).transpose()?,
        })
    }
}

macro_rules! columns {
    () => {
        "id, kind, organization_id, tenant_id, run_at, suspend, state, reminded_at, created_by, \
         created_at, started_at"
    };
}

/// Runners of the workloads of these tenants look at their assignment again (suspension starts
/// or ends). `?1` is the organization id, `?2` the tenant id or NULL for all its tenants.
const BUMP_RUNNERS: &str = "UPDATE nodes SET assignment_version = assignment_version + 1 \
     WHERE id IN (SELECT node_id FROM runner_workloads WHERE tenant_id IN \
     (SELECT id FROM tenants WHERE organization_id = ?1 AND (?2 IS NULL OR id = ?2)) \
     UNION SELECT node_id FROM postgres_instances WHERE tenant_id IN \
     (SELECT id FROM tenants WHERE organization_id = ?1 AND (?2 IS NULL OR id = ?2)))";

/// Every deletion, the soonest first.
pub(super) async fn deletion_schedules(pool: &Db) -> StoreResult<Vec<DeletionSchedule>> {
    let rows: Vec<Row> = sqlx::query_as(concat!(
        "SELECT ",
        columns!(),
        " FROM deletion_schedules ORDER BY run_at, id"
    ))
    .fetch_all(pool)
    .await?;
    rows.into_iter().map(Row::into_schedule).collect()
}

/// The deletion that covers a tenant (its own or its organization's), or an organization
/// (`tenant` = `None`: the organization's own).
pub(super) async fn deletion_of(
    pool: &Db,
    org: Uuid,
    tenant: Option<Uuid>,
) -> StoreResult<Option<DeletionSchedule>> {
    let row: Option<Row> = sqlx::query_as(concat!(
        "SELECT ",
        columns!(),
        " FROM deletion_schedules WHERE organization_id = ?1 \
         AND (kind = 'organization' OR tenant_id = ?2) \
         ORDER BY kind = 'organization' DESC LIMIT 1"
    ))
    .bind(org.to_string())
    .bind(tenant.map(|t| t.to_string()))
    .fetch_optional(pool)
    .await?;
    row.map(Row::into_schedule).transpose()
}

/// One deletion by id.
pub(super) async fn deletion(pool: &Db, id: Uuid) -> StoreResult<Option<DeletionSchedule>> {
    let row: Option<Row> = sqlx::query_as(concat!(
        "SELECT ",
        columns!(),
        " FROM deletion_schedules WHERE id = ?"
    ))
    .bind(id.to_string())
    .fetch_optional(pool)
    .await?;
    row.map(Row::into_schedule).transpose()
}

/// Schedules a deletion; `Conflict` when the tenant or organization has one already (an
/// organization's covers its tenants).
pub(super) async fn schedule_deletion(
    pool: &Db,
    s: &DeletionSchedule,
    audit: AuditEntry,
) -> StoreResult<()> {
    let mut tx = pool.begin_write().await?;
    let covered: Option<String> = sqlx::query_scalar(
        "SELECT id FROM deletion_schedules WHERE organization_id = ?1 \
         AND (kind = 'organization' OR tenant_id = ?2 OR ?2 IS NULL) LIMIT 1",
    )
    .bind(s.organization_id.to_string())
    .bind(s.tenant_id.map(|t| t.to_string()))
    .fetch_optional(&mut *tx)
    .await?;
    if covered.is_some() {
        return Err(StoreError::Conflict);
    }
    sqlx::query(concat!(
        "INSERT INTO deletion_schedules (",
        columns!(),
        ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
    ))
    .bind(s.id.to_string())
    .bind(&s.kind)
    .bind(s.organization_id.to_string())
    .bind(s.tenant_id.map(|t| t.to_string()))
    .bind(clock::format(s.run_at))
    .bind(i64::from(s.suspend))
    .bind("scheduled")
    .bind(s.reminded_at.map(clock::format))
    .bind(s.created_by.map(|u| u.to_string()))
    .bind(clock::format(s.created_at))
    .bind(None::<String>)
    .execute(&mut *tx)
    .await?;
    if s.suspend {
        sqlx::query(BUMP_RUNNERS)
            .bind(s.organization_id.to_string())
            .bind(s.tenant_id.map(|t| t.to_string()))
            .execute(&mut *tx)
            .await?;
    }
    append_audit(&mut tx, audit).await?;
    tx.commit().await?;
    Ok(())
}

/// Cancels a deletion that has not started; `Rejected` once it runs, `NotFound` without it.
pub(super) async fn cancel_deletion(pool: &Db, id: Uuid, audit: AuditEntry) -> StoreResult<()> {
    let mut tx = pool.begin_write().await?;
    let row: Option<(String, Option<String>, Flag, String)> = sqlx::query_as(
        "SELECT organization_id, tenant_id, suspend, state FROM deletion_schedules WHERE id = ?",
    )
    .bind(id.to_string())
    .fetch_optional(&mut *tx)
    .await?;
    let Some((org, tenant, suspend, state)) = row else {
        return Err(StoreError::NotFound);
    };
    let removed =
        sqlx::query("DELETE FROM deletion_schedules WHERE id = ? AND state = 'scheduled'")
            .bind(id.to_string())
            .execute(&mut *tx)
            .await?
            .rows_affected();
    if removed == 0 || state != "scheduled" {
        return Err(StoreError::Rejected("the deletion is already running"));
    }
    if suspend.0 {
        sqlx::query(BUMP_RUNNERS)
            .bind(org)
            .bind(tenant)
            .execute(&mut *tx)
            .await?;
    }
    append_audit(&mut tx, audit).await?;
    tx.commit().await?;
    Ok(())
}

/// Claims a due deletion for `owner` until `until`: one that is scheduled and due, or running
/// with a lease that ran out (its instance died). False when another instance has it.
pub(super) async fn claim_deletion(
    pool: &Db,
    id: Uuid,
    owner: &str,
    now: OffsetDateTime,
    until: OffsetDateTime,
) -> StoreResult<bool> {
    let now = clock::format(now);
    let claimed = sqlx::query(
        "UPDATE deletion_schedules SET state = 'running', lease_owner = ?1, lease_until = ?2, \
         started_at = COALESCE(started_at, ?3) WHERE id = ?4 AND \
         ((state = 'scheduled' AND run_at <= ?3) OR (state = 'running' AND lease_until < ?3))",
    )
    .bind(owner)
    .bind(clock::format(until))
    .bind(&now)
    .bind(id.to_string())
    .execute(pool)
    .await?
    .rows_affected();
    Ok(claimed == 1)
}

/// Extends the lease of a running deletion this instance holds; false when it lost it.
pub(super) async fn renew_deletion(
    pool: &Db,
    id: Uuid,
    owner: &str,
    until: OffsetDateTime,
) -> StoreResult<bool> {
    let renewed = sqlx::query(
        "UPDATE deletion_schedules SET lease_until = ? \
         WHERE id = ? AND state = 'running' AND lease_owner = ?",
    )
    .bind(clock::format(until))
    .bind(id.to_string())
    .bind(owner)
    .execute(pool)
    .await?
    .rows_affected();
    Ok(renewed == 1)
}

/// Claims the reminder of a deletion (once); false when it was sent already.
pub(super) async fn claim_reminder(pool: &Db, id: Uuid, now: OffsetDateTime) -> StoreResult<bool> {
    let claimed = sqlx::query(
        "UPDATE deletion_schedules SET reminded_at = ? \
         WHERE id = ? AND reminded_at IS NULL AND state = 'scheduled'",
    )
    .bind(clock::format(now))
    .bind(id.to_string())
    .execute(pool)
    .await?
    .rows_affected();
    Ok(claimed == 1)
}

/// Deletes one tenant and everything that belongs to it (its schedule goes with it). Resources
/// with effects outside the store were removed through their own paths before.
pub(super) async fn delete_tenant(pool: &Db, tenant: Uuid, audit: AuditEntry) -> StoreResult<()> {
    let mut tx = pool.begin_write().await?;
    let tenant = tenant.to_string();
    sqlx::query(
        "UPDATE nodes SET assignment_version = assignment_version + 1 WHERE id IN \
         (SELECT node_id FROM runner_workloads WHERE tenant_id = ?1 \
          UNION SELECT node_id FROM postgres_instances WHERE tenant_id = ?1)",
    )
    .bind(&tenant)
    .execute(&mut *tx)
    .await?;
    sqlx::query("DELETE FROM managed_dns_records WHERE tenant_id = ?")
        .bind(&tenant)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM deletion_schedules WHERE tenant_id = ?")
        .bind(&tenant)
        .execute(&mut *tx)
        .await?;
    let mut removed = 0;
    for spec in TABLES.iter().rev() {
        // Table names and conditions are constants of the transfer module.
        let sql = format!("DELETE FROM {} WHERE {}", spec.name, spec.scope);
        removed = sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(&tenant)
            .execute(&mut *tx)
            .await?
            .rows_affected();
    }
    // The last table is `tenants` itself.
    if removed == 0 {
        return Err(StoreError::NotFound);
    }
    append_audit(&mut tx, audit).await?;
    tx.commit().await?;
    Ok(())
}
