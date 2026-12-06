//! Persistence of provisioning jobs (ADR-0119 §3).

use async_trait::async_trait;
use opngw_core::NodeRole;
use serde::{Deserialize, Serialize};
use sqlx::FromRow;
use time::OffsetDateTime;
use utoipa::ToSchema;
use uuid::Uuid;

use super::sqlite::{append_audit, opt_ts, opt_uuid, ts, uuid};
use super::{SqliteStore, StoreError, StoreResult};
use crate::audit::AuditEntry;
use crate::clock;

/// State of a provisioning job.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = ProvisioningJobState)]
pub enum JobState {
    Requested,
    Creating,
    Enrolling,
    Ready,
    Draining,
    Failed,
    Cleaned,
}

impl JobState {
    /// Name in the database and the audit log.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Requested => "requested",
            Self::Creating => "creating",
            Self::Enrolling => "enrolling",
            Self::Ready => "ready",
            Self::Draining => "draining",
            Self::Failed => "failed",
            Self::Cleaned => "cleaned",
        }
    }

    /// Audit action of entering this state.
    #[must_use]
    pub const fn action(self) -> &'static str {
        match self {
            Self::Requested => "provisioning_job.requested",
            Self::Creating => "provisioning_job.creating",
            Self::Enrolling => "provisioning_job.enrolling",
            Self::Ready => "provisioning_job.ready",
            Self::Draining => "provisioning_job.draining",
            Self::Failed => "provisioning_job.failed",
            Self::Cleaned => "provisioning_job.cleaned",
        }
    }

    fn parse(text: &str) -> Option<Self> {
        Some(match text {
            "requested" => Self::Requested,
            "creating" => Self::Creating,
            "enrolling" => Self::Enrolling,
            "ready" => Self::Ready,
            "draining" => Self::Draining,
            "failed" => Self::Failed,
            "cleaned" => Self::Cleaned,
            _ => return None,
        })
    }

    /// Counts toward a pool's size: on its way to a node or serving.
    #[must_use]
    pub const fn active(self) -> bool {
        matches!(
            self,
            Self::Requested | Self::Creating | Self::Enrolling | Self::Ready
        )
    }
}

/// One node to create through an infrastructure provider.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct ProvisioningJob {
    pub id: Uuid,
    pub provider_id: Uuid,
    /// Node pool the job belongs to (ADR-0119 §5).
    pub pool_id: Option<Uuid>,
    #[schema(value_type = String)]
    pub role: NodeRole,
    pub region: Option<String>,
    /// Machine and node name.
    pub name: String,
    pub location: String,
    pub size: String,
    pub state: JobState,
    /// The job's single-use setup key (never its secret).
    pub setup_key_id: Option<Uuid>,
    /// The provider's machine ID.
    pub machine_id: Option<String>,
    /// The node that joined with the setup key.
    pub node_id: Option<Uuid>,
    /// Why the job failed or the last cleanup error.
    pub error: Option<String>,
    /// Failed cleanup attempts.
    pub attempts: i64,
    /// End of the drain period of a draining job.
    #[serde(with = "time::serde::rfc3339::option")]
    pub drain_until: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub updated_at: OffsetDateTime,
}

#[async_trait]
pub trait ProvisioningStore: Send + Sync {
    /// Stores new jobs (state `requested`) with one audit entry.
    async fn create_provisioning_jobs(
        &self,
        jobs: &[ProvisioningJob],
        audit: AuditEntry,
    ) -> StoreResult<()>;
    /// A page of jobs, newest first, and the total.
    async fn provisioning_jobs(
        &self,
        offset: u64,
        limit: u64,
    ) -> StoreResult<(Vec<ProvisioningJob>, u64)>;
    async fn provisioning_job(&self, id: Uuid) -> StoreResult<Option<ProvisioningJob>>;
    /// Jobs that are not `cleaned`, oldest first.
    async fn open_provisioning_jobs(&self) -> StoreResult<Vec<ProvisioningJob>>;
    /// Saves `job` if its stored state is still `expected`; `false` when it changed meanwhile.
    async fn save_provisioning_job(
        &self,
        job: &ProvisioningJob,
        expected: JobState,
        audit: Option<AuditEntry>,
    ) -> StoreResult<bool>;
    /// The node that joined with `setup_key`, and whether it reported since.
    async fn node_joined_with(&self, setup_key: Uuid) -> StoreResult<Option<(Uuid, bool)>>;
    /// Node pools by name.
    async fn node_pools(&self) -> StoreResult<Vec<NodePool>>;
    async fn node_pool(&self, id: Uuid) -> StoreResult<Option<NodePool>>;
    /// Creates or updates a pool.
    async fn save_node_pool(&self, pool: &NodePool, audit: AuditEntry) -> StoreResult<()>;
    /// Deletes a pool without active jobs; `Rejected` while it has some.
    async fn delete_node_pool(&self, id: Uuid, audit: AuditEntry) -> StoreResult<()>;
    /// Approves or unapproves a node (drain, ADR-0119 §5).
    async fn set_node_approval(
        &self,
        node: Uuid,
        approved: bool,
        audit: AuditEntry,
    ) -> StoreResult<()>;
}

/// Desired state of a group of nodes (ADR-0119 §5).
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct NodePool {
    pub id: Uuid,
    pub name: String,
    pub provider_id: Uuid,
    #[schema(value_type = String)]
    pub role: NodeRole,
    pub region: Option<String>,
    pub location: String,
    pub size: String,
    /// Nodes the reconciler keeps (0–50).
    pub desired_count: i64,
    /// How long a node drains before it is removed on scale down.
    pub drain_seconds: i64,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub updated_at: OffsetDateTime,
}

#[derive(FromRow)]
struct PoolRow {
    id: String,
    name: String,
    provider_id: String,
    role: String,
    region: Option<String>,
    location: String,
    size: String,
    desired_count: i64,
    drain_seconds: i64,
    created_at: String,
    updated_at: String,
}

impl PoolRow {
    fn into_pool(self) -> StoreResult<NodePool> {
        Ok(NodePool {
            id: uuid(&self.id)?,
            name: self.name,
            provider_id: uuid(&self.provider_id)?,
            role: NodeRole::parse(&self.role)
                .ok_or_else(|| StoreError::Corrupt(format!("role {}", self.role)))?,
            region: self.region,
            location: self.location,
            size: self.size,
            desired_count: self.desired_count,
            drain_seconds: self.drain_seconds,
            created_at: ts(&self.created_at)?,
            updated_at: ts(&self.updated_at)?,
        })
    }
}

const POOL_COLUMNS: &str = "id, name, provider_id, role, region, location, size, desired_count, \
     drain_seconds, created_at, updated_at";

#[derive(FromRow)]
struct JobRow {
    id: String,
    provider_id: String,
    pool_id: Option<String>,
    role: String,
    region: Option<String>,
    name: String,
    location: String,
    size: String,
    state: String,
    setup_key_id: Option<String>,
    machine_id: Option<String>,
    node_id: Option<String>,
    error: Option<String>,
    attempts: i64,
    drain_until: Option<String>,
    created_at: String,
    updated_at: String,
}

impl JobRow {
    fn into_job(self) -> StoreResult<ProvisioningJob> {
        Ok(ProvisioningJob {
            id: uuid(&self.id)?,
            provider_id: uuid(&self.provider_id)?,
            pool_id: opt_uuid(self.pool_id.as_deref())?,
            role: NodeRole::parse(&self.role)
                .ok_or_else(|| StoreError::Corrupt(format!("role {}", self.role)))?,
            region: self.region,
            name: self.name,
            location: self.location,
            size: self.size,
            state: JobState::parse(&self.state)
                .ok_or_else(|| StoreError::Corrupt(format!("job state {}", self.state)))?,
            setup_key_id: opt_uuid(self.setup_key_id.as_deref())?,
            machine_id: self.machine_id,
            node_id: opt_uuid(self.node_id.as_deref())?,
            error: self.error,
            attempts: self.attempts,
            drain_until: opt_ts(self.drain_until.as_deref())?,
            created_at: ts(&self.created_at)?,
            updated_at: ts(&self.updated_at)?,
        })
    }
}

const COLUMNS: &str = "id, provider_id, pool_id, role, region, name, location, size, state, \
     setup_key_id, machine_id, node_id, error, attempts, drain_until, created_at, updated_at";

fn rows(rows: Vec<JobRow>) -> StoreResult<Vec<ProvisioningJob>> {
    rows.into_iter().map(JobRow::into_job).collect()
}

#[async_trait]
impl ProvisioningStore for SqliteStore {
    async fn create_provisioning_jobs(
        &self,
        jobs: &[ProvisioningJob],
        audit: AuditEntry,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        for job in jobs {
            sqlx::query(sqlx::AssertSqlSafe(format!(
                "INSERT INTO provisioning_jobs ({COLUMNS}) \
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
            )))
            .bind(job.id.to_string())
            .bind(job.provider_id.to_string())
            .bind(job.pool_id.map(|id| id.to_string()))
            .bind(job.role.as_str())
            .bind(job.region.as_deref())
            .bind(&job.name)
            .bind(&job.location)
            .bind(&job.size)
            .bind(job.state.as_str())
            .bind(job.setup_key_id.map(|id| id.to_string()))
            .bind(job.machine_id.as_deref())
            .bind(job.node_id.map(|id| id.to_string()))
            .bind(job.error.as_deref())
            .bind(job.attempts)
            .bind(job.drain_until.map(clock::format))
            .bind(clock::format(job.created_at))
            .bind(clock::format(job.updated_at))
            .execute(&mut *tx)
            .await?;
        }
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn provisioning_jobs(
        &self,
        offset: u64,
        limit: u64,
    ) -> StoreResult<(Vec<ProvisioningJob>, u64)> {
        let found: Vec<JobRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "SELECT {COLUMNS} FROM provisioning_jobs ORDER BY created_at DESC, id DESC \
             LIMIT ? OFFSET ?"
        )))
        .bind(i64::try_from(limit).unwrap_or(i64::MAX))
        .bind(i64::try_from(offset).unwrap_or(i64::MAX))
        .fetch_all(&self.pool)
        .await?;
        let total: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM provisioning_jobs")
            .fetch_one(&self.pool)
            .await?;
        Ok((rows(found)?, u64::try_from(total).unwrap_or(0)))
    }

    async fn provisioning_job(&self, id: Uuid) -> StoreResult<Option<ProvisioningJob>> {
        let row: Option<JobRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "SELECT {COLUMNS} FROM provisioning_jobs WHERE id = ?"
        )))
        .bind(id.to_string())
        .fetch_optional(&self.pool)
        .await?;
        row.map(JobRow::into_job).transpose()
    }

    async fn open_provisioning_jobs(&self) -> StoreResult<Vec<ProvisioningJob>> {
        let found: Vec<JobRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "SELECT {COLUMNS} FROM provisioning_jobs WHERE state <> 'cleaned' \
             ORDER BY created_at, id"
        )))
        .fetch_all(&self.pool)
        .await?;
        rows(found)
    }

    async fn save_provisioning_job(
        &self,
        job: &ProvisioningJob,
        expected: JobState,
        audit: Option<AuditEntry>,
    ) -> StoreResult<bool> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let changed = sqlx::query(
            "UPDATE provisioning_jobs SET state = ?, setup_key_id = ?, machine_id = ?, \
             node_id = ?, error = ?, attempts = ?, drain_until = ?, updated_at = ? \
             WHERE id = ? AND state = ?",
        )
        .bind(job.state.as_str())
        .bind(job.setup_key_id.map(|id| id.to_string()))
        .bind(job.machine_id.as_deref())
        .bind(job.node_id.map(|id| id.to_string()))
        .bind(job.error.as_deref())
        .bind(job.attempts)
        .bind(job.drain_until.map(clock::format))
        .bind(clock::format(job.updated_at))
        .bind(job.id.to_string())
        .bind(expected.as_str())
        .execute(&mut *tx)
        .await?
        .rows_affected();
        if changed == 0 {
            return Ok(false);
        }
        if let Some(audit) = audit {
            append_audit(&mut tx, audit).await?;
        }
        tx.commit().await?;
        Ok(true)
    }

    async fn node_joined_with(&self, setup_key: Uuid) -> StoreResult<Option<(Uuid, bool)>> {
        let row: Option<(String, Option<String>)> = sqlx::query_as(
            "SELECT id, last_seen_at FROM nodes WHERE setup_key_id = ? ORDER BY created_at LIMIT 1",
        )
        .bind(setup_key.to_string())
        .fetch_optional(&self.pool)
        .await?;
        row.map(|(id, seen)| Ok((uuid(&id)?, seen.is_some())))
            .transpose()
    }

    async fn node_pools(&self) -> StoreResult<Vec<NodePool>> {
        let found: Vec<PoolRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "SELECT {POOL_COLUMNS} FROM node_pools ORDER BY name"
        )))
        .fetch_all(&self.pool)
        .await?;
        found.into_iter().map(PoolRow::into_pool).collect()
    }

    async fn node_pool(&self, id: Uuid) -> StoreResult<Option<NodePool>> {
        let row: Option<PoolRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "SELECT {POOL_COLUMNS} FROM node_pools WHERE id = ?"
        )))
        .bind(id.to_string())
        .fetch_optional(&self.pool)
        .await?;
        row.map(PoolRow::into_pool).transpose()
    }

    async fn save_node_pool(&self, pool: &NodePool, audit: AuditEntry) -> StoreResult<()> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "INSERT INTO node_pools ({POOL_COLUMNS}) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) \
             ON CONFLICT(id) DO UPDATE SET name = excluded.name, location = excluded.location, \
             size = excluded.size, desired_count = excluded.desired_count, \
             drain_seconds = excluded.drain_seconds, updated_at = excluded.updated_at"
        )))
        .bind(pool.id.to_string())
        .bind(&pool.name)
        .bind(pool.provider_id.to_string())
        .bind(pool.role.as_str())
        .bind(pool.region.as_deref())
        .bind(&pool.location)
        .bind(&pool.size)
        .bind(pool.desired_count)
        .bind(pool.drain_seconds)
        .bind(clock::format(pool.created_at))
        .bind(clock::format(pool.updated_at))
        .execute(&mut *tx)
        .await
        .map_err(super::sqlite::map_conflict)?;
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn delete_node_pool(&self, id: Uuid, audit: AuditEntry) -> StoreResult<()> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let active: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM provisioning_jobs WHERE pool_id = ? AND state <> 'cleaned'",
        )
        .bind(id.to_string())
        .fetch_one(&mut *tx)
        .await?;
        if active > 0 {
            return Err(StoreError::Rejected(
                "the pool still has nodes; set desired_count to 0 and wait until they are removed",
            ));
        }
        let changed = sqlx::query("DELETE FROM node_pools WHERE id = ?")
            .bind(id.to_string())
            .execute(&mut *tx)
            .await?
            .rows_affected();
        if changed == 0 {
            return Err(StoreError::NotFound);
        }
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn set_node_approval(
        &self,
        node: Uuid,
        approved: bool,
        audit: AuditEntry,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let changed = sqlx::query("UPDATE nodes SET approved = ? WHERE id = ?")
            .bind(approved)
            .bind(node.to_string())
            .execute(&mut *tx)
            .await?
            .rows_affected();
        if changed == 0 {
            return Err(StoreError::NotFound);
        }
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }
}
