//! Exports and imports of managed PostgreSQL instances (ADR-0080), keyed by the instance's
//! workload. The runner of the workload claims queued jobs and reports their result.

use async_trait::async_trait;
use sqlx::FromRow;
use time::OffsetDateTime;
use uuid::Uuid;

use super::sqlite::{append_audit, map_conflict, opt_ts, opt_uuid, ts, uuid};
use super::{SqliteStore, StoreError, StoreResult};
use crate::audit::AuditEntry;
use crate::clock;

/// An export or import of a PostgreSQL instance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PostgresJob {
    pub id: Uuid,
    pub tenant_id: Uuid,
    /// The instance's workload id.
    pub workload_id: String,
    /// Application, environment and resource of an instance an application declares.
    pub application: Option<(Uuid, String, String)>,
    /// `export`, `import` or `drop` (a database branch's, ADR-0120).
    pub kind: String,
    /// `custom` or `sql`.
    pub format: String,
    /// `pending`, `running`, `succeeded` or `failed`.
    pub status: String,
    /// Run by the runner in the instance's container.
    pub script: String,
    pub bytes: Option<u64>,
    pub file_name: Option<String>,
    pub message: Option<String>,
    pub node_id: Option<Uuid>,
    pub requested_by: Option<Uuid>,
    pub created_at: OffsetDateTime,
    pub started_at: Option<OffsetDateTime>,
    pub finished_at: Option<OffsetDateTime>,
    pub expires_at: Option<OffsetDateTime>,
    pub file_removed: bool,
}

impl PostgresJob {
    /// Key of the job's file in the PostgreSQL backup bucket.
    #[must_use]
    pub fn key(&self) -> String {
        match self.kind.as_str() {
            "export" => format!("postgres/{}/exports/{}.dump", self.workload_id, self.id),
            _ => format!("postgres/{}/imports/{}", self.workload_id, self.id),
        }
    }

    /// Whether the job is queued or running.
    #[must_use]
    pub fn active(&self) -> bool {
        matches!(self.status.as_str(), "pending" | "running")
    }
}

#[async_trait]
pub trait PostgresJobStore: Send + Sync + std::fmt::Debug {
    /// Queues a job; `Conflict` while the instance has another pending or running one.
    async fn create_postgres_job(&self, job: &PostgresJob, audit: AuditEntry) -> StoreResult<()>;
    /// A tenant's job.
    async fn postgres_job(&self, tenant: Uuid, id: Uuid) -> StoreResult<Option<PostgresJob>>;
    /// The jobs of an instance, newest first, and how many there are.
    async fn postgres_jobs(
        &self,
        tenant: Uuid,
        workload: &str,
        offset: i64,
        limit: i64,
    ) -> StoreResult<(Vec<PostgresJob>, i64)>;
    /// The newest export and the newest import of each of a tenant's instances.
    async fn latest_postgres_jobs(&self, tenant: Uuid) -> StoreResult<Vec<PostgresJob>>;
    /// Hands the queued jobs of the runner's workloads to it (they are running from now on);
    /// with `restart` also those it had taken before and not reported.
    async fn claim_postgres_jobs(&self, node: Uuid, restart: bool)
    -> StoreResult<Vec<PostgresJob>>;
    /// Records the result of a running job of the runner; `false` if there is none of this id.
    async fn finish_postgres_job(
        &self,
        node: Uuid,
        id: Uuid,
        error: Option<&str>,
        bytes: Option<u64>,
    ) -> StoreResult<bool>;
    /// Fails jobs queued before `queued_before` that no runner took, and running jobs started
    /// before `started_before`; returns how many.
    async fn fail_stale_postgres_jobs(
        &self,
        queued_before: OffsetDateTime,
        started_before: OffsetDateTime,
    ) -> StoreResult<u64>;
    /// Finished jobs whose file is still in the bucket and no longer needed: every finished
    /// import, and exports past their expiry.
    async fn removable_postgres_files(&self, now: OffsetDateTime) -> StoreResult<Vec<PostgresJob>>;
    /// Records that a job's file is gone.
    async fn postgres_file_removed(&self, id: Uuid) -> StoreResult<()>;
}

#[derive(FromRow)]
struct JobRow {
    id: String,
    tenant_id: String,
    workload_id: String,
    application_id: Option<String>,
    environment: Option<String>,
    resource: Option<String>,
    kind: String,
    format: String,
    status: String,
    script: String,
    bytes: Option<i64>,
    file_name: Option<String>,
    message: Option<String>,
    node_id: Option<String>,
    requested_by: Option<String>,
    created_at: String,
    started_at: Option<String>,
    finished_at: Option<String>,
    expires_at: Option<String>,
    #[sqlx(try_from = "crate::store::db::Flag")]
    file_removed: bool,
}

macro_rules! columns {
    () => {
        "id, tenant_id, workload_id, application_id, environment, resource, kind, format, \
         status, script, bytes, file_name, message, node_id, requested_by, created_at, \
         started_at, finished_at, expires_at, file_removed"
    };
}

impl JobRow {
    fn into_job(self) -> StoreResult<PostgresJob> {
        let application = match (self.application_id, self.environment, self.resource) {
            (Some(id), Some(environment), Some(resource)) => {
                Some((uuid(&id)?, environment, resource))
            }
            _ => None,
        };
        Ok(PostgresJob {
            id: uuid(&self.id)?,
            tenant_id: uuid(&self.tenant_id)?,
            workload_id: self.workload_id,
            application,
            kind: self.kind,
            format: self.format,
            status: self.status,
            script: self.script,
            bytes: self
                .bytes
                .map(|b| u64::try_from(b).map_err(|_| StoreError::Corrupt(format!("bytes {b}"))))
                .transpose()?,
            file_name: self.file_name,
            message: self.message,
            node_id: opt_uuid(self.node_id.as_deref())?,
            requested_by: opt_uuid(self.requested_by.as_deref())?,
            created_at: ts(&self.created_at)?,
            started_at: opt_ts(self.started_at.as_deref())?,
            finished_at: opt_ts(self.finished_at.as_deref())?,
            expires_at: opt_ts(self.expires_at.as_deref())?,
            file_removed: self.file_removed,
        })
    }
}

fn jobs(rows: Vec<JobRow>) -> StoreResult<Vec<PostgresJob>> {
    rows.into_iter().map(JobRow::into_job).collect()
}

/// How long an export can be downloaded.
pub const EXPORT_DAYS: i64 = 7;

#[async_trait]
impl PostgresJobStore for SqliteStore {
    async fn create_postgres_job(&self, job: &PostgresJob, audit: AuditEntry) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        let (application, environment, resource) = match &job.application {
            Some((id, environment, resource)) => (
                Some(id.to_string()),
                Some(environment.as_str()),
                Some(resource.as_str()),
            ),
            None => (None, None, None),
        };
        sqlx::query(
            "INSERT INTO postgres_jobs (id, tenant_id, workload_id, application_id, environment, \
             resource, kind, format, status, script, bytes, file_name, requested_by, created_at) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?, ?, ?, ?)",
        )
        .bind(job.id.to_string())
        .bind(job.tenant_id.to_string())
        .bind(&job.workload_id)
        .bind(application)
        .bind(environment)
        .bind(resource)
        .bind(&job.kind)
        .bind(&job.format)
        .bind(&job.script)
        .bind(job.bytes.map(|b| i64::try_from(b).unwrap_or(i64::MAX)))
        .bind(&job.file_name)
        .bind(job.requested_by.map(|u| u.to_string()))
        .bind(clock::format(job.created_at))
        .execute(&mut *tx)
        .await
        .map_err(map_conflict)?;
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn postgres_job(&self, tenant: Uuid, id: Uuid) -> StoreResult<Option<PostgresJob>> {
        let row: Option<JobRow> = sqlx::query_as(concat!(
            "SELECT ",
            columns!(),
            " FROM postgres_jobs WHERE tenant_id = ? AND id = ?"
        ))
        .bind(tenant.to_string())
        .bind(id.to_string())
        .fetch_optional(&self.pool)
        .await?;
        row.map(JobRow::into_job).transpose()
    }

    async fn postgres_jobs(
        &self,
        tenant: Uuid,
        workload: &str,
        offset: i64,
        limit: i64,
    ) -> StoreResult<(Vec<PostgresJob>, i64)> {
        let rows: Vec<JobRow> = sqlx::query_as(concat!(
            "SELECT ",
            columns!(),
            " FROM postgres_jobs WHERE tenant_id = ? AND workload_id = ? \
             ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?"
        ))
        .bind(tenant.to_string())
        .bind(workload)
        .bind(limit)
        .bind(offset)
        .fetch_all(&self.pool)
        .await?;
        let total: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM postgres_jobs WHERE tenant_id = ? AND workload_id = ?",
        )
        .bind(tenant.to_string())
        .bind(workload)
        .fetch_one(&self.pool)
        .await?;
        Ok((jobs(rows)?, total))
    }

    async fn latest_postgres_jobs(&self, tenant: Uuid) -> StoreResult<Vec<PostgresJob>> {
        let rows: Vec<JobRow> = sqlx::query_as(concat!(
            "SELECT ",
            columns!(),
            " FROM postgres_jobs j WHERE tenant_id = ? AND NOT EXISTS \
             (SELECT 1 FROM postgres_jobs n WHERE n.workload_id = j.workload_id \
             AND n.kind = j.kind AND (n.created_at > j.created_at \
             OR (n.created_at = j.created_at AND n.id > j.id)))"
        ))
        .bind(tenant.to_string())
        .fetch_all(&self.pool)
        .await?;
        jobs(rows)
    }

    async fn claim_postgres_jobs(
        &self,
        node: Uuid,
        restart: bool,
    ) -> StoreResult<Vec<PostgresJob>> {
        let mut tx = self.pool.begin_write().await?;
        let rows: Vec<JobRow> = sqlx::query_as(concat!(
            "SELECT ",
            columns!(),
            " FROM postgres_jobs WHERE (status = 'pending' AND workload_id IN \
             (SELECT id FROM runner_workloads WHERE node_id = ?1 \
             UNION SELECT workload_id FROM postgres_instances WHERE node_id = ?1)) \
             OR (?2 = 1 AND status = 'running' AND node_id = ?1) ORDER BY created_at, id"
        ))
        .bind(node.to_string())
        .bind(restart)
        .fetch_all(&mut *tx)
        .await?;
        let now = clock::format(clock::now());
        for row in rows.iter().filter(|r| r.status == "pending") {
            sqlx::query(
                "UPDATE postgres_jobs SET status = 'running', node_id = ?, started_at = ? \
                 WHERE id = ?",
            )
            .bind(node.to_string())
            .bind(&now)
            .bind(&row.id)
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        jobs(rows)
    }

    async fn finish_postgres_job(
        &self,
        node: Uuid,
        id: Uuid,
        error: Option<&str>,
        bytes: Option<u64>,
    ) -> StoreResult<bool> {
        let now = clock::now();
        let expires = clock::format(now + time::Duration::days(EXPORT_DAYS));
        let changed = sqlx::query(
            "UPDATE postgres_jobs SET status = ?, message = ?, finished_at = ?, \
             bytes = CASE WHEN kind = 'export' THEN ? ELSE bytes END, \
             expires_at = CASE WHEN kind = 'export' AND ? IS NULL THEN ? END \
             WHERE id = ? AND node_id = ? AND status = 'running'",
        )
        .bind(if error.is_some() {
            "failed"
        } else {
            "succeeded"
        })
        .bind(error)
        .bind(clock::format(now))
        .bind(bytes.map(|b| i64::try_from(b).unwrap_or(i64::MAX)))
        .bind(error)
        .bind(expires)
        .bind(id.to_string())
        .bind(node.to_string())
        .execute(&self.pool)
        .await?
        .rows_affected();
        Ok(changed > 0)
    }

    async fn fail_stale_postgres_jobs(
        &self,
        queued_before: OffsetDateTime,
        started_before: OffsetDateTime,
    ) -> StoreResult<u64> {
        let now = clock::format(clock::now());
        let queued = sqlx::query(
            "UPDATE postgres_jobs SET status = 'failed', finished_at = ?, message = \
             'no runner took the job (is the instance running, is its runner up to date?)' \
             WHERE status = 'pending' AND created_at < ?",
        )
        .bind(&now)
        .bind(clock::format(queued_before))
        .execute(&self.pool)
        .await?
        .rows_affected();
        let running = sqlx::query(
            "UPDATE postgres_jobs SET status = 'failed', finished_at = ?, message = \
             'the runner did not report a result in time' \
             WHERE status = 'running' AND started_at < ?",
        )
        .bind(&now)
        .bind(clock::format(started_before))
        .execute(&self.pool)
        .await?
        .rows_affected();
        Ok(queued + running)
    }

    async fn removable_postgres_files(&self, now: OffsetDateTime) -> StoreResult<Vec<PostgresJob>> {
        let rows: Vec<JobRow> = sqlx::query_as(concat!(
            "SELECT ",
            columns!(),
            " FROM postgres_jobs WHERE file_removed = 0 AND ( \
             (kind = 'import' AND status IN ('succeeded', 'failed')) \
             OR (kind = 'export' AND status = 'failed') \
             OR (kind = 'export' AND expires_at < ?))"
        ))
        .bind(clock::format(now))
        .fetch_all(&self.pool)
        .await?;
        jobs(rows)
    }

    async fn postgres_file_removed(&self, id: Uuid) -> StoreResult<()> {
        sqlx::query("UPDATE postgres_jobs SET file_removed = 1 WHERE id = ?")
            .bind(id.to_string())
            .execute(&self.pool)
            .await?;
        Ok(())
    }
}
