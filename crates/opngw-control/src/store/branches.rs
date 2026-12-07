//! Branches of preview environments (ADR-0120 and its addendum): one per SQLite database,
//! PostgreSQL instance, bucket and sign-in resource of a preview, made from the base environment's
//! resource at the preview's first deployment and removed with the preview.

use async_trait::async_trait;
use opngw_core::manifest::BranchMode;
use sqlx::FromRow;
use time::OffsetDateTime;
use uuid::Uuid;

use super::sqlite::{append_audit, opt_ts, opt_uuid, ts, uuid};
use super::{SqliteStore, StoreError, StoreResult};
use crate::audit::AuditEntry;
use crate::clock;

/// Status of a branch.
pub mod status {
    /// Planned; nothing copied yet.
    pub const PENDING: &str = "pending";
    /// The copy runs (PostgreSQL jobs, SQLite schema).
    pub const COPYING: &str = "copying";
    /// The preview may use it.
    pub const READY: &str = "ready";
    /// The copy failed (`message`); tried again with the preview's next deployment.
    pub const FAILED: &str = "failed";
    /// Its preview is being removed (PostgreSQL: the drop job runs).
    pub const REMOVING: &str = "removing";
}

/// The branch of one database resource of a preview environment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DatabaseBranch {
    pub application_id: Uuid,
    /// The application's tenant (read only; not stored with the branch).
    pub tenant_id: Uuid,
    /// The preview environment.
    pub environment: String,
    pub resource: String,
    /// `sqlite`, `postgres`, `bucket` or `oidc`.
    pub kind: String,
    pub mode: BranchMode,
    /// The environment it was branched from.
    pub source_environment: String,
    /// The base's SQLite database id, PostgreSQL workload id, bucket name or user directory id;
    /// none: the base had none (the branch starts empty).
    pub source_id: Option<String>,
    /// The preview's own bucket name, user directory id (`empty`) or client id (`shared`): what
    /// the removal deletes.
    pub target_id: Option<String>,
    /// Buckets: the last key copied so far (the copy goes on after it).
    pub cursor: Option<String>,
    /// See [`status`].
    pub status: String,
    pub message: Option<String>,
    pub export_job: Option<Uuid>,
    pub import_job: Option<Uuid>,
    pub drop_job: Option<Uuid>,
    /// Size of the copied dump (PostgreSQL).
    pub bytes: Option<u64>,
    pub created_at: OffsetDateTime,
    /// When the branch's data was taken (PostgreSQL: the start of `pg_dump`; SQLite: when the
    /// branch was first served).
    pub branched_at: Option<OffsetDateTime>,
    pub updated_at: OffsetDateTime,
}

impl DatabaseBranch {
    /// Whether the preview may use it.
    #[must_use]
    pub fn ready(&self) -> bool {
        self.status == status::READY
    }
}

#[async_trait]
pub trait BranchStore: Send + Sync + std::fmt::Debug {
    /// Records the branches of a preview's first deployment: rows that do not exist yet are
    /// inserted (each audited with `audit` and the branch), failed ones go back to `pending` with their jobs cleared. Returns the
    /// branches of the environment afterwards.
    async fn plan_branches(
        &self,
        branches: &[DatabaseBranch],
        audit: AuditEntry,
    ) -> StoreResult<Vec<DatabaseBranch>>;
    /// The branches of an application (every preview), by environment and resource.
    async fn app_branches(&self, application: Uuid) -> StoreResult<Vec<DatabaseBranch>>;
    /// How many environments of an application other than `except` have branches.
    async fn branched_environments(&self, application: Uuid, except: &str) -> StoreResult<u64>;
    /// Stores the status, message, jobs, size and times of a branch.
    async fn update_branch(&self, branch: &DatabaseBranch) -> StoreResult<()>;
    /// Branches of removed previews whose drop is still running, of every application.
    async fn removing_branches(&self) -> StoreResult<Vec<DatabaseBranch>>;
    /// Branches still being made (`pending` or `copying`), of every application.
    async fn open_branches(&self) -> StoreResult<Vec<DatabaseBranch>>;
    /// The application, environment and resource a SQLite database is linked to, if any.
    async fn database_resource(
        &self,
        database: Uuid,
    ) -> StoreResult<Option<(Uuid, String, String)>>;
    /// [`Self::database_resource`] of several databases in one query (a page of them); databases
    /// without a link are left out.
    async fn database_resources(
        &self,
        databases: &[Uuid],
    ) -> StoreResult<std::collections::BTreeMap<Uuid, (Uuid, String, String)>>;
    /// Removes the remaining branch records of an environment (PostgreSQL, once its backups
    /// are gone).
    async fn delete_branches(&self, application: Uuid, environment: &str) -> StoreResult<()>;
    /// Removes the branch records of one kind of an environment (buckets and sign-in resources,
    /// once they are deleted).
    async fn delete_branches_of_kind(
        &self,
        application: Uuid,
        environment: &str,
        kind: &str,
    ) -> StoreResult<()>;
    /// The user directories previews own (sign-in branches `empty` with a directory), of a
    /// tenant: they do not count against its limit of directories.
    async fn preview_directories(&self, tenant: Uuid) -> StoreResult<Vec<Uuid>>;
    /// Removes every database linked to an environment (SQLite branches, KV namespaces, queues)
    /// with their tokens and links, and its SQLite branch records; database nodes delete the
    /// files and their backups. Returns the removed database ids.
    async fn remove_environment_databases(
        &self,
        tenant: Uuid,
        application: Uuid,
        environment: &str,
        audit: AuditEntry,
    ) -> StoreResult<Vec<Uuid>>;
}

#[derive(FromRow)]
struct BranchRow {
    application_id: String,
    tenant_id: String,
    environment: String,
    resource: String,
    kind: String,
    mode: String,
    source_environment: String,
    source_id: Option<String>,
    status: String,
    message: Option<String>,
    export_job: Option<String>,
    import_job: Option<String>,
    drop_job: Option<String>,
    bytes: Option<i64>,
    created_at: String,
    branched_at: Option<String>,
    updated_at: String,
    target_id: Option<String>,
    cursor: Option<String>,
}

macro_rules! columns {
    () => {
        "application_id, (SELECT tenant_id FROM applications a WHERE a.id = application_id) \
         AS tenant_id, environment, resource, kind, mode, source_environment, \
         source_id, status, message, export_job, import_job, drop_job, bytes, created_at, \
         branched_at, updated_at, target_id, cursor"
    };
}

fn mode(text: &str) -> StoreResult<BranchMode> {
    match text {
        "schema" => Ok(BranchMode::Schema),
        "copy" => Ok(BranchMode::Copy),
        "empty" => Ok(BranchMode::Empty),
        "shared" => Ok(BranchMode::Shared),
        other => Err(StoreError::Corrupt(format!("branch mode {other}"))),
    }
}

impl BranchRow {
    fn into_branch(self) -> StoreResult<DatabaseBranch> {
        Ok(DatabaseBranch {
            application_id: uuid(&self.application_id)?,
            tenant_id: uuid(&self.tenant_id)?,
            environment: self.environment,
            resource: self.resource,
            kind: self.kind,
            mode: mode(&self.mode)?,
            source_environment: self.source_environment,
            source_id: self.source_id,
            target_id: self.target_id,
            cursor: self.cursor,
            status: self.status,
            message: self.message,
            export_job: opt_uuid(self.export_job.as_deref())?,
            import_job: opt_uuid(self.import_job.as_deref())?,
            drop_job: opt_uuid(self.drop_job.as_deref())?,
            bytes: self
                .bytes
                .map(|b| u64::try_from(b).map_err(|_| StoreError::Corrupt(format!("bytes {b}"))))
                .transpose()?,
            created_at: ts(&self.created_at)?,
            branched_at: opt_ts(self.branched_at.as_deref())?,
            updated_at: ts(&self.updated_at)?,
        })
    }
}

fn branches(rows: Vec<BranchRow>) -> StoreResult<Vec<DatabaseBranch>> {
    rows.into_iter().map(BranchRow::into_branch).collect()
}

fn opt_text(id: Option<Uuid>) -> Option<String> {
    id.map(|id| id.to_string())
}

#[async_trait]
impl BranchStore for SqliteStore {
    async fn plan_branches(
        &self,
        planned: &[DatabaseBranch],
        audit: AuditEntry,
    ) -> StoreResult<Vec<DatabaseBranch>> {
        let Some(first) = planned.first() else {
            return Ok(Vec::new());
        };
        let now = clock::format(clock::now());
        let mut tx = self.pool.begin_write().await?;
        for b in planned {
            let inserted = sqlx::query(
                "INSERT INTO database_branches (application_id, environment, resource, kind, \
                 mode, source_environment, source_id, status, message, created_at, branched_at, \
                 updated_at, target_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) \
                 ON CONFLICT (application_id, environment, resource) DO NOTHING",
            )
            .bind(b.application_id.to_string())
            .bind(&b.environment)
            .bind(&b.resource)
            .bind(&b.kind)
            .bind(b.mode.as_str())
            .bind(&b.source_environment)
            .bind(&b.source_id)
            .bind(&b.status)
            .bind(&b.message)
            .bind(&now)
            .bind(b.branched_at.map(clock::format))
            .bind(&now)
            .bind(&b.target_id)
            .execute(&mut *tx)
            .await?
            .rows_affected();
            if inserted == 1 {
                let entry = audit.clone().after(serde_json::json!({
                    "environment": b.environment,
                    "resource": b.resource,
                    "kind": b.kind,
                    "mode": b.mode.as_str(),
                    "source_environment": b.source_environment,
                    "source": b.source_id,
                }));
                append_audit(&mut tx, entry).await?;
            } else {
                sqlx::query(
                    "UPDATE database_branches SET status = 'pending', message = NULL, \
                     export_job = NULL, import_job = NULL, cursor = NULL, bytes = NULL, \
                     updated_at = ? \
                     WHERE application_id = ? AND environment = ? AND resource = ? \
                     AND status = 'failed'",
                )
                .bind(&now)
                .bind(b.application_id.to_string())
                .bind(&b.environment)
                .bind(&b.resource)
                .execute(&mut *tx)
                .await?;
            }
        }
        let rows: Vec<BranchRow> = sqlx::query_as(concat!(
            "SELECT ",
            columns!(),
            " FROM database_branches WHERE application_id = ? AND environment = ? \
             ORDER BY resource"
        ))
        .bind(first.application_id.to_string())
        .bind(&first.environment)
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;
        branches(rows)
    }

    async fn app_branches(&self, application: Uuid) -> StoreResult<Vec<DatabaseBranch>> {
        let rows: Vec<BranchRow> = sqlx::query_as(concat!(
            "SELECT ",
            columns!(),
            " FROM database_branches WHERE application_id = ? \
             ORDER BY environment, resource"
        ))
        .bind(application.to_string())
        .fetch_all(&self.pool)
        .await?;
        branches(rows)
    }

    async fn branched_environments(&self, application: Uuid, except: &str) -> StoreResult<u64> {
        let count: i64 = sqlx::query_scalar(
            "SELECT COUNT(DISTINCT environment) FROM database_branches \
             WHERE application_id = ? AND environment <> ?",
        )
        .bind(application.to_string())
        .bind(except)
        .fetch_one(&self.pool)
        .await?;
        Ok(u64::try_from(count).unwrap_or(0))
    }

    async fn update_branch(&self, b: &DatabaseBranch) -> StoreResult<()> {
        sqlx::query(
            "UPDATE database_branches SET status = ?, message = ?, export_job = ?, \
             import_job = ?, drop_job = ?, bytes = ?, branched_at = ?, updated_at = ?, \
             target_id = ?, cursor = ? WHERE application_id = ? AND environment = ? \
             AND resource = ?",
        )
        .bind(&b.status)
        .bind(&b.message)
        .bind(opt_text(b.export_job))
        .bind(opt_text(b.import_job))
        .bind(opt_text(b.drop_job))
        .bind(b.bytes.and_then(|b| i64::try_from(b).ok()))
        .bind(b.branched_at.map(clock::format))
        .bind(clock::format(clock::now()))
        .bind(&b.target_id)
        .bind(&b.cursor)
        .bind(b.application_id.to_string())
        .bind(&b.environment)
        .bind(&b.resource)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn removing_branches(&self) -> StoreResult<Vec<DatabaseBranch>> {
        let rows: Vec<BranchRow> = sqlx::query_as(concat!(
            "SELECT ",
            columns!(),
            " FROM database_branches WHERE status = 'removing' \
             ORDER BY application_id, environment, resource"
        ))
        .fetch_all(&self.pool)
        .await?;
        branches(rows)
    }

    async fn open_branches(&self) -> StoreResult<Vec<DatabaseBranch>> {
        let rows: Vec<BranchRow> = sqlx::query_as(concat!(
            "SELECT ",
            columns!(),
            " FROM database_branches WHERE status IN ('pending', 'copying') \
             ORDER BY application_id, environment, resource"
        ))
        .fetch_all(&self.pool)
        .await?;
        branches(rows)
    }

    async fn database_resource(
        &self,
        database: Uuid,
    ) -> StoreResult<Option<(Uuid, String, String)>> {
        let row: Option<(String, String, String)> = sqlx::query_as(
            "SELECT application_id, environment, resource FROM application_databases \
             WHERE database_id = ? ORDER BY environment, resource LIMIT 1",
        )
        .bind(database.to_string())
        .fetch_optional(&self.pool)
        .await?;
        row.map(|(application, environment, resource)| {
            Ok((uuid(&application)?, environment, resource))
        })
        .transpose()
    }

    async fn database_resources(
        &self,
        databases: &[Uuid],
    ) -> StoreResult<std::collections::BTreeMap<Uuid, (Uuid, String, String)>> {
        let mut out = std::collections::BTreeMap::new();
        if databases.is_empty() {
            return Ok(out);
        }
        let marks = vec!["?"; databases.len()].join(", ");
        let mut query =
            sqlx::query_as::<_, (String, String, String, String)>(sqlx::AssertSqlSafe(format!(
                "SELECT database_id, application_id, environment, resource \
                 FROM application_databases WHERE database_id IN ({marks}) \
                 ORDER BY database_id, environment, resource"
            )));
        for id in databases {
            query = query.bind(id.to_string());
        }
        for (database, application, environment, resource) in query.fetch_all(&self.pool).await? {
            // The first link by environment and resource, as `database_resource` picks it.
            if let std::collections::btree_map::Entry::Vacant(slot) = out.entry(uuid(&database)?) {
                slot.insert((uuid(&application)?, environment, resource));
            }
        }
        Ok(out)
    }

    async fn delete_branches(&self, application: Uuid, environment: &str) -> StoreResult<()> {
        sqlx::query("DELETE FROM database_branches WHERE application_id = ? AND environment = ?")
            .bind(application.to_string())
            .bind(environment)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    async fn delete_branches_of_kind(
        &self,
        application: Uuid,
        environment: &str,
        kind: &str,
    ) -> StoreResult<()> {
        sqlx::query(
            "DELETE FROM database_branches WHERE application_id = ? AND environment = ? \
             AND kind = ?",
        )
        .bind(application.to_string())
        .bind(environment)
        .bind(kind)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn preview_directories(&self, tenant: Uuid) -> StoreResult<Vec<Uuid>> {
        let ids: Vec<String> = sqlx::query_scalar(
            "SELECT b.target_id FROM database_branches b \
             JOIN applications a ON a.id = b.application_id \
             WHERE a.tenant_id = ? AND b.kind = 'oidc' AND b.mode = 'empty' \
             AND b.target_id IS NOT NULL",
        )
        .bind(tenant.to_string())
        .fetch_all(&self.pool)
        .await?;
        Ok(ids.iter().filter_map(|id| id.parse().ok()).collect())
    }

    async fn remove_environment_databases(
        &self,
        tenant: Uuid,
        application: Uuid,
        environment: &str,
        audit: AuditEntry,
    ) -> StoreResult<Vec<Uuid>> {
        let mut tx = self.pool.begin_write().await?;
        let linked: Vec<(String,)> = sqlx::query_as(
            "SELECT database_id FROM application_databases \
             WHERE application_id = ? AND environment = ?",
        )
        .bind(application.to_string())
        .bind(environment)
        .fetch_all(&mut *tx)
        .await?;
        let mut removed = Vec::new();
        for (id,) in linked {
            // Only the tenant's own databases; tokens go with them (ON DELETE CASCADE).
            let n = sqlx::query("DELETE FROM databases WHERE tenant_id = ? AND id = ?")
                .bind(tenant.to_string())
                .bind(&id)
                .execute(&mut *tx)
                .await?
                .rows_affected();
            if n == 1 {
                removed.push(uuid(&id)?);
            }
        }
        sqlx::query(
            "DELETE FROM application_databases WHERE application_id = ? AND environment = ?",
        )
        .bind(application.to_string())
        .bind(environment)
        .execute(&mut *tx)
        .await?;
        let branches = sqlx::query(
            "DELETE FROM database_branches WHERE application_id = ? AND environment = ? \
             AND kind = 'sqlite'",
        )
        .bind(application.to_string())
        .bind(environment)
        .execute(&mut *tx)
        .await?
        .rows_affected();
        if branches > 0 || !removed.is_empty() {
            let audit = audit.after(serde_json::json!({
                "environment": environment,
                "databases": removed,
                "branches": branches,
            }));
            append_audit(&mut tx, audit).await?;
        }
        tx.commit().await?;
        Ok(removed)
    }
}
