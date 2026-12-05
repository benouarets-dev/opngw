//! Backups of Durable Objects (ADR-0092): the schedule's state and requests on `object_storage`,
//! and the backups the runners reported.

use async_trait::async_trait;
use time::OffsetDateTime;
use uuid::Uuid;

use super::sqlite::{append_audit, ts, uuid};
use super::{SqliteStore, StoreError, StoreResult};
use crate::audit::AuditEntry;
use crate::clock;

/// An environment's object storage: its runner, the backup schedule's state and a restore.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObjectStorage {
    pub node: Uuid,
    pub created_at: OffsetDateTime,
    /// A backup requested through the API and not answered yet: its id and time.
    pub backup_request: Option<(Uuid, OffsetDateTime)>,
    /// The runner's last answer.
    pub backup_checked_at: Option<OffsetDateTime>,
    pub backup_error: Option<String>,
    pub restore: Option<ObjectRestore>,
}

/// The environment's last requested restore; carried by every later deployment while it is
/// pending.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObjectRestore {
    pub id: Uuid,
    /// The backup's id (unix milliseconds).
    pub backup: i64,
    pub requested_at: OffsetDateTime,
    pub state: ObjectRestoreState,
    /// Why it failed.
    pub error: Option<String>,
    /// When the runner reported it applied or failed.
    pub finished_at: Option<OffsetDateTime>,
}

impl ObjectRestore {
    /// A new request.
    #[must_use]
    pub const fn requested(id: Uuid, backup: i64, at: OffsetDateTime) -> Self {
        Self {
            id,
            backup,
            requested_at: at,
            state: ObjectRestoreState::Pending,
            error: None,
            finished_at: None,
        }
    }
}

/// Where a restore stands (ADR-0092 addendum).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObjectRestoreState {
    /// Requested; the runner applies it before the object host's next generation starts.
    Pending,
    /// The backup is in place.
    Applied,
    /// The runner could not put it in place; the deployment that carried it failed.
    Failed,
}

impl ObjectRestoreState {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Applied => "applied",
            Self::Failed => "failed",
        }
    }

    fn parse(value: Option<&str>) -> Self {
        match value {
            Some("applied") => Self::Applied,
            Some("failed") => Self::Failed,
            _ => Self::Pending,
        }
    }
}

/// A Durable Object namespace an environment takes over from another application's storage
/// (ADR-0134 §2), copied from `backup` of the source's environment of the same name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObjectTransfer {
    pub id: Uuid,
    pub unique_key: String,
    pub source: Uuid,
    /// The source environment's backup (unix ms); 0 when there was nothing to copy.
    pub backup: i64,
    pub state: ObjectRestoreState,
    pub error: Option<String>,
}

/// An environment whose backup is due on its runner.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObjectBackupDue {
    pub tenant: Uuid,
    pub application: Uuid,
    pub environment: String,
    pub request: Option<Uuid>,
}

/// A backup a runner wrote.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObjectBackup {
    /// Unix milliseconds of its manifest.
    pub id: i64,
    pub node: Uuid,
    pub files: u64,
    pub bytes: u64,
    pub uploaded_bytes: u64,
    pub request: Option<Uuid>,
}

/// What a runner answered for a due environment.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ObjectBackupOutcome {
    pub request: Option<Uuid>,
    /// The backup written; `None` when nothing changed or it failed.
    pub backup: Option<ObjectBackup>,
    pub error: Option<String>,
    /// Backups removed by retention.
    pub removed: Vec<i64>,
}

#[async_trait]
pub trait ObjectBackupStore: Send + Sync + std::fmt::Debug {
    /// The environment's object storage, if it ever had Durable Objects.
    async fn object_storage_info(
        &self,
        application: Uuid,
        environment: &str,
    ) -> StoreResult<Option<ObjectStorage>>;
    /// Records a backup request; `NotFound` without object storage.
    async fn request_object_backup(
        &self,
        (application, environment): (Uuid, &str),
        (id, at): (Uuid, OffsetDateTime),
        audit: AuditEntry,
    ) -> StoreResult<()>;
    /// Environments pinned to `node` with a request, or whose last answer is `interval` old
    /// (none without an interval).
    async fn object_backups_due(
        &self,
        node: Uuid,
        now: OffsetDateTime,
        interval: Option<time::Duration>,
    ) -> StoreResult<Vec<ObjectBackupDue>>;
    /// Records a runner's answer for an environment pinned to it (ignored otherwise): the time,
    /// the error, the backup written and the ones removed; a request it answers is cleared.
    async fn record_object_backup(
        &self,
        (node, application, environment): (Uuid, Uuid, &str),
        outcome: &ObjectBackupOutcome,
        now: OffsetDateTime,
    ) -> StoreResult<()>;
    /// Backups of an environment, newest first; with `before`, only older ones.
    async fn object_backups(
        &self,
        (application, environment): (Uuid, &str),
        before: Option<i64>,
        limit: i64,
    ) -> StoreResult<Vec<ObjectBackup>>;
    /// Records a restore (`None` clears one) and, with `node`, pins the environment's storage to
    /// that runner; `NotFound` without object storage.
    async fn request_object_restore(
        &self,
        (application, environment): (Uuid, &str),
        restore: Option<&ObjectRestore>,
        node: Option<Uuid>,
        audit: AuditEntry,
    ) -> StoreResult<()>;
    /// Records what the runner `node` reported for the restore `id` of an environment pinned to
    /// it: applied (`error` `None`) or failed. Ignored for another restore, another runner, or one
    /// already applied; whether it changed anything.
    async fn record_object_restore(
        &self,
        (node, application, environment): (Uuid, Uuid, &str),
        id: Uuid,
        error: Option<&str>,
        now: OffsetDateTime,
    ) -> StoreResult<bool>;
    /// The namespaces an environment took or takes over from other applications (ADR-0134 §2).
    async fn object_transfers(
        &self,
        application: Uuid,
        environment: &str,
    ) -> StoreResult<Vec<ObjectTransfer>>;
    /// Records a transfer, replacing an earlier one of the same namespace (a failed one).
    async fn request_object_transfer(
        &self,
        (application, environment): (Uuid, &str),
        transfer: &ObjectTransfer,
        now: OffsetDateTime,
    ) -> StoreResult<()>;
    /// Records what a runner reported for the transfer `id`: applied (`error` `None`) or failed;
    /// ignored for an applied one. Whether it changed anything.
    async fn record_object_transfer(
        &self,
        (application, environment): (Uuid, &str),
        id: Uuid,
        error: Option<&str>,
        now: OffsetDateTime,
    ) -> StoreResult<bool>;
}

type StorageRow = (
    String,
    String,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<i64>,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
);

type BackupRow = (i64, String, i64, i64, i64, Option<String>);

fn backup_row((id, node, files, bytes, uploaded, request): BackupRow) -> StoreResult<ObjectBackup> {
    let count = |n: i64| u64::try_from(n).unwrap_or(0);
    Ok(ObjectBackup {
        id,
        node: uuid(&node)?,
        files: count(files),
        bytes: count(bytes),
        uploaded_bytes: count(uploaded),
        request: request.as_deref().map(uuid).transpose()?,
    })
}

#[async_trait]
impl ObjectBackupStore for SqliteStore {
    async fn object_storage_info(
        &self,
        application: Uuid,
        environment: &str,
    ) -> StoreResult<Option<ObjectStorage>> {
        let row: Option<StorageRow> = sqlx::query_as(
            "SELECT node_id, created_at, backup_request, backup_requested_at, backup_checked_at, \
             backup_error, restore_id, restore_backup, restore_requested_at, restore_state, \
             restore_error, restore_finished_at \
             FROM object_storage WHERE application_id = ? AND environment = ?",
        )
        .bind(application.to_string())
        .bind(environment)
        .fetch_optional(&self.pool)
        .await?;
        let Some((
            node,
            created,
            request,
            requested,
            checked,
            error,
            restore,
            backup,
            at,
            state,
            restore_error,
            finished,
        )) = row
        else {
            return Ok(None);
        };
        let backup_request = match (request, requested) {
            (Some(id), Some(at)) => Some((uuid(&id)?, ts(&at)?)),
            _ => None,
        };
        let restore = match (restore, backup, at) {
            (Some(id), Some(backup), Some(at)) => Some(ObjectRestore {
                id: uuid(&id)?,
                backup,
                requested_at: ts(&at)?,
                state: ObjectRestoreState::parse(state.as_deref()),
                error: restore_error,
                finished_at: finished.as_deref().map(ts).transpose()?,
            }),
            _ => None,
        };
        Ok(Some(ObjectStorage {
            node: uuid(&node)?,
            created_at: ts(&created)?,
            backup_request,
            backup_checked_at: checked.as_deref().map(ts).transpose()?,
            backup_error: error,
            restore,
        }))
    }

    async fn request_object_backup(
        &self,
        (application, environment): (Uuid, &str),
        (id, at): (Uuid, OffsetDateTime),
        audit: AuditEntry,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let n = sqlx::query(
            "UPDATE object_storage SET backup_request = ?, backup_requested_at = ? \
             WHERE application_id = ? AND environment = ?",
        )
        .bind(id.to_string())
        .bind(clock::format(at))
        .bind(application.to_string())
        .bind(environment)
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

    async fn object_backups_due(
        &self,
        node: Uuid,
        now: OffsetDateTime,
        interval: Option<time::Duration>,
    ) -> StoreResult<Vec<ObjectBackupDue>> {
        // Without an interval only requests are due: a cutoff before every answer.
        let cutoff = interval.map_or_else(
            || "0000".to_owned(),
            |interval| clock::format(now - interval),
        );
        let rows: Vec<(String, String, String, Option<String>)> = sqlx::query_as(
            "SELECT tenant_id, application_id, environment, backup_request FROM object_storage \
             WHERE node_id = ? AND (backup_request IS NOT NULL \
             OR (? AND (backup_checked_at IS NULL OR backup_checked_at <= ?))) \
             ORDER BY application_id, environment",
        )
        .bind(node.to_string())
        .bind(interval.is_some())
        .bind(cutoff)
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter()
            .map(|(tenant, application, environment, request)| {
                Ok(ObjectBackupDue {
                    tenant: uuid(&tenant)?,
                    application: uuid(&application)?,
                    environment,
                    request: request.as_deref().map(uuid).transpose()?,
                })
            })
            .collect()
    }

    async fn record_object_backup(
        &self,
        (node, application, environment): (Uuid, Uuid, &str),
        outcome: &ObjectBackupOutcome,
        now: OffsetDateTime,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let n = sqlx::query(
            "UPDATE object_storage SET backup_checked_at = ?, backup_error = ? \
             WHERE application_id = ? AND environment = ? AND node_id = ?",
        )
        .bind(clock::format(now))
        .bind(outcome.error.as_deref())
        .bind(application.to_string())
        .bind(environment)
        .bind(node.to_string())
        .execute(&mut *tx)
        .await?
        .rows_affected();
        if n == 0 {
            // Not (or no longer) this runner's environment.
            return Ok(());
        }
        if let Some(request) = outcome.request {
            sqlx::query(
                "UPDATE object_storage SET backup_request = NULL, backup_requested_at = NULL \
                 WHERE application_id = ? AND environment = ? AND backup_request = ?",
            )
            .bind(application.to_string())
            .bind(environment)
            .bind(request.to_string())
            .execute(&mut *tx)
            .await?;
        }
        if let Some(b) = &outcome.backup {
            let count = |n: u64| i64::try_from(n).unwrap_or(i64::MAX);
            sqlx::query(
                "INSERT INTO object_backups (application_id, environment, taken_ms, node_id, \
                 files, bytes, uploaded_bytes, request_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?) \
                 ON CONFLICT DO NOTHING",
            )
            .bind(application.to_string())
            .bind(environment)
            .bind(b.id)
            .bind(node.to_string())
            .bind(count(b.files))
            .bind(count(b.bytes))
            .bind(count(b.uploaded_bytes))
            .bind(b.request.map(|r| r.to_string()))
            .execute(&mut *tx)
            .await?;
        }
        for removed in &outcome.removed {
            sqlx::query(
                "DELETE FROM object_backups WHERE application_id = ? AND environment = ? \
                 AND taken_ms = ?",
            )
            .bind(application.to_string())
            .bind(environment)
            .bind(removed)
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        Ok(())
    }

    async fn object_backups(
        &self,
        (application, environment): (Uuid, &str),
        before: Option<i64>,
        limit: i64,
    ) -> StoreResult<Vec<ObjectBackup>> {
        let rows: Vec<BackupRow> = sqlx::query_as(
            "SELECT taken_ms, node_id, files, bytes, uploaded_bytes, request_id \
             FROM object_backups WHERE application_id = ? AND environment = ? AND taken_ms < ? \
             ORDER BY taken_ms DESC LIMIT ?",
        )
        .bind(application.to_string())
        .bind(environment)
        .bind(before.unwrap_or(i64::MAX))
        .bind(limit)
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter().map(backup_row).collect()
    }

    async fn request_object_restore(
        &self,
        (application, environment): (Uuid, &str),
        restore: Option<&ObjectRestore>,
        node: Option<Uuid>,
        audit: AuditEntry,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let n = sqlx::query(
            "UPDATE object_storage SET restore_id = ?, restore_backup = ?, \
             restore_requested_at = ?, restore_state = ?, restore_error = NULL, \
             restore_finished_at = NULL, node_id = COALESCE(?, node_id), \
             backup_checked_at = CASE WHEN ? IS NULL THEN backup_checked_at ELSE NULL END, \
             backup_error = CASE WHEN ? IS NULL THEN backup_error ELSE NULL END \
             WHERE application_id = ? AND environment = ?",
        )
        .bind(restore.map(|r| r.id.to_string()))
        .bind(restore.map(|r| r.backup))
        .bind(restore.map(|r| clock::format(r.requested_at)))
        .bind(restore.map(|r| r.state.as_str()))
        .bind(node.map(|n| n.to_string()))
        .bind(node.map(|n| n.to_string()))
        .bind(node.map(|n| n.to_string()))
        .bind(application.to_string())
        .bind(environment)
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

    async fn record_object_restore(
        &self,
        (node, application, environment): (Uuid, Uuid, &str),
        id: Uuid,
        error: Option<&str>,
        now: OffsetDateTime,
    ) -> StoreResult<bool> {
        let state = if error.is_some() {
            ObjectRestoreState::Failed
        } else {
            ObjectRestoreState::Applied
        };
        // A failed restore can still be applied (a retry raced the report); an applied one stays.
        let n = sqlx::query(
            "UPDATE object_storage SET restore_state = ?, restore_error = ?, \
             restore_finished_at = ? \
             WHERE application_id = ? AND environment = ? AND node_id = ? AND restore_id = ? \
             AND COALESCE(restore_state, 'pending') <> 'applied' \
             AND (COALESCE(restore_state, 'pending') <> ? OR restore_error IS NOT ?)",
        )
        .bind(state.as_str())
        .bind(error)
        .bind(clock::format(now))
        .bind(application.to_string())
        .bind(environment)
        .bind(node.to_string())
        .bind(id.to_string())
        .bind(state.as_str())
        .bind(error)
        .execute(&self.pool)
        .await?
        .rows_affected();
        Ok(n > 0)
    }

    async fn object_transfers(
        &self,
        application: Uuid,
        environment: &str,
    ) -> StoreResult<Vec<ObjectTransfer>> {
        let rows: Vec<(String, String, String, i64, String, Option<String>)> = sqlx::query_as(
            "SELECT id, unique_key, source_application_id, backup_ms, state, error \
             FROM object_transfers WHERE application_id = ? AND environment = ? \
             ORDER BY unique_key",
        )
        .bind(application.to_string())
        .bind(environment)
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter()
            .map(|(id, unique_key, source, backup, state, error)| {
                Ok(ObjectTransfer {
                    id: uuid(&id)?,
                    unique_key,
                    source: uuid(&source)?,
                    backup,
                    state: ObjectRestoreState::parse(Some(&state)),
                    error,
                })
            })
            .collect()
    }

    async fn request_object_transfer(
        &self,
        (application, environment): (Uuid, &str),
        transfer: &ObjectTransfer,
        now: OffsetDateTime,
    ) -> StoreResult<()> {
        let finished = (transfer.state != ObjectRestoreState::Pending).then(|| clock::format(now));
        sqlx::query(
            "INSERT INTO object_transfers (id, application_id, environment, unique_key, \
             source_application_id, backup_ms, state, error, requested_at, finished_at) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?) \
             ON CONFLICT (application_id, environment, unique_key) DO UPDATE SET \
             id = excluded.id, source_application_id = excluded.source_application_id, \
             backup_ms = excluded.backup_ms, state = excluded.state, error = excluded.error, \
             requested_at = excluded.requested_at, finished_at = excluded.finished_at",
        )
        .bind(transfer.id.to_string())
        .bind(application.to_string())
        .bind(environment)
        .bind(&transfer.unique_key)
        .bind(transfer.source.to_string())
        .bind(transfer.backup)
        .bind(transfer.state.as_str())
        .bind(transfer.error.as_deref())
        .bind(clock::format(now))
        .bind(finished)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn record_object_transfer(
        &self,
        (application, environment): (Uuid, &str),
        id: Uuid,
        error: Option<&str>,
        now: OffsetDateTime,
    ) -> StoreResult<bool> {
        let state = if error.is_some() {
            ObjectRestoreState::Failed
        } else {
            ObjectRestoreState::Applied
        };
        let n = sqlx::query(
            "UPDATE object_transfers SET state = ?, error = ?, finished_at = ? \
             WHERE id = ? AND application_id = ? AND environment = ? AND state <> 'applied'",
        )
        .bind(state.as_str())
        .bind(error)
        .bind(clock::format(now))
        .bind(id.to_string())
        .bind(application.to_string())
        .bind(environment)
        .execute(&self.pool)
        .await?
        .rows_affected();
        Ok(n > 0)
    }
}
