//! Minor upgrades of managed PostgreSQL instances (ADR-0106) and the image each instance is
//! pinned to.

use async_trait::async_trait;
use sqlx::FromRow;
use time::OffsetDateTime;
use uuid::Uuid;

use super::sqlite::{append_audit, map_conflict, opt_ts, opt_uuid, ts, uuid};
use super::{SqliteStore, StoreResult};
use crate::audit::AuditEntry;
use crate::clock;

/// A minor upgrade of an instance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PostgresUpgrade {
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub workload_id: String,
    /// Application and environment of an instance an application declares.
    pub application: Option<(Uuid, String)>,
    pub resource: String,
    pub from_image: String,
    pub to_image: String,
    /// `scheduled`, `backing_up`, `switching`, `succeeded`, `rolled_back`, `failed` or
    /// `cancelled`.
    pub status: String,
    pub scheduled_at: OffsetDateTime,
    pub backup_job: Option<Uuid>,
    pub old_fingerprint: Option<String>,
    /// The deployment that rolled the image out (application instances).
    pub deployment_id: Option<Uuid>,
    pub switched_at: Option<OffsetDateTime>,
    pub finished_at: Option<OffsetDateTime>,
    pub message: Option<String>,
    pub requested_by: Option<Uuid>,
    pub created_at: OffsetDateTime,
}

impl PostgresUpgrade {
    /// Whether the upgrade has not ended yet.
    #[must_use]
    pub fn active(&self) -> bool {
        matches!(
            self.status.as_str(),
            "scheduled" | "backing_up" | "switching"
        )
    }
}

#[async_trait]
pub trait PostgresUpgradeStore: Send + Sync + std::fmt::Debug {
    /// The major version and image an instance is pinned to.
    async fn postgres_pin(&self, workload: &str) -> StoreResult<Option<(String, String)>>;
    /// Pins an instance to an image of a major version.
    async fn set_postgres_pin(
        &self,
        tenant: Uuid,
        workload: &str,
        (version, image): (&str, &str),
    ) -> StoreResult<()>;
    /// Records an upgrade; `Conflict` while the instance has another one that has not ended.
    async fn create_postgres_upgrade(
        &self,
        upgrade: &PostgresUpgrade,
        audit: AuditEntry,
    ) -> StoreResult<()>;
    /// The upgrades of an instance, newest first (at most `limit`).
    async fn postgres_upgrades(
        &self,
        tenant: Uuid,
        workload: &str,
        limit: i64,
    ) -> StoreResult<Vec<PostgresUpgrade>>;
    /// Every upgrade that has not ended, oldest first.
    async fn active_postgres_upgrades(&self) -> StoreResult<Vec<PostgresUpgrade>>;
    /// Stores the upgrade's new state if it is still in state `from` (another control-plane
    /// instance may have moved it on); `false` otherwise.
    async fn advance_postgres_upgrade(
        &self,
        upgrade: &PostgresUpgrade,
        from: &str,
        audit: Option<AuditEntry>,
    ) -> StoreResult<bool>;
}

#[derive(FromRow)]
struct UpgradeRow {
    id: String,
    tenant_id: String,
    workload_id: String,
    application_id: Option<String>,
    environment: Option<String>,
    resource: String,
    from_image: String,
    to_image: String,
    status: String,
    scheduled_at: String,
    backup_job: Option<String>,
    old_fingerprint: Option<String>,
    deployment_id: Option<String>,
    switched_at: Option<String>,
    finished_at: Option<String>,
    message: Option<String>,
    requested_by: Option<String>,
    created_at: String,
}

macro_rules! columns {
    () => {
        "id, tenant_id, workload_id, application_id, environment, resource, from_image, \
         to_image, status, scheduled_at, backup_job, old_fingerprint, deployment_id, switched_at, \
         finished_at, message, requested_by, created_at"
    };
}

impl UpgradeRow {
    fn into_upgrade(self) -> StoreResult<PostgresUpgrade> {
        let application = match (self.application_id, self.environment) {
            (Some(id), Some(environment)) => Some((uuid(&id)?, environment)),
            _ => None,
        };
        Ok(PostgresUpgrade {
            id: uuid(&self.id)?,
            tenant_id: uuid(&self.tenant_id)?,
            workload_id: self.workload_id,
            application,
            resource: self.resource,
            from_image: self.from_image,
            to_image: self.to_image,
            status: self.status,
            scheduled_at: ts(&self.scheduled_at)?,
            backup_job: opt_uuid(self.backup_job.as_deref())?,
            old_fingerprint: self.old_fingerprint,
            deployment_id: opt_uuid(self.deployment_id.as_deref())?,
            switched_at: opt_ts(self.switched_at.as_deref())?,
            finished_at: opt_ts(self.finished_at.as_deref())?,
            message: self.message,
            requested_by: opt_uuid(self.requested_by.as_deref())?,
            created_at: ts(&self.created_at)?,
        })
    }
}

fn upgrades(rows: Vec<UpgradeRow>) -> StoreResult<Vec<PostgresUpgrade>> {
    rows.into_iter().map(UpgradeRow::into_upgrade).collect()
}

#[async_trait]
impl PostgresUpgradeStore for SqliteStore {
    async fn postgres_pin(&self, workload: &str) -> StoreResult<Option<(String, String)>> {
        Ok(
            sqlx::query_as("SELECT version, image FROM postgres_pins WHERE workload_id = ?")
                .bind(workload)
                .fetch_optional(&self.pool)
                .await?,
        )
    }

    async fn set_postgres_pin(
        &self,
        tenant: Uuid,
        workload: &str,
        (version, image): (&str, &str),
    ) -> StoreResult<()> {
        sqlx::query(
            "INSERT INTO postgres_pins (workload_id, tenant_id, version, image, pinned_at) \
             VALUES (?, ?, ?, ?, ?) ON CONFLICT (workload_id) DO UPDATE SET \
             version = excluded.version, image = excluded.image, pinned_at = excluded.pinned_at \
             WHERE postgres_pins.image <> excluded.image \
             OR postgres_pins.version <> excluded.version",
        )
        .bind(workload)
        .bind(tenant.to_string())
        .bind(version)
        .bind(image)
        .bind(clock::format(clock::now()))
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn create_postgres_upgrade(
        &self,
        upgrade: &PostgresUpgrade,
        audit: AuditEntry,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        let (application, environment) = match &upgrade.application {
            Some((id, environment)) => (Some(id.to_string()), Some(environment.as_str())),
            None => (None, None),
        };
        sqlx::query(
            "INSERT INTO postgres_upgrades (id, tenant_id, workload_id, application_id, \
             environment, resource, from_image, to_image, status, scheduled_at, requested_by, \
             created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(upgrade.id.to_string())
        .bind(upgrade.tenant_id.to_string())
        .bind(&upgrade.workload_id)
        .bind(application)
        .bind(environment)
        .bind(&upgrade.resource)
        .bind(&upgrade.from_image)
        .bind(&upgrade.to_image)
        .bind(&upgrade.status)
        .bind(clock::format(upgrade.scheduled_at))
        .bind(upgrade.requested_by.map(|u| u.to_string()))
        .bind(clock::format(upgrade.created_at))
        .execute(&mut *tx)
        .await
        .map_err(map_conflict)?;
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn postgres_upgrades(
        &self,
        tenant: Uuid,
        workload: &str,
        limit: i64,
    ) -> StoreResult<Vec<PostgresUpgrade>> {
        let rows: Vec<UpgradeRow> = sqlx::query_as(concat!(
            "SELECT ",
            columns!(),
            " FROM postgres_upgrades WHERE tenant_id = ? AND workload_id = ? \
             ORDER BY created_at DESC, id DESC LIMIT ?"
        ))
        .bind(tenant.to_string())
        .bind(workload)
        .bind(limit)
        .fetch_all(&self.pool)
        .await?;
        upgrades(rows)
    }

    async fn active_postgres_upgrades(&self) -> StoreResult<Vec<PostgresUpgrade>> {
        let rows: Vec<UpgradeRow> = sqlx::query_as(concat!(
            "SELECT ",
            columns!(),
            " FROM postgres_upgrades WHERE status IN ('scheduled', 'backing_up', 'switching') \
             ORDER BY created_at, id"
        ))
        .fetch_all(&self.pool)
        .await?;
        upgrades(rows)
    }

    async fn advance_postgres_upgrade(
        &self,
        upgrade: &PostgresUpgrade,
        from: &str,
        audit: Option<AuditEntry>,
    ) -> StoreResult<bool> {
        let mut tx = self.pool.begin_write().await?;
        let changed = sqlx::query(
            "UPDATE postgres_upgrades SET status = ?, backup_job = ?, old_fingerprint = ?, \
             deployment_id = ?, switched_at = ?, finished_at = ?, message = ? \
             WHERE id = ? AND status = ?",
        )
        .bind(&upgrade.status)
        .bind(upgrade.backup_job.map(|u| u.to_string()))
        .bind(&upgrade.old_fingerprint)
        .bind(upgrade.deployment_id.map(|u| u.to_string()))
        .bind(upgrade.switched_at.map(clock::format))
        .bind(upgrade.finished_at.map(clock::format))
        .bind(&upgrade.message)
        .bind(upgrade.id.to_string())
        .bind(from)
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
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::StoreError;

    #[tokio::test]
    async fn pins_and_one_active_upgrade_per_instance() {
        // SQLite only: foreign keys are switched off for the fixture.
        let store = SqliteStore::open("sqlite::memory:").await.unwrap();
        let tenant = Uuid::new_v4();
        sqlx::query("PRAGMA foreign_keys = OFF")
            .execute(&store.pool)
            .await
            .unwrap();
        assert_eq!(store.postgres_pin("pg-1").await.unwrap(), None);
        store
            .set_postgres_pin(tenant, "pg-1", ("18", "pg@sha256:a"))
            .await
            .unwrap();
        store
            .set_postgres_pin(tenant, "pg-1", ("18", "pg@sha256:b"))
            .await
            .unwrap();
        assert_eq!(
            store.postgres_pin("pg-1").await.unwrap(),
            Some(("18".to_owned(), "pg@sha256:b".to_owned()))
        );
        let now = clock::now();
        let upgrade = PostgresUpgrade {
            id: Uuid::new_v4(),
            tenant_id: tenant,
            workload_id: "pg-1".into(),
            application: None,
            resource: "orders".into(),
            from_image: "pg@sha256:b".into(),
            to_image: "pg@sha256:c".into(),
            status: "scheduled".into(),
            scheduled_at: now,
            backup_job: None,
            old_fingerprint: None,
            deployment_id: None,
            switched_at: None,
            finished_at: None,
            message: None,
            requested_by: None,
            created_at: now,
        };
        let audit = || {
            AuditEntry::new(
                None,
                "postgres.upgrade.schedule",
                "postgres:pg-1".to_owned(),
            )
        };
        store
            .create_postgres_upgrade(&upgrade, audit())
            .await
            .unwrap();
        let second = PostgresUpgrade {
            id: Uuid::new_v4(),
            ..upgrade.clone()
        };
        assert!(matches!(
            store.create_postgres_upgrade(&second, audit()).await,
            Err(StoreError::Conflict)
        ));
        let mut next = upgrade.clone();
        next.status = "backing_up".into();
        assert!(
            store
                .advance_postgres_upgrade(&next, "scheduled", None)
                .await
                .unwrap()
        );
        // Another instance already moved it on.
        assert!(
            !store
                .advance_postgres_upgrade(&next, "scheduled", None)
                .await
                .unwrap()
        );
        assert_eq!(store.active_postgres_upgrades().await.unwrap().len(), 1);
        next.status = "succeeded".into();
        next.finished_at = Some(now);
        assert!(
            store
                .advance_postgres_upgrade(&next, "backing_up", None)
                .await
                .unwrap()
        );
        assert_eq!(store.active_postgres_upgrades().await.unwrap().len(), 0);
        let listed = store.postgres_upgrades(tenant, "pg-1", 10).await.unwrap();
        assert_eq!(listed[0].status, "succeeded");
        store
            .create_postgres_upgrade(&second, audit())
            .await
            .unwrap();
    }
}
