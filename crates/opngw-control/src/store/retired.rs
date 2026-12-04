//! Volumes and Durable Object directories of removed previews' workloads (ADR-0120 addendum):
//! the control plane retires them when a preview's environment goes, and the signed assignment
//! carries the released ones to the runner, which removes what no assigned workload uses.

use async_trait::async_trait;
use time::OffsetDateTime;
use uuid::Uuid;

use super::sqlite::{ts, uuid};
use super::{SqliteStore, StoreResult};
use crate::clock;

/// How long a released entry rides in the runner's assignment.
pub const RETIRED_DAYS: i64 = 7;

/// A Docker volume (`volume`) or the objects directory of an environment (`objects`) on a
/// runner.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetiredVolume {
    pub node_id: Uuid,
    /// `volume` or `objects`.
    pub kind: &'static str,
    /// The volume's name without the runner's `opngw-` prefix, or
    /// `<tenant>/<application>/<environment>`.
    pub name: String,
    pub tenant_id: Uuid,
    pub application_id: Uuid,
    pub environment: String,
    /// When the runner may remove it; none while a PostgreSQL instance's backups still exist.
    pub released_at: Option<OffsetDateTime>,
    pub created_at: OffsetDateTime,
}

#[async_trait]
pub trait RetiredVolumeStore: Send + Sync + std::fmt::Debug {
    /// Records retired volumes (replacing earlier records of the same name); the runners of
    /// released ones get a new assignment version.
    async fn retire_volumes(&self, entries: &[RetiredVolume]) -> StoreResult<()>;
    /// Releases the held volumes of an environment (its PostgreSQL backups are deleted); their
    /// runners get a new assignment version.
    async fn release_volumes(&self, application: Uuid, environment: &str) -> StoreResult<()>;
    /// The released volumes and objects directories of a runner, released less than
    /// [`RETIRED_DAYS`] ago.
    async fn retired_on(&self, node: Uuid) -> StoreResult<(Vec<String>, Vec<String>)>;
    /// Objects directories retired before `before` whose backups are not deleted yet.
    async fn retired_objects_due(&self, before: OffsetDateTime) -> StoreResult<Vec<RetiredVolume>>;
    /// Notes that the backups of a retired objects directory are deleted.
    async fn retired_objects_cleaned(&self, node: Uuid, name: &str) -> StoreResult<()>;
    /// Forgets entries released before `before`; returns how many.
    async fn forget_retired(&self, before: OffsetDateTime) -> StoreResult<u64>;
    /// Every entry of an environment (tests and the view).
    async fn retired_of(
        &self,
        application: Uuid,
        environment: &str,
    ) -> StoreResult<Vec<RetiredVolume>>;
}

type Row = (
    String,
    String,
    String,
    String,
    String,
    String,
    String,
    Option<String>,
);

fn entry(row: Row) -> StoreResult<RetiredVolume> {
    let (node, kind, name, tenant, application, environment, created, released) = row;
    Ok(RetiredVolume {
        node_id: uuid(&node)?,
        kind: if kind == "objects" {
            "objects"
        } else {
            "volume"
        },
        name,
        tenant_id: uuid(&tenant)?,
        application_id: uuid(&application)?,
        environment,
        created_at: ts(&created)?,
        released_at: released.as_deref().map(ts).transpose()?,
    })
}

macro_rules! columns {
    () => {
        "node_id, kind, name, tenant_id, application_id, environment, created_at, released_at"
    };
}

#[async_trait]
impl RetiredVolumeStore for SqliteStore {
    async fn retire_volumes(&self, entries: &[RetiredVolume]) -> StoreResult<()> {
        if entries.is_empty() {
            return Ok(());
        }
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let mut released = std::collections::BTreeSet::new();
        for e in entries {
            sqlx::query(
                "INSERT INTO retired_volumes (node_id, kind, name, tenant_id, application_id, \
                 environment, created_at, released_at, backups_deleted) \
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0) ON CONFLICT (node_id, kind, name) DO UPDATE \
                 SET tenant_id = excluded.tenant_id, application_id = excluded.application_id, \
                 environment = excluded.environment, created_at = excluded.created_at, \
                 released_at = excluded.released_at, backups_deleted = 0",
            )
            .bind(e.node_id.to_string())
            .bind(e.kind)
            .bind(&e.name)
            .bind(e.tenant_id.to_string())
            .bind(e.application_id.to_string())
            .bind(&e.environment)
            .bind(clock::format(e.created_at))
            .bind(e.released_at.map(clock::format))
            .execute(&mut *tx)
            .await?;
            if e.released_at.is_some() {
                released.insert(e.node_id);
            }
        }
        for node in released {
            sqlx::query(
                "UPDATE nodes SET assignment_version = assignment_version + 1 \
                 WHERE id = ? AND role = 'runner'",
            )
            .bind(node.to_string())
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        Ok(())
    }

    async fn release_volumes(&self, application: Uuid, environment: &str) -> StoreResult<()> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let nodes: Vec<String> = sqlx::query_scalar(
            "UPDATE retired_volumes SET released_at = ? WHERE application_id = ? \
             AND environment = ? AND released_at IS NULL RETURNING node_id",
        )
        .bind(clock::format(clock::now()))
        .bind(application.to_string())
        .bind(environment)
        .fetch_all(&mut *tx)
        .await?;
        let nodes: std::collections::BTreeSet<String> = nodes.into_iter().collect();
        for node in nodes {
            sqlx::query(
                "UPDATE nodes SET assignment_version = assignment_version + 1 \
                 WHERE id = ? AND role = 'runner'",
            )
            .bind(node)
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        Ok(())
    }

    async fn retired_on(&self, node: Uuid) -> StoreResult<(Vec<String>, Vec<String>)> {
        let since = clock::now() - time::Duration::days(RETIRED_DAYS);
        let rows: Vec<(String, String)> = sqlx::query_as(
            "SELECT kind, name FROM retired_volumes WHERE node_id = ? \
             AND released_at IS NOT NULL AND released_at >= ? ORDER BY kind, name",
        )
        .bind(node.to_string())
        .bind(clock::format(since))
        .fetch_all(&self.pool)
        .await?;
        let mut volumes = Vec::new();
        let mut objects = Vec::new();
        for (kind, name) in rows {
            if kind == "objects" {
                objects.push(name);
            } else {
                volumes.push(name);
            }
        }
        Ok((volumes, objects))
    }

    async fn retired_objects_due(&self, before: OffsetDateTime) -> StoreResult<Vec<RetiredVolume>> {
        let rows: Vec<Row> = sqlx::query_as(concat!(
            "SELECT ",
            columns!(),
            " FROM retired_volumes WHERE kind = 'objects' \
             AND backups_deleted = 0 AND created_at < ? ORDER BY created_at"
        ))
        .bind(clock::format(before))
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter().map(entry).collect()
    }

    async fn retired_objects_cleaned(&self, node: Uuid, name: &str) -> StoreResult<()> {
        sqlx::query(
            "UPDATE retired_volumes SET backups_deleted = 1 WHERE node_id = ? \
             AND kind = 'objects' AND name = ?",
        )
        .bind(node.to_string())
        .bind(name)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn forget_retired(&self, before: OffsetDateTime) -> StoreResult<u64> {
        let done = sqlx::query(
            "DELETE FROM retired_volumes WHERE released_at IS NOT NULL AND released_at < ? \
             AND (kind = 'volume' OR backups_deleted = 1)",
        )
        .bind(clock::format(before))
        .execute(&self.pool)
        .await?;
        Ok(done.rows_affected())
    }

    async fn retired_of(
        &self,
        application: Uuid,
        environment: &str,
    ) -> StoreResult<Vec<RetiredVolume>> {
        let rows: Vec<Row> = sqlx::query_as(concat!(
            "SELECT ",
            columns!(),
            " FROM retired_volumes WHERE application_id = ? AND environment = ? \
             ORDER BY node_id, kind, name"
        ))
        .bind(application.to_string())
        .bind(environment)
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter().map(entry).collect()
    }
}
