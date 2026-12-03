//! Standalone managed PostgreSQL instances (ADR-0081). Each is one workload of a runner's
//! assignment (next to the workloads of application deployments) and, with a host, one route of
//! the gateways' PostgreSQL listener.

use async_trait::async_trait;
use opngw_core::workload::Workload;
use sqlx::FromRow;
use time::OffsetDateTime;
use uuid::Uuid;

use super::sqlite::{append_audit, map_conflict, opt_uuid, ts, uuid};
use super::{SqliteStore, StoreError, StoreResult};
use crate::audit::AuditEntry;
use crate::clock;

/// A PostgreSQL instance a tenant created without an application.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PostgresInstance {
    pub id: Uuid,
    pub tenant_id: Uuid,
    /// DNS label, unique per tenant; the database is named after it.
    pub name: String,
    pub version: String,
    /// `default` or `explicit`.
    pub grants: String,
    /// `default` or `bypass-rls`.
    pub owner: String,
    /// Client networks (CIDR) allowed through the gateway; empty: any.
    pub allow: Vec<String>,
    /// Public host; none without `[hosting] postgres_domain`.
    pub host: Option<String>,
    pub workload_id: String,
    pub node_id: Uuid,
    /// The workload the runner runs.
    pub spec: Workload,
    /// Sealed JSON of the passwords by variable.
    pub sealed_secrets: Vec<u8>,
    pub created_by: Option<Uuid>,
    pub created_at: OffsetDateTime,
}

#[async_trait]
pub trait PostgresInstanceStore: Send + Sync + std::fmt::Debug {
    /// Stores an instance and assigns its workload to its runner; `Conflict` if the tenant has
    /// one of this name (or the host is taken), `NotFound` if the runner is gone.
    async fn create_postgres_instance(
        &self,
        instance: &PostgresInstance,
        audit: AuditEntry,
    ) -> StoreResult<()>;
    /// A tenant's instances, by name.
    async fn postgres_instances(&self, tenant: Uuid) -> StoreResult<Vec<PostgresInstance>>;
    async fn postgres_instance(
        &self,
        tenant: Uuid,
        id: Uuid,
    ) -> StoreResult<Option<PostgresInstance>>;
    /// The instance of a workload (any tenant).
    async fn postgres_instance_by_workload(
        &self,
        workload: &str,
    ) -> StoreResult<Option<PostgresInstance>>;
    /// Replaces the allow list and the workload (a restore request) and hands the workload to
    /// the runner again.
    async fn update_postgres_instance(
        &self,
        instance: &PostgresInstance,
        audit: AuditEntry,
    ) -> StoreResult<()>;
    /// Removes an instance; its runner stops the workload.
    async fn delete_postgres_instance(
        &self,
        tenant: Uuid,
        id: Uuid,
        audit: AuditEntry,
    ) -> StoreResult<()>;
    /// Routes of the gateways' PostgreSQL listener: every instance with a host and a running
    /// container with a published address.
    async fn postgres_routes(&self) -> StoreResult<Vec<opngw_core::snapshot::PostgresRoute>>;
    /// Tenant and host of every standalone database with a host (certificates).
    async fn postgres_hosts(&self) -> StoreResult<Vec<(Uuid, String)>>;
}

#[derive(FromRow)]
struct InstanceRow {
    id: String,
    tenant_id: String,
    name: String,
    version: String,
    grants: String,
    owner: String,
    allow: String,
    host: Option<String>,
    workload_id: String,
    node_id: String,
    spec: String,
    sealed_secrets: Vec<u8>,
    created_by: Option<String>,
    created_at: String,
}

macro_rules! columns {
    () => {
        "id, tenant_id, name, version, grants, owner, allow, host, workload_id, node_id, spec, \
         sealed_secrets, created_by, created_at"
    };
}

impl InstanceRow {
    fn into_instance(self) -> StoreResult<PostgresInstance> {
        let corrupt = |e: serde_json::Error| StoreError::Corrupt(format!("postgres instance: {e}"));
        Ok(PostgresInstance {
            id: uuid(&self.id)?,
            tenant_id: uuid(&self.tenant_id)?,
            name: self.name,
            version: self.version,
            grants: self.grants,
            owner: self.owner,
            allow: serde_json::from_str(&self.allow).map_err(corrupt)?,
            host: self.host,
            workload_id: self.workload_id,
            node_id: uuid(&self.node_id)?,
            spec: serde_json::from_str(&self.spec).map_err(corrupt)?,
            sealed_secrets: self.sealed_secrets,
            created_by: opt_uuid(self.created_by.as_deref())?,
            created_at: ts(&self.created_at)?,
        })
    }
}

fn text<T: serde::Serialize>(value: &T) -> StoreResult<String> {
    serde_json::to_string(value).map_err(|e| StoreError::Corrupt(e.to_string()))
}

/// Increases a runner's assignment version (it then reads its workloads again).
async fn bump(tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>, node: Uuid) -> StoreResult<()> {
    let changed = sqlx::query(
        "UPDATE nodes SET assignment_version = assignment_version + 1 \
         WHERE id = ? AND role = 'runner'",
    )
    .bind(node.to_string())
    .execute(&mut **tx)
    .await?
    .rows_affected();
    if changed == 0 {
        return Err(StoreError::NotFound);
    }
    Ok(())
}

#[async_trait]
impl PostgresInstanceStore for SqliteStore {
    async fn create_postgres_instance(
        &self,
        instance: &PostgresInstance,
        audit: AuditEntry,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        sqlx::query(concat!(
            "INSERT INTO postgres_instances (",
            columns!(),
            ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
        ))
        .bind(instance.id.to_string())
        .bind(instance.tenant_id.to_string())
        .bind(&instance.name)
        .bind(&instance.version)
        .bind(&instance.grants)
        .bind(&instance.owner)
        .bind(text(&instance.allow)?)
        .bind(&instance.host)
        .bind(&instance.workload_id)
        .bind(instance.node_id.to_string())
        .bind(text(&instance.spec)?)
        .bind(&instance.sealed_secrets)
        .bind(instance.created_by.map(|u| u.to_string()))
        .bind(clock::format(instance.created_at))
        .execute(&mut *tx)
        .await
        .map_err(map_conflict)?;
        bump(&mut tx, instance.node_id).await?;
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn postgres_instances(&self, tenant: Uuid) -> StoreResult<Vec<PostgresInstance>> {
        let rows: Vec<InstanceRow> = sqlx::query_as(concat!(
            "SELECT ",
            columns!(),
            " FROM postgres_instances WHERE tenant_id = ? ORDER BY name"
        ))
        .bind(tenant.to_string())
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter().map(InstanceRow::into_instance).collect()
    }

    async fn postgres_instance(
        &self,
        tenant: Uuid,
        id: Uuid,
    ) -> StoreResult<Option<PostgresInstance>> {
        let row: Option<InstanceRow> = sqlx::query_as(concat!(
            "SELECT ",
            columns!(),
            " FROM postgres_instances WHERE tenant_id = ? AND id = ?"
        ))
        .bind(tenant.to_string())
        .bind(id.to_string())
        .fetch_optional(&self.pool)
        .await?;
        row.map(InstanceRow::into_instance).transpose()
    }

    async fn postgres_instance_by_workload(
        &self,
        workload: &str,
    ) -> StoreResult<Option<PostgresInstance>> {
        let row: Option<InstanceRow> = sqlx::query_as(concat!(
            "SELECT ",
            columns!(),
            " FROM postgres_instances WHERE workload_id = ?"
        ))
        .bind(workload)
        .fetch_optional(&self.pool)
        .await?;
        row.map(InstanceRow::into_instance).transpose()
    }

    async fn update_postgres_instance(
        &self,
        instance: &PostgresInstance,
        audit: AuditEntry,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let changed = sqlx::query(
            "UPDATE postgres_instances SET allow = ?, spec = ? WHERE tenant_id = ? AND id = ?",
        )
        .bind(text(&instance.allow)?)
        .bind(text(&instance.spec)?)
        .bind(instance.tenant_id.to_string())
        .bind(instance.id.to_string())
        .execute(&mut *tx)
        .await?
        .rows_affected();
        if changed == 0 {
            return Err(StoreError::NotFound);
        }
        bump(&mut tx, instance.node_id).await?;
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn delete_postgres_instance(
        &self,
        tenant: Uuid,
        id: Uuid,
        audit: AuditEntry,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let node: Option<String> = sqlx::query_scalar(
            "DELETE FROM postgres_instances WHERE tenant_id = ? AND id = ? RETURNING node_id",
        )
        .bind(tenant.to_string())
        .bind(id.to_string())
        .fetch_optional(&mut *tx)
        .await?;
        let node = uuid(&node.ok_or(StoreError::NotFound)?)?;
        // A removed runner has nothing to stop.
        match bump(&mut tx, node).await {
            Ok(()) | Err(StoreError::NotFound) => {}
            Err(e) => return Err(e),
        }
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn postgres_routes(&self) -> StoreResult<Vec<opngw_core::snapshot::PostgresRoute>> {
        let mut conn = self.pool.acquire().await?;
        routes(&mut conn).await
    }

    async fn postgres_hosts(&self) -> StoreResult<Vec<(Uuid, String)>> {
        let rows: Vec<(String, String)> = sqlx::query_as(
            "SELECT tenant_id, host FROM postgres_instances WHERE host IS NOT NULL ORDER BY host",
        )
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter()
            .map(|(tenant, host)| Ok((uuid(&tenant)?, host)))
            .collect()
    }
}

/// Routes of the gateways' PostgreSQL listener (also read while a snapshot is built).
pub(super) async fn routes(
    conn: &mut sqlx::SqliteConnection,
) -> StoreResult<Vec<opngw_core::snapshot::PostgresRoute>> {
    let rows: Vec<(String, String, String)> = sqlx::query_as(
        "SELECT i.host, c.address, i.allow FROM postgres_instances i \
         JOIN runner_containers c ON c.workload_id = i.workload_id AND c.node_id = i.node_id \
         AND c.replica = 0 \
         WHERE i.host IS NOT NULL AND c.address IS NOT NULL \
         AND c.state IN ('running', 'healthy') ORDER BY i.host",
    )
    .fetch_all(&mut *conn)
    .await?;
    rows.into_iter()
        .map(|(host, address, allow)| {
            Ok(opngw_core::snapshot::PostgresRoute {
                host,
                targets: vec![address],
                allow: serde_json::from_str(&allow)
                    .map_err(|e| StoreError::Corrupt(format!("postgres allow: {e}")))?,
            })
        })
        .collect()
}
