//! External container registries of a tenant (M18, ADR-0167). The password stays sealed; the
//! store hands it out only to the build dispatch and the runner's pull login.

use async_trait::async_trait;
use sqlx::FromRow;
use time::OffsetDateTime;
use uuid::Uuid;

use super::sqlite::{append_audit, map_conflict, ts, uuid};
use super::{SqliteStore, StoreResult};
use crate::audit::AuditEntry;
use crate::clock;

/// An external registry and its sealed password.
#[derive(Clone, PartialEq, Eq)]
pub struct ContainerRegistry {
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub name: String,
    pub host: String,
    pub username: String,
    pub sealed_password: Vec<u8>,
    pub created_at: OffsetDateTime,
    pub updated_at: OffsetDateTime,
}

impl std::fmt::Debug for ContainerRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ContainerRegistry")
            .field("id", &self.id)
            .field("name", &self.name)
            .field("host", &self.host)
            .finish_non_exhaustive()
    }
}

#[derive(FromRow)]
struct Row {
    id: String,
    tenant_id: String,
    name: String,
    host: String,
    username: String,
    sealed_password: Vec<u8>,
    created_at: String,
    updated_at: String,
}

impl Row {
    fn into_registry(self) -> StoreResult<ContainerRegistry> {
        Ok(ContainerRegistry {
            id: uuid(&self.id)?,
            tenant_id: uuid(&self.tenant_id)?,
            name: self.name,
            host: self.host,
            username: self.username,
            sealed_password: self.sealed_password,
            created_at: ts(&self.created_at)?,
            updated_at: ts(&self.updated_at)?,
        })
    }
}

macro_rules! columns {
    () => {
        "id, tenant_id, name, host, username, sealed_password, created_at, updated_at"
    };
}

/// External container registries.
#[async_trait]
pub trait ContainerRegistryStore: Send + Sync {
    /// The tenant's registries by name.
    async fn container_registries(&self, tenant: Uuid) -> StoreResult<Vec<ContainerRegistry>>;
    /// One registry of the tenant.
    async fn container_registry(
        &self,
        tenant: Uuid,
        id: Uuid,
    ) -> StoreResult<Option<ContainerRegistry>>;
    /// A registry by id alone: the one a queued build pushes to.
    async fn container_registry_by_id(&self, id: Uuid) -> StoreResult<Option<ContainerRegistry>>;
    /// The tenant's registry by name (the manifest's `build.registry`).
    async fn container_registry_named(
        &self,
        tenant: Uuid,
        name: &str,
    ) -> StoreResult<Option<ContainerRegistry>>;
    /// The tenant's registry for an image host (runner pulls).
    async fn container_registry_for_host(
        &self,
        tenant: Uuid,
        host: &str,
    ) -> StoreResult<Option<ContainerRegistry>>;
    /// Adds a registry; `Conflict` for a name or host the tenant has already.
    async fn create_container_registry(
        &self,
        registry: &ContainerRegistry,
        audit: AuditEntry,
    ) -> StoreResult<()>;
    /// Replaces host, login and password; false if there is no such registry.
    async fn update_container_registry(
        &self,
        registry: &ContainerRegistry,
        audit: AuditEntry,
    ) -> StoreResult<bool>;
    /// Deletes a registry; false if there is none.
    async fn delete_container_registry(
        &self,
        tenant: Uuid,
        id: Uuid,
        audit: AuditEntry,
    ) -> StoreResult<bool>;
}

/// Selects the tenant's registry by `id`, `name` or `host`.
macro_rules! registry_by {
    ($column:literal) => {
        concat!(
            "SELECT ",
            columns!(),
            " FROM container_registries WHERE tenant_id = ? AND ",
            $column,
            " = ?"
        )
    };
}

impl SqliteStore {
    async fn registry_where(
        &self,
        query: &'static str,
        tenant: Uuid,
        value: &str,
    ) -> StoreResult<Option<ContainerRegistry>> {
        let row: Option<Row> = sqlx::query_as(query)
            .bind(tenant.to_string())
            .bind(value)
            .fetch_optional(&self.pool)
            .await?;
        row.map(Row::into_registry).transpose()
    }
}

#[async_trait]
impl ContainerRegistryStore for SqliteStore {
    async fn container_registries(&self, tenant: Uuid) -> StoreResult<Vec<ContainerRegistry>> {
        let rows: Vec<Row> = sqlx::query_as(concat!(
            "SELECT ",
            columns!(),
            " FROM container_registries WHERE tenant_id = ? ORDER BY name"
        ))
        .bind(tenant.to_string())
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter().map(Row::into_registry).collect()
    }

    async fn container_registry(
        &self,
        tenant: Uuid,
        id: Uuid,
    ) -> StoreResult<Option<ContainerRegistry>> {
        self.registry_where(registry_by!("id"), tenant, &id.to_string())
            .await
    }

    async fn container_registry_by_id(&self, id: Uuid) -> StoreResult<Option<ContainerRegistry>> {
        let row: Option<Row> = sqlx::query_as(concat!(
            "SELECT ",
            columns!(),
            " FROM container_registries WHERE id = ?"
        ))
        .bind(id.to_string())
        .fetch_optional(&self.pool)
        .await?;
        row.map(Row::into_registry).transpose()
    }

    async fn container_registry_named(
        &self,
        tenant: Uuid,
        name: &str,
    ) -> StoreResult<Option<ContainerRegistry>> {
        self.registry_where(registry_by!("name"), tenant, name)
            .await
    }

    async fn container_registry_for_host(
        &self,
        tenant: Uuid,
        host: &str,
    ) -> StoreResult<Option<ContainerRegistry>> {
        self.registry_where(registry_by!("host"), tenant, host)
            .await
    }

    async fn create_container_registry(
        &self,
        r: &ContainerRegistry,
        audit: AuditEntry,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        sqlx::query(concat!(
            "INSERT INTO container_registries (",
            columns!(),
            ") VALUES (?, ?, ?, ?, ?, ?, ?, ?)"
        ))
        .bind(r.id.to_string())
        .bind(r.tenant_id.to_string())
        .bind(&r.name)
        .bind(&r.host)
        .bind(&r.username)
        .bind(&r.sealed_password)
        .bind(clock::format(r.created_at))
        .bind(clock::format(r.updated_at))
        .execute(&mut *tx)
        .await
        .map_err(map_conflict)?;
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn update_container_registry(
        &self,
        r: &ContainerRegistry,
        audit: AuditEntry,
    ) -> StoreResult<bool> {
        let mut tx = self.pool.begin_write().await?;
        let result = sqlx::query(
            "UPDATE container_registries SET host = ?, username = ?, sealed_password = ?, \
             updated_at = ? WHERE id = ? AND tenant_id = ?",
        )
        .bind(&r.host)
        .bind(&r.username)
        .bind(&r.sealed_password)
        .bind(clock::format(r.updated_at))
        .bind(r.id.to_string())
        .bind(r.tenant_id.to_string())
        .execute(&mut *tx)
        .await
        .map_err(map_conflict)?;
        if result.rows_affected() == 0 {
            return Ok(false);
        }
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(true)
    }

    async fn delete_container_registry(
        &self,
        tenant: Uuid,
        id: Uuid,
        audit: AuditEntry,
    ) -> StoreResult<bool> {
        let mut tx = self.pool.begin_write().await?;
        let result = sqlx::query("DELETE FROM container_registries WHERE id = ? AND tenant_id = ?")
            .bind(id.to_string())
            .bind(tenant.to_string())
            .execute(&mut *tx)
            .await?;
        if result.rows_affected() == 0 {
            return Ok(false);
        }
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(true)
    }
}
