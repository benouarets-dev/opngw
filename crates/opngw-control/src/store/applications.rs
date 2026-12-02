//! Persistence of hosted applications (M18, ADR-0052).

use async_trait::async_trait;
use sqlx::FromRow;
use time::OffsetDateTime;
use uuid::Uuid;

use super::sqlite::{append_audit, map_conflict, ts, uuid};
use super::{SqliteStore, StoreError, StoreResult};
use crate::audit::AuditEntry;
use crate::clock;

/// An application of a tenant with its manifest as submitted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Application {
    pub id: Uuid,
    pub tenant_id: Uuid,
    /// Name from the manifest, unique in the tenant.
    pub name: String,
    /// `opngw.yaml` as submitted; valid when stored.
    pub manifest: String,
    pub created_at: OffsetDateTime,
    pub updated_at: OffsetDateTime,
}

#[async_trait]
pub trait ApplicationStore: Send + Sync + std::fmt::Debug {
    /// A page of a tenant's applications whose name contains `query`, by name, and the total.
    async fn applications(
        &self,
        tenant: Uuid,
        query: &str,
        offset: i64,
        limit: i64,
    ) -> StoreResult<(Vec<Application>, i64)>;
    async fn application(&self, tenant: Uuid, id: Uuid) -> StoreResult<Option<Application>>;
    /// `Conflict` if the tenant has an application of that name.
    async fn create_application(&self, app: &Application, audit: AuditEntry) -> StoreResult<()>;
    /// Replaces name and manifest; `Conflict` if another application has the name.
    async fn update_application(&self, app: &Application, audit: AuditEntry) -> StoreResult<()>;
    async fn delete_application(
        &self,
        tenant: Uuid,
        id: Uuid,
        audit: AuditEntry,
    ) -> StoreResult<()>;
}

#[derive(FromRow)]
struct ApplicationRow {
    id: String,
    tenant_id: String,
    name: String,
    manifest: String,
    created_at: String,
    updated_at: String,
}

impl ApplicationRow {
    fn into_application(self) -> StoreResult<Application> {
        Ok(Application {
            id: uuid(&self.id)?,
            tenant_id: uuid(&self.tenant_id)?,
            name: self.name,
            manifest: self.manifest,
            created_at: ts(&self.created_at)?,
            updated_at: ts(&self.updated_at)?,
        })
    }
}

#[async_trait]
impl ApplicationStore for SqliteStore {
    async fn applications(
        &self,
        tenant: Uuid,
        query: &str,
        offset: i64,
        limit: i64,
    ) -> StoreResult<(Vec<Application>, i64)> {
        let mut pattern = String::from("%");
        for c in query.trim().chars() {
            if matches!(c, '%' | '_' | '\\') {
                pattern.push('\\');
            }
            pattern.push(c);
        }
        pattern.push('%');
        let total: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM applications WHERE tenant_id = ? AND name LIKE ? ESCAPE '\\'",
        )
        .bind(tenant.to_string())
        .bind(&pattern)
        .fetch_one(&self.pool)
        .await?;
        let rows: Vec<ApplicationRow> = sqlx::query_as(
            "SELECT id, tenant_id, name, manifest, created_at, updated_at FROM applications \
             WHERE tenant_id = ? AND name LIKE ? ESCAPE '\\' ORDER BY name LIMIT ? OFFSET ?",
        )
        .bind(tenant.to_string())
        .bind(&pattern)
        .bind(limit)
        .bind(offset)
        .fetch_all(&self.pool)
        .await?;
        let apps = rows
            .into_iter()
            .map(ApplicationRow::into_application)
            .collect::<StoreResult<_>>()?;
        Ok((apps, total))
    }

    async fn application(&self, tenant: Uuid, id: Uuid) -> StoreResult<Option<Application>> {
        let row: Option<ApplicationRow> = sqlx::query_as(
            "SELECT id, tenant_id, name, manifest, created_at, updated_at FROM applications \
             WHERE tenant_id = ? AND id = ?",
        )
        .bind(tenant.to_string())
        .bind(id.to_string())
        .fetch_optional(&self.pool)
        .await?;
        row.map(ApplicationRow::into_application).transpose()
    }

    async fn create_application(&self, app: &Application, audit: AuditEntry) -> StoreResult<()> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        sqlx::query(
            "INSERT INTO applications (id, tenant_id, name, manifest, created_at, updated_at) \
             VALUES (?, ?, ?, ?, ?, ?)",
        )
        .bind(app.id.to_string())
        .bind(app.tenant_id.to_string())
        .bind(&app.name)
        .bind(&app.manifest)
        .bind(clock::format(app.created_at))
        .bind(clock::format(app.updated_at))
        .execute(&mut *tx)
        .await
        .map_err(map_conflict)?;
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn update_application(&self, app: &Application, audit: AuditEntry) -> StoreResult<()> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let result = sqlx::query(
            "UPDATE applications SET name = ?, manifest = ?, updated_at = ? \
             WHERE tenant_id = ? AND id = ?",
        )
        .bind(&app.name)
        .bind(&app.manifest)
        .bind(clock::format(app.updated_at))
        .bind(app.tenant_id.to_string())
        .bind(app.id.to_string())
        .execute(&mut *tx)
        .await
        .map_err(map_conflict)?;
        if result.rows_affected() == 0 {
            return Err(StoreError::NotFound);
        }
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn delete_application(
        &self,
        tenant: Uuid,
        id: Uuid,
        audit: AuditEntry,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        // Its workloads go with it (foreign key); the runners pick up the change by version.
        sqlx::query(
            "UPDATE nodes SET assignment_version = assignment_version + 1 WHERE id IN \
             (SELECT node_id FROM runner_workloads WHERE application_id = ? AND tenant_id = ?)",
        )
        .bind(id.to_string())
        .bind(tenant.to_string())
        .execute(&mut *tx)
        .await?;
        let result = sqlx::query("DELETE FROM applications WHERE tenant_id = ? AND id = ?")
            .bind(tenant.to_string())
            .bind(id.to_string())
            .execute(&mut *tx)
            .await?;
        if result.rows_affected() == 0 {
            return Err(StoreError::NotFound);
        }
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }
}
