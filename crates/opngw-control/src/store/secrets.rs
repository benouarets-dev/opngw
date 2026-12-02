//! Persistence for Vault-sealed platform secrets.

use async_trait::async_trait;
use sqlx::FromRow;
use time::OffsetDateTime;
use uuid::Uuid;

use super::sqlite::{append_audit, ts, uuid};
use super::{SqliteStore, StoreError, StoreResult};
use crate::audit::AuditEntry;
use crate::clock;
use crate::secrets::PlatformSecret;

#[async_trait]
pub trait SecretStore: Send + Sync + std::fmt::Debug {
    /// Lists metadata and encrypted values only. Callers must never serialize values to clients.
    async fn platform_secrets(&self) -> StoreResult<Vec<PlatformSecret>>;
    async fn platform_secret(&self, id: Uuid) -> StoreResult<Option<PlatformSecret>>;
    async fn create_platform_secret(
        &self,
        secret: &PlatformSecret,
        audit: AuditEntry,
    ) -> StoreResult<()>;
    async fn replace_platform_secret(
        &self,
        id: Uuid,
        sealed_value: &[u8],
        updated_at: OffsetDateTime,
        audit: AuditEntry,
    ) -> StoreResult<()>;
    async fn delete_platform_secret(&self, id: Uuid, audit: AuditEntry) -> StoreResult<()>;
}

#[derive(FromRow)]
struct SecretRow {
    id: String,
    name: String,
    description: String,
    sealed_value: Vec<u8>,
    created_at: String,
    updated_at: String,
}

impl SecretRow {
    fn into_secret(self) -> StoreResult<PlatformSecret> {
        Ok(PlatformSecret {
            id: uuid(&self.id)?,
            name: self.name,
            description: self.description,
            sealed_value: self.sealed_value,
            created_at: ts(&self.created_at)?,
            updated_at: ts(&self.updated_at)?,
        })
    }
}

#[async_trait]
impl SecretStore for SqliteStore {
    async fn platform_secrets(&self) -> StoreResult<Vec<PlatformSecret>> {
        let rows: Vec<SecretRow> = sqlx::query_as(
            "SELECT id, name, description, sealed_value, created_at, updated_at \
             FROM platform_secrets ORDER BY name",
        )
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter().map(SecretRow::into_secret).collect()
    }

    async fn platform_secret(&self, id: Uuid) -> StoreResult<Option<PlatformSecret>> {
        let row: Option<SecretRow> = sqlx::query_as(
            "SELECT id, name, description, sealed_value, created_at, updated_at \
             FROM platform_secrets WHERE id = ?",
        )
        .bind(id.to_string())
        .fetch_optional(&self.pool)
        .await?;
        row.map(SecretRow::into_secret).transpose()
    }

    async fn create_platform_secret(
        &self,
        secret: &PlatformSecret,
        audit: AuditEntry,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        sqlx::query(
            "INSERT INTO platform_secrets \
             (id, name, description, sealed_value, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)",
        )
        .bind(secret.id.to_string())
        .bind(&secret.name)
        .bind(&secret.description)
        .bind(&secret.sealed_value)
        .bind(clock::format(secret.created_at))
        .bind(clock::format(secret.updated_at))
        .execute(&mut *tx)
        .await
        .map_err(super::sqlite::map_conflict)?;
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn replace_platform_secret(
        &self,
        id: Uuid,
        sealed_value: &[u8],
        updated_at: OffsetDateTime,
        audit: AuditEntry,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let result = sqlx::query(
            "UPDATE platform_secrets SET sealed_value = ?, updated_at = ? WHERE id = ?",
        )
        .bind(sealed_value)
        .bind(clock::format(updated_at))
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

    async fn delete_platform_secret(&self, id: Uuid, audit: AuditEntry) -> StoreResult<()> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let references: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM infrastructure_providers WHERE credentials_secret_id = ?",
        )
        .bind(id.to_string())
        .fetch_one(&mut *tx)
        .await?;
        if references > 0 {
            return Err(StoreError::Rejected(
                "secret is used by an infrastructure provider",
            ));
        }
        let result = sqlx::query("DELETE FROM platform_secrets WHERE id = ?")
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
