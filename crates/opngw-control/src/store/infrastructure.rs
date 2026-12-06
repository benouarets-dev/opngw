//! Persistence for infrastructure provider settings and sealed credentials.

use async_trait::async_trait;
use sqlx::FromRow;
use time::OffsetDateTime;
use uuid::Uuid;

use super::sqlite::{append_audit, ts, uuid};
use super::{SqliteStore, StoreError, StoreResult};
use crate::audit::AuditEntry;
use crate::clock;
use crate::providers::{ProviderKind, ProviderRecord};

#[async_trait]
pub trait InfrastructureStore: super::ProvisioningStore + Send + Sync + std::fmt::Debug {
    async fn infrastructure_providers(&self) -> StoreResult<Vec<ProviderRecord>>;
    async fn infrastructure_provider(&self, id: Uuid) -> StoreResult<Option<ProviderRecord>>;
    async fn save_infrastructure_provider(
        &self,
        provider: &ProviderRecord,
        audit: AuditEntry,
    ) -> StoreResult<()>;
    async fn delete_infrastructure_provider(&self, id: Uuid, audit: AuditEntry) -> StoreResult<()>;
}

#[derive(FromRow)]
struct ProviderRow {
    id: String,
    name: String,
    kind: String,
    settings_json: String,
    credentials_secret_id: Option<String>,
    created_at: String,
    updated_at: String,
}

impl ProviderRow {
    fn into_record(self) -> StoreResult<ProviderRecord> {
        let kind = match self.kind.as_str() {
            "proxmox" => ProviderKind::Proxmox,
            "hetzner_cloud" => ProviderKind::HetznerCloud,
            "docker" => ProviderKind::Docker,
            _ => return Err(StoreError::Corrupt("unknown provider kind".into())),
        };
        Ok(ProviderRecord {
            id: uuid(&self.id)?,
            name: self.name,
            kind,
            settings: serde_json::from_str(&self.settings_json)
                .map_err(|error| StoreError::Corrupt(error.to_string()))?,
            credentials_secret_id: self
                .credentials_secret_id
                .as_deref()
                .map(uuid)
                .transpose()?,
            created_at: ts(&self.created_at)?,
            updated_at: ts(&self.updated_at)?,
        })
    }
}

impl ProviderKind {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Proxmox => "proxmox",
            Self::HetznerCloud => "hetzner_cloud",
            Self::Docker => "docker",
        }
    }
}

#[async_trait]
impl InfrastructureStore for SqliteStore {
    async fn infrastructure_providers(&self) -> StoreResult<Vec<ProviderRecord>> {
        let rows: Vec<ProviderRow> = sqlx::query_as(
            "SELECT id, name, kind, settings_json, credentials_secret_id, created_at, updated_at \
             FROM infrastructure_providers ORDER BY name",
        )
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter().map(ProviderRow::into_record).collect()
    }

    async fn infrastructure_provider(&self, id: Uuid) -> StoreResult<Option<ProviderRecord>> {
        let row: Option<ProviderRow> = sqlx::query_as(
            "SELECT id, name, kind, settings_json, credentials_secret_id, created_at, updated_at \
             FROM infrastructure_providers WHERE id = ?",
        )
        .bind(id.to_string())
        .fetch_optional(&self.pool)
        .await?;
        row.map(ProviderRow::into_record).transpose()
    }

    async fn save_infrastructure_provider(
        &self,
        provider: &ProviderRecord,
        audit: AuditEntry,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        sqlx::query(
            "INSERT INTO infrastructure_providers \
             (id, name, kind, settings_json, sealed_credentials, created_at, updated_at, credentials_secret_id) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?) \
             ON CONFLICT(id) DO UPDATE SET name=excluded.name, kind=excluded.kind, \
             settings_json=excluded.settings_json, credentials_secret_id=excluded.credentials_secret_id, \
             updated_at=excluded.updated_at",
        )
        .bind(provider.id.to_string())
        .bind(&provider.name)
        .bind(provider.kind.as_str())
        .bind(provider.settings.to_string())
        .bind(Vec::<u8>::new())
        .bind(clock::format(provider.created_at))
        .bind(clock::format(OffsetDateTime::now_utc()))
        .bind(provider.credentials_secret_id.map(|secret| secret.to_string()))
        .execute(&mut *tx)
        .await?;
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn delete_infrastructure_provider(&self, id: Uuid, audit: AuditEntry) -> StoreResult<()> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let result = sqlx::query("DELETE FROM infrastructure_providers WHERE id = ?")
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
