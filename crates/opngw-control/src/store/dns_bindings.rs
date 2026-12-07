//! The deployment DNS binding (ADR-0165 §3, migration 0198): which DNS provider and zone an
//! application environment publishes its route hosts through, and the DNS status of each
//! deployment. The records themselves are rows of `managed_dns_records` (ADR-0115) with the
//! purpose `application:<application id>:<environment>`.

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use sqlx::FromRow;
use time::OffsetDateTime;
use utoipa::ToSchema;
use uuid::Uuid;

use super::sqlite::{append_audit, map_conflict, ts, uuid};
use super::{SqliteStore, StoreError, StoreResult};
use crate::audit::AuditEntry;
use crate::clock;

/// The DNS provider and zone of one application environment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsBinding {
    pub application_id: Uuid,
    pub environment: String,
    pub dns_provider_id: Uuid,
    /// Lower case, without trailing dot.
    pub zone: String,
    /// `manifest` (`environments.<env>.dns` in opngw.yaml) or `api`.
    pub source: String,
    pub created_at: OffsetDateTime,
    pub modified_at: OffsetDateTime,
}

/// What happened to one record of a deployment's DNS sync.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct DnsRecordStatus {
    /// The record's name (a route host).
    pub name: String,
    /// `A`, `AAAA` or `CNAME`; empty when no record could be planned for the host.
    #[serde(rename = "type")]
    pub kind: String,
    /// `create`, `update`, `unchanged`, `delete`, `pending`, `conflict`, `skipped` or `error`.
    pub action: String,
    /// Why, for `conflict`, `skipped`, `pending` and `error`; never holds a provider secret.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// The DNS status of a deployment (ADR-0165 §3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct DeploymentDnsStatus {
    /// `synced`, `pending`, `conflict` or `error`.
    pub state: String,
    pub records: Vec<DnsRecordStatus>,
    /// RFC 3339.
    pub synced_at: String,
}

#[async_trait]
pub trait DnsBindingStore: Send + Sync + std::fmt::Debug {
    /// The bindings of an application, by environment.
    async fn dns_bindings(&self, application: Uuid) -> StoreResult<Vec<DnsBinding>>;
    /// The binding of one environment.
    async fn dns_binding(
        &self,
        application: Uuid,
        environment: &str,
    ) -> StoreResult<Option<DnsBinding>>;
    /// Sets (`Some((provider, zone, source))`) or removes (`None`) the binding of an
    /// environment and appends `audit` when something changed; returns whether it did.
    /// `NotFound` if the application or the provider is gone.
    async fn set_dns_binding(
        &self,
        application: Uuid,
        environment: &str,
        binding: Option<(Uuid, &str, &str)>,
        audit: AuditEntry,
    ) -> StoreResult<bool>;
    /// The DNS status of a deployment; `None` before its first sync.
    async fn deployment_dns_status(
        &self,
        deployment: Uuid,
    ) -> StoreResult<Option<DeploymentDnsStatus>>;
    /// Replaces the DNS status of a deployment.
    async fn set_deployment_dns_status(
        &self,
        deployment: Uuid,
        status: &DeploymentDnsStatus,
    ) -> StoreResult<()>;
}

#[derive(FromRow)]
struct BindingRow {
    application_id: String,
    environment: String,
    dns_provider_id: String,
    zone: String,
    source: String,
    created_at: String,
    modified_at: String,
}

impl BindingRow {
    fn into_binding(self) -> StoreResult<DnsBinding> {
        Ok(DnsBinding {
            application_id: uuid(&self.application_id)?,
            environment: self.environment,
            dns_provider_id: uuid(&self.dns_provider_id)?,
            zone: self.zone,
            source: self.source,
            created_at: ts(&self.created_at)?,
            modified_at: ts(&self.modified_at)?,
        })
    }
}

const BINDING_COLUMNS: &str =
    "application_id, environment, dns_provider_id, zone, source, created_at, modified_at";

#[async_trait]
impl DnsBindingStore for SqliteStore {
    async fn dns_bindings(&self, application: Uuid) -> StoreResult<Vec<DnsBinding>> {
        let rows: Vec<BindingRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "SELECT {BINDING_COLUMNS} FROM application_dns_bindings WHERE application_id = ? \
             ORDER BY environment"
        )))
        .bind(application.to_string())
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter().map(BindingRow::into_binding).collect()
    }

    async fn dns_binding(
        &self,
        application: Uuid,
        environment: &str,
    ) -> StoreResult<Option<DnsBinding>> {
        let row: Option<BindingRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "SELECT {BINDING_COLUMNS} FROM application_dns_bindings \
             WHERE application_id = ? AND environment = ?"
        )))
        .bind(application.to_string())
        .bind(environment)
        .fetch_optional(&self.pool)
        .await?;
        row.map(BindingRow::into_binding).transpose()
    }

    async fn set_dns_binding(
        &self,
        application: Uuid,
        environment: &str,
        binding: Option<(Uuid, &str, &str)>,
        audit: AuditEntry,
    ) -> StoreResult<bool> {
        let mut tx = self.pool.begin_write().await?;
        let current: Option<(String, String, String)> = sqlx::query_as(
            "SELECT dns_provider_id, zone, source FROM application_dns_bindings \
             WHERE application_id = ? AND environment = ?",
        )
        .bind(application.to_string())
        .bind(environment)
        .fetch_optional(&mut *tx)
        .await?;
        let changed = match (binding, current) {
            (None, None) => false,
            (None, Some(_)) => {
                sqlx::query(
                    "DELETE FROM application_dns_bindings \
                     WHERE application_id = ? AND environment = ?",
                )
                .bind(application.to_string())
                .bind(environment)
                .execute(&mut *tx)
                .await?;
                true
            }
            (Some((provider, zone, source)), Some((old_provider, old_zone, old_source)))
                if old_provider == provider.to_string()
                    && old_zone == zone
                    && old_source == source =>
            {
                false
            }
            (Some((provider, zone, source)), _) => {
                let now = clock::format(clock::now());
                sqlx::query(
                    "INSERT INTO application_dns_bindings (application_id, environment, \
                     dns_provider_id, zone, source, created_at, modified_at) \
                     VALUES (?, ?, ?, ?, ?, ?, ?) \
                     ON CONFLICT (application_id, environment) DO UPDATE SET \
                     dns_provider_id = excluded.dns_provider_id, zone = excluded.zone, \
                     source = excluded.source, modified_at = excluded.modified_at",
                )
                .bind(application.to_string())
                .bind(environment)
                .bind(provider.to_string())
                .bind(zone)
                .bind(source)
                .bind(&now)
                .bind(&now)
                .execute(&mut *tx)
                .await
                .map_err(map_conflict)?;
                true
            }
        };
        if changed {
            append_audit(&mut tx, audit).await?;
        }
        tx.commit().await?;
        Ok(changed)
    }

    async fn deployment_dns_status(
        &self,
        deployment: Uuid,
    ) -> StoreResult<Option<DeploymentDnsStatus>> {
        let row: Option<(String, String, String)> = sqlx::query_as(
            "SELECT state, records, synced_at FROM deployment_dns_status WHERE deployment_id = ?",
        )
        .bind(deployment.to_string())
        .fetch_optional(&self.pool)
        .await?;
        row.map(|(state, records, synced_at)| {
            Ok(DeploymentDnsStatus {
                state,
                records: serde_json::from_str(&records)
                    .map_err(|e| StoreError::Corrupt(format!("deployment DNS status: {e}")))?,
                synced_at,
            })
        })
        .transpose()
    }

    async fn set_deployment_dns_status(
        &self,
        deployment: Uuid,
        status: &DeploymentDnsStatus,
    ) -> StoreResult<()> {
        let records = serde_json::to_string(&status.records)
            .map_err(|e| StoreError::Invalid(e.to_string()))?;
        let mut tx = self.pool.begin_write().await?;
        sqlx::query(
            "INSERT INTO deployment_dns_status (deployment_id, state, records, synced_at) \
             VALUES (?, ?, ?, ?) ON CONFLICT (deployment_id) DO UPDATE SET \
             state = excluded.state, records = excluded.records, synced_at = excluded.synced_at",
        )
        .bind(deployment.to_string())
        .bind(&status.state)
        .bind(&records)
        .bind(&status.synced_at)
        .execute(&mut *tx)
        .await
        .map_err(map_conflict)?;
        tx.commit().await?;
        Ok(())
    }
}
