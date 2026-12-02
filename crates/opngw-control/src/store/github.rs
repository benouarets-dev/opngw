//! The GitHub App of the installation and its installations per tenant (ADR-0059).

use async_trait::async_trait;
use time::OffsetDateTime;
use uuid::Uuid;

use super::sqlite::{append_audit, map_conflict, ts, uuid};
use super::{SqliteStore, StoreError, StoreResult};
use crate::audit::AuditEntry;
use crate::clock;

/// The GitHub App; secrets sealed with the vault.
#[derive(Clone)]
pub struct GitHubApp {
    pub app_id: i64,
    pub slug: String,
    /// `https://github.com/apps/<slug>`.
    pub html_url: String,
    pub client_id: String,
    pub sealed_client_secret: Vec<u8>,
    /// PEM of the app's private key.
    pub sealed_private_key: Vec<u8>,
    pub sealed_webhook_secret: Vec<u8>,
    pub created_at: OffsetDateTime,
}

impl std::fmt::Debug for GitHubApp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GitHubApp")
            .field("app_id", &self.app_id)
            .field("slug", &self.slug)
            .field("client_id", &self.client_id)
            .finish_non_exhaustive()
    }
}

/// An installation of the app, bound to a tenant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitHubInstallation {
    pub installation_id: i64,
    pub tenant_id: Uuid,
    /// Account (user or organization) the app is installed on.
    pub account: String,
    pub created_at: OffsetDateTime,
}

#[async_trait]
pub trait GitHubStore: Send + Sync + std::fmt::Debug {
    async fn github_app(&self) -> StoreResult<Option<GitHubApp>>;
    /// Stores the app (replaces an earlier one).
    async fn set_github_app(&self, app: &GitHubApp, audit: AuditEntry) -> StoreResult<()>;
    /// Removes the app and every installation binding.
    async fn delete_github_app(&self, audit: AuditEntry) -> StoreResult<()>;
    async fn github_installations(&self, tenant: Uuid) -> StoreResult<Vec<GitHubInstallation>>;
    async fn github_installation(&self, id: i64) -> StoreResult<Option<GitHubInstallation>>;
    /// Binds an installation to a tenant; `Conflict` if another tenant has it.
    async fn bind_github_installation(
        &self,
        installation: &GitHubInstallation,
        audit: AuditEntry,
    ) -> StoreResult<()>;
    /// Removes a binding (the tenant's, or with `None` any: the app was uninstalled).
    async fn unbind_github_installation(
        &self,
        id: i64,
        tenant: Option<Uuid>,
        audit: AuditEntry,
    ) -> StoreResult<()>;
}

#[derive(sqlx::FromRow)]
struct InstallationRow {
    installation_id: i64,
    tenant_id: String,
    account: String,
    created_at: String,
}

impl InstallationRow {
    fn into_installation(self) -> StoreResult<GitHubInstallation> {
        Ok(GitHubInstallation {
            installation_id: self.installation_id,
            tenant_id: uuid(&self.tenant_id)?,
            account: self.account,
            created_at: ts(&self.created_at)?,
        })
    }
}

#[async_trait]
impl GitHubStore for SqliteStore {
    async fn github_app(&self) -> StoreResult<Option<GitHubApp>> {
        type Row = (
            i64,
            String,
            String,
            String,
            Vec<u8>,
            Vec<u8>,
            Vec<u8>,
            String,
        );
        let row: Option<Row> = sqlx::query_as(
            "SELECT app_id, slug, html_url, client_id, sealed_client_secret, sealed_private_key, \
             sealed_webhook_secret, created_at FROM github_app WHERE id = 1",
        )
        .fetch_optional(&self.pool)
        .await?;
        row.map(
            |(app_id, slug, html_url, client_id, secret, key, webhook, created)| {
                Ok(GitHubApp {
                    app_id,
                    slug,
                    html_url,
                    client_id,
                    sealed_client_secret: secret,
                    sealed_private_key: key,
                    sealed_webhook_secret: webhook,
                    created_at: ts(&created)?,
                })
            },
        )
        .transpose()
    }

    async fn set_github_app(&self, app: &GitHubApp, audit: AuditEntry) -> StoreResult<()> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        sqlx::query(
            "INSERT OR REPLACE INTO github_app (id, app_id, slug, html_url, client_id, \
             sealed_client_secret, sealed_private_key, sealed_webhook_secret, created_at) \
             VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(app.app_id)
        .bind(&app.slug)
        .bind(&app.html_url)
        .bind(&app.client_id)
        .bind(&app.sealed_client_secret)
        .bind(&app.sealed_private_key)
        .bind(&app.sealed_webhook_secret)
        .bind(clock::format(app.created_at))
        .execute(&mut *tx)
        .await?;
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn delete_github_app(&self, audit: AuditEntry) -> StoreResult<()> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let removed = sqlx::query("DELETE FROM github_app WHERE id = 1")
            .execute(&mut *tx)
            .await?
            .rows_affected();
        if removed == 0 {
            return Err(StoreError::NotFound);
        }
        sqlx::query("DELETE FROM github_installations")
            .execute(&mut *tx)
            .await?;
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn github_installations(&self, tenant: Uuid) -> StoreResult<Vec<GitHubInstallation>> {
        let rows: Vec<InstallationRow> = sqlx::query_as(
            "SELECT installation_id, tenant_id, account, created_at FROM github_installations \
             WHERE tenant_id = ? ORDER BY account",
        )
        .bind(tenant.to_string())
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter()
            .map(InstallationRow::into_installation)
            .collect()
    }

    async fn github_installation(&self, id: i64) -> StoreResult<Option<GitHubInstallation>> {
        let row: Option<InstallationRow> = sqlx::query_as(
            "SELECT installation_id, tenant_id, account, created_at FROM github_installations \
             WHERE installation_id = ?",
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await?;
        row.map(InstallationRow::into_installation).transpose()
    }

    async fn bind_github_installation(
        &self,
        installation: &GitHubInstallation,
        audit: AuditEntry,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let owner: Option<String> = sqlx::query_scalar(
            "SELECT tenant_id FROM github_installations WHERE installation_id = ?",
        )
        .bind(installation.installation_id)
        .fetch_optional(&mut *tx)
        .await?;
        match owner {
            Some(owner) if owner != installation.tenant_id.to_string() => {
                return Err(StoreError::Conflict);
            }
            Some(_) => {}
            None => {
                sqlx::query(
                    "INSERT INTO github_installations (installation_id, tenant_id, account, \
                     created_at) VALUES (?, ?, ?, ?)",
                )
                .bind(installation.installation_id)
                .bind(installation.tenant_id.to_string())
                .bind(&installation.account)
                .bind(clock::format(installation.created_at))
                .execute(&mut *tx)
                .await
                .map_err(map_conflict)?;
            }
        }
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn unbind_github_installation(
        &self,
        id: i64,
        tenant: Option<Uuid>,
        audit: AuditEntry,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let removed =
            match tenant {
                Some(tenant) => sqlx::query(
                    "DELETE FROM github_installations WHERE installation_id = ? AND tenant_id = ?",
                )
                .bind(id)
                .bind(tenant.to_string())
                .execute(&mut *tx)
                .await?,
                None => {
                    sqlx::query("DELETE FROM github_installations WHERE installation_id = ?")
                        .bind(id)
                        .execute(&mut *tx)
                        .await?
                }
            }
            .rows_affected();
        if removed == 0 {
            return Err(StoreError::NotFound);
        }
        // Sources read through it can no longer build until they are connected again.
        sqlx::query(
            "UPDATE application_sources SET installation_id = NULL, auto_deploy = 0 \
             WHERE installation_id = ?",
        )
        .bind(id)
        .execute(&mut *tx)
        .await?;
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }
}
