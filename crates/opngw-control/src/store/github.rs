//! The GitHub App of the installation and its installations, each owned by an organization or by
//! one person (ADR-0059, ADR-0084).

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

/// Who an installation is connected to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InstallationOwner {
    /// Every tenant of the organization can use it.
    Organization(Uuid),
    /// Usable by this person in the tenants where they work.
    User(Uuid),
}

impl InstallationOwner {
    const fn scope(self) -> &'static str {
        match self {
            Self::Organization(_) => "organization",
            Self::User(_) => "user",
        }
    }

    const fn id(self) -> Uuid {
        match self {
            Self::Organization(id) | Self::User(id) => id,
        }
    }
}

/// An installation of the app, connected to an organization or a person.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitHubInstallation {
    pub installation_id: i64,
    pub owner: InstallationOwner,
    /// Account (user or organization) the app is installed on.
    pub account: String,
    pub created_at: OffsetDateTime,
}

#[async_trait]
pub trait GitHubStore: Send + Sync + std::fmt::Debug {
    async fn github_app(&self) -> StoreResult<Option<GitHubApp>>;
    /// Stores the app (replaces an earlier one).
    async fn set_github_app(&self, app: &GitHubApp, audit: AuditEntry) -> StoreResult<()>;
    /// Removes the app and every installation (sources read through them are detached).
    async fn delete_github_app(&self, audit: AuditEntry) -> StoreResult<()>;
    /// Installations of an organization or of a person.
    async fn github_installations(
        &self,
        owner: InstallationOwner,
    ) -> StoreResult<Vec<GitHubInstallation>>;
    async fn github_installation(&self, id: i64) -> StoreResult<Option<GitHubInstallation>>;
    /// Installations usable in a tenant: those of its organization, and those of every person who
    /// still works in it (a tenant member, or an owner or admin of the organization). With
    /// `user`, only that person's own installations are added.
    async fn tenant_github_installations(
        &self,
        tenant: Uuid,
        user: Option<Uuid>,
    ) -> StoreResult<Vec<GitHubInstallation>>;
    /// Number of application sources read through an installation.
    async fn github_installation_sources(&self, id: i64) -> StoreResult<i64>;
    /// Connects an installation; `Conflict` if another organization or person has it.
    async fn bind_github_installation(
        &self,
        installation: &GitHubInstallation,
        audit: AuditEntry,
    ) -> StoreResult<()>;
    /// Removes a connection (the owner's, or with `None` any: the app was uninstalled). Sources
    /// read through it lose the installation and automatic deployment.
    async fn unbind_github_installation(
        &self,
        id: i64,
        owner: Option<InstallationOwner>,
        audit: AuditEntry,
    ) -> StoreResult<()>;
}

#[derive(sqlx::FromRow)]
struct InstallationRow {
    installation_id: i64,
    scope: String,
    organization_id: Option<String>,
    user_id: Option<String>,
    account: String,
    created_at: String,
}

impl InstallationRow {
    fn into_installation(self) -> StoreResult<GitHubInstallation> {
        let owner = match (self.scope.as_str(), self.organization_id, self.user_id) {
            ("organization", Some(org), _) => InstallationOwner::Organization(uuid(&org)?),
            ("user", _, Some(user)) => InstallationOwner::User(uuid(&user)?),
            _ => {
                return Err(StoreError::Corrupt(format!(
                    "GitHub installation {} without owner",
                    self.installation_id
                )));
            }
        };
        Ok(GitHubInstallation {
            installation_id: self.installation_id,
            owner,
            account: self.account,
            created_at: ts(&self.created_at)?,
        })
    }
}

fn installations(rows: Vec<InstallationRow>) -> StoreResult<Vec<GitHubInstallation>> {
    rows.into_iter()
        .map(InstallationRow::into_installation)
        .collect()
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
        let mut tx = self.pool.begin_write().await?;
        sqlx::query(
            "INSERT INTO github_app (id, app_id, slug, html_url, client_id, \
             sealed_client_secret, sealed_private_key, sealed_webhook_secret, created_at) \
             VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT (id) DO UPDATE SET \
             app_id = excluded.app_id, slug = excluded.slug, html_url = excluded.html_url, \
             client_id = excluded.client_id, sealed_client_secret = excluded.sealed_client_secret, \
             sealed_private_key = excluded.sealed_private_key, \
             sealed_webhook_secret = excluded.sealed_webhook_secret, created_at = excluded.created_at",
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
        let mut tx = self.pool.begin_write().await?;
        let removed = sqlx::query("DELETE FROM github_app WHERE id = 1")
            .execute(&mut *tx)
            .await?
            .rows_affected();
        if removed == 0 {
            return Err(StoreError::NotFound);
        }
        // The trigger of migration 0089 detaches the sources.
        sqlx::query("DELETE FROM github_installations")
            .execute(&mut *tx)
            .await?;
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn github_installations(
        &self,
        owner: InstallationOwner,
    ) -> StoreResult<Vec<GitHubInstallation>> {
        let rows: Vec<InstallationRow> = sqlx::query_as(
            "SELECT installation_id, scope, organization_id, user_id, account, created_at \
             FROM github_installations \
             WHERE scope = ?1 AND (organization_id = ?2 OR user_id = ?2) \
             ORDER BY account, installation_id",
        )
        .bind(owner.scope())
        .bind(owner.id().to_string())
        .fetch_all(&self.pool)
        .await?;
        installations(rows)
    }

    async fn github_installation(&self, id: i64) -> StoreResult<Option<GitHubInstallation>> {
        let row: Option<InstallationRow> = sqlx::query_as(
            "SELECT installation_id, scope, organization_id, user_id, account, created_at \
             FROM github_installations WHERE installation_id = ?",
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await?;
        row.map(InstallationRow::into_installation).transpose()
    }

    async fn tenant_github_installations(
        &self,
        tenant: Uuid,
        user: Option<Uuid>,
    ) -> StoreResult<Vec<GitHubInstallation>> {
        // A person's installation counts while that person is enabled and works in the tenant.
        let rows: Vec<InstallationRow> = sqlx::query_as(
            "SELECT i.installation_id, i.scope, i.organization_id, i.user_id, i.account, \
             i.created_at FROM github_installations i WHERE \
             (i.scope = 'organization' AND i.organization_id = \
                (SELECT organization_id FROM tenants WHERE id = ?1)) \
             OR (i.scope = 'user' AND (?2 IS NULL OR i.user_id = ?2) \
                AND EXISTS (SELECT 1 FROM users u WHERE u.id = i.user_id \
                    AND u.disabled_at IS NULL) \
                AND (EXISTS (SELECT 1 FROM tenant_memberships m \
                        WHERE m.tenant_id = ?1 AND m.user_id = i.user_id) \
                    OR EXISTS (SELECT 1 FROM org_memberships m JOIN tenants t \
                        ON t.organization_id = m.organization_id \
                        WHERE t.id = ?1 AND m.user_id = i.user_id \
                        AND m.role IN ('owner', 'admin')))) \
             ORDER BY i.scope, i.account, i.installation_id",
        )
        .bind(tenant.to_string())
        .bind(user.map(|u| u.to_string()))
        .fetch_all(&self.pool)
        .await?;
        installations(rows)
    }

    async fn github_installation_sources(&self, id: i64) -> StoreResult<i64> {
        Ok(
            sqlx::query_scalar(
                "SELECT COUNT(*) FROM application_sources WHERE installation_id = ?",
            )
            .bind(id)
            .fetch_one(&self.pool)
            .await?,
        )
    }

    async fn bind_github_installation(
        &self,
        installation: &GitHubInstallation,
        audit: AuditEntry,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        let current: Option<InstallationRow> = sqlx::query_as(
            "SELECT installation_id, scope, organization_id, user_id, account, created_at \
             FROM github_installations WHERE installation_id = ?",
        )
        .bind(installation.installation_id)
        .fetch_optional(&mut *tx)
        .await?;
        match current
            .map(InstallationRow::into_installation)
            .transpose()?
        {
            Some(current) if current.owner != installation.owner => {
                return Err(StoreError::Conflict);
            }
            Some(_) => {}
            None => {
                let (organization, user) = match installation.owner {
                    InstallationOwner::Organization(org) => (Some(org.to_string()), None),
                    InstallationOwner::User(user) => (None, Some(user.to_string())),
                };
                sqlx::query(
                    "INSERT INTO github_installations (installation_id, scope, \
                     organization_id, user_id, account, created_at) VALUES (?, ?, ?, ?, ?, ?)",
                )
                .bind(installation.installation_id)
                .bind(installation.owner.scope())
                .bind(organization)
                .bind(user)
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
        owner: Option<InstallationOwner>,
        audit: AuditEntry,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        let removed = match owner {
            Some(owner) => {
                sqlx::query(
                    "DELETE FROM github_installations WHERE installation_id = ?1 \
                     AND scope = ?2 AND (organization_id = ?3 OR user_id = ?3)",
                )
                .bind(id)
                .bind(owner.scope())
                .bind(owner.id().to_string())
                .execute(&mut *tx)
                .await?
            }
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
        // The trigger of migration 0089 detaches the sources read through it.
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use sqlx::sqlite::SqlitePoolOptions;

    use super::*;

    /// Migration 0089 turns every installation bound to a tenant into one of the tenant's
    /// organization, and detaching sources follows deletions of installations.
    #[tokio::test]
    async fn tenant_installations_become_organization_installations() {
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .unwrap();
        sqlx::query("PRAGMA foreign_keys = ON")
            .execute(&pool)
            .await
            .unwrap();
        let migrations = SqliteStore::migrations();
        for migration in migrations.iter().filter(|m| m.version < 89) {
            sqlx::raw_sql(migration.sql.clone())
                .execute(&pool)
                .await
                .unwrap();
        }
        let (org, tenant, app) = (Uuid::now_v7(), Uuid::now_v7(), Uuid::now_v7());
        let now = clock::format(clock::now());
        for sql in [
            format!(
                "INSERT INTO organizations (id, name, slug, created_at) \
                 VALUES ('{org}', 'Acme', 'acme', '{now}')"
            ),
            format!(
                "INSERT INTO tenants (id, organization_id, name, slug, created_at) \
                 VALUES ('{tenant}', '{org}', 'Default', 'default', '{now}')"
            ),
            format!(
                "INSERT INTO github_installations (installation_id, tenant_id, account, \
                 created_at) VALUES (7, '{tenant}', 'acme', '{now}')"
            ),
            format!(
                "INSERT INTO applications (id, tenant_id, name, manifest, created_at, \
                 updated_at) VALUES ('{app}', '{tenant}', 'shop', '', '{now}', '{now}')"
            ),
            format!(
                "INSERT INTO application_sources (application_id, repository, branch, path, \
                 installation_id, auto_deploy, updated_at) VALUES ('{app}', \
                 'https://github.com/acme/shop', 'main', '', 7, 1, '{now}')"
            ),
        ] {
            sqlx::raw_sql(sqlx::AssertSqlSafe(sql))
                .execute(&pool)
                .await
                .unwrap();
        }
        for migration in migrations.iter().filter(|m| m.version >= 89) {
            sqlx::raw_sql(migration.sql.clone())
                .execute(&pool)
                .await
                .unwrap();
        }
        let row: (i64, String, Option<String>, Option<String>, String) = sqlx::query_as(
            "SELECT installation_id, scope, organization_id, user_id, account \
             FROM github_installations",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(
            row,
            (
                7,
                "organization".into(),
                Some(org.to_string()),
                None,
                "acme".into()
            )
        );
        // A row needs exactly the owner its scope names.
        let invalid = sqlx::query(
            "INSERT INTO github_installations (installation_id, scope, organization_id, \
             user_id, account, created_at) VALUES (8, 'user', ?, NULL, 'x', '')",
        )
        .bind(org.to_string())
        .execute(&pool)
        .await;
        assert!(invalid.is_err());
        // Deleting the organization removes its installation and detaches the source.
        sqlx::query("DELETE FROM github_installations")
            .execute(&pool)
            .await
            .unwrap();
        let source: (Option<i64>, i64) =
            sqlx::query_as("SELECT installation_id, auto_deploy FROM application_sources")
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(source, (None, 0));
    }
}
