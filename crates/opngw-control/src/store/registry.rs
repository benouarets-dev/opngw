//! Persistence of the organization registries (ADR-0077): logins of the docker CLI and the command
//! line tool (ADR-0089; tokens stored hashed) and the audit records of pushes and deletions.

use async_trait::async_trait;
use sqlx::FromRow;
use time::OffsetDateTime;
use uuid::Uuid;

use super::sqlite::{OrgRow, append_audit, opt_ts, opt_uuid, ts, uuid};
use super::{SqliteStore, StoreError, StoreResult};
use crate::audit::AuditEntry;
use crate::clock;
use crate::domain::Organization;

/// Logins kept per user; a new one replaces the least recently used beyond this.
pub const MAX_LOGINS: i64 = 50;

/// A login at the registry: a refresh token of one user.
#[derive(Debug, Clone)]
pub struct RegistryLogin {
    /// Id.
    pub id: Uuid,
    /// SHA-256 of the refresh token.
    pub token_hash: Vec<u8>,
    /// Owner; access follows the owner's current rights.
    pub user_id: Uuid,
    /// The management token the login was made with; its limits apply, and the login ends with it.
    pub management_token_id: Option<Uuid>,
    /// Client, e.g. `docker` or `opngw cli`.
    pub label: String,
    /// The login also reaches the management API as its owner (`opngw login`, ADR-0089);
    /// otherwise only the registry.
    pub api: bool,
    /// Creation time.
    pub created_at: OffsetDateTime,
    /// Last token exchange.
    pub last_used_at: Option<OffsetDateTime>,
    /// Expiry; every use moves it forward.
    pub expires_at: OffsetDateTime,
}

/// Persistence of the organization registries.
#[async_trait]
pub trait RegistryStore: Send + Sync + std::fmt::Debug {
    /// The organization with this slug (registry names start with it).
    async fn organization_by_slug(&self, slug: &str) -> StoreResult<Option<Organization>>;
    /// Stores a login; beyond [`MAX_LOGINS`] the least recently used ones of the user end.
    async fn create_registry_login(
        &self,
        login: &RegistryLogin,
        audit: AuditEntry,
    ) -> StoreResult<()>;
    /// A login by the hash of its refresh token.
    async fn registry_login(&self, token_hash: &[u8]) -> StoreResult<Option<RegistryLogin>>;
    /// Logins of a user, newest first (expired ones included).
    async fn registry_logins(&self, user: Uuid) -> StoreResult<Vec<RegistryLogin>>;
    /// Records a use and the new expiry.
    async fn touch_registry_login(
        &self,
        id: Uuid,
        at: OffsetDateTime,
        expires_at: OffsetDateTime,
    ) -> StoreResult<()>;
    /// Ends a login of a user.
    async fn delete_registry_login(
        &self,
        user: Uuid,
        id: Uuid,
        audit: AuditEntry,
    ) -> StoreResult<()>;
    /// Records a change made through the registry (a push or a deletion).
    async fn record_registry_change(&self, audit: AuditEntry) -> StoreResult<()>;
}

#[derive(FromRow)]
struct LoginRow {
    id: String,
    token_hash: Vec<u8>,
    user_id: String,
    management_token_id: Option<String>,
    label: String,
    api: bool,
    created_at: String,
    last_used_at: Option<String>,
    expires_at: String,
}

impl LoginRow {
    fn into_login(self) -> StoreResult<RegistryLogin> {
        Ok(RegistryLogin {
            id: uuid(&self.id)?,
            token_hash: self.token_hash,
            user_id: uuid(&self.user_id)?,
            management_token_id: opt_uuid(self.management_token_id.as_deref())?,
            label: self.label,
            api: self.api,
            created_at: ts(&self.created_at)?,
            last_used_at: opt_ts(self.last_used_at.as_deref())?,
            expires_at: ts(&self.expires_at)?,
        })
    }
}

macro_rules! columns {
    () => {
        "id, token_hash, user_id, management_token_id, label, api, created_at, last_used_at, \
         expires_at"
    };
}

#[async_trait]
impl RegistryStore for SqliteStore {
    async fn organization_by_slug(&self, slug: &str) -> StoreResult<Option<Organization>> {
        let row: Option<OrgRow> =
            sqlx::query_as("SELECT id, name, slug, created_at FROM organizations WHERE slug = ?")
                .bind(slug)
                .fetch_optional(&self.pool)
                .await?;
        row.map(OrgRow::into_org).transpose()
    }

    async fn create_registry_login(
        &self,
        login: &RegistryLogin,
        audit: AuditEntry,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        sqlx::query(concat!(
            "INSERT INTO registry_logins (",
            columns!(),
            ") VALUES (?, ?, ?, ?, ?, ?, ?, NULL, ?)"
        ))
        .bind(login.id.to_string())
        .bind(&login.token_hash)
        .bind(login.user_id.to_string())
        .bind(login.management_token_id.map(|id| id.to_string()))
        .bind(&login.label)
        .bind(login.api)
        .bind(clock::format(login.created_at))
        .bind(clock::format(login.expires_at))
        .execute(&mut *tx)
        .await
        .map_err(super::sqlite::map_conflict)?;
        // Pipelines log in on every run: old logins make room instead of failing the new one.
        sqlx::query(
            "DELETE FROM registry_logins WHERE user_id = ? AND id NOT IN \
             (SELECT id FROM registry_logins WHERE user_id = ? \
              ORDER BY COALESCE(last_used_at, created_at) DESC, created_at DESC LIMIT ?)",
        )
        .bind(login.user_id.to_string())
        .bind(login.user_id.to_string())
        .bind(MAX_LOGINS)
        .execute(&mut *tx)
        .await?;
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn registry_login(&self, token_hash: &[u8]) -> StoreResult<Option<RegistryLogin>> {
        let row: Option<LoginRow> = sqlx::query_as(concat!(
            "SELECT ",
            columns!(),
            " FROM registry_logins WHERE token_hash = ?"
        ))
        .bind(token_hash)
        .fetch_optional(&self.pool)
        .await?;
        row.map(LoginRow::into_login).transpose()
    }

    async fn registry_logins(&self, user: Uuid) -> StoreResult<Vec<RegistryLogin>> {
        let rows: Vec<LoginRow> = sqlx::query_as(concat!(
            "SELECT ",
            columns!(),
            " FROM registry_logins WHERE user_id = ? ORDER BY created_at DESC"
        ))
        .bind(user.to_string())
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter().map(LoginRow::into_login).collect()
    }

    async fn touch_registry_login(
        &self,
        id: Uuid,
        at: OffsetDateTime,
        expires_at: OffsetDateTime,
    ) -> StoreResult<()> {
        sqlx::query("UPDATE registry_logins SET last_used_at = ?, expires_at = ? WHERE id = ?")
            .bind(clock::format(at))
            .bind(clock::format(expires_at))
            .bind(id.to_string())
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    async fn delete_registry_login(
        &self,
        user: Uuid,
        id: Uuid,
        audit: AuditEntry,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let n = sqlx::query("DELETE FROM registry_logins WHERE user_id = ? AND id = ?")
            .bind(user.to_string())
            .bind(id.to_string())
            .execute(&mut *tx)
            .await?
            .rows_affected();
        if n == 0 {
            return Err(StoreError::NotFound);
        }
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn record_registry_change(&self, audit: AuditEntry) -> StoreResult<()> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::{Bootstrap, Store, StoredPasskey};

    #[tokio::test]
    async fn logins_beyond_the_limit_make_room() {
        let store = SqliteStore::open("sqlite::memory:").await.unwrap();
        let now = clock::now();
        let user = crate::domain::User {
            id: Uuid::now_v7(),
            email: "a@example.com".into(),
            display_name: "A".into(),
            super_admin: true,
            platform_admin: true,
            sso_idp_id: None,
            created_at: now,
        };
        let org = Organization {
            id: Uuid::now_v7(),
            name: "Acme".into(),
            slug: "acme".into(),
            created_at: now,
        };
        store
            .bootstrap(&Bootstrap {
                passkey: StoredPasskey {
                    id: Uuid::now_v7(),
                    user_id: user.id,
                    name: "k".into(),
                    credential_id: "c".into(),
                    credential: "{}".into(),
                    created_at: now,
                    last_used_at: None,
                },
                tenant: crate::domain::Tenant {
                    id: Uuid::now_v7(),
                    organization_id: org.id,
                    name: "T".into(),
                    slug: "t".into(),
                    region: None,
                    created_at: now,
                },
                organization: org.clone(),
                user: user.clone(),
            })
            .await
            .unwrap();
        assert_eq!(
            store
                .organization_by_slug("acme")
                .await
                .unwrap()
                .unwrap()
                .id,
            org.id
        );
        assert!(store.organization_by_slug("other").await.unwrap().is_none());
        let mut first = None;
        for n in 0..=MAX_LOGINS {
            let login = RegistryLogin {
                id: Uuid::now_v7(),
                token_hash: n.to_be_bytes().to_vec(),
                user_id: user.id,
                management_token_id: None,
                label: "docker".into(),
                api: false,
                created_at: now + time::Duration::seconds(n),
                last_used_at: None,
                expires_at: now + time::Duration::days(90),
            };
            first.get_or_insert(login.id);
            store
                .create_registry_login(&login, AuditEntry::new(Some(user.id), "t", "t"))
                .await
                .unwrap();
        }
        let logins = store.registry_logins(user.id).await.unwrap();
        assert_eq!(logins.len(), usize::try_from(MAX_LOGINS).unwrap());
        assert!(logins.iter().all(|l| Some(l.id) != first), "oldest ended");
    }
}
