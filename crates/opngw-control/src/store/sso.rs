//! Persistence of console SSO ([`SsoStore`]) – SQLite implementation.

use async_trait::async_trait;
use sqlx::FromRow;
use uuid::Uuid;

use super::sqlite::{append_audit, map_conflict, opt_uuid, ts, uuid};
use super::{SqliteStore, StoreError, StoreResult};
use crate::audit::AuditEntry;
use crate::clock;
use crate::domain::TenantRole;
use crate::sso::{BindResult, GroupRole, IdentityProvider, ProviderConfig, SsoRequest};

/// Which accounts to bind to an IdP.
#[derive(Debug, Clone)]
pub enum BindTarget {
    /// One account (must be a member of the IdP's tenant, or a platform admin for the platform IdP).
    User(Uuid),
    /// All members of the tenant, or all platform admins (never the super admin).
    All,
}

/// Identity providers, bindings and pending sign-ins.
#[async_trait]
pub trait SsoStore: Send + Sync + std::fmt::Debug {
    /// The IdP of a tenant, or the platform IdP for `None`.
    async fn idp_of(&self, tenant: Option<Uuid>) -> StoreResult<Option<IdentityProvider>>;
    /// An IdP with its sealed client secret.
    async fn idp(&self, id: Uuid) -> StoreResult<Option<(IdentityProvider, Option<Vec<u8>>)>>;
    /// Creates or updates the IdP of a tenant / the platform. `secret`: `None` keeps the stored one,
    /// `Some(None)` removes it.
    async fn save_idp(
        &self,
        idp: &IdentityProvider,
        secret: Option<Option<Vec<u8>>>,
        reset_links: bool,
        audit: AuditEntry,
    ) -> StoreResult<()>;
    /// Deletes an IdP; bound accounts fall back to passkeys.
    async fn delete_idp(&self, id: Uuid, audit: AuditEntry) -> StoreResult<()>;
    /// Binds accounts to an IdP; accounts bound to another IdP are reported, not changed.
    async fn bind(
        &self,
        idp: &IdentityProvider,
        target: BindTarget,
        audit: AuditEntry,
    ) -> StoreResult<BindResult>;
    /// Removes the binding of an account to this IdP.
    async fn unbind(&self, idp: Uuid, user: Uuid, audit: AuditEntry) -> StoreResult<()>;

    /// Stores a started sign-in.
    async fn create_sso_request(&self, request: &SsoRequest) -> StoreResult<()>;
    /// Group → role mapping of an identity provider, in order.
    async fn group_roles(&self, idp: Uuid) -> StoreResult<Vec<GroupRole>>;
    /// Replaces the group → role mapping.
    async fn set_group_roles(
        &self,
        idp: Uuid,
        roles: &[GroupRole],
        audit: AuditEntry,
    ) -> StoreResult<()>;
    /// Takes a started sign-in (single use; expired ones are not returned).
    async fn take_sso_request(&self, state: &str) -> StoreResult<Option<SsoRequest>>;
    /// Account known to an IdP by subject.
    async fn identity(&self, idp: Uuid, subject: &str) -> StoreResult<Option<Uuid>>;
    /// Remembers the IdP subject of an account (first SSO sign-in).
    async fn link_identity(&self, idp: Uuid, subject: &str, user: Uuid) -> StoreResult<()>;
}

#[derive(FromRow)]
struct IdpRow {
    id: String,
    tenant_id: Option<String>,
    name: String,
    config: String,
    sealed_secret: Option<Vec<u8>>,
    #[sqlx(try_from = "crate::store::db::Flag")]
    enforce_new: bool,
    created_at: String,
    updated_at: String,
}

impl IdpRow {
    fn into_idp(self) -> StoreResult<(IdentityProvider, Option<Vec<u8>>)> {
        let config: ProviderConfig = serde_json::from_str(&self.config)
            .map_err(|e| StoreError::Corrupt(format!("idp config: {e}")))?;
        Ok((
            IdentityProvider {
                id: uuid(&self.id)?,
                tenant_id: opt_uuid(self.tenant_id.as_deref())?,
                name: self.name,
                config,
                has_secret: self.sealed_secret.is_some(),
                enforce_new: self.enforce_new,
                created_at: ts(&self.created_at)?,
                updated_at: ts(&self.updated_at)?,
            },
            self.sealed_secret,
        ))
    }
}

macro_rules! idp_select {
    ($where:literal) => {
        concat!(
            "SELECT id, tenant_id, name, config, sealed_secret, enforce_new, created_at, updated_at ",
            "FROM identity_providers ",
            $where
        )
    };
}

#[async_trait]
impl SsoStore for SqliteStore {
    async fn idp_of(&self, tenant: Option<Uuid>) -> StoreResult<Option<IdentityProvider>> {
        let row: Option<IdpRow> = match tenant {
            Some(t) => {
                sqlx::query_as(idp_select!("WHERE tenant_id = ?"))
                    .bind(t.to_string())
                    .fetch_optional(&self.pool)
                    .await?
            }
            None => {
                sqlx::query_as(idp_select!("WHERE tenant_id IS NULL"))
                    .fetch_optional(&self.pool)
                    .await?
            }
        };
        Ok(row.map(IdpRow::into_idp).transpose()?.map(|(idp, _)| idp))
    }

    async fn idp(&self, id: Uuid) -> StoreResult<Option<(IdentityProvider, Option<Vec<u8>>)>> {
        let row: Option<IdpRow> = sqlx::query_as(idp_select!("WHERE id = ?"))
            .bind(id.to_string())
            .fetch_optional(&self.pool)
            .await?;
        row.map(IdpRow::into_idp).transpose()
    }

    async fn save_idp(
        &self,
        idp: &IdentityProvider,
        secret: Option<Option<Vec<u8>>>,
        reset_links: bool,
        audit: AuditEntry,
    ) -> StoreResult<()> {
        let config =
            serde_json::to_string(&idp.config).map_err(|e| StoreError::Corrupt(e.to_string()))?;
        let mut tx = self.pool.begin_write().await?;
        sqlx::query(
            "INSERT INTO identity_providers (id, tenant_id, name, protocol, config, sealed_secret, enforce_new, created_at, updated_at) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) \
             ON CONFLICT (id) DO UPDATE SET name = excluded.name, protocol = excluded.protocol, config = excluded.config, \
             enforce_new = excluded.enforce_new, updated_at = excluded.updated_at",
        )
        .bind(idp.id.to_string())
        .bind(idp.tenant_id.map(|t| t.to_string()))
        .bind(&idp.name)
        .bind(idp.config.protocol())
        .bind(&config)
        .bind(secret.clone().flatten())
        .bind(idp.enforce_new)
        .bind(clock::format(idp.created_at))
        .bind(clock::format(idp.updated_at))
        .execute(&mut *tx)
        .await
        .map_err(map_conflict)?;
        if let Some(secret) = secret {
            sqlx::query("UPDATE identity_providers SET sealed_secret = ? WHERE id = ?")
                .bind(secret)
                .bind(idp.id.to_string())
                .execute(&mut *tx)
                .await?;
        }
        if reset_links {
            for sql in [
                "DELETE FROM user_identities WHERE idp_id = ?",
                "DELETE FROM sso_requests WHERE idp_id = ?",
            ] {
                sqlx::query(sql)
                    .bind(idp.id.to_string())
                    .execute(&mut *tx)
                    .await?;
            }
        }
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn delete_idp(&self, id: Uuid, audit: AuditEntry) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        let n = sqlx::query("DELETE FROM identity_providers WHERE id = ?")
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

    async fn bind(
        &self,
        idp: &IdentityProvider,
        target: BindTarget,
        audit: AuditEntry,
    ) -> StoreResult<BindResult> {
        let mut tx = self.pool.begin_write().await?;
        // Candidates: members of the tenant / platform admins, never the super admin.
        let candidates: Vec<(String, String, Option<String>)> = match idp.tenant_id {
            Some(tenant) => {
                sqlx::query_as(
                    "SELECT u.id, u.email, u.sso_idp_id FROM users u JOIN tenant_memberships m ON m.user_id = u.id \
                     WHERE m.tenant_id = ? AND u.super_admin = 0 AND u.disabled_at IS NULL ORDER BY u.email",
                )
                .bind(tenant.to_string())
                .fetch_all(&mut *tx)
                .await?
            }
            None => {
                sqlx::query_as(
                    "SELECT id, email, sso_idp_id FROM users \
                     WHERE platform_admin = 1 AND super_admin = 0 AND disabled_at IS NULL ORDER BY email",
                )
                .fetch_all(&mut *tx)
                .await?
            }
        };
        let selected: Vec<_> = match &target {
            BindTarget::All => candidates,
            BindTarget::User(user) => {
                let one: Vec<_> = candidates
                    .into_iter()
                    .filter(|(id, _, _)| *id == user.to_string())
                    .collect();
                if one.is_empty() {
                    return Err(StoreError::Rejected(
                        "the account is not a member here, or it is the super admin (never bound)",
                    ));
                }
                one
            }
        };
        let own = idp.id.to_string();
        let mut result = BindResult::default();
        for (id, email, bound) in selected {
            match bound {
                Some(other) if other != own => result.conflicts.push(email),
                Some(_) => {}
                None => {
                    sqlx::query("UPDATE users SET sso_idp_id = ? WHERE id = ?")
                        .bind(&own)
                        .bind(&id)
                        .execute(&mut *tx)
                        .await?;
                    result.bound += 1;
                }
            }
        }
        append_audit(
            &mut tx,
            audit.after(
                serde_json::json!({ "bound": result.bound, "conflicts": result.conflicts.len() }),
            ),
        )
        .await?;
        tx.commit().await?;
        Ok(result)
    }

    async fn unbind(&self, idp: Uuid, user: Uuid, audit: AuditEntry) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        let n = sqlx::query("UPDATE users SET sso_idp_id = NULL WHERE id = ? AND sso_idp_id = ?")
            .bind(user.to_string())
            .bind(idp.to_string())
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

    async fn create_sso_request(&self, r: &SsoRequest) -> StoreResult<()> {
        sqlx::query("DELETE FROM sso_requests WHERE expires_at < ?")
            .bind(clock::format(clock::now()))
            .execute(&self.pool)
            .await?;
        sqlx::query("INSERT INTO sso_requests (state, idp_id, user_id, email, nonce, verifier, expires_at, persistent) VALUES (?, ?, ?, ?, ?, ?, ?, ?)")
            .bind(&r.state)
            .bind(r.idp_id.to_string())
            .bind(r.user_id.map(|u| u.to_string()))
            .bind(r.email.as_deref())
            .bind(&r.nonce)
            .bind(&r.verifier)
            .bind(clock::format(r.expires_at))
            .bind(r.persistent)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    async fn take_sso_request(&self, state: &str) -> StoreResult<Option<SsoRequest>> {
        #[allow(clippy::type_complexity)]
        let row: Option<(
            String,
            String,
            Option<String>,
            Option<String>,
            String,
            String,
            String,
            crate::store::db::Flag,
        )> = sqlx::query_as(
            "DELETE FROM sso_requests WHERE state = ? AND expires_at > ? \
                 RETURNING state, idp_id, user_id, email, nonce, verifier, expires_at, persistent",
        )
        .bind(state)
        .bind(clock::format(clock::now()))
        .fetch_optional(&self.pool)
        .await?;
        row.map(
            |(state, idp_id, user_id, email, nonce, verifier, expires_at, persistent)| {
                Ok(SsoRequest {
                    state,
                    idp_id: uuid(&idp_id)?,
                    user_id: opt_uuid(user_id.as_deref())?,
                    email,
                    nonce,
                    verifier,
                    expires_at: ts(&expires_at)?,
                    persistent: persistent.0,
                })
            },
        )
        .transpose()
    }

    async fn group_roles(&self, idp: Uuid) -> StoreResult<Vec<GroupRole>> {
        let rows: Vec<(String, TenantRole)> = sqlx::query_as(
            "SELECT group_name, role FROM idp_group_roles WHERE idp_id = ? ORDER BY position",
        )
        .bind(idp.to_string())
        .fetch_all(&self.pool)
        .await?;
        Ok(rows
            .into_iter()
            .map(|(group, role)| GroupRole { group, role })
            .collect())
    }

    async fn set_group_roles(
        &self,
        idp: Uuid,
        roles: &[GroupRole],
        audit: AuditEntry,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        sqlx::query("DELETE FROM idp_group_roles WHERE idp_id = ?")
            .bind(idp.to_string())
            .execute(&mut *tx)
            .await?;
        for (position, mapping) in (0_i64..).zip(roles) {
            sqlx::query(
                "INSERT INTO idp_group_roles (idp_id, position, group_name, role) VALUES (?, ?, ?, ?)",
            )
            .bind(idp.to_string())
            .bind(position)
            .bind(&mapping.group)
            .bind(mapping.role)
            .execute(&mut *tx)
            .await
            .map_err(map_conflict)?;
        }
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn identity(&self, idp: Uuid, subject: &str) -> StoreResult<Option<Uuid>> {
        let id: Option<String> = sqlx::query_scalar(
            "SELECT user_id FROM user_identities WHERE idp_id = ? AND subject = ?",
        )
        .bind(idp.to_string())
        .bind(subject)
        .fetch_optional(&self.pool)
        .await?;
        id.as_deref().map(uuid).transpose()
    }

    async fn link_identity(&self, idp: Uuid, subject: &str, user: Uuid) -> StoreResult<()> {
        sqlx::query("INSERT INTO user_identities (idp_id, subject, user_id, created_at) VALUES (?, ?, ?, ?)")
            .bind(idp.to_string())
            .bind(subject)
            .bind(user.to_string())
            .bind(clock::format(clock::now()))
            .execute(&self.pool)
            .await
            .map_err(map_conflict)?;
        Ok(())
    }
}
