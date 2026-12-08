//! Persistence of the internal ACME server ([`AcmeServerStore`]) – SQLite implementation.

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use uuid::Uuid;

use super::sqlite::{append_audit, map_conflict, opt_uuid, ts, uuid};
use super::{SqliteStore, StoreError, StoreResult};
use crate::audit::AuditEntry;
use crate::clock;
use crate::store::db::DbConn;

/// An external account binding key.
#[derive(Debug, Clone)]
pub struct EabKey {
    /// Key id (`kid` in the binding).
    pub id: Uuid,
    /// Tenant the accounts belong to.
    pub tenant_id: Uuid,
    /// Display name.
    pub name: String,
    /// HMAC key, sealed.
    pub sealed_key: Vec<u8>,
    /// Creation time.
    pub created_at: OffsetDateTime,
    /// Creating user.
    pub created_by: Option<Uuid>,
    /// The application environment the key is bound to (ADR-0162 §3); `None`: a tenant key.
    pub environment: Option<(Uuid, String)>,
    /// A rotated environment key stays valid until then.
    pub retire_at: Option<OffsetDateTime>,
}

impl EabKey {
    /// Whether the key still admits accounts and orders at `now`.
    #[must_use]
    pub fn valid_at(&self, now: OffsetDateTime) -> bool {
        self.retire_at.is_none_or(|at| now < at)
    }
}

/// An ACME account of the internal server.
#[derive(Debug, Clone)]
pub struct ServerAccount {
    /// Id (last segment of the account URL).
    pub id: Uuid,
    /// Tenant.
    pub tenant_id: Uuid,
    /// Binding key it was created with.
    pub eab_id: Uuid,
    /// RFC 7638 thumbprint of the account key.
    pub thumbprint: String,
    /// Account key (JWK JSON).
    pub jwk: String,
    /// Creation time.
    pub created_at: OffsetDateTime,
}

/// An ACME identifier.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Identifier {
    /// `dns` or `ip`.
    #[serde(rename = "type")]
    pub kind: String,
    /// Name or address.
    pub value: String,
}

/// An order of the internal server.
#[derive(Debug, Clone)]
pub struct ServerOrder {
    /// Id.
    pub id: Uuid,
    /// Account.
    pub account_id: Uuid,
    /// Identifiers.
    pub identifiers: Vec<Identifier>,
    /// `ready` or `valid`.
    pub status: String,
    /// Expiry of an unfinished order.
    pub expires_at: OffsetDateTime,
    /// Issued chain (PEM) once valid.
    pub certificate_pem: Option<String>,
    /// Creation time.
    pub created_at: OffsetDateTime,
}

/// EAB keys, accounts and orders of the internal ACME server; with the platform directory's
/// records (ADR-0114).
#[async_trait]
pub trait AcmeServerStore: super::PlatformAcmeStore + Send + Sync + std::fmt::Debug {
    /// Binding keys of a tenant.
    async fn eab_keys(&self, tenant: Uuid) -> StoreResult<Vec<EabKey>>;
    /// One binding key.
    async fn eab_key(&self, id: Uuid) -> StoreResult<Option<EabKey>>;
    /// Stores a binding key.
    async fn create_eab_key(&self, key: &EabKey, audit: AuditEntry) -> StoreResult<()>;
    /// Deletes a binding key and the accounts created with it.
    async fn delete_eab_key(&self, tenant: Uuid, id: Uuid, audit: AuditEntry) -> StoreResult<()>;
    /// The keys of an application environment (ADR-0162 §3): the current one and rotated ones
    /// that are still valid, newest first.
    async fn environment_eab_keys(
        &self,
        application: Uuid,
        environment: &str,
    ) -> StoreResult<Vec<EabKey>>;
    /// Stores a new key of an application environment; the environment's current keys retire at
    /// `retire_at` (a rotation), or at once with `None`.
    async fn replace_environment_eab_key(
        &self,
        key: &EabKey,
        retire_at: Option<OffsetDateTime>,
        audit: AuditEntry,
    ) -> StoreResult<()>;
    /// Deletes every key of an application environment and their accounts; how many there were.
    async fn delete_environment_eab_keys(
        &self,
        application: Uuid,
        environment: &str,
        audit: Option<AuditEntry>,
    ) -> StoreResult<u64>;
    /// Deletes the keys whose rotation grace ended before `now`, and their accounts.
    async fn purge_retired_eab_keys(&self, now: OffsetDateTime) -> StoreResult<u64>;

    /// Account by key thumbprint.
    async fn account_by_thumbprint(&self, thumbprint: &str) -> StoreResult<Option<ServerAccount>>;
    /// Account by id.
    async fn server_account(&self, id: Uuid) -> StoreResult<Option<ServerAccount>>;
    /// Stores an account.
    async fn create_server_account(
        &self,
        account: &ServerAccount,
        audit: AuditEntry,
    ) -> StoreResult<()>;

    /// Stores an order.
    async fn create_server_order(&self, order: &ServerOrder) -> StoreResult<()>;
    /// One order.
    async fn server_order(&self, id: Uuid) -> StoreResult<Option<ServerOrder>>;
    /// Marks an order valid with its certificate (only if still `ready`).
    async fn complete_server_order(&self, id: Uuid, certificate_pem: &str) -> StoreResult<bool>;
}

fn corrupt(e: impl std::fmt::Display) -> StoreError {
    StoreError::Corrupt(e.to_string())
}

type EabRow = (
    String,
    String,
    String,
    Vec<u8>,
    String,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
);

/// `SELECT` of every key column (static, as sqlx wants) followed by `$rest`.
macro_rules! select_eab {
    ($rest:literal) => {
        concat!(
            "SELECT id, tenant_id, name, sealed_key, created_at, created_by, application_id, \
             environment, retire_at FROM acme_eab_keys ",
            $rest
        )
    };
}

fn eab(row: EabRow) -> StoreResult<EabKey> {
    let (
        id,
        tenant_id,
        name,
        sealed_key,
        created_at,
        created_by,
        application,
        environment,
        retire_at,
    ) = row;
    let environment = match (application, environment) {
        (Some(application), Some(environment)) => Some((uuid(&application)?, environment)),
        _ => None,
    };
    Ok(EabKey {
        id: uuid(&id)?,
        tenant_id: uuid(&tenant_id)?,
        name,
        sealed_key,
        created_at: ts(&created_at)?,
        created_by: opt_uuid(created_by.as_deref())?,
        environment,
        retire_at: retire_at.as_deref().map(ts).transpose()?,
    })
}

/// Inserts a key (in the caller's transaction).
async fn insert_eab_key(conn: &mut DbConn, key: &EabKey) -> StoreResult<()> {
    sqlx::query(
        "INSERT INTO acme_eab_keys (id, tenant_id, name, sealed_key, created_at, created_by, \
         application_id, environment, retire_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(key.id.to_string())
    .bind(key.tenant_id.to_string())
    .bind(&key.name)
    .bind(&key.sealed_key)
    .bind(clock::format(key.created_at))
    .bind(key.created_by.map(|u| u.to_string()))
    .bind(key.environment.as_ref().map(|(a, _)| a.to_string()))
    .bind(key.environment.as_ref().map(|(_, e)| e.clone()))
    .bind(key.retire_at.map(clock::format))
    .execute(&mut *conn)
    .await
    .map_err(map_conflict)?;
    Ok(())
}

type AccountRow = (String, String, String, String, String, String);

fn account(row: AccountRow) -> StoreResult<ServerAccount> {
    let (id, tenant_id, eab_id, thumbprint, jwk, created_at) = row;
    Ok(ServerAccount {
        id: uuid(&id)?,
        tenant_id: uuid(&tenant_id)?,
        eab_id: uuid(&eab_id)?,
        thumbprint,
        jwk,
        created_at: ts(&created_at)?,
    })
}

#[async_trait]
impl AcmeServerStore for SqliteStore {
    async fn eab_keys(&self, tenant: Uuid) -> StoreResult<Vec<EabKey>> {
        let rows: Vec<EabRow> =
            sqlx::query_as(select_eab!("WHERE tenant_id = ? ORDER BY created_at, id"))
                .bind(tenant.to_string())
                .fetch_all(&self.pool)
                .await?;
        rows.into_iter().map(eab).collect()
    }

    async fn eab_key(&self, id: Uuid) -> StoreResult<Option<EabKey>> {
        let row: Option<EabRow> = sqlx::query_as(select_eab!("WHERE id = ?"))
            .bind(id.to_string())
            .fetch_optional(&self.pool)
            .await?;
        row.map(eab).transpose()
    }

    async fn create_eab_key(&self, key: &EabKey, audit: AuditEntry) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        insert_eab_key(&mut tx, key).await?;
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn delete_eab_key(&self, tenant: Uuid, id: Uuid, audit: AuditEntry) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        let n = sqlx::query("DELETE FROM acme_eab_keys WHERE id = ? AND tenant_id = ?")
            .bind(id.to_string())
            .bind(tenant.to_string())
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

    async fn environment_eab_keys(
        &self,
        application: Uuid,
        environment: &str,
    ) -> StoreResult<Vec<EabKey>> {
        let rows: Vec<EabRow> = sqlx::query_as(select_eab!(
            "WHERE application_id = ? AND environment = ? ORDER BY created_at DESC, id DESC"
        ))
        .bind(application.to_string())
        .bind(environment)
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter().map(eab).collect()
    }

    async fn replace_environment_eab_key(
        &self,
        key: &EabKey,
        retire_at: Option<OffsetDateTime>,
        audit: AuditEntry,
    ) -> StoreResult<()> {
        let (application, environment) = key
            .environment
            .as_ref()
            .ok_or_else(|| StoreError::Corrupt("not an environment key".into()))?;
        let mut tx = self.pool.begin_write().await?;
        match retire_at {
            // Keys already retiring keep their earlier end.
            Some(at) => {
                sqlx::query(
                    "UPDATE acme_eab_keys SET retire_at = ? WHERE application_id = ? \
                     AND environment = ? AND retire_at IS NULL",
                )
                .bind(clock::format(at))
                .bind(application.to_string())
                .bind(environment)
                .execute(&mut *tx)
                .await?;
            }
            None => {
                sqlx::query(
                    "DELETE FROM acme_eab_keys WHERE application_id = ? AND environment = ?",
                )
                .bind(application.to_string())
                .bind(environment)
                .execute(&mut *tx)
                .await?;
            }
        }
        insert_eab_key(&mut tx, key).await?;
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn delete_environment_eab_keys(
        &self,
        application: Uuid,
        environment: &str,
        audit: Option<AuditEntry>,
    ) -> StoreResult<u64> {
        let mut tx = self.pool.begin_write().await?;
        let n =
            sqlx::query("DELETE FROM acme_eab_keys WHERE application_id = ? AND environment = ?")
                .bind(application.to_string())
                .bind(environment)
                .execute(&mut *tx)
                .await?
                .rows_affected();
        if n > 0
            && let Some(audit) = audit
        {
            append_audit(&mut tx, audit).await?;
        }
        tx.commit().await?;
        Ok(n)
    }

    async fn purge_retired_eab_keys(&self, now: OffsetDateTime) -> StoreResult<u64> {
        let mut tx = self.pool.begin_write().await?;
        let n =
            sqlx::query("DELETE FROM acme_eab_keys WHERE retire_at IS NOT NULL AND retire_at <= ?")
                .bind(clock::format(now))
                .execute(&mut *tx)
                .await?
                .rows_affected();
        tx.commit().await?;
        Ok(n)
    }

    async fn account_by_thumbprint(&self, thumbprint: &str) -> StoreResult<Option<ServerAccount>> {
        let row: Option<AccountRow> = sqlx::query_as(
            "SELECT id, tenant_id, eab_id, thumbprint, jwk, created_at FROM acme_server_accounts WHERE thumbprint = ?",
        )
        .bind(thumbprint)
        .fetch_optional(&self.pool)
        .await?;
        row.map(account).transpose()
    }

    async fn server_account(&self, id: Uuid) -> StoreResult<Option<ServerAccount>> {
        let row: Option<AccountRow> = sqlx::query_as(
            "SELECT id, tenant_id, eab_id, thumbprint, jwk, created_at FROM acme_server_accounts WHERE id = ?",
        )
        .bind(id.to_string())
        .fetch_optional(&self.pool)
        .await?;
        row.map(account).transpose()
    }

    async fn create_server_account(&self, a: &ServerAccount, audit: AuditEntry) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        sqlx::query(
            "INSERT INTO acme_server_accounts (id, tenant_id, eab_id, thumbprint, jwk, created_at) VALUES (?, ?, ?, ?, ?, ?)",
        )
        .bind(a.id.to_string())
        .bind(a.tenant_id.to_string())
        .bind(a.eab_id.to_string())
        .bind(&a.thumbprint)
        .bind(&a.jwk)
        .bind(clock::format(a.created_at))
        .execute(&mut *tx)
        .await
        .map_err(map_conflict)?;
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn create_server_order(&self, o: &ServerOrder) -> StoreResult<()> {
        sqlx::query(
            "INSERT INTO acme_server_orders (id, account_id, identifiers, status, expires_at, created_at) VALUES (?, ?, ?, ?, ?, ?)",
        )
        .bind(o.id.to_string())
        .bind(o.account_id.to_string())
        .bind(serde_json::to_string(&o.identifiers).map_err(corrupt)?)
        .bind(&o.status)
        .bind(clock::format(o.expires_at))
        .bind(clock::format(o.created_at))
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn server_order(&self, id: Uuid) -> StoreResult<Option<ServerOrder>> {
        let row: Option<(
            String,
            String,
            String,
            String,
            String,
            Option<String>,
            String,
        )> = sqlx::query_as(
            "SELECT id, account_id, identifiers, status, expires_at, certificate_pem, created_at \
             FROM acme_server_orders WHERE id = ?",
        )
        .bind(id.to_string())
        .fetch_optional(&self.pool)
        .await?;
        row.map(
            |(id, account_id, identifiers, status, expires_at, certificate_pem, created_at)| {
                Ok(ServerOrder {
                    id: uuid(&id)?,
                    account_id: uuid(&account_id)?,
                    identifiers: serde_json::from_str(&identifiers).map_err(corrupt)?,
                    status,
                    expires_at: ts(&expires_at)?,
                    certificate_pem,
                    created_at: ts(&created_at)?,
                })
            },
        )
        .transpose()
    }

    async fn complete_server_order(&self, id: Uuid, certificate_pem: &str) -> StoreResult<bool> {
        let n = sqlx::query(
            "UPDATE acme_server_orders SET status = 'valid', certificate_pem = ? WHERE id = ? AND status = 'ready'",
        )
        .bind(certificate_pem)
        .bind(id.to_string())
        .execute(&self.pool)
        .await?
        .rows_affected();
        Ok(n > 0)
    }
}
