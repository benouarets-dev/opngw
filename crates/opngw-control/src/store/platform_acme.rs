//! Persistence of the platform ACME directory ([`PlatformAcmeStore`], ADR-0114) – SQLite
//! implementation.

use async_trait::async_trait;
use time::OffsetDateTime;
use uuid::Uuid;

use super::acme_server::Identifier;
use super::sqlite::{append_audit, map_conflict, opt_ts, ts, uuid};
use super::{SqliteStore, StoreError, StoreResult};
use crate::audit::AuditEntry;
use crate::clock;

/// An account of the platform ACME directory.
#[derive(Debug, Clone)]
pub struct PlatformAccount {
    /// Id (last segment of the account URL).
    pub id: Uuid,
    /// RFC 7638 thumbprint of the account key.
    pub thumbprint: String,
    /// Account key (JWK JSON).
    pub jwk: String,
    /// Contact URIs.
    pub contact: Vec<String>,
    /// `valid` or `deactivated`.
    pub status: String,
    /// Creation time.
    pub created_at: OffsetDateTime,
}

/// An order of the platform ACME directory.
#[derive(Debug, Clone)]
pub struct PlatformOrder {
    /// Id.
    pub id: Uuid,
    /// Account.
    pub account_id: Uuid,
    /// Identifiers as requested (wildcards keep their `*.` prefix).
    pub identifiers: Vec<Identifier>,
    /// `pending`, `ready`, `processing`, `valid` or `invalid`.
    pub status: String,
    /// Expiry of an unfinished order.
    pub expires_at: OffsetDateTime,
    /// Problem document (JSON) of an invalid order.
    pub error: Option<String>,
    /// Serial of the issued certificate.
    pub certificate_serial: Option<String>,
    /// Issued chain (PEM) once valid.
    pub certificate_pem: Option<String>,
    /// Creation time.
    pub created_at: OffsetDateTime,
}

/// An authorization of one identifier of an order.
#[derive(Debug, Clone)]
pub struct PlatformAuthorization {
    /// Id.
    pub id: Uuid,
    /// Order.
    pub order_id: Uuid,
    /// Position of the identifier in the order.
    pub position: i64,
    /// DNS name (without the wildcard prefix).
    pub name: String,
    /// Whether the order named `*.{name}`.
    pub wildcard: bool,
    /// Challenge token (shared by the offered challenges).
    pub token: String,
    /// `pending`, `valid` or `invalid`.
    pub status: String,
    /// The challenge that was answered (`http-01` or `dns-01`).
    pub challenge: Option<String>,
    /// Whether a validation is running.
    pub processing: bool,
    /// Problem document (JSON) of a failed validation.
    pub error: Option<String>,
    /// Time of the successful validation.
    pub validated_at: Option<OffsetDateTime>,
    /// Expiry.
    pub expires_at: OffsetDateTime,
}

/// Accounts, orders and authorizations of the platform ACME directory.
#[async_trait]
pub trait PlatformAcmeStore: Send + Sync + std::fmt::Debug {
    /// Account by key thumbprint.
    async fn platform_account_by_thumbprint(
        &self,
        thumbprint: &str,
    ) -> StoreResult<Option<PlatformAccount>>;
    /// Account by id.
    async fn platform_account(&self, id: Uuid) -> StoreResult<Option<PlatformAccount>>;
    /// Stores an account.
    async fn create_platform_account(
        &self,
        account: &PlatformAccount,
        audit: AuditEntry,
    ) -> StoreResult<()>;
    /// Accounts created since `since` (rate limit).
    async fn platform_accounts_since(&self, since: OffsetDateTime) -> StoreResult<i64>;

    /// Orders of an account created since `since` (rate limit).
    async fn platform_orders_since(&self, account: Uuid, since: OffsetDateTime)
    -> StoreResult<i64>;
    /// Stores an order with its authorizations.
    async fn create_platform_order(
        &self,
        order: &PlatformOrder,
        authorizations: &[PlatformAuthorization],
    ) -> StoreResult<()>;
    /// One order.
    async fn platform_order(&self, id: Uuid) -> StoreResult<Option<PlatformOrder>>;
    /// Ids of an account's orders, newest first (at most 1000).
    async fn platform_order_ids(&self, account: Uuid) -> StoreResult<Vec<Uuid>>;
    /// The order that issued a certificate.
    async fn platform_order_by_serial(&self, serial: &str) -> StoreResult<Option<PlatformOrder>>;
    /// Authorizations of an order, by position.
    async fn platform_authorizations(&self, order: Uuid)
    -> StoreResult<Vec<PlatformAuthorization>>;
    /// One authorization.
    async fn platform_authorization(&self, id: Uuid) -> StoreResult<Option<PlatformAuthorization>>;
    /// Starts the validation of a pending authorization with `challenge`; `false` if it is not
    /// pending or already being validated.
    async fn start_platform_validation(&self, id: Uuid, challenge: &str) -> StoreResult<bool>;
    /// Records the result of a validation and moves the order on: `ready` once every
    /// authorization is valid, `invalid` as soon as one is invalid.
    async fn finish_platform_validation(&self, id: Uuid, error: Option<&str>) -> StoreResult<()>;
    /// Moves an order from `from` to `to`; `false` if it was not in `from`.
    async fn transition_platform_order(&self, id: Uuid, from: &str, to: &str) -> StoreResult<bool>;
    /// Marks a `processing` order valid with its certificate.
    async fn complete_platform_order(
        &self,
        id: Uuid,
        serial: &str,
        certificate_pem: &str,
    ) -> StoreResult<bool>;
}

fn corrupt(e: impl std::fmt::Display) -> StoreError {
    StoreError::Corrupt(e.to_string())
}

type AccountRow = (String, String, String, String, String, String);

fn account(row: AccountRow) -> StoreResult<PlatformAccount> {
    let (id, thumbprint, jwk, contact, status, created_at) = row;
    Ok(PlatformAccount {
        id: uuid(&id)?,
        thumbprint,
        jwk,
        contact: serde_json::from_str(&contact).map_err(corrupt)?,
        status,
        created_at: ts(&created_at)?,
    })
}

macro_rules! account_columns {
    () => {
        "id, thumbprint, jwk, contact, status, created_at"
    };
}

type OrderRow = (
    String,
    String,
    String,
    String,
    String,
    Option<String>,
    Option<String>,
    Option<String>,
    String,
);

macro_rules! order_columns {
    () => {
        "id, account_id, identifiers, status, expires_at, error, certificate_serial, certificate_pem, created_at"
    };
}

fn order(row: OrderRow) -> StoreResult<PlatformOrder> {
    let (id, account_id, identifiers, status, expires_at, error, serial, pem, created_at) = row;
    Ok(PlatformOrder {
        id: uuid(&id)?,
        account_id: uuid(&account_id)?,
        identifiers: serde_json::from_str(&identifiers).map_err(corrupt)?,
        status,
        expires_at: ts(&expires_at)?,
        error,
        certificate_serial: serial,
        certificate_pem: pem,
        created_at: ts(&created_at)?,
    })
}

type AuthzRow = (
    String,
    String,
    i64,
    String,
    crate::store::db::Flag,
    String,
    String,
    Option<String>,
    crate::store::db::Flag,
    Option<String>,
    Option<String>,
    String,
);

macro_rules! authz_columns {
    () => {
        "id, order_id, position, name, wildcard, token, status, challenge, processing, error, validated_at, expires_at"
    };
}

fn authorization(row: AuthzRow) -> StoreResult<PlatformAuthorization> {
    let (
        id,
        order_id,
        position,
        name,
        wildcard,
        token,
        status,
        challenge,
        processing,
        error,
        validated_at,
        expires_at,
    ) = row;
    Ok(PlatformAuthorization {
        id: uuid(&id)?,
        order_id: uuid(&order_id)?,
        position,
        name,
        wildcard: wildcard.0,
        token,
        status,
        challenge,
        processing: processing.0,
        error,
        validated_at: opt_ts(validated_at.as_deref())?,
        expires_at: ts(&expires_at)?,
    })
}

#[async_trait]
impl PlatformAcmeStore for SqliteStore {
    async fn platform_account_by_thumbprint(
        &self,
        thumbprint: &str,
    ) -> StoreResult<Option<PlatformAccount>> {
        let row: Option<AccountRow> = sqlx::query_as(concat!(
            "SELECT ",
            account_columns!(),
            " FROM platform_acme_accounts WHERE thumbprint = ?"
        ))
        .bind(thumbprint)
        .fetch_optional(&self.pool)
        .await?;
        row.map(account).transpose()
    }

    async fn platform_account(&self, id: Uuid) -> StoreResult<Option<PlatformAccount>> {
        let row: Option<AccountRow> = sqlx::query_as(concat!(
            "SELECT ",
            account_columns!(),
            " FROM platform_acme_accounts WHERE id = ?"
        ))
        .bind(id.to_string())
        .fetch_optional(&self.pool)
        .await?;
        row.map(account).transpose()
    }

    async fn create_platform_account(
        &self,
        a: &PlatformAccount,
        audit: AuditEntry,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        sqlx::query(
            "INSERT INTO platform_acme_accounts (id, thumbprint, jwk, contact, status, created_at) \
             VALUES (?, ?, ?, ?, ?, ?)",
        )
        .bind(a.id.to_string())
        .bind(&a.thumbprint)
        .bind(&a.jwk)
        .bind(serde_json::to_string(&a.contact).map_err(corrupt)?)
        .bind(&a.status)
        .bind(clock::format(a.created_at))
        .execute(&mut *tx)
        .await
        .map_err(map_conflict)?;
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn platform_accounts_since(&self, since: OffsetDateTime) -> StoreResult<i64> {
        Ok(
            sqlx::query_scalar("SELECT COUNT(*) FROM platform_acme_accounts WHERE created_at >= ?")
                .bind(clock::format(since))
                .fetch_one(&self.pool)
                .await?,
        )
    }

    async fn platform_orders_since(
        &self,
        account: Uuid,
        since: OffsetDateTime,
    ) -> StoreResult<i64> {
        Ok(sqlx::query_scalar(
            "SELECT COUNT(*) FROM platform_acme_orders WHERE account_id = ? AND created_at >= ?",
        )
        .bind(account.to_string())
        .bind(clock::format(since))
        .fetch_one(&self.pool)
        .await?)
    }

    async fn create_platform_order(
        &self,
        o: &PlatformOrder,
        authorizations: &[PlatformAuthorization],
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        sqlx::query(
            "INSERT INTO platform_acme_orders (id, account_id, identifiers, status, expires_at, created_at) \
             VALUES (?, ?, ?, ?, ?, ?)",
        )
        .bind(o.id.to_string())
        .bind(o.account_id.to_string())
        .bind(serde_json::to_string(&o.identifiers).map_err(corrupt)?)
        .bind(&o.status)
        .bind(clock::format(o.expires_at))
        .bind(clock::format(o.created_at))
        .execute(&mut *tx)
        .await?;
        for a in authorizations {
            sqlx::query(
                "INSERT INTO platform_acme_authorizations \
                 (id, order_id, position, name, wildcard, token, status, expires_at) \
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            )
            .bind(a.id.to_string())
            .bind(o.id.to_string())
            .bind(a.position)
            .bind(&a.name)
            .bind(a.wildcard)
            .bind(&a.token)
            .bind(&a.status)
            .bind(clock::format(a.expires_at))
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        Ok(())
    }

    async fn platform_order(&self, id: Uuid) -> StoreResult<Option<PlatformOrder>> {
        let row: Option<OrderRow> = sqlx::query_as(concat!(
            "SELECT ",
            order_columns!(),
            " FROM platform_acme_orders WHERE id = ?"
        ))
        .bind(id.to_string())
        .fetch_optional(&self.pool)
        .await?;
        row.map(order).transpose()
    }

    async fn platform_order_ids(&self, account: Uuid) -> StoreResult<Vec<Uuid>> {
        let rows: Vec<String> = sqlx::query_scalar(
            "SELECT id FROM platform_acme_orders WHERE account_id = ? \
             ORDER BY created_at DESC LIMIT 1000",
        )
        .bind(account.to_string())
        .fetch_all(&self.pool)
        .await?;
        rows.iter().map(|id| uuid(id)).collect()
    }

    async fn platform_order_by_serial(&self, serial: &str) -> StoreResult<Option<PlatformOrder>> {
        let row: Option<OrderRow> = sqlx::query_as(concat!(
            "SELECT ",
            order_columns!(),
            " FROM platform_acme_orders WHERE certificate_serial = ?"
        ))
        .bind(serial)
        .fetch_optional(&self.pool)
        .await?;
        row.map(order).transpose()
    }

    async fn platform_authorizations(
        &self,
        order: Uuid,
    ) -> StoreResult<Vec<PlatformAuthorization>> {
        let rows: Vec<AuthzRow> = sqlx::query_as(concat!(
            "SELECT ",
            authz_columns!(),
            " FROM platform_acme_authorizations WHERE order_id = ? ORDER BY position"
        ))
        .bind(order.to_string())
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter().map(authorization).collect()
    }

    async fn platform_authorization(&self, id: Uuid) -> StoreResult<Option<PlatformAuthorization>> {
        let row: Option<AuthzRow> = sqlx::query_as(concat!(
            "SELECT ",
            authz_columns!(),
            " FROM platform_acme_authorizations WHERE id = ?"
        ))
        .bind(id.to_string())
        .fetch_optional(&self.pool)
        .await?;
        row.map(authorization).transpose()
    }

    async fn start_platform_validation(&self, id: Uuid, challenge: &str) -> StoreResult<bool> {
        let n = sqlx::query(
            "UPDATE platform_acme_authorizations SET processing = 1, challenge = ? \
             WHERE id = ? AND status = 'pending' AND processing = 0",
        )
        .bind(challenge)
        .bind(id.to_string())
        .execute(&self.pool)
        .await?
        .rows_affected();
        Ok(n > 0)
    }

    async fn finish_platform_validation(&self, id: Uuid, error: Option<&str>) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        let status = if error.is_some() { "invalid" } else { "valid" };
        let order: Option<String> = sqlx::query_scalar(
            "UPDATE platform_acme_authorizations \
             SET processing = 0, status = ?, error = ?, validated_at = ? \
             WHERE id = ? AND processing = 1 RETURNING order_id",
        )
        .bind(status)
        .bind(error)
        .bind(error.is_none().then(|| clock::format(clock::now())))
        .bind(id.to_string())
        .fetch_optional(&mut *tx)
        .await?;
        if let Some(order) = order {
            if let Some(error) = error {
                sqlx::query(
                    "UPDATE platform_acme_orders SET status = 'invalid', error = ? \
                     WHERE id = ? AND status = 'pending'",
                )
                .bind(error)
                .bind(&order)
                .execute(&mut *tx)
                .await?;
            } else {
                sqlx::query(
                    "UPDATE platform_acme_orders SET status = 'ready' WHERE id = ? \
                     AND status = 'pending' AND NOT EXISTS (SELECT 1 FROM \
                     platform_acme_authorizations WHERE order_id = ? AND status <> 'valid')",
                )
                .bind(&order)
                .bind(&order)
                .execute(&mut *tx)
                .await?;
            }
        }
        tx.commit().await?;
        Ok(())
    }

    async fn transition_platform_order(&self, id: Uuid, from: &str, to: &str) -> StoreResult<bool> {
        let n =
            sqlx::query("UPDATE platform_acme_orders SET status = ? WHERE id = ? AND status = ?")
                .bind(to)
                .bind(id.to_string())
                .bind(from)
                .execute(&self.pool)
                .await?
                .rows_affected();
        Ok(n > 0)
    }

    async fn complete_platform_order(
        &self,
        id: Uuid,
        serial: &str,
        certificate_pem: &str,
    ) -> StoreResult<bool> {
        let n = sqlx::query(
            "UPDATE platform_acme_orders SET status = 'valid', certificate_serial = ?, \
             certificate_pem = ? WHERE id = ? AND status = 'processing'",
        )
        .bind(serial)
        .bind(certificate_pem)
        .bind(id.to_string())
        .execute(&self.pool)
        .await?
        .rows_affected();
        Ok(n > 0)
    }
}
