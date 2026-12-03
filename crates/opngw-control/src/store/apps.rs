//! Persistence of the mobile app's sign-ins (ADR-0078): app sessions (stored hashed) with their
//! push token and the events their owner wants to be notified about.

use async_trait::async_trait;
use sqlx::FromRow;
use time::OffsetDateTime;
use uuid::Uuid;

use super::sqlite::{append_audit, opt_ts, ts, uuid};
use super::{SqliteStore, StoreError, StoreResult};
use crate::audit::AuditEntry;
use crate::clock;
use crate::domain::Surface;

/// App sign-ins kept per user; a new one replaces the least recently used beyond this.
pub const MAX_APP_LOGINS: i64 = 20;

/// A sign-in of the mobile app: a bearer token of one user.
#[derive(Debug, Clone)]
pub struct AppLogin {
    /// Id.
    pub id: Uuid,
    /// SHA-256 of the token.
    pub token_hash: Vec<u8>,
    /// Owner; the app acts with the owner's current rights.
    pub user_id: Uuid,
    /// The surface whose console approved the sign-in; the session is valid only there.
    pub surface: Surface,
    /// Device name the app sent, e.g. `Anna's iPhone`.
    pub label: String,
    /// Creation time.
    pub created_at: OffsetDateTime,
    /// Last request.
    pub last_used_at: Option<OffsetDateTime>,
    /// Expiry; every use moves it forward.
    pub expires_at: OffsetDateTime,
    /// Expo push token of the device, if notifications are on.
    pub push_token: Option<String>,
    /// Events to notify about (`deployment_failed`, `certificate_expiring`, `security_event`).
    pub push_events: Vec<String>,
}

/// A device to notify.
#[derive(Debug, Clone)]
pub struct PushTarget {
    /// The app sign-in.
    pub login: Uuid,
    /// Expo push token.
    pub token: String,
    /// Events it wants.
    pub events: Vec<String>,
}

/// Persistence of the app sign-ins.
#[async_trait]
pub trait AppLoginStore: Send + Sync + std::fmt::Debug {
    /// Stores a sign-in; beyond [`MAX_APP_LOGINS`] the least recently used ones of the user end.
    async fn create_app_login(&self, login: &AppLogin, audit: AuditEntry) -> StoreResult<()>;
    /// A sign-in by the hash of its token.
    async fn app_login(&self, token_hash: &[u8]) -> StoreResult<Option<AppLogin>>;
    /// Sign-ins of a user, newest first (expired ones included).
    async fn app_logins(&self, user: Uuid) -> StoreResult<Vec<AppLogin>>;
    /// Records a use and the new expiry.
    async fn touch_app_login(
        &self,
        id: Uuid,
        at: OffsetDateTime,
        expires_at: OffsetDateTime,
    ) -> StoreResult<()>;
    /// Ends a sign-in of a user.
    async fn delete_app_login(&self, user: Uuid, id: Uuid, audit: AuditEntry) -> StoreResult<()>;
    /// Sets (or with `None` clears) the push token and events of a sign-in.
    async fn set_app_push(
        &self,
        id: Uuid,
        token: Option<&str>,
        events: &[String],
    ) -> StoreResult<()>;
    /// Forgets a push token the push service no longer knows.
    async fn clear_push_token(&self, token: &str) -> StoreResult<()>;
    /// Unexpired sign-ins with a push token of people who see the tenant: its members and the
    /// owners and admins of its organization.
    async fn push_targets(&self, tenant: Uuid) -> StoreResult<Vec<PushTarget>>;
    /// The newest security event's id (0 without any).
    async fn last_security_event(&self) -> StoreResult<i64>;
    /// Security events after an id, counted per tenant, with the newest id of each.
    async fn security_events_since(&self, after: i64) -> StoreResult<Vec<(Uuid, i64, i64)>>;
}

#[derive(FromRow)]
struct LoginRow {
    id: String,
    token_hash: Vec<u8>,
    user_id: String,
    surface: String,
    label: String,
    created_at: String,
    last_used_at: Option<String>,
    expires_at: String,
    push_token: Option<String>,
    push_events: String,
}

fn events(text: &str) -> StoreResult<Vec<String>> {
    serde_json::from_str(text).map_err(|e| StoreError::Corrupt(e.to_string()))
}

impl LoginRow {
    fn into_login(self) -> StoreResult<AppLogin> {
        Ok(AppLogin {
            id: uuid(&self.id)?,
            token_hash: self.token_hash,
            user_id: uuid(&self.user_id)?,
            surface: Surface::parse(&self.surface).ok_or_else(|| {
                StoreError::Corrupt(format!("app login surface {:?}", self.surface))
            })?,
            label: self.label,
            created_at: ts(&self.created_at)?,
            last_used_at: opt_ts(self.last_used_at.as_deref())?,
            expires_at: ts(&self.expires_at)?,
            push_token: self.push_token,
            push_events: events(&self.push_events)?,
        })
    }
}

macro_rules! columns {
    () => {
        "id, token_hash, user_id, surface, label, created_at, last_used_at, expires_at, push_token, \
         push_events"
    };
}

#[async_trait]
impl AppLoginStore for SqliteStore {
    async fn create_app_login(&self, login: &AppLogin, audit: AuditEntry) -> StoreResult<()> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        sqlx::query(
            "INSERT INTO app_logins (id, token_hash, user_id, surface, label, created_at, \
             expires_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(login.id.to_string())
        .bind(&login.token_hash)
        .bind(login.user_id.to_string())
        .bind(login.surface.as_str())
        .bind(&login.label)
        .bind(clock::format(login.created_at))
        .bind(clock::format(login.expires_at))
        .execute(&mut *tx)
        .await
        .map_err(super::sqlite::map_conflict)?;
        sqlx::query(
            "DELETE FROM app_logins WHERE user_id = ? AND id NOT IN \
             (SELECT id FROM app_logins WHERE user_id = ? \
              ORDER BY COALESCE(last_used_at, created_at) DESC, created_at DESC LIMIT ?)",
        )
        .bind(login.user_id.to_string())
        .bind(login.user_id.to_string())
        .bind(MAX_APP_LOGINS)
        .execute(&mut *tx)
        .await?;
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn app_login(&self, token_hash: &[u8]) -> StoreResult<Option<AppLogin>> {
        let row: Option<LoginRow> = sqlx::query_as(concat!(
            "SELECT ",
            columns!(),
            " FROM app_logins WHERE token_hash = ?"
        ))
        .bind(token_hash)
        .fetch_optional(&self.pool)
        .await?;
        row.map(LoginRow::into_login).transpose()
    }

    async fn app_logins(&self, user: Uuid) -> StoreResult<Vec<AppLogin>> {
        let rows: Vec<LoginRow> = sqlx::query_as(concat!(
            "SELECT ",
            columns!(),
            " FROM app_logins WHERE user_id = ? ORDER BY created_at DESC"
        ))
        .bind(user.to_string())
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter().map(LoginRow::into_login).collect()
    }

    async fn touch_app_login(
        &self,
        id: Uuid,
        at: OffsetDateTime,
        expires_at: OffsetDateTime,
    ) -> StoreResult<()> {
        sqlx::query("UPDATE app_logins SET last_used_at = ?, expires_at = ? WHERE id = ?")
            .bind(clock::format(at))
            .bind(clock::format(expires_at))
            .bind(id.to_string())
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    async fn delete_app_login(&self, user: Uuid, id: Uuid, audit: AuditEntry) -> StoreResult<()> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let n = sqlx::query("DELETE FROM app_logins WHERE user_id = ? AND id = ?")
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

    async fn set_app_push(
        &self,
        id: Uuid,
        token: Option<&str>,
        events: &[String],
    ) -> StoreResult<()> {
        let events =
            serde_json::to_string(events).map_err(|e| StoreError::Invalid(e.to_string()))?;
        sqlx::query("UPDATE app_logins SET push_token = ?, push_events = ? WHERE id = ?")
            .bind(token)
            .bind(events)
            .bind(id.to_string())
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    async fn clear_push_token(&self, token: &str) -> StoreResult<()> {
        sqlx::query("UPDATE app_logins SET push_token = NULL WHERE push_token = ?")
            .bind(token)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    async fn push_targets(&self, tenant: Uuid) -> StoreResult<Vec<PushTarget>> {
        let rows: Vec<(String, String, String)> = sqlx::query_as(
            "SELECT a.id, a.push_token, a.push_events FROM app_logins a \
             WHERE a.push_token IS NOT NULL AND a.surface = 'tenant' AND a.expires_at > ? AND ( \
               a.user_id IN (SELECT user_id FROM tenant_memberships WHERE tenant_id = ?) \
               OR a.user_id IN (SELECT m.user_id FROM org_memberships m \
                 JOIN tenants t ON t.organization_id = m.organization_id \
                 WHERE t.id = ? AND m.role IN ('owner', 'admin')))",
        )
        .bind(clock::format(clock::now()))
        .bind(tenant.to_string())
        .bind(tenant.to_string())
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter()
            .map(|(id, token, list)| {
                Ok(PushTarget {
                    login: uuid(&id)?,
                    token,
                    events: events(&list)?,
                })
            })
            .collect()
    }

    async fn last_security_event(&self) -> StoreResult<i64> {
        let id: Option<i64> = sqlx::query_scalar("SELECT MAX(id) FROM security_events")
            .fetch_one(&self.pool)
            .await?;
        Ok(id.unwrap_or(0))
    }

    async fn security_events_since(&self, after: i64) -> StoreResult<Vec<(Uuid, i64, i64)>> {
        let rows: Vec<(String, i64, i64)> = sqlx::query_as(
            "SELECT tenant_id, COUNT(*), MAX(id) FROM security_events WHERE id > ? \
             GROUP BY tenant_id",
        )
        .bind(after)
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter()
            .map(|(tenant, count, last)| Ok((uuid(&tenant)?, count, last)))
            .collect()
    }
}
