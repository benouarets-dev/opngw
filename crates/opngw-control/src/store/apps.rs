//! Persistence of the mobile apps' sign-ins (ADR-0078, ADR-0163): app sessions (stored hashed) with
//! their push registration and the events their owner wants to be notified about, and the one-time
//! pairing codes behind the console's QR codes.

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

/// Which app an app session belongs to (ADR-0163 §2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppClient {
    /// The opngw app.
    App,
    /// The Authenticator app: only `/app/*` and reading `/me`.
    Authenticator,
}

impl AppClient {
    /// Stored and API name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::App => "app",
            Self::Authenticator => "authenticator",
        }
    }

    /// Parses a stored or API name.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "app" => Some(Self::App),
            "authenticator" => Some(Self::Authenticator),
            _ => None,
        }
    }
}

/// How a device is reached (ADR-0163 §3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PushRegistration {
    /// `apns`, `relay` or `expo`.
    pub provider: String,
    /// APNs device token (hex), relay token or Expo token.
    pub token: String,
    /// `sandbox` or `production` (APNs only).
    pub environment: Option<String>,
    /// Bundle id, the APNs topic.
    pub bundle_id: Option<String>,
}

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
    /// How the device is reached, if notifications are on.
    pub push: Option<PushRegistration>,
    /// Events to notify about (`deployment_failed`, `certificate_expiring`, `security_event`,
    /// `mfa_challenge`).
    pub push_events: Vec<String>,
    /// The app the session belongs to.
    pub client: AppClient,
}

/// An app session to notify: the content is stored for it, the device (if registered) is woken.
#[derive(Debug, Clone)]
pub struct PushTarget {
    /// The app sign-in.
    pub login: Uuid,
    /// How its device is reached, if at all.
    pub push: Option<PushRegistration>,
    /// Events it wants.
    pub events: Vec<String>,
}

/// The content of a notification of one app session (ADR-0163 §3); the push carries none.
#[derive(Debug, Clone)]
pub struct AppNotification {
    /// Id.
    pub id: Uuid,
    /// The app session it is for.
    pub app_login: Uuid,
    /// The event, e.g. `deployment_failed` or `mfa_challenge`.
    pub category: String,
    /// Title.
    pub title: String,
    /// Text.
    pub body: String,
    /// Ids the app opens (a JSON object).
    pub data: serde_json::Value,
    /// Creation time.
    pub created_at: OffsetDateTime,
}

/// What redeeming a pairing code found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PairingTake {
    /// Unknown, used or expired.
    Unknown,
    /// Made for the other client; it stays valid.
    OtherClient,
    /// Redeemed (deleted) for this user.
    User(Uuid),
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
    /// Sets (or with `None` clears) the push registration and events of a sign-in.
    async fn set_app_push(
        &self,
        id: Uuid,
        push: Option<&PushRegistration>,
        events: &[String],
    ) -> StoreResult<()>;
    /// Forgets a push token the push service no longer knows.
    async fn clear_push_token(&self, token: &str) -> StoreResult<()>;
    /// Unexpired tenant-surface sign-ins that asked for any event, of people who see the tenant:
    /// its members and the owners and admins of its organization.
    async fn push_targets(&self, tenant: Uuid) -> StoreResult<Vec<PushTarget>>;
    /// The newest security event's id (0 without any).
    async fn last_security_event(&self) -> StoreResult<i64>;
    /// Security events after an id, counted per tenant, with the newest id of each.
    async fn security_events_since(&self, after: i64) -> StoreResult<Vec<(Uuid, i64, i64)>>;
    /// Stores a pairing code (its hash) for `client`, replacing earlier ones of the user and
    /// client, and drops expired codes.
    async fn create_pairing(
        &self,
        code_hash: &[u8],
        user: Uuid,
        client: AppClient,
        expires_at: OffsetDateTime,
        audit: AuditEntry,
    ) -> StoreResult<()>;
    /// Redeems a pairing code once for `client` (a code of the other client stays valid).
    async fn take_pairing(&self, code_hash: &[u8], client: AppClient) -> StoreResult<PairingTake>;
    /// Unexpired sign-ins (both surfaces) of a user that asked for any event.
    async fn user_push_targets(&self, user: Uuid) -> StoreResult<Vec<PushTarget>>;
    /// Stores notification contents and prunes those older than `prune_before`.
    async fn add_app_notifications(
        &self,
        notifications: &[AppNotification],
        prune_before: OffsetDateTime,
    ) -> StoreResult<()>;
    /// Notifications of a sign-in created after `since`, newest first.
    async fn app_notifications(
        &self,
        app_login: Uuid,
        since: OffsetDateTime,
    ) -> StoreResult<Vec<AppNotification>>;
    /// Drops notifications of a sign-in.
    async fn ack_app_notifications(&self, app_login: Uuid, ids: &[Uuid]) -> StoreResult<()>;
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
    client: String,
    push_provider: Option<String>,
    push_environment: Option<String>,
    push_bundle_id: Option<String>,
}

fn events(text: &str) -> StoreResult<Vec<String>> {
    serde_json::from_str(text).map_err(|e| StoreError::Corrupt(e.to_string()))
}

/// A registration from its columns; a token without a provider is a legacy Expo token.
fn registration(
    token: Option<String>,
    provider: Option<String>,
    environment: Option<String>,
    bundle_id: Option<String>,
) -> Option<PushRegistration> {
    token.map(|token| PushRegistration {
        provider: provider.unwrap_or_else(|| "expo".to_owned()),
        token,
        environment,
        bundle_id,
    })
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
            push: registration(
                self.push_token,
                self.push_provider,
                self.push_environment,
                self.push_bundle_id,
            ),
            push_events: events(&self.push_events)?,
            client: AppClient::parse(&self.client).ok_or_else(|| {
                StoreError::Corrupt(format!("app login client {:?}", self.client))
            })?,
        })
    }
}

macro_rules! columns {
    () => {
        "id, token_hash, user_id, surface, label, created_at, last_used_at, expires_at, push_token, \
         push_events, client, push_provider, push_environment, push_bundle_id"
    };
}

#[async_trait]
impl AppLoginStore for SqliteStore {
    async fn create_app_login(&self, login: &AppLogin, audit: AuditEntry) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        sqlx::query(
            "INSERT INTO app_logins (id, token_hash, user_id, surface, label, created_at, \
             expires_at, client) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(login.id.to_string())
        .bind(&login.token_hash)
        .bind(login.user_id.to_string())
        .bind(login.surface.as_str())
        .bind(&login.label)
        .bind(clock::format(login.created_at))
        .bind(clock::format(login.expires_at))
        .bind(login.client.as_str())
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
        let mut tx = self.pool.begin_write().await?;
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
        push: Option<&PushRegistration>,
        events: &[String],
    ) -> StoreResult<()> {
        let events =
            serde_json::to_string(events).map_err(|e| StoreError::Invalid(e.to_string()))?;
        sqlx::query(
            "UPDATE app_logins SET push_token = ?, push_provider = ?, push_environment = ?, \
             push_bundle_id = ?, push_events = ? WHERE id = ?",
        )
        .bind(push.map(|p| p.token.as_str()))
        .bind(push.map(|p| p.provider.as_str()))
        .bind(push.and_then(|p| p.environment.as_deref()))
        .bind(push.and_then(|p| p.bundle_id.as_deref()))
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
        type Row = (
            String,
            Option<String>,
            String,
            Option<String>,
            Option<String>,
            Option<String>,
        );
        let rows: Vec<Row> = sqlx::query_as(
            "SELECT a.id, a.push_token, a.push_events, a.push_provider, a.push_environment, \
             a.push_bundle_id FROM app_logins a \
             WHERE a.push_events <> '[]' AND a.surface = 'tenant' AND a.expires_at > ? AND ( \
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
            .map(|(id, token, list, provider, environment, bundle_id)| {
                Ok(PushTarget {
                    login: uuid(&id)?,
                    push: registration(token, provider, environment, bundle_id),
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

    async fn create_pairing(
        &self,
        code_hash: &[u8],
        user: Uuid,
        client: AppClient,
        expires_at: OffsetDateTime,
        audit: AuditEntry,
    ) -> StoreResult<()> {
        let now = clock::now();
        let mut tx = self.pool.begin_write().await?;
        sqlx::query(
            "DELETE FROM app_pairings WHERE expires_at <= ? OR (user_id = ? AND client = ?)",
        )
        .bind(clock::format(now))
        .bind(user.to_string())
        .bind(client.as_str())
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "INSERT INTO app_pairings (code_hash, user_id, client, created_at, expires_at) \
             VALUES (?, ?, ?, ?, ?)",
        )
        .bind(code_hash)
        .bind(user.to_string())
        .bind(client.as_str())
        .bind(clock::format(now))
        .bind(clock::format(expires_at))
        .execute(&mut *tx)
        .await?;
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn take_pairing(&self, code_hash: &[u8], client: AppClient) -> StoreResult<PairingTake> {
        let mut tx = self.pool.begin_write().await?;
        let row: Option<(String, String, String)> = sqlx::query_as(
            "SELECT user_id, client, expires_at FROM app_pairings WHERE code_hash = ?",
        )
        .bind(code_hash)
        .fetch_optional(&mut *tx)
        .await?;
        let Some((user, stored, expires_at)) = row else {
            return Ok(PairingTake::Unknown);
        };
        if ts(&expires_at)? <= clock::now() {
            sqlx::query("DELETE FROM app_pairings WHERE code_hash = ?")
                .bind(code_hash)
                .execute(&mut *tx)
                .await?;
            tx.commit().await?;
            return Ok(PairingTake::Unknown);
        }
        if stored != client.as_str() {
            return Ok(PairingTake::OtherClient);
        }
        let n = sqlx::query("DELETE FROM app_pairings WHERE code_hash = ?")
            .bind(code_hash)
            .execute(&mut *tx)
            .await?
            .rows_affected();
        tx.commit().await?;
        if n == 0 {
            return Ok(PairingTake::Unknown);
        }
        Ok(PairingTake::User(uuid(&user)?))
    }

    async fn user_push_targets(&self, user: Uuid) -> StoreResult<Vec<PushTarget>> {
        type Row = (
            String,
            Option<String>,
            String,
            Option<String>,
            Option<String>,
            Option<String>,
        );
        let rows: Vec<Row> = sqlx::query_as(
            "SELECT id, push_token, push_events, push_provider, push_environment, push_bundle_id \
             FROM app_logins WHERE user_id = ? AND push_events <> '[]' AND expires_at > ?",
        )
        .bind(user.to_string())
        .bind(clock::format(clock::now()))
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter()
            .map(|(id, token, list, provider, environment, bundle_id)| {
                Ok(PushTarget {
                    login: uuid(&id)?,
                    push: registration(token, provider, environment, bundle_id),
                    events: events(&list)?,
                })
            })
            .collect()
    }

    async fn add_app_notifications(
        &self,
        notifications: &[AppNotification],
        prune_before: OffsetDateTime,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        sqlx::query("DELETE FROM app_notifications WHERE created_at < ?")
            .bind(clock::format(prune_before))
            .execute(&mut *tx)
            .await?;
        for n in notifications {
            // The session may have ended meanwhile; its notification is then dropped.
            sqlx::query(
                "INSERT INTO app_notifications (id, app_login_id, category, title, body, data, \
                 created_at) SELECT ?, id, ?, ?, ?, ?, ? FROM app_logins WHERE id = ?",
            )
            .bind(n.id.to_string())
            .bind(&n.category)
            .bind(&n.title)
            .bind(&n.body)
            .bind(n.data.to_string())
            .bind(clock::format(n.created_at))
            .bind(n.app_login.to_string())
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        Ok(())
    }

    async fn app_notifications(
        &self,
        app_login: Uuid,
        since: OffsetDateTime,
    ) -> StoreResult<Vec<AppNotification>> {
        let rows: Vec<(String, String, String, String, String, String)> = sqlx::query_as(
            "SELECT id, category, title, body, data, created_at FROM app_notifications \
             WHERE app_login_id = ? AND created_at > ? ORDER BY created_at DESC, id DESC LIMIT 100",
        )
        .bind(app_login.to_string())
        .bind(clock::format(since))
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter()
            .map(|(id, category, title, body, data, created_at)| {
                Ok(AppNotification {
                    id: uuid(&id)?,
                    app_login,
                    category,
                    title,
                    body,
                    data: serde_json::from_str(&data)
                        .map_err(|e| StoreError::Corrupt(e.to_string()))?,
                    created_at: ts(&created_at)?,
                })
            })
            .collect()
    }

    async fn ack_app_notifications(&self, app_login: Uuid, ids: &[Uuid]) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        for id in ids {
            sqlx::query("DELETE FROM app_notifications WHERE app_login_id = ? AND id = ?")
                .bind(app_login.to_string())
                .bind(id.to_string())
                .execute(&mut *tx)
                .await?;
        }
        tx.commit().await?;
        Ok(())
    }
}
