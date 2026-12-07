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
    /// Waits for the pairing's confirmation in the app (ADR-0163 addendum "confirmed pairing").
    pub pending: bool,
    /// When a QR pairing was confirmed.
    pub paired_at: Option<OffsetDateTime>,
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

/// A pairing code behind the console's QR code and what became of it.
#[derive(Debug, Clone)]
pub struct AppPairing {
    /// Id the console follows.
    pub id: Uuid,
    /// The person.
    pub user_id: Uuid,
    /// The app it is for.
    pub client: AppClient,
    /// Where it was made: `console`, `platform` or `cli`.
    pub surface: String,
    /// `waiting`, `scanned`, `active`, `rejected` or `expired`.
    pub status: String,
    /// Creation time.
    pub created_at: OffsetDateTime,
    /// The code's expiry (scan before).
    pub expires_at: OffsetDateTime,
    /// The pending app session of the scan.
    pub app_login: Option<Uuid>,
    /// Device name the app sent.
    pub device_name: Option<String>,
    /// The number the console shows after the scan.
    pub number: Option<i64>,
    /// The three numbers the app offers.
    pub numbers: Vec<i64>,
    /// The scan.
    pub scanned_at: Option<OffsetDateTime>,
    /// Confirm before.
    pub confirm_by: Option<OffsetDateTime>,
}

impl AppPairing {
    /// The status as of `now`: an unscanned code or an unconfirmed scan past its time is `expired`.
    #[must_use]
    pub fn status_at(&self, now: OffsetDateTime) -> &str {
        match self.status.as_str() {
            "waiting" if self.expires_at <= now => "expired",
            "scanned" if self.confirm_by.is_some_and(|by| by <= now) => "expired",
            other => other,
        }
    }
}

/// What scanning a pairing code found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PairingScan {
    /// Unknown, used or expired.
    Unknown,
    /// Made for the other client; it stays valid.
    OtherClient,
    /// Scanned: the pending app session of this user was stored.
    Scanned(Uuid),
}

/// The answer to a pairing in the app.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PairingOutcome {
    /// The right number: the device becomes active.
    Active,
    /// A wrong number: the session ends.
    Rejected,
    /// Not confirmed in time: the session ends.
    Expired,
}

impl PairingOutcome {
    /// Stored and API name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Rejected => "rejected",
            Self::Expired => "expired",
        }
    }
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
    /// Sets (or with `None` clears) the Live Activity push-to-start token of a sign-in.
    async fn set_live_activity_token(&self, id: Uuid, token: Option<&str>) -> StoreResult<()>;
    /// Unexpired tenant-surface sign-ins that asked for any event, of people who see the tenant:
    /// its members and the owners and admins of its organization.
    async fn push_targets(&self, tenant: Uuid) -> StoreResult<Vec<PushTarget>>;
    /// The newest security event's id (0 without any).
    async fn last_security_event(&self) -> StoreResult<i64>;
    /// Security events after an id, counted per tenant, with the newest id of each.
    async fn security_events_since(&self, after: i64) -> StoreResult<Vec<(Uuid, i64, i64)>>;
    /// Stores a pairing code (its hash), replacing unscanned ones of the user and client, and
    /// drops old ones.
    async fn create_pairing(
        &self,
        pairing: &AppPairing,
        code_hash: &[u8],
        audit: AuditEntry,
    ) -> StoreResult<()>;
    /// Scans a pairing code once for `client` (a code of the other client stays valid): stores
    /// `login` (pending, for the code's user) and the numbers on the pairing.
    /// `audit` gets the code's user as actor.
    #[allow(clippy::too_many_arguments)]
    async fn scan_pairing(
        &self,
        code_hash: &[u8],
        client: AppClient,
        login: &AppLogin,
        number: i64,
        numbers: &[i64],
        confirm_by: OffsetDateTime,
        audit: AuditEntry,
    ) -> StoreResult<PairingScan>;
    /// A pairing by id.
    async fn app_pairing(&self, id: Uuid) -> StoreResult<Option<AppPairing>>;
    /// The pairing that made an app session.
    async fn pairing_of_login(&self, login: Uuid) -> StoreResult<Option<AppPairing>>;
    /// Answers a scanned pairing: activates its session, or ends it. Returns the final status
    /// (an answered pairing keeps its first answer).
    async fn finish_pairing(
        &self,
        id: Uuid,
        outcome: PairingOutcome,
        audit: AuditEntry,
    ) -> StoreResult<String>;
    /// Unexpired app sessions of a user (both surfaces), newest first, one page, and their count.
    async fn app_devices(
        &self,
        user: Uuid,
        limit: i64,
        offset: i64,
    ) -> StoreResult<(Vec<AppLogin>, i64)>;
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
    status: String,
    paired_at: Option<String>,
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
            pending: self.status == "pending",
            paired_at: opt_ts(self.paired_at.as_deref())?,
        })
    }
}

#[derive(FromRow)]
struct PairingRow {
    id: String,
    user_id: String,
    client: String,
    surface: String,
    status: String,
    created_at: String,
    expires_at: String,
    app_login_id: Option<String>,
    device_name: Option<String>,
    number: Option<i64>,
    numbers: Option<String>,
    scanned_at: Option<String>,
    confirm_by: Option<String>,
}

impl PairingRow {
    fn into_pairing(self) -> StoreResult<AppPairing> {
        Ok(AppPairing {
            id: uuid(&self.id)?,
            user_id: uuid(&self.user_id)?,
            client: AppClient::parse(&self.client).ok_or_else(|| {
                StoreError::Corrupt(format!("app pairing client {:?}", self.client))
            })?,
            surface: self.surface,
            status: self.status,
            created_at: ts(&self.created_at)?,
            expires_at: ts(&self.expires_at)?,
            app_login: self.app_login_id.as_deref().map(uuid).transpose()?,
            device_name: self.device_name,
            number: self.number,
            numbers: match self.numbers {
                Some(text) => {
                    serde_json::from_str(&text).map_err(|e| StoreError::Corrupt(e.to_string()))?
                }
                None => Vec::new(),
            },
            scanned_at: opt_ts(self.scanned_at.as_deref())?,
            confirm_by: opt_ts(self.confirm_by.as_deref())?,
        })
    }
}

macro_rules! pairing_columns {
    () => {
        "id, user_id, client, surface, status, created_at, expires_at, app_login_id, device_name, \
         number, numbers, scanned_at, confirm_by"
    };
}

/// An app session that is active, or pending within its confirmation time (binds: now). A
/// pending session past it counts as gone everywhere, even before anyone touches it.
macro_rules! live_login {
    () => {
        "(status = 'active' OR EXISTS (SELECT 1 FROM app_pairings p \
         WHERE p.app_login_id = app_logins.id AND p.status = 'scanned' AND p.confirm_by > ?))"
    };
}

macro_rules! columns {
    () => {
        "id, token_hash, user_id, surface, label, created_at, last_used_at, expires_at, push_token, \
         push_events, client, push_provider, push_environment, push_bundle_id, status, paired_at"
    };
}

#[async_trait]
impl AppLoginStore for SqliteStore {
    async fn create_app_login(&self, login: &AppLogin, audit: AuditEntry) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        sqlx::query(
            "INSERT INTO app_logins (id, token_hash, user_id, surface, label, created_at, \
             expires_at, client, status, paired_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(login.id.to_string())
        .bind(&login.token_hash)
        .bind(login.user_id.to_string())
        .bind(login.surface.as_str())
        .bind(&login.label)
        .bind(clock::format(login.created_at))
        .bind(clock::format(login.expires_at))
        .bind(login.client.as_str())
        .bind(if login.pending { "pending" } else { "active" })
        .bind(login.paired_at.map(clock::format))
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
            " FROM app_logins WHERE user_id = ? AND ",
            live_login!(),
            " ORDER BY created_at DESC"
        ))
        .bind(user.to_string())
        .bind(clock::format(clock::now()))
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

    async fn set_live_activity_token(&self, id: Uuid, token: Option<&str>) -> StoreResult<()> {
        sqlx::query("UPDATE app_logins SET live_activity_token = ? WHERE id = ?")
            .bind(token)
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
             WHERE a.push_events <> '[]' AND a.status = 'active' AND a.surface = 'tenant' AND a.expires_at > ? AND ( \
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
        pairing: &AppPairing,
        code_hash: &[u8],
        audit: AuditEntry,
    ) -> StoreResult<()> {
        let now = clock::now();
        let mut tx = self.pool.begin_write().await?;
        sqlx::query(
            "DELETE FROM app_pairings WHERE (status = 'waiting' AND (expires_at <= ? \
             OR (user_id = ? AND client = ?))) OR created_at <= ?",
        )
        .bind(clock::format(now))
        .bind(pairing.user_id.to_string())
        .bind(pairing.client.as_str())
        .bind(clock::format(now - time::Duration::days(1)))
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "INSERT INTO app_pairings (id, code_hash, user_id, client, surface, status, \
             created_at, expires_at) VALUES (?, ?, ?, ?, ?, 'waiting', ?, ?)",
        )
        .bind(pairing.id.to_string())
        .bind(code_hash)
        .bind(pairing.user_id.to_string())
        .bind(pairing.client.as_str())
        .bind(&pairing.surface)
        .bind(clock::format(pairing.created_at))
        .bind(clock::format(pairing.expires_at))
        .execute(&mut *tx)
        .await?;
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn scan_pairing(
        &self,
        code_hash: &[u8],
        client: AppClient,
        login: &AppLogin,
        number: i64,
        numbers: &[i64],
        confirm_by: OffsetDateTime,
        mut audit: AuditEntry,
    ) -> StoreResult<PairingScan> {
        let now = clock::now();
        let mut tx = self.pool.begin_write().await?;
        let row: Option<(String, String, String, String)> = sqlx::query_as(
            "SELECT id, user_id, client, expires_at FROM app_pairings \
             WHERE code_hash = ? AND status = 'waiting'",
        )
        .bind(code_hash)
        .fetch_optional(&mut *tx)
        .await?;
        let Some((id, user, stored, expires_at)) = row else {
            return Ok(PairingScan::Unknown);
        };
        if ts(&expires_at)? <= now {
            return Ok(PairingScan::Unknown);
        }
        if stored != client.as_str() {
            return Ok(PairingScan::OtherClient);
        }
        let user = uuid(&user)?;
        let n = sqlx::query(
            "UPDATE app_pairings SET status = 'scanned', scanned_at = ?, confirm_by = ?, \
             number = ?, numbers = ?, device_name = ? \
             WHERE id = ? AND status = 'waiting'",
        )
        .bind(clock::format(now))
        .bind(clock::format(confirm_by))
        .bind(number)
        .bind(serde_json::to_string(numbers).unwrap_or_default())
        .bind(&login.label)
        .bind(&id)
        .execute(&mut *tx)
        .await?
        .rows_affected();
        if n == 0 {
            return Ok(PairingScan::Unknown);
        }
        sqlx::query(
            "INSERT INTO app_logins (id, token_hash, user_id, surface, label, created_at, \
             expires_at, client, status) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'pending')",
        )
        .bind(login.id.to_string())
        .bind(&login.token_hash)
        .bind(user.to_string())
        .bind(login.surface.as_str())
        .bind(&login.label)
        .bind(clock::format(login.created_at))
        .bind(clock::format(login.expires_at))
        .bind(login.client.as_str())
        .execute(&mut *tx)
        .await
        .map_err(super::sqlite::map_conflict)?;
        sqlx::query("UPDATE app_pairings SET app_login_id = ? WHERE id = ?")
            .bind(login.id.to_string())
            .bind(&id)
            .execute(&mut *tx)
            .await?;
        audit.actor = Some(user);
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(PairingScan::Scanned(user))
    }

    async fn app_pairing(&self, id: Uuid) -> StoreResult<Option<AppPairing>> {
        let row: Option<PairingRow> = sqlx::query_as(concat!(
            "SELECT ",
            pairing_columns!(),
            " FROM app_pairings WHERE id = ?"
        ))
        .bind(id.to_string())
        .fetch_optional(&self.pool)
        .await?;
        row.map(PairingRow::into_pairing).transpose()
    }

    async fn pairing_of_login(&self, login: Uuid) -> StoreResult<Option<AppPairing>> {
        let row: Option<PairingRow> = sqlx::query_as(concat!(
            "SELECT ",
            pairing_columns!(),
            " FROM app_pairings WHERE app_login_id = ? ORDER BY created_at DESC LIMIT 1"
        ))
        .bind(login.to_string())
        .fetch_optional(&self.pool)
        .await?;
        row.map(PairingRow::into_pairing).transpose()
    }

    async fn finish_pairing(
        &self,
        id: Uuid,
        outcome: PairingOutcome,
        audit: AuditEntry,
    ) -> StoreResult<String> {
        let now = clock::now();
        let mut tx = self.pool.begin_write().await?;
        let row: Option<(String, Option<String>)> =
            sqlx::query_as("SELECT status, app_login_id FROM app_pairings WHERE id = ?")
                .bind(id.to_string())
                .fetch_optional(&mut *tx)
                .await?;
        let Some((status, login)) = row else {
            return Err(StoreError::NotFound);
        };
        if status != "scanned" {
            return Ok(status);
        }
        sqlx::query(
            "UPDATE app_pairings SET status = ?, answered_at = ? WHERE id = ? AND status = 'scanned'",
        )
        .bind(outcome.as_str())
        .bind(clock::format(now))
        .bind(id.to_string())
        .execute(&mut *tx)
        .await?;
        if let Some(login) = login {
            if outcome == PairingOutcome::Active {
                sqlx::query("UPDATE app_logins SET status = 'active', paired_at = ? WHERE id = ?")
                    .bind(clock::format(now))
                    .bind(&login)
                    .execute(&mut *tx)
                    .await?;
            } else {
                sqlx::query("DELETE FROM app_logins WHERE id = ?")
                    .bind(&login)
                    .execute(&mut *tx)
                    .await?;
            }
        }
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(outcome.as_str().to_owned())
    }

    async fn app_devices(
        &self,
        user: Uuid,
        limit: i64,
        offset: i64,
    ) -> StoreResult<(Vec<AppLogin>, i64)> {
        let now = clock::format(clock::now());
        let total: i64 = sqlx::query_scalar(concat!(
            "SELECT COUNT(*) FROM app_logins WHERE user_id = ? AND expires_at > ? AND ",
            live_login!()
        ))
        .bind(user.to_string())
        .bind(&now)
        .bind(&now)
        .fetch_one(&self.pool)
        .await?;
        let rows: Vec<LoginRow> = sqlx::query_as(concat!(
            "SELECT ",
            columns!(),
            " FROM app_logins WHERE user_id = ? AND expires_at > ? AND ",
            live_login!(),
            " ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?"
        ))
        .bind(user.to_string())
        .bind(&now)
        .bind(&now)
        .bind(limit)
        .bind(offset)
        .fetch_all(&self.pool)
        .await?;
        let devices = rows
            .into_iter()
            .map(LoginRow::into_login)
            .collect::<StoreResult<_>>()?;
        Ok((devices, total))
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
             FROM app_logins WHERE user_id = ? AND push_events <> '[]' AND status = 'active' AND expires_at > ?",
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
