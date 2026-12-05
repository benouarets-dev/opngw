//! Persistence of the rest of email sending (ADR-0108 addendum 2026-12-05): the suppression list,
//! delivery events, webhooks and their deliveries, installation keys and automatic DNS state.

use async_trait::async_trait;
use sqlx::{FromRow, Sqlite, Transaction};
use time::OffsetDateTime;
use uuid::Uuid;

use super::email::EmailMessage;
use super::sqlite::{append_audit, map_conflict, opt_ts, opt_uuid, ts, uuid};
use super::{SqliteStore, StoreError, StoreResult};
use crate::audit::AuditEntry;
use crate::clock;

/// Webhooks per tenant.
pub const MAX_WEBHOOKS: i64 = 10;

/// Every event type, in the order of a message's life.
pub const EVENT_TYPES: [&str; 9] = [
    "queued",
    "sent",
    "deferred",
    "failed",
    "delivered",
    "bounced",
    "complained",
    "suppressed",
    "unsubscribed",
];

/// Why mail no longer goes to an address (Cloudflare's reasons, ADR-0117 §6).
pub const SUPPRESSION_REASONS: [&str; 5] = [
    "manual",
    "complaint",
    "hard_bounce",
    "soft_bounce",
    "policy",
];

/// Where a suppression applies (ADR-0117 §6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SuppressionScope {
    /// Every sending domain of the tenant.
    Account,
    /// One sending domain (lowercase, without a trailing dot).
    SendingDomain(String),
}

impl SuppressionScope {
    /// `scope_type` and `scope_value` as stored (`''` for `account`).
    #[must_use]
    pub fn parts(&self) -> (&'static str, &str) {
        match self {
            Self::Account => ("account", ""),
            Self::SendingDomain(domain) => ("sending_domain", domain),
        }
    }

    fn from_parts(kind: &str, value: String) -> StoreResult<Self> {
        match kind {
            "account" => Ok(Self::Account),
            "sending_domain" => Ok(Self::SendingDomain(value)),
            other => Err(StoreError::Corrupt(format!("suppression scope {other}"))),
        }
    }
}

/// A suppressed address of a tenant, in one scope.
#[derive(Debug, Clone)]
pub struct Suppression {
    pub id: Uuid,
    pub tenant_id: Uuid,
    /// Lowercase.
    pub address: String,
    pub scope: SuppressionScope,
    /// One of [`SUPPRESSION_REASONS`].
    pub reason: String,
    /// For people (at most 1,000 characters).
    pub note: Option<String>,
    /// The delivery diagnostic that caused it.
    pub detail: Option<String>,
    /// The message whose bounce, complaint or unsubscribe caused it.
    pub message_id: Option<Uuid>,
    pub created_at: OffsetDateTime,
    pub updated_at: OffsetDateTime,
    /// When it stops suppressing; `None` = never (ADR-0123 §6).
    pub expires_at: Option<OffsetDateTime>,
}

impl Suppression {
    /// Whether clients may not change it: `policy` entries, which only operators create.
    #[must_use]
    pub fn read_only(&self) -> bool {
        self.reason == "policy"
    }
}

/// Which suppressions a listing shows (every field narrows it).
#[derive(Debug, Clone, Default)]
pub struct SuppressionFilter {
    /// Part of the address.
    pub contains: Option<String>,
    /// One address exactly.
    pub email: Option<String>,
    /// One reason.
    pub reason: Option<String>,
    /// `account` or `sending_domain`.
    pub scope_type: Option<String>,
    /// One sending domain (with `scope_type` `sending_domain`).
    pub scope_value: Option<String>,
    /// A whole address exactly, or `user@` for that user on every domain.
    pub search: Option<String>,
}

/// What putting a manual suppression did.
#[derive(Debug, Clone)]
pub enum PutSuppression {
    Created(Suppression),
    /// An entry of the address and scope existed and was replaced.
    Replaced(Suppression),
    /// An entry of the address and scope exists and is read-only; nothing changed.
    ReadOnly(Suppression),
}

/// A change to a suppression: `None` leaves a field as it is.
#[derive(Debug, Clone, Default)]
pub struct SuppressionPatch {
    pub expires_at: Option<Option<OffsetDateTime>>,
    pub note: Option<Option<String>>,
}

/// Something that happened to a message.
#[derive(Debug, Clone)]
pub struct EmailEvent {
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub message_id: Uuid,
    /// One of [`EVENT_TYPES`].
    pub kind: String,
    pub recipient: Option<String>,
    /// Status code and diagnostic, never content.
    pub detail: Option<String>,
    pub from_domain: String,
    pub application_id: Option<Uuid>,
    pub created_at: OffsetDateTime,
}

/// An event of `message`, now.
#[must_use]
pub fn new_event(
    message: &EmailMessage,
    kind: &str,
    recipient: Option<String>,
    detail: Option<String>,
) -> EmailEvent {
    EmailEvent {
        id: Uuid::now_v7(),
        tenant_id: message.tenant_id,
        message_id: message.id,
        kind: kind.to_owned(),
        recipient,
        detail: detail.map(|d| crate::invoke::cut(&d, 512)),
        from_domain: message.from_domain.clone(),
        application_id: message.application_id,
        created_at: clock::now(),
    }
}

/// Which events a listing shows.
#[derive(Debug, Clone, Default)]
pub struct EventQuery {
    pub kind: Option<String>,
    pub message: Option<Uuid>,
    pub recipient: Option<String>,
    pub domain: Option<String>,
    pub since: Option<OffsetDateTime>,
    pub until: Option<OffsetDateTime>,
}

/// Events of one type on one day for one sending domain.
#[derive(Debug, Clone, FromRow)]
pub struct EventCount {
    /// `YYYY-MM-DD` (UTC).
    pub day: String,
    pub domain: String,
    #[sqlx(rename = "type")]
    pub kind: String,
    pub count: i64,
}

/// A webhook for delivery events.
#[derive(Clone)]
pub struct EmailWebhook {
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub url: String,
    /// Event types it receives.
    pub events: Vec<String>,
    /// Only events of this application's messages.
    pub application_id: Option<Uuid>,
    pub description: Option<String>,
    /// Sealed with `email-webhook:{id}`.
    pub sealed_secret: Vec<u8>,
    pub created_at: OffsetDateTime,
    pub last_success_at: Option<OffsetDateTime>,
    pub last_error: Option<String>,
    pub last_error_at: Option<OffsetDateTime>,
}

impl std::fmt::Debug for EmailWebhook {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EmailWebhook")
            .field("id", &self.id)
            .field("url", &self.url)
            .finish_non_exhaustive()
    }
}

/// One event for one webhook, claimed for an attempt.
#[derive(Debug, Clone)]
pub struct WebhookDelivery {
    pub webhook: EmailWebhook,
    pub event: EmailEvent,
    /// Attempts made before this one.
    pub attempts: i64,
}

#[async_trait]
pub trait EmailServiceStore: Send + Sync {
    /// A page of the tenant's suppressions that `filter` selects (expired ones never), newest
    /// first, and how many there are.
    async fn email_suppressions(
        &self,
        tenant: Uuid,
        filter: &SuppressionFilter,
        offset: i64,
        limit: i64,
    ) -> StoreResult<(Vec<Suppression>, i64)>;
    /// One suppression by id (also an expired one that was not purged yet).
    async fn email_suppression(&self, tenant: Uuid, id: Uuid) -> StoreResult<Option<Suppression>>;
    /// Which of `addresses` (lowercase) are suppressed for mail from `domain`: an `account`
    /// entry or a `sending_domain` entry of exactly that domain (ADR-0117 §6).
    async fn suppressed_addresses(
        &self,
        tenant: Uuid,
        domain: &str,
        addresses: &[String],
    ) -> StoreResult<Vec<String>>;
    /// Adds an automatic entry (bounce, complaint, unsubscribe); `false` when the address was
    /// suppressed in that scope already and stays as it was (an entry that expires sooner than
    /// the new one is extended).
    async fn add_suppression(
        &self,
        suppression: &Suppression,
        audit: Option<AuditEntry>,
    ) -> StoreResult<bool>;
    /// Creates a manual entry, or replaces the mutable entry of the same address and scope.
    async fn put_suppression(
        &self,
        suppression: &Suppression,
        audit: Option<AuditEntry>,
    ) -> StoreResult<PutSuppression>;
    /// Changes an entry; `NotFound`, or `Rejected("read_only")`.
    async fn update_suppression(
        &self,
        tenant: Uuid,
        id: Uuid,
        patch: &SuppressionPatch,
        audit: AuditEntry,
    ) -> StoreResult<Suppression>;
    /// Deletes an entry; `NotFound`, or `Rejected("read_only")`.
    async fn delete_suppression(
        &self,
        tenant: Uuid,
        id: Uuid,
        audit: AuditEntry,
    ) -> StoreResult<Suppression>;
    /// Deletes every mutable entry of an address (the deprecated per-address API); `NotFound`
    /// if there is none.
    async fn remove_suppression(
        &self,
        tenant: Uuid,
        address: &str,
        audit: AuditEntry,
    ) -> StoreResult<()>;

    /// Records events (and queues them for the tenant's webhooks).
    async fn record_email_events(&self, events: &[EmailEvent]) -> StoreResult<()>;
    /// A page of events, newest first.
    async fn email_events(
        &self,
        tenant: Uuid,
        query: &EventQuery,
        offset: i64,
        limit: i64,
    ) -> StoreResult<(Vec<EmailEvent>, i64)>;
    /// Events per day, sending domain and type since `since`.
    async fn email_event_counts(
        &self,
        tenant: Uuid,
        since: OffsetDateTime,
        domain: Option<&str>,
    ) -> StoreResult<Vec<EventCount>>;

    async fn email_webhooks(&self, tenant: Uuid) -> StoreResult<Vec<EmailWebhook>>;
    async fn email_webhook(&self, tenant: Uuid, id: Uuid) -> StoreResult<Option<EmailWebhook>>;
    /// `Rejected` at [`MAX_WEBHOOKS`]; `Invalid` if the application is not the tenant's.
    async fn create_email_webhook(
        &self,
        webhook: &EmailWebhook,
        audit: AuditEntry,
    ) -> StoreResult<()>;
    async fn delete_email_webhook(
        &self,
        tenant: Uuid,
        id: Uuid,
        audit: AuditEntry,
    ) -> StoreResult<()>;
    /// Takes up to `limit` due deliveries until `lease_until`.
    async fn claim_webhook_deliveries(
        &self,
        now: OffsetDateTime,
        lease_until: OffsetDateTime,
        limit: i64,
    ) -> StoreResult<Vec<WebhookDelivery>>;
    /// Records an attempt: done (`Ok`), again at `retry_at`, or given up (`retry_at` none).
    async fn finish_webhook_delivery(
        &self,
        webhook: Uuid,
        event: Uuid,
        result: Result<(), String>,
        retry_at: Option<OffsetDateTime>,
        at: OffsetDateTime,
    ) -> StoreResult<()>;

    /// The installation key for `purpose`: the stored one, or `(id, sealed)` stored now.
    async fn email_installation_key(
        &self,
        purpose: &str,
        id: Uuid,
        sealed: &[u8],
    ) -> StoreResult<(Uuid, Vec<u8>)>;

    /// Stores a domain's automatic DNS state (ADR-0108 §13).
    async fn set_email_dns(
        &self,
        domain: Uuid,
        mode: &str,
        provider: Option<Uuid>,
        records: Option<&serde_json::Value>,
        audit: Option<AuditEntry>,
    ) -> StoreResult<()>;
}

#[derive(FromRow)]
struct SuppressionRow {
    id: String,
    tenant_id: String,
    address: String,
    scope_type: String,
    scope_value: String,
    reason: String,
    note: Option<String>,
    detail: Option<String>,
    message_id: Option<String>,
    created_at: String,
    updated_at: String,
    expires_at: Option<String>,
}

impl SuppressionRow {
    fn into_suppression(self) -> StoreResult<Suppression> {
        Ok(Suppression {
            id: uuid(&self.id)?,
            tenant_id: uuid(&self.tenant_id)?,
            address: self.address,
            scope: SuppressionScope::from_parts(&self.scope_type, self.scope_value)?,
            reason: self.reason,
            note: self.note,
            detail: self.detail,
            message_id: opt_uuid(self.message_id.as_deref())?,
            created_at: ts(&self.created_at)?,
            updated_at: ts(&self.updated_at)?,
            expires_at: opt_ts(self.expires_at.as_deref())?,
        })
    }
}

const SUPPRESSION_COLUMNS: &str = "id, tenant_id, address, scope_type, scope_value, reason, note, \
    detail, message_id, created_at, updated_at, expires_at";

async fn suppression_in(
    tx: &mut Transaction<'_, Sqlite>,
    tenant: Uuid,
    id: Uuid,
) -> StoreResult<Option<Suppression>> {
    let row: Option<SuppressionRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {SUPPRESSION_COLUMNS} FROM email_sending_suppressions \
         WHERE tenant_id = ? AND id = ?"
    )))
    .bind(tenant.to_string())
    .bind(id.to_string())
    .fetch_optional(&mut **tx)
    .await?;
    row.map(SuppressionRow::into_suppression).transpose()
}

async fn suppression_of(
    tx: &mut Transaction<'_, Sqlite>,
    s: &Suppression,
) -> StoreResult<Option<Suppression>> {
    let (kind, value) = s.scope.parts();
    let row: Option<SuppressionRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {SUPPRESSION_COLUMNS} FROM email_sending_suppressions \
         WHERE tenant_id = ? AND address = ? AND scope_type = ? AND scope_value = ?"
    )))
    .bind(s.tenant_id.to_string())
    .bind(&s.address)
    .bind(kind)
    .bind(value)
    .fetch_optional(&mut **tx)
    .await?;
    row.map(SuppressionRow::into_suppression).transpose()
}

async fn insert_suppression(tx: &mut Transaction<'_, Sqlite>, s: &Suppression) -> StoreResult<()> {
    let (kind, value) = s.scope.parts();
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "INSERT INTO email_sending_suppressions ({SUPPRESSION_COLUMNS}) \
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
    )))
    .bind(s.id.to_string())
    .bind(s.tenant_id.to_string())
    .bind(&s.address)
    .bind(kind)
    .bind(value)
    .bind(&s.reason)
    .bind(&s.note)
    .bind(&s.detail)
    .bind(s.message_id.map(|m| m.to_string()))
    .bind(clock::format(s.created_at))
    .bind(clock::format(s.updated_at))
    .bind(s.expires_at.map(clock::format))
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// Moves the rows of the old per-address table into `email_sending_suppressions` (ADR-0117 §6,
/// migration 0126): bounces and complaints take the sending domain of their message, manual and
/// unsubscribe entries become `manual` `account` entries.
pub(super) async fn adopt_legacy_suppressions(pool: &sqlx::SqlitePool) -> StoreResult<()> {
    #[derive(FromRow)]
    struct Legacy {
        tenant_id: String,
        address: String,
        reason: String,
        detail: Option<String>,
        message_id: Option<String>,
        created_at: String,
        expires_at: Option<String>,
        from_domain: Option<String>,
    }
    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
    let rows: Vec<Legacy> = sqlx::query_as(
        "SELECT s.tenant_id, s.address, s.reason, s.detail, s.message_id, s.created_at, \
         s.expires_at, m.from_domain FROM email_suppressions s \
         LEFT JOIN email_messages m ON m.id = s.message_id",
    )
    .fetch_all(&mut *tx)
    .await?;
    if rows.is_empty() {
        return Ok(());
    }
    for row in rows {
        let automatic = matches!(
            row.reason.as_str(),
            "hard_bounce" | "soft_bounce" | "complaint"
        );
        let scope = match (&row.from_domain, automatic) {
            (Some(domain), true) => SuppressionScope::SendingDomain(domain.clone()),
            _ => SuppressionScope::Account,
        };
        let (reason, note, detail) = match row.reason.as_str() {
            "unsubscribe" => (
                "manual".to_owned(),
                Some("one-click unsubscribe".to_owned()),
                None,
            ),
            "manual" => ("manual".to_owned(), row.detail, None),
            other => (other.to_owned(), None, row.detail),
        };
        let (kind, value) = scope.parts();
        sqlx::query(
            "INSERT OR IGNORE INTO email_sending_suppressions (id, tenant_id, address, \
             scope_type, scope_value, reason, note, detail, message_id, created_at, updated_at, \
             expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(Uuid::now_v7().to_string())
        .bind(&row.tenant_id)
        .bind(&row.address)
        .bind(kind)
        .bind(value)
        .bind(reason)
        .bind(note)
        .bind(detail)
        .bind(&row.message_id)
        .bind(&row.created_at)
        .bind(&row.created_at)
        .bind(&row.expires_at)
        .execute(&mut *tx)
        .await?;
    }
    sqlx::query("DELETE FROM email_suppressions")
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(())
}

#[derive(FromRow)]
struct EventRow {
    id: String,
    tenant_id: String,
    message_id: String,
    #[sqlx(rename = "type")]
    kind: String,
    recipient: Option<String>,
    detail: Option<String>,
    from_domain: String,
    application_id: Option<String>,
    created_at: String,
}

impl EventRow {
    fn into_event(self) -> StoreResult<EmailEvent> {
        Ok(EmailEvent {
            id: uuid(&self.id)?,
            tenant_id: uuid(&self.tenant_id)?,
            message_id: uuid(&self.message_id)?,
            kind: self.kind,
            recipient: self.recipient,
            detail: self.detail,
            from_domain: self.from_domain,
            application_id: opt_uuid(self.application_id.as_deref())?,
            created_at: ts(&self.created_at)?,
        })
    }
}

const EVENT_COLUMNS: &str =
    "id, tenant_id, message_id, type, recipient, detail, from_domain, application_id, created_at";

#[derive(FromRow)]
struct WebhookRow {
    id: String,
    tenant_id: String,
    url: String,
    events: String,
    application_id: Option<String>,
    description: Option<String>,
    sealed_secret: Vec<u8>,
    created_at: String,
    last_success_at: Option<String>,
    last_error: Option<String>,
    last_error_at: Option<String>,
}

impl WebhookRow {
    fn into_webhook(self) -> StoreResult<EmailWebhook> {
        Ok(EmailWebhook {
            id: uuid(&self.id)?,
            tenant_id: uuid(&self.tenant_id)?,
            url: self.url,
            events: serde_json::from_str(&self.events)
                .map_err(|e| StoreError::Corrupt(e.to_string()))?,
            application_id: opt_uuid(self.application_id.as_deref())?,
            description: self.description,
            sealed_secret: self.sealed_secret,
            created_at: ts(&self.created_at)?,
            last_success_at: opt_ts(self.last_success_at.as_deref())?,
            last_error: self.last_error,
            last_error_at: opt_ts(self.last_error_at.as_deref())?,
        })
    }
}

const WEBHOOK_COLUMNS: &str = "id, tenant_id, url, events, application_id, description, \
    sealed_secret, created_at, last_success_at, last_error, last_error_at";

/// Inserts an event and queues it for every webhook of the tenant that wants it.
pub(super) async fn insert_event(
    tx: &mut Transaction<'_, Sqlite>,
    event: &EmailEvent,
) -> StoreResult<()> {
    let at = clock::format(event.created_at);
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "INSERT INTO email_events ({EVENT_COLUMNS}) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)"
    )))
    .bind(event.id.to_string())
    .bind(event.tenant_id.to_string())
    .bind(event.message_id.to_string())
    .bind(&event.kind)
    .bind(&event.recipient)
    .bind(&event.detail)
    .bind(&event.from_domain)
    .bind(event.application_id.map(|a| a.to_string()))
    .bind(&at)
    .execute(&mut **tx)
    .await?;
    sqlx::query(
        "INSERT OR IGNORE INTO email_webhook_deliveries (webhook_id, event_id, next_at) \
         SELECT id, ?1, ?2 FROM email_webhooks WHERE tenant_id = ?3 \
         AND EXISTS (SELECT 1 FROM json_each(email_webhooks.events) WHERE json_each.value = ?4) \
         AND (application_id IS NULL OR application_id = ?5)",
    )
    .bind(event.id.to_string())
    .bind(&at)
    .bind(event.tenant_id.to_string())
    .bind(&event.kind)
    .bind(event.application_id.map(|a| a.to_string()))
    .execute(&mut **tx)
    .await?;
    Ok(())
}

#[async_trait]
impl EmailServiceStore for SqliteStore {
    async fn email_suppressions(
        &self,
        tenant: Uuid,
        filter: &SuppressionFilter,
        offset: i64,
        limit: i64,
    ) -> StoreResult<(Vec<Suppression>, i64)> {
        const WHERE: &str = " FROM email_sending_suppressions WHERE tenant_id = ?1 \
            AND (?2 IS NULL OR instr(address, ?2) > 0) AND (?3 IS NULL OR address = ?3) \
            AND (?4 IS NULL OR reason = ?4) AND (?5 IS NULL OR scope_type = ?5) \
            AND (?6 IS NULL OR scope_value = ?6) \
            AND (?7 IS NULL OR address = ?7 \
                OR (substr(?7, -1) = '@' AND substr(address, 1, length(?7)) = ?7)) \
            AND (expires_at IS NULL OR expires_at > ?8)";
        let lower = |v: &Option<String>| v.as_deref().map(str::to_ascii_lowercase);
        let (contains, email, search) = (
            lower(&filter.contains),
            lower(&filter.email),
            lower(&filter.search),
        );
        let now = clock::format(clock::now());
        let rows: Vec<SuppressionRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "SELECT {SUPPRESSION_COLUMNS}{WHERE} \
             ORDER BY created_at DESC, id DESC LIMIT ?9 OFFSET ?10"
        )))
        .bind(tenant.to_string())
        .bind(&contains)
        .bind(&email)
        .bind(&filter.reason)
        .bind(&filter.scope_type)
        .bind(&filter.scope_value)
        .bind(&search)
        .bind(&now)
        .bind(limit)
        .bind(offset)
        .fetch_all(&self.pool)
        .await?;
        let total: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(format!("SELECT COUNT(*){WHERE}")))
            .bind(tenant.to_string())
            .bind(&contains)
            .bind(&email)
            .bind(&filter.reason)
            .bind(&filter.scope_type)
            .bind(&filter.scope_value)
            .bind(&search)
            .bind(&now)
            .fetch_one(&self.pool)
            .await?;
        let list = rows
            .into_iter()
            .map(SuppressionRow::into_suppression)
            .collect::<StoreResult<_>>()?;
        Ok((list, total))
    }

    async fn email_suppression(&self, tenant: Uuid, id: Uuid) -> StoreResult<Option<Suppression>> {
        let mut tx = self.pool.begin().await?;
        let found = suppression_in(&mut tx, tenant, id).await?;
        tx.commit().await?;
        Ok(found)
    }

    async fn suppressed_addresses(
        &self,
        tenant: Uuid,
        domain: &str,
        addresses: &[String],
    ) -> StoreResult<Vec<String>> {
        if addresses.is_empty() {
            return Ok(Vec::new());
        }
        let list =
            serde_json::to_string(addresses).map_err(|e| StoreError::Corrupt(e.to_string()))?;
        let found: Vec<String> = sqlx::query_scalar(
            "SELECT DISTINCT address FROM email_sending_suppressions WHERE tenant_id = ? \
             AND address IN (SELECT value FROM json_each(?)) \
             AND (scope_type = 'account' OR (scope_type = 'sending_domain' AND scope_value = ?)) \
             AND (expires_at IS NULL OR expires_at > ?) ORDER BY address",
        )
        .bind(tenant.to_string())
        .bind(list)
        .bind(domain.to_ascii_lowercase())
        .bind(clock::format(clock::now()))
        .fetch_all(&self.pool)
        .await?;
        Ok(found)
    }

    async fn add_suppression(
        &self,
        suppression: &Suppression,
        audit: Option<AuditEntry>,
    ) -> StoreResult<bool> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let (kind, value) = suppression.scope.parts();
        // An entry is only ever extended: an expired one is replaced, a lasting one stays
        // (ADR-0123 §6); read-only entries stay as they are.
        let result = sqlx::query(sqlx::AssertSqlSafe(format!(
            "INSERT INTO email_sending_suppressions ({SUPPRESSION_COLUMNS}) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12) \
             ON CONFLICT (tenant_id, address, scope_type, scope_value) DO UPDATE SET \
             reason = excluded.reason, note = excluded.note, detail = excluded.detail, \
             message_id = excluded.message_id, created_at = excluded.created_at, \
             updated_at = excluded.updated_at, expires_at = excluded.expires_at \
             WHERE email_sending_suppressions.reason <> 'policy' \
             AND email_sending_suppressions.expires_at IS NOT NULL \
             AND (excluded.expires_at IS NULL \
             OR excluded.expires_at > email_sending_suppressions.expires_at)"
        )))
        .bind(suppression.id.to_string())
        .bind(suppression.tenant_id.to_string())
        .bind(&suppression.address)
        .bind(kind)
        .bind(value)
        .bind(&suppression.reason)
        .bind(&suppression.note)
        .bind(&suppression.detail)
        .bind(suppression.message_id.map(|m| m.to_string()))
        .bind(clock::format(suppression.created_at))
        .bind(clock::format(suppression.updated_at))
        .bind(suppression.expires_at.map(clock::format))
        .execute(&mut *tx)
        .await?;
        let added = result.rows_affected() > 0;
        if added && let Some(audit) = audit {
            append_audit(&mut tx, audit).await?;
        }
        tx.commit().await?;
        Ok(added)
    }

    async fn put_suppression(
        &self,
        suppression: &Suppression,
        audit: Option<AuditEntry>,
    ) -> StoreResult<PutSuppression> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let outcome = match suppression_of(&mut tx, suppression).await? {
            Some(existing) if existing.read_only() => {
                tx.commit().await?;
                return Ok(PutSuppression::ReadOnly(existing));
            }
            Some(existing) => {
                sqlx::query(
                    "UPDATE email_sending_suppressions SET reason = ?, note = ?, detail = NULL, \
                     message_id = NULL, updated_at = ?, expires_at = ? WHERE id = ?",
                )
                .bind(&suppression.reason)
                .bind(&suppression.note)
                .bind(clock::format(suppression.updated_at))
                .bind(suppression.expires_at.map(clock::format))
                .bind(existing.id.to_string())
                .execute(&mut *tx)
                .await?;
                PutSuppression::Replaced(Suppression {
                    id: existing.id,
                    created_at: existing.created_at,
                    detail: None,
                    message_id: None,
                    ..suppression.clone()
                })
            }
            None => {
                insert_suppression(&mut tx, suppression).await?;
                PutSuppression::Created(suppression.clone())
            }
        };
        if let Some(audit) = audit {
            append_audit(&mut tx, audit).await?;
        }
        tx.commit().await?;
        Ok(outcome)
    }

    async fn update_suppression(
        &self,
        tenant: Uuid,
        id: Uuid,
        patch: &SuppressionPatch,
        audit: AuditEntry,
    ) -> StoreResult<Suppression> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let mut found = suppression_in(&mut tx, tenant, id)
            .await?
            .ok_or(StoreError::NotFound)?;
        if found.read_only() {
            return Err(StoreError::Rejected("read_only"));
        }
        if let Some(expires_at) = patch.expires_at {
            found.expires_at = expires_at;
        }
        if let Some(note) = &patch.note {
            found.note.clone_from(note);
        }
        found.updated_at = clock::now();
        sqlx::query(
            "UPDATE email_sending_suppressions SET note = ?, expires_at = ?, updated_at = ? \
             WHERE id = ?",
        )
        .bind(&found.note)
        .bind(found.expires_at.map(clock::format))
        .bind(clock::format(found.updated_at))
        .bind(id.to_string())
        .execute(&mut *tx)
        .await?;
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(found)
    }

    async fn delete_suppression(
        &self,
        tenant: Uuid,
        id: Uuid,
        audit: AuditEntry,
    ) -> StoreResult<Suppression> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let found = suppression_in(&mut tx, tenant, id)
            .await?
            .ok_or(StoreError::NotFound)?;
        if found.read_only() {
            return Err(StoreError::Rejected("read_only"));
        }
        sqlx::query("DELETE FROM email_sending_suppressions WHERE id = ?")
            .bind(id.to_string())
            .execute(&mut *tx)
            .await?;
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(found)
    }

    async fn remove_suppression(
        &self,
        tenant: Uuid,
        address: &str,
        audit: AuditEntry,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let result = sqlx::query(
            "DELETE FROM email_sending_suppressions WHERE tenant_id = ? AND address = ? \
             AND reason <> 'policy'",
        )
        .bind(tenant.to_string())
        .bind(address)
        .execute(&mut *tx)
        .await?;
        if result.rows_affected() == 0 {
            return Err(StoreError::NotFound);
        }
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn record_email_events(&self, events: &[EmailEvent]) -> StoreResult<()> {
        if events.is_empty() {
            return Ok(());
        }
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        for event in events {
            insert_event(&mut tx, event).await?;
        }
        tx.commit().await?;
        Ok(())
    }

    async fn email_events(
        &self,
        tenant: Uuid,
        query: &EventQuery,
        offset: i64,
        limit: i64,
    ) -> StoreResult<(Vec<EmailEvent>, i64)> {
        const WHERE: &str = " FROM email_events WHERE tenant_id = ?1 \
            AND (?2 IS NULL OR type = ?2) AND (?3 IS NULL OR message_id = ?3) \
            AND (?4 IS NULL OR recipient = ?4) AND (?5 IS NULL OR from_domain = ?5) \
            AND (?6 IS NULL OR created_at >= ?6) AND (?7 IS NULL OR created_at < ?7)";
        let message = query.message.map(|m| m.to_string());
        let since = query.since.map(clock::format);
        let until = query.until.map(clock::format);
        let rows: Vec<EventRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "SELECT {EVENT_COLUMNS}{WHERE} ORDER BY created_at DESC, id DESC LIMIT ?8 OFFSET ?9"
        )))
        .bind(tenant.to_string())
        .bind(&query.kind)
        .bind(&message)
        .bind(&query.recipient)
        .bind(&query.domain)
        .bind(&since)
        .bind(&until)
        .bind(limit)
        .bind(offset)
        .fetch_all(&self.pool)
        .await?;
        let total: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(format!("SELECT COUNT(*){WHERE}")))
            .bind(tenant.to_string())
            .bind(&query.kind)
            .bind(&message)
            .bind(&query.recipient)
            .bind(&query.domain)
            .bind(&since)
            .bind(&until)
            .fetch_one(&self.pool)
            .await?;
        let list = rows
            .into_iter()
            .map(EventRow::into_event)
            .collect::<StoreResult<_>>()?;
        Ok((list, total))
    }

    async fn email_event_counts(
        &self,
        tenant: Uuid,
        since: OffsetDateTime,
        domain: Option<&str>,
    ) -> StoreResult<Vec<EventCount>> {
        let rows: Vec<EventCount> = sqlx::query_as(
            "SELECT substr(created_at, 1, 10) AS day, from_domain AS domain, type, \
             COUNT(*) AS count FROM email_events WHERE tenant_id = ? AND created_at >= ? \
             AND (? IS NULL OR from_domain = ?) GROUP BY day, from_domain, type \
             ORDER BY day, from_domain, type",
        )
        .bind(tenant.to_string())
        .bind(clock::format(since))
        .bind(domain)
        .bind(domain)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows)
    }

    async fn email_webhooks(&self, tenant: Uuid) -> StoreResult<Vec<EmailWebhook>> {
        let rows: Vec<WebhookRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "SELECT {WEBHOOK_COLUMNS} FROM email_webhooks WHERE tenant_id = ? \
             ORDER BY created_at, id"
        )))
        .bind(tenant.to_string())
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter().map(WebhookRow::into_webhook).collect()
    }

    async fn email_webhook(&self, tenant: Uuid, id: Uuid) -> StoreResult<Option<EmailWebhook>> {
        let row: Option<WebhookRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "SELECT {WEBHOOK_COLUMNS} FROM email_webhooks WHERE tenant_id = ? AND id = ?"
        )))
        .bind(tenant.to_string())
        .bind(id.to_string())
        .fetch_optional(&self.pool)
        .await?;
        row.map(WebhookRow::into_webhook).transpose()
    }

    async fn create_email_webhook(
        &self,
        webhook: &EmailWebhook,
        audit: AuditEntry,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let count: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM email_webhooks WHERE tenant_id = ?")
                .bind(webhook.tenant_id.to_string())
                .fetch_one(&mut *tx)
                .await?;
        if count >= MAX_WEBHOOKS {
            return Err(StoreError::Rejected(
                "a tenant has at most 10 email webhooks",
            ));
        }
        if let Some(application) = webhook.application_id {
            let found: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM applications WHERE id = ? AND tenant_id = ?",
            )
            .bind(application.to_string())
            .bind(webhook.tenant_id.to_string())
            .fetch_one(&mut *tx)
            .await?;
            if found == 0 {
                return Err(StoreError::Invalid(
                    "no such application in this tenant".into(),
                ));
            }
        }
        sqlx::query(
            "INSERT INTO email_webhooks (id, tenant_id, url, events, application_id, \
             description, sealed_secret, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(webhook.id.to_string())
        .bind(webhook.tenant_id.to_string())
        .bind(&webhook.url)
        .bind(
            serde_json::to_string(&webhook.events)
                .map_err(|e| StoreError::Corrupt(e.to_string()))?,
        )
        .bind(webhook.application_id.map(|a| a.to_string()))
        .bind(&webhook.description)
        .bind(&webhook.sealed_secret)
        .bind(clock::format(webhook.created_at))
        .execute(&mut *tx)
        .await
        .map_err(map_conflict)?;
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn delete_email_webhook(
        &self,
        tenant: Uuid,
        id: Uuid,
        audit: AuditEntry,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        sqlx::query("DELETE FROM email_webhook_deliveries WHERE webhook_id = ?")
            .bind(id.to_string())
            .execute(&mut *tx)
            .await?;
        let result = sqlx::query("DELETE FROM email_webhooks WHERE tenant_id = ? AND id = ?")
            .bind(tenant.to_string())
            .bind(id.to_string())
            .execute(&mut *tx)
            .await?;
        if result.rows_affected() == 0 {
            return Err(StoreError::NotFound);
        }
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn claim_webhook_deliveries(
        &self,
        now: OffsetDateTime,
        lease_until: OffsetDateTime,
        limit: i64,
    ) -> StoreResult<Vec<WebhookDelivery>> {
        let now = clock::format(now);
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let due: Vec<(String, String, i64)> = sqlx::query_as(
            "SELECT webhook_id, event_id, attempts FROM email_webhook_deliveries \
             WHERE next_at <= ? AND (lease_until IS NULL OR lease_until <= ?) \
             ORDER BY next_at LIMIT ?",
        )
        .bind(&now)
        .bind(&now)
        .bind(limit)
        .fetch_all(&mut *tx)
        .await?;
        let mut out = Vec::with_capacity(due.len());
        for (webhook_id, event_id, attempts) in due {
            let webhook: Option<WebhookRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
                "SELECT {WEBHOOK_COLUMNS} FROM email_webhooks WHERE id = ?"
            )))
            .bind(&webhook_id)
            .fetch_optional(&mut *tx)
            .await?;
            let event: Option<EventRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
                "SELECT {EVENT_COLUMNS} FROM email_events WHERE id = ?"
            )))
            .bind(&event_id)
            .fetch_optional(&mut *tx)
            .await?;
            let (Some(webhook), Some(event)) = (webhook, event) else {
                sqlx::query(
                    "DELETE FROM email_webhook_deliveries WHERE webhook_id = ? AND event_id = ?",
                )
                .bind(&webhook_id)
                .bind(&event_id)
                .execute(&mut *tx)
                .await?;
                continue;
            };
            sqlx::query(
                "UPDATE email_webhook_deliveries SET lease_until = ? \
                 WHERE webhook_id = ? AND event_id = ?",
            )
            .bind(clock::format(lease_until))
            .bind(&webhook_id)
            .bind(&event_id)
            .execute(&mut *tx)
            .await?;
            out.push(WebhookDelivery {
                webhook: webhook.into_webhook()?,
                event: event.into_event()?,
                attempts,
            });
        }
        tx.commit().await?;
        Ok(out)
    }

    async fn finish_webhook_delivery(
        &self,
        webhook: Uuid,
        event: Uuid,
        result: Result<(), String>,
        retry_at: Option<OffsetDateTime>,
        at: OffsetDateTime,
    ) -> StoreResult<()> {
        let at = clock::format(at);
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        match (&result, retry_at) {
            (Err(error), Some(next)) => {
                sqlx::query(
                    "UPDATE email_webhook_deliveries SET attempts = attempts + 1, next_at = ?, \
                     lease_until = NULL, last_error = ? WHERE webhook_id = ? AND event_id = ?",
                )
                .bind(clock::format(next))
                .bind(error)
                .bind(webhook.to_string())
                .bind(event.to_string())
                .execute(&mut *tx)
                .await?;
            }
            _ => {
                sqlx::query(
                    "DELETE FROM email_webhook_deliveries WHERE webhook_id = ? AND event_id = ?",
                )
                .bind(webhook.to_string())
                .bind(event.to_string())
                .execute(&mut *tx)
                .await?;
            }
        }
        match result {
            Ok(()) => {
                sqlx::query("UPDATE email_webhooks SET last_success_at = ? WHERE id = ?")
                    .bind(&at)
                    .bind(webhook.to_string())
                    .execute(&mut *tx)
                    .await?;
            }
            Err(error) => {
                sqlx::query(
                    "UPDATE email_webhooks SET last_error = ?, last_error_at = ? WHERE id = ?",
                )
                .bind(crate::invoke::cut(&error, 512))
                .bind(&at)
                .bind(webhook.to_string())
                .execute(&mut *tx)
                .await?;
            }
        }
        tx.commit().await?;
        Ok(())
    }

    async fn email_installation_key(
        &self,
        purpose: &str,
        id: Uuid,
        sealed: &[u8],
    ) -> StoreResult<(Uuid, Vec<u8>)> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        sqlx::query(
            "INSERT OR IGNORE INTO email_installation_keys (purpose, id, sealed) VALUES (?, ?, ?)",
        )
        .bind(purpose)
        .bind(id.to_string())
        .bind(sealed)
        .execute(&mut *tx)
        .await?;
        let (id, sealed): (String, Vec<u8>) =
            sqlx::query_as("SELECT id, sealed FROM email_installation_keys WHERE purpose = ?")
                .bind(purpose)
                .fetch_one(&mut *tx)
                .await?;
        tx.commit().await?;
        Ok((uuid(&id)?, sealed))
    }

    async fn set_email_dns(
        &self,
        domain: Uuid,
        mode: &str,
        provider: Option<Uuid>,
        records: Option<&serde_json::Value>,
        audit: Option<AuditEntry>,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let records = records
            .map(serde_json::to_string)
            .transpose()
            .map_err(|e| StoreError::Corrupt(e.to_string()))?;
        let result = sqlx::query(
            "UPDATE email_domains SET dns_mode = ?, dns_provider_id = ?, dns_records = ? \
             WHERE id = ?",
        )
        .bind(mode)
        .bind(provider.map(|p| p.to_string()))
        .bind(records)
        .bind(domain.to_string())
        .execute(&mut *tx)
        .await?;
        if result.rows_affected() == 0 {
            return Err(StoreError::NotFound);
        }
        if let Some(audit) = audit {
            append_audit(&mut tx, audit).await?;
        }
        tx.commit().await?;
        Ok(())
    }
}
