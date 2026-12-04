//! Persistence of email sending (ADR-0108): sending domains, sending keys and the outbound queue.

use async_trait::async_trait;
use sqlx::FromRow;
use time::OffsetDateTime;
use uuid::Uuid;

use super::sqlite::{append_audit, map_conflict, opt_ts, opt_uuid, ts, uuid};
use super::{SqliteStore, StoreError, StoreResult};
use crate::audit::AuditEntry;
use crate::clock;

/// A sending domain of a tenant.
#[derive(Clone)]
pub struct EmailDomain {
    pub id: Uuid,
    pub tenant_id: Uuid,
    /// Lowercase, without a trailing dot.
    pub domain: String,
    /// The DNS zone the domain is in: the domain itself or a parent of it (`example.com` for
    /// `mail.example.com`).
    pub zone: String,
    /// DKIM selector (`s=`).
    pub selector: String,
    /// Base64 `SubjectPublicKeyInfo` (`p=`).
    pub public_key: String,
    /// The PKCS#8 private key, sealed with `email-dkim:{id}`.
    pub sealed_key: Vec<u8>,
    /// Every required record was found at the last check.
    pub verified: bool,
    /// The result of the last DNS check per record.
    pub last_check: Option<serde_json::Value>,
    /// The last survey of the zone's existing mail records (`email::survey::Survey`).
    pub survey: Option<serde_json::Value>,
    pub checked_at: Option<OffsetDateTime>,
    pub verified_at: Option<OffsetDateTime>,
    pub created_at: OffsetDateTime,
}

impl std::fmt::Debug for EmailDomain {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EmailDomain")
            .field("id", &self.id)
            .field("domain", &self.domain)
            .field("selector", &self.selector)
            .field("verified", &self.verified)
            .finish_non_exhaustive()
    }
}

/// A sending key (its secret is only known as a hash).
#[derive(Debug, Clone)]
pub struct EmailKey {
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub name: String,
    pub token_hash: Vec<u8>,
    /// Domains (`example.com`) or addresses (`noreply@example.com`) it may send from.
    pub allowed_from: Vec<String>,
    /// The application it belongs to, if any.
    pub application_id: Option<Uuid>,
    pub created_at: OffsetDateTime,
    pub last_used_at: Option<OffsetDateTime>,
}

/// Where a message is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MessageStatus {
    /// Waiting for its first attempt.
    Queued,
    /// A temporary failure; another attempt follows at `next_attempt_at`.
    Deferred,
    /// The relay accepted it.
    Sent,
    /// Rejected for good, or out of attempts.
    Failed,
}

impl MessageStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Queued => "queued",
            Self::Deferred => "deferred",
            Self::Sent => "sent",
            Self::Failed => "failed",
        }
    }

    fn parse(text: &str) -> StoreResult<Self> {
        Ok(match text {
            "queued" => Self::Queued,
            "deferred" => Self::Deferred,
            "sent" => Self::Sent,
            "failed" => Self::Failed,
            _ => return Err(StoreError::Corrupt(format!("email status {text}"))),
        })
    }
}

/// A message in the queue or the delivery log (without its content).
#[derive(Debug, Clone)]
pub struct EmailMessage {
    pub id: Uuid,
    pub tenant_id: Uuid,
    /// The sending key it came with; `None` for console and management-token sends.
    pub key_id: Option<Uuid>,
    pub idempotency_key: Option<String>,
    /// SHA-256 of the request, to tell a retry from a different request with the same key.
    pub request_hash: Vec<u8>,
    pub from_address: String,
    pub from_domain: String,
    /// Envelope recipients (To, Cc and Bcc).
    pub recipients: Vec<String>,
    /// Bytes of the MIME message.
    pub size: i64,
    pub status: MessageStatus,
    pub attempts: i64,
    pub last_error: Option<String>,
    pub next_attempt_at: OffsetDateTime,
    pub created_at: OffsetDateTime,
    pub updated_at: OffsetDateTime,
    pub sent_at: Option<OffsetDateTime>,
}

/// A message taken for an attempt, with its sealed content.
#[derive(Clone)]
pub struct ClaimedMessage {
    pub message: EmailMessage,
    pub sealed_content: Vec<u8>,
}

impl std::fmt::Debug for ClaimedMessage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClaimedMessage")
            .field("message", &self.message.id)
            .finish_non_exhaustive()
    }
}

/// What became of a send request.
#[derive(Debug)]
pub enum Enqueued {
    /// A new message.
    New,
    /// The idempotency key was used before (within the window); the earlier message.
    Existing(Box<EmailMessage>),
}

/// The result of an attempt.
#[derive(Debug, Clone)]
pub enum Attempt {
    Sent,
    Deferred {
        error: String,
        next_at: OffsetDateTime,
    },
    Failed {
        error: String,
    },
}

#[async_trait]
pub trait EmailStore: Send + Sync + std::fmt::Debug {
    /// A page of the tenant's sending domains by name, and how many there are.
    async fn email_domains(
        &self,
        tenant: Uuid,
        offset: i64,
        limit: i64,
    ) -> StoreResult<(Vec<EmailDomain>, i64)>;
    async fn email_domain(&self, tenant: Uuid, domain: &str) -> StoreResult<Option<EmailDomain>>;
    /// `Conflict` if the tenant has the domain already.
    async fn create_email_domain(&self, domain: &EmailDomain, audit: AuditEntry)
    -> StoreResult<()>;
    /// Stores a DNS check and the survey made with it; `verified` enables or disables sending
    /// from the domain.
    async fn record_email_check(
        &self,
        id: Uuid,
        check: &serde_json::Value,
        survey: &serde_json::Value,
        verified: bool,
        at: OffsetDateTime,
        audit: AuditEntry,
    ) -> StoreResult<()>;
    async fn delete_email_domain(
        &self,
        tenant: Uuid,
        domain: &str,
        audit: AuditEntry,
    ) -> StoreResult<()>;

    async fn email_keys(
        &self,
        tenant: Uuid,
        offset: i64,
        limit: i64,
    ) -> StoreResult<(Vec<EmailKey>, i64)>;
    async fn email_key_by_hash(&self, hash: &[u8]) -> StoreResult<Option<EmailKey>>;
    async fn touch_email_key(&self, id: Uuid, at: OffsetDateTime) -> StoreResult<()>;
    /// `Invalid` if the application is not the tenant's.
    async fn create_email_key(&self, key: &EmailKey, audit: AuditEntry) -> StoreResult<()>;
    async fn delete_email_key(&self, tenant: Uuid, id: Uuid, audit: AuditEntry) -> StoreResult<()>;

    /// Queues a message unless its idempotency key was used since `window_start` (then the
    /// earlier message is returned and nothing is written). `Rejected` when the tenant already
    /// has `limit` messages waiting.
    async fn enqueue_email(
        &self,
        message: &EmailMessage,
        sealed_content: &[u8],
        limit: i64,
        window_start: OffsetDateTime,
        audit: AuditEntry,
    ) -> StoreResult<Enqueued>;
    /// A page of the tenant's messages, newest first; `key` limits it to one sending key's.
    async fn email_messages(
        &self,
        tenant: Uuid,
        key: Option<Uuid>,
        offset: i64,
        limit: i64,
    ) -> StoreResult<(Vec<EmailMessage>, i64)>;
    async fn email_message(&self, tenant: Uuid, id: Uuid) -> StoreResult<Option<EmailMessage>>;
    /// Takes up to `limit` due messages for an attempt until `lease_until`.
    async fn claim_email_messages(
        &self,
        now: OffsetDateTime,
        lease_until: OffsetDateTime,
        limit: i64,
    ) -> StoreResult<Vec<ClaimedMessage>>;
    /// Records an attempt; a final one removes the content.
    async fn finish_email_attempt(
        &self,
        id: Uuid,
        attempt: &Attempt,
        at: OffsetDateTime,
    ) -> StoreResult<()>;
    /// Removes sent and failed messages last changed before `before`; how many.
    async fn purge_email_messages(&self, before: OffsetDateTime) -> StoreResult<u64>;
}

#[derive(FromRow)]
struct DomainRow {
    id: String,
    tenant_id: String,
    domain: String,
    zone: String,
    selector: String,
    public_key: String,
    sealed_key: Vec<u8>,
    status: String,
    last_check: Option<String>,
    survey: Option<String>,
    checked_at: Option<String>,
    verified_at: Option<String>,
    created_at: String,
}

impl DomainRow {
    fn into_domain(self) -> StoreResult<EmailDomain> {
        Ok(EmailDomain {
            id: uuid(&self.id)?,
            tenant_id: uuid(&self.tenant_id)?,
            zone: if self.zone.is_empty() {
                self.domain.clone()
            } else {
                self.zone
            },
            domain: self.domain,
            selector: self.selector,
            public_key: self.public_key,
            sealed_key: self.sealed_key,
            verified: self.status == "verified",
            last_check: self
                .last_check
                .map(|text| serde_json::from_str(&text))
                .transpose()
                .map_err(|e| StoreError::Corrupt(e.to_string()))?,
            survey: self
                .survey
                .map(|text| serde_json::from_str(&text))
                .transpose()
                .map_err(|e| StoreError::Corrupt(e.to_string()))?,
            checked_at: opt_ts(self.checked_at.as_deref())?,
            verified_at: opt_ts(self.verified_at.as_deref())?,
            created_at: ts(&self.created_at)?,
        })
    }
}

macro_rules! domain_columns {
    () => {
        "id, tenant_id, domain, zone, selector, public_key, sealed_key, status, \
    last_check, survey, checked_at, verified_at, created_at"
    };
}

#[derive(FromRow)]
struct KeyRow {
    id: String,
    tenant_id: String,
    name: String,
    token_hash: Vec<u8>,
    allowed_from: String,
    application_id: Option<String>,
    created_at: String,
    last_used_at: Option<String>,
}

impl KeyRow {
    fn into_key(self) -> StoreResult<EmailKey> {
        Ok(EmailKey {
            id: uuid(&self.id)?,
            tenant_id: uuid(&self.tenant_id)?,
            name: self.name,
            token_hash: self.token_hash,
            allowed_from: serde_json::from_str(&self.allowed_from)
                .map_err(|e| StoreError::Corrupt(e.to_string()))?,
            application_id: opt_uuid(self.application_id.as_deref())?,
            created_at: ts(&self.created_at)?,
            last_used_at: opt_ts(self.last_used_at.as_deref())?,
        })
    }
}

macro_rules! key_columns {
    () => {
        "id, tenant_id, name, token_hash, allowed_from, application_id, created_at, last_used_at"
    };
}

#[derive(FromRow)]
struct MessageRow {
    id: String,
    tenant_id: String,
    key_id: Option<String>,
    idempotency_key: Option<String>,
    request_hash: Vec<u8>,
    from_address: String,
    from_domain: String,
    recipients: String,
    size: i64,
    status: String,
    attempts: i64,
    last_error: Option<String>,
    next_attempt_at: String,
    created_at: String,
    updated_at: String,
    sent_at: Option<String>,
}

impl MessageRow {
    fn into_message(self) -> StoreResult<EmailMessage> {
        Ok(EmailMessage {
            id: uuid(&self.id)?,
            tenant_id: uuid(&self.tenant_id)?,
            key_id: opt_uuid(self.key_id.as_deref())?,
            idempotency_key: self.idempotency_key,
            request_hash: self.request_hash,
            from_address: self.from_address,
            from_domain: self.from_domain,
            recipients: serde_json::from_str(&self.recipients)
                .map_err(|e| StoreError::Corrupt(e.to_string()))?,
            size: self.size,
            status: MessageStatus::parse(&self.status)?,
            attempts: self.attempts,
            last_error: self.last_error,
            next_attempt_at: ts(&self.next_attempt_at)?,
            created_at: ts(&self.created_at)?,
            updated_at: ts(&self.updated_at)?,
            sent_at: opt_ts(self.sent_at.as_deref())?,
        })
    }
}

macro_rules! message_columns {
    () => {
        "id, tenant_id, key_id, idempotency_key, request_hash, \
    from_address, from_domain, recipients, size, status, attempts, last_error, next_attempt_at, \
    created_at, updated_at, sent_at"
    };
}

fn json(value: &impl serde::Serialize) -> StoreResult<String> {
    serde_json::to_string(value).map_err(|e| StoreError::Corrupt(e.to_string()))
}

#[async_trait]
impl EmailStore for SqliteStore {
    async fn email_domains(
        &self,
        tenant: Uuid,
        offset: i64,
        limit: i64,
    ) -> StoreResult<(Vec<EmailDomain>, i64)> {
        let rows: Vec<DomainRow> = sqlx::query_as(concat!(
            "SELECT ",
            domain_columns!(),
            " FROM email_domains WHERE tenant_id = ? \
             ORDER BY domain LIMIT ? OFFSET ?"
        ))
        .bind(tenant.to_string())
        .bind(limit)
        .bind(offset)
        .fetch_all(&self.pool)
        .await?;
        let total: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM email_domains WHERE tenant_id = ?")
                .bind(tenant.to_string())
                .fetch_one(&self.pool)
                .await?;
        let list = rows
            .into_iter()
            .map(DomainRow::into_domain)
            .collect::<StoreResult<_>>()?;
        Ok((list, total))
    }

    async fn email_domain(&self, tenant: Uuid, domain: &str) -> StoreResult<Option<EmailDomain>> {
        let row: Option<DomainRow> = sqlx::query_as(concat!(
            "SELECT ",
            domain_columns!(),
            " FROM email_domains WHERE tenant_id = ? AND domain = ?"
        ))
        .bind(tenant.to_string())
        .bind(domain)
        .fetch_optional(&self.pool)
        .await?;
        row.map(DomainRow::into_domain).transpose()
    }

    async fn create_email_domain(
        &self,
        domain: &EmailDomain,
        audit: AuditEntry,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        sqlx::query(
            "INSERT INTO email_domains (id, tenant_id, domain, zone, selector, public_key, \
             sealed_key, status, survey, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?)",
        )
        .bind(domain.id.to_string())
        .bind(domain.tenant_id.to_string())
        .bind(&domain.domain)
        .bind(&domain.zone)
        .bind(&domain.selector)
        .bind(&domain.public_key)
        .bind(&domain.sealed_key)
        .bind(domain.survey.as_ref().map(json).transpose()?)
        .bind(clock::format(domain.created_at))
        .execute(&mut *tx)
        .await
        .map_err(map_conflict)?;
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn record_email_check(
        &self,
        id: Uuid,
        check: &serde_json::Value,
        survey: &serde_json::Value,
        verified: bool,
        at: OffsetDateTime,
        audit: AuditEntry,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let at = clock::format(at);
        let result = sqlx::query(
            "UPDATE email_domains SET last_check = ?, survey = ?, checked_at = ?, status = ?, \
             verified_at = CASE WHEN ? THEN COALESCE(verified_at, ?) ELSE NULL END WHERE id = ?",
        )
        .bind(json(check)?)
        .bind(json(survey)?)
        .bind(&at)
        .bind(if verified { "verified" } else { "pending" })
        .bind(verified)
        .bind(&at)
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

    async fn delete_email_domain(
        &self,
        tenant: Uuid,
        domain: &str,
        audit: AuditEntry,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let result = sqlx::query("DELETE FROM email_domains WHERE tenant_id = ? AND domain = ?")
            .bind(tenant.to_string())
            .bind(domain)
            .execute(&mut *tx)
            .await?;
        if result.rows_affected() == 0 {
            return Err(StoreError::NotFound);
        }
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn email_keys(
        &self,
        tenant: Uuid,
        offset: i64,
        limit: i64,
    ) -> StoreResult<(Vec<EmailKey>, i64)> {
        let rows: Vec<KeyRow> = sqlx::query_as(concat!(
            "SELECT ",
            key_columns!(),
            " FROM email_keys WHERE tenant_id = ? \
             ORDER BY name, id LIMIT ? OFFSET ?"
        ))
        .bind(tenant.to_string())
        .bind(limit)
        .bind(offset)
        .fetch_all(&self.pool)
        .await?;
        let total: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM email_keys WHERE tenant_id = ?")
            .bind(tenant.to_string())
            .fetch_one(&self.pool)
            .await?;
        let list = rows
            .into_iter()
            .map(KeyRow::into_key)
            .collect::<StoreResult<_>>()?;
        Ok((list, total))
    }

    async fn email_key_by_hash(&self, hash: &[u8]) -> StoreResult<Option<EmailKey>> {
        let row: Option<KeyRow> = sqlx::query_as(concat!(
            "SELECT ",
            key_columns!(),
            " FROM email_keys WHERE token_hash = ?"
        ))
        .bind(hash)
        .fetch_optional(&self.pool)
        .await?;
        row.map(KeyRow::into_key).transpose()
    }

    async fn touch_email_key(&self, id: Uuid, at: OffsetDateTime) -> StoreResult<()> {
        sqlx::query("UPDATE email_keys SET last_used_at = ? WHERE id = ?")
            .bind(clock::format(at))
            .bind(id.to_string())
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    async fn create_email_key(&self, key: &EmailKey, audit: AuditEntry) -> StoreResult<()> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        if let Some(application) = key.application_id {
            let found: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM applications WHERE id = ? AND tenant_id = ?",
            )
            .bind(application.to_string())
            .bind(key.tenant_id.to_string())
            .fetch_one(&mut *tx)
            .await?;
            if found == 0 {
                return Err(StoreError::Invalid(
                    "no such application in this tenant".into(),
                ));
            }
        }
        sqlx::query(
            "INSERT INTO email_keys (id, tenant_id, name, token_hash, allowed_from, \
             application_id, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(key.id.to_string())
        .bind(key.tenant_id.to_string())
        .bind(&key.name)
        .bind(&key.token_hash)
        .bind(json(&key.allowed_from)?)
        .bind(key.application_id.map(|a| a.to_string()))
        .bind(clock::format(key.created_at))
        .execute(&mut *tx)
        .await
        .map_err(map_conflict)?;
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn delete_email_key(&self, tenant: Uuid, id: Uuid, audit: AuditEntry) -> StoreResult<()> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let result = sqlx::query("DELETE FROM email_keys WHERE tenant_id = ? AND id = ?")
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

    async fn enqueue_email(
        &self,
        message: &EmailMessage,
        sealed_content: &[u8],
        limit: i64,
        window_start: OffsetDateTime,
        audit: AuditEntry,
    ) -> StoreResult<Enqueued> {
        let tenant = message.tenant_id.to_string();
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        if let Some(key) = &message.idempotency_key {
            // Keys older than the window may be used again.
            sqlx::query(
                "UPDATE email_messages SET idempotency_key = NULL \
                 WHERE tenant_id = ? AND idempotency_key = ? AND created_at < ?",
            )
            .bind(&tenant)
            .bind(key)
            .bind(clock::format(window_start))
            .execute(&mut *tx)
            .await?;
            let earlier: Option<MessageRow> = sqlx::query_as(concat!(
                "SELECT ",
                message_columns!(),
                " FROM email_messages \
                 WHERE tenant_id = ? AND idempotency_key = ?"
            ))
            .bind(&tenant)
            .bind(key)
            .fetch_optional(&mut *tx)
            .await?;
            if let Some(row) = earlier {
                return Ok(Enqueued::Existing(Box::new(row.into_message()?)));
            }
        }
        let waiting: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM email_messages \
             WHERE tenant_id = ? AND status IN ('queued', 'deferred')",
        )
        .bind(&tenant)
        .fetch_one(&mut *tx)
        .await?;
        if waiting >= limit {
            return Err(StoreError::Rejected("the tenant's email queue is full"));
        }
        sqlx::query(concat!(
            "INSERT INTO email_messages (",
            message_columns!(),
            ", sealed_content) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
        ))
        .bind(message.id.to_string())
        .bind(&tenant)
        .bind(message.key_id.map(|k| k.to_string()))
        .bind(&message.idempotency_key)
        .bind(&message.request_hash)
        .bind(&message.from_address)
        .bind(&message.from_domain)
        .bind(json(&message.recipients)?)
        .bind(message.size)
        .bind(message.status.as_str())
        .bind(message.attempts)
        .bind(&message.last_error)
        .bind(clock::format(message.next_attempt_at))
        .bind(clock::format(message.created_at))
        .bind(clock::format(message.updated_at))
        .bind(message.sent_at.map(clock::format))
        .bind(sealed_content)
        .execute(&mut *tx)
        .await
        .map_err(map_conflict)?;
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(Enqueued::New)
    }

    async fn email_messages(
        &self,
        tenant: Uuid,
        key: Option<Uuid>,
        offset: i64,
        limit: i64,
    ) -> StoreResult<(Vec<EmailMessage>, i64)> {
        let key = key.map(|k| k.to_string());
        let rows: Vec<MessageRow> = sqlx::query_as(concat!(
            "SELECT ",
            message_columns!(),
            " FROM email_messages \
             WHERE tenant_id = ? AND (? IS NULL OR key_id = ?) \
             ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?"
        ))
        .bind(tenant.to_string())
        .bind(&key)
        .bind(&key)
        .bind(limit)
        .bind(offset)
        .fetch_all(&self.pool)
        .await?;
        let total: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM email_messages WHERE tenant_id = ? AND (? IS NULL OR key_id = ?)",
        )
        .bind(tenant.to_string())
        .bind(&key)
        .bind(&key)
        .fetch_one(&self.pool)
        .await?;
        let list = rows
            .into_iter()
            .map(MessageRow::into_message)
            .collect::<StoreResult<_>>()?;
        Ok((list, total))
    }

    async fn email_message(&self, tenant: Uuid, id: Uuid) -> StoreResult<Option<EmailMessage>> {
        let row: Option<MessageRow> = sqlx::query_as(concat!(
            "SELECT ",
            message_columns!(),
            " FROM email_messages WHERE tenant_id = ? AND id = ?"
        ))
        .bind(tenant.to_string())
        .bind(id.to_string())
        .fetch_optional(&self.pool)
        .await?;
        row.map(MessageRow::into_message).transpose()
    }

    async fn claim_email_messages(
        &self,
        now: OffsetDateTime,
        lease_until: OffsetDateTime,
        limit: i64,
    ) -> StoreResult<Vec<ClaimedMessage>> {
        let now = clock::format(now);
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let ids: Vec<String> = sqlx::query_scalar(
            "SELECT id FROM email_messages WHERE status IN ('queued', 'deferred') \
             AND next_attempt_at <= ? AND (lease_until IS NULL OR lease_until <= ?) \
             AND sealed_content IS NOT NULL ORDER BY next_attempt_at, id LIMIT ?",
        )
        .bind(&now)
        .bind(&now)
        .bind(limit)
        .fetch_all(&mut *tx)
        .await?;
        let mut claimed = Vec::with_capacity(ids.len());
        for id in ids {
            sqlx::query("UPDATE email_messages SET lease_until = ? WHERE id = ?")
                .bind(clock::format(lease_until))
                .bind(&id)
                .execute(&mut *tx)
                .await?;
            let row: MessageRow = sqlx::query_as(concat!(
                "SELECT ",
                message_columns!(),
                " FROM email_messages WHERE id = ?"
            ))
            .bind(&id)
            .fetch_one(&mut *tx)
            .await?;
            let content: Vec<u8> =
                sqlx::query_scalar("SELECT sealed_content FROM email_messages WHERE id = ?")
                    .bind(&id)
                    .fetch_one(&mut *tx)
                    .await?;
            claimed.push(ClaimedMessage {
                message: row.into_message()?,
                sealed_content: content,
            });
        }
        tx.commit().await?;
        Ok(claimed)
    }

    async fn finish_email_attempt(
        &self,
        id: Uuid,
        attempt: &Attempt,
        at: OffsetDateTime,
    ) -> StoreResult<()> {
        let at = clock::format(at);
        let query = match attempt {
            Attempt::Sent => sqlx::query(
                "UPDATE email_messages SET status = 'sent', attempts = attempts + 1, \
                 last_error = NULL, sealed_content = NULL, lease_until = NULL, updated_at = ?1, \
                 sent_at = ?1 WHERE id = ?2",
            )
            .bind(&at)
            .bind(id.to_string()),
            Attempt::Deferred { error, next_at } => sqlx::query(
                "UPDATE email_messages SET status = 'deferred', attempts = attempts + 1, \
                 last_error = ?1, next_attempt_at = ?2, lease_until = NULL, updated_at = ?3 \
                 WHERE id = ?4",
            )
            .bind(error)
            .bind(clock::format(*next_at))
            .bind(&at)
            .bind(id.to_string()),
            Attempt::Failed { error } => sqlx::query(
                "UPDATE email_messages SET status = 'failed', attempts = attempts + 1, \
                 last_error = ?1, sealed_content = NULL, lease_until = NULL, updated_at = ?2 \
                 WHERE id = ?3",
            )
            .bind(error)
            .bind(&at)
            .bind(id.to_string()),
        };
        let result = query.execute(&self.pool).await?;
        if result.rows_affected() == 0 {
            return Err(StoreError::NotFound);
        }
        Ok(())
    }

    async fn purge_email_messages(&self, before: OffsetDateTime) -> StoreResult<u64> {
        let result = sqlx::query(
            "DELETE FROM email_messages WHERE status IN ('sent', 'failed') AND updated_at < ?",
        )
        .bind(clock::format(before))
        .execute(&self.pool)
        .await?;
        Ok(result.rows_affected())
    }
}
