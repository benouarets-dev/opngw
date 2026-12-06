//! Database webhooks (ADR-0128 §6): each webhook's cursor and retry state, and its delivery
//! history. The webhooks themselves are in the live manifest.

use async_trait::async_trait;
use time::OffsetDateTime;
use uuid::Uuid;

use super::sqlite::ts;
use super::{SqliteStore, StoreResult};
use crate::clock;

/// Batches kept per webhook.
pub const WEBHOOK_HISTORY: i64 = 100;

/// Where a webhook stands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebhookState {
    pub webhook: String,
    /// The last event read (delivered or skipped by the filters); none: from the start.
    pub cursor: Option<String>,
    pub delivered: u64,
    pub dropped: u64,
    /// Failed attempts since the last success.
    pub attempts: u32,
    pub next_attempt_at: Option<OffsetDateTime>,
    pub last_error: Option<String>,
    pub last_delivery_at: Option<OffsetDateTime>,
}

impl WebhookState {
    /// A webhook that starts at `cursor`.
    #[must_use]
    pub fn new(webhook: &str, cursor: Option<String>) -> Self {
        Self {
            webhook: webhook.to_owned(),
            cursor,
            delivered: 0,
            dropped: 0,
            attempts: 0,
            next_attempt_at: None,
            last_error: None,
            last_delivery_at: None,
        }
    }
}

/// One batch of a webhook.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebhookDelivery {
    /// Assigned by the store (ascending); ignored when recording.
    pub id: i64,
    pub webhook: String,
    pub started_at: OffsetDateTime,
    pub duration_ms: u64,
    pub events: u64,
    /// `delivered`, `failed` or `dropped`.
    pub status: String,
    pub first_cursor: Option<String>,
    pub last_cursor: Option<String>,
    /// At most 4 KiB.
    pub error: Option<String>,
}

/// A stream: an environment's database resource.
pub type Stream<'a> = (Uuid, &'a str, &'a str);

#[async_trait]
pub trait WebhookStore: Send + Sync + std::fmt::Debug {
    /// The webhooks of a stream that have a state, by name.
    async fn webhook_states(&self, stream: Stream<'_>) -> StoreResult<Vec<WebhookState>>;
    /// Writes a webhook's state.
    async fn save_webhook_state(&self, stream: Stream<'_>, state: &WebhookState)
    -> StoreResult<()>;
    /// Forgets the webhooks of a stream that are not in `keep`, with their history.
    async fn forget_webhooks(&self, stream: Stream<'_>, keep: &[String]) -> StoreResult<()>;
    /// Lets a failing webhook try again at the next pass; false when it has no state.
    async fn retry_webhook(&self, stream: Stream<'_>, webhook: &str) -> StoreResult<bool>;
    /// Records a batch and drops the oldest of its webhook beyond [`WEBHOOK_HISTORY`].
    async fn record_webhook_delivery(
        &self,
        stream: Stream<'_>,
        delivery: &WebhookDelivery,
    ) -> StoreResult<()>;
    /// The newest batches of a webhook, newest first; with `before`, only older ones.
    async fn webhook_deliveries(
        &self,
        stream: Stream<'_>,
        webhook: &str,
        (before, limit): (Option<i64>, i64),
    ) -> StoreResult<Vec<WebhookDelivery>>;
}

type StateRow = (
    String,
    Option<String>,
    i64,
    i64,
    i64,
    Option<String>,
    Option<String>,
    Option<String>,
);

type DeliveryRow = (
    i64,
    String,
    String,
    i64,
    i64,
    String,
    Option<String>,
    Option<String>,
    Option<String>,
);

fn count(n: i64) -> u64 {
    u64::try_from(n).unwrap_or(0)
}

fn signed(n: u64) -> i64 {
    i64::try_from(n).unwrap_or(i64::MAX)
}

fn optional_ts(value: Option<&str>) -> StoreResult<Option<OffsetDateTime>> {
    value.map(ts).transpose()
}

#[async_trait]
impl WebhookStore for SqliteStore {
    async fn webhook_states(
        &self,
        (application, environment, resource): Stream<'_>,
    ) -> StoreResult<Vec<WebhookState>> {
        let rows: Vec<StateRow> = sqlx::query_as(
            "SELECT webhook, cursor, delivered, dropped, attempts, next_attempt_at, last_error, \
             last_delivery_at FROM database_webhooks \
             WHERE application_id = ? AND environment = ? AND resource = ? ORDER BY webhook",
        )
        .bind(application.to_string())
        .bind(environment)
        .bind(resource)
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter()
            .map(
                |(webhook, cursor, delivered, dropped, attempts, next, error, last)| {
                    Ok(WebhookState {
                        webhook,
                        cursor,
                        delivered: count(delivered),
                        dropped: count(dropped),
                        attempts: u32::try_from(attempts).unwrap_or(0),
                        next_attempt_at: optional_ts(next.as_deref())?,
                        last_error: error,
                        last_delivery_at: optional_ts(last.as_deref())?,
                    })
                },
            )
            .collect()
    }

    async fn save_webhook_state(
        &self,
        (application, environment, resource): Stream<'_>,
        s: &WebhookState,
    ) -> StoreResult<()> {
        sqlx::query(
            "INSERT INTO database_webhooks (application_id, environment, resource, webhook, \
             cursor, delivered, dropped, attempts, next_attempt_at, last_error, \
             last_delivery_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) \
             ON CONFLICT (application_id, environment, resource, webhook) DO UPDATE SET \
             cursor = excluded.cursor, delivered = excluded.delivered, \
             dropped = excluded.dropped, attempts = excluded.attempts, \
             next_attempt_at = excluded.next_attempt_at, last_error = excluded.last_error, \
             last_delivery_at = excluded.last_delivery_at, updated_at = excluded.updated_at",
        )
        .bind(application.to_string())
        .bind(environment)
        .bind(resource)
        .bind(&s.webhook)
        .bind(&s.cursor)
        .bind(signed(s.delivered))
        .bind(signed(s.dropped))
        .bind(i64::from(s.attempts))
        .bind(s.next_attempt_at.map(clock::format))
        .bind(&s.last_error)
        .bind(s.last_delivery_at.map(clock::format))
        .bind(clock::format(clock::now()))
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn forget_webhooks(
        &self,
        (application, environment, resource): Stream<'_>,
        keep: &[String],
    ) -> StoreResult<()> {
        let keep = serde_json::to_string(keep).unwrap_or_else(|_| "[]".into());
        let mut tx = self.pool.begin_write().await?;
        for statement in [
            "DELETE FROM database_webhooks WHERE application_id = ? AND environment = ? \
             AND resource = ? AND webhook NOT IN (SELECT value FROM json_each(?))",
            "DELETE FROM database_webhook_deliveries WHERE application_id = ? \
             AND environment = ? AND resource = ? \
             AND webhook NOT IN (SELECT value FROM json_each(?))",
        ] {
            sqlx::query(statement)
                .bind(application.to_string())
                .bind(environment)
                .bind(resource)
                .bind(&keep)
                .execute(&mut *tx)
                .await?;
        }
        tx.commit().await?;
        Ok(())
    }

    async fn retry_webhook(
        &self,
        (application, environment, resource): Stream<'_>,
        webhook: &str,
    ) -> StoreResult<bool> {
        let changed = sqlx::query(
            "UPDATE database_webhooks SET next_attempt_at = NULL, updated_at = ? \
             WHERE application_id = ? AND environment = ? AND resource = ? AND webhook = ?",
        )
        .bind(clock::format(clock::now()))
        .bind(application.to_string())
        .bind(environment)
        .bind(resource)
        .bind(webhook)
        .execute(&self.pool)
        .await?
        .rows_affected();
        Ok(changed == 1)
    }

    async fn record_webhook_delivery(
        &self,
        (application, environment, resource): Stream<'_>,
        d: &WebhookDelivery,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        sqlx::query(
            "INSERT INTO database_webhook_deliveries (application_id, environment, resource, \
             webhook, started_at, duration_ms, events, status, first_cursor, last_cursor, error) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(application.to_string())
        .bind(environment)
        .bind(resource)
        .bind(&d.webhook)
        .bind(clock::format(d.started_at))
        .bind(signed(d.duration_ms))
        .bind(signed(d.events))
        .bind(&d.status)
        .bind(&d.first_cursor)
        .bind(&d.last_cursor)
        .bind(&d.error)
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "DELETE FROM database_webhook_deliveries WHERE application_id = ?1 \
             AND environment = ?2 AND resource = ?3 AND webhook = ?4 AND id NOT IN \
             (SELECT id FROM database_webhook_deliveries WHERE application_id = ?1 \
             AND environment = ?2 AND resource = ?3 AND webhook = ?4 ORDER BY id DESC LIMIT ?5)",
        )
        .bind(application.to_string())
        .bind(environment)
        .bind(resource)
        .bind(&d.webhook)
        .bind(WEBHOOK_HISTORY)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }

    async fn webhook_deliveries(
        &self,
        (application, environment, resource): Stream<'_>,
        webhook: &str,
        (before, limit): (Option<i64>, i64),
    ) -> StoreResult<Vec<WebhookDelivery>> {
        let rows: Vec<DeliveryRow> = sqlx::query_as(
            "SELECT id, webhook, started_at, duration_ms, events, status, first_cursor, \
             last_cursor, error FROM database_webhook_deliveries \
             WHERE application_id = ? AND environment = ? AND resource = ? AND webhook = ? \
             AND id < ? ORDER BY id DESC LIMIT ?",
        )
        .bind(application.to_string())
        .bind(environment)
        .bind(resource)
        .bind(webhook)
        .bind(before.unwrap_or(i64::MAX))
        .bind(limit)
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter()
            .map(
                |(id, webhook, started_at, duration_ms, events, status, first, last, error)| {
                    Ok(WebhookDelivery {
                        id,
                        webhook,
                        started_at: ts(&started_at)?,
                        duration_ms: count(duration_ms),
                        events: count(events),
                        status,
                        first_cursor: first,
                        last_cursor: last,
                        error,
                    })
                },
            )
            .collect()
    }
}
