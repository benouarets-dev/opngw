//! Deliveries of queue batches to their consumers (ADR-0090). The messages live in the
//! environment's queue database on a database node; the control plane keeps only the history.

use async_trait::async_trait;
use time::OffsetDateTime;
use uuid::Uuid;

use super::sqlite::ts;
use super::{SqliteStore, StoreResult};
use crate::clock;

/// One delivered batch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueueDelivery {
    /// Assigned by the store (ascending); ignored when recording.
    pub id: i64,
    pub queue: String,
    pub component: String,
    pub started_at: OffsetDateTime,
    pub duration_ms: u64,
    pub messages: u64,
    pub acked: u64,
    pub retried: u64,
    /// Messages that went to the dead-letter queue (or were dropped without one) after it.
    pub dead_lettered: u64,
    pub http_status: Option<u16>,
    /// At most 4 KiB.
    pub error: Option<String>,
}

/// Deliveries kept per queue.
pub const QUEUE_HISTORY: i64 = 100;

#[async_trait]
pub trait QueueStore: Send + Sync + std::fmt::Debug {
    /// Records a delivered batch and drops the oldest of its queue beyond [`QUEUE_HISTORY`].
    async fn record_queue_delivery(
        &self,
        (application, environment): (Uuid, &str),
        delivery: &QueueDelivery,
    ) -> StoreResult<()>;
    /// The newest deliveries of a queue, newest first; with `before`, only those older than the
    /// delivery with that id.
    async fn queue_deliveries(
        &self,
        (application, environment, queue): (Uuid, &str, &str),
        before: Option<i64>,
        limit: i64,
    ) -> StoreResult<Vec<QueueDelivery>>;
}

type DeliveryRow = (
    i64,
    String,
    String,
    String,
    i64,
    i64,
    i64,
    i64,
    i64,
    Option<i64>,
    Option<String>,
);

fn count(n: i64) -> u64 {
    u64::try_from(n).unwrap_or(0)
}

fn signed(n: u64) -> i64 {
    i64::try_from(n).unwrap_or(i64::MAX)
}

#[async_trait]
impl QueueStore for SqliteStore {
    async fn record_queue_delivery(
        &self,
        (application, environment): (Uuid, &str),
        d: &QueueDelivery,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        sqlx::query(
            "INSERT INTO queue_deliveries (application_id, environment, queue, component, \
             started_at, duration_ms, messages, acked, retried, dead_lettered, http_status, error) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(application.to_string())
        .bind(environment)
        .bind(&d.queue)
        .bind(&d.component)
        .bind(clock::format(d.started_at))
        .bind(signed(d.duration_ms))
        .bind(signed(d.messages))
        .bind(signed(d.acked))
        .bind(signed(d.retried))
        .bind(signed(d.dead_lettered))
        .bind(d.http_status.map(i64::from))
        .bind(&d.error)
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "DELETE FROM queue_deliveries WHERE application_id = ?1 AND environment = ?2 \
             AND queue = ?3 AND id NOT IN (SELECT id FROM queue_deliveries \
             WHERE application_id = ?1 AND environment = ?2 AND queue = ?3 \
             ORDER BY id DESC LIMIT ?4)",
        )
        .bind(application.to_string())
        .bind(environment)
        .bind(&d.queue)
        .bind(QUEUE_HISTORY)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }

    async fn queue_deliveries(
        &self,
        (application, environment, queue): (Uuid, &str, &str),
        before: Option<i64>,
        limit: i64,
    ) -> StoreResult<Vec<QueueDelivery>> {
        let rows: Vec<DeliveryRow> = sqlx::query_as(
            "SELECT id, queue, component, started_at, duration_ms, messages, acked, retried, \
             dead_lettered, http_status, error FROM queue_deliveries \
             WHERE application_id = ? AND environment = ? AND queue = ? AND id < ? \
             ORDER BY id DESC LIMIT ?",
        )
        .bind(application.to_string())
        .bind(environment)
        .bind(queue)
        .bind(before.unwrap_or(i64::MAX))
        .bind(limit)
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter()
            .map(
                |(
                    id,
                    queue,
                    component,
                    started_at,
                    duration_ms,
                    messages,
                    acked,
                    retried,
                    dead_lettered,
                    http_status,
                    error,
                )| {
                    Ok(QueueDelivery {
                        id,
                        queue,
                        component,
                        started_at: ts(&started_at)?,
                        duration_ms: count(duration_ms),
                        messages: count(messages),
                        acked: count(acked),
                        retried: count(retried),
                        dead_lettered: count(dead_lettered),
                        http_status: http_status.and_then(|s| u16::try_from(s).ok()),
                        error,
                    })
                },
            )
            .collect()
    }
}
