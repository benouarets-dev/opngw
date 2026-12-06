//! Query logs of PostgreSQL instances (ADR-0125 addendum, migration 0157): cumulative counters
//! of the last sample per statement, and the windows in which a statement was slow.

use async_trait::async_trait;
use serde::Serialize;
use time::OffsetDateTime;
use utoipa::ToSchema;
use uuid::Uuid;

use super::sqlite::ts;
use super::{SqliteStore, StoreResult};
use crate::advisors::Statement;
use crate::clock;

/// A window in which a statement was slow.
#[derive(Debug, Clone, PartialEq, Serialize, ToSchema)]
pub struct QuerySample {
    pub query_id: String,
    /// The normalized statement (constants as `$1`, …).
    pub query: String,
    /// RFC 3339: the previous sample (or the first time the statement was seen).
    pub window_start: String,
    /// RFC 3339: this sample.
    pub window_end: String,
    /// Calls within the window.
    pub calls: i64,
    /// Time within the window.
    pub total_ms: f64,
    pub mean_ms: f64,
    /// Longest single call since the statistics were reset.
    pub max_ms: f64,
    /// Rows within the window.
    pub rows: i64,
}

#[async_trait]
pub trait QueryLogStore: Send + Sync + std::fmt::Debug {
    /// Records one sample of an instance's statements at `now`: each statement's calls and time
    /// since its previous sample (all of it after a reset of the statistics or on first sight)
    /// become a log entry when the mean reaches `slow_ms`; counters of statements not seen for
    /// the retention and entries older than it are removed. Returns the entries written.
    async fn record_query_sample(
        &self,
        (tenant, database): (Uuid, &str),
        statements: &[Statement],
        slow_ms: f64,
        now: OffsetDateTime,
    ) -> StoreResult<usize>;
    /// A database's log entries whose mean reached `min_mean_ms` (and that ended after `since`),
    /// newest first, and how many match.
    async fn query_samples(
        &self,
        tenant: Uuid,
        database: &str,
        (min_mean_ms, since): (f64, Option<OffsetDateTime>),
        (offset, limit): (i64, i64),
    ) -> StoreResult<(Vec<QuerySample>, i64)>;
    /// Every standalone PostgreSQL database of the installation.
    async fn every_postgres_instance(&self) -> StoreResult<Vec<super::PostgresInstance>>;
}

type SampleRow = (String, String, String, String, i64, f64, f64, f64, i64);

#[async_trait]
impl QueryLogStore for SqliteStore {
    async fn record_query_sample(
        &self,
        (tenant, database): (Uuid, &str),
        statements: &[Statement],
        slow_ms: f64,
        now: OffsetDateTime,
    ) -> StoreResult<usize> {
        let now_text = clock::format(now);
        let mut tx = self.pool.begin_write().await?;
        let mut written = 0;
        for s in statements {
            let previous: Option<(i64, f64, i64, String)> = sqlx::query_as(
                "SELECT calls, total_ms, row_count, updated_at FROM database_query_counters \
                 WHERE database_key = ? AND query_id = ?",
            )
            .bind(database)
            .bind(&s.query_id)
            .fetch_optional(&mut *tx)
            .await?;
            sqlx::query(
                "INSERT INTO database_query_counters (database_key, query_id, calls, total_ms, \
                 row_count, updated_at) VALUES (?, ?, ?, ?, ?, ?) \
                 ON CONFLICT (database_key, query_id) DO UPDATE SET calls = excluded.calls, \
                 total_ms = excluded.total_ms, row_count = excluded.row_count, \
                 updated_at = excluded.updated_at",
            )
            .bind(database)
            .bind(&s.query_id)
            .bind(s.calls)
            .bind(s.total_ms)
            .bind(s.rows)
            .bind(&now_text)
            .execute(&mut *tx)
            .await?;
            // The window since the previous sample; a reset (fewer calls) starts over.
            let (calls, total, rows, start) = match previous {
                Some((calls, total, rows, at)) if calls <= s.calls => {
                    (s.calls - calls, s.total_ms - total, s.rows - rows, at)
                }
                _ => (s.calls, s.total_ms, s.rows, now_text.clone()),
            };
            if calls <= 0 {
                continue;
            }
            #[allow(clippy::cast_precision_loss)]
            let mean = total / calls as f64;
            if mean < slow_ms {
                continue;
            }
            written += sqlx::query(
                "INSERT INTO database_query_samples (tenant_id, database_key, query_id, query, \
                 window_start, window_end, calls, total_ms, mean_ms, max_ms, row_count) \
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) \
                 ON CONFLICT (database_key, query_id, window_start) DO NOTHING",
            )
            .bind(tenant.to_string())
            .bind(database)
            .bind(&s.query_id)
            .bind(&s.query)
            .bind(&start)
            .bind(&now_text)
            .bind(calls)
            .bind(total)
            .bind(mean)
            .bind(s.max_ms)
            .bind(rows.max(0))
            .execute(&mut *tx)
            .await?
            .rows_affected();
        }
        let horizon = clock::format(now - crate::advisors::SAMPLE_RETENTION);
        sqlx::query("DELETE FROM database_query_samples WHERE database_key = ? AND window_end < ?")
            .bind(database)
            .bind(&horizon)
            .execute(&mut *tx)
            .await?;
        sqlx::query(
            "DELETE FROM database_query_counters WHERE database_key = ? AND updated_at < ?",
        )
        .bind(database)
        .bind(&horizon)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(usize::try_from(written).unwrap_or(usize::MAX))
    }

    async fn query_samples(
        &self,
        tenant: Uuid,
        database: &str,
        (min_mean_ms, since): (f64, Option<OffsetDateTime>),
        (offset, limit): (i64, i64),
    ) -> StoreResult<(Vec<QuerySample>, i64)> {
        // Timestamps are fixed-width RFC 3339 text, so they compare as text.
        let since = since.map_or_else(String::new, clock::format);
        let rows: Vec<SampleRow> = sqlx::query_as(
            "SELECT query_id, query, window_start, window_end, calls, total_ms, mean_ms, max_ms, \
             row_count FROM database_query_samples \
             WHERE tenant_id = ? AND database_key = ? AND mean_ms >= ? AND window_end > ? \
             ORDER BY window_end DESC, mean_ms DESC, id DESC LIMIT ? OFFSET ?",
        )
        .bind(tenant.to_string())
        .bind(database)
        .bind(min_mean_ms)
        .bind(&since)
        .bind(limit)
        .bind(offset)
        .fetch_all(&self.pool)
        .await?;
        let total: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM database_query_samples \
             WHERE tenant_id = ? AND database_key = ? AND mean_ms >= ? AND window_end > ?",
        )
        .bind(tenant.to_string())
        .bind(database)
        .bind(min_mean_ms)
        .bind(&since)
        .fetch_one(&self.pool)
        .await?;
        let entries = rows
            .into_iter()
            .map(
                |(query_id, query, start, end, calls, total_ms, mean_ms, max_ms, rows)| {
                    Ok(QuerySample {
                        query_id,
                        query,
                        window_start: clock::format(ts(&start)?),
                        window_end: clock::format(ts(&end)?),
                        calls,
                        total_ms,
                        mean_ms,
                        max_ms,
                        rows,
                    })
                },
            )
            .collect::<StoreResult<_>>()?;
        Ok((entries, total))
    }

    async fn every_postgres_instance(&self) -> StoreResult<Vec<super::PostgresInstance>> {
        super::postgres_instances::every_instance(&self.pool).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn statement(id: &str, calls: i64, total_ms: f64) -> Statement {
        Statement {
            query_id: id.into(),
            query: format!("SELECT {id}"),
            calls,
            total_ms,
            mean_ms: total_ms / 2.0,
            max_ms: total_ms,
            rows: calls,
        }
    }

    #[tokio::test]
    async fn windows_are_differences_and_only_slow_ones_are_kept() {
        let store = SqliteStore::open("sqlite::memory:").await.unwrap();
        let tenant = Uuid::now_v7();
        let org = Uuid::now_v7().to_string();
        sqlx::query(
            "INSERT INTO organizations (id, name, slug, created_at) \
             VALUES (?, 'o', 'o', '2026-12-06T00:00:00Z')",
        )
        .bind(&org)
        .execute(&store.pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO tenants (id, organization_id, name, slug, created_at) \
             VALUES (?, ?, 't', 't', '2026-12-06T00:00:00Z')",
        )
        .bind(tenant.to_string())
        .bind(&org)
        .execute(&store.pool)
        .await
        .unwrap();
        let key = "postgres:wl";
        let t0 = clock::now();
        let t1 = t0 + time::Duration::minutes(5);
        let t2 = t1 + time::Duration::minutes(5);
        // First sight: the whole history counts; `fast` stays below 100 ms.
        let first = [statement("slow", 4, 800.0), statement("fast", 100, 50.0)];
        let n = store
            .record_query_sample((tenant, key), &first, 100.0, t0)
            .await
            .unwrap();
        assert_eq!(n, 1);
        // Five minutes later: `slow` ran twice more for 100 ms in all (50 ms each): not slow now;
        // `fast` ran once for 500 ms.
        let second = [statement("slow", 6, 900.0), statement("fast", 101, 550.0)];
        assert_eq!(
            store
                .record_query_sample((tenant, key), &second, 100.0, t1)
                .await
                .unwrap(),
            1
        );
        // A reset of the statistics starts over.
        let third = [statement("fast", 1, 300.0)];
        assert_eq!(
            store
                .record_query_sample((tenant, key), &third, 100.0, t2)
                .await
                .unwrap(),
            1
        );
        let (entries, total) = store
            .query_samples(tenant, key, (100.0, None), (0, 10))
            .await
            .unwrap();
        assert_eq!(total, 3);
        let seen: Vec<(&str, i64, f64)> = entries
            .iter()
            .map(|e| (e.query_id.as_str(), e.calls, e.mean_ms))
            .collect();
        assert_eq!(
            seen,
            [("fast", 1, 300.0), ("fast", 1, 500.0), ("slow", 4, 200.0)]
        );
        assert_eq!(entries[1].window_start, clock::format(t0));
        assert_eq!(entries[1].window_end, clock::format(t1));
        // Filters and pages.
        let (entries, total) = store
            .query_samples(tenant, key, (250.0, Some(t0)), (0, 1))
            .await
            .unwrap();
        assert_eq!((total, entries.len()), (2, 1));
        let (_, total) = store
            .query_samples(Uuid::now_v7(), key, (0.0, None), (0, 10))
            .await
            .unwrap();
        assert_eq!(total, 0);
        // Entries past the retention go with the next sample.
        let later = t2 + crate::advisors::SAMPLE_RETENTION + time::Duration::minutes(1);
        store
            .record_query_sample((tenant, key), &[], 100.0, later)
            .await
            .unwrap();
        let (_, total) = store
            .query_samples(tenant, key, (0.0, None), (0, 10))
            .await
            .unwrap();
        assert_eq!(total, 0);
    }
}
