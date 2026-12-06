//! Request metrics of hosted applications (ADR-0158, migration 0185): what the gateways count per
//! component pool, added up per minute (kept [`MINUTE_DAYS`] days) and per hour (kept
//! [`HOUR_DAYS`] days).

use async_trait::async_trait;
use opngw_core::app_metrics::{HOUR, LATENCY_BUCKETS, MINUTE};
use sqlx::FromRow;
use uuid::Uuid;

use super::{SqliteStore, StoreResult};

/// Days the per-minute series is kept.
pub const MINUTE_DAYS: i64 = 2;
/// Days the per-hour series is kept.
pub const HOUR_DAYS: i64 = 30;

/// Requests of one component pool in one minute, as a gateway reports them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AppRequestCount {
    pub tenant: String,
    pub pool: String,
    /// Start of the minute (Unix seconds, a multiple of 60).
    pub minute: i64,
    pub requests: u64,
    /// 2xx, 3xx, 4xx, 5xx.
    pub status: [u64; 4],
    pub duration_us: u64,
    /// Requests per latency bucket; all zero when the gateway sent other buckets.
    pub latency: [u64; LATENCY_BUCKETS],
}

/// Requests of one component pool in one bucket of a series.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AppRequestBucket {
    /// Start of the bucket (Unix seconds).
    pub bucket: i64,
    pub requests: u64,
    pub status: [u64; 4],
    pub duration_us: u64,
    pub latency: [u64; LATENCY_BUCKETS],
}

#[derive(FromRow)]
struct Row {
    bucket: i64,
    requests: i64,
    status_2xx: i64,
    status_3xx: i64,
    status_4xx: i64,
    status_5xx: i64,
    duration_us: i64,
    latency_0: i64,
    latency_1: i64,
    latency_2: i64,
    latency_3: i64,
    latency_4: i64,
    latency_5: i64,
    latency_6: i64,
    latency_7: i64,
    latency_8: i64,
    latency_9: i64,
    latency_10: i64,
    latency_11: i64,
    latency_12: i64,
    latency_13: i64,
}

impl From<Row> for AppRequestBucket {
    fn from(r: Row) -> Self {
        let n = |v: i64| u64::try_from(v).unwrap_or(0);
        Self {
            bucket: r.bucket,
            requests: n(r.requests),
            status: [
                n(r.status_2xx),
                n(r.status_3xx),
                n(r.status_4xx),
                n(r.status_5xx),
            ],
            duration_us: n(r.duration_us),
            latency: [
                r.latency_0,
                r.latency_1,
                r.latency_2,
                r.latency_3,
                r.latency_4,
                r.latency_5,
                r.latency_6,
                r.latency_7,
                r.latency_8,
                r.latency_9,
                r.latency_10,
                r.latency_11,
                r.latency_12,
                r.latency_13,
            ]
            .map(n),
        }
    }
}

const UPSERT: &str = "INSERT INTO application_requests (tenant_id, pool, resolution, bucket, \
     requests, status_2xx, status_3xx, status_4xx, status_5xx, duration_us, latency_0, latency_1, \
     latency_2, latency_3, latency_4, latency_5, latency_6, latency_7, latency_8, latency_9, \
     latency_10, latency_11, latency_12, latency_13) \
     SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ? \
     WHERE EXISTS (SELECT 1 FROM tenants WHERE id = ?) \
     ON CONFLICT (tenant_id, pool, resolution, bucket) DO UPDATE SET \
     requests = application_requests.requests + excluded.requests, \
     status_2xx = application_requests.status_2xx + excluded.status_2xx, \
     status_3xx = application_requests.status_3xx + excluded.status_3xx, \
     status_4xx = application_requests.status_4xx + excluded.status_4xx, \
     status_5xx = application_requests.status_5xx + excluded.status_5xx, \
     duration_us = application_requests.duration_us + excluded.duration_us, \
     latency_0 = application_requests.latency_0 + excluded.latency_0, \
     latency_1 = application_requests.latency_1 + excluded.latency_1, \
     latency_2 = application_requests.latency_2 + excluded.latency_2, \
     latency_3 = application_requests.latency_3 + excluded.latency_3, \
     latency_4 = application_requests.latency_4 + excluded.latency_4, \
     latency_5 = application_requests.latency_5 + excluded.latency_5, \
     latency_6 = application_requests.latency_6 + excluded.latency_6, \
     latency_7 = application_requests.latency_7 + excluded.latency_7, \
     latency_8 = application_requests.latency_8 + excluded.latency_8, \
     latency_9 = application_requests.latency_9 + excluded.latency_9, \
     latency_10 = application_requests.latency_10 + excluded.latency_10, \
     latency_11 = application_requests.latency_11 + excluded.latency_11, \
     latency_12 = application_requests.latency_12 + excluded.latency_12, \
     latency_13 = application_requests.latency_13 + excluded.latency_13";

fn int(n: u64) -> i64 {
    i64::try_from(n).unwrap_or(i64::MAX)
}

#[async_trait]
pub trait AppRequestStore: Send + Sync + std::fmt::Debug {
    /// Adds the counts of a gateway to the per-minute and per-hour series (unknown tenants are
    /// skipped).
    async fn add_app_requests(&self, entries: &[AppRequestCount]) -> StoreResult<()>;
    /// The buckets of `pool` in the series of `resolution` seconds ([`MINUTE`] or [`HOUR`]) that
    /// start in `from..to` (Unix seconds), oldest first.
    async fn app_requests(
        &self,
        tenant: Uuid,
        pool: &str,
        resolution: i64,
        (from, to): (i64, i64),
    ) -> StoreResult<Vec<AppRequestBucket>>;
    /// Removes per-minute buckets older than [`MINUTE_DAYS`] and per-hour buckets older than
    /// [`HOUR_DAYS`] before `now` (Unix seconds); returns how many were removed.
    async fn prune_app_requests(&self, now: i64) -> StoreResult<u64>;
}

#[async_trait]
impl AppRequestStore for SqliteStore {
    async fn add_app_requests(&self, entries: &[AppRequestCount]) -> StoreResult<()> {
        if entries.is_empty() {
            return Ok(());
        }
        let mut tx = self.pool.begin_write().await?;
        for e in entries {
            let hour = e.minute - e.minute.rem_euclid(HOUR);
            for (resolution, bucket) in [(MINUTE, e.minute), (HOUR, hour)] {
                let mut query = sqlx::query(UPSERT)
                    .bind(&e.tenant)
                    .bind(&e.pool)
                    .bind(resolution)
                    .bind(bucket)
                    .bind(int(e.requests));
                for s in e.status {
                    query = query.bind(int(s));
                }
                query = query.bind(int(e.duration_us));
                for l in e.latency {
                    query = query.bind(int(l));
                }
                query.bind(&e.tenant).execute(&mut *tx).await?;
            }
        }
        tx.commit().await?;
        Ok(())
    }

    async fn app_requests(
        &self,
        tenant: Uuid,
        pool: &str,
        resolution: i64,
        (from, to): (i64, i64),
    ) -> StoreResult<Vec<AppRequestBucket>> {
        let rows: Vec<Row> = sqlx::query_as(
            "SELECT bucket, requests, status_2xx, status_3xx, status_4xx, status_5xx, duration_us, \
             latency_0, latency_1, latency_2, latency_3, latency_4, latency_5, latency_6, \
             latency_7, latency_8, latency_9, latency_10, latency_11, latency_12, latency_13 \
             FROM application_requests WHERE tenant_id = ? AND pool = ? AND resolution = ? \
             AND bucket >= ? AND bucket < ? ORDER BY bucket",
        )
        .bind(tenant.to_string())
        .bind(pool)
        .bind(resolution)
        .bind(from)
        .bind(to)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows.into_iter().map(AppRequestBucket::from).collect())
    }

    async fn prune_app_requests(&self, now: i64) -> StoreResult<u64> {
        let day = 86_400;
        let mut tx = self.pool.begin_write().await?;
        let mut removed = 0;
        for (resolution, days) in [(MINUTE, MINUTE_DAYS), (HOUR, HOUR_DAYS)] {
            removed +=
                sqlx::query("DELETE FROM application_requests WHERE resolution = ? AND bucket < ?")
                    .bind(resolution)
                    .bind(now - days * day)
                    .execute(&mut *tx)
                    .await?
                    .rows_affected();
        }
        tx.commit().await?;
        Ok(removed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn counts_add_up_per_minute_and_hour_and_expire() {
        let store = SqliteStore::open_for_tests().await.unwrap();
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
        let hour = 1_796_000_400; // a multiple of 3600
        let mut latency = [0; LATENCY_BUCKETS];
        latency[3] = 2;
        let entry = |minute: i64, requests: u64| AppRequestCount {
            tenant: tenant.to_string(),
            pool: "app-1-production-api".into(),
            minute,
            requests,
            status: [requests, 0, 0, 0],
            duration_us: requests * 8_000,
            latency,
        };
        // Two gateways report the same minute; a third report is for the next minute. An unknown
        // tenant is skipped.
        let unknown = AppRequestCount {
            tenant: Uuid::now_v7().to_string(),
            ..entry(hour, 1)
        };
        store
            .add_app_requests(&[entry(hour, 2), entry(hour + 60, 2), unknown])
            .await
            .unwrap();
        store.add_app_requests(&[entry(hour, 2)]).await.unwrap();

        let minutes = store
            .app_requests(tenant, "app-1-production-api", MINUTE, (hour, hour + HOUR))
            .await
            .unwrap();
        assert_eq!(minutes.len(), 2);
        assert_eq!(
            (minutes[0].bucket, minutes[0].requests),
            (hour, 4),
            "{minutes:?}"
        );
        assert_eq!(minutes[0].status[0], 4);
        assert_eq!(minutes[0].duration_us, 32_000);
        assert_eq!(minutes[0].latency[3], 4);
        assert_eq!(minutes[1].requests, 2);
        let hours = store
            .app_requests(tenant, "app-1-production-api", HOUR, (hour, hour + HOUR))
            .await
            .unwrap();
        assert_eq!(hours.len(), 1);
        assert_eq!((hours[0].bucket, hours[0].requests), (hour, 6));
        assert_eq!(hours[0].latency[3], 6);
        // Other pools and ranges are not part of it.
        assert_eq!(
            store
                .app_requests(tenant, "app-1-production-web", MINUTE, (hour, hour + HOUR))
                .await
                .unwrap(),
            []
        );

        // Three days later the minutes are gone, the hour stays until 30 days have passed.
        let removed = store.prune_app_requests(hour + 3 * 86_400).await.unwrap();
        assert_eq!(removed, 2);
        assert_eq!(
            store
                .app_requests(tenant, "app-1-production-api", HOUR, (hour, hour + HOUR))
                .await
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            store.prune_app_requests(hour + 31 * 86_400).await.unwrap(),
            1
        );
    }
}
