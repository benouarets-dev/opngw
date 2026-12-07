//! Requests per hosted application component and minute (ADR-0158): counts, status classes and
//! latency buckets the sync client reports with the usage (`UsageReport.apps`).
//!
//! The key is (tenant, pool, minute): pools of application components are named after the
//! application, environment and component, so the number of keys is bounded by the components
//! routed through this gateway times the minutes between two reports. No path, client or
//! credential is part of it.

use std::collections::HashMap;
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use opngw_core::app_metrics::{LATENCY_BUCKETS, MINUTE, latency_bucket, status_class};
use opngw_proto::sync::AppRequests;

/// Counted (tenant, pool, minute) entries at most between two reports; requests beyond it are
/// dropped and counted.
pub const CAPACITY: usize = 10_000;

/// Prefix of the pools of hosted application components (opngw-control `hosting::pool_name`).
pub const POOL_PREFIX: &str = "app-";

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Counts {
    requests: u64,
    status: [u64; 4],
    duration_us: u64,
    latency: [u64; LATENCY_BUCKETS],
}

impl Counts {
    fn merge(&mut self, other: &Self) {
        self.requests = self.requests.saturating_add(other.requests);
        for (a, b) in self.status.iter_mut().zip(other.status) {
            *a = a.saturating_add(b);
        }
        self.duration_us = self.duration_us.saturating_add(other.duration_us);
        for (a, b) in self.latency.iter_mut().zip(other.latency) {
            *a = a.saturating_add(b);
        }
    }
}

type Key = (String, String, i64);

#[derive(Debug, Default)]
struct Inner {
    counts: HashMap<Key, Counts>,
    dropped: u64,
}

/// Request counters per application component and minute.
#[derive(Debug, Default)]
pub struct AppCounts {
    inner: Mutex<Inner>,
}

impl AppCounts {
    /// Counts one request of `tenant` to `pool` answered with `status` after `elapsed`, at `now`
    /// (Unix seconds). Pools that do not belong to an application are not counted.
    pub fn record(&self, tenant: &str, pool: &str, status: u16, elapsed: Duration, now: u64) {
        if !pool.starts_with(POOL_PREFIX) {
            return;
        }
        let now = i64::try_from(now).unwrap_or(i64::MAX);
        let minute = now - now.rem_euclid(MINUTE);
        let duration_us = u64::try_from(elapsed.as_micros()).unwrap_or(u64::MAX);
        let mut one = Counts {
            requests: 1,
            duration_us,
            ..Counts::default()
        };
        if let Some(class) = status_class(status) {
            one.status[class] = 1;
        }
        one.latency[latency_bucket(duration_us)] = 1;
        self.add((tenant.to_owned(), pool.to_owned(), minute), &one);
    }

    fn add(&self, key: Key, counts: &Counts) {
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let full = inner.counts.len() >= CAPACITY;
        match inner.counts.get_mut(&key) {
            Some(entry) => entry.merge(counts),
            None if full => inner.dropped = inner.dropped.saturating_add(counts.requests),
            None => {
                inner.counts.insert(key, counts.clone());
            }
        }
    }

    /// Takes everything counted so far and the number of requests not counted (buffer full).
    pub fn take(&self) -> (Vec<AppRequests>, u64) {
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let dropped = std::mem::take(&mut inner.dropped);
        let apps = inner
            .counts
            .drain()
            .map(|((tenant, pool, minute), c)| AppRequests {
                tenant,
                pool,
                minute,
                requests: c.requests,
                status_2xx: c.status[0],
                status_3xx: c.status[1],
                status_4xx: c.status[2],
                status_5xx: c.status[3],
                duration_us: c.duration_us,
                latency: c.latency.to_vec(),
            })
            .collect();
        (apps, dropped)
    }

    /// Puts counts back that could not be reported (merged with those counted meanwhile).
    pub fn restore(&self, apps: Vec<AppRequests>) {
        for a in apps {
            let mut latency = [0; LATENCY_BUCKETS];
            for (slot, count) in latency.iter_mut().zip(&a.latency) {
                *slot = *count;
            }
            let counts = Counts {
                requests: a.requests,
                status: [a.status_2xx, a.status_3xx, a.status_4xx, a.status_5xx],
                duration_us: a.duration_us,
                latency,
            };
            self.add((a.tenant, a.pool, a.minute), &counts);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requests_are_counted_per_component_and_minute() {
        let counts = AppCounts::default();
        let ms = Duration::from_millis;
        counts.record("t", "app-1-production-api", 200, ms(3), 120);
        counts.record("t", "app-1-production-api", 404, ms(30), 179);
        counts.record("t", "app-1-production-api", 502, ms(3), 180);
        counts.record("t", "app-1-production-web", 101, ms(0), 130);
        // Pools outside applications are not counted.
        counts.record("t", "0190a1b2-pool", 200, ms(1), 120);
        let (mut apps, dropped) = counts.take();
        assert_eq!(dropped, 0);
        apps.sort_by(|a, b| (&a.pool, a.minute).cmp(&(&b.pool, b.minute)));
        assert_eq!(apps.len(), 3);
        let first = &apps[0];
        assert_eq!((first.minute, first.requests), (120, 2));
        assert_eq!(
            (first.status_2xx, first.status_4xx, first.status_5xx),
            (1, 1, 0)
        );
        assert_eq!(first.duration_us, 33_000);
        assert_eq!(first.latency[2], 1);
        assert_eq!(first.latency[5], 1);
        assert_eq!((apps[1].minute, apps[1].status_5xx), (180, 1));
        // 1xx is a request without a status class.
        assert_eq!(apps[2].requests, 1);
        assert_eq!(apps[2].status_2xx + apps[2].status_5xx, 0);
        assert_eq!(counts.take().0.len(), 0);

        // Unreported counts come back and merge with new ones.
        counts.restore(apps);
        counts.record("t", "app-1-production-api", 200, ms(3), 150);
        let (again, _) = counts.take();
        let api = again
            .iter()
            .find(|a| a.pool == "app-1-production-api" && a.minute == 120)
            .unwrap();
        assert_eq!((api.requests, api.status_2xx), (3, 2));
    }

    #[test]
    fn a_full_buffer_drops_and_counts() {
        let counts = AppCounts::default();
        for i in 0..CAPACITY {
            counts.record("t", &format!("app-{i}"), 200, Duration::ZERO, 0);
        }
        counts.record("t", "app-new", 200, Duration::ZERO, 0);
        counts.record("t", "app-0", 200, Duration::ZERO, 0);
        let (apps, dropped) = counts.take();
        assert_eq!((apps.len(), dropped), (CAPACITY, 1));
    }
}
