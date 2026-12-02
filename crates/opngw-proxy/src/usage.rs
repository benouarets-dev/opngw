//! Requests per API version, caller and day on their way to the control plane (usage statistics
//! per version, PLAN §5.3): the request path counts without waiting, the sync client takes the
//! counts with each usage report. Callers are credential ids, never client addresses.

use std::collections::HashMap;
use std::sync::{Mutex, PoisonError};

use opngw_core::ratelimit::QuotaPeriod;
use opngw_proto::sync::VersionUsage;

/// Counted (tenant, API, version, caller, day) entries at most between two reports; requests
/// beyond it are dropped and counted.
pub const CAPACITY: usize = 10_000;

/// (tenant, API, version, caller, day).
type Key = (String, String, String, String, String);

#[derive(Debug, Default)]
struct Inner {
    counts: HashMap<Key, (u64, i64)>,
    dropped: u64,
}

/// Request counters per API version.
#[derive(Debug, Default)]
pub struct VersionCounts {
    inner: Mutex<Inner>,
}

impl VersionCounts {
    /// Counts one request to `version` of `api` by `caller` at `now` (Unix seconds).
    pub fn record(&self, tenant: &str, api: &str, version: &str, caller: &str, now: u64) {
        let day = QuotaPeriod::Day.current(now).0;
        let at = i64::try_from(now).unwrap_or(i64::MAX);
        let key = (
            tenant.to_owned(),
            api.to_owned(),
            version.to_owned(),
            caller.to_owned(),
            day,
        );
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let full = inner.counts.len() >= CAPACITY;
        match inner.counts.get_mut(&key) {
            Some((count, last)) => {
                *count += 1;
                *last = (*last).max(at);
            }
            None if full => inner.dropped += 1,
            None => {
                inner.counts.insert(key, (1, at));
            }
        }
    }

    /// Takes everything counted so far and the number of dropped requests.
    pub fn take(&self) -> (Vec<VersionUsage>, u64) {
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let dropped = std::mem::take(&mut inner.dropped);
        let usage = inner
            .counts
            .drain()
            .map(
                |((tenant, api, version, caller, day), (count, last_at))| VersionUsage {
                    tenant,
                    api,
                    version,
                    caller,
                    day,
                    count,
                    last_at,
                },
            )
            .collect();
        (usage, dropped)
    }

    /// Puts counts back that could not be reported (merged with those counted meanwhile).
    pub fn restore(&self, usage: Vec<VersionUsage>) {
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        for u in usage {
            let full = inner.counts.len() >= CAPACITY;
            let key = (u.tenant, u.api, u.version, u.caller, u.day);
            match inner.counts.get_mut(&key) {
                Some((count, last)) => {
                    *count += u.count;
                    *last = (*last).max(u.last_at);
                }
                None if full => inner.dropped += u.count,
                None => {
                    inner.counts.insert(key, (u.count, u.last_at));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_per_caller_and_day_and_survive_a_failed_report() {
        let counts = VersionCounts::default();
        // 2026-11-24 23:59:59 and the next day.
        counts.record("t", "api", "1", "key:a", 1_795_564_799);
        counts.record("t", "api", "1", "key:a", 1_795_564_799);
        counts.record("t", "api", "1", "", 1_795_564_800);
        let (mut usage, dropped) = counts.take();
        usage.sort_by(|a, b| a.day.cmp(&b.day));
        assert_eq!(dropped, 0);
        assert_eq!(usage.len(), 2);
        assert_eq!(
            (
                usage[0].day.as_str(),
                usage[0].caller.as_str(),
                usage[0].count
            ),
            ("2026-11-24", "key:a", 2)
        );
        assert_eq!((usage[1].day.as_str(), usage[1].count), ("2026-11-25", 1));
        assert!(counts.take().0.is_empty(), "taken counts are gone");

        counts.record("t", "api", "1", "key:a", 1_795_564_799);
        counts.restore(usage);
        let (again, _) = counts.take();
        let a = again.iter().find(|u| u.caller == "key:a").unwrap();
        assert_eq!(a.count, 3, "restored and new counts add up");
    }

    #[test]
    fn bounded() {
        let counts = VersionCounts::default();
        for i in 0..CAPACITY + 3 {
            counts.record("t", "api", "1", &format!("key:{i}"), 0);
        }
        counts.record("t", "api", "1", "key:0", 0);
        let (usage, dropped) = counts.take();
        assert_eq!((usage.len(), dropped), (CAPACITY, 3));
    }
}
