//! Quotas per day or month (PLAN §5.6), counted across gateways by the control plane: each gateway
//! decides with the last known total plus what it counted itself since, reports its counts every
//! few seconds and learns the new totals from the answer. The limit is therefore soft by the
//! traffic of a few seconds on the other gateways.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};

use opngw_core::ratelimit::Quota;
use opngw_proto::sync::UsageEntry;

/// Tracked (quota, key, period) entries at most; older periods are dropped first.
const MAX_ENTRIES: usize = 200_000;
/// Keys used within this time are reported even without new requests, so the gateway learns what
/// the other gateways counted.
const ACTIVE_SECS: u64 = 600;

#[derive(Debug, Clone, Default)]
struct Entry {
    tenant: String,
    /// Total of all gateways at the last answer.
    global: u64,
    /// Counted here and not reported yet.
    local: u64,
    /// Reported, answer pending.
    in_flight: u64,
    /// Last check (unix seconds).
    seen: u64,
}

type Key = (Arc<str>, String, String);

/// Quota counters of this gateway.
#[derive(Debug, Default)]
pub struct Quotas {
    entries: Mutex<HashMap<Key, Entry>>,
}

/// Outcome of a quota check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuotaDecision {
    /// Whether the request may pass (it was counted).
    pub allowed: bool,
    /// Requests left in the period.
    pub remaining: u64,
    /// Seconds until the period ends.
    pub reset: u64,
}

impl Quotas {
    /// Counts one request for `key` if the quota allows it.
    pub fn check(
        &self,
        id: &Arc<str>,
        quota: &Quota,
        tenant: &str,
        key: &str,
        now: u64,
    ) -> QuotaDecision {
        let (period, reset) = quota.period.current(now);
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        if entries.len() >= MAX_ENTRIES {
            // Drop entries of past periods (their label sorts before the current one).
            entries.retain(|(_, _, p), e| *p >= period || e.local + e.in_flight > 0);
        }
        let entry = entries
            .entry((Arc::clone(id), key.to_owned(), period))
            .or_insert_with(|| Entry {
                tenant: tenant.to_owned(),
                ..Entry::default()
            });
        entry.seen = now;
        let used = entry.global + entry.local + entry.in_flight;
        if used >= quota.requests {
            return QuotaDecision {
                allowed: false,
                remaining: 0,
                reset,
            };
        }
        entry.local += 1;
        QuotaDecision {
            allowed: true,
            remaining: quota.requests - used - 1,
            reset,
        }
    }

    /// Takes the counts to report (they stay counted as in flight until [`Quotas::settle`]). Keys
    /// used recently are included with a count of 0 to learn the current total.
    pub fn report(&self, now: u64) -> Vec<UsageEntry> {
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        entries
            .iter_mut()
            .filter(|(_, e)| e.local > 0 || now.saturating_sub(e.seen) < ACTIVE_SECS)
            .map(|((quota, key, period), e)| {
                e.in_flight += e.local;
                let count = std::mem::take(&mut e.local);
                UsageEntry {
                    quota: quota.to_string(),
                    tenant: e.tenant.clone(),
                    key: key.clone(),
                    period: period.clone(),
                    count,
                }
            })
            .collect()
    }

    /// Applies the totals of a successful report.
    pub fn settle(&self, totals: &[UsageEntry]) {
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        for t in totals {
            let key = (Arc::from(t.quota.as_str()), t.key.clone(), t.period.clone());
            if let Some(e) = entries.get_mut(&key) {
                e.global = t.count;
                e.in_flight = 0;
            }
        }
    }

    /// A report failed: its counts go back to "not reported".
    pub fn unsettle(&self, reported: &[UsageEntry]) {
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        for r in reported {
            let key = (Arc::from(r.quota.as_str()), r.key.clone(), r.period.clone());
            if let Some(e) = entries.get_mut(&key) {
                e.in_flight = e.in_flight.saturating_sub(r.count);
                e.local += r.count;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use opngw_core::ratelimit::{QuotaPeriod, RateKey};

    use super::*;

    #[test]
    fn counts_locally_and_learns_global_totals() {
        let quotas = Quotas::default();
        let id: Arc<str> = Arc::from("*/api#q0");
        let quota = Quota {
            key: RateKey::Credential,
            requests: 5,
            period: QuotaPeriod::Day,
        };
        let now = 1_795_383_000;
        for _ in 0..3 {
            assert!(quotas.check(&id, &quota, "t1", "key-a", now).allowed);
        }
        let report = quotas.report(now);
        assert_eq!(
            (report.len(), report[0].count, report[0].period.as_str()),
            (1, 3, "2026-11-22")
        );
        // In flight still counts: two more pass, the sixth is refused.
        assert!(quotas.check(&id, &quota, "t1", "key-a", now).allowed);
        // Other gateways used 4 meanwhile: total 7 ≥ 5.
        let mut total = report[0].clone();
        total.count = 7;
        quotas.settle(&[total]);
        let refused = quotas.check(&id, &quota, "t1", "key-a", now);
        assert_eq!((refused.allowed, refused.reset), (false, 9_000));
        // Other keys and the next day are independent.
        assert!(quotas.check(&id, &quota, "t1", "key-b", now).allowed);
        assert!(
            quotas
                .check(&id, &quota, "t1", "key-a", now + 86_400)
                .allowed
        );
        // A failed report keeps the counts.
        let report = quotas.report(now);
        let counted: u64 = report.iter().map(|e| e.count).sum();
        quotas.unsettle(&report);
        assert_eq!(
            quotas.report(now).iter().map(|e| e.count).sum::<u64>(),
            counted
        );
    }
}
