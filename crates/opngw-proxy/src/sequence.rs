//! Bounded per-client request trail tracker for multi-step abuse sequence detection (M11).
//!
//! Keeps at most 32 completed request tuples `(at_secs, method, path, status)` per `(tenant,
//! client)` strictly in memory. Never stores request bodies, query values, or headers.

use std::collections::{HashMap, VecDeque};
use std::sync::{Mutex, PoisonError};

use opngw_waf::sequence::{Rule, TrailEvent, matches_sequence};

/// Maximum completed events remembered per `(tenant, client)` pair.
const MAX_TRAIL_PER_CLIENT: usize = 32;
/// Maximum `(tenant, client)` trails kept in memory on one gateway.
const MAX_CLIENTS: usize = 10_000;
/// Maximum age of an idle trail before eviction (1 hour, matching max `window_seconds`).
const MAX_AGE_SECS: u64 = 3_600;

/// In-memory per-client request sequence tracker.
#[derive(Debug, Default)]
pub struct SequenceTracker {
    trails: Mutex<HashMap<(String, String), VecDeque<TrailEvent>>>,
}

impl SequenceTracker {
    /// Checks whether an incoming request `(now_secs, method, path)` completes any rule in `rules`
    /// given the client's recent trail. Returns indices of matching rules in order.
    #[must_use]
    pub fn check(
        &self,
        tenant: &str,
        client: &str,
        now_secs: u64,
        method: &str,
        path: &str,
        rules: &[Rule],
    ) -> Vec<usize> {
        if rules.is_empty() {
            return Vec::new();
        }
        let map = self.trails.lock().unwrap_or_else(PoisonError::into_inner);
        let key = (tenant.to_owned(), client.to_owned());
        let Some(trail) = map.get(&key) else {
            return Vec::new();
        };
        let slice: Vec<TrailEvent> = trail.iter().cloned().collect();
        rules
            .iter()
            .enumerate()
            .filter_map(|(idx, rule)| {
                matches_sequence(rule, &slice, now_secs, method, path).then_some(idx)
            })
            .collect()
    }

    /// Records a completed request in `(tenant, client)`'s sliding trail.
    pub fn record(
        &self,
        tenant: &str,
        client: &str,
        at_secs: u64,
        method: &str,
        path: &str,
        status: u16,
    ) {
        let mut map = self.trails.lock().unwrap_or_else(PoisonError::into_inner);
        if map.len() >= MAX_CLIENTS {
            let cutoff = at_secs.saturating_sub(MAX_AGE_SECS);
            map.retain(|_, q| q.back().is_some_and(|e| e.at_secs >= cutoff));
            if map.len() >= MAX_CLIENTS {
                return;
            }
        }
        let ring = map
            .entry((tenant.to_owned(), client.to_owned()))
            .or_default();
        let cutoff = at_secs.saturating_sub(MAX_AGE_SECS);
        while ring.front().is_some_and(|e| e.at_secs < cutoff) {
            ring.pop_front();
        }
        if ring.len() >= MAX_TRAIL_PER_CLIENT {
            ring.pop_front();
        }
        ring.push_back(TrailEvent {
            at_secs,
            method: method.to_owned(),
            path: path.to_owned(),
            status,
        });
    }
}

#[cfg(test)]
mod tests {
    use opngw_waf::sequence::Step;

    use super::*;

    #[test]
    fn tracks_client_trail_and_triggers_matching_sequence() {
        let tracker = SequenceTracker::default();
        let rules = vec![Rule {
            id: "probe-then-delete".into(),
            steps: vec![
                Step {
                    method: "GET".into(),
                    path_prefix: "/admin".into(),
                    status: Some(403),
                },
                Step {
                    method: "DELETE".into(),
                    path_prefix: "/users".into(),
                    status: None,
                },
            ],
            window_seconds: 30,
        }];
        assert_eq!(
            tracker.check("t1", "198.51.100.0", 100, "DELETE", "/users/1", &rules),
            Vec::<usize>::new()
        );
        tracker.record("t1", "198.51.100.0", 100, "GET", "/admin/keys", 403);
        assert_eq!(
            tracker.check("t1", "198.51.100.0", 120, "DELETE", "/users/1", &rules),
            vec![0]
        );
        // Different client is unaffected.
        assert_eq!(
            tracker.check("t1", "203.0.113.0", 120, "DELETE", "/users/1", &rules),
            Vec::<usize>::new()
        );
    }
}
