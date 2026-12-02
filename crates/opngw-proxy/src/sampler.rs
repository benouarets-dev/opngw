//! Bounded in-memory traffic sampler for rule simulation before activation (M11, PLAN §5.8).
//!
//! Samples live strictly in RAM (never written to disk), strip all authentication/cookie/identity
//! headers, omit request bodies, and keep only pseudonymized client network addresses (/24 or /48).

use std::collections::{HashMap, VecDeque};
use std::sync::{Mutex, PoisonError};

use opngw_core::regional::{QueryFilter, TrafficSample};

/// Maximum number of recent sanitized samples retained per tenant in memory.
pub const MAX_SAMPLES_PER_TENANT: usize = 200;
/// Maximum number of tenants tracked in memory on one gateway.
const MAX_TENANTS: usize = 512;

/// Ring buffer of recent sanitized traffic samples per tenant.
#[derive(Debug, Default)]
pub struct TrafficSampler {
    tenants: Mutex<HashMap<String, VecDeque<TrafficSample>>>,
}

impl TrafficSampler {
    /// Records one sanitized sample for `tenant`, evicting the oldest when the ring is full.
    pub fn push(&self, tenant: &str, sample: TrafficSample) {
        let mut map = self.tenants.lock().unwrap_or_else(PoisonError::into_inner);
        if !map.contains_key(tenant) && map.len() >= MAX_TENANTS {
            return;
        }
        let ring = map.entry(tenant.to_owned()).or_default();
        if ring.len() >= MAX_SAMPLES_PER_TENANT {
            ring.pop_front();
        }
        ring.push_back(sample);
    }

    /// Returns newest-first samples for `tenant` matching `filter.route` (prefix) and
    /// `filter.before_ms`, up to `filter.limit`.
    #[must_use]
    pub fn query(&self, tenant: &str, filter: &QueryFilter) -> Vec<TrafficSample> {
        let limit = filter.limit.clamp(1, MAX_SAMPLES_PER_TENANT);
        let map = self.tenants.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(ring) = map.get(tenant) else {
            return Vec::new();
        };
        ring.iter()
            .rev()
            .filter(|s| filter.before_ms.is_none_or(|before| s.at_ms < before))
            .filter(|s| {
                filter
                    .route
                    .as_deref()
                    .is_none_or(|prefix| s.route.starts_with(prefix))
            })
            .take(limit)
            .cloned()
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(id: usize, route: &str, at_ms: i64) -> TrafficSample {
        TrafficSample {
            at_ms,
            request_id: format!("req-{id}"),
            route: route.into(),
            version: String::new(),
            method: "GET".into(),
            host: "api.example.com".into(),
            path: "/orders".into(),
            query: String::new(),
            headers: vec![("user-agent".into(), "test".into())],
            client_ip: "198.51.100.0".into(),
            auth_method: String::new(),
            auth_client_id: String::new(),
            auth_key_id: String::new(),
            country: String::new(),
            asn: 0,
            as_org: String::new(),
            bot_score: 99,
            bot_verified: String::new(),
            ja4: String::new(),
        }
    }

    #[test]
    fn evicts_oldest_and_filters_by_route_newest_first() {
        let sampler = TrafficSampler::default();
        for i in 0..(MAX_SAMPLES_PER_TENANT + 5) {
            let route = if i % 2 == 0 {
                "api.example.com/orders"
            } else {
                "api.example.com/items"
            };
            sampler.push("t1", sample(i, route, i64::try_from(i).unwrap()));
        }
        let all = sampler.query(
            "t1",
            &QueryFilter {
                limit: MAX_SAMPLES_PER_TENANT,
                ..QueryFilter::default()
            },
        );
        assert_eq!(all.len(), MAX_SAMPLES_PER_TENANT);
        assert_eq!(
            all[0].request_id,
            format!("req-{}", MAX_SAMPLES_PER_TENANT + 4)
        );
        assert_eq!(all.last().unwrap().request_id, "req-5");

        let orders = sampler.query(
            "t1",
            &QueryFilter {
                route: Some("api.example.com/orders".into()),
                limit: 3,
                ..QueryFilter::default()
            },
        );
        assert_eq!(orders.len(), 3);
        assert!(orders.iter().all(|s| s.route == "api.example.com/orders"));
    }
}
