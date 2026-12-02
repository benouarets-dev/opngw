//! Real-time metrics per tenant, route and node (PLAN §5.10, ADR-0041), built from the traffic
//! records the gateways report every two seconds: per-second counters and latency histograms of
//! the last five minutes, kept in memory only.

use std::collections::{HashMap, VecDeque};
use std::sync::{Mutex, PoisonError};

use serde::Serialize;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::gateway::TrafficEntry;

/// Seconds kept per tenant.
const KEEP: i64 = 300;
/// Upper bounds of the latency buckets in milliseconds (the last one catches the rest).
const BUCKETS_MS: [f64; 14] = [
    0.5,
    1.0,
    2.0,
    5.0,
    10.0,
    20.0,
    50.0,
    100.0,
    200.0,
    500.0,
    1000.0,
    2000.0,
    5000.0,
    f64::MAX,
];
/// Routes listed at most.
const TOP_ROUTES: usize = 10;

/// Requests, errors and latency of a group of requests.
#[derive(Debug, Clone, Default)]
struct Counts {
    requests: u64,
    client_errors: u64,
    server_errors: u64,
    latency: [u64; 14],
}

impl Counts {
    fn add(&mut self, status: u16, duration_us: u64) {
        self.requests += 1;
        match status {
            400..=499 => self.client_errors += 1,
            500..=599 => self.server_errors += 1,
            _ => {}
        }
        // Precision is irrelevant here: microseconds as milliseconds for bucket bounds.
        #[allow(clippy::cast_precision_loss)]
        let ms = duration_us as f64 / 1000.0;
        let bucket = BUCKETS_MS.iter().position(|b| ms <= *b).unwrap_or(13);
        self.latency[bucket] += 1;
    }

    fn merge(&mut self, other: &Self) {
        self.requests += other.requests;
        self.client_errors += other.client_errors;
        self.server_errors += other.server_errors;
        for (a, b) in self.latency.iter_mut().zip(other.latency) {
            *a += b;
        }
    }

    /// Upper bound of the bucket holding the `q` quantile, in milliseconds.
    fn quantile(&self, q: f64) -> Option<f64> {
        if self.requests == 0 {
            return None;
        }
        #[allow(
            clippy::cast_precision_loss,
            clippy::cast_possible_truncation,
            clippy::cast_sign_loss
        )]
        let rank = ((self.requests as f64) * q).ceil().max(1.0) as u64;
        let mut seen = 0;
        for (i, n) in self.latency.iter().enumerate() {
            seen += n;
            if seen >= rank {
                // The open last bucket reports its lower bound.
                return Some(if i == 13 {
                    BUCKETS_MS[12]
                } else {
                    BUCKETS_MS[i]
                });
            }
        }
        None
    }
}

/// One second of a tenant.
#[derive(Debug, Clone, Default)]
struct Second {
    at: i64,
    all: Counts,
    routes: HashMap<String, Counts>,
    nodes: HashMap<Uuid, Counts>,
}

/// Live metrics of all tenants.
#[derive(Debug, Default)]
pub struct Live {
    tenants: Mutex<HashMap<Uuid, VecDeque<Second>>>,
}

/// A live view of a tenant.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct LiveSnapshot {
    /// Newest second covered (Unix seconds).
    pub at: i64,
    /// Seconds covered.
    pub window: i64,
    /// Requests per second over the window.
    pub rps: f64,
    /// Share of 5xx answers (0–1).
    pub error_rate: f64,
    /// Share of 4xx answers (0–1).
    pub client_error_rate: f64,
    /// Median time to the response head in milliseconds (bucket bound).
    pub p50_ms: Option<f64>,
    /// 95th percentile in milliseconds (bucket bound).
    pub p95_ms: Option<f64>,
    /// Requests and 5xx answers per second, oldest first (one entry per second of the window).
    pub series: Vec<SeriesPoint>,
    /// Busiest routes.
    pub routes: Vec<GroupStats>,
    /// Gateways that served the tenant.
    pub nodes: Vec<GroupStats>,
}

/// One second of the series.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct SeriesPoint {
    /// Unix seconds.
    pub at: i64,
    /// Requests.
    pub requests: u64,
    /// 5xx answers.
    pub errors: u64,
}

/// Metrics of one route or node over the window.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct GroupStats {
    /// Route id or node id.
    pub key: String,
    /// Requests per second.
    pub rps: f64,
    /// Share of 5xx answers.
    pub error_rate: f64,
    /// 95th percentile in milliseconds.
    pub p95_ms: Option<f64>,
}

#[allow(clippy::cast_precision_loss)]
fn ratio(part: u64, whole: u64) -> f64 {
    if whole == 0 {
        0.0
    } else {
        part as f64 / whole as f64
    }
}

impl Live {
    /// Counts reported traffic records of `node`.
    pub fn record(&self, node: Uuid, entries: &[(Uuid, &TrafficEntry)]) {
        let mut tenants = self.tenants.lock().unwrap_or_else(PoisonError::into_inner);
        for (tenant, e) in entries {
            let at = e.at.unix_timestamp();
            let seconds = tenants.entry(*tenant).or_default();
            let newest = seconds.back().map_or(at, |s| s.at.max(at));
            if at <= newest - KEEP {
                continue;
            }
            let index = match seconds.iter().rposition(|s| s.at <= at) {
                Some(i) if seconds[i].at == at => i,
                found => {
                    let i = found.map_or(0, |i| i + 1);
                    seconds.insert(
                        i,
                        Second {
                            at,
                            ..Second::default()
                        },
                    );
                    i
                }
            };
            let second = &mut seconds[index];
            second.all.add(e.status, e.duration_us);
            second
                .routes
                .entry(e.route.clone())
                .or_default()
                .add(e.status, e.duration_us);
            second
                .nodes
                .entry(node)
                .or_default()
                .add(e.status, e.duration_us);
            while seconds.front().is_some_and(|s| s.at <= newest - KEEP) {
                seconds.pop_front();
            }
        }
    }

    /// The tenant's metrics over the last `window` seconds before `now` (Unix seconds).
    #[must_use]
    pub fn snapshot(&self, tenant: Uuid, now: i64, window: i64) -> LiveSnapshot {
        let window = window.clamp(10, KEEP);
        let tenants = self.tenants.lock().unwrap_or_else(PoisonError::into_inner);
        let start = now - window + 1;
        let seconds: Vec<&Second> = tenants.get(&tenant).map_or_else(Vec::new, |s| {
            s.iter().filter(|s| s.at >= start && s.at <= now).collect()
        });
        let mut all = Counts::default();
        let mut routes: HashMap<&str, Counts> = HashMap::new();
        let mut nodes: HashMap<Uuid, Counts> = HashMap::new();
        for second in &seconds {
            all.merge(&second.all);
            for (route, counts) in &second.routes {
                routes.entry(route).or_default().merge(counts);
            }
            for (node, counts) in &second.nodes {
                nodes.entry(*node).or_default().merge(counts);
            }
        }
        #[allow(clippy::cast_precision_loss)]
        let per_second = |n: u64| n as f64 / window as f64;
        let stats = |key: String, c: &Counts| GroupStats {
            key,
            rps: per_second(c.requests),
            error_rate: ratio(c.server_errors, c.requests),
            p95_ms: c.quantile(0.95),
        };
        let mut routes: Vec<GroupStats> = routes
            .iter()
            .map(|(route, c)| stats((*route).to_owned(), c))
            .collect();
        routes.sort_by(|a, b| b.rps.total_cmp(&a.rps).then(a.key.cmp(&b.key)));
        routes.truncate(TOP_ROUTES);
        let mut nodes: Vec<GroupStats> = nodes
            .iter()
            .map(|(node, c)| stats(node.to_string(), c))
            .collect();
        nodes.sort_by(|a, b| b.rps.total_cmp(&a.rps).then(a.key.cmp(&b.key)));
        let series = (start..=now)
            .map(|at| {
                let second = seconds.iter().find(|s| s.at == at);
                SeriesPoint {
                    at,
                    requests: second.map_or(0, |s| s.all.requests),
                    errors: second.map_or(0, |s| s.all.server_errors),
                }
            })
            .collect();
        LiveSnapshot {
            at: now,
            window,
            rps: per_second(all.requests),
            error_rate: ratio(all.server_errors, all.requests),
            client_error_rate: ratio(all.client_errors, all.requests),
            p50_ms: all.quantile(0.5),
            p95_ms: all.quantile(0.95),
            series,
            routes,
            nodes,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(at: i64, route: &str, status: u16, duration_us: u64) -> TrafficEntry {
        TrafficEntry {
            id: 0,
            at: time::OffsetDateTime::from_unix_timestamp(at).unwrap(),
            request_id: String::new(),
            route: route.into(),
            version: String::new(),
            method: "GET".into(),
            status,
            duration_us,
            auth: String::new(),
            credential: String::new(),
            client: String::new(),
            upstream: String::new(),
        }
    }

    #[test]
    fn rates_percentiles_and_groups() {
        let live = Live::default();
        let (tenant, node) = (Uuid::now_v7(), Uuid::now_v7());
        let mut entries = Vec::new();
        for i in 0..18 {
            entries.push(entry(1_000, "a", 200, 3_000 + i));
        }
        entries.push(entry(1_001, "b", 500, 40_000));
        entries.push(entry(1_009, "b", 404, 400));
        let refs: Vec<_> = entries.iter().map(|e| (tenant, e)).collect();
        live.record(node, &refs);
        let s = live.snapshot(tenant, 1_009, 10);
        assert_eq!(s.series.len(), 10);
        assert_eq!(s.series[0].requests, 18);
        assert_eq!((s.series[1].requests, s.series[1].errors), (1, 1));
        assert!((s.rps - 2.0).abs() < f64::EPSILON);
        assert!((s.error_rate - 0.05).abs() < 1e-9);
        assert!((s.client_error_rate - 0.05).abs() < 1e-9);
        assert_eq!(s.p50_ms, Some(5.0));
        assert_eq!(s.p95_ms, Some(5.0));
        assert_eq!(s.routes[0].key, "a");
        assert_eq!(s.nodes.len(), 1);
        // Out of the window: nothing.
        assert!(
            live.snapshot(tenant, 2_000, 10)
                .series
                .iter()
                .all(|p| p.requests == 0)
        );
        assert_eq!(live.snapshot(Uuid::now_v7(), 1_009, 10).rps, 0.0);
    }

    #[test]
    fn keeps_five_minutes() {
        let live = Live::default();
        let tenant = Uuid::now_v7();
        let old = entry(1_000, "a", 200, 1);
        let new = entry(1_000 + KEEP + 1, "a", 200, 1);
        live.record(Uuid::nil(), &[(tenant, &old), (tenant, &new)]);
        let tenants = live.tenants.lock().unwrap();
        assert_eq!(tenants[&tenant].len(), 1);
    }
}
