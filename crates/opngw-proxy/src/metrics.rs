//! Prometheus metrics (`/metrics` on the admin endpoint).

use std::sync::atomic::AtomicU64;
use std::time::Duration;

use prometheus_client::encoding::EncodeLabelSet;
use prometheus_client::metrics::counter::Counter;
use prometheus_client::metrics::family::Family;
use prometheus_client::metrics::gauge::Gauge;
use prometheus_client::metrics::histogram::{Histogram, exponential_buckets};
use prometheus_client::registry::Registry;

#[derive(Debug, Clone, Hash, PartialEq, Eq, EncodeLabelSet)]
struct RequestLabels {
    route: String,
    status: String,
}

#[derive(Debug, Clone, Hash, PartialEq, Eq, EncodeLabelSet)]
struct AuthLabels {
    route: String,
    reason: String,
}

#[derive(Debug, Clone, Hash, PartialEq, Eq, EncodeLabelSet)]
struct RateLimitLabels {
    route: String,
    key: String,
}

#[derive(Debug, Clone, Hash, PartialEq, Eq, EncodeLabelSet)]
struct FirewallLabels {
    rule: String,
    action: String,
}

#[derive(Debug, Clone, Hash, PartialEq, Eq, EncodeLabelSet)]
struct DdosLabels {
    tier: String,
    action: String,
}

#[derive(Debug, Clone, Hash, PartialEq, Eq, EncodeLabelSet)]
struct CacheLabels {
    tier: String,
    status: String,
}

#[derive(Debug, Clone, Hash, PartialEq, Eq, EncodeLabelSet)]
struct SteerLabels {
    region: String,
    reason: String,
}

#[derive(Debug, Clone, Hash, PartialEq, Eq, EncodeLabelSet)]
struct RouteLabels {
    route: String,
}

#[derive(Debug, Clone, Hash, PartialEq, Eq, EncodeLabelSet)]
struct ColdStartLabels {
    pool: String,
    outcome: String,
}

#[derive(Debug, Clone, Hash, PartialEq, Eq, EncodeLabelSet)]
struct PoolLabels {
    pool: String,
}

#[derive(Debug, Clone, Hash, PartialEq, Eq, EncodeLabelSet)]
struct TargetLabels {
    pool: String,
    target: String,
}

type HistogramFamily = Family<RouteLabels, Histogram, fn() -> Histogram>;
type PoolHistogramFamily = Family<PoolLabels, Histogram, fn() -> Histogram>;

/// All gateway metrics.
#[derive(Debug)]
pub struct Metrics {
    registry: Registry,
    requests: Family<RequestLabels, Counter>,
    duration: HistogramFamily,
    target_healthy: Family<TargetLabels, Gauge<f64, AtomicU64>>,
    circuit_open: Family<TargetLabels, Gauge<f64, AtomicU64>>,
    retries: Family<RouteLabels, Counter>,
    websockets: Family<RouteLabels, Gauge>,
    connections: Gauge,
    config_version: Gauge,
    auth_failures: Family<AuthLabels, Counter>,
    rate_limited: Family<RateLimitLabels, Counter>,
    firewall_hits: Family<FirewallLabels, Counter>,
    ddos_mitigations: Family<DdosLabels, Counter>,
    waiting_room_active: Family<RouteLabels, Gauge>,
    waiting_room_queued: Family<RouteLabels, Gauge>,
    cache_requests: Family<CacheLabels, Counter>,
    cache_purges: Counter,
    edge_steered: Family<SteerLabels, Counter>,
    tls_failures: Counter,
    rejected_connections: Counter,
    rejected_connections_per_ip: Counter,
    cold_starts: Family<ColdStartLabels, Counter>,
    cold_start_wait: PoolHistogramFamily,
    isolate_host_refused: Family<PoolLabels, Counter>,
}

fn duration_histogram() -> Histogram {
    // 1 ms … ~33 s
    Histogram::new(exponential_buckets(0.001, 2.0, 16))
}

struct ProtectionMetrics {
    auth_failures: Family<AuthLabels, Counter>,
    rate_limited: Family<RateLimitLabels, Counter>,
    firewall_hits: Family<FirewallLabels, Counter>,
    ddos_mitigations: Family<DdosLabels, Counter>,
    waiting_room_active: Family<RouteLabels, Gauge>,
    waiting_room_queued: Family<RouteLabels, Gauge>,
    cache_requests: Family<CacheLabels, Counter>,
    cache_purges: Counter,
    edge_steered: Family<SteerLabels, Counter>,
}

fn register_protection_metrics(registry: &mut Registry) -> ProtectionMetrics {
    let auth_failures = Family::<AuthLabels, Counter>::default();
    let rate_limited = Family::<RateLimitLabels, Counter>::default();
    let firewall_hits = Family::<FirewallLabels, Counter>::default();
    let ddos_mitigations = Family::<DdosLabels, Counter>::default();
    let waiting_room_active = Family::<RouteLabels, Gauge>::default();
    let waiting_room_queued = Family::<RouteLabels, Gauge>::default();
    let cache_requests = Family::<CacheLabels, Counter>::default();
    let cache_purges = Counter::default();
    let edge_steered = Family::<SteerLabels, Counter>::default();
    registry.register(
        "auth_failures",
        "Rejected requests by route and reason",
        auth_failures.clone(),
    );
    registry.register(
        "rate_limited",
        "Requests rejected with 429 by route and rate limit key",
        rate_limited.clone(),
    );
    registry.register(
        "firewall_rule_hits",
        "Matches of custom firewall rules by rule and action",
        firewall_hits.clone(),
    );
    registry.register(
        "ddos_mitigations",
        "Adaptive L7 DDoS mitigations by tier (edge/gateway) and action",
        ddos_mitigations.clone(),
    );
    registry.register(
        "waiting_room_active",
        "Current active users admitted through a route waiting room",
        waiting_room_active.clone(),
    );
    registry.register(
        "waiting_room_queued",
        "Current visitors waiting in line for a route waiting room",
        waiting_room_queued.clone(),
    );
    registry.register(
        "cache_requests",
        "Response cache lookups by tier (edge/gateway) and status (hit/miss/stale)",
        cache_requests.clone(),
    );
    registry.register(
        "cache_purges",
        "Total tenant-isolated cache entries removed by purge requests",
        cache_purges.clone(),
    );
    registry.register(
        "edge_steered_requests",
        "Requests steered by opngw-edge by selected gateway region and reason",
        edge_steered.clone(),
    );
    ProtectionMetrics {
        auth_failures,
        rate_limited,
        firewall_hits,
        ddos_mitigations,
        waiting_room_active,
        waiting_room_queued,
        cache_requests,
        cache_purges,
        edge_steered,
    }
}

/// Connections and requests refused for capacity: `max_connections`, `max_connections_per_ip`
/// and the requests in flight per isolate host (ADR-0086 addendum 2026-12-08).
fn register_refusal_metrics(
    registry: &mut Registry,
) -> (Counter, Counter, Family<PoolLabels, Counter>) {
    let rejected_connections = Counter::default();
    registry.register(
        "rejected_connections",
        "Connections rejected because max_connections was reached",
        rejected_connections.clone(),
    );
    let rejected_connections_per_ip = Counter::default();
    registry.register(
        "rejected_connections_per_ip",
        "Connections rejected because the client reached max_connections_per_ip",
        rejected_connections_per_ip.clone(),
    );
    let isolate_host_refused = Family::<PoolLabels, Counter>::default();
    registry.register(
        "isolate_host_refused",
        "Requests refused with 503 because their isolate host had the most requests in flight",
        isolate_host_refused.clone(),
    );
    (
        rejected_connections,
        rejected_connections_per_ip,
        isolate_host_refused,
    )
}

/// Requests held for sleeping components (ADR-0085).
fn register_cold_start_metrics(
    registry: &mut Registry,
) -> (Family<ColdStartLabels, Counter>, PoolHistogramFamily) {
    let cold_starts = Family::<ColdStartLabels, Counter>::default();
    registry.register(
        "cold_start_requests",
        "Requests held for a sleeping component by pool and outcome (ready, timeout, full)",
        cold_starts.clone(),
    );
    let cold_start_wait = PoolHistogramFamily::new_with_constructor(duration_histogram);
    registry.register(
        "cold_start_wait_seconds",
        "How long requests waited for a sleeping component by pool",
        cold_start_wait.clone(),
    );
    (cold_starts, cold_start_wait)
}

impl Default for Metrics {
    fn default() -> Self {
        let mut registry = Registry::with_prefix("opngw");
        let requests = Family::<RequestLabels, Counter>::default();
        let duration = HistogramFamily::new_with_constructor(duration_histogram);
        let target_healthy = Family::default();
        let circuit_open = Family::default();
        let retries = Family::<RouteLabels, Counter>::default();
        registry.register(
            "circuit_open",
            "1 while the circuit breaker holds the target back, else 0",
            circuit_open.clone(),
        );
        registry.register(
            "upstream_retries",
            "Retried upstream requests by route",
            retries.clone(),
        );
        let websockets = Family::<RouteLabels, Gauge>::default();
        registry.register(
            "websocket_connections",
            "Open WebSocket connections by route",
            websockets.clone(),
        );
        let connections = Gauge::default();
        let config_version = Gauge::default();
        let ProtectionMetrics {
            auth_failures,
            rate_limited,
            firewall_hits,
            ddos_mitigations,
            waiting_room_active,
            waiting_room_queued,
            cache_requests,
            cache_purges,
            edge_steered,
        } = register_protection_metrics(&mut registry);
        let tls_failures = Counter::default();
        registry.register("requests", "Requests by route and status", requests.clone());
        registry.register(
            "request_duration_seconds",
            "Request duration by route, until the response head",
            duration.clone(),
        );
        registry.register(
            "target_healthy",
            "1 if the target is in rotation, else 0",
            target_healthy.clone(),
        );
        registry.register(
            "connections",
            "Open client connections",
            connections.clone(),
        );
        registry.register(
            "config_version",
            "Active configuration version (0 = configuration file)",
            config_version.clone(),
        );
        registry.register(
            "tls_handshake_failures",
            "Failed TLS handshakes",
            tls_failures.clone(),
        );
        let (rejected_connections, rejected_connections_per_ip, isolate_host_refused) =
            register_refusal_metrics(&mut registry);
        let (cold_starts, cold_start_wait) = register_cold_start_metrics(&mut registry);
        Self {
            registry,
            requests,
            duration,
            target_healthy,
            circuit_open,
            retries,
            websockets,
            connections,
            config_version,
            auth_failures,
            rate_limited,
            firewall_hits,
            ddos_mitigations,
            waiting_room_active,
            waiting_room_queued,
            cache_requests,
            cache_purges,
            edge_steered,
            tls_failures,
            rejected_connections,
            rejected_connections_per_ip,
            cold_starts,
            cold_start_wait,
            isolate_host_refused,
        }
    }
}

impl Metrics {
    /// Records a finished request.
    pub fn record_request(&self, route: &str, status: u16, elapsed: Duration) {
        self.requests
            .get_or_create(&RequestLabels {
                route: route.to_owned(),
                status: status.to_string(),
            })
            .inc();
        self.duration
            .get_or_create(&RouteLabels {
                route: route.to_owned(),
            })
            .observe(elapsed.as_secs_f64());
    }

    /// Sets the health gauge of a target.
    pub fn set_target_health(&self, pool: &str, target: &str, healthy: bool) {
        self.target_healthy
            .get_or_create(&TargetLabels {
                pool: pool.to_owned(),
                target: target.to_owned(),
            })
            .set(if healthy { 1.0 } else { 0.0 });
    }

    /// Sets the circuit gauge of a target.
    pub fn set_circuit_open(&self, pool: &str, target: &str, open: bool) {
        self.circuit_open
            .get_or_create(&TargetLabels {
                pool: pool.to_owned(),
                target: target.to_owned(),
            })
            .set(if open { 1.0 } else { 0.0 });
    }

    /// Counts a retried upstream request.
    pub fn retry(&self, route: &str) {
        self.retries
            .get_or_create(&RouteLabels {
                route: route.to_owned(),
            })
            .inc();
    }

    /// Counts a request refused because its isolate host had the most requests in flight
    /// (ADR-0086 addendum 2026-12-08).
    pub fn isolate_host_refused(&self, pool: &str) {
        self.isolate_host_refused
            .get_or_create(&PoolLabels {
                pool: pool.to_owned(),
            })
            .inc();
    }

    /// Records a request held for a sleeping component (ADR-0085).
    pub fn cold_start(&self, pool: &str, outcome: &str, waited: Duration) {
        self.cold_starts
            .get_or_create(&ColdStartLabels {
                pool: pool.to_owned(),
                outcome: outcome.to_owned(),
            })
            .inc();
        self.cold_start_wait
            .get_or_create(&PoolLabels {
                pool: pool.to_owned(),
            })
            .observe(waited.as_secs_f64());
    }

    /// Counts an opened (`+1`) or closed (`-1`) WebSocket connection.
    pub fn websocket(&self, route: &str, delta: i64) {
        self.websockets
            .get_or_create(&RouteLabels {
                route: route.to_owned(),
            })
            .inc_by(delta);
    }

    /// Removes the gauges of a target that is no longer configured.
    pub fn remove_target(&self, pool: &str, target: &str) {
        let labels = TargetLabels {
            pool: pool.to_owned(),
            target: target.to_owned(),
        };
        self.target_healthy.remove(&labels);
        self.circuit_open.remove(&labels);
    }

    /// Counts a request rejected by authentication or authorization.
    pub fn auth_failure(&self, route: &str, reason: &str) {
        self.auth_failures
            .get_or_create(&AuthLabels {
                route: route.to_owned(),
                reason: reason.to_owned(),
            })
            .inc();
    }

    /// Counts a match of a firewall rule.
    pub fn firewall_hit(&self, rule: &str, action: &str) {
        self.firewall_hits
            .get_or_create(&FirewallLabels {
                rule: rule.to_owned(),
                action: action.to_owned(),
            })
            .inc();
    }

    /// Counts an adaptive L7 `DDoS` mitigation action (`edge` or `gateway`).
    pub fn ddos_mitigation(&self, tier: &str, action: &str) {
        self.ddos_mitigations
            .get_or_create(&DdosLabels {
                tier: tier.to_owned(),
                action: action.to_owned(),
            })
            .inc();
    }

    /// Updates the active and queued visitor gauges for a route waiting room.
    pub fn set_waiting_room(&self, route: &str, active: u32, queued: u32) {
        let labels = RouteLabels {
            route: route.to_owned(),
        };
        self.waiting_room_active
            .get_or_create(&labels)
            .set(i64::from(active));
        self.waiting_room_queued
            .get_or_create(&labels)
            .set(i64::from(queued));
    }

    /// Counts a response cache lookup on `edge` or `gateway`.
    pub fn cache_request(&self, tier: &str, status: &str) {
        self.cache_requests
            .get_or_create(&CacheLabels {
                tier: tier.to_owned(),
                status: status.to_owned(),
            })
            .inc();
    }

    /// Counts purged cache entries.
    pub fn cache_purged(&self, count: u64) {
        self.cache_purges.inc_by(count);
    }

    /// Counts an edge steering decision by target gateway region and reason.
    pub fn edge_steered(&self, region: &str, reason: &str) {
        self.edge_steered
            .get_or_create(&SteerLabels {
                region: region.to_owned(),
                reason: reason.to_owned(),
            })
            .inc();
    }

    /// Counts a request rejected by a rate limit.
    pub fn rate_limited(&self, route: &str, key: &str) {
        self.rate_limited
            .get_or_create(&RateLimitLabels {
                route: route.to_owned(),
                key: key.to_owned(),
            })
            .inc();
    }

    /// Records the active configuration version.
    pub fn set_config_version(&self, version: u64) {
        self.config_version
            .set(i64::try_from(version).unwrap_or(i64::MAX));
    }

    /// Tracks open connections.
    pub fn connection_opened(&self) {
        self.connections.inc();
    }

    /// Tracks open connections.
    pub fn connection_closed(&self) {
        self.connections.dec();
    }

    /// Counts a failed TLS handshake.
    pub fn tls_failure(&self) {
        self.tls_failures.inc();
    }

    /// Counts a connection rejected by the connection limit.
    pub fn connection_rejected(&self) {
        self.rejected_connections.inc();
    }

    /// Counts a connection rejected by the per-client connection limit.
    pub fn connection_rejected_per_ip(&self) {
        self.rejected_connections_per_ip.inc();
    }

    /// Encodes all metrics in the Prometheus text format.
    #[must_use]
    pub fn encode(&self) -> String {
        let mut out = String::new();
        // Writing into a String cannot fail.
        let _ = prometheus_client::encoding::text::encode(&mut out, &self.registry);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_recorded_values() {
        let m = Metrics::default();
        m.record_request("*/auth", 200, Duration::from_millis(3));
        m.set_target_health("auth", "127.0.0.1:9001", false);
        let text = m.encode();
        assert!(
            text.contains(r#"opngw_requests_total{route="*/auth",status="200"} 1"#),
            "{text}"
        );
        assert!(
            text.contains(r#"opngw_target_healthy{pool="auth",target="127.0.0.1:9001"} 0"#),
            "{text}"
        );
    }
}
