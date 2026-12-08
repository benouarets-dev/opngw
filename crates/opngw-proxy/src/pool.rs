//! Target pools with round-robin balancing over healthy targets, active health checks, a passive
//! circuit breaker per target and slow start for targets returning to rotation (ADR-0029).

use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::{Request, StatusCode, Uri};
use http_body_util::Empty;
use hyper_util::client::legacy::{Client, connect::HttpConnector};
use hyper_util::rt::TokioExecutor;
use opngw_core::config::{CircuitBreakerConfig, HealthCheckConfig};
use tokio::sync::watch;

use crate::health::{HealthState, HealthTracker, Thresholds};
use crate::metrics::Metrics;
use crate::upstream::Upstream;
use http_body_util::BodyExt;

/// Milliseconds since the process started, plus one (so that `0` can mean "closed").
fn now_ms() -> u64 {
    static START: OnceLock<Instant> = OnceLock::new();
    let elapsed = START.get_or_init(Instant::now).elapsed().as_millis();
    u64::try_from(elapsed).unwrap_or(u64::MAX - 1) + 1
}

/// A change of a target's circuit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Circuit {
    /// Too many consecutive failures: the target gets no requests for the open time.
    Opened,
    /// A request succeeded again.
    Closed,
}

/// One upstream target.
#[derive(Debug)]
pub struct Target {
    address: String,
    healthy: AtomicBool,
    /// Consecutive gateway failures (circuit breaker).
    failures: AtomicU32,
    /// `0` while the circuit is closed; otherwise the time ([`now_ms`]) after which one trial
    /// request may pass.
    open_until: AtomicU64,
    /// `0` at full weight; otherwise the time ([`now_ms`]) the target returned to rotation.
    ramp_since: AtomicU64,
}

/// Smallest share of a ramping target's traffic, in per mille: it must get some requests to
/// prove itself.
const MIN_WEIGHT: u64 = 50;

/// A pseudo-random number below 1000 from a counter (`SplitMix64`); enough to spread requests.
const fn per_mille(seed: u64) -> u64 {
    let mut z = seed.wrapping_add(0x9E37_79B9_7F4A_7C15);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    (z ^ (z >> 31)) % 1000
}

impl Target {
    /// Address as `host:port`.
    #[must_use]
    pub fn address(&self) -> &str {
        &self.address
    }

    /// Whether the target is in rotation.
    #[must_use]
    pub fn is_healthy(&self) -> bool {
        self.healthy.load(Ordering::Relaxed)
    }

    /// Sets the rotation state (health checks, carry-over between configuration versions).
    pub fn set_healthy(&self, healthy: bool) {
        self.healthy.store(healthy, Ordering::Relaxed);
    }

    /// Whether the circuit breaker holds the target back.
    #[must_use]
    pub fn circuit_open(&self) -> bool {
        self.open_until.load(Ordering::Relaxed) != 0
    }

    /// Takes health and circuit state over from the same target of the previous configuration.
    pub fn carry_over(&self, from: &Self) {
        self.set_healthy(from.is_healthy());
        self.failures
            .store(from.failures.load(Ordering::Relaxed), Ordering::Relaxed);
        self.open_until
            .store(from.open_until.load(Ordering::Relaxed), Ordering::Relaxed);
        self.ramp_since
            .store(from.ramp_since.load(Ordering::Relaxed), Ordering::Relaxed);
    }

    /// Starts the slow start: the target's share grows from [`MIN_WEIGHT`] to full.
    pub fn start_ramp(&self) {
        self.ramp_since.store(now_ms(), Ordering::Relaxed);
    }

    /// Current weight in per mille (1000 = full share).
    #[must_use]
    pub fn weight(&self, slow_start_ms: Option<u64>) -> u64 {
        self.weight_at(slow_start_ms, now_ms())
    }

    fn weight_at(&self, slow_start_ms: Option<u64>, now: u64) -> u64 {
        let since = self.ramp_since.load(Ordering::Relaxed);
        let Some(duration) = slow_start_ms.filter(|_| since != 0) else {
            return 1000;
        };
        let elapsed = now.saturating_sub(since);
        if elapsed >= duration {
            self.ramp_since.store(0, Ordering::Relaxed);
            return 1000;
        }
        (elapsed * 1000 / duration).max(MIN_WEIGHT)
    }

    /// Whether a request may go to the target. After the open time exactly one caller gets the
    /// trial request (half open); the others wait another open time unless it succeeds.
    fn admits(&self, breaker: Option<&CircuitBreakerConfig>) -> bool {
        let Some(breaker) = breaker else {
            return true;
        };
        let until = self.open_until.load(Ordering::Relaxed);
        if until == 0 {
            return true;
        }
        let now = now_ms();
        now >= until
            && self
                .open_until
                .compare_exchange(
                    until,
                    now + breaker.open_ms,
                    Ordering::Relaxed,
                    Ordering::Relaxed,
                )
                .is_ok()
    }

    /// Records the outcome of a request (a gateway failure or not) and returns a circuit change.
    pub fn record(&self, ok: bool, breaker: Option<&CircuitBreakerConfig>) -> Option<Circuit> {
        let breaker = breaker?;
        if ok {
            // Plain loads first: the common case (closed, no failures) writes nothing.
            if self.failures.load(Ordering::Relaxed) != 0 {
                self.failures.store(0, Ordering::Relaxed);
            }
            return (self.open_until.load(Ordering::Relaxed) != 0
                && self.open_until.swap(0, Ordering::Relaxed) != 0)
                .then_some(Circuit::Closed);
        }
        let failures = self
            .failures
            .fetch_add(1, Ordering::Relaxed)
            .saturating_add(1);
        if failures < breaker.consecutive_failures {
            return None;
        }
        let previous = self
            .open_until
            .swap(now_ms() + breaker.open_ms, Ordering::Relaxed);
        (previous == 0).then_some(Circuit::Opened)
    }
}

/// A pool of interchangeable targets.
#[derive(Debug)]
pub struct Pool {
    name: String,
    targets: Vec<Arc<Target>>,
    next: AtomicUsize,
    tls: bool,
    tls_name: Option<String>,
    breaker: Option<CircuitBreakerConfig>,
    slow_start_ms: Option<u64>,
    http2: bool,
    wake: bool,
    isolate_host: Option<String>,
}

impl Pool {
    /// Creates a pool; all targets start healthy.
    #[must_use]
    pub fn new(name: &str, addresses: &[String]) -> Self {
        let targets = addresses
            .iter()
            .map(|address| {
                Arc::new(Target {
                    address: address.clone(),
                    healthy: AtomicBool::new(true),
                    failures: AtomicU32::new(0),
                    open_until: AtomicU64::new(0),
                    ramp_since: AtomicU64::new(0),
                })
            })
            .collect();
        Self {
            name: name.to_owned(),
            targets,
            next: AtomicUsize::new(0),
            tls: false,
            tls_name: None,
            breaker: None,
            slow_start_ms: None,
            http2: false,
            wake: false,
            isolate_host: None,
        }
    }

    /// Marks the pool as one of a component that sleeps (ADR-0085): it may be empty, and the
    /// gateway holds its requests while it is.
    #[must_use]
    pub const fn with_wake(mut self, wake: bool) -> Self {
        self.wake = wake;
        self
    }

    /// Marks the pool as one of an isolate on the isolate host `host` (opngw ADR-0086 addendum
    /// 2026-12-08), whose requests in flight are limited together with the host's other pools.
    #[must_use]
    pub fn with_isolate_host(mut self, host: Option<String>) -> Self {
        self.isolate_host = host;
        self
    }

    /// The isolate host of the pool's isolate.
    #[must_use]
    pub fn isolate_host(&self) -> Option<&str> {
        self.isolate_host.as_deref()
    }

    /// Whether the pool belongs to a component that sleeps.
    #[must_use]
    pub const fn wake(&self) -> bool {
        self.wake
    }

    /// Enables slow start for targets returning to rotation.
    #[must_use]
    pub const fn with_slow_start(mut self, slow_start_ms: Option<u64>) -> Self {
        self.slow_start_ms = slow_start_ms;
        self
    }

    /// Records the outcome of a request at a target (circuit breaker); a closed circuit starts
    /// the slow start.
    pub fn record(&self, target: &Target, ok: bool) -> Option<Circuit> {
        let change = target.record(ok, self.breaker.as_ref());
        if change == Some(Circuit::Closed) && self.slow_start_ms.is_some() {
            target.start_ramp();
        }
        change
    }

    /// Enables the circuit breaker.
    #[must_use]
    pub const fn with_breaker(mut self, breaker: Option<CircuitBreakerConfig>) -> Self {
        self.breaker = breaker;
        self
    }

    /// Circuit breaker settings, if enabled.
    #[must_use]
    pub const fn breaker(&self) -> Option<&CircuitBreakerConfig> {
        self.breaker.as_ref()
    }

    /// Marks the pool as reached over mTLS.
    #[must_use]
    pub const fn with_tls(mut self, tls: bool) -> Self {
        self.tls = tls;
        self
    }

    /// The name the targets' certificates must carry instead of their address (ADR-0162 §3).
    #[must_use]
    pub fn with_tls_name(mut self, name: Option<String>) -> Self {
        self.tls_name = name;
        self
    }

    /// The name the targets' certificates must carry, if not their address.
    #[must_use]
    pub fn tls_name(&self) -> Option<&str> {
        self.tls_name.as_deref()
    }

    /// Speaks HTTP/2 with the targets (gRPC, ADR-0031).
    #[must_use]
    pub const fn with_http2(mut self, http2: bool) -> Self {
        self.http2 = http2;
        self
    }

    /// Whether targets are reached over HTTP/2.
    #[must_use]
    pub const fn http2(&self) -> bool {
        self.http2
    }

    /// Whether targets are reached over mTLS.
    #[must_use]
    pub const fn tls(&self) -> bool {
        self.tls
    }

    /// Pool name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// All targets of the pool.
    #[must_use]
    pub fn targets(&self) -> &[Arc<Target>] {
        &self.targets
    }

    /// Picks the next healthy target with a closed circuit round robin, or `None` if there is none.
    #[must_use]
    pub fn pick(&self) -> Option<&Arc<Target>> {
        self.pick_except(&[])
    }

    /// Like [`Self::pick`], but prefers targets not in `tried` (retries); a tried target is chosen
    /// again only if no other one is available.
    ///
    /// A target in slow start takes its turn only with a probability equal to its weight; the
    /// turns it skips go to the next target. If only ramping targets are left, one of them is used.
    #[must_use]
    pub fn pick_except(&self, tried: &[Arc<Target>]) -> Option<&Arc<Target>> {
        let len = self.targets.len();
        let start = self.next.fetch_add(1, Ordering::Relaxed);
        let mut ramping = None;
        let mut fallback = None;
        for (i, target) in (0..len).map(|i| (i, &self.targets[(start + i) % len])) {
            if !target.is_healthy() {
                continue;
            }
            if tried.iter().any(|t| Arc::ptr_eq(t, target)) {
                fallback.get_or_insert(target);
                continue;
            }
            let weight = target.weight(self.slow_start_ms);
            let seed = u64::try_from(start.wrapping_mul(31).wrapping_add(i)).unwrap_or_default();
            if weight < 1000 && per_mille(seed) >= weight {
                ramping.get_or_insert(target);
            } else if target.admits(self.breaker.as_ref()) {
                return Some(target);
            }
        }
        ramping
            .filter(|t| t.admits(self.breaker.as_ref()))
            .or_else(|| fallback.filter(|t| t.admits(self.breaker.as_ref())))
    }

    /// Starts one active health-check task per target. The tasks stop when `shutdown` changes.
    pub fn spawn_health_checks(
        self: &Arc<Self>,
        config: &HealthCheckConfig,
        metrics: &Arc<Metrics>,
        upstream: &Arc<Upstream>,
        shutdown: &watch::Receiver<bool>,
    ) {
        let client = Client::builder(TokioExecutor::new())
            .pool_max_idle_per_host(0)
            .http2_only(self.http2)
            .build(HttpConnector::new());
        for target in &self.targets {
            metrics.set_target_health(&self.name, &target.address, true);
            let check = HealthCheck {
                pool: Arc::clone(self),
                target: Arc::clone(target),
                client: client.clone(),
                upstream: Arc::clone(upstream),
                path: config.path.clone(),
                expected: StatusCode::from_u16(config.expected_status).unwrap_or(StatusCode::OK),
                interval: Duration::from_millis(config.interval_ms),
                timeout: Duration::from_millis(config.timeout_ms),
                tracker: HealthTracker::new(Thresholds::from(config)),
                metrics: Arc::clone(metrics),
            };
            tokio::spawn(check.run(shutdown.clone()));
        }
    }
}

struct HealthCheck {
    pool: Arc<Pool>,
    target: Arc<Target>,
    client: Client<HttpConnector, Empty<Bytes>>,
    upstream: Arc<Upstream>,
    path: String,
    expected: StatusCode,
    interval: Duration,
    timeout: Duration,
    tracker: HealthTracker,
    metrics: Arc<Metrics>,
}

impl HealthCheck {
    async fn run(mut self, mut shutdown: watch::Receiver<bool>) {
        let mut ticker = tokio::time::interval(self.interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = ticker.tick() => {}
                _ = shutdown.changed() => return,
            }
            let ok = self.probe().await;
            if let Some(state) = self.tracker.record(ok, Instant::now()) {
                let healthy = state == HealthState::Healthy;
                if healthy && self.pool.slow_start_ms.is_some() {
                    self.target.start_ramp();
                }
                self.target.healthy.store(healthy, Ordering::Relaxed);
                self.metrics
                    .set_target_health(&self.pool.name, &self.target.address, healthy);
                tracing::warn!(
                    pool = %self.pool.name,
                    upstream = %self.target.address,
                    state = state.as_str(),
                    "target health changed"
                );
            }
        }
    }

    async fn probe(&self) -> bool {
        let scheme = if self.pool.tls { "https" } else { "http" };
        let Ok(uri) = Uri::try_from(format!("{scheme}://{}{}", self.target.address, self.path))
        else {
            return false;
        };
        let request = Request::get(uri).header(http::header::USER_AGENT, "opngw-health-check");
        let response = if self.pool.tls {
            // Same TLS client and client certificate as real traffic.
            let client = match &self.pool.tls_name {
                Some(name) => self.upstream.client_named(self.pool.http2, name),
                None => self.upstream.client(self.pool.http2),
            };
            let Some(client) = client else {
                return false;
            };
            let Ok(request) = request.body(
                Empty::<Bytes>::new()
                    .map_err(|never| match never {})
                    .boxed(),
            ) else {
                return false;
            };
            tokio::time::timeout(self.timeout, client.request(request)).await
        } else {
            let Ok(request) = request.body(Empty::new()) else {
                return false;
            };
            tokio::time::timeout(self.timeout, self.client.request(request)).await
        };
        matches!(response, Ok(Ok(response)) if response.status() == self.expected)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pool(n: usize) -> Pool {
        let addresses: Vec<String> = (1..=n).map(|i| format!("10.0.0.{i}:80")).collect();
        Pool::new("p", &addresses)
    }

    #[test]
    fn round_robin() {
        let p = pool(3);
        let picks: Vec<_> = (0..6)
            .map(|_| p.pick().unwrap().address().to_owned())
            .collect();
        assert_eq!(picks[..3], picks[3..]);
        assert_eq!(
            picks[0..3]
                .iter()
                .collect::<std::collections::HashSet<_>>()
                .len(),
            3
        );
    }

    #[test]
    fn skips_unhealthy_and_reports_none() {
        let p = pool(2);
        p.targets[0].healthy.store(false, Ordering::Relaxed);
        for _ in 0..4 {
            assert_eq!(p.pick().unwrap().address(), "10.0.0.2:80");
        }
        p.targets[1].healthy.store(false, Ordering::Relaxed);
        assert!(p.pick().is_none());
    }

    const BREAKER: CircuitBreakerConfig = CircuitBreakerConfig {
        consecutive_failures: 2,
        open_ms: 60_000,
    };

    #[test]
    fn circuit_opens_after_consecutive_failures() {
        let p = pool(2).with_breaker(Some(BREAKER));
        let t = &p.targets[0];
        assert_eq!(t.record(false, p.breaker()), None);
        assert_eq!(
            t.record(true, p.breaker()),
            None,
            "success resets the count"
        );
        assert_eq!(t.record(false, p.breaker()), None);
        assert_eq!(t.record(false, p.breaker()), Some(Circuit::Opened));
        assert_eq!(t.record(false, p.breaker()), None, "already open");
        for _ in 0..4 {
            assert_eq!(p.pick().unwrap().address(), "10.0.0.2:80");
        }
        p.targets[1].record(false, p.breaker());
        p.targets[1].record(false, p.breaker());
        assert!(p.pick().is_none(), "all circuits open");
        assert_eq!(t.record(true, p.breaker()), Some(Circuit::Closed));
        assert!(!t.circuit_open());
    }

    #[test]
    fn one_trial_request_after_the_open_time() {
        let p = pool(1).with_breaker(Some(BREAKER));
        let t = &p.targets[0];
        t.record(false, p.breaker());
        t.record(false, p.breaker());
        assert!(p.pick().is_none());
        // Open time over: the first pick is the trial, the next ones wait again.
        t.open_until.store(now_ms(), Ordering::Relaxed);
        assert!(p.pick().is_some());
        assert!(p.pick().is_none());
        assert_eq!(
            t.record(false, p.breaker()),
            None,
            "trial failed, stays open"
        );
        assert!(t.circuit_open());
    }

    #[test]
    fn without_breaker_failures_are_ignored() {
        let p = pool(1);
        for _ in 0..10 {
            assert_eq!(p.targets[0].record(false, p.breaker()), None);
        }
        assert!(p.pick().is_some());
    }

    #[test]
    fn slow_start_ramps_the_share_up() {
        let p = pool(2).with_slow_start(Some(60_000));
        let back = &p.targets[0];
        back.start_ramp();
        let weight = back.weight(p.slow_start_ms);
        assert!((MIN_WEIGHT..100).contains(&weight), "{weight}");
        let picks = (0..2000)
            .filter(|_| Arc::ptr_eq(p.pick().unwrap(), back))
            .count();
        // Round robin would give it 1000; at the minimum weight it gets about 5 % of its turns.
        assert!((10..200).contains(&picks), "{picks}");

        // Halfway through the slow start the weight is about one half.
        let since = back.ramp_since.load(Ordering::Relaxed);
        let weight = back.weight_at(p.slow_start_ms, since + 30_000);
        assert!((450..=550).contains(&weight), "{weight}");
        // Over: full weight, the ramp ends.
        assert_eq!(back.weight_at(p.slow_start_ms, since + 61_000), 1000);
        assert_eq!(back.ramp_since.load(Ordering::Relaxed), 0);
        assert_eq!(pool(1).targets[0].weight(None), 1000);
    }

    #[test]
    fn a_ramping_target_alone_still_gets_traffic() {
        let p = pool(1).with_slow_start(Some(60_000));
        p.targets[0].start_ramp();
        for _ in 0..20 {
            assert!(p.pick().is_some());
        }
    }

    #[test]
    fn a_closed_circuit_starts_the_slow_start() {
        let p = pool(1)
            .with_breaker(Some(BREAKER))
            .with_slow_start(Some(60_000));
        let t = &p.targets[0];
        p.record(t, false);
        assert_eq!(p.record(t, false), Some(Circuit::Opened));
        assert_eq!(p.record(t, true), Some(Circuit::Closed));
        assert!(t.weight(p.slow_start_ms) < 1000);
    }

    #[test]
    fn retries_prefer_other_targets() {
        let p = pool(2);
        let first = Arc::clone(p.pick().unwrap());
        for _ in 0..4 {
            let next = p.pick_except(std::slice::from_ref(&first)).unwrap();
            assert!(!Arc::ptr_eq(next, &first));
        }
        p.targets
            .iter()
            .filter(|t| !Arc::ptr_eq(t, &first))
            .for_each(|t| t.set_healthy(false));
        let again = p.pick_except(std::slice::from_ref(&first)).unwrap();
        assert!(Arc::ptr_eq(again, &first), "falls back to the tried target");
    }
}
