//! Edge tier (`opngw-edge`, PLAN §6.1, D3 in L7 mode, ADR-0024): terminates TLS with the listener
//! certificates of the control plane and forwards every request to a healthy gateway over node
//! mTLS. Gateways come from the snapshot (registered, approved, with an edge listener); gateways of
//! the edge's own region are preferred, the others take over when none of them is healthy.
//!
//! The edge keeps no per-request state, so any number of edges can sit behind DNS round robin.
//! Routing, authentication and the WAF stay on the gateways.

use std::collections::HashMap;
use std::convert::Infallible;
use std::future::Future;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use arc_swap::{ArcSwap, ArcSwapOption};
use bytes::Bytes;
use http::{HeaderValue, Request, Response, StatusCode, Uri, Version, header};
use http_body_util::BodyExt;
use hyper::body::Incoming;
use hyper_rustls::HttpsConnectorBuilder;
use hyper_util::client::legacy::Client;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::graceful::GracefulShutdown;
use hyper_util::service::TowerToHyperService;
use opngw_core::NodeRole;
use opngw_core::config::{EdgeConfig, Limits, SteeringConfig, SteeringPolicy, SyncClientConfig};
use opngw_core::snapshot::NodeTrust;
use tokio::net::TcpListener;
use tokio::sync::{Semaphore, watch};
use tokio_rustls::TlsAcceptor;

use crate::health::{HealthState, HealthTracker, Thresholds};
use crate::metrics::Metrics;
use crate::nodeid::{Role, node_id};
use crate::proxy::{Body, full, remove_hop_by_hop};
use crate::routing::Routing;
use crate::server::{Balancers, ServerError};
use crate::upstream::HttpsClient;

/// Health endpoint of a gateway's edge listener (answered by the gateway itself).
pub const HEALTH_PATH: &str = "/.well-known/opngw/edge-health";
/// Pool label of gateways in the target health metric.
const METRIC_POOL: &str = "gateways";
const CHECK_INTERVAL: Duration = Duration::from_secs(2);
const CHECK_TIMEOUT: Duration = Duration::from_secs(2);
const THRESHOLDS: Thresholds = Thresholds {
    unhealthy: 2,
    healthy: 2,
    probation: Duration::from_secs(4),
};
/// Time given to open connections to finish after a shutdown signal.
const DRAIN_TIMEOUT: Duration = Duration::from_secs(30);

/// Answer of [`HEALTH_PATH`]: 200 once the gateway has a configuration.
#[must_use]
pub fn health_response(ready: bool) -> Response<Body> {
    let (status, text) = if ready {
        (StatusCode::OK, "ok\n")
    } else {
        (StatusCode::SERVICE_UNAVAILABLE, "no configuration yet\n")
    };
    let mut response = Response::new(full(text));
    *response.status_mut() = status;
    response
}

/// Latency band in microseconds within which equally fast gateways share traffic round robin.
const LATENCY_BAND_US: u64 = 5_000;

/// One gateway behind the edge.
#[derive(Debug)]
pub struct Member {
    id: String,
    address: String,
    region: Option<String>,
    healthy: AtomicBool,
    /// Exponentially weighted moving average RTT in microseconds (`0` = not yet measured).
    ewma_rtt_us: AtomicU64,
    tracker: Mutex<HealthTracker>,
}

impl Member {
    fn new(id: &str, address: &str, region: Option<&String>) -> Self {
        Self {
            id: id.to_owned(),
            address: address.to_owned(),
            region: region.cloned(),
            healthy: AtomicBool::new(true),
            ewma_rtt_us: AtomicU64::new(0),
            tracker: Mutex::new(HealthTracker::new(THRESHOLDS)),
        }
    }

    /// Region of this gateway, if configured.
    #[must_use]
    pub fn region(&self) -> Option<&str> {
        self.region.as_deref()
    }

    /// Current EWMA round-trip latency in microseconds (`0` = unmeasured).
    #[must_use]
    pub fn rtt_us(&self) -> u64 {
        self.ewma_rtt_us.load(Ordering::Relaxed)
    }

    /// Updates the EWMA latency with a fresh sample (`alpha = 0.3`).
    pub fn record_rtt(&self, sample_us: u64) {
        let sample = sample_us.max(1);
        let prev = self.ewma_rtt_us.load(Ordering::Relaxed);
        let next = if prev == 0 {
            sample
        } else {
            (prev.saturating_mul(7) + sample.saturating_mul(3)) / 10
        };
        self.ewma_rtt_us.store(next.max(1), Ordering::Relaxed);
    }

    /// Node id.
    #[must_use]
    pub fn id(&self) -> &str {
        &self.id
    }

    /// Edge listener `host:port`.
    #[must_use]
    pub fn address(&self) -> &str {
        &self.address
    }

    /// Whether the gateway receives traffic.
    #[must_use]
    pub fn is_healthy(&self) -> bool {
        self.healthy.load(Ordering::Relaxed)
    }

    /// Records a check or request result; returns the new state if it changed.
    fn record(&self, ok: bool, metrics: &Metrics) -> Option<HealthState> {
        let mut tracker = self.tracker.lock().unwrap_or_else(PoisonError::into_inner);
        let changed = tracker.record(ok, Instant::now());
        if changed.is_some() {
            let healthy = tracker.state() == HealthState::Healthy;
            self.healthy.store(healthy, Ordering::Relaxed);
            metrics.set_target_health(METRIC_POOL, &self.address, healthy);
        }
        changed
    }
}

/// The gateways an edge forwards to.
#[derive(Debug, Default)]
pub struct Gateways {
    members: ArcSwap<Vec<Arc<Member>>>,
    /// Regions of all nodes (to find the edge's own).
    regions: ArcSwap<HashMap<String, String>>,
    /// Node id of this edge, once its node identity is installed.
    own: ArcSwapOption<String>,
    /// Region of this edge.
    region: ArcSwapOption<String>,
    /// Data region of the hosts of pinned tenants (ADR-0042).
    pinned: ArcSwap<PinnedHosts>,
    next: AtomicUsize,
}

/// Hosts of tenants pinned to a data region: exact names and `*.` suffixes.
#[derive(Debug, Default)]
struct PinnedHosts {
    exact: HashMap<String, String>,
    /// `(".example.com", region)` for `*.example.com`.
    wildcard: Vec<(String, String)>,
}

impl PinnedHosts {
    fn from_routes(routes: &[opngw_core::config::RouteConfig]) -> Self {
        let mut hosts = Self::default();
        for route in routes {
            let (Some(host), Some(region)) = (&route.host, &route.region) else {
                continue;
            };
            let host = host.to_ascii_lowercase();
            match host.strip_prefix('*') {
                Some(suffix) => hosts.wildcard.push((suffix.to_owned(), region.clone())),
                None => {
                    hosts.exact.insert(host, region.clone());
                }
            }
        }
        // The longest suffix wins.
        hosts
            .wildcard
            .sort_by_key(|(suffix, _)| std::cmp::Reverse(suffix.len()));
        hosts
    }

    fn region(&self, host: &str) -> Option<&String> {
        let host = host.to_ascii_lowercase();
        self.exact.get(&host).or_else(|| {
            self.wildcard
                .iter()
                .find(|(suffix, _)| host.ends_with(suffix.as_str()))
                .map(|(_, region)| region)
        })
    }
}

impl Gateways {
    /// Applies the node endpoints of a snapshot; gateways that stay keep their health. `metrics`
    /// (edges) exports their health.
    pub fn set(&self, trust: Option<&NodeTrust>, metrics: Option<&Metrics>) {
        let previous = self.members.load_full();
        let endpoints = trust.map_or(&[][..], |t| t.endpoints.as_slice());
        let members: Vec<Arc<Member>> = endpoints
            .iter()
            .filter(|e| e.role == NodeRole::Gateway)
            .filter_map(|e| {
                let address = e.address.as_deref()?;
                let kept = previous
                    .iter()
                    .find(|m| m.id == e.id && m.address == address && m.region == e.region);
                Some(kept.map_or_else(
                    || {
                        if let Some(metrics) = metrics {
                            metrics.set_target_health(METRIC_POOL, address, true);
                        }
                        Arc::new(Member::new(&e.id, address, e.region.as_ref()))
                    },
                    Arc::clone,
                ))
            })
            .collect();
        for old in previous.iter() {
            if let Some(metrics) = metrics
                && !members.iter().any(|m| m.address == old.address)
            {
                metrics.remove_target(METRIC_POOL, &old.address);
            }
        }
        self.regions.store(Arc::new(
            endpoints
                .iter()
                .filter_map(|e| Some((e.id.clone(), e.region.clone()?)))
                .collect(),
        ));
        self.members.store(Arc::new(members));
        self.update_region();
    }

    /// Applies the pinned tenants' hosts from the snapshot's routes.
    pub fn set_pinned(&self, routes: &[opngw_core::config::RouteConfig]) {
        self.pinned
            .store(Arc::new(PinnedHosts::from_routes(routes)));
    }

    /// The data region a host is pinned to (`host` without port).
    #[must_use]
    pub fn pinned_region(&self, host: &str) -> Option<String> {
        self.pinned.load().region(host).cloned()
    }

    /// Region of this node, once its id and the node trust are known.
    #[must_use]
    pub fn own_region(&self) -> Option<Arc<String>> {
        self.region.load_full()
    }

    /// Sets the node id of this node (from its node identity).
    pub(crate) fn set_own(&self, id: &str) {
        if self.own.load().as_deref().is_none_or(|own| own != id) {
            self.own.store(Some(Arc::new(id.to_owned())));
        }
        self.update_region();
    }

    /// Whether the node id of this node is known.
    pub(crate) fn knows_own(&self) -> bool {
        self.own.load().is_some()
    }

    fn update_region(&self) {
        let own = self.own.load();
        let region = own
            .as_deref()
            .and_then(|id| self.regions.load().get(id).cloned());
        if self.region.load().as_deref() != region.as_ref() {
            tracing::info!(region = region.as_deref().unwrap_or("-"), "node region");
            self.region.store(region.map(Arc::new));
        }
    }

    /// All gateways.
    #[must_use]
    pub fn members(&self) -> Arc<Vec<Arc<Member>>> {
        self.members.load_full()
    }

    /// The other gateways in the region of gateway `own` (nodes without a region form one
    /// region together).
    #[must_use]
    pub fn peers_of(&self, own: &str) -> Vec<Arc<Member>> {
        let regions = self.regions.load();
        let region = regions.get(own);
        let members = self.members.load();
        if !members.iter().any(|m| m.id == own) {
            return Vec::new();
        }
        members
            .iter()
            .filter(|m| m.id != own && m.region.as_ref() == region)
            .cloned()
            .collect()
    }

    /// Whether any gateway is healthy (edge readiness).
    #[must_use]
    pub fn any_healthy(&self) -> bool {
        self.members.load().iter().any(|m| m.is_healthy())
    }

    /// Picks round-robin among the lowest-latency gateways in `candidates` (within
    /// [`LATENCY_BAND_US`]).
    fn pick_fastest(&self, candidates: &[&Arc<Member>]) -> Option<Arc<Member>> {
        if candidates.is_empty() {
            return None;
        }
        let min_rtt = candidates
            .iter()
            .map(|m| m.rtt_us())
            .filter(|&r| r > 0)
            .min();
        let tier: Vec<&Arc<Member>> = match min_rtt {
            Some(best) => candidates
                .iter()
                .copied()
                .filter(|m| {
                    let rtt = m.rtt_us();
                    rtt == 0 || rtt <= best.saturating_add(LATENCY_BAND_US)
                })
                .collect(),
            None => candidates.to_vec(),
        };
        let n = self.next.fetch_add(1, Ordering::Relaxed);
        Some(Arc::clone(tier[n % tier.len()]))
    }

    /// Selects a healthy gateway honoring tenant region pinning (ADR-0042) and the configured
    /// geo/latency steering policy (M13). Returns `(member, reason)`.
    #[must_use]
    pub fn pick_steered(
        &self,
        pinned: Option<&str>,
        client_country: Option<&str>,
        steering: &SteeringConfig,
    ) -> Option<(Arc<Member>, &'static str)> {
        let members = self.members.load();
        if let Some(region) = pinned {
            let scoped: Vec<&Arc<Member>> = members
                .iter()
                .filter(|m| m.is_healthy() && m.region.as_deref() == Some(region))
                .collect();
            return self.pick_fastest(&scoped).map(|m| (m, "pinned"));
        }
        if steering.policy == SteeringPolicy::GeoLatency
            && let Some(country) = client_country
            && let Some(target_region) = steering.geo_regions.get(country)
        {
            let geo_pool: Vec<&Arc<Member>> = members
                .iter()
                .filter(|m| m.is_healthy() && m.region.as_deref() == Some(target_region.as_str()))
                .collect();
            if let Some(member) = self.pick_fastest(&geo_pool) {
                return Some((member, "geo"));
            }
        }
        if steering.policy == SteeringPolicy::LocalFirst {
            let own = self.region.load();
            if own.is_some() {
                let local: Vec<&Arc<Member>> = members
                    .iter()
                    .filter(|m| m.is_healthy() && m.region.as_ref() == own.as_deref())
                    .collect();
                if let Some(member) = self.pick_fastest(&local) {
                    return Some((member, "local"));
                }
            }
        }
        let all: Vec<&Arc<Member>> = members.iter().filter(|m| m.is_healthy()).collect();
        self.pick_fastest(&all).map(|m| (m, "latency"))
    }

    /// A healthy gateway of `region` only (pinned tenants never leave their region).
    #[must_use]
    pub fn pick_in(&self, region: &str) -> Option<Arc<Member>> {
        let members = self.members.load();
        let candidates: Vec<&Arc<Member>> = members
            .iter()
            .filter(|m| m.is_healthy() && m.region.as_deref() == Some(region))
            .collect();
        self.pick_fastest(&candidates)
    }

    /// The next healthy gateway, round robin: of the own region if one is healthy, else of all.
    #[must_use]
    pub fn pick(&self) -> Option<Arc<Member>> {
        self.pick_steered(None, None, &SteeringConfig::default())
            .map(|(m, _)| m)
    }
}

/// The request's host without port (from the authority or the `Host` header).
fn request_host<B>(request: &Request<B>) -> Option<String> {
    if let Some(host) = request.uri().host() {
        return Some(host.to_owned());
    }
    let value = request.headers().get(header::HOST)?.to_str().ok()?;
    Some(
        value
            .parse::<http::uri::Authority>()
            .ok()?
            .host()
            .to_owned(),
    )
}

/// HTTPS client towards gateways with this node's identity, rebuilt when it is renewed (edges,
/// and gateways sharing rate limit counts).
#[derive(Default)]
pub(crate) struct Clients {
    /// Identity key, HTTP/1.1 client, HTTP/2 client (gRPC).
    current: ArcSwapOption<(usize, HttpsClient, HttpsClient)>,
}

impl Clients {
    pub(crate) fn get(&self, routing: &Routing) -> Option<Arc<(usize, HttpsClient, HttpsClient)>> {
        let key = routing.node_identity().key()?;
        let id = Arc::as_ptr(&key) as usize;
        if let Some(current) = self.current.load_full().filter(|c| c.0 == id) {
            return Some(current);
        }
        let config = crate::nodeid::edge_client_config(
            routing.node_identity(),
            Arc::clone(routing.peers()),
        )?;
        // HTTP/1.1 keeps the client's Host header: with h2 the :authority would be the gateway,
        // so the gateway's edge listener takes the host from `Host` (gRPC needs h2 for trailers).
        let client = |http2: bool| {
            let builder = HttpsConnectorBuilder::new()
                .with_tls_config(config.clone())
                .https_only();
            let connector = if http2 {
                builder.enable_http2().build()
            } else {
                builder.enable_http1().build()
            };
            Client::builder(TokioExecutor::new())
                .pool_max_idle_per_host(256)
                .pool_idle_timeout(Duration::from_secs(90))
                .pool_timer(TokioTimer::new())
                .timer(TokioTimer::new())
                .http2_only(http2)
                .build(connector)
        };
        let current = Arc::new((id, client(false), client(true)));
        self.current.store(Some(Arc::clone(&current)));
        Some(current)
    }
}

impl std::fmt::Debug for Clients {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Clients").finish_non_exhaustive()
    }
}

/// Forwards requests to gateways.
#[derive(Debug)]
pub struct Edge {
    routing: Arc<Routing>,
    clients: Clients,
    metrics: Arc<Metrics>,
    timeout: Duration,
    ddos: crate::ddos::AdaptiveDdos,
    steering: SteeringConfig,
    geoip: Option<Arc<crate::geoip::GeoIp>>,
}

struct EdgeCachePlan {
    key: crate::cache::CacheKey,
    config: opngw_core::config::CacheConfig,
    stale: Option<crate::cache::CachedEntry>,
    if_none_match: Option<String>,
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn error(status: StatusCode, code: &str) -> Response<Body> {
    let mut response = Response::new(full(format!(r#"{{"error":"{code}"}}"#)));
    *response.status_mut() = status;
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    response
}

fn ddos_reject(retry_after: u32) -> Response<Body> {
    let mut response = error(StatusCode::TOO_MANY_REQUESTS, "ddos_mitigated");
    response
        .headers_mut()
        .insert(header::RETRY_AFTER, HeaderValue::from(retry_after));
    response
}

impl Edge {
    /// Creates the forwarder.
    #[must_use]
    pub fn new(routing: Arc<Routing>, metrics: Arc<Metrics>, limits: &Limits) -> Self {
        Self::with_steering(routing, metrics, limits, SteeringConfig::default(), None)
    }

    /// Creates the forwarder with explicit geo/latency steering and optional `GeoIP` database.
    #[must_use]
    pub fn with_steering(
        routing: Arc<Routing>,
        metrics: Arc<Metrics>,
        limits: &Limits,
        steering: SteeringConfig,
        geoip: Option<Arc<crate::geoip::GeoIp>>,
    ) -> Self {
        Self {
            routing,
            clients: Clients::default(),
            metrics,
            timeout: limits.request_timeout(),
            ddos: crate::ddos::AdaptiveDdos::default(),
            steering,
            geoip,
        }
    }

    /// Checks the edge L1 tiered cache (M13): returns `Ok(Some(response))` on fresh hit, or
    /// `Err(plan)` when the response from the gateway should populate L1.
    fn lookup_l1(
        &self,
        request: &Request<Body>,
        host: Option<&str>,
    ) -> Result<Option<Response<Body>>, Box<EdgeCachePlan>> {
        let policies = self.routing.edge_cache();
        let path = request.uri().path();
        let Some((tenant, cfg)) = policies.match_request(host, path) else {
            return Ok(None);
        };
        if !crate::cache::is_request_cacheable(request.method(), request.headers(), true) {
            return Ok(None);
        }
        let pq = request
            .uri()
            .path_and_query()
            .map_or("/", http::uri::PathAndQuery::as_str);
        let key = crate::cache::build_key(
            Some(tenant),
            host,
            request.method(),
            pq,
            request.headers(),
            cfg,
        );
        let if_none_match = request
            .headers()
            .get(header::IF_NONE_MATCH)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let now = unix_now();
        match self.routing.cache().lookup(&key, now) {
            crate::cache::Lookup::Fresh(entry) => {
                self.metrics.cache_request("edge", "hit");
                Ok(Some(entry.to_response(
                    if_none_match.as_deref(),
                    "EDGE-HIT",
                    now,
                )))
            }
            crate::cache::Lookup::Stale(entry) => Err(Box::new(EdgeCachePlan {
                key,
                config: cfg.clone(),
                stale: Some(entry),
                if_none_match,
            })),
            crate::cache::Lookup::Miss => Err(Box::new(EdgeCachePlan {
                key,
                config: cfg.clone(),
                stale: None,
                if_none_match,
            })),
        }
    }

    fn stale_or_error(
        &self,
        plan: Option<&EdgeCachePlan>,
        status: StatusCode,
        code: &str,
    ) -> Response<Body> {
        if let Some(plan) = plan
            && let Some(stale) = &plan.stale
        {
            self.metrics.cache_request("edge", "stale");
            return stale.to_response(plan.if_none_match.as_deref(), "STALE", unix_now());
        }
        error(status, code)
    }

    async fn finish_l1_response(
        &self,
        mut parts: http::response::Parts,
        body: Incoming,
        plan: Option<Box<EdgeCachePlan>>,
    ) -> Response<Body> {
        let Some(plan) = plan else {
            return Response::from_parts(parts, body.map_err(Into::into).boxed());
        };
        if matches!(
            parts.status,
            StatusCode::BAD_GATEWAY | StatusCode::SERVICE_UNAVAILABLE | StatusCode::GATEWAY_TIMEOUT
        ) && let Some(stale) = plan.stale
        {
            self.metrics.cache_request("edge", "stale");
            return stale.to_response(plan.if_none_match.as_deref(), "STALE", unix_now());
        }
        let Some(ttl) = crate::cache::response_ttl(parts.status, &parts.headers, &plan.config)
        else {
            return Response::from_parts(parts, body.map_err(Into::into).boxed());
        };
        let too_big = parts
            .headers
            .get(header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<usize>().ok())
            .is_some_and(|len| len > plan.config.max_body_bytes);
        if too_big {
            return Response::from_parts(parts, body.map_err(Into::into).boxed());
        }
        match crate::cache::buffer_up_to(body, plan.config.max_body_bytes).await {
            Ok(crate::cache::BoundedBody::Complete(bytes)) => {
                self.metrics.cache_request("edge", "miss");
                self.routing.cache().store(
                    plan.key,
                    parts.status,
                    &parts.headers,
                    bytes.clone(),
                    ttl,
                    plan.config.stale_while_error_seconds,
                    unix_now(),
                );
                parts
                    .headers
                    .entry(crate::cache::X_OPNGW_CACHE.clone())
                    .or_insert(HeaderValue::from_static("MISS"));
                Response::from_parts(parts, full(bytes))
            }
            Ok(crate::cache::BoundedBody::Overflow(stream)) => Response::from_parts(parts, stream),
            Err(_) => error(StatusCode::BAD_GATEWAY, "bad_gateway"),
        }
    }

    /// Adaptive L7 `DDoS` check at the edge tier before forwarding to a gateway (M12).
    fn check_ddos(
        &self,
        request: &Request<Body>,
        host: Option<&str>,
        client: SocketAddr,
    ) -> Option<Response<Body>> {
        let policies = self.routing.edge_ddos();
        let (tenant, config) = policies.for_host(host)?;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let cookies = request
            .headers()
            .get(header::COOKIE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default();
        let cleared = !cookies.is_empty()
            && host.is_some_and(|h| {
                crate::challenge::cleared(
                    cookies,
                    &self.routing.identity_keys(),
                    h,
                    client.ip(),
                    now,
                )
            });
        let bot_score = opngw_waf::bot::score(request.headers(), None).score;
        let key = crate::ratelimit::client_key(client.ip());
        match self
            .ddos
            .check(tenant, config, &key, cleared, Some(bot_score), now)
        {
            crate::ddos::DdosDecision::Allow => None,
            crate::ddos::DdosDecision::Monitor { .. } => {
                self.metrics.ddos_mitigation("edge", "monitor");
                None
            }
            crate::ddos::DdosDecision::Block { retry_after } => {
                self.metrics.ddos_mitigation("edge", "block");
                Some(ddos_reject(retry_after))
            }
            crate::ddos::DdosDecision::Challenge { retry_after, .. } => {
                // Shed non-browser or non-GET/HEAD floods at the edge; let HTML navigations
                // proceed to the gateway so real browsers can complete the elevated PoW challenge.
                let html = request
                    .headers()
                    .get(header::ACCEPT)
                    .and_then(|v| v.to_str().ok())
                    .is_some_and(|a| a.contains("text/html"));
                let navigable = matches!(*request.method(), http::Method::GET | http::Method::HEAD);
                if html && navigable && bot_score >= 40 {
                    None
                } else {
                    self.metrics.ddos_mitigation("edge", "block");
                    Some(ddos_reject(retry_after))
                }
            }
        }
    }

    /// Learns the node id of this edge once its node identity is installed.
    fn learn_own_id(&self) {
        let gateways = self.routing.gateways();
        if gateways.knows_own() {
            return;
        }
        if let Some(id) = self
            .routing
            .node_identity()
            .key()
            .and_then(|k| k.cert.first().and_then(|c| node_id(c, Role::Edge)))
        {
            gateways.set_own(&id);
        }
    }

    /// Selects a gateway for the request using pinning + geo/latency steering.
    fn select_gateway(
        &self,
        req_host: Option<&str>,
        client: SocketAddr,
    ) -> Result<Arc<Member>, &'static str> {
        let gateways = self.routing.gateways();
        // Hosts of tenants pinned to a data region go to that region only (ADR-0042).
        let pinned = req_host.and_then(|host| gateways.pinned_region(host));
        let country = self
            .geoip
            .as_deref()
            .filter(|_| self.steering.policy == SteeringPolicy::GeoLatency)
            .map(|geo| geo.lookup(client.ip()).country)
            .filter(|c| !c.is_empty());
        let Some((member, reason)) =
            gateways.pick_steered(pinned.as_deref(), country.as_deref(), &self.steering)
        else {
            return Err(if pinned.is_some() {
                "no_healthy_gateway_in_region"
            } else {
                "no_healthy_gateway"
            });
        };
        self.metrics
            .edge_steered(member.region().unwrap_or("default"), reason);
        Ok(member)
    }

    /// Forwards one HTTP/1.1 or HTTP/2 request from `client` to a healthy gateway.
    pub async fn handle(&self, request: Request<Incoming>, client: SocketAddr) -> Response<Body> {
        let request = request.map(|b| b.map_err(Into::into).boxed());
        self.handle_body(request, client).await
    }

    /// Forwards one request with a boxed body (HTTP/1.1, HTTP/2 or HTTP/3) to a healthy gateway.
    pub async fn handle_body(&self, request: Request<Body>, client: SocketAddr) -> Response<Body> {
        self.learn_own_id();
        let req_host = request_host(&request);
        if let Some(mitigated) = self.check_ddos(&request, req_host.as_deref(), client) {
            return mitigated;
        }
        let cache_plan = match self.lookup_l1(&request, req_host.as_deref()) {
            Ok(Some(hit)) => return hit,
            Ok(None) => None,
            Err(plan) => Some(plan),
        };
        let member = match self.select_gateway(req_host.as_deref(), client) {
            Ok(member) => member,
            Err(code) => {
                return self.stale_or_error(
                    cache_plan.as_deref(),
                    StatusCode::SERVICE_UNAVAILABLE,
                    code,
                );
            }
        };
        let Some(http) = self.clients.get(&self.routing) else {
            return error(StatusCode::SERVICE_UNAVAILABLE, "no_node_identity");
        };
        // The gateway decides whether the route accepts WebSockets.
        let websocket = crate::upgrade::is_websocket(&request);
        let grpc = crate::upgrade::is_grpc(request.headers());
        let (mut parts, body) = request.into_parts();
        let host = match parts.uri.authority() {
            Some(authority) => HeaderValue::from_str(authority.as_str()).ok(),
            None => parts.headers.get(header::HOST).cloned(),
        };
        let Some(host) = host else {
            return error(StatusCode::BAD_REQUEST, "bad_request");
        };
        let trailers = crate::upgrade::accepts_trailers(&parts.headers);
        remove_hop_by_hop(&mut parts.headers);
        if trailers {
            parts
                .headers
                .insert(header::TE, HeaderValue::from_static("trailers"));
        }
        let upgrade = crate::upgrade::Pending::take(&mut parts, websocket);
        parts.headers.insert(header::HOST, host);
        parts.headers.remove(header::FORWARDED);
        // The gateway takes the rightmost address from an authenticated edge.
        if let Ok(ip) = HeaderValue::from_str(&client.ip().to_canonical().to_string()) {
            parts.headers.insert("x-forwarded-for", ip);
        }
        let path = parts
            .uri
            .path_and_query()
            .map_or("/", http::uri::PathAndQuery::as_str);
        let Ok(uri) = format!("https://{}{path}", member.address()).parse::<Uri>() else {
            return error(StatusCode::BAD_REQUEST, "bad_request");
        };
        parts.uri = uri;
        parts.version = if grpc {
            Version::HTTP_2
        } else {
            Version::HTTP_11
        };
        let request = Request::from_parts(parts, body);
        let http = if grpc { &http.2 } else { &http.1 };
        let started = Instant::now();
        match tokio::time::timeout(self.timeout, http.request(request)).await {
            Ok(Ok(mut response)) => {
                member.record_rtt(u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX));
                let Some(switched) = upgrade.finish(&mut response, || {}, || {}) else {
                    return error(StatusCode::BAD_GATEWAY, "bad_gateway");
                };
                let (mut parts, body) = response.into_parts();
                remove_hop_by_hop(&mut parts.headers);
                if switched {
                    crate::upgrade::restore_upgrade_headers(&mut parts.headers);
                    return Response::from_parts(parts, body.map_err(Into::into).boxed());
                }
                self.finish_l1_response(parts, body, cache_plan).await
            }
            Ok(Err(err)) => {
                tracing::debug!(error = %err, gateway = member.address(), "gateway unreachable");
                // Counts like a failed check: a dead gateway leaves rotation quickly.
                if err.is_connect() {
                    self.record(&member, false);
                }
                self.stale_or_error(
                    cache_plan.as_deref(),
                    StatusCode::BAD_GATEWAY,
                    "bad_gateway",
                )
            }
            Err(_) => self.stale_or_error(
                cache_plan.as_deref(),
                StatusCode::GATEWAY_TIMEOUT,
                "gateway_timeout",
            ),
        }
    }

    fn record(&self, member: &Member, ok: bool) {
        if let Some(state) = member.record(ok, &self.metrics) {
            tracing::info!(
                gateway = member.id(),
                address = member.address(),
                state = state.as_str(),
                "gateway health changed"
            );
        }
    }

    /// Checks every gateway every two seconds until `stop` changes.
    pub async fn check(self: Arc<Self>, mut stop: watch::Receiver<bool>) {
        let mut tick = tokio::time::interval(CHECK_INTERVAL);
        loop {
            tokio::select! {
                _ = tick.tick() => {}
                _ = stop.changed() => return,
            }
            self.learn_own_id();
            let Some(http) = self.clients.get(&self.routing) else {
                continue;
            };
            let mut checks = tokio::task::JoinSet::new();
            for member in self.routing.gateways().members().iter() {
                let (member, http) = (Arc::clone(member), Arc::clone(&http));
                checks.spawn(async move {
                    let rtt = probe(&http.1, member.address()).await;
                    (member, rtt)
                });
            }
            while let Some(Ok((member, rtt))) = checks.join_next().await {
                if let Some(rtt_us) = rtt {
                    member.record_rtt(rtt_us);
                }
                self.record(&member, rtt.is_some());
            }
        }
    }
}

async fn probe(http: &HttpsClient, address: &str) -> Option<u64> {
    let request = Request::get(format!("https://{address}{HEALTH_PATH}"))
        .header(header::HOST, "opngw-edge")
        .body(full(Bytes::new()))
        .ok()?;
    let started = Instant::now();
    match tokio::time::timeout(CHECK_TIMEOUT, http.request(request)).await {
        Ok(Ok(response)) if response.status() == StatusCode::OK => {
            Some(u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX))
        }
        _ => None,
    }
}

/// A bound, not yet running edge node.
#[derive(Debug)]
pub struct EdgeServer {
    listener: TcpListener,
    h3: Option<quinn::Endpoint>,
    dns: Option<crate::dns::DnsListener>,
    /// Inbound mail (ADR-0111).
    smtp: Option<crate::mail::SmtpServer>,
    http: Option<TcpListener>,
    /// Taken when the edge starts.
    admin: Option<TcpListener>,
    tls: Arc<rustls::ServerConfig>,
    routing: Arc<Routing>,
    metrics: Arc<Metrics>,
    sync: SyncClientConfig,
    limits: Limits,
    balancers: Balancers,
    steering: SteeringConfig,
    geoip: Option<Arc<crate::geoip::GeoIp>>,
    /// STUN/TURN relay (ADR-0154); the listeners are taken when the edge starts.
    turn: Option<(
        Arc<crate::turn::TurnServer>,
        Option<crate::turn::TurnListeners>,
    )>,
}

impl EdgeServer {
    /// Loads the default certificate and binds the listeners.
    ///
    /// # Errors
    ///
    /// Returns an error if TLS material is invalid or a listener cannot be bound.
    pub async fn bind(config: &EdgeConfig) -> Result<Self, ServerError> {
        let metrics = Arc::new(Metrics::default());
        let routing = Arc::new(Routing::for_edge(Arc::clone(&metrics)));
        let tls = crate::tls::server_config(
            &config.listener.tls,
            Arc::clone(routing.listener()),
            Arc::default(),
        )?;
        let geoip = if config.steering.geoip_databases.is_empty() {
            None
        } else {
            Some(Arc::new(
                crate::geoip::GeoIp::open(&config.steering.geoip_databases)
                    .map_err(ServerError::GeoIp)?,
            ))
        };
        let listener = crate::server::bind(&config.listener.address).await?;
        let h3 = if config.listener.http3 {
            let udp_addr = listener.local_addr().map_err(|source| ServerError::Bind {
                address: config.listener.address.clone(),
                source,
            })?;
            Some(crate::h3_server::bind(udp_addr, &tls, &config.limits)?)
        } else {
            None
        };
        let dns = match &config.dns {
            Some(cfg) => Some(crate::dns::DnsListener::bind(cfg).await?),
            None => None,
        };
        let smtp = match &config.smtp {
            Some(cfg) => {
                let checker = crate::mail::auth::Checker::system(&cfg.hostname).map_err(|e| {
                    ServerError::Bind {
                        address: cfg.address.clone(),
                        source: std::io::Error::other(e),
                    }
                })?;
                let inbound = Arc::new(crate::mail::client::ControlInbound::new(
                    config.sync.clone(),
                ));
                Some(
                    crate::mail::SmtpServer::bind(cfg, &tls, inbound, Arc::new(checker))
                        .await
                        .map_err(|source| ServerError::Bind {
                            address: cfg.address.clone(),
                            source,
                        })?,
                )
            }
            None => None,
        };
        let turn = match &config.turn {
            Some(cfg) => {
                let listeners = crate::turn::TurnListeners::bind(cfg)
                    .await
                    .map_err(|(address, source)| ServerError::Bind { address, source })?;
                let server = crate::turn::TurnServer::new(
                    cfg.clone(),
                    Arc::clone(routing.turn()),
                    Arc::clone(routing.secrets()),
                );
                Some((server, Some(listeners)))
            }
            None => None,
        };
        Ok(Self {
            turn,
            listener,
            h3,
            dns,
            smtp,
            http: match &config.listener.http_address {
                Some(address) => Some(crate::server::bind(address).await?),
                None => None,
            },
            admin: Some(crate::server::bind(&config.admin.address).await?),
            tls,
            routing,
            metrics,
            sync: config.sync.clone(),
            limits: config.limits.clone(),
            balancers: Balancers {
                trusted: config.listener.trusted_proxies.clone().into(),
                proxy_protocol: config.listener.proxy_protocol.clone().into(),
            },
            steering: config.steering.clone(),
            geoip,
        })
    }

    /// Address of the public HTTPS listener.
    ///
    /// # Errors
    ///
    /// Returns an error if the socket address cannot be determined.
    pub fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.listener.local_addr()
    }

    /// Address of the public HTTP/3 (QUIC/UDP) listener, if enabled.
    #[must_use]
    pub fn http3_addr(&self) -> Option<SocketAddr> {
        self.h3.as_ref().and_then(|ep| ep.local_addr().ok())
    }

    /// Address of the authoritative DNS listener (UDP/TCP), if configured.
    #[must_use]
    pub fn dns_addr(&self) -> Option<SocketAddr> {
        self.dns.as_ref().and_then(|d| d.local_addr().ok())
    }

    /// Address of the inbound SMTP listener, if configured.
    #[must_use]
    pub fn smtp_addr(&self) -> Option<SocketAddr> {
        self.smtp.as_ref().and_then(|s| s.local_addr().ok())
    }

    /// Addresses of the STUN/TURN listeners (UDP, TCP, TLS), if configured.
    #[must_use]
    pub fn turn_addrs(
        &self,
    ) -> Option<(Option<SocketAddr>, Option<SocketAddr>, Option<SocketAddr>)> {
        let listeners = self.turn.as_ref()?.1.as_ref()?;
        Some((
            listeners.udp_addr(),
            listeners.tcp_addr(),
            listeners.tls_addr(),
        ))
    }

    /// Address of the admin listener.
    ///
    /// # Errors
    ///
    /// Returns an error if the socket address cannot be determined.
    pub fn admin_addr(&self) -> std::io::Result<SocketAddr> {
        self.admin
            .as_ref()
            .ok_or_else(|| std::io::Error::other("edge already running"))?
            .local_addr()
    }

    /// The routing state (gateways, certificates; for tests).
    #[must_use]
    pub fn routing(&self) -> Arc<Routing> {
        Arc::clone(&self.routing)
    }

    /// Starts the sync client, the gateway checks and the HTTP and admin listeners.
    fn spawn_background(
        &mut self,
        edge: &Arc<Edge>,
        stop: &watch::Receiver<bool>,
    ) -> Vec<tokio::task::JoinHandle<()>> {
        let mut tasks = vec![
            tokio::spawn(crate::sync::run(
                self.sync.clone(),
                Arc::clone(&self.routing),
                crate::sync::Advertise::default(),
                stop.clone(),
            )),
            tokio::spawn(Arc::clone(edge).check(stop.clone())),
        ];
        if let Some(dns) = self.dns.take() {
            tasks.push(tokio::spawn(
                dns.serve(Arc::clone(&self.routing), stop.clone()),
            ));
        }
        if let Some(smtp) = self.smtp.take() {
            tasks.push(tokio::spawn(smtp.serve(stop.clone())));
        }
        if let Some((server, listeners)) = &mut self.turn
            && let Some(listeners) = listeners.take()
        {
            tasks.push(tokio::spawn(Arc::clone(server).serve(
                listeners,
                Arc::clone(&self.tls),
                stop.clone(),
            )));
        }
        if let Some(http) = self.http.take() {
            tasks.push(tokio::spawn(crate::server::serve_http(
                http,
                Arc::clone(&self.routing),
                stop.clone(),
            )));
        }
        if let Some(admin) = self.admin.take() {
            let routing = Arc::clone(&self.routing);
            tasks.push(tokio::spawn(crate::server::serve_admin(
                admin,
                Arc::clone(&self.metrics),
                // Without its node certificate the edge cannot reach a gateway (mTLS) and would
                // answer `no_node_identity`; gateways start out healthy before the first check.
                move || {
                    routing.is_ready()
                        && routing.node_identity().key().is_some()
                        && routing.gateways().any_healthy()
                },
                stop.clone(),
            )));
        }
        if let Some(endpoint) = self.h3.take() {
            let edge = Arc::clone(edge);
            tasks.push(tokio::spawn(crate::h3_server::serve(
                endpoint,
                self.limits.clone(),
                Arc::clone(&self.metrics),
                Arc::clone(&self.balancers.trusted),
                move |req, peer, _cert| {
                    let edge = Arc::clone(&edge);
                    let req = req.map(|b| b.map_err(Into::into).boxed());
                    async move { edge.handle_body(req, peer).await }
                },
                stop.clone(),
            )));
        }
        tasks
    }

    /// Serves until `shutdown` completes, then drains open connections (at most 30 s).
    #[allow(clippy::too_many_lines)] // the accept loop, with TURN on this listener (ADR-0154)
    pub async fn run(mut self, shutdown: impl Future<Output = ()>) {
        let (stop_tx, stop_rx) = watch::channel(false);
        let edge = Arc::new(Edge::with_steering(
            Arc::clone(&self.routing),
            Arc::clone(&self.metrics),
            &self.limits,
            self.steering.clone(),
            self.geoip.clone(),
        ));
        let h3_port = self.http3_addr().map(|a| a.port());
        let tasks = self.spawn_background(&edge, &stop_rx);

        let builder = crate::server::connection_builder(&self.limits);
        let acceptor = TlsAcceptor::from(Arc::clone(&self.tls));
        let graceful = GracefulShutdown::new();
        let connections = Arc::new(Semaphore::new(self.limits.max_connections));
        let per_client = crate::connlimit::PerClient::new(self.limits.max_connections_per_ip);
        if let Ok(address) = self.listener.local_addr() {
            tracing::info!(%address, "edge listening");
        }
        tokio::pin!(shutdown);
        loop {
            let (stream, peer) = tokio::select! {
                accepted = self.listener.accept() => match accepted {
                    Ok(accepted) => accepted,
                    Err(err) => {
                        tracing::warn!(error = %err, "accept failed");
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        continue;
                    }
                },
                () = &mut shutdown => break,
            };
            let Ok(permit) = Arc::clone(&connections).try_acquire_owned() else {
                self.metrics.connection_rejected();
                continue;
            };
            let _ = stream.set_nodelay(true);
            let (acceptor, edge, metrics) = (
                acceptor.clone(),
                Arc::clone(&edge),
                Arc::clone(&self.metrics),
            );
            let (builder, watcher) = (builder.clone(), graceful.watcher());
            let (balancers, per_client) = (self.balancers.clone(), per_client.clone());
            let timeout = self.limits.header_timeout();
            // TURN over TLS on this listener (ADR-0154 §1).
            let turn = self
                .turn
                .as_ref()
                .filter(|(server, _)| server.on_https())
                .map(|(server, _)| Arc::clone(server));
            tokio::spawn(async move {
                let mut stream = stream;
                let Some((peer, slot)) = balancers
                    .admit(&mut stream, peer, &per_client, &metrics, timeout)
                    .await
                else {
                    return;
                };
                // Held by the connection and by every WebSocket it opens.
                let guard = crate::upgrade::ConnectionGuard::new((permit, slot));
                let tls = match tokio::time::timeout(timeout, acceptor.accept(stream)).await {
                    Ok(Ok(tls)) if !crate::server::acme_validation(&tls) => tls,
                    Ok(Ok(_)) => return,
                    _ => return metrics.tls_failure(),
                };
                let Some(tls) = turn_or_http(turn, tls, peer, timeout).await else {
                    return;
                };
                metrics.connection_opened();
                let trusted = balancers.trusted;
                let service = tower::service_fn(move |mut request: Request<Incoming>| {
                    let edge = Arc::clone(&edge);
                    request.extensions_mut().insert(guard.clone());
                    let client =
                        crate::forwarded::forwarded_client(request.headers(), peer, &trusted);
                    async move {
                        let mut resp = edge.handle(request, client).await;
                        if let Some(port) = h3_port {
                            crate::h3_server::insert_alt_svc(resp.headers_mut(), port);
                        }
                        Ok::<_, Infallible>(resp)
                    }
                });
                let connection = builder.serve_connection_with_upgrades(
                    TokioIo::new(tls),
                    TowerToHyperService::new(service),
                );
                if let Err(err) = watcher.watch(connection).await {
                    tracing::debug!(error = %err, "connection closed with error");
                }
                metrics.connection_closed();
            });
        }

        drop(self.listener);
        self.routing.drain();
        tracing::info!("shutting down, draining connections");
        if tokio::time::timeout(DRAIN_TIMEOUT, graceful.shutdown())
            .await
            .is_err()
        {
            tracing::warn!("drain timeout reached, closing remaining connections");
        }
        let _ = stop_tx.send(true);
        for task in tasks {
            let _ = task.await;
        }
        tracing::info!("edge stopped");
    }
}

/// TURN over TLS on the HTTPS listener (ADR-0154 §1): a connection without ALPN whose first byte
/// starts a STUN message is served by the relay (`None` once it ends); any other comes back with
/// the byte read put back in front.
async fn turn_or_http(
    turn: Option<Arc<crate::turn::TurnServer>>,
    mut tls: tokio_rustls::server::TlsStream<tokio::net::TcpStream>,
    peer: SocketAddr,
    timeout: Duration,
) -> Option<crate::turn::Rewind<tokio_rustls::server::TlsStream<tokio::net::TcpStream>>> {
    let Some(turn) = turn.filter(|_| tls.get_ref().1.alpn_protocol().is_none()) else {
        return Some(crate::turn::Rewind::new(Vec::new(), tls));
    };
    match tokio::time::timeout(timeout, crate::turn::sniff(&mut tls)).await {
        Ok(Ok((true, first))) => {
            let local = tls.get_ref().0.local_addr().unwrap_or(peer);
            let stream = crate::turn::Rewind::new(first, tls);
            turn.serve_stream(stream, local, peer, crate::turn::Transport::Tls)
                .await;
            None
        }
        Ok(Ok((false, first))) => Some(crate::turn::Rewind::new(first, tls)),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use opngw_core::snapshot::NodeEndpoint;

    fn trust(gateways: &[(&str, &str, Option<&str>)], edges: &[(&str, &str)]) -> NodeTrust {
        let mut endpoints: Vec<NodeEndpoint> = gateways
            .iter()
            .map(|(id, address, region)| NodeEndpoint {
                id: (*id).into(),
                role: NodeRole::Gateway,
                region: region.map(Into::into),
                address: Some((*address).into()),
            })
            .collect();
        endpoints.extend(edges.iter().map(|(id, region)| NodeEndpoint {
            id: (*id).into(),
            role: NodeRole::Edge,
            region: Some((*region).into()),
            address: None,
        }));
        NodeTrust {
            ca_pem: String::new(),
            edges: edges.iter().map(|(id, _)| (*id).into()).collect(),
            gateways: gateways.iter().map(|(id, ..)| (*id).into()).collect(),
            endpoints,
        }
    }

    fn picks(gateways: &Gateways, n: usize) -> Vec<String> {
        (0..n)
            .map(|_| gateways.pick().map_or("-".into(), |m| m.id().to_owned()))
            .collect()
    }

    #[test]
    fn pinned_hosts_by_exact_name_and_longest_suffix() {
        let route = |host: Option<&str>, region: Option<&str>| {
            serde_json::from_value::<opngw_core::config::RouteConfig>(serde_json::json!({
                "host": host, "prefix": "/", "pool": "p", "region": region,
            }))
            .unwrap()
        };
        let hosts = PinnedHosts::from_routes(&[
            route(Some("api.example.com"), Some("eu")),
            route(Some("*.example.com"), Some("us")),
            route(Some("*.shop.example.com"), Some("eu")),
            route(Some("open.example.org"), None),
        ]);
        assert_eq!(
            hosts.region("API.example.com").map(String::as_str),
            Some("eu")
        );
        assert_eq!(
            hosts.region("x.example.com").map(String::as_str),
            Some("us")
        );
        assert_eq!(
            hosts.region("a.shop.example.com").map(String::as_str),
            Some("eu")
        );
        assert_eq!(hosts.region("open.example.org"), None);
    }

    #[test]
    fn prefers_healthy_gateways_of_the_own_region() {
        let metrics = Metrics::default();
        let gateways = Gateways::default();
        assert!(gateways.pick().is_none());
        gateways.set(
            Some(&trust(
                &[
                    ("a", "10.0.0.1:8444", Some("eu")),
                    ("b", "10.0.0.2:8444", Some("eu")),
                    ("c", "10.0.1.1:8444", Some("us")),
                ],
                &[("e1", "eu")],
            )),
            Some(&metrics),
        );
        // Without a known own region: all gateways.
        let mut all = picks(&gateways, 3);
        all.sort();
        assert_eq!(all, ["a", "b", "c"]);
        gateways.set_own("e1");
        assert_eq!(picks(&gateways, 4).iter().filter(|p| *p == "c").count(), 0);

        // Both local gateways fail twice: the other region takes over.
        for m in gateways.members().iter().filter(|m| m.id() != "c") {
            m.record(false, &metrics);
            m.record(false, &metrics);
        }
        assert_eq!(picks(&gateways, 2), ["c", "c"]);
        assert!(gateways.any_healthy());

        // A new snapshot keeps the health of unchanged gateways and drops removed ones.
        gateways.set(
            Some(&trust(
                &[
                    ("a", "10.0.0.1:8444", Some("eu")),
                    ("d", "10.0.0.4:8444", Some("eu")),
                ],
                &[("e1", "eu")],
            )),
            Some(&metrics),
        );
        assert_eq!(picks(&gateways, 2), ["d", "d"]);
        gateways.set(None, Some(&metrics));
        assert!(!gateways.any_healthy());
    }

    #[test]
    fn geo_and_latency_steering_picks_mapped_and_fastest_regions() {
        let metrics = Metrics::default();
        let gateways = Gateways::default();
        gateways.set(
            Some(&trust(
                &[
                    ("eu-fast", "10.0.0.1:8444", Some("eu")),
                    ("eu-slow", "10.0.0.2:8444", Some("eu")),
                    ("us-fast", "10.0.1.1:8444", Some("us")),
                ],
                &[("e1", "eu")],
            )),
            Some(&metrics),
        );
        for m in gateways.members().iter() {
            match m.id() {
                "eu-fast" => m.record_rtt(15_000),
                "eu-slow" => m.record_rtt(65_000),
                "us-fast" => m.record_rtt(4_000),
                _ => {}
            }
        }
        let mut geo_regions = HashMap::new();
        geo_regions.insert("DE".to_owned(), "eu".to_owned());
        geo_regions.insert("US".to_owned(), "us".to_owned());
        let steering = SteeringConfig {
            policy: SteeringPolicy::GeoLatency,
            geo_regions,
            geoip_databases: Vec::new(),
        };

        // German client steers to `eu`, picking the faster `eu-fast` over `eu-slow`.
        let (picked, reason) = gateways.pick_steered(None, Some("DE"), &steering).unwrap();
        assert_eq!((picked.id(), reason), ("eu-fast", "geo"));

        // US client steers to `us`.
        let (picked, reason) = gateways.pick_steered(None, Some("US"), &steering).unwrap();
        assert_eq!((picked.id(), reason), ("us-fast", "geo"));

        // Unmapped country falls back to global lowest latency (`us-fast` at 4 ms).
        let (picked, reason) = gateways.pick_steered(None, Some("JP"), &steering).unwrap();
        assert_eq!((picked.id(), reason), ("us-fast", "latency"));

        // Pinned tenant overrides geo & latency steering (ADR-0042).
        let (picked, reason) = gateways
            .pick_steered(Some("eu"), Some("US"), &steering)
            .unwrap();
        assert_eq!((picked.id(), reason), ("eu-fast", "pinned"));
    }
}
