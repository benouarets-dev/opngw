//! The active routing configuration and its atomic replacement (PLAN §3.3, §3.5).
//!
//! A new configuration is built completely (pools, router, health checks) and then swapped in one
//! step; requests that already hold the old router finish with it.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use arc_swap::ArcSwap;
use opngw_core::config::{LocalManagementConfig, PoolConfig, UpstreamProtocol};
use opngw_core::firewall::WafMode;
use opngw_core::snapshot::RoutingSnapshot;
use tokio::sync::watch;

use crate::auth::AuthTables;
use crate::auth::IdpClients;
use crate::auth::introspect::Secrets;
use crate::certs::ListenerCerts;
use crate::metrics::Metrics;
use crate::nodeid::{NodeIdentity, Peers};
use crate::pool::Pool;
use crate::router::Router;
use crate::upstream::Upstream;

/// One generation of pools and the stop signal of its health checks.
#[derive(Debug)]
struct Generation {
    pools: Vec<Arc<Pool>>,
    stop: watch::Sender<bool>,
}

/// Router and authentication tables of one configuration version, swapped together.
#[derive(Debug, Default)]
pub struct Active {
    /// Routes.
    pub router: Router,
    local_management: Option<Arc<(String, Router)>>,
    /// API keys, directories and identity keys.
    pub auth: AuthTables,
    /// Custom firewall rules of all tenants.
    pub firewall: crate::firewall::Firewall,
    /// Compiled OpenAPI documents by id, with their mode.
    pub schemas: HashMap<String, (Arc<opngw_waf::openapi::Spec>, WafMode)>,
}

impl Active {
    pub(crate) fn router_for_host(&self, host: Option<&str>) -> &Router {
        match self.local_management.as_deref() {
            Some((reserved, router)) if host == Some(reserved.as_str()) => router,
            _ => &self.router,
        }
    }
}

fn build_pool(config: &PoolConfig) -> Pool {
    Pool::new(&config.name, &config.targets)
        .with_tls(config.tls)
        .with_tls_name(config.tls_name.clone())
        .with_breaker(config.circuit_breaker)
        .with_slow_start(config.slow_start_ms)
        .with_http2(config.protocol == UpstreamProtocol::Http2)
        .with_wake(config.wake)
        .with_isolate_host(config.isolate_host.clone())
}

/// Compiles the OpenAPI documents of a snapshot; documents that do not compile (the control plane
/// checks them before deploying) are left out with an error log, so their routes are not validated.
fn compile_schemas(
    schemas: &[opngw_core::firewall::SchemaConfig],
) -> HashMap<String, (Arc<opngw_waf::openapi::Spec>, WafMode)> {
    schemas
        .iter()
        .filter(|s| s.mode != WafMode::Off)
        .filter_map(|s| match opngw_waf::openapi::Spec::compile(&s.document) {
            Ok(spec) => Some((s.id.clone(), (Arc::new(spec), s.mode))),
            Err(err) => {
                tracing::error!(schema = %s.id, error = %err, "OpenAPI document does not compile; not validated");
                None
            }
        })
        .collect()
}

/// Holds the routing configuration currently in effect.
#[derive(Debug)]
pub struct Routing {
    active: ArcSwap<Active>,
    local_management: Option<Arc<(String, Router)>>,
    idp: IdpClients,
    node_identity: Arc<NodeIdentity>,
    peers: Arc<Peers>,
    events: crate::events::Events,
    traffic: crate::events::Traffic,
    sampler: crate::sampler::TrafficSampler,
    discovery: crate::discovery::ApiDiscovery,
    scripts: crate::scripts::ScriptInventory,
    cache: crate::cache::ResponseCache,
    quotas: crate::quota::Quotas,
    usage: crate::usage::VersionCounts,
    /// Requests and bytes per tenant and day (ADR-0110).
    tenant_usage: Arc<crate::usage::TenantCounts>,
    /// Requests per application component and minute (ADR-0158).
    app_metrics: crate::app_metrics::AppCounts,
    /// Logs of tenants pinned to this gateway's region (with `[sync]` only).
    regional: Option<crate::regional::RegionalLogs>,
    upstream: Arc<Upstream>,
    listener: Arc<ListenerCerts>,
    consumer_clients: Arc<crate::mtls::ConsumerClients>,
    challenges: ArcSwap<HashMap<String, String>>,
    generation: Mutex<Option<Generation>>,
    metrics: Arc<Metrics>,
    version: AtomicU64,
    ready: AtomicBool,
    /// Shutting down: probes report "not ready" so balancers and edges move away while open
    /// connections drain.
    draining: AtomicBool,
    gateways: Arc<crate::edge::Gateways>,
    /// Per-host adaptive L7 `DDoS` policies applied at the edge tier (M12).
    edge_ddos: ArcSwap<crate::ddos::EdgeDdosPolicies>,
    /// Tiered L1 cache policies applied at the edge tier (M13).
    edge_cache: ArcSwap<crate::cache::EdgeCachePolicies>,
    /// Public identity keys of all cluster nodes (used by edges to verify clearance cookies).
    identity_keys: ArcSwap<Vec<opngw_core::auth::IdentityKey>>,
    /// Compiled authoritative DNS zones (M14).
    dns_zones: ArcSwap<crate::dns::DnsZones>,
    /// Lock-free index of active target pools by name (used by health-based DNS records, M14).
    pool_index: ArcSwap<HashMap<String, Arc<Pool>>>,
    /// Standalone PostgreSQL databases by host (ADR-0081).
    bindings: Arc<crate::bindings::Routes>,
    /// Hosts with `/cdn-cgi/image/` URL transformations (ADR-0131 §3).
    image_hosts: ArcSwap<HashMap<String, Arc<opngw_core::snapshot::ImageHost>>>,
    /// Pools of sleeping components: activity, held requests, wake requests (ADR-0085).
    wakes: Arc<crate::wake::Wakes>,
    /// Requests in flight by isolate host (ADR-0086 addendum 2026-12-08).
    host_limits: Arc<crate::host_limit::HostLimits>,
    /// TURN keys of the snapshot and relayed traffic not yet reported (ADR-0154).
    turn: Arc<crate::turn::TurnState>,
    /// Edge node: only certificates and node trust apply, no routes or target pools.
    edge: bool,
}

impl Routing {
    /// Empty routing (every request answers 404) that is not ready yet.
    #[must_use]
    pub fn new(metrics: Arc<Metrics>) -> Self {
        Self {
            active: ArcSwap::from_pointee(Active::default()),
            local_management: None,
            idp: IdpClients::new(&[]),
            node_identity: Arc::default(),
            peers: Arc::default(),
            events: crate::events::Events::new(crate::events::CAPACITY),
            traffic: crate::events::Traffic::new(crate::events::TRAFFIC_CAPACITY),
            sampler: crate::sampler::TrafficSampler::default(),
            discovery: crate::discovery::ApiDiscovery::default(),
            scripts: crate::scripts::ScriptInventory::default(),
            cache: crate::cache::ResponseCache::default(),
            quotas: crate::quota::Quotas::default(),
            usage: crate::usage::VersionCounts::default(),
            tenant_usage: Arc::default(),
            app_metrics: crate::app_metrics::AppCounts::default(),
            regional: None,
            upstream: Arc::new(Upstream::new(256)),
            listener: Arc::new(ListenerCerts::default()),
            consumer_clients: Arc::default(),
            challenges: ArcSwap::from_pointee(HashMap::new()),
            generation: Mutex::new(None),
            metrics,
            version: AtomicU64::new(0),
            ready: AtomicBool::new(false),
            draining: AtomicBool::new(false),
            gateways: Arc::default(),
            edge_ddos: ArcSwap::from_pointee(crate::ddos::EdgeDdosPolicies::default()),
            edge_cache: ArcSwap::from_pointee(crate::cache::EdgeCachePolicies::default()),
            identity_keys: ArcSwap::from_pointee(Vec::new()),
            dns_zones: ArcSwap::from_pointee(crate::dns::DnsZones::default()),
            bindings: Arc::default(),
            image_hosts: ArcSwap::from_pointee(HashMap::new()),
            pool_index: ArcSwap::from_pointee(HashMap::new()),
            wakes: Arc::default(),
            host_limits: Arc::default(),
            turn: Arc::default(),
            edge: false,
        }
    }

    pub(crate) fn with_local_management(
        mut self,
        config: &LocalManagementConfig,
    ) -> Result<Self, String> {
        let pools: HashMap<&str, Arc<Pool>> = config
            .pools
            .iter()
            .map(|pool| (pool.name.as_str(), Arc::new(build_pool(pool))))
            .collect();
        let router = Router::new(&config.routes, |name| {
            pools
                .get(name)
                .map_or_else(|| Arc::new(Pool::new(name, &[])), Arc::clone)
        })?;
        self.local_management = Some(Arc::new((config.host.clone(), router)));
        Ok(self)
    }

    /// Routing of an edge node: snapshots update certificates, node trust and the gateways to
    /// forward to; routes and pools are left to the gateways.
    #[must_use]
    pub fn for_edge(metrics: Arc<Metrics>) -> Self {
        Self {
            edge: true,
            ..Self::new(metrics)
        }
    }

    /// The TURN keys of the snapshot and the relay's meter (ADR-0154).
    #[must_use]
    pub fn turn(&self) -> &Arc<crate::turn::TurnState> {
        &self.turn
    }

    /// Gateways an edge forwards to (from the snapshot's node endpoints).
    #[must_use]
    pub fn gateways(&self) -> &Arc<crate::edge::Gateways> {
        &self.gateways
    }

    /// Adaptive L7 `DDoS` policies per host for edge nodes (M12).
    #[must_use]
    pub fn edge_ddos(&self) -> Arc<crate::ddos::EdgeDdosPolicies> {
        self.edge_ddos.load_full()
    }

    /// Tiered L1 cache policies for edge nodes (M13).
    #[must_use]
    pub fn edge_cache(&self) -> Arc<crate::cache::EdgeCachePolicies> {
        self.edge_cache.load_full()
    }

    /// Tenant-isolated HTTP response cache (L1 on edge, L2 on gateway; M13).
    #[must_use]
    pub const fn cache(&self) -> &crate::cache::ResponseCache {
        &self.cache
    }

    /// Public node identity keys from the active snapshot.
    #[must_use]
    pub fn identity_keys(&self) -> Arc<Vec<opngw_core::auth::IdentityKey>> {
        self.identity_keys.load_full()
    }

    /// Compiled authoritative DNS zones from the active snapshot (M14).
    #[must_use]
    pub fn dns_zones(&self) -> Arc<crate::dns::DnsZones> {
        self.dns_zones.load_full()
    }

    /// Healthy IP addresses of `pool` (or `"@gateways"` for healthy gateways), used for
    /// health-based DNS record resolution (M14). Returns `None` if the pool does not exist.
    #[must_use]
    pub fn healthy_pool_ips(&self, pool: &str) -> Option<Vec<std::net::IpAddr>> {
        if pool == "@gateways" {
            let members = self.gateways.members();
            if members.is_empty() {
                return None;
            }
            let ips = members
                .iter()
                .filter(|m| m.is_healthy())
                .filter_map(|m| parse_host_ip(m.address()))
                .collect();
            return Some(ips);
        }
        let index = self.pool_index.load();
        let found = index.get(pool)?;
        let ips = found
            .targets()
            .iter()
            .filter(|t| t.is_healthy() && !t.circuit_open())
            .filter_map(|t| parse_host_ip(t.address()))
            .collect();
        Some(ips)
    }

    /// The active pool `name`, if the snapshot has it.
    #[must_use]
    pub fn pool(&self, name: &str) -> Option<Arc<Pool>> {
        self.pool_index.load().get(name).cloned()
    }

    /// Pools of sleeping components (ADR-0085).
    #[must_use]
    pub fn wakes(&self) -> &Arc<crate::wake::Wakes> {
        &self.wakes
    }

    /// Requests in flight by isolate host (ADR-0086 addendum 2026-12-08).
    #[must_use]
    pub fn host_limits(&self) -> &Arc<crate::host_limit::HostLimits> {
        &self.host_limits
    }

    /// Whether this node is an edge load balancer (rather than a gateway).
    #[must_use]
    pub const fn is_edge(&self) -> bool {
        self.edge
    }

    /// Keeps the logs of tenants pinned to this gateway's region in `dir` (ADR-0042).
    #[must_use]
    pub fn with_regional_logs(mut self, dir: std::path::PathBuf) -> Self {
        self.regional = Some(crate::regional::RegionalLogs::new(dir));
        self
    }

    /// The regional log store, if this gateway has one.
    #[must_use]
    pub const fn regional(&self) -> Option<&crate::regional::RegionalLogs> {
        self.regional.as_ref()
    }

    /// Also trusts these CA certificates for identity provider endpoints (`idp_ca`).
    #[must_use]
    pub fn with_idp_ca(mut self, extra: &[rustls_pki_types::CertificateDer<'static>]) -> Self {
        let secrets = Arc::clone(&self.idp.secrets);
        self.idp = IdpClients {
            secrets,
            ..IdpClients::new(extra)
        };
        self
    }

    /// This node's identity certificate (node-to-node mTLS).
    #[must_use]
    pub fn node_identity(&self) -> &Arc<NodeIdentity> {
        &self.node_identity
    }

    /// Trust anchor and members for node-to-node mTLS, from the snapshot.
    #[must_use]
    pub fn peers(&self) -> &Arc<Peers> {
        &self.peers
    }

    /// Security events waiting for the next batch to the control plane.
    #[must_use]
    pub const fn events(&self) -> &crate::events::Events {
        &self.events
    }

    /// Bounded in-memory traffic sampler for rule simulation before activation (M11).
    #[must_use]
    pub const fn sampler(&self) -> &crate::sampler::TrafficSampler {
        &self.sampler
    }

    /// Bounded in-memory API discovery and schema learner (M11).
    #[must_use]
    pub const fn discovery(&self) -> &crate::discovery::ApiDiscovery {
        &self.discovery
    }

    /// Bounded in-memory client-side script inventory and CSP violation aggregator (M11).
    #[must_use]
    pub const fn scripts(&self) -> &crate::scripts::ScriptInventory {
        &self.scripts
    }

    /// Traffic records waiting for the next batch to the control plane.
    #[must_use]
    pub const fn traffic(&self) -> &crate::events::Traffic {
        &self.traffic
    }

    /// Quota counters (reported by the sync client).
    #[must_use]
    pub const fn quotas(&self) -> &crate::quota::Quotas {
        &self.quotas
    }

    /// Requests per API version (reported by the sync client).
    #[must_use]
    pub const fn usage(&self) -> &crate::usage::VersionCounts {
        &self.usage
    }

    /// Requests and bytes per tenant and day (ADR-0110).
    #[must_use]
    pub const fn tenant_usage(&self) -> &Arc<crate::usage::TenantCounts> {
        &self.tenant_usage
    }

    /// Requests per application component and minute (ADR-0158, reported by the sync client).
    #[must_use]
    pub const fn app_metrics(&self) -> &crate::app_metrics::AppCounts {
        &self.app_metrics
    }

    /// Introspection client secrets (filled by the sync client).
    #[must_use]
    pub fn secrets(&self) -> &Arc<Secrets> {
        &self.idp.secrets
    }

    /// Configuration for one request (kept for the whole request).
    #[must_use]
    pub fn current(&self) -> Arc<Active> {
        self.active.load_full()
    }

    /// TLS client for pools with mTLS.
    #[must_use]
    pub fn upstream(&self) -> &Arc<Upstream> {
        &self.upstream
    }

    /// Certificates of the public listener (SNI).
    #[must_use]
    pub fn listener(&self) -> &Arc<ListenerCerts> {
        &self.listener
    }

    /// The URL transformations of a host (lower case, without port; ADR-0131 §3).
    #[must_use]
    pub fn image_host(&self, host: &str) -> Option<Arc<opngw_core::snapshot::ImageHost>> {
        self.image_hosts.load().get(host).cloned()
    }

    /// Standalone PostgreSQL databases of the snapshot in effect (ADR-0081).
    #[must_use]
    pub fn bindings(&self) -> &Arc<crate::bindings::Routes> {
        &self.bindings
    }

    /// Client certificate trust store for API consumer mTLS (M11).
    #[must_use]
    pub fn consumer_clients(&self) -> Arc<crate::mtls::ConsumerClients> {
        Arc::clone(&self.consumer_clients)
    }

    /// Response to an ACME HTTP-01 challenge, if the token is pending.
    #[must_use]
    pub fn acme_response(&self, token: &str) -> Option<String> {
        self.challenges.load().get(token).cloned()
    }

    /// Version of the active configuration (0 = configuration file).
    #[must_use]
    pub fn version(&self) -> u64 {
        self.version.load(Ordering::Relaxed)
    }

    /// Whether a configuration has been activated and the node is not shutting down (drives
    /// `/readyz` and the health answer to edges).
    #[must_use]
    pub fn is_ready(&self) -> bool {
        self.ready.load(Ordering::Relaxed) && !self.draining.load(Ordering::Relaxed)
    }

    /// Marks the node as shutting down.
    pub fn drain(&self) {
        self.draining.store(true, Ordering::Relaxed);
    }

    /// Activates a validated configuration. Health state of targets that exist in the previous
    /// generation (same pool name and address) is carried over. Must run inside the Tokio runtime.
    ///
    /// # Errors
    /// Rejects invalid route CRS rules before applying any part of the snapshot.
    #[allow(clippy::too_many_lines)]
    pub fn apply(&self, snapshot: &RoutingSnapshot) -> Result<(), String> {
        let (version, pools, routes) = (snapshot.version, &snapshot.pools, &snapshot.routes);
        if self.edge {
            self.apply_node_parts(snapshot);
            self.version.store(version, Ordering::Relaxed);
            self.metrics.set_config_version(version);
            self.ready.store(true, Ordering::Relaxed);
            return Ok(());
        }
        let mut generation = self
            .generation
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let previous: HashMap<(&str, &str), &Arc<crate::pool::Target>> =
            generation.as_ref().map_or_else(HashMap::new, |g| {
                g.pools
                    .iter()
                    .flat_map(|p| {
                        p.targets()
                            .iter()
                            .map(move |t| ((p.name(), t.address()), t))
                    })
                    .collect()
            });

        let new_pools: Vec<Arc<Pool>> = pools
            .iter()
            .map(|config| {
                let pool = build_pool(config);
                for target in pool.targets() {
                    if let Some(old) = previous.get(&(config.name.as_str(), target.address())) {
                        target.carry_over(old);
                    }
                }
                Arc::new(pool)
            })
            .collect();
        drop(previous);

        let by_name: HashMap<&str, &Arc<Pool>> = new_pools.iter().map(|p| (p.name(), p)).collect();
        let table = Router::new(routes, |name| {
            by_name
                .get(name)
                .map_or_else(|| Arc::new(Pool::new(name, &[])), |p| Arc::clone(p))
        })?;
        self.apply_node_parts(snapshot);
        self.bindings
            .set(&snapshot.bindings, self.gateways.own_region());
        self.image_hosts.store(Arc::new(
            snapshot
                .image_hosts
                .iter()
                .map(|h| (h.host.to_ascii_lowercase(), Arc::new(h.clone())))
                .collect(),
        ));

        let (stop, stop_rx) = watch::channel(false);
        for (config, pool) in pools.iter().zip(&new_pools) {
            for target in pool.targets() {
                self.metrics
                    .set_target_health(pool.name(), target.address(), target.is_healthy());
                self.metrics
                    .set_circuit_open(pool.name(), target.address(), target.circuit_open());
            }
            if let Some(check) = &config.health_check {
                pool.spawn_health_checks(check, &self.metrics, &self.upstream, &stop_rx);
            }
        }
        if let Some(old) = generation.as_ref() {
            self.prune_removed_targets(&old.pools, &new_pools);
        }
        let previous = self.active.load_full();
        let auth = AuthTables::build(
            &snapshot.api_keys,
            &snapshot.directories,
            &snapshot.identity_keys,
            Some(&previous.auth),
            &self.idp,
        );
        self.active.store(Arc::new(Active {
            router: table,
            local_management: self.local_management.clone(),
            auth,
            firewall: crate::firewall::Firewall::build(
                &snapshot.rules,
                &snapshot.lists,
                &snapshot.waf,
            ),
            schemas: compile_schemas(&snapshot.schemas),
        }));
        self.pool_index.store(Arc::new(
            new_pools
                .iter()
                .map(|p| (p.name().to_owned(), Arc::clone(p)))
                .collect(),
        ));
        if let Some(old) = generation.replace(Generation {
            pools: new_pools,
            stop,
        }) {
            let _ = old.stop.send(true);
        }
        self.version.store(version, Ordering::Relaxed);
        self.metrics.set_config_version(version);
        self.ready.store(true, Ordering::Relaxed);
        self.wakes.applied();
        Ok(())
    }

    fn prune_removed_targets(&self, old_pools: &[Arc<Pool>], new_pools: &[Arc<Pool>]) {
        for pool in old_pools {
            for target in pool.targets() {
                let kept = new_pools.iter().any(|p| {
                    p.name() == pool.name()
                        && p.targets().iter().any(|t| t.address() == target.address())
                });
                if !kept {
                    self.metrics.remove_target(pool.name(), target.address());
                }
            }
        }
    }

    /// The parts every node role uses: TLS trust, ACME answers and node trust.
    fn apply_node_parts(&self, snapshot: &RoutingSnapshot) {
        if let Some(regional) = &self.regional {
            regional.set_retention(&snapshot.regional_retention);
        }
        self.upstream.set_trust(&snapshot.upstream_trust);
        self.consumer_clients.set(&snapshot.client_trust);
        self.listener().set_alpn_challenges(&snapshot.acme_tls_alpn);
        self.peers.set(snapshot.node_trust.as_ref());
        // Edges forward to these gateways; gateways share rate limit counts with them.
        self.gateways.set(
            snapshot.node_trust.as_ref(),
            self.edge.then_some(&*self.metrics),
        );
        self.gateways.set_pinned(&snapshot.routes);
        self.edge_ddos
            .store(Arc::new(crate::ddos::EdgeDdosPolicies::from_snapshot(
                &snapshot.routes,
                &snapshot.waf,
            )));
        self.edge_cache
            .store(Arc::new(crate::cache::EdgeCachePolicies::from_snapshot(
                &snapshot.routes,
            )));
        self.identity_keys
            .store(Arc::new(snapshot.identity_keys.clone()));
        self.turn.set(snapshot.turn.as_ref());
        self.dns_zones
            .store(Arc::new(crate::dns::DnsZones::from_configs(
                &snapshot.dns_zones,
            )));
        self.challenges.store(Arc::new(
            snapshot
                .acme_challenges
                .iter()
                .map(|c| (c.token.clone(), c.key_authorization.clone()))
                .collect(),
        ));
    }

    /// Stops all health checks (shutdown).
    pub fn stop(&self) {
        if let Some(generation) = self
            .generation
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
        {
            let _ = generation.stop.send(true);
        }
    }
}

fn parse_host_ip(address: &str) -> Option<std::net::IpAddr> {
    if let Ok(sock) = address.parse::<std::net::SocketAddr>() {
        return Some(sock.ip());
    }
    if let Ok(ip) = address.parse::<std::net::IpAddr>() {
        return Some(ip);
    }
    let host = address
        .strip_prefix('[')
        .and_then(|s| s.split_once(']').map(|(h, _)| h))
        .or_else(|| address.rsplit_once(':').map(|(h, _)| h))?;
    host.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    use opngw_core::auth::RouteAccess;
    use opngw_core::config::{PoolConfig, RouteConfig};

    fn snapshot(version: u64, pools: Vec<PoolConfig>, routes: Vec<RouteConfig>) -> RoutingSnapshot {
        RoutingSnapshot {
            version,
            pools,
            routes,
            api_keys: vec![],
            directories: vec![],
            identity_keys: vec![],
            upstream_trust: vec![],
            listener_certificates: Vec::new(),
            acme_challenges: Vec::new(),
            acme_tls_alpn: Vec::new(),
            rules: Vec::new(),
            lists: Vec::new(),
            waf: Vec::new(),
            schemas: Vec::new(),
            node_trust: None,
            regional_retention: Vec::new(),
            client_trust: Vec::new(),
            dns_zones: Vec::new(),
            bindings: Vec::new(),
            image_hosts: Vec::new(),
            turn: None,
        }
    }

    fn pool(name: &str, targets: &[&str]) -> PoolConfig {
        PoolConfig {
            name: name.into(),
            targets: targets.iter().map(|t| (*t).to_owned()).collect(),
            health_check: None,
            tls: false,
            tls_name: None,
            circuit_breaker: None,
            slow_start_ms: None,
            protocol: opngw_core::config::UpstreamProtocol::Http1,
            wake: false,
            restarting: false,
            isolate_host: None,
        }
    }

    fn route(prefix: &str, pool: &str) -> RouteConfig {
        RouteConfig {
            host: None,
            prefix: prefix.into(),
            pool: pool.into(),
            strip_prefix: false,
            access: RouteAccess {
                public: true,
                ..RouteAccess::default()
            },
            tenant: None,
            api: None,
            rate_limits: Vec::new(),
            quotas: Vec::new(),
            max_body_bytes: None,
            schema: None,
            crs: None,
            version: None,
            timeout_ms: None,
            retries: None,
            rewrite: None,
            cors: None,
            websockets: false,
            region: None,
            waiting_room: None,
            cache: None,
            wasm_plugins: Vec::new(),
            bucket: None,
            bucket_cors: Vec::new(),
        }
    }

    #[tokio::test]
    async fn local_management_routes_own_their_host_across_snapshots() {
        let management_host = "management.example";
        let mut console = route("/", "shared");
        console.host = Some(management_host.into());
        let routing = Routing::new(Arc::new(Metrics::default()))
            .with_local_management(&LocalManagementConfig {
                host: management_host.into(),
                pools: vec![pool("shared", &["127.0.0.1:3000"])],
                routes: vec![console],
            })
            .unwrap();

        for version in 1..=2 {
            let mut remote = route("/platform", "shared");
            remote.host = Some(management_host.into());
            routing
                .apply(&snapshot(
                    version,
                    vec![pool("shared", &["127.0.0.1:8080"])],
                    vec![remote, route("/", "shared")],
                ))
                .unwrap();
            let active = routing.current();
            for (host, expected) in [
                (management_host, "127.0.0.1:3000"),
                ("api.example", "127.0.0.1:8080"),
            ] {
                let selected = active
                    .router_for_host(Some(host))
                    .find(Some(host), "/platform")
                    .unwrap();
                assert_eq!(selected.pool.targets()[0].address(), expected);
            }
        }
    }

    #[tokio::test]
    async fn invalid_crs_preserves_active_snapshot() {
        let routing = Routing::new(Arc::new(Metrics::default()));
        let pools = vec![pool("p", &["10.0.0.1:80"])];
        routing
            .apply(&snapshot(1, pools.clone(), vec![route("/active", "p")]))
            .unwrap();
        let mut candidate = route("/candidate", "p");
        candidate.crs = Some(opngw_core::config::CrsConfig {
            rules: "SecInclude other.conf".into(),
            upstream: None,
            mode: WafMode::Block,
            paranoia: None,
            threshold: None,
        });
        let error = routing
            .apply(&snapshot(2, pools, vec![candidate]))
            .unwrap_err();
        assert!(error.contains("*/candidate: line 1"));
        assert_eq!(routing.version(), 1);
        let active = routing.current();
        assert!(active.router.find(None, "/active").is_some());
        assert!(active.router.find(None, "/candidate").is_none());
    }

    #[tokio::test]
    async fn swaps_atomically_and_keeps_health() {
        let routing = Routing::new(Arc::new(Metrics::default()));
        assert!(!routing.is_ready());
        routing
            .apply(&snapshot(
                1,
                vec![pool("p", &["10.0.0.1:80", "10.0.0.2:80"])],
                vec![route("/a", "p")],
            ))
            .unwrap();
        let old = routing.current();
        let target = &old.router.find(None, "/a").unwrap().pool.targets()[0];
        target.set_healthy(false);

        routing
            .apply(&snapshot(
                2,
                vec![pool("p", &["10.0.0.1:80", "10.0.0.3:80"])],
                vec![route("/b", "p")],
            ))
            .unwrap();
        assert_eq!(routing.version(), 2);
        let new = routing.current();
        assert!(new.router.find(None, "/a").is_none());
        let pool = &new.router.find(None, "/b").unwrap().pool;
        assert!(
            !pool.targets()[0].is_healthy(),
            "health of 10.0.0.1 carried over"
        );
        assert!(pool.targets()[1].is_healthy(), "new target starts healthy");
        assert!(
            old.router.find(None, "/a").is_some(),
            "in-flight requests keep the old router"
        );
    }
}
