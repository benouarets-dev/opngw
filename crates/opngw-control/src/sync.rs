//! Sync API (gRPC over TLS 1.3): pushes signed snapshots to the nodes and collects ACK/NACK.

use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, PoisonError};
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use opngw_core::delta;
use opngw_core::snapshot::RoutingSnapshot;
use opngw_pki::vault::Vault;
use opngw_pki::{KeySource, LeafRequest, Profile, export};
use opngw_proto::sync::sync_server::{Sync, SyncServer};
use opngw_proto::sync::{
    CertifyRequest, CertifyResponse, ConfigUpdate, Delta, DeltaCopy, DeltaOp, EventBatch,
    EventsResponse, IntrospectionSecretRequest, IntrospectionSecretResponse, JoinRequest,
    JoinResponse, ListenerKeyRequest, ListenerKeyResponse, Query, QueryAnswer, ReportRequest,
    ReportResponse, RotateRequest, RotateResponse, SubscribeRequest, TrafficBatch, TrafficResponse,
    UsageEntry, UsageReport, UsageTotals, delta_op,
};
use ring::digest::{SHA256, digest};
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, watch};
use tokio_rustls::TlsAcceptor;
use tokio_stream::wrappers::ReceiverStream;
use tonic::{Request, Response, Status};

use crate::auth::hash_token;
use crate::gateway::{Node, SignedSnapshot, SnapshotInput};
use crate::node_status::{HEARTBEAT, Heartbeat};
use crate::store::{AcmeStore, ConfigStore, PkiStore, StoredCert};
use opngw_core::auth::IdentityKey;

/// Ed25519 key that signs every snapshot.
pub struct Signer {
    key: Ed25519KeyPair,
}

impl std::fmt::Debug for Signer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Signer")
            .field("public_key", &self.public_key())
            .finish()
    }
}

impl Signer {
    /// Loads the PKCS#8 key, or creates it (mode 0600) on first start.
    ///
    /// # Errors
    ///
    /// Returns an error if the file cannot be read, written or parsed.
    pub fn load_or_create(path: &Path) -> Result<Self, String> {
        let pkcs8 = if path.exists() {
            std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?
        } else {
            let doc = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new())
                .map_err(|_| "cannot generate signing key".to_owned())?;
            if let Some(dir) = path.parent() {
                std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
            }
            write_private(path, doc.as_ref())?;
            tracing::warn!(path = %path.display(), "created a new sync signing key");
            doc.as_ref().to_vec()
        };
        let key = Ed25519KeyPair::from_pkcs8(&pkcs8).map_err(|e| format!("signing key: {e}"))?;
        Ok(Self { key })
    }

    /// Creates an in-memory key (tests).
    ///
    /// # Panics
    ///
    /// Panics if the system random number generator fails.
    #[must_use]
    pub fn ephemeral() -> Self {
        #[allow(clippy::expect_used)]
        let doc = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).expect("random");
        #[allow(clippy::expect_used)]
        let key = Ed25519KeyPair::from_pkcs8(doc.as_ref()).expect("generated key is valid");
        Self { key }
    }

    /// Public key (base64) that nodes pin in their configuration.
    #[must_use]
    pub fn public_key(&self) -> String {
        STANDARD.encode(self.key.public_key().as_ref())
    }

    /// Signs arbitrary bytes (audit checkpoints).
    #[must_use]
    pub fn sign_message(&self, message: &[u8]) -> Vec<u8> {
        self.key.sign(message).as_ref().to_vec()
    }

    /// Serializes and signs a snapshot.
    ///
    /// # Errors
    ///
    /// Returns an error if the snapshot cannot be serialized.
    pub fn sign(&self, snapshot: &RoutingSnapshot) -> Result<SignedSnapshot, String> {
        let bytes = snapshot.to_json().map_err(|e| e.to_string())?;
        Ok(SignedSnapshot {
            version: snapshot.version,
            sha256: digest(&SHA256, &bytes).as_ref().to_vec(),
            signature: self.key.sign(&bytes).as_ref().to_vec(),
            bytes,
        })
    }
}

#[cfg(unix)]
fn write_private(path: &Path, bytes: &[u8]) -> Result<(), String> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    file.write_all(bytes)
        .map_err(|e| format!("{}: {e}", path.display()))
}

#[cfg(not(unix))]
fn write_private(path: &Path, bytes: &[u8]) -> Result<(), String> {
    std::fs::write(path, bytes).map_err(|e| format!("{}: {e}", path.display()))
}

/// Upper bound of events in one batch (the node buffers at most 2 000).
const MAX_EVENTS: usize = 5_000;
/// Upper bound of traffic records in one batch (the node buffers at most 10 000).
const MAX_TRAFFIC: usize = 20_000;
/// Upper bound of version usage entries in one report (the gateway's buffer).
const MAX_VERSION_USAGE: usize = 10_000;

/// The application request counts of a usage report that the store takes (ADR-0158): pools of
/// application components only, minutes from the last [`crate::store::APP_REQUEST_MINUTE_DAYS`]
/// days up to five minutes ahead (clock skew), latency buckets only in the known layout.
fn app_requests(
    apps: &[opngw_proto::sync::AppRequests],
    now: i64,
) -> Vec<crate::store::AppRequestCount> {
    use opngw_core::app_metrics::{LATENCY_BUCKETS, MINUTE};
    let oldest = now - crate::store::APP_REQUEST_MINUTE_DAYS * 86_400;
    apps.iter()
        .filter(|a| {
            a.pool.starts_with("app-")
                && a.pool.len() <= 63
                && a.tenant.len() <= 64
                && a.minute.rem_euclid(MINUTE) == 0
                && (oldest..=now + 300).contains(&a.minute)
        })
        .map(|a| {
            let mut latency = [0; LATENCY_BUCKETS];
            if a.latency.len() == LATENCY_BUCKETS {
                latency.copy_from_slice(&a.latency);
            }
            crate::store::AppRequestCount {
                tenant: a.tenant.clone(),
                pool: a.pool.clone(),
                minute: a.minute,
                requests: a.requests,
                status: [a.status_2xx, a.status_3xx, a.status_4xx, a.status_5xx],
                duration_us: a.duration_us,
                latency,
            }
        })
        .collect()
}

/// Whether `day` is a UTC day label (`2026-11-24`).
fn is_day(day: &str) -> bool {
    day.len() == 10
        && day.bytes().enumerate().all(|(i, b)| {
            if i == 4 || i == 7 {
                b == b'-'
            } else {
                b.is_ascii_digit()
            }
        })
}

/// Versions kept in memory as delta bases (nodes further behind get the full snapshot).
const DELTA_HISTORY: usize = 16;

/// A computed delta; `None` if the full snapshot is the better choice.
type CachedDelta = Option<Arc<Vec<delta::Op>>>;

/// Staged rollout (ADR-0027): new versions go to the nodes of the canary regions first and to all
/// others once every connected canary node activated them and the bake time passed.
#[derive(Debug, Clone, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RolloutPolicy {
    /// Regions whose nodes receive new versions first.
    pub canary_regions: Vec<String>,
    /// Minimum time a version runs on the canaries before it is promoted.
    #[serde(default = "default_bake_seconds")]
    pub bake_seconds: u64,
}

const fn default_bake_seconds() -> u64 {
    60
}

/// A version waiting on the canaries.
#[derive(Debug, Clone, Copy)]
struct Candidate {
    version: u64,
    since: std::time::Instant,
    /// A canary node rejected it: no promotion until a newer version or a manual promotion.
    halted: bool,
}

/// Stage of the rollout (management API).
#[derive(Debug, Clone, serde::Serialize, utoipa::ToSchema)]
pub struct RolloutStatus {
    /// Version all nodes receive.
    pub stable_version: u64,
    /// Version on the canaries, waiting for promotion.
    pub candidate_version: Option<u64>,
    /// A canary node rejected the candidate.
    pub halted: bool,
    /// Seconds the candidate has been on the canaries.
    pub candidate_seconds: Option<u64>,
    /// Canary regions (empty: no staged rollout).
    pub canary_regions: Vec<String>,
    /// Bake time in seconds.
    pub bake_seconds: u64,
}

/// Fan-out of the current signed snapshot to all subscribed nodes.
#[derive(Debug)]
pub struct SyncHub {
    /// Version for all nodes.
    tx: watch::Sender<Option<Arc<SignedSnapshot>>>,
    /// Version for the canary nodes (equals `tx` without a candidate).
    canary_tx: watch::Sender<Option<Arc<SignedSnapshot>>>,
    policy: Option<RolloutPolicy>,
    candidate: std::sync::Mutex<Option<Candidate>>,
    /// Open subscriptions per node.
    connected: std::sync::Mutex<HashMap<uuid::Uuid, usize>>,
    /// Recent versions (delta bases), oldest first.
    history: std::sync::Mutex<std::collections::VecDeque<Arc<SignedSnapshot>>>,
    /// Deltas computed so far, per (base, version); `None` = full snapshot is smaller.
    deltas: std::sync::Mutex<HashMap<(u64, u64), CachedDelta>>,
    /// Real-time metrics from the reported traffic records (ADR-0041).
    live: crate::live::Live,
    /// Query streams of the gateways for regional logs (ADR-0042).
    regional: crate::regional::QueryRouter,
}

impl SyncHub {
    /// Creates the hub with the newest stored version.
    #[must_use]
    pub fn new(current: Option<SignedSnapshot>) -> Self {
        let current = current.map(Arc::new);
        Self {
            history: std::sync::Mutex::new(current.iter().cloned().collect()),
            canary_tx: watch::channel(current.clone()).0,
            tx: watch::channel(current).0,
            deltas: std::sync::Mutex::default(),
            policy: None,
            candidate: std::sync::Mutex::default(),
            connected: std::sync::Mutex::default(),
            live: crate::live::Live::default(),
            regional: crate::regional::QueryRouter::default(),
        }
    }

    /// Queries to the logs of pinned tenants on the gateways.
    #[must_use]
    pub const fn regional(&self) -> &crate::regional::QueryRouter {
        &self.regional
    }

    /// Real-time metrics per tenant, route and node.
    #[must_use]
    pub const fn live(&self) -> &crate::live::Live {
        &self.live
    }

    /// Rolls new versions out in stages.
    #[must_use]
    pub fn with_rollout(mut self, policy: Option<RolloutPolicy>) -> Self {
        self.policy = policy.filter(|p| !p.canary_regions.is_empty());
        self
    }

    /// Whether a node of `region` receives new versions first.
    #[must_use]
    pub fn is_canary(&self, region: Option<&str>) -> bool {
        self.policy
            .as_ref()
            .is_some_and(|p| region.is_some_and(|r| p.canary_regions.iter().any(|c| c == r)))
    }

    /// Nodes with an open sync stream on this instance.
    #[must_use]
    pub fn connected_nodes(&self) -> Vec<uuid::Uuid> {
        self.connected
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .keys()
            .copied()
            .collect()
    }

    /// Whether new versions are rolled out in stages.
    #[must_use]
    pub const fn staged(&self) -> bool {
        self.policy.is_some()
    }

    /// Follows a promotion decided by the instance that holds the jobs lease (ADR-0153 §2): the
    /// version `stable` goes to all nodes of this instance.
    pub fn follow_promotion(&self, stable: u64) {
        if self.stable_version() >= stable {
            return;
        }
        let Some(snapshot) = self.recent(stable) else {
            return;
        };
        {
            let mut candidate = self
                .candidate
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if candidate.is_some_and(|c| c.version <= stable) {
                *candidate = None;
            }
        }
        self.tx.send_replace(Some(snapshot));
        tracing::info!(
            version = stable,
            "rollout: promotion of another instance followed"
        );
    }

    /// Follows a halt decided by the instance that holds the jobs lease.
    pub fn follow_halt(&self, version: u64) {
        if let Some(c) = self
            .candidate
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_mut()
            .filter(|c| c.version == version)
        {
            c.halted = true;
        }
    }

    /// Makes the candidate the version of all nodes; returns it.
    pub fn promote(&self) -> Option<u64> {
        let candidate = self
            .candidate
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()?;
        let snapshot = self.canary_tx.borrow().clone();
        let snapshot = snapshot.filter(|s| s.version == candidate.version)?;
        self.tx.send_replace(Some(snapshot));
        tracing::info!(
            version = candidate.version,
            "rollout: version promoted to all nodes"
        );
        Some(candidate.version)
    }

    /// Decides on the candidate from the nodes' reports: promotes it once every connected canary
    /// node activated it and the bake time passed, halts it when one of them rejected it.
    pub fn evaluate(&self, nodes: &[Node]) -> Option<u64> {
        let policy = self.policy.as_ref()?;
        let candidate = (*self
            .candidate
            .lock()
            .unwrap_or_else(PoisonError::into_inner))?;
        if candidate.halted {
            return None;
        }
        let connected = self
            .connected
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let canaries: Vec<&Node> = nodes
            .iter()
            .filter(|n| {
                // Connected here or, with several instances, seen recently by another one
                // (ADR-0153 §3).
                n.approved
                    && (connected.contains_key(&n.id)
                        || n.last_seen_at.is_some_and(|seen| {
                            crate::clock::now() - seen < time::Duration::seconds(30)
                        }))
            })
            .filter(|n| self.is_canary(n.region.as_deref()))
            .collect();
        let version = i64::try_from(candidate.version).unwrap_or(i64::MAX);
        if canaries
            .iter()
            .any(|n| n.reported_version == Some(version) && n.report_ok == Some(false))
        {
            if let Some(c) = self
                .candidate
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .as_mut()
            {
                c.halted = true;
            }
            tracing::warn!(
                version = candidate.version,
                "rollout halted: a canary node rejected the version"
            );
            return None;
        }
        let activated = canaries
            .iter()
            .all(|n| n.reported_version.is_some_and(|v| v >= version) && n.report_ok == Some(true));
        if activated && candidate.since.elapsed().as_secs() >= policy.bake_seconds {
            if canaries.is_empty() {
                tracing::warn!(
                    version = candidate.version,
                    "rollout: no canary node connected, promoting after the bake time"
                );
            }
            return self.promote();
        }
        None
    }

    /// Stage of the rollout.
    #[must_use]
    pub fn status(&self) -> RolloutStatus {
        let candidate = *self
            .candidate
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        RolloutStatus {
            stable_version: self.tx.borrow().as_ref().map_or(0, |s| s.version),
            candidate_version: candidate.map(|c| c.version),
            halted: candidate.is_some_and(|c| c.halted),
            candidate_seconds: candidate.map(|c| c.since.elapsed().as_secs()),
            canary_regions: self
                .policy
                .as_ref()
                .map_or_else(Vec::new, |p| p.canary_regions.clone()),
            bake_seconds: self.policy.as_ref().map_or(0, |p| p.bake_seconds),
        }
    }

    /// Counts an open subscription of `node` until the guard is dropped.
    fn connect(self: &Arc<Self>, node: uuid::Uuid) -> Connected {
        *self
            .connected
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .entry(node)
            .or_default() += 1;
        Connected {
            hub: Arc::clone(self),
            node,
        }
    }

    /// Publishes a new version (ignored if it is not newer than the current one). With a rollout
    /// policy it goes to the canary nodes first.
    pub fn publish(&self, snapshot: SignedSnapshot) {
        let snapshot = Arc::new(snapshot);
        let published = self.canary_tx.send_if_modified(|current| {
            let newer = current
                .as_ref()
                .is_none_or(|c| snapshot.version > c.version);
            if newer {
                *current = Some(Arc::clone(&snapshot));
            }
            newer
        });
        if published {
            if self.policy.is_some() {
                *self
                    .candidate
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner) = Some(Candidate {
                    version: snapshot.version,
                    since: std::time::Instant::now(),
                    halted: false,
                });
                tracing::info!(
                    version = snapshot.version,
                    "rollout: version on the canary nodes"
                );
            } else {
                self.tx.send_replace(Some(Arc::clone(&snapshot)));
            }
            let mut history = self.history.lock().unwrap_or_else(PoisonError::into_inner);
            history.push_back(snapshot);
            while history.len() > DELTA_HISTORY {
                history.pop_front();
            }
            let oldest = history.front().map_or(0, |s| s.version);
            self.deltas
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .retain(|(base, _), _| *base >= oldest);
        }
    }

    /// Snapshot of a recent version (delta base).
    fn recent(&self, version: u64) -> Option<Arc<SignedSnapshot>> {
        self.history
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .find(|s| s.version == version)
            .cloned()
    }

    /// Delta from `base` to `target`, if it is clearly smaller than the full snapshot. Computed once
    /// per pair and shared by all nodes.
    fn delta(&self, base: &SignedSnapshot, target: &SignedSnapshot) -> Option<Arc<Vec<delta::Op>>> {
        let key = (base.version, target.version);
        if let Some(cached) = self
            .deltas
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&key)
        {
            return cached.clone();
        }
        let ops = delta::diff(&base.bytes, &target.bytes);
        let worth = delta::size(&ops) * 2 < target.bytes.len();
        let entry = worth.then(|| Arc::new(ops));
        self.deltas
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(key, entry.clone());
        entry
    }

    /// Newest published snapshot (on the canaries during a staged rollout).
    #[must_use]
    pub fn current(&self) -> Option<Arc<SignedSnapshot>> {
        self.canary_tx.borrow().clone()
    }

    /// Newest published version (on the canaries during a staged rollout).
    #[must_use]
    pub fn version(&self) -> u64 {
        self.canary_tx.borrow().as_ref().map_or(0, |s| s.version)
    }

    /// Version of the snapshot outside the canary regions (equal to [`Self::version`] unless a
    /// staged rollout is under way).
    #[must_use]
    pub fn stable_version(&self) -> u64 {
        self.tx.borrow().as_ref().map_or(0, |s| s.version)
    }

    fn subscribe(&self, canary: bool) -> watch::Receiver<Option<Arc<SignedSnapshot>>> {
        if canary {
            self.canary_tx.subscribe()
        } else {
            self.tx.subscribe()
        }
    }
}

/// An open subscription; removed from the hub on drop.
struct Connected {
    hub: Arc<SyncHub>,
    node: uuid::Uuid,
}

impl Drop for Connected {
    fn drop(&mut self) {
        let mut connected = self
            .hub
            .connected
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(count) = connected.get_mut(&self.node) {
            *count -= 1;
            if *count == 0 {
                connected.remove(&self.node);
            }
        }
    }
}

/// Promotes or halts staged versions from the nodes' reports until `stop` changes.
pub async fn rollout(
    hub: Arc<SyncHub>,
    store: Arc<dyn ConfigStore>,
    mut stop: watch::Receiver<bool>,
) {
    if hub.policy.is_none() {
        return;
    }
    let mut tick = tokio::time::interval(Duration::from_secs(2));
    loop {
        tokio::select! {
            _ = tick.tick() => {}
            _ = stop.changed() => return,
        }
        if hub.status().candidate_version.is_none() {
            continue;
        }
        match store.nodes().await {
            Ok(nodes) => {
                hub.evaluate(&nodes);
            }
            Err(err) => tracing::error!(error = %err, "rollout: cannot load nodes"),
        }
    }
}

/// gRPC implementation of the sync API.
#[derive(Debug)]
pub struct SyncService {
    store: Arc<dyn ConfigStore>,
    hub: Arc<SyncHub>,
    signer: Arc<Signer>,
    pki: Option<NodePki>,
    login: crate::gateway::LoginUpstream,
    runner: Option<crate::runner::RunnerService>,
    storage: Option<crate::storage::StorageService>,
    databases: Option<crate::databases::DatabaseService>,
    /// Hosted applications, for wake requests and activity of sleeping components (ADR-0085).
    scale: Option<Arc<crate::api::AppState>>,
}

/// What the sync API needs to issue node client certificates.
#[derive(Debug, Clone)]
pub struct NodePki {
    /// Certificate store.
    pub store: Arc<dyn PkiStore>,
    /// Vault with the CA keys.
    pub vault: Arc<Vault>,
    /// CRL distribution point and OCSP responder of the tenant CA.
    pub revocation: opngw_pki::Revocation,
    /// Public listener certificates (ACME) whose keys nodes may fetch.
    pub acme: Arc<dyn AcmeStore>,
}

/// Lifetime of node client certificates (renewed after two thirds).
const NODE_CLIENT_DAYS: i64 = 30;
/// Lifetime of node identities (renewed when a third is left, at most 30 days by profile).
const NODE_IDENTITY_DAYS: i64 = 14;
/// Age after which a node gets a new token.
const NODE_TOKEN_DAYS: i64 = 30;

/// The edge listener address of a gateway: the reported `host:port`, with the address of its
/// sync connection when the host is missing or unspecified. `None` without an edge listener.
fn edge_endpoint(reported: &str, remote: Option<std::net::SocketAddr>) -> Option<String> {
    let (host, port) = reported.trim().rsplit_once(':')?;
    let port: u16 = port.parse().ok().filter(|p| *p != 0)?;
    let host = host.trim_start_matches('[').trim_end_matches(']');
    let unspecified = host.is_empty()
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_unspecified());
    let host = if unspecified {
        remote?.ip().to_canonical().to_string()
    } else if host.len() <= 253
        && host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':'))
    {
        host.to_owned()
    } else {
        return None;
    };
    Some(if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    })
}

/// A valid node name from the name a joining node suggests (usually its host name).
fn node_name(suggested: &str) -> String {
    let mut name = String::new();
    for c in suggested.trim().to_ascii_lowercase().chars() {
        let c = if c.is_ascii_alphanumeric() { c } else { '-' };
        if !(c == '-' && (name.is_empty() || name.ends_with('-'))) {
            name.push(c);
        }
        if name.len() == 63 {
            break;
        }
    }
    let name = name.trim_end_matches('-');
    if name.is_empty() {
        "node".to_owned()
    } else {
        name.to_owned()
    }
}

impl SyncService {
    /// Creates the service.
    #[must_use]
    pub fn new(store: Arc<dyn ConfigStore>, hub: Arc<SyncHub>, signer: Arc<Signer>) -> Self {
        Self {
            store,
            hub,
            signer,
            pki: None,
            login: crate::gateway::LoginUpstream::default(),
            runner: None,
            storage: None,
            databases: None,
            scale: None,
        }
    }

    /// Answers wake requests and activity reports of gateways (ADR-0085).
    #[must_use]
    pub fn with_scale(mut self, state: Arc<crate::api::AppState>) -> Self {
        self.scale = Some(state);
        self
    }

    /// Serves the database API (ADR-0065) on the same listener.
    #[must_use]
    pub fn with_databases(mut self, databases: crate::databases::DatabaseService) -> Self {
        self.databases = Some(databases);
        self
    }

    /// Serves the storage API (ADR-0061) on the same listener.
    #[must_use]
    pub fn with_storage(mut self, storage: crate::storage::StorageService) -> Self {
        self.storage = Some(storage);
        self
    }

    /// Serves the runner API (ADR-0053) on the same listener.
    #[must_use]
    pub fn with_runner(mut self, runner: crate::runner::RunnerService) -> Self {
        self.runner = Some(runner);
        self
    }

    /// Where gateways reach the sign-in application (part of every snapshot).
    #[must_use]
    pub fn with_login(mut self, login: crate::gateway::LoginUpstream) -> Self {
        self.login = login;
        self
    }

    /// Like [`SyncService::with_pki`], for an optional configuration.
    #[must_use]
    pub fn with_pki_opt(self, pki: Option<NodePki>) -> Self {
        match pki {
            Some(pki) => self.with_pki(pki),
            None => self,
        }
    }

    /// Enables issuing client certificates for mTLS to targets.
    #[must_use]
    pub fn with_pki(mut self, pki: NodePki) -> Self {
        self.pki = Some(pki);
        self
    }

    /// Stores the identity keys a node reported and republishes if they changed, so that every
    /// gateway serves the new public key. Returns whether it republished.
    async fn update_identity_keys(
        &self,
        node: &Node,
        keys: &[opngw_proto::sync::IdentityKey],
    ) -> bool {
        let keys: Vec<IdentityKey> = keys
            .iter()
            .filter(|k| !k.kid.is_empty() && k.kid.len() <= 64 && k.x.len() == 43)
            .take(4)
            .map(|k| IdentityKey {
                kid: k.kid.clone(),
                x: k.x.clone(),
            })
            .collect();
        match self.store.set_node_identity_keys(node.id, &keys).await {
            Ok(true) => {
                self.republish(node, "identity keys changed").await;
                true
            }
            Ok(false) => false,
            Err(err) => {
                tracing::error!(error = %err, "cannot store identity keys");
                false
            }
        }
    }

    /// Publishes a new version without a tenant revision (node keys or membership changed).
    async fn republish(&self, node: &Node, reason: &'static str) {
        let key = Arc::clone(&self.signer);
        let login = self.login.clone();
        let build = move |version: u64, input: &SnapshotInput| {
            key.sign(&crate::gateway::merge(version, input, &login)?)
        };
        match self.store.publish(&build, None).await {
            Ok(signed) => {
                tracing::info!(node = %node.name, version = signed.version, reason, "republished");
                self.hub.publish(signed);
            }
            Err(err) => tracing::error!(error = %err, reason, "cannot republish"),
        }
    }

    async fn authenticate<T>(&self, request: &Request<T>) -> Result<(Node, Vec<u8>), Status> {
        let token = request
            .metadata()
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
            .ok_or_else(|| Status::unauthenticated("node token required"))?;
        let hash = hash_token(token);
        match self.store.node_by_token(&hash).await {
            Ok(Some(node)) if !node.approved => Err(Status::failed_precondition(
                "the node waits for approval in the console",
            )),
            Ok(Some(node)) => Ok((node, hash)),
            Ok(None) => Err(Status::unauthenticated("unknown node token")),
            Err(err) => {
                tracing::error!(error = %err, "node lookup failed");
                Err(Status::internal("internal error"))
            }
        }
    }
}

impl SyncService {
    /// Like `authenticate`, for the calls of gateways and edges: runner and storage nodes never
    /// receive routing configuration, tenant secrets or log queries.
    async fn authenticate_data_plane<T>(
        &self,
        request: &Request<T>,
    ) -> Result<(Node, Vec<u8>), Status> {
        let (node, hash) = self.authenticate(request).await?;
        if !node.role.is_data_plane() {
            return Err(Status::permission_denied(format!(
                "not available to {} nodes",
                node.role.as_str()
            )));
        }
        Ok((node, hash))
    }
}

fn update(snapshot: &SignedSnapshot) -> ConfigUpdate {
    ConfigUpdate {
        version: snapshot.version,
        snapshot: snapshot.bytes.clone(),
        signature: snapshot.signature.clone(),
        delta: None,
    }
}

fn delta_update(snapshot: &SignedSnapshot, base: u64, ops: &[delta::Op]) -> ConfigUpdate {
    ConfigUpdate {
        version: snapshot.version,
        snapshot: Vec::new(),
        signature: snapshot.signature.clone(),
        delta: Some(Delta {
            base_version: base,
            ops: ops
                .iter()
                .map(|op| DeltaOp {
                    op: Some(match op {
                        delta::Op::Copy { offset, len } => delta_op::Op::Copy(DeltaCopy {
                            offset: *offset as u64,
                            length: *len as u64,
                        }),
                        delta::Op::Insert(bytes) => delta_op::Op::Insert(bytes.clone()),
                    }),
                })
                .collect(),
        }),
    }
}

#[tonic::async_trait]
impl Sync for SyncService {
    type SubscribeStream = ReceiverStream<Result<ConfigUpdate, Status>>;
    type QueriesStream = ReceiverStream<Result<Query, Status>>;

    async fn queries(
        &self,
        request: Request<tonic::Streaming<QueryAnswer>>,
    ) -> Result<Response<Self::QueriesStream>, Status> {
        let (node, _) = self.authenticate_data_plane(&request).await?;
        let mut answers = request.into_inner();
        let (tx, rx) = tokio::sync::mpsc::channel::<Query>(64);
        let (out_tx, out_rx) = tokio::sync::mpsc::channel::<Result<Query, Status>>(64);
        let generation = self
            .hub
            .regional()
            .register(node.id, node.role, node.region.clone(), tx);
        let hub = Arc::clone(&self.hub);
        // Forward queries to the gateway; collect its answers; unregister when either side ends.
        tokio::spawn(async move {
            let mut rx = rx;
            loop {
                tokio::select! {
                    query = rx.recv() => match query {
                        Some(query) => if out_tx.send(Ok(query)).await.is_err() { break },
                        None => break,
                    },
                    answer = answers.message() => match answer {
                        Ok(Some(answer)) => hub.regional().answer(answer),
                        _ => break,
                    },
                }
            }
            hub.regional().unregister(node.id, generation);
        });
        Ok(Response::new(ReceiverStream::new(out_rx)))
    }

    async fn subscribe(
        &self,
        request: Request<SubscribeRequest>,
    ) -> Result<Response<Self::SubscribeStream>, Status> {
        let (node, _) = self.authenticate_data_plane(&request).await?;
        let remote = request.remote_addr();
        let request = request.into_inner();
        let _ = self
            .store
            .node_seen(node.id, &request.software_version)
            .await;
        let endpoint = (node.role == opngw_core::NodeRole::Gateway)
            .then(|| edge_endpoint(&request.edge_address, remote))
            .flatten();
        let moved = match self
            .store
            .set_node_endpoint(node.id, endpoint.as_deref())
            .await
        {
            Ok(changed) => changed,
            Err(err) => {
                tracing::error!(error = %err, "cannot store the node endpoint");
                false
            }
        };
        if !self
            .update_identity_keys(&node, &request.identity_keys)
            .await
            && moved
        {
            self.republish(&node, "edge endpoint changed").await;
        }
        tracing::info!(node = %node.name, known_version = request.known_version, "node subscribed");

        let mut updates = self
            .hub
            .subscribe(self.hub.is_canary(node.region.as_deref()));
        let hub = Arc::clone(&self.hub);
        let guard = hub.connect(node.id);
        let store = Arc::clone(&self.store);
        let (tx, rx) = mpsc::channel(4);
        tokio::spawn(async move {
            let _guard = guard;
            let mut heartbeat = Heartbeat::new(node.id);
            let mut sent = request.known_version;
            // What the node runs, if the hub still has it: the base for the next delta.
            let mut base = request
                .accept_deltas
                .then(|| hub.recent(request.known_version))
                .flatten();
            loop {
                heartbeat.beat(store.as_ref()).await;
                let current = updates.borrow_and_update().clone();
                if let Some(snapshot) = current.filter(|s| s.version > sent) {
                    // A removed node must not receive further configuration (by id: a rotated
                    // token replaces the one this stream was opened with).
                    if !matches!(store.node(node.id).await, Ok(Some(n)) if n.approved) {
                        let _ = tx.send(Err(Status::unauthenticated("node removed"))).await;
                        return;
                    }
                    let message = base
                        .as_ref()
                        .and_then(|b| hub.delta(b, &snapshot).map(|ops| (b.version, ops)))
                        .map_or_else(
                            || update(&snapshot),
                            |(from, ops)| delta_update(&snapshot, from, &ops),
                        );
                    if tx.send(Ok(message)).await.is_err() {
                        return;
                    }
                    sent = snapshot.version;
                    if request.accept_deltas {
                        // If the node rejects it, it cannot apply the next delta either and
                        // subscribes again for a full snapshot.
                        base = Some(snapshot);
                    }
                }
                tokio::select! {
                    changed = updates.changed() => if changed.is_err() { return },
                    () = tokio::time::sleep(HEARTBEAT) => {}
                    () = tx.closed() => return,
                }
            }
        });
        Ok(Response::new(ReceiverStream::new(rx)))
    }

    async fn join(&self, request: Request<JoinRequest>) -> Result<Response<JoinResponse>, Status> {
        let secret = request
            .metadata()
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
            .ok_or_else(|| Status::unauthenticated("setup key required"))?;
        let secret_hash = hash_token(secret);
        let request = request.into_inner();
        let token = crate::auth::Token::generate();
        let name = node_name(&request.name);
        let node = match self.store.join_node(&secret_hash, &name, &token.hash).await {
            Ok(Some(node)) => node,
            Ok(None) => {
                return Err(Status::unauthenticated(
                    "unknown, expired, used up or revoked setup key",
                ));
            }
            Err(err) => {
                tracing::error!(error = %err, "join failed");
                return Err(Status::internal("internal error"));
            }
        };
        let _ = self
            .store
            .node_seen(node.id, &request.software_version)
            .await;
        tracing::info!(node = %node.name, role = node.role.as_str(), approved = node.approved, "node joined");
        if node.approved {
            // Node-to-node mTLS only accepts nodes listed in the snapshot.
            self.republish(&node, "node joined").await;
        }
        Ok(Response::new(JoinResponse {
            node_id: node.id.to_string(),
            name: node.name,
            token: token.secret,
            signing_key: self.signer.public_key(),
            approved: node.approved,
            role: node.role.as_str().to_owned(),
            region: node.region.unwrap_or_default(),
        }))
    }

    async fn rotate(
        &self,
        request: Request<RotateRequest>,
    ) -> Result<Response<RotateResponse>, Status> {
        let (node, _) = self.authenticate(&request).await?;
        let due = node.rotate_requested
            || crate::clock::now() - node.token_issued_at >= time::Duration::days(NODE_TOKEN_DAYS);
        if !due {
            return Ok(Response::new(RotateResponse::default()));
        }
        let token = crate::auth::Token::generate();
        if let Err(err) = self.store.rotate_node_token(node.id, &token.hash).await {
            tracing::error!(error = %err, "token rotation failed");
            return Err(Status::internal("internal error"));
        }
        tracing::info!(node = %node.name, requested = node.rotate_requested, "node token rotated");
        Ok(Response::new(RotateResponse {
            token: token.secret,
            renew_certificates: node.rotate_requested,
        }))
    }

    async fn certify(
        &self,
        request: Request<CertifyRequest>,
    ) -> Result<Response<CertifyResponse>, Status> {
        let (node, _) = self.authenticate(&request).await?;
        // Builder nodes hold no certificate: their only channel is the build stream (ADR-0167).
        if node.role == opngw_core::NodeRole::Builder {
            return Err(Status::permission_denied(
                "builder nodes receive build jobs only",
            ));
        }
        let pki = self
            .pki
            .as_ref()
            .ok_or_else(|| Status::failed_precondition("the PKI is not configured"))?;
        let request = request.into_inner();
        // The node identity comes from the infrastructure CA, target client certificates from
        // the tenant CA (targets trust only the latter).
        let (ca_id, profile, names, days) = match request.purpose.as_str() {
            "" if !node.role.is_data_plane() => {
                return Err(Status::permission_denied(format!(
                    "{} nodes do not connect to targets",
                    node.role.as_str()
                )));
            }
            // The URI name tells components with `mtls` a gateway from the tenant CA's other
            // client certificates (ADR-0162 §3); the console never issues `spiffe://` names.
            "" => (
                "tenant",
                Profile::Client,
                vec![format!("spiffe://opngw/{}/{}", node.role.as_str(), node.id)],
                NODE_CLIENT_DAYS,
            ),
            "node" => (
                "infra",
                Profile::Node,
                vec![format!("spiffe://opngw/{}/{}", node.role.as_str(), node.id)],
                NODE_IDENTITY_DAYS,
            ),
            _ => return Err(Status::invalid_argument("unknown certificate purpose")),
        };
        let ca = crate::ca::load(pki.store.as_ref(), Some(&pki.vault), ca_id)
            .await
            .map_err(|e| Status::failed_precondition(e.to_string()))?;
        let leaf = LeafRequest {
            profile,
            common_name: format!("opngw {} {}", node.role.as_str(), node.name),
            subject_alt_names: names.clone(),
            validity_days: days,
            key: KeySource::Csr(request.csr_pem),
        };
        let issued = ca
            .issue(&leaf, &pki.revocation)
            .map_err(|e| Status::invalid_argument(e.to_string()))?;
        let record = StoredCert {
            serial: issued.serial.clone(),
            ca_id: ca_id.into(),
            tenant_id: None,
            profile: if profile == Profile::Node {
                "node"
            } else {
                "client"
            }
            .into(),
            common_name: leaf.common_name.clone(),
            names,
            cert_der: issued.cert.to_vec(),
            not_after: issued.not_after,
            created_at: crate::clock::now(),
            created_by: None,
            revoked_at: None,
        };
        let audit = crate::audit::AuditEntry::new(
            None,
            "certificate.issue",
            format!("certificate:{}", issued.serial),
        )
        .after(serde_json::json!({ "node": node.name, "ca": ca_id }));
        pki.store
            .add_certificate(&record, Some(audit))
            .await
            .map_err(|_| Status::internal("internal error"))?;
        tracing::info!(node = %node.name, serial = %issued.serial, ca = ca_id, "issued node certificate");
        let chain_pem = format!(
            "{}{}",
            export::pem(&issued.cert),
            export::pem(&issued.chain[0])
        );
        Ok(Response::new(CertifyResponse { chain_pem }))
    }

    async fn listener_key(
        &self,
        request: Request<ListenerKeyRequest>,
    ) -> Result<Response<ListenerKeyResponse>, Status> {
        let (node, _) = self.authenticate_data_plane(&request).await?;
        let pki = self
            .pki
            .as_ref()
            .ok_or_else(|| Status::failed_precondition("the PKI is not configured"))?;
        let id = request.into_inner().id;
        let certs = pki
            .acme
            .public_certs()
            .await
            .map_err(|_| Status::internal("internal error"))?;
        let cert = certs
            .into_iter()
            .find(|c| c.id.to_string() == id)
            .ok_or_else(|| Status::not_found("unknown certificate"))?;
        let sealed = cert
            .sealed_key
            .ok_or_else(|| Status::not_found("certificate not issued yet"))?;
        let key = pki
            .vault
            .open(&format!("listener:{id}"), &sealed)
            .map_err(|_| Status::internal("internal error"))?;
        tracing::info!(node = %node.name, certificate = %id, "listener key delivered");
        let key_pem = String::from_utf8(key).map_err(|_| Status::internal("internal error"))?;
        Ok(Response::new(ListenerKeyResponse { key_pem }))
    }

    async fn introspection_secret(
        &self,
        request: Request<IntrospectionSecretRequest>,
    ) -> Result<Response<IntrospectionSecretResponse>, Status> {
        let (node, _) = self.authenticate_data_plane(&request).await?;
        let pki = self
            .pki
            .as_ref()
            .ok_or_else(|| Status::failed_precondition("the PKI is not configured"))?;
        let secret_id = request.into_inner().secret_id;
        let sealed = self
            .store
            .introspection_secret(&secret_id)
            .await
            .map_err(|_| Status::internal("internal error"))?;
        let Some(sealed) = sealed else {
            // The TURN master, only for edges (ADR-0154).
            if let Some((turn_id, sealed)) = self
                .store
                .turn_master()
                .await
                .map_err(|_| Status::internal("internal error"))?
                && turn_id == secret_id
            {
                if node.role != opngw_core::NodeRole::Edge {
                    return Err(Status::permission_denied("the TURN secret is for edges"));
                }
                let master = pki
                    .vault
                    .open(&format!("turn:{turn_id}"), &sealed)
                    .map_err(|_| Status::internal("internal error"))?;
                tracing::info!(node = %node.name, "TURN secret delivered");
                let secret = master.iter().fold(String::new(), |mut out, b| {
                    let _ = std::fmt::Write::write_fmt(&mut out, format_args!("{b:02x}"));
                    out
                });
                return Ok(Response::new(IntrospectionSecretResponse { secret }));
            }
            // The read key of a public bucket (ADR-0127), only while the bucket is public.
            let secret = match &self.scale {
                Some(state) => crate::public_buckets::gateway_secret(state, &secret_id)
                    .await
                    .map_err(|error| {
                        tracing::error!(error, "cannot derive a public bucket's read key");
                        Status::internal("internal error")
                    })?,
                None => None,
            }
            .ok_or_else(|| Status::not_found("unknown introspection secret"))?;
            tracing::info!(node = %node.name, secret_id, "public bucket key delivered");
            return Ok(Response::new(IntrospectionSecretResponse { secret }));
        };
        let secret = pki
            .vault
            .open(&format!("introspection:{secret_id}"), &sealed)
            .map_err(|_| Status::internal("internal error"))?;
        tracing::info!(node = %node.name, secret_id, "introspection secret delivered");
        let secret = String::from_utf8(secret).map_err(|_| Status::internal("internal error"))?;
        Ok(Response::new(IntrospectionSecretResponse { secret }))
    }

    async fn events(
        &self,
        request: Request<EventBatch>,
    ) -> Result<Response<EventsResponse>, Status> {
        let (node, _) = self.authenticate_data_plane(&request).await?;
        let batch = request.into_inner();
        if batch.events.len() > MAX_EVENTS {
            return Err(Status::invalid_argument("too many events in one batch"));
        }
        let cut = |s: &str, n: usize| s.chars().take(n).collect::<String>();
        let events: Vec<crate::gateway::SecurityEvent> = batch
            .events
            .iter()
            .filter_map(|e| {
                let at = time::OffsetDateTime::from_unix_timestamp_nanos(
                    i128::from(e.at_ms) * 1_000_000,
                )
                .ok()?;
                Some(crate::gateway::SecurityEvent {
                    id: 0,
                    tenant_id: cut(&e.tenant, 64),
                    at,
                    request_id: cut(&e.request_id, 64),
                    route: cut(&e.route, 300),
                    rule: cut(&e.rule, 100),
                    action: cut(&e.action, 20),
                    location: cut(&e.location, 100),
                    method: cut(&e.method, 20),
                })
            })
            .collect();
        let stored = self
            .store
            .add_security_events(node.id, &events)
            .await
            .map_err(|_| Status::internal("internal error"))?;
        if batch.dropped > 0 {
            tracing::warn!(node = %node.name, dropped = batch.dropped, "node dropped security events (buffer full)");
        }
        tracing::debug!(node = %node.name, stored, "security events received");
        Ok(Response::new(EventsResponse {}))
    }

    async fn traffic(
        &self,
        request: Request<TrafficBatch>,
    ) -> Result<Response<TrafficResponse>, Status> {
        let (node, _) = self.authenticate_data_plane(&request).await?;
        let batch = request.into_inner();
        if batch.records.len() > MAX_TRAFFIC {
            return Err(Status::invalid_argument(
                "too many traffic records in one batch",
            ));
        }
        let cut = |s: &str, n: usize| s.chars().take(n).collect::<String>();
        let entries: Vec<(String, crate::gateway::TrafficEntry, bool)> = batch
            .records
            .iter()
            .filter_map(|r| {
                let at = time::OffsetDateTime::from_unix_timestamp_nanos(
                    i128::from(r.at_ms) * 1_000_000,
                )
                .ok()?;
                Some((
                    cut(&r.tenant, 64),
                    crate::gateway::TrafficEntry {
                        id: 0,
                        at,
                        request_id: cut(&r.request_id, 64),
                        route: cut(&r.route, 300),
                        version: cut(&r.version, 32),
                        method: cut(&r.method, 20),
                        status: u16::try_from(r.status).ok()?,
                        duration_us: r.duration_us,
                        auth: cut(&r.auth, 20),
                        credential: cut(&r.credential, 200),
                        client: cut(&r.client, 64),
                        upstream: cut(&r.upstream, 300),
                    },
                    r.regional,
                ))
            })
            .collect();
        // Records of pinned tenants stay in their region: anonymous copies for live metrics only.
        let central: Vec<(String, crate::gateway::TrafficEntry)> = entries
            .iter()
            .filter(|(_, _, regional)| !regional)
            .map(|(tenant, e, _)| (tenant.clone(), e.clone()))
            .collect();
        let stored = self
            .store
            .add_traffic(node.id, &central)
            .await
            .map_err(|_| Status::internal("internal error"))?;
        let live: Vec<_> = entries
            .iter()
            .filter_map(|(tenant, e, _)| Some((tenant.parse().ok()?, e)))
            .collect();
        self.hub.live().record(node.id, &live);
        if batch.dropped > 0 {
            tracing::warn!(node = %node.name, dropped = batch.dropped, "node dropped traffic records (buffer full)");
        }
        tracing::debug!(node = %node.name, stored, "traffic records received");
        Ok(Response::new(TrafficResponse {}))
    }

    #[allow(clippy::too_many_lines)] // one report: quotas, versions, tenants, TURN, applications
    async fn usage(&self, request: Request<UsageReport>) -> Result<Response<UsageTotals>, Status> {
        let (_, _) = self.authenticate_data_plane(&request).await?;
        let report = request.into_inner();
        if report.entries.len() > MAX_EVENTS
            || report.versions.len() > MAX_VERSION_USAGE
            || report.tenants.len() > MAX_VERSION_USAGE
            || report.apps.len() > MAX_VERSION_USAGE
        {
            return Err(Status::invalid_argument(
                "too many usage entries in one report",
            ));
        }
        let cut = |s: &str, n: usize| s.chars().take(n).collect::<String>();
        let entries: Vec<crate::gateway::UsageCount> = report
            .entries
            .iter()
            .map(|e| crate::gateway::UsageCount {
                quota: cut(&e.quota, 400),
                tenant: cut(&e.tenant, 64),
                key: cut(&e.key, 200),
                period: cut(&e.period, 16),
                count: e.count,
            })
            .collect();
        let versions: Vec<crate::gateway::VersionUsageCount> = report
            .versions
            .iter()
            .filter(|v| is_day(&v.day))
            .map(|v| crate::gateway::VersionUsageCount {
                tenant: cut(&v.tenant, 64),
                api: cut(&v.api, 64),
                version: cut(&v.version, 32),
                caller: cut(&v.caller, 200),
                day: v.day.clone(),
                count: v.count,
                last_at: v.last_at,
            })
            .collect();
        if !versions.is_empty() {
            self.store
                .add_version_usage(&versions)
                .await
                .map_err(|_| Status::internal("internal error"))?;
        }
        // Requests and bytes per tenant and day for billing (ADR-0110).
        let tenants: Vec<crate::store::TenantUsageCount> = report
            .tenants
            .iter()
            .filter(|t| is_day(&t.day))
            .map(|t| crate::store::TenantUsageCount {
                tenant: cut(&t.tenant, 64),
                day: t.day.clone(),
                requests: t.requests,
                bytes_in: t.bytes_in,
                bytes_out: t.bytes_out,
            })
            .collect();
        if !tenants.is_empty() {
            self.store
                .add_tenant_usage(&tenants)
                .await
                .map_err(|_| Status::internal("internal error"))?;
        }
        // Relayed traffic per TURN key and day from edges (ADR-0154).
        let turn: Vec<crate::store::RealtimeUsageCount> = report
            .turn
            .iter()
            .filter(|t| is_day(&t.day))
            .map(|t| crate::store::RealtimeUsageCount {
                tenant: cut(&t.tenant, 64),
                day: t.day.clone(),
                kind: "turn",
                subject: cut(&t.key, 64),
                count: t.allocations,
                bytes_in: t.bytes_in,
                bytes_out: t.bytes_out,
                seconds: 0,
            })
            .collect();
        if !turn.is_empty() {
            self.store
                .add_realtime_usage(&turn)
                .await
                .map_err(|_| Status::internal("internal error"))?;
        }
        // Requests per application component and minute (ADR-0158).
        let apps = app_requests(&report.apps, crate::clock::now().unix_timestamp());
        if !apps.is_empty() {
            self.store
                .add_app_requests(&apps)
                .await
                .map_err(|_| Status::internal("internal error"))?;
        }
        let totals = self
            .store
            .add_quota_usage(&entries)
            .await
            .map_err(|_| Status::internal("internal error"))?;
        Ok(Response::new(UsageTotals {
            entries: totals
                .into_iter()
                .map(|t| UsageEntry {
                    quota: t.quota,
                    tenant: t.tenant,
                    key: t.key,
                    period: t.period,
                    count: t.count,
                })
                .collect(),
        }))
    }

    async fn wake(
        &self,
        request: Request<opngw_proto::sync::WakeRequest>,
    ) -> Result<Response<opngw_proto::sync::WakeResponse>, Status> {
        let (node, _) = self.authenticate_data_plane(&request).await?;
        let Some(state) = &self.scale else {
            return Err(Status::unimplemented("no application hosting"));
        };
        let pool = request.into_inner().pool;
        if pool.len() > 200 {
            return Err(Status::invalid_argument("pool name too long"));
        }
        match crate::scale::wake(state, &pool).await {
            Ok(crate::scale::Wake::Started(scale)) => {
                tracing::debug!(node = %node.name, pool, state = scale.as_str(), "wake requested");
                Ok(Response::new(opngw_proto::sync::WakeResponse {
                    state: scale.as_str().to_owned(),
                }))
            }
            Ok(crate::scale::Wake::Unknown) => Err(Status::not_found("no sleeping component")),
            Err(error) => {
                tracing::error!(error, pool, "cannot wake an environment");
                Err(Status::internal("internal error"))
            }
        }
    }

    async fn activity(
        &self,
        request: Request<opngw_proto::sync::ActivityReport>,
    ) -> Result<Response<opngw_proto::sync::ActivityResponse>, Status> {
        let (_, _) = self.authenticate_data_plane(&request).await?;
        let Some(state) = &self.scale else {
            return Err(Status::unimplemented("no application hosting"));
        };
        let report = request.into_inner();
        if report.pools.len() > MAX_EVENTS {
            return Err(Status::invalid_argument("too many pools in one report"));
        }
        let now = crate::clock::now();
        let pools: Vec<(String, time::OffsetDateTime)> = report
            .pools
            .into_iter()
            .filter(|p| p.pool.len() <= 200)
            .map(|p| {
                let at = if p.in_flight > 0 {
                    now
                } else {
                    time::OffsetDateTime::from_unix_timestamp_nanos(
                        i128::from(p.last_request_ms) * 1_000_000,
                    )
                    .map_or(now, |at| at.min(now))
                };
                (p.pool, at)
            })
            .collect();
        crate::scale::activity(state, &pools)
            .await
            .map_err(|error| {
                tracing::error!(error, "cannot record gateway activity");
                Status::internal("internal error")
            })?;
        Ok(Response::new(opngw_proto::sync::ActivityResponse {}))
    }

    async fn report(
        &self,
        request: Request<ReportRequest>,
    ) -> Result<Response<ReportResponse>, Status> {
        let (node, _) = self.authenticate_data_plane(&request).await?;
        let r = request.into_inner();
        let version = i64::try_from(r.version).map_err(|_| Status::invalid_argument("version"))?;
        let error = (!r.ok).then_some(r.error.as_str());
        if r.ok {
            tracing::info!(node = %node.name, version, "node activated version");
        } else {
            tracing::warn!(node = %node.name, version, error = r.error, "node rejected version");
        }
        self.store
            .node_report(node.id, version, &r.sha256, r.ok, error)
            .await
            .map_err(|_| Status::internal("internal error"))?;
        if !r.software_version.is_empty() {
            let _ = self.store.node_seen(node.id, &r.software_version).await;
        }
        Ok(Response::new(ReportResponse {}))
    }
}

/// Serves the sync API on `listener` with TLS 1.3 until `shutdown` changes.
///
/// # Errors
///
/// Returns an error if the gRPC server fails.
pub async fn serve(
    listener: TcpListener,
    acceptor: TlsAcceptor,
    mut service: SyncService,
    mut shutdown: watch::Receiver<bool>,
) -> Result<(), tonic::transport::Error> {
    let (tx, incoming) = mpsc::channel(64);
    let mut stop_accept = shutdown.clone();
    tokio::spawn(async move {
        loop {
            let stream = tokio::select! {
                accepted = listener.accept() => match accepted {
                    Ok((stream, _)) => stream,
                    Err(_) => continue,
                },
                _ = stop_accept.changed() => return,
            };
            let acceptor = acceptor.clone();
            let tx = tx.clone();
            tokio::spawn(async move {
                if let Ok(Ok(tls)) =
                    tokio::time::timeout(Duration::from_secs(10), acceptor.accept(stream)).await
                {
                    let _ = tx.send(Ok::<_, std::io::Error>(tls)).await;
                }
            });
        }
    });
    let runner = service
        .runner
        .take()
        .map(opngw_proto::runner::runner_server::RunnerServer::new);
    let storage = service
        .storage
        .take()
        .map(opngw_proto::storage::storage_server::StorageServer::new);
    let databases = service
        .databases
        .take()
        .map(opngw_proto::database::database_server::DatabaseServer::new);
    // Inbound mail of the edges (ADR-0111).
    let mail = service.scale.clone().map(|state| {
        crate::email::service::MailService::new(Arc::clone(&service.store), state).server()
    });
    // Media nodes' SFU stream (ADR-0155).
    let media = service.scale.clone().map(|state| {
        crate::media::MediaService {
            hub: Arc::clone(&state.realtime.media),
            store: Arc::clone(&state.config),
        }
        .server()
    });
    tonic::transport::Server::builder()
        .add_service(SyncServer::new(service))
        .add_optional_service(media)
        .add_optional_service(runner)
        .add_optional_service(storage)
        .add_optional_service(databases)
        .add_optional_service(mail)
        .serve_with_incoming_shutdown(ReceiverStream::new(incoming), async move {
            let _ = shutdown.changed().await;
        })
        .await
}

#[cfg(test)]
mod tests {
    use opngw_core::config::{PoolConfig, RouteConfig};
    use ring::signature::{ED25519, UnparsedPublicKey};

    use super::*;

    #[test]
    fn edge_endpoints_and_node_names() {
        let remote: Option<std::net::SocketAddr> = "10.0.0.7:51234".parse().ok();
        let endpoint = |reported: &str| edge_endpoint(reported, remote);
        assert_eq!(endpoint("10.0.0.5:8444").as_deref(), Some("10.0.0.5:8444"));
        assert_eq!(endpoint("0.0.0.0:8444").as_deref(), Some("10.0.0.7:8444"));
        assert_eq!(endpoint("[::]:8444").as_deref(), Some("10.0.0.7:8444"));
        assert_eq!(endpoint(":8444").as_deref(), Some("10.0.0.7:8444"));
        assert_eq!(
            endpoint("gw-1.internal:8444").as_deref(),
            Some("gw-1.internal:8444")
        );
        assert_eq!(
            endpoint("[2001:db8::1]:8444").as_deref(),
            Some("[2001:db8::1]:8444")
        );
        for bad in ["", "8444", "host:0", "host:x", "a b:1", "x/y:1"] {
            assert_eq!(endpoint(bad), None, "{bad}");
        }
        assert_eq!(edge_endpoint(":8444", None), None);
        assert_eq!(node_name("GW_eu.1"), "gw-eu-1");
        assert_eq!(node_name("--a--b--"), "a-b");
        assert_eq!(node_name("äöü"), "node");
        assert_eq!(node_name(&"x".repeat(100)).len(), 63);
    }

    fn snapshot(version: u64, prefixes: &[String]) -> RoutingSnapshot {
        RoutingSnapshot {
            version,
            pools: vec![PoolConfig {
                name: "p".into(),
                targets: vec!["10.0.0.1:80".into()],
                health_check: None,
                tls: false,
                tls_name: None,
                circuit_breaker: None,
                slow_start_ms: None,
                protocol: opngw_core::config::UpstreamProtocol::Http1,
                wake: false,
                restarting: false,
                isolate_host: None,
            }],
            routes: prefixes
                .iter()
                .map(|prefix| RouteConfig {
                    host: None,
                    prefix: prefix.clone(),
                    pool: "p".into(),
                    strip_prefix: false,
                    access: opngw_core::auth::RouteAccess {
                        public: true,
                        ..Default::default()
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
                })
                .collect(),
            api_keys: vec![],
            directories: vec![],
            identity_keys: vec![],
            upstream_trust: vec![],
            listener_certificates: vec![],
            acme_challenges: vec![],
            acme_tls_alpn: vec![],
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

    /// The hub serves a delta that rebuilds exactly the signed bytes; it is computed once per pair
    /// and only kept for recent versions.
    fn node(region: &str, reported: Option<i64>, ok: Option<bool>) -> Node {
        Node {
            id: uuid::Uuid::now_v7(),
            name: region.into(),
            role: opngw_core::NodeRole::Gateway,
            created_at: crate::clock::now(),
            last_seen_at: None,
            software_version: None,
            reported_version: reported,
            report_ok: ok,
            report_error: None,
            region: Some(region.into()),
            approved: true,
            rotate_requested: false,
            token_issued_at: crate::clock::now(),
        }
    }

    #[test]
    fn staged_rollout_promotes_or_halts() {
        let signer = Signer::ephemeral();
        let policy = RolloutPolicy {
            canary_regions: vec!["eu".into()],
            bake_seconds: 0,
        };
        let hub = Arc::new(SyncHub::new(None).with_rollout(Some(policy)));
        assert!(hub.is_canary(Some("eu")) && !hub.is_canary(Some("us")) && !hub.is_canary(None));
        hub.publish(signer.sign(&snapshot(1, &[])).unwrap());
        let status = hub.status();
        assert_eq!(
            (status.stable_version, status.candidate_version),
            (0, Some(1))
        );
        assert_eq!(hub.version(), 1);

        // The connected canary has not reported yet: wait; disconnected canaries do not count.
        let canary = node("eu", Some(0), Some(true));
        let other = node("us", None, None);
        let guard = hub.connect(canary.id);
        assert_eq!(hub.evaluate(&[canary.clone(), other.clone()]), None);
        // It activated version 1: promoted to all nodes.
        let mut activated = canary.clone();
        activated.reported_version = Some(1);
        assert_eq!(hub.evaluate(&[activated, other.clone()]), Some(1));
        assert_eq!(hub.status().stable_version, 1);

        // It rejects version 2: halted, not even promoted when it later reports success.
        hub.publish(signer.sign(&snapshot(2, &[])).unwrap());
        let mut rejected = canary.clone();
        rejected.reported_version = Some(2);
        rejected.report_ok = Some(false);
        assert_eq!(hub.evaluate(&[rejected.clone(), other.clone()]), None);
        assert!(hub.status().halted);
        rejected.report_ok = Some(true);
        assert_eq!(hub.evaluate(&[rejected, other.clone()]), None);
        // An administrator promotes it; a newer version starts a new stage.
        assert_eq!(hub.promote(), Some(2));
        hub.publish(signer.sign(&snapshot(3, &[])).unwrap());
        assert!(!hub.status().halted);
        drop(guard);
        // Without connected canaries the version is promoted after the bake time.
        assert_eq!(hub.evaluate(&[canary, other]), Some(3));
    }

    #[test]
    fn deltas_rebuild_the_signed_bytes() {
        let signer = Signer::ephemeral();
        let mut prefixes: Vec<String> = (0..300).map(|i| format!("/api/{i}")).collect();
        let v1 = signer.sign(&snapshot(1, &prefixes)).unwrap();
        prefixes[150] = "/changed".into();
        let v2 = signer.sign(&snapshot(2, &prefixes)).unwrap();
        let hub = SyncHub::new(Some(v1.clone()));
        hub.publish(v2.clone());

        let base = hub.recent(1).unwrap();
        let ops = hub.delta(&base, &v2).unwrap();
        assert!(Arc::ptr_eq(&ops, &hub.delta(&base, &v2).unwrap()), "cached");
        let message = delta_update(&v2, 1, &ops);
        assert_eq!(message.snapshot, Vec::<u8>::new());
        let wire: Vec<delta::Op> = message
            .delta
            .unwrap()
            .ops
            .into_iter()
            .map(|op| match op.op.unwrap() {
                delta_op::Op::Copy(c) => delta::Op::Copy {
                    offset: usize::try_from(c.offset).unwrap(),
                    len: usize::try_from(c.length).unwrap(),
                },
                delta_op::Op::Insert(bytes) => delta::Op::Insert(bytes),
            })
            .collect();
        let rebuilt = delta::apply(&v1.bytes, &wire).unwrap();
        assert_eq!(rebuilt, v2.bytes);
        let key = STANDARD.decode(signer.public_key()).unwrap();
        UnparsedPublicKey::new(&ED25519, key)
            .verify(&rebuilt, &message.signature)
            .unwrap();
        assert!(delta::size(&ops) * 10 < v2.bytes.len());

        // Old versions fall out of the history (and their deltas out of the cache).
        for version in 3..=(3 + DELTA_HISTORY as u64) {
            hub.publish(signer.sign(&snapshot(version, &prefixes)).unwrap());
        }
        assert!(hub.recent(1).is_none());
        assert!(hub.deltas.lock().unwrap().is_empty());
    }
}
