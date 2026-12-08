//! Runner API (M18, ADR-0053): streams each runner its signed assignment and records what its
//! containers report. Served next to the sync API on the same listener.

use std::sync::Arc;
use std::time::Duration;

use opngw_core::NodeRole;
use opngw_core::workload::Assignment;
use opngw_proto::runner::runner_server::Runner;
use opngw_proto::runner::{
    BackupTargetRequest, BackupTargetResponse, Binding, BindingEnvironment, BindingSet,
    BindingsRequest, BuildJob, BuildOutputChunk, BuildOutputResponse, BuildReport,
    BuildReportResponse, BuildsRequest, Invocation, InvocationAnswer, InvocationAnswerResponse,
    InvocationsRequest, LogAnswer, LogLine, LogQuery, ObjectBackupDue, ObjectBackupsRequest,
    ObjectBackupsResponse, PostgresJob, PostgresJobReport, PostgresJobReportResponse,
    PostgresJobsRequest, QueriesRequest, Query, QueryAnswer, QueryAnswerResponse, QueueSentRequest,
    QueueSentResponse, RunnerReport, RunnerReportResponse, SecretsRequest, SecretsResponse,
    SignedAssignment, WatchRequest,
};
use opngw_proto::runner::{
    BindingCall, BindingCallAnswer, BindingCallAnswerResponse, BindingCallsRequest,
};
use opngw_proto::runner::{
    BrowserCommand, BrowserCommandsRequest, BrowserSessionsReport, BrowserSessionsResponse,
    LiveViewMessage, LiveViewUrlRequest, LiveViewUrlResponse,
};
use opngw_proto::runner::{
    ComponentIdentity, IdentitiesRequest, IdentitiesResponse, IdentityRequest,
};
use opngw_proto::runner::{
    ContainerJob, ContainerJobReport, ContainerJobReportResponse, ContainerJobsRequest,
};
use opngw_proto::runner::{PullLoginRequest, RegistryLogin};
use tokio::sync::{mpsc, watch};
use tokio_stream::wrappers::ReceiverStream;
use tonic::{Request, Response, Status};
use uuid::Uuid;

use crate::auth::hash_token;
use crate::gateway::Node;
use crate::node_status::Heartbeat;
use crate::store::{ConfigStore, ContainerState, HostingStore, Restart, RunnerStore, StoreError};
use crate::sync::Signer;

/// Without a change notification the runner's assignment is still read this often, so a change
/// made by another control-plane instance arrives as well.
const POLL: Duration = Duration::from_secs(30);
/// Most containers one report may list.
const MAX_CONTAINERS: usize = 4096;
const STATES: [&str; 7] = [
    "pulling",
    "starting",
    "running",
    "healthy",
    "unhealthy",
    "exited",
    "failed",
];

/// Wakes the connected runners when assignments change; each one reads its own assignment and
/// sends it if the version increased. Also carries log queries to connected runners.
#[derive(Debug)]
pub struct RunnerHub {
    changed: watch::Sender<u64>,
    logs: LogRouter,
    queries: CallRouter<Query, QueryAnswer>,
    invocations: CallRouter<Invocation, InvocationAnswer>,
    /// Binding calls of `opngw dev --remote` (ADR-0124 §10).
    binding_calls: CallRouter<BindingCall, BindingCallAnswer>,
    /// Wakes the hosting loop (a runner reported, an environment woke; ADR-0085).
    kick: tokio::sync::Notify,
    /// Queue sends that the dispatcher looks at at once (ADR-0090).
    pub queues: crate::queues::Signals,
    /// Output of running builds (ADR-0102).
    pub build_output: crate::build_output::BuildOutputs,
    /// Browser sessions and Live View tunnels (ADR-0130 addendum L1).
    pub browsers: crate::browser_live::BrowserLive,
    /// Runners that take one-off containers (ADR-0131 §5).
    pub containers: crate::stream::jobs::ContainerHub,
}

impl Default for RunnerHub {
    fn default() -> Self {
        Self {
            changed: watch::channel(0).0,
            logs: LogRouter::default(),
            queries: CallRouter::default(),
            invocations: CallRouter::default(),
            binding_calls: CallRouter::default(),
            kick: tokio::sync::Notify::new(),
            queues: crate::queues::Signals::default(),
            build_output: crate::build_output::BuildOutputs::default(),
            browsers: crate::browser_live::BrowserLive::default(),
            containers: crate::stream::jobs::ContainerHub::default(),
        }
    }
}

/// A call the control plane sends to a runner over a stream and answered by id: the editor's
/// statements (ADR-0083), invocations (ADR-0087) and binding calls (ADR-0124 §10).
trait Call {
    fn set_id(&mut self, id: String);
}

/// The answer to a [`Call`].
trait Answer {
    fn id(&self) -> &str;
}

impl Call for Query {
    fn set_id(&mut self, id: String) {
        self.id = id;
    }
}

impl Answer for QueryAnswer {
    fn id(&self) -> &str {
        &self.id
    }
}

impl Call for Invocation {
    fn set_id(&mut self, id: String) {
        self.id = id;
    }
}

impl Answer for InvocationAnswer {
    fn id(&self) -> &str {
        &self.id
    }
}

impl Call for BindingCall {
    fn set_id(&mut self, id: String) {
        self.id = id;
    }
}

impl Answer for BindingCallAnswer {
    fn id(&self) -> &str {
        &self.id
    }
}

/// Open call streams of runners and the calls waiting for an answer.
#[derive(Debug)]
struct CallRouter<Q, A> {
    next: std::sync::atomic::AtomicU64,
    runners: std::sync::Mutex<std::collections::HashMap<Uuid, (u64, mpsc::Sender<Q>)>>,
    /// Call id → the runner asked and where its answer goes.
    waiting: std::sync::Mutex<
        std::collections::HashMap<String, (Uuid, tokio::sync::oneshot::Sender<A>)>,
    >,
}

impl<Q, A> Default for CallRouter<Q, A> {
    fn default() -> Self {
        Self {
            next: std::sync::atomic::AtomicU64::default(),
            runners: std::sync::Mutex::default(),
            waiting: std::sync::Mutex::default(),
        }
    }
}

impl<Q: Call, A: Answer> CallRouter<Q, A> {
    fn register(&self, node: Uuid, sender: mpsc::Sender<Q>) -> u64 {
        let generation = self.next.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
        self.runners
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(node, (generation, sender));
        generation
    }

    fn unregister(&self, node: Uuid, generation: u64) {
        let mut runners = self
            .runners
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if runners.get(&node).is_some_and(|(g, _)| *g == generation) {
            runners.remove(&node);
        }
    }

    /// Passes on an answer of `node`; answers to calls sent to another runner are ignored.
    fn answer(&self, node: Uuid, answer: A) {
        let mut waiting = self
            .waiting
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if waiting
            .get(answer.id())
            .is_some_and(|(asked, _)| *asked == node)
            && let Some((_, sender)) = waiting.remove(answer.id())
        {
            let _ = sender.send(answer);
        }
    }

    /// Sends a call to `node` and waits up to `limit` for its answer.
    async fn call(
        &self,
        node: Uuid,
        mut call: Q,
        limit: Duration,
        missing: &str,
    ) -> Result<A, String> {
        let sender = self
            .runners
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&node)
            .map(|(_, sender)| sender.clone())
            .ok_or_else(|| missing.to_owned())?;
        let id = Uuid::new_v4().to_string();
        call.set_id(id.clone());
        let (tx, rx) = tokio::sync::oneshot::channel();
        self.waiting
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(id.clone(), (node, tx));
        let result = async {
            sender
                .send(call)
                .await
                .map_err(|_| "the runner is not connected".to_owned())?;
            tokio::time::timeout(limit, rx)
                .await
                .map_err(|_| "the runner did not answer in time".to_owned())?
                .map_err(|_| "the runner closed the stream".to_owned())
        }
        .await;
        self.waiting
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&id);
        result
    }
}

/// The error of [`RunnerHub::binding_call`] when the runner has no `BindingCalls` stream open.
pub const BINDING_CALLS_MISSING: &str =
    "the runner takes no binding calls (an older agent, or not connected)";

/// How long a log query waits for the runner.
const LOG_TIMEOUT: Duration = Duration::from_secs(10);

/// Open log streams of runners and the queries waiting for an answer.
#[derive(Debug, Default)]
struct LogRouter {
    next: std::sync::atomic::AtomicU64,
    runners: std::sync::Mutex<std::collections::HashMap<Uuid, (u64, mpsc::Sender<LogQuery>)>>,
    /// Query id → the runner asked and where its answer goes.
    waiting: std::sync::Mutex<
        std::collections::HashMap<u64, (Uuid, tokio::sync::oneshot::Sender<LogAnswer>)>,
    >,
}

impl LogRouter {
    fn id(&self) -> u64 {
        self.next.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1
    }

    /// Registers a runner's stream; returns its generation (a newer stream replaces it).
    fn register(&self, node: Uuid, sender: mpsc::Sender<LogQuery>) -> u64 {
        let generation = self.id();
        self.runners
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(node, (generation, sender));
        generation
    }

    fn unregister(&self, node: Uuid, generation: u64) {
        let mut runners = self
            .runners
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if runners.get(&node).is_some_and(|(g, _)| *g == generation) {
            runners.remove(&node);
        }
    }

    /// Passes on an answer of `node`; answers to queries sent to another runner are ignored, so a
    /// runner cannot speak for another runner's workloads.
    fn answer(&self, node: Uuid, answer: LogAnswer) {
        let mut waiting = self
            .waiting
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if waiting
            .get(&answer.id)
            .is_some_and(|(asked, _)| *asked == node)
            && let Some((_, sender)) = waiting.remove(&answer.id)
        {
            let _ = sender.send(answer);
        }
    }
}

impl RunnerHub {
    /// Recent output of a workload's containers on a runner.
    ///
    /// # Errors
    ///
    /// The runner is not connected, does not answer in time, or reports an error.
    pub async fn logs(
        &self,
        node: Uuid,
        workload: &str,
        tail: u32,
    ) -> Result<Vec<LogLine>, String> {
        let sender = self
            .logs
            .runners
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&node)
            .map(|(_, sender)| sender.clone())
            .ok_or("the runner is not connected")?;
        let id = self.logs.id();
        let (tx, rx) = tokio::sync::oneshot::channel();
        self.logs
            .waiting
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(id, (node, tx));
        let query = LogQuery {
            id,
            workload: workload.to_owned(),
            tail: tail.min(1000),
        };
        let result = async {
            sender
                .send(query)
                .await
                .map_err(|_| "the runner is not connected".to_owned())?;
            tokio::time::timeout(LOG_TIMEOUT, rx)
                .await
                .map_err(|_| "the runner did not answer in time".to_owned())?
                .map_err(|_| "the runner closed the log stream".to_owned())
        }
        .await;
        self.logs
            .waiting
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&id);
        let answer = result?;
        if answer.error.is_empty() {
            Ok(answer.lines)
        } else {
            Err(answer.error)
        }
    }
}

impl RunnerHub {
    /// Runs one statement of the database editor on a runner and waits up to `limit` for its
    /// answer (ADR-0083).
    ///
    /// # Errors
    ///
    /// The runner is not connected (or too old to take statements) or does not answer in time.
    pub async fn query(
        &self,
        node: Uuid,
        query: Query,
        limit: Duration,
    ) -> Result<QueryAnswer, String> {
        self.queries
            .call(
                node,
                query,
                limit,
                "the runner takes no statements (agent before 0.1.5, or not connected)",
            )
            .await
    }

    /// Sends an invocation (ADR-0087) to the runner of its workload and waits up to `limit`
    /// for the answer.
    ///
    /// # Errors
    ///
    /// The runner is not connected (or too old to take invocations) or does not answer in time.
    pub async fn invoke(
        &self,
        node: Uuid,
        invocation: Invocation,
        limit: Duration,
    ) -> Result<InvocationAnswer, String> {
        self.invocations
            .call(
                node,
                invocation,
                limit,
                "the runner takes no invocations (an older agent, or not connected)",
            )
            .await
    }

    /// Sends a binding call of `opngw dev --remote` (ADR-0124 §10) to the runner of its
    /// environment and waits up to `limit` for the answer.
    ///
    /// # Errors
    ///
    /// [`BINDING_CALLS_MISSING`] when the runner takes no binding calls (an older agent, or not
    /// connected); otherwise the runner went away or did not answer in time.
    pub async fn binding_call(
        &self,
        node: Uuid,
        call: BindingCall,
        limit: Duration,
    ) -> Result<BindingCallAnswer, String> {
        self.binding_calls
            .call(node, call, limit, BINDING_CALLS_MISSING)
            .await
    }

    /// Changes so far and a receiver that wakes on the next one (ADR-0153: other instances are
    /// told about local changes).
    #[must_use]
    pub fn watch_changes(&self) -> watch::Receiver<u64> {
        self.changed.subscribe()
    }

    /// Tells every connected runner to check its assignment.
    pub fn notify(&self) {
        self.changed.send_modify(|n| *n = n.wrapping_add(1));
    }

    /// Runs the hosting loop's next pass now instead of after its tick.
    pub fn kick(&self) {
        self.kick.notify_one();
    }

    /// Waits for [`Self::kick`].
    pub async fn kicked(&self) {
        self.kick.notified().await;
    }
}

/// The runtime a runner reported, bounded (ADR-0169 §3): known sandboxes only, short strings.
fn runner_runtime(node: Uuid, r: opngw_proto::runner::RuntimeInfo) -> crate::store::RunnerRuntime {
    let now = crate::clock::now();
    let short = |v: String, n: usize| {
        let v: String = v.chars().take(n).collect();
        (!v.is_empty()).then_some(v)
    };
    let mut sandboxes: Vec<String> = r
        .sandboxes
        .into_iter()
        .filter(|s| s == "runc" || s == "runsc")
        .collect();
    sandboxes.sort();
    sandboxes.dedup();
    let probed_at = time::OffsetDateTime::from_unix_timestamp(r.probed_at)
        .ok()
        .filter(|_| r.probed_at > 0);
    let verified = sandboxes.iter().any(|s| s == "runsc");
    crate::store::RunnerRuntime {
        node_id: node,
        engine: short(r.engine, 32).unwrap_or_else(|| "docker".into()),
        sandboxes,
        runsc_version: short(r.runsc_version, 64),
        probed_at,
        verified_at: verified.then(|| probed_at.unwrap_or(now)),
        probe_error: short(r.probe_error, 256),
        updated_at: now,
    }
}

/// Most file systems and volumes of a runner's disk report that are kept.
const MAX_DISK_ENTRIES: usize = 1000;

/// The memory a runner measured (M18 placement by memory budget).
fn runner_memory(node: Uuid, m: &opngw_proto::runner::MemoryReport) -> crate::store::RunnerMemory {
    let now = crate::clock::now();
    crate::store::RunnerMemory {
        node_id: node,
        total_bytes: m.total_bytes,
        available_bytes: m.available_bytes.min(m.total_bytes),
        measured_at: time::OffsetDateTime::from_unix_timestamp(m.measured_at)
            .ok()
            .filter(|_| m.measured_at > 0)
            .unwrap_or(now),
        updated_at: now,
    }
}

/// The disk a runner measured, bounded: at most [`MAX_DISK_ENTRIES`] each, short names.
impl RunnerService {
    /// Mails every platform admin that the runner `name` became low on disk space.
    async fn alert_disk_low(&self, name: &str, disk: &crate::store::RunnerDisk) {
        let Some((store, mail)) = &self.alerts else {
            return;
        };
        let admins = match store.platform_admins().await {
            Ok(admins) => admins,
            Err(error) => {
                tracing::error!(%error, "cannot read the platform admins");
                return;
            }
        };
        let (subject, text) = disk_low_mail(name, disk);
        for admin in admins {
            // A full queue is logged by the mailer.
            let _queued = mail.send(crate::mail::Message {
                kind: "runner.disk_low",
                to: admin.email,
                from_name: "opngw".to_owned(),
                subject: subject.clone(),
                html: format!(
                    "<p>{}</p>",
                    text.replace('&', "&amp;")
                        .replace('<', "&lt;")
                        .replace('>', "&gt;")
                        .replace('\n', "<br>")
                ),
                text: text.clone(),
            });
        }
    }
}

/// The subject and text of the mail about a runner low on disk space.
#[allow(clippy::cast_precision_loss)] // a rounded size for people
fn disk_low_mail(name: &str, disk: &crate::store::RunnerDisk) -> (String, String) {
    use std::fmt::Write as _;
    let gib = |bytes: u64| format!("{:.1} GiB", bytes as f64 / f64::from(1u32 << 30));
    let mut text = format!(
        "The runner {name} is low on disk space; containers and builds on it may fail to write.\n\n"
    );
    for f in disk.low() {
        let _ = writeln!(
            text,
            "{}: {} free of {}",
            f.path,
            gib(f.available_bytes),
            gib(f.total_bytes)
        );
    }
    text.push_str(
        "\nFree space on the runner (images, volumes, logs), or give its file systems more room. \
         The node list shows its file systems and the largest volumes.",
    );
    (format!("Runner {name} is low on disk space"), text)
}

fn runner_disk(node: Uuid, d: opngw_proto::runner::DiskReport) -> crate::store::RunnerDisk {
    let now = crate::clock::now();
    let short = |v: String, n: usize| v.chars().take(n).collect::<String>();
    crate::store::RunnerDisk {
        node_id: node,
        file_systems: d
            .file_systems
            .into_iter()
            .take(MAX_DISK_ENTRIES)
            .map(|f| crate::store::FileSystemSpace {
                path: short(f.path, 256),
                total_bytes: f.total_bytes,
                available_bytes: f.available_bytes.min(f.total_bytes),
            })
            .collect(),
        volumes: d
            .volumes
            .into_iter()
            .take(MAX_DISK_ENTRIES)
            .map(|v| crate::store::VolumeUsage {
                name: short(v.name, 256),
                used_bytes: v.used_bytes,
            })
            .collect(),
        measured_at: time::OffsetDateTime::from_unix_timestamp(d.measured_at)
            .ok()
            .filter(|_| d.measured_at > 0)
            .unwrap_or(now),
        updated_at: now,
    }
}

/// Most capabilities a runner report keeps.
const MAX_CAPABILITIES: usize = 32;

/// The capabilities a runner reported (ADR-0170 §6), bounded: short names of lower-case letters,
/// digits and `-`, sorted, without duplicates; anything else is dropped.
fn runner_capabilities(reported: Vec<String>) -> Vec<String> {
    let mut found: Vec<String> = reported
        .into_iter()
        .filter(|c| {
            !c.is_empty()
                && c.len() <= 64
                && c.chars()
                    .all(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit() || ch == '-')
        })
        .collect();
    found.sort();
    found.dedup();
    found.truncate(MAX_CAPABILITIES);
    found
}

/// gRPC service for runner nodes.
#[derive(Debug, Clone)]
pub struct RunnerService {
    nodes: Arc<dyn ConfigStore>,
    runners: Arc<dyn RunnerStore>,
    hub: Arc<RunnerHub>,
    signer: Arc<Signer>,
    secrets: Option<(Arc<dyn HostingStore>, Arc<opngw_pki::vault::Vault>)>,
    github: Option<(Arc<dyn crate::store::GitHubStore>, crate::github::GitHub)>,
    backup: Option<crate::databases::BackupTarget>,
    /// Interval of scheduled Durable Object backups (ADR-0092); `None`: on request only.
    objects_backup: Option<time::Duration>,
    postgres: Option<Arc<dyn crate::store::DatabaseStore>>,
    bindings: Option<Arc<Bindings>>,
    /// The internal DNS zone runners answer (ADR-0118); `None`: off.
    internal_dns: Option<Arc<ZoneSettings>>,
    /// Where component identities are signed (ADR-0162 §2); `None`: no PKI.
    identities: Option<(
        Arc<dyn crate::store::PkiStore>,
        Arc<opngw_pki::vault::Vault>,
    )>,
    /// The pool targets of the configuration version the gateways activated, by version.
    routed_targets: Arc<std::sync::Mutex<Option<(i64, Targets)>>>,
    /// Who hears of a runner low on disk space: the platform admins by mail; `None`: no mail.
    alerts: Option<(Arc<dyn crate::store::Store>, crate::mail::Mailer)>,
}

/// What the internal DNS zone of a runner is built from besides the store (ADR-0118).
#[derive(Debug)]
pub struct ZoneSettings {
    pub config: crate::internal_dns::InternalDnsConfig,
    /// Whether the SMTP submission listener runs (`smtp.opngw`).
    pub smtp: bool,
}

/// What the runners' bindings proxies need (ADR-0083): where the gateways' bindings listener is,
/// and the PKI that issues the environments' identities.
#[derive(Debug)]
pub struct Bindings {
    pub gateway: String,
    pub pki: Arc<dyn crate::store::PkiStore>,
    pub vault: Arc<opngw_pki::vault::Vault>,
    /// Where the environments' bucket keys and SQLite tokens are (the SDK endpoint signs with
    /// them); without these the set carries PostgreSQL credentials only.
    secrets: Option<(
        Arc<dyn crate::store::HostingStore>,
        Arc<dyn crate::store::StorageStore>,
    )>,
    /// Identities issued by this control-plane instance, by application and environment:
    /// certificate chain, key (PEM) and expiry.
    identities: std::sync::Mutex<Identities>,
}

/// Issued identities by application and environment: certificate chain, key (PEM) and expiry.
type Identities = std::collections::HashMap<(Uuid, String), (String, String, time::OffsetDateTime)>;

/// Validity of an environment's identity.
const IDENTITY_DAYS: i64 = 90;
/// An identity is renewed when less than this is left.
const IDENTITY_RENEW: time::Duration = time::Duration::days(30);
/// The binding set is sent again at least this often (renewed identities).
const BINDINGS_REFRESH: Duration = Duration::from_hours(6);
/// Validity of a component's identity (ADR-0162 §2); runners renew it with a new key pair.
const COMPONENT_IDENTITY_DAYS: i64 = 7;
/// Most identities one `Identities` call signs.
const MAX_IDENTITY_REQUESTS: usize = 256;

impl Bindings {
    #[must_use]
    pub fn new(
        gateway: String,
        pki: Arc<dyn crate::store::PkiStore>,
        vault: Arc<opngw_pki::vault::Vault>,
    ) -> Self {
        Self {
            gateway,
            pki,
            vault,
            secrets: None,
            identities: std::sync::Mutex::default(),
        }
    }

    /// The stores of the environments' secrets and bucket keys.
    #[must_use]
    pub fn with_secrets(
        mut self,
        hosting: Arc<dyn crate::store::HostingStore>,
        storage: Arc<dyn crate::store::StorageStore>,
    ) -> Self {
        self.secrets = Some((hosting, storage));
        self
    }

    /// An environment secret in clear text; `None` when it is not set.
    async fn secret(
        &self,
        hosting: &dyn crate::store::HostingStore,
        (application, environment, name): (Uuid, &str, &str),
    ) -> Result<Option<String>, String> {
        let Some((sealed, _)) = hosting
            .app_secret_value(application, environment, name)
            .await
            .map_err(|e| e.to_string())?
        else {
            return Ok(None);
        };
        let value =
            crate::hosting::open_secret(&self.vault, application, environment, name, &sealed)
                .map_err(|e| e.to_string())?;
        String::from_utf8(value)
            .map(Some)
            .map_err(|_| format!("secret {name} is not text"))
    }

    /// The binding set a runner receives (also for tests and diagnostics).
    ///
    /// # Errors
    ///
    /// The store, the PKI or the vault failed.
    pub async fn set_for(
        &self,
        store: &dyn crate::store::DatabaseStore,
        node: Uuid,
    ) -> Result<BindingSet, String> {
        binding_set(self, store, node).await.map(|(set, _)| set)
    }

    /// The identity of an environment, issued or renewed when needed; and the CA (PEM).
    async fn identity(
        &self,
        application: Uuid,
        environment: &str,
    ) -> Result<(String, String, String), String> {
        let ca = crate::ca::load(self.pki.as_ref(), Some(&self.vault), "infra")
            .await
            .map_err(|e| e.to_string())?;
        let ca_pem = opngw_pki::export::pem(&ca.cert);
        let key = (application, environment.to_owned());
        let now = crate::clock::now();
        if let Some((chain, pem, not_after)) = self
            .identities
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&key)
            && *not_after - now > IDENTITY_RENEW
        {
            return Ok((chain.clone(), pem.clone(), ca_pem));
        }
        let uri = format!(
            "{}{application}/{environment}",
            opngw_core::snapshot::ENVIRONMENT_IDENTITY
        );
        let leaf = opngw_pki::LeafRequest {
            profile: opngw_pki::Profile::Client,
            // At most 64 characters; the URI names the environment exactly.
            common_name: format!("opngw environment {environment}")
                .chars()
                .take(64)
                .collect(),
            subject_alt_names: vec![uri.clone()],
            validity_days: IDENTITY_DAYS,
            key: opngw_pki::KeySource::Generate(opngw_pki::KeyAlgorithm::EcdsaP256),
        };
        let issued = ca
            .issue(&leaf, &opngw_pki::Revocation::default())
            .map_err(|e| e.to_string())?;
        let record = crate::store::StoredCert {
            serial: issued.serial.clone(),
            ca_id: "infra".into(),
            tenant_id: None,
            profile: "client".into(),
            common_name: leaf.common_name.clone(),
            names: vec![uri],
            cert_der: issued.cert.to_vec(),
            not_after: issued.not_after,
            created_at: now,
            created_by: None,
            revoked_at: None,
        };
        self.pki
            .add_certificate(&record, None)
            .await
            .map_err(|e| e.to_string())?;
        let chain = format!(
            "{}{}",
            opngw_pki::export::pem(&issued.cert),
            opngw_pki::export::pem(&issued.chain[0])
        );
        let pem = opngw_pki::export::key_pem(issued.key.as_deref().unwrap_or_default());
        self.identities
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(key, (chain.clone(), pem.clone(), issued.not_after));
        Ok((chain, pem, ca_pem))
    }
}

/// Signs a component's identity (ADR-0162 §2) with the workload CA: the URI names the component,
/// the DNS names are the component name and, when the application's name makes a valid one, its
/// internal name (ADR-0118). Only the CSR's public key is used.
async fn component_identity(
    pki: &dyn crate::store::PkiStore,
    vault: &opngw_pki::vault::Vault,
    workload: &opngw_core::workload::Workload,
    application_name: Option<&str>,
    csr_pem: &str,
) -> Result<ComponentIdentity, String> {
    let ca = crate::ca::intermediate(
        pki,
        Some(vault),
        crate::ca::WORKLOAD_CA,
        "opngw workload CA",
        "component identities",
    )
    .await
    .map_err(|e| format!("workload CA: {e}"))?;
    let root = ca
        .parents
        .last()
        .map(opngw_pki::export::pem)
        .ok_or_else(|| "incomplete CA hierarchy".to_owned())?;
    let uri = format!(
        "{}{}/{}/{}",
        opngw_core::snapshot::COMPONENT_IDENTITY,
        workload.application,
        workload.environment,
        workload.component
    );
    let mut names = vec![uri.clone()];
    if crate::internal_dns::valid_name(&workload.component) {
        names.push(workload.component.clone());
    }
    if let Some(application) = application_name {
        let internal = format!(
            "{}.{}.{application}.{}",
            workload.component,
            workload.environment,
            crate::internal_dns::TENANT_ZONE
        );
        if crate::internal_dns::valid_name(&internal) {
            names.push(internal);
        }
    }
    let leaf = opngw_pki::LeafRequest {
        // Server and client: the same certificate serves and calls (mTLS, ADR-0162 §3).
        profile: opngw_pki::Profile::Node,
        common_name: format!("opngw component {}", workload.component)
            .chars()
            .take(64)
            .collect(),
        subject_alt_names: names.clone(),
        validity_days: COMPONENT_IDENTITY_DAYS,
        key: opngw_pki::KeySource::Csr(csr_pem.to_owned()),
    };
    let issued = ca
        .issue(&leaf, &opngw_pki::Revocation::default())
        .map_err(|e| e.to_string())?;
    let record = crate::store::StoredCert {
        serial: issued.serial.clone(),
        ca_id: crate::ca::WORKLOAD_CA.into(),
        tenant_id: None,
        profile: "node".into(),
        common_name: leaf.common_name.clone(),
        names,
        cert_der: issued.cert.to_vec(),
        not_after: issued.not_after,
        created_at: crate::clock::now(),
        created_by: None,
        revoked_at: None,
    };
    pki.add_certificate(&record, None)
        .await
        .map_err(|e| e.to_string())?;
    Ok(ComponentIdentity {
        workload: workload.id.clone(),
        cert_pem: format!(
            "{}{}",
            opngw_pki::export::pem(&issued.cert),
            opngw_pki::export::pem(&issued.chain[0])
        ),
        ca_pem: root,
        not_after: issued.not_after.unix_timestamp(),
        error: String::new(),
    })
}

impl RunnerService {
    /// Hands out application secrets to runners (needs the vault).
    #[must_use]
    pub fn with_secrets(
        mut self,
        hosting: Arc<dyn HostingStore>,
        vault: Option<Arc<opngw_pki::vault::Vault>>,
    ) -> Self {
        self.secrets = vault.map(|vault| (hosting, vault));
        self
    }

    /// Creates the service.
    #[must_use]
    pub fn new(
        nodes: Arc<dyn ConfigStore>,
        runners: Arc<dyn RunnerStore>,
        hub: Arc<RunnerHub>,
        signer: Arc<Signer>,
    ) -> Self {
        Self {
            nodes,
            runners,
            hub,
            signer,
            secrets: None,
            github: None,
            backup: None,
            objects_backup: Some(time::Duration::minutes(i64::from(
                crate::config::OBJECTS_BACKUP_MINUTES,
            ))),
            postgres: None,
            bindings: None,
            internal_dns: None,
            identities: None,
            routed_targets: Arc::default(),
            alerts: None,
        }
    }

    /// Hands runners their part of the internal DNS zone (ADR-0118) when it is enabled.
    #[must_use]
    pub fn with_internal_dns(
        mut self,
        config: Option<crate::internal_dns::InternalDnsConfig>,
        smtp: bool,
    ) -> Self {
        self.internal_dns = config
            .filter(|c| c.enabled)
            .map(|config| Arc::new(ZoneSettings { config, smtp }));
        self
    }

    /// The schedule of Durable Object backups (ADR-0092); `None`: on request only.
    #[must_use]
    pub fn with_object_backups(mut self, interval: Option<time::Duration>) -> Self {
        self.objects_backup = interval;
        self
    }

    /// Mails the platform admins when a runner becomes low on disk space; without a mail server
    /// the platform event is all.
    #[must_use]
    pub fn with_alerts(
        mut self,
        store: Arc<dyn crate::store::Store>,
        mail: Option<crate::mail::Mailer>,
    ) -> Self {
        self.alerts = mail.map(|mail| (store, mail));
        self
    }

    /// Signs the component identities runners ask for (ADR-0162 §2); needs the vault.
    #[must_use]
    pub fn with_identities(
        mut self,
        pki: Arc<dyn crate::store::PkiStore>,
        vault: Option<Arc<opngw_pki::vault::Vault>>,
    ) -> Self {
        self.identities = vault.map(|vault| (pki, vault));
        self
    }

    /// Hands runners the bindings of their environments (ADR-0083); needs the PostgreSQL store
    /// (`with_postgres_jobs`) as well.
    #[must_use]
    pub fn with_bindings(mut self, bindings: Option<Bindings>) -> Self {
        self.bindings = bindings.map(Arc::new);
        self
    }

    /// Hands runners the exports and imports of the PostgreSQL instances they run (ADR-0080).
    #[must_use]
    pub fn with_postgres_jobs(mut self, store: Arc<dyn crate::store::DatabaseStore>) -> Self {
        self.postgres = Some(store);
        self
    }

    /// Hands runners the bucket of PostgreSQL backups (ADR-0069).
    #[must_use]
    pub fn with_backup(mut self, backup: Option<crate::databases::BackupTarget>) -> Self {
        self.backup = backup;
        self
    }

    /// Builds of sources read through a GitHub installation get an installation token.
    #[must_use]
    pub fn with_github(
        mut self,
        store: Arc<dyn crate::store::GitHubStore>,
        client: crate::github::GitHub,
    ) -> Self {
        self.github = Some((store, client));
        self
    }

    /// The approved runner node behind the node token.
    async fn authenticate<T>(&self, request: &Request<T>) -> Result<Node, Status> {
        let node = self.node(request).await?;
        if node.role != NodeRole::Runner {
            return Err(Status::permission_denied("only runner nodes run workloads"));
        }
        Ok(node)
    }

    /// The approved runner or builder node behind the node token: the build calls are the only
    /// ones open to builder nodes (ADR-0167).
    async fn authenticate_builds<T>(&self, request: &Request<T>) -> Result<Node, Status> {
        let node = self.node(request).await?;
        if !matches!(node.role, NodeRole::Runner | NodeRole::Builder) {
            return Err(Status::permission_denied(
                "only runner and builder nodes build images",
            ));
        }
        Ok(node)
    }

    /// The approved node behind the node token.
    async fn node<T>(&self, request: &Request<T>) -> Result<Node, Status> {
        let token = request
            .metadata()
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
            .ok_or_else(|| Status::unauthenticated("node token required"))?;
        match self.nodes.node_by_token(&hash_token(token)).await {
            Ok(Some(node)) if !node.approved => Err(Status::failed_precondition(
                "the node waits for approval in the console",
            )),
            Ok(Some(node)) => Ok(node),
            Ok(None) => Err(Status::unauthenticated("unknown node token")),
            Err(err) => {
                tracing::error!(error = %err, "node lookup failed");
                Err(Status::internal("internal error"))
            }
        }
    }
}

/// A runner's report of an object backup as the store records it, with its application; `None`
/// when it is malformed.
impl RunnerService {
    /// Records the restores a runner applied or failed (ADR-0092 addendum); a failed one makes
    /// the hosting loop fail the deployment that carries it at once.
    async fn object_restores(
        &self,
        node: &Node,
        restores: &[opngw_proto::runner::ObjectRestoreReport],
        now: time::OffsetDateTime,
    ) -> Result<(), Status> {
        let mut failed = false;
        for restore in restores {
            let (Ok(application), Ok(id)) = (
                restore.application.parse::<Uuid>(),
                restore.id.parse::<Uuid>(),
            ) else {
                tracing::warn!(node = %node.name, "malformed object restore report");
                continue;
            };
            if restore.environment.is_empty() || restore.environment.len() > 64 {
                continue;
            }
            let error = (!restore.error.is_empty())
                .then(|| restore.error.chars().take(1000).collect::<String>());
            let changed = self
                .runners
                .record_object_restore(
                    (node.id, application, &restore.environment),
                    id,
                    error.as_deref(),
                    now,
                )
                .await
                .map_err(|err| {
                    tracing::error!(error = %err, "cannot record an object restore");
                    Status::internal("internal error")
                })?;
            // Not the environment's restore: a class moved from another application (ADR-0134 §2).
            let changed = changed
                || self
                    .runners
                    .record_object_transfer(
                        (application, &restore.environment),
                        id,
                        error.as_deref(),
                        now,
                    )
                    .await
                    .map_err(|err| {
                        tracing::error!(error = %err, "cannot record an object transfer");
                        Status::internal("internal error")
                    })?;
            if !changed {
                continue;
            }
            if let Some(error) = &error {
                failed = true;
                tracing::warn!(%application, environment = restore.environment, restore = %id,
                    error, "restore of Durable Objects failed");
            } else {
                tracing::info!(%application, environment = restore.environment, restore = %id,
                    files = restore.files, "Durable Objects restored");
            }
        }
        if failed {
            self.hub.kick();
        }
        Ok(())
    }
}

fn object_backup_outcome(
    node: Uuid,
    report: &opngw_proto::runner::ObjectBackupReport,
) -> Option<(Uuid, crate::store::ObjectBackupOutcome)> {
    let application = report.application.parse::<Uuid>().ok()?;
    if report.environment.is_empty() || report.environment.len() > 64 {
        return None;
    }
    let request = match report.request.as_str() {
        "" => None,
        r => Some(r.parse::<Uuid>().ok()?),
    };
    let backup = match report.backup.as_str() {
        "" => None,
        id => Some(crate::store::ObjectBackup {
            id: id.parse::<i64>().ok().filter(|ms| *ms > 0)?,
            node,
            files: report.files,
            bytes: report.bytes,
            uploaded_bytes: report.uploaded_bytes,
            request,
        }),
    };
    let removed = report
        .removed
        .iter()
        .map(|id| id.parse::<i64>().ok())
        .collect::<Option<Vec<_>>>()?;
    let error =
        (!report.error.is_empty()).then(|| report.error.chars().take(1000).collect::<String>());
    Some((
        application,
        crate::store::ObjectBackupOutcome {
            request,
            backup,
            error,
            removed,
        },
    ))
}

/// The first agent release that removes retired volumes; older ones refuse an assignment with
/// fields they do not know (ADR-0120 addendum).
pub const RETIRED_VOLUMES_AGENT: &str = "0.1.6";

/// Signs the runner's current assignment; runners from [`RETIRED_VOLUMES_AGENT`] on also get the
/// volumes and objects directories of removed workloads to remove.
async fn signed(
    runners: &dyn RunnerStore,
    signer: &Signer,
    node: Uuid,
    software_version: &str,
    internal_dns: Option<&ZoneSettings>,
) -> Result<SignedAssignment, Status> {
    let internal = |err: StoreError| {
        tracing::error!(error = %err, "cannot read the assignment");
        Status::internal("internal error")
    };
    let (version, workloads) = runners.assignment(node).await.map_err(|err| match err {
        StoreError::NotFound => Status::unauthenticated("node removed"),
        err => internal(err),
    })?;
    let (retired_volumes, retired_objects) =
        if crate::hosting::version_at_least(Some(software_version), RETIRED_VOLUMES_AGENT) {
            runners.retired_on(node).await.map_err(internal)?
        } else {
            (Vec::new(), Vec::new())
        };
    let zone = match internal_dns {
        Some(settings)
            if crate::hosting::version_at_least(
                Some(software_version),
                crate::internal_dns::INTERNAL_DNS_AGENT,
            ) =>
        {
            let mut ids: Vec<String> = workloads.iter().map(|w| w.application.clone()).collect();
            ids.sort();
            ids.dedup();
            let applications = runners.application_names(&ids).await.map_err(internal)?;
            let nodes = runners.zone_nodes().await.map_err(internal)?;
            Some(crate::internal_dns::runner_zone(
                &settings.config,
                settings.smtp,
                &workloads,
                &applications,
                &nodes,
            ))
        }
        _ => None,
    };
    let bytes = serde_json::to_vec(&Assignment {
        version,
        workloads,
        retired_volumes,
        retired_objects,
        internal_dns: zone,
    })
    .map_err(|_| Status::internal("internal error"))?;
    Ok(SignedAssignment {
        version,
        signature: signer.sign_message(&bytes),
        assignment: bytes,
    })
}

/// An object host as a runner reports it (ADR-0121 §16), checked and cut to size.
fn object_host(
    node: Uuid,
    h: opngw_proto::runner::ObjectHostReport,
) -> Result<crate::store::ObjectHost, String> {
    let text = |value: String, max: usize| -> Option<String> {
        let value: String = value.chars().take(max).collect();
        (!value.is_empty()).then_some(value)
    };
    let application = h
        .application
        .parse::<Uuid>()
        .map_err(|_| "object host: application is not an id".to_owned())?;
    if !matches!(h.runtime.as_str(), "isolate" | "container") {
        return Err(format!("object host: unknown runtime {:?}", h.runtime));
    }
    if !matches!(
        h.state.as_str(),
        "starting" | "running" | "asleep" | "stopped" | "failed"
    ) {
        return Err(format!("object host: unknown state {:?}", h.state));
    }
    if h.environment.is_empty() || h.environment.len() > 64 || h.component.len() > 64 {
        return Err("object host: environment or component out of range".into());
    }
    Ok(crate::store::ObjectHost {
        application,
        environment: h.environment,
        component: text(h.component, 64),
        node,
        runtime: h.runtime,
        state: h.state,
        language: text(h.language, 32),
        sdk_version: text(h.sdk_version, 64),
        classes: h
            .classes
            .into_iter()
            .take(64)
            .map(|c| c.chars().take(128).collect())
            .collect(),
        message: text(h.message, 1024),
        updated_at: crate::clock::now(),
    })
}

/// A Durable Object namespace: the class, where its objects live and their key; the proxy
/// presents the invocation token to the object hosts (ADR-0121 §3, §4).
async fn object_namespace(
    bindings: &Bindings,
    (application, environment): (Uuid, &str),
    b: &crate::store::EnvironmentBinding,
    binding: &mut Binding,
) -> Result<(), String> {
    let mut parts = b.target.splitn(4, '/');
    parts
        .next()
        .unwrap_or_default()
        .clone_into(&mut binding.component);
    parts
        .next()
        .unwrap_or_default()
        .clone_into(&mut binding.class_name);
    parts
        .next()
        .unwrap_or_default()
        .clone_into(&mut binding.runtime);
    // A renamed class keeps the storage of the class it was (ADR-0122); a class moved from
    // another application carries that application's whole key after `=` (ADR-0134 §2).
    let storage = parts.next().filter(|c| !c.is_empty());
    binding.unique_key = match storage.and_then(|s| s.strip_prefix('=')) {
        Some(key) => key.to_owned(),
        None => crate::hosting::object_unique_key(
            application,
            environment,
            storage.unwrap_or(&binding.class_name),
        ),
    };
    binding.caller = format!("{application}/{environment}");
    if let Some((hosting, _)) = &bindings.secrets {
        binding.token = bindings
            .secret(
                hosting.as_ref(),
                (application, environment, crate::hosting::INVOCATION_TOKEN),
            )
            .await?
            .unwrap_or_default();
    }
    Ok(())
}

/// One binding with the environment's credential for it (bucket key, SQLite token, PostgreSQL
/// roles); without the stores of secrets only PostgreSQL's.
#[allow(clippy::too_many_lines)] // one arm per binding kind
async fn credentials(
    bindings: &Bindings,
    store: &dyn crate::store::DatabaseStore,
    (tenant, application, environment): (Uuid, Uuid, &str),
    b: &crate::store::EnvironmentBinding,
) -> Result<Binding, String> {
    let mut binding = Binding {
        name: b.name.clone(),
        kind: b.kind.clone(),
        ..Binding::default()
    };
    if let Some((hosting, storage)) = &bindings.secrets {
        let scope = (application, environment);
        match binding.kind.as_str() {
            "bucket" => {
                let secret = format!("{}-{}", binding.name, opngw_core::manifest::BUCKET_SECRET);
                if let Some(bucket) = storage
                    .app_bucket(scope.0, scope.1, &binding.name)
                    .await
                    .map_err(|e| e.to_string())?
                {
                    binding.bucket = bucket.bucket;
                    binding.access_key_id = bucket.key_id.unwrap_or_default();
                }
                binding.secret_access_key = bindings
                    .secret(hosting.as_ref(), (scope.0, scope.1, &secret))
                    .await?
                    .unwrap_or_default();
            }
            "sqlite" => {
                let secret = format!("{}-{}", binding.name, opngw_core::manifest::SQLITE_SECRET);
                binding.database_id.clone_from(&b.target);
                binding.token = bindings
                    .secret(hosting.as_ref(), (scope.0, scope.1, &secret))
                    .await?
                    .unwrap_or_default();
            }
            // KV namespaces and queues (ADR-0090): their database and its token, which only the
            // proxy holds.
            "kv" | "queue" => {
                let secret = if binding.kind == "kv" {
                    crate::provision::kv_link(&binding.name).1
                } else {
                    crate::provision::QUEUES_SECRET.to_owned()
                };
                binding.database_id.clone_from(&b.target);
                binding.token = bindings
                    .secret(hosting.as_ref(), (scope.0, scope.1, &secret))
                    .await?
                    .unwrap_or_default();
            }
            // Analytics Engine (ADR-0140 §2): the tenant's analytics database, the environment's
            // token for it and the dataset.
            "analytics_engine" => {
                if let Some(database) = store
                    .analytics_database(tenant)
                    .await
                    .map_err(|e| e.to_string())?
                {
                    binding.database_id = database.to_string();
                }
                binding.token = bindings
                    .secret(
                        hosting.as_ref(),
                        (scope.0, scope.1, crate::provision::ANALYTICS_SECRET),
                    )
                    .await?
                    .unwrap_or_default();
                binding.settings = serde_json::json!({ "dataset": b.target }).to_string();
            }
            _ => {}
        }
    }
    if binding.kind == "service" {
        // The target component (the proxy sends it as host) and who calls (ADR-0087).
        let (target, entrypoint) = b.target.split_once('#').unwrap_or((&b.target, ""));
        binding.component = target.rsplit('/').next().unwrap_or_default().to_owned();
        // A named entrypoint (ADR-0122), sent by the proxy as `x-opngw-entrypoint`.
        entrypoint.clone_into(&mut binding.entrypoint);
        binding.caller = format!("{application}/{environment}");
    }
    if binding.kind == crate::provision::OBJECT_BINDING {
        object_namespace(bindings, (application, environment), b, &mut binding).await?;
    }
    if binding.kind == "email" {
        // The proxy names the environment in the path and proves it with the token (ADR-0108 §8).
        binding.caller = format!("{application}/{environment}");
        if let Some((hosting, _)) = &bindings.secrets {
            binding.token = bindings
                .secret(
                    hosting.as_ref(),
                    (
                        application,
                        environment,
                        crate::api::email_bindings::EMAIL_SECRET,
                    ),
                )
                .await?
                .unwrap_or_default();
        }
    }
    if binding.kind == "stream" || binding.kind == "media" {
        // The proxy names the environment in the path; `stream` proves it with the token
        // (ADR-0131 §7).
        binding.caller = format!("{application}/{environment}");
        if binding.kind == "stream"
            && let Some((hosting, _)) = &bindings.secrets
        {
            binding.token = bindings
                .secret(
                    hosting.as_ref(),
                    (
                        application,
                        environment,
                        crate::api::stream_bindings::STREAM_SECRET,
                    ),
                )
                .await?
                .unwrap_or_default();
        }
    }
    if binding.kind == "realtime" {
        // The proxy names the environment in the path and proves it with the token (ADR-0156 §4).
        binding.caller = format!("{application}/{environment}");
        if let Some((hosting, _)) = &bindings.secrets {
            binding.token = bindings
                .secret(
                    hosting.as_ref(),
                    (
                        application,
                        environment,
                        crate::api::realtime_bindings::REALTIME_SECRET,
                    ),
                )
                .await?
                .unwrap_or_default();
        }
    }
    if binding.kind == "vectorize" {
        vector_index(bindings, (application, environment), b, &mut binding).await?;
    }
    if binding.kind == "browser" {
        // The tenant and its limits (ADR-0130 §1), filled in by the store.
        binding.settings.clone_from(&b.target);
    }
    if binding.kind == "workflow" {
        // The proxy names the environment in the path and proves it with the token (ADR-0091).
        binding.component.clone_from(&b.target);
        binding.caller = format!("{application}/{environment}");
        if let Some((hosting, _)) = &bindings.secrets {
            binding.token = bindings
                .secret(
                    hosting.as_ref(),
                    (application, environment, crate::provision::WORKFLOWS_SECRET),
                )
                .await?
                .unwrap_or_default();
        }
    }
    if binding.kind == "postgres"
        && let Ok(id) = b.target.parse::<Uuid>()
        && let Some(instance) = store
            .postgres_instance(tenant, id)
            .await
            .map_err(|e| e.to_string())?
    {
        let passwords = crate::postgres::open_passwords(&bindings.vault, &instance)?;
        let (database, owner, user) = opngw_core::manifest::postgres_names(&instance.name);
        binding.database = database;
        binding.user = user;
        binding.password = passwords
            .get("PG_APP_PASSWORD")
            .cloned()
            .unwrap_or_default();
        binding.owner_user = owner;
        binding.owner_password = passwords
            .get("PG_OWNER_PASSWORD")
            .cloned()
            .unwrap_or_default();
    }
    Ok(binding)
}

/// A vector index (ADR-0126 §4): its store's database and owner role, from the binding's target
/// ([`crate::provision::vector_target`]), the owner's password from the environment's secrets, and
/// the index's settings.
async fn vector_index(
    bindings: &Bindings,
    (application, environment): (Uuid, &str),
    b: &crate::store::EnvironmentBinding,
    binding: &mut Binding,
) -> Result<(), String> {
    let target: serde_json::Value =
        serde_json::from_str(&b.target).map_err(|e| format!("vector index {}: {e}", b.name))?;
    let text = |key: &str| {
        target
            .get(key)
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default()
            .to_owned()
    };
    binding.component = text("store");
    binding.database = text("database");
    binding.owner_user = text("owner");
    binding.settings = serde_json::json!({
        "dimensions": target.get("dimensions"),
        "metric": target.get("metric"),
        "metadata_indexes": target.get("metadata_indexes"),
    })
    .to_string();
    if let Some((hosting, _)) = &bindings.secrets {
        binding.owner_password = bindings
            .secret(
                hosting.as_ref(),
                (
                    application,
                    environment,
                    &format!("{}-owner-password", binding.component),
                ),
            )
            .await?
            .unwrap_or_default();
    }
    Ok(())
}

/// The bindings of a runner's environments; the digest leaves out the identities, which are
/// renewed on their own schedule.
async fn binding_set(
    bindings: &Bindings,
    store: &dyn crate::store::DatabaseStore,
    node: Uuid,
) -> Result<(BindingSet, String), String> {
    let environments = store
        .runner_bindings(node)
        .await
        .map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    let mut digest = String::new();
    let mut ca = String::new();
    for env in environments {
        let (cert_pem, key_pem, ca_pem) =
            bindings.identity(env.application, &env.environment).await?;
        ca = ca_pem;
        let mut list = Vec::new();
        for b in &env.bindings {
            let binding = credentials(
                bindings,
                store,
                (env.tenant, env.application, &env.environment),
                b,
            )
            .await?;
            {
                use std::fmt::Write;
                let _ = write!(
                    digest,
                    "{}/{}/{}:{}:{}:{};",
                    env.application,
                    env.environment,
                    binding.name,
                    binding.kind,
                    binding.database.clone() + &binding.component + &binding.settings,
                    ring::digest::digest(
                        &ring::digest::SHA256,
                        format!(
                            "{}{}{}{}{}{}",
                            binding.password,
                            binding.owner_password,
                            binding.bucket,
                            binding.access_key_id,
                            binding.secret_access_key,
                            binding.token
                        )
                        .as_bytes()
                    )
                    .as_ref()
                    .iter()
                    .take(8)
                    .fold(String::new(), |mut h, b| {
                        let _ = write!(h, "{b:02x}");
                        h
                    })
                );
            }
            list.push(binding);
        }
        out.push(BindingEnvironment {
            tenant: env.tenant.to_string(),
            application: env.application.to_string(),
            network: crate::hosting::network_label(env.application, &env.environment),
            environment: env.environment,
            cert_pem,
            key_pem,
            bindings: list,
        });
    }
    if ca.is_empty() {
        // No environment yet; the CA still lets the proxy check gateways once one arrives.
        ca = crate::ca::load(bindings.pki.as_ref(), Some(&bindings.vault), "infra")
            .await
            .map_or_else(|_| String::new(), |ca| opngw_pki::export::pem(&ca.cert));
    }
    Ok((
        BindingSet {
            gateway: bindings.gateway.clone(),
            ca_pem: ca,
            environments: out,
        },
        digest,
    ))
}

fn container(
    node: Uuid,
    c: opngw_proto::runner::Container,
) -> Result<ContainerState, &'static str> {
    if c.workload.is_empty() || c.workload.len() > 63 || c.fingerprint.len() > 64 {
        return Err("invalid workload or fingerprint");
    }
    let state = STATES
        .iter()
        .find(|s| **s == c.state)
        .ok_or("unknown container state")?;
    let short = |text: String| {
        let text: String = text.chars().take(512).collect();
        (!text.is_empty()).then_some(text)
    };
    Ok(ContainerState {
        node_id: node,
        workload_id: c.workload,
        replica: c.replica,
        state: (*state).to_owned(),
        fingerprint: c.fingerprint,
        address: short(c.address),
        exit_code: c.exit_code,
        message: short(c.message),
        restart: restart(
            c.restarted_at,
            &c.restart_reason,
            c.restarts,
            c.restart_exit_code,
        ),
        isolate_host: isolate_host(c.isolate_host),
        heap: (c.heap_limit_bytes > 0).then(|| crate::store::Heap {
            used_peak_bytes: c.heap_used_peak_bytes.min(c.heap_limit_bytes),
            limit_bytes: c.heap_limit_bytes,
        }),
        updated_at: crate::clock::now(),
    })
}

/// The isolate host a runner reports for an isolate: its group name (a tenant id, `shared` or
/// `objects-<network>`, with `~<class>`), else none.
fn isolate_host(host: String) -> Option<String> {
    let valid = !host.is_empty()
        && host.len() <= 128
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~'));
    valid.then_some(host)
}

/// Why a container or an isolate's host stopped and was started again (ADR-0086 addendum
/// 2026-12-08).
pub const RESTART_REASONS: [&str; 5] = ["memory", "pids_limit", "heap", "crashed", "stalled"];

/// A reported restart: an unknown reason is kept as `crashed`, a time that is no time drops the
/// restart, and only a crash keeps its exit code.
fn restart(at: Option<i64>, reason: &str, count: u32, exit_code: Option<i64>) -> Option<Restart> {
    let at = time::OffsetDateTime::from_unix_timestamp(at?).ok()?;
    let reason = RESTART_REASONS
        .iter()
        .find(|r| **r == reason)
        .unwrap_or(&"crashed");
    Some(Restart {
        at,
        reason: (*reason).to_owned(),
        count: count.max(1),
        exit_code: exit_code.filter(|_| *reason == "crashed"),
    })
}

impl RunnerService {
    /// The job for a build, with the source token opened for this build only.
    /// The login of the external registry a build pushes to (ADR-0167), opened for this job.
    async fn push_login(&self, build: &crate::store::AppBuild) -> Option<RegistryLogin> {
        let id = build.spec.registry?;
        let (hosting, vault) = self.secrets.as_ref()?;
        let registry = match hosting.container_registry_by_id(id).await {
            Ok(Some(registry)) => registry,
            Ok(None) => {
                tracing::warn!(build = %build.id, "the build's container registry is gone");
                return None;
            }
            Err(err) => {
                tracing::error!(error = %err, "cannot read a container registry");
                return None;
            }
        };
        match crate::hosting::open_registry_password(vault, id, &registry.sealed_password) {
            Ok(password) => Some(RegistryLogin {
                host: registry.host,
                username: registry.username,
                password,
            }),
            Err(err) => {
                tracing::error!(error = %err, "cannot open a container registry password");
                None
            }
        }
    }

    async fn job(&self, build: crate::store::AppBuild) -> BuildJob {
        let mut git_token = String::new();
        if let Some((hosting, vault)) = &self.secrets
            && let Ok(Some(source)) = hosting.app_source(build.application_id).await
        {
            if let (Some(installation), Some((store, client))) =
                (source.installation_id, &self.github)
            {
                match crate::github::app_installation_token(
                    store.as_ref(),
                    vault,
                    client,
                    installation,
                )
                .await
                {
                    Ok(token) => git_token = token,
                    Err(err) => tracing::error!(error = %err, "cannot get an installation token"),
                }
            } else if let Some(sealed) = &source.sealed_token {
                match crate::hosting::open_source_token(vault, build.application_id, sealed) {
                    Ok(token) => git_token = token,
                    Err(err) => tracing::error!(error = %err, "cannot open the source token"),
                }
            }
        }
        let registry = self.push_login(&build).await;
        BuildJob {
            registry,
            timeout_seconds: crate::builders::BUILD_SECONDS,
            id: build.id.to_string(),
            repository: build.spec.repository,
            reference: build.spec.reference,
            context: build.spec.context,
            dockerfile: build.spec.dockerfile,
            dockerfile_text: build.spec.dockerfile_text,
            args: build.spec.args.into_iter().collect(),
            image: build.spec.image,
            git_token,
        }
    }
}

#[tonic::async_trait]
impl Runner for RunnerService {
    async fn backup_target(
        &self,
        request: Request<BackupTargetRequest>,
    ) -> Result<Response<BackupTargetResponse>, Status> {
        self.authenticate(&request).await?;
        let Some(target) = &self.backup else {
            return Ok(Response::new(BackupTargetResponse::default()));
        };
        let credentials = crate::storage::backup_credentials(
            target.storage.as_ref(),
            &target.vault,
            crate::storage::BackupBucket::Postgres,
        )
        .await
        .map_err(|error| {
            tracing::error!(error, "cannot derive the backup credentials");
            Status::internal("internal error")
        })?;
        let (bucket, key) = crate::storage::BackupBucket::Postgres.names();
        Ok(Response::new(BackupTargetResponse {
            endpoint: target.endpoint.clone(),
            bucket: bucket.to_owned(),
            region: "auto".to_owned(),
            access_key_id: key.to_owned(),
            secret_access_key: credentials.secret,
        }))
    }

    type WatchStream = ReceiverStream<Result<SignedAssignment, Status>>;
    type BuildsStream = ReceiverStream<Result<BuildJob, Status>>;
    type LogsStream = ReceiverStream<Result<LogQuery, Status>>;
    type PostgresJobsStream = ReceiverStream<Result<PostgresJob, Status>>;
    type BindingsStream = ReceiverStream<Result<BindingSet, Status>>;
    type QueriesStream = ReceiverStream<Result<Query, Status>>;
    type InvocationsStream = ReceiverStream<Result<Invocation, Status>>;
    type BrowserCommandsStream = ReceiverStream<Result<BrowserCommand, Status>>;
    type LiveViewStream = ReceiverStream<Result<LiveViewMessage, Status>>;
    type ContainerJobsStream = ReceiverStream<Result<ContainerJob, Status>>;
    type BindingCallsStream = ReceiverStream<Result<BindingCall, Status>>;

    async fn binding_calls(
        &self,
        request: Request<BindingCallsRequest>,
    ) -> Result<Response<Self::BindingCallsStream>, Status> {
        let node = self.authenticate(&request).await?;
        let (tx, mut rx) = mpsc::channel::<BindingCall>(16);
        let (out_tx, out_rx) = mpsc::channel::<Result<BindingCall, Status>>(16);
        let generation = self.hub.binding_calls.register(node.id, tx);
        let hub = Arc::clone(&self.hub);
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    call = rx.recv() => match call {
                        Some(call) => if out_tx.send(Ok(call)).await.is_err() { break },
                        None => break,
                    },
                    () = out_tx.closed() => break,
                }
            }
            hub.binding_calls.unregister(node.id, generation);
        });
        Ok(Response::new(ReceiverStream::new(out_rx)))
    }

    async fn binding_call_result(
        &self,
        request: Request<BindingCallAnswer>,
    ) -> Result<Response<BindingCallAnswerResponse>, Status> {
        let node = self.authenticate(&request).await?;
        self.hub.binding_calls.answer(node.id, request.into_inner());
        Ok(Response::new(BindingCallAnswerResponse {}))
    }

    async fn container_jobs(
        &self,
        request: Request<ContainerJobsRequest>,
    ) -> Result<Response<Self::ContainerJobsStream>, Status> {
        let node = self.authenticate(&request).await?;
        let (tx, mut rx) = mpsc::channel::<ContainerJob>(8);
        let (out_tx, out_rx) = mpsc::channel::<Result<ContainerJob, Status>>(8);
        let generation = self.hub.containers.register(node.id, tx);
        let hub = Arc::clone(&self.hub);
        tokio::spawn(async move {
            while let Some(job) = rx.recv().await {
                if out_tx.send(Ok(job)).await.is_err() {
                    break;
                }
            }
            hub.containers.unregister(node.id, generation);
        });
        Ok(Response::new(ReceiverStream::new(out_rx)))
    }

    async fn container_job_result(
        &self,
        request: Request<ContainerJobReport>,
    ) -> Result<Response<ContainerJobReportResponse>, Status> {
        let node = self.authenticate(&request).await?;
        self.hub.containers.ended(node.id, request.into_inner());
        Ok(Response::new(ContainerJobReportResponse {}))
    }

    async fn browser_sessions(
        &self,
        request: Request<BrowserSessionsReport>,
    ) -> Result<Response<BrowserSessionsResponse>, Status> {
        let node = self.authenticate(&request).await?;
        self.hub.browsers.report(node.id, request.into_inner());
        Ok(Response::new(BrowserSessionsResponse {}))
    }

    async fn browser_commands(
        &self,
        request: Request<BrowserCommandsRequest>,
    ) -> Result<Response<Self::BrowserCommandsStream>, Status> {
        let node = self.authenticate(&request).await?;
        let (tx, mut rx) = mpsc::channel::<BrowserCommand>(16);
        let (out_tx, out_rx) = mpsc::channel::<Result<BrowserCommand, Status>>(16);
        let generation = self.hub.browsers.register(node.id, tx);
        let hub = Arc::clone(&self.hub);
        tokio::spawn(async move {
            while let Some(command) = rx.recv().await {
                if out_tx.send(Ok(command)).await.is_err() {
                    break;
                }
            }
            hub.browsers.unregister(node.id, generation);
        });
        Ok(Response::new(ReceiverStream::new(out_rx)))
    }

    async fn live_view(
        &self,
        request: Request<tonic::Streaming<LiveViewMessage>>,
    ) -> Result<Response<Self::LiveViewStream>, Status> {
        let node = self.authenticate(&request).await?;
        let mut incoming = request.into_inner();
        let first = incoming
            .message()
            .await?
            .ok_or_else(|| Status::invalid_argument("the tunnel is not named"))?;
        let (to_runner, mut rx) = mpsc::channel::<LiveViewMessage>(16);
        let (from_tx, from_runner) = mpsc::channel::<LiveViewMessage>(16);
        self.hub
            .browsers
            .opened(
                node.id,
                &first.tunnel,
                crate::browser_live::Tunnel {
                    to_runner,
                    from_runner,
                },
            )
            .ok_or_else(|| Status::not_found("no viewer waits for this tunnel"))?;
        let (out_tx, out_rx) = mpsc::channel::<Result<LiveViewMessage, Status>>(16);
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    message = rx.recv() => match message {
                        Some(m) => if out_tx.send(Ok(m)).await.is_err() { break },
                        None => break,
                    },
                    message = incoming.message() => match message {
                        Ok(Some(m)) => if from_tx.send(m).await.is_err() { break },
                        _ => break,
                    },
                }
            }
        });
        Ok(Response::new(ReceiverStream::new(out_rx)))
    }

    async fn live_view_url(
        &self,
        request: Request<LiveViewUrlRequest>,
    ) -> Result<Response<LiveViewUrlResponse>, Status> {
        let node = self.authenticate(&request).await?;
        let request = request.into_inner();
        if request.mode != "view" && request.mode != "interactive" {
            return Err(Status::invalid_argument("mode is view or interactive"));
        }
        // A runner signs only for sessions it runs (it reports a new one at once).
        let mut reported = false;
        for _ in 0..30 {
            reported = self.hub.browsers.reported_by(
                node.id,
                &request.tenant,
                &request.environment,
                &request.session_id,
            );
            if reported {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        if !reported {
            return Err(Status::not_found("no such session on this runner"));
        }
        let (live_view_url, expires_at) = self
            .hub
            .browsers
            .sign(
                crate::browser_live::Grant {
                    tenant: request.tenant,
                    environment: request.environment,
                    session: request.session_id,
                    target: request.target_id,
                    mode: request.mode,
                    expires: 0,
                    nonce: String::new(),
                },
                request.expires_in_ms,
            )
            .map_err(Status::failed_precondition)?;
        Ok(Response::new(LiveViewUrlResponse {
            live_view_url,
            expires_at,
        }))
    }

    async fn queries(
        &self,
        request: Request<QueriesRequest>,
    ) -> Result<Response<Self::QueriesStream>, Status> {
        let node = self.authenticate(&request).await?;
        let (tx, mut rx) = mpsc::channel::<Query>(16);
        let (out_tx, out_rx) = mpsc::channel::<Result<Query, Status>>(16);
        let generation = self.hub.queries.register(node.id, tx);
        let hub = Arc::clone(&self.hub);
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    query = rx.recv() => match query {
                        Some(query) => if out_tx.send(Ok(query)).await.is_err() { break },
                        None => break,
                    },
                    () = out_tx.closed() => break,
                }
            }
            hub.queries.unregister(node.id, generation);
        });
        Ok(Response::new(ReceiverStream::new(out_rx)))
    }

    async fn query_result(
        &self,
        request: Request<QueryAnswer>,
    ) -> Result<Response<QueryAnswerResponse>, Status> {
        let node = self.authenticate(&request).await?;
        self.hub.queries.answer(node.id, request.into_inner());
        Ok(Response::new(QueryAnswerResponse {}))
    }

    async fn invocations(
        &self,
        request: Request<InvocationsRequest>,
    ) -> Result<Response<Self::InvocationsStream>, Status> {
        let node = self.authenticate(&request).await?;
        let (tx, mut rx) = mpsc::channel::<Invocation>(16);
        let (out_tx, out_rx) = mpsc::channel::<Result<Invocation, Status>>(16);
        let generation = self.hub.invocations.register(node.id, tx);
        let hub = Arc::clone(&self.hub);
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    invocation = rx.recv() => match invocation {
                        Some(invocation) => if out_tx.send(Ok(invocation)).await.is_err() { break },
                        None => break,
                    },
                    () = out_tx.closed() => break,
                }
            }
            hub.invocations.unregister(node.id, generation);
        });
        Ok(Response::new(ReceiverStream::new(out_rx)))
    }

    async fn invocation_result(
        &self,
        request: Request<InvocationAnswer>,
    ) -> Result<Response<InvocationAnswerResponse>, Status> {
        let node = self.authenticate(&request).await?;
        self.hub.invocations.answer(node.id, request.into_inner());
        Ok(Response::new(InvocationAnswerResponse {}))
    }

    async fn queue_sent(
        &self,
        request: Request<QueueSentRequest>,
    ) -> Result<Response<QueueSentResponse>, Status> {
        let node = self.authenticate(&request).await?;
        let sent = request.into_inner();
        let application = sent
            .application
            .parse::<Uuid>()
            .map_err(|_| Status::invalid_argument("application is not an id"))?;
        if sent.environment.is_empty() || sent.environment.len() > 64 {
            return Err(Status::invalid_argument("environment is not a name"));
        }
        // The dispatcher checks that the runner hosts the environment.
        self.hub
            .queues
            .sent(application, &sent.environment, Some(node.id));
        Ok(Response::new(QueueSentResponse {}))
    }

    async fn object_backups(
        &self,
        request: Request<ObjectBackupsRequest>,
    ) -> Result<Response<ObjectBackupsResponse>, Status> {
        let node = self.authenticate(&request).await?;
        let now = crate::clock::now();
        let request = request.into_inner();
        if !request.restores.is_empty() {
            self.object_restores(&node, &request.restores, now).await?;
        }
        for report in request.reports {
            let Some((application, outcome)) = object_backup_outcome(node.id, &report) else {
                tracing::warn!(node = %node.name, "malformed object backup report");
                continue;
            };
            if let Some(error) = &outcome.error {
                tracing::warn!(%application, environment = report.environment, error,
                    "Durable Object backup failed");
            }
            if let Err(err) = self
                .runners
                .record_object_backup((node.id, application, &report.environment), &outcome, now)
                .await
            {
                tracing::error!(error = %err, "cannot record an object backup");
                return Err(Status::internal("internal error"));
            }
        }
        // Without the backup bucket nothing is due: the runner could not write a backup.
        if self.backup.is_none() {
            return Ok(Response::new(ObjectBackupsResponse::default()));
        }
        let due = self
            .runners
            .object_backups_due(node.id, now, self.objects_backup)
            .await
            .map_err(|err| {
                tracing::error!(error = %err, "cannot read due object backups");
                Status::internal("internal error")
            })?;
        Ok(Response::new(ObjectBackupsResponse {
            due: due
                .into_iter()
                .map(|d| ObjectBackupDue {
                    tenant: d.tenant.to_string(),
                    application: d.application.to_string(),
                    environment: d.environment,
                    request: d.request.map_or_else(String::new, |r| r.to_string()),
                })
                .collect(),
        }))
    }

    async fn bindings(
        &self,
        request: Request<BindingsRequest>,
    ) -> Result<Response<Self::BindingsStream>, Status> {
        let node = self.authenticate(&request).await?;
        let (Some(bindings), Some(store)) = (self.bindings.clone(), self.postgres.clone()) else {
            return Err(Status::failed_precondition(
                "bindings are not configured ([hosting.bindings])",
            ));
        };
        tracing::info!(node = %node.name, "runner takes bindings");
        let mut changed = self.hub.changed.subscribe();
        let (tx, rx) = mpsc::channel(2);
        tokio::spawn(async move {
            let mut sent: Option<(String, std::time::Instant)> = None;
            loop {
                match binding_set(&bindings, store.as_ref(), node.id).await {
                    Ok((next, digest)) => {
                        let due = sent.as_ref().is_none_or(|(last, at)| {
                            *last != digest || at.elapsed() > BINDINGS_REFRESH
                        });
                        if due {
                            if tx.send(Ok(next)).await.is_err() {
                                return;
                            }
                            sent = Some((digest, std::time::Instant::now()));
                        }
                    }
                    Err(error) => {
                        tracing::error!(error, "cannot build the binding set");
                        let _ = tx.send(Err(Status::internal("internal error"))).await;
                        return;
                    }
                }
                tokio::select! {
                    result = changed.changed() => if result.is_err() { return },
                    () = tokio::time::sleep(POLL) => {}
                    () = tx.closed() => return,
                }
            }
        });
        Ok(Response::new(ReceiverStream::new(rx)))
    }

    async fn postgres_jobs(
        &self,
        request: Request<PostgresJobsRequest>,
    ) -> Result<Response<Self::PostgresJobsStream>, Status> {
        let node = self.authenticate(&request).await?;
        let store = self.postgres.clone();
        let mut changed = self.hub.changed.subscribe();
        let (tx, rx) = mpsc::channel(4);
        tokio::spawn(async move {
            // A runner that opens the stream again lost the jobs it had taken.
            let mut restart = true;
            loop {
                let jobs = match &store {
                    Some(store) => store.claim_postgres_jobs(node.id, restart).await,
                    None => Ok(Vec::new()),
                };
                match jobs {
                    Ok(jobs) => {
                        for job in jobs {
                            tracing::info!(node = %node.name, job = %job.id, kind = job.kind, "PostgreSQL job handed out");
                            let key = job.key();
                            // A drop (ADR-0120) has neither input nor output.
                            let (input, output) = match job.kind.as_str() {
                                "export" => (String::new(), key),
                                "import" => (key, String::new()),
                                _ => (String::new(), String::new()),
                            };
                            let message = PostgresJob {
                                id: job.id.to_string(),
                                workload: job.workload_id,
                                input,
                                output,
                                script: job.script,
                            };
                            if tx.send(Ok(message)).await.is_err() {
                                return;
                            }
                        }
                    }
                    Err(err) => {
                        tracing::error!(error = %err, "cannot hand out PostgreSQL jobs");
                        let _ = tx.send(Err(Status::internal("internal error"))).await;
                        return;
                    }
                }
                restart = false;
                tokio::select! {
                    result = changed.changed() => if result.is_err() { return },
                    () = tokio::time::sleep(POLL) => {}
                    () = tx.closed() => return,
                }
            }
        });
        Ok(Response::new(ReceiverStream::new(rx)))
    }

    async fn postgres_job_result(
        &self,
        request: Request<PostgresJobReport>,
    ) -> Result<Response<PostgresJobReportResponse>, Status> {
        let node = self.authenticate(&request).await?;
        let report = request.into_inner();
        let id: Uuid = report
            .id
            .parse()
            .map_err(|_| Status::invalid_argument("invalid job id"))?;
        let store = self
            .postgres
            .as_ref()
            .ok_or_else(|| Status::failed_precondition("PostgreSQL jobs are not configured"))?;
        let error: String = report.error.chars().take(2048).collect();
        let error = (!error.is_empty()).then_some(error);
        let known = store
            .finish_postgres_job(node.id, id, error.as_deref(), Some(report.output_bytes))
            .await
            .map_err(|err| {
                tracing::error!(error = %err, "cannot store the PostgreSQL job result");
                Status::internal("internal error")
            })?;
        if !known {
            return Err(Status::not_found(
                "no running PostgreSQL job with this id on this runner",
            ));
        }
        tracing::info!(node = %node.name, job = %id, ok = error.is_none(), "PostgreSQL job finished");
        Ok(Response::new(PostgresJobReportResponse {}))
    }

    async fn logs(
        &self,
        request: Request<tonic::Streaming<LogAnswer>>,
    ) -> Result<Response<Self::LogsStream>, Status> {
        let node = self.authenticate(&request).await?;
        let mut answers = request.into_inner();
        let (tx, mut rx) = mpsc::channel::<LogQuery>(16);
        let (out_tx, out_rx) = mpsc::channel::<Result<LogQuery, Status>>(16);
        let generation = self.hub.logs.register(node.id, tx);
        let hub = Arc::clone(&self.hub);
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    query = rx.recv() => match query {
                        Some(query) => if out_tx.send(Ok(query)).await.is_err() { break },
                        None => break,
                    },
                    answer = answers.message() => match answer {
                        Ok(Some(answer)) => hub.logs.answer(node.id, answer),
                        _ => break,
                    },
                }
            }
            hub.logs.unregister(node.id, generation);
        });
        Ok(Response::new(ReceiverStream::new(out_rx)))
    }

    async fn builds(
        &self,
        request: Request<BuildsRequest>,
    ) -> Result<Response<Self::BuildsStream>, Status> {
        let node = self.authenticate_builds(&request).await?;
        tracing::info!(node = %node.name, role = node.role.as_str(), "node takes builds");
        // Builder nodes do not watch assignments: this stream is their contact (ADR-0167).
        let version = (node.role == NodeRole::Builder).then(|| {
            request
                .get_ref()
                .software_version
                .chars()
                .take(64)
                .collect::<String>()
        });
        let service = self.clone();
        let mut changed = self.hub.changed.subscribe();
        let (tx, rx) = mpsc::channel(4);
        tokio::spawn(async move {
            // A runner that opens the stream again lost the builds it had taken.
            let mut restart = true;
            loop {
                if let Some(version) = &version {
                    let _ = service.nodes.node_seen(node.id, version).await;
                }
                match service.runners_builds(node.id, restart).await {
                    Ok(builds) => {
                        for build in builds {
                            let job = service.job(build).await;
                            if tx.send(Ok(job)).await.is_err() {
                                return;
                            }
                        }
                    }
                    Err(status) => {
                        let _ = tx.send(Err(status)).await;
                        return;
                    }
                }
                restart = false;
                tokio::select! {
                    result = changed.changed() => if result.is_err() { return },
                    () = tokio::time::sleep(POLL) => {}
                    () = tx.closed() => return,
                }
            }
        });
        Ok(Response::new(ReceiverStream::new(rx)))
    }

    async fn pull_login(
        &self,
        request: Request<PullLoginRequest>,
    ) -> Result<Response<RegistryLogin>, Status> {
        let node = self.authenticate(&request).await?;
        let workload = request.into_inner().workload;
        let (hosting, vault) = self
            .secrets
            .as_ref()
            .ok_or_else(|| Status::failed_precondition("the vault is not configured"))?;
        let internal = |err: &dyn std::fmt::Display| {
            tracing::error!(error = %err, "cannot read a pull login");
            Status::internal("internal error")
        };
        let workload = self
            .runners
            .assigned_workload(node.id, &workload)
            .await
            .map_err(|e| internal(&e))?
            .ok_or_else(|| Status::not_found("no such workload on this runner"))?;
        let (Ok(tenant), Some(host)) = (
            workload.tenant.parse::<Uuid>(),
            crate::builders::image_host(&workload.image),
        ) else {
            return Ok(Response::new(RegistryLogin::default()));
        };
        let Some(registry) = hosting
            .container_registry_for_host(tenant, host)
            .await
            .map_err(|e| internal(&e))?
        else {
            return Ok(Response::new(RegistryLogin::default()));
        };
        let password =
            crate::hosting::open_registry_password(vault, registry.id, &registry.sealed_password)
                .map_err(|e| internal(&e))?;
        Ok(Response::new(RegistryLogin {
            host: registry.host,
            username: registry.username,
            password,
        }))
    }

    async fn build_result(
        &self,
        request: Request<BuildReport>,
    ) -> Result<Response<BuildReportResponse>, Status> {
        let node = self.authenticate_builds(&request).await?;
        let report = request.into_inner();
        let id: Uuid = report
            .id
            .parse()
            .map_err(|_| Status::invalid_argument("invalid build id"))?;
        let (hosting, _) = self
            .secrets
            .as_ref()
            .ok_or_else(|| Status::failed_precondition("builds are not configured"))?;
        let digest =
            Some(report.digest.as_str()).filter(|d| d.starts_with("sha256:") && d.len() == 71);
        let error: String = report.error.chars().take(1024).collect();
        let error = (digest.is_none()).then(|| {
            if error.is_empty() {
                "the build failed".to_owned()
            } else {
                error
            }
        });
        let log: String = {
            let chars: Vec<char> = report.log.chars().collect();
            chars[chars.len().saturating_sub(64 * 1024)..]
                .iter()
                .collect()
        };
        let known = hosting
            .finish_build(node.id, id, digest, error.as_deref(), &log)
            .await
            .map_err(|err| {
                tracing::error!(error = %err, "cannot store the build result");
                Status::internal("internal error")
            })?;
        if !known {
            return Err(Status::not_found(
                "no running build with this id on this runner",
            ));
        }
        self.hub.build_output.finish(id);
        tracing::info!(node = %node.name, build = %id, ok = digest.is_some(), "build finished");
        Ok(Response::new(BuildReportResponse {}))
    }

    async fn build_output(
        &self,
        request: Request<BuildOutputChunk>,
    ) -> Result<Response<BuildOutputResponse>, Status> {
        let node = self.authenticate_builds(&request).await?;
        let chunk = request.into_inner();
        let id: Uuid = chunk
            .id
            .parse()
            .map_err(|_| Status::invalid_argument("invalid build id"))?;
        let outputs = &self.hub.build_output;
        if !outputs.known(id) {
            let (hosting, _) = self
                .secrets
                .as_ref()
                .ok_or_else(|| Status::failed_precondition("builds are not configured"))?;
            let build = hosting.running_build(node.id, id).await.map_err(|err| {
                tracing::error!(error = %err, "cannot read a build");
                Status::internal("internal error")
            })?;
            let Some(build) = build else {
                return Ok(Response::new(BuildOutputResponse { stop: true }));
            };
            outputs.start(id, node.id, build.deployment_id, build.component);
        }
        let more = outputs.push(
            id,
            node.id,
            &crate::build_output::Chunk {
                seq: chunk.seq,
                text: chunk.text,
                truncated: chunk.truncated,
                last: chunk.last,
            },
        );
        Ok(Response::new(BuildOutputResponse { stop: !more }))
    }

    async fn watch(
        &self,
        request: Request<WatchRequest>,
    ) -> Result<Response<Self::WatchStream>, Status> {
        let node = self.authenticate(&request).await?;
        let peer = request.remote_addr();
        let request = request.into_inner();
        let _ = self
            .nodes
            .node_seen(node.id, &request.software_version)
            .await;
        // The node's internal address for `<node>.node.opngw` (ADR-0118).
        if let Some(peer) = peer {
            let _ = self
                .runners
                .record_node_address(node.id, peer.ip().to_canonical())
                .await;
        }
        tracing::info!(node = %node.name, known_version = request.known_version, "runner watching");
        let runners = Arc::clone(&self.runners);
        let nodes = Arc::clone(&self.nodes);
        let signer = Arc::clone(&self.signer);
        let internal_dns = self.internal_dns.clone();
        let mut changed = self.hub.changed.subscribe();
        let (tx, rx) = mpsc::channel(2);
        tokio::spawn(async move {
            let mut heartbeat = Heartbeat::new(node.id);
            let mut sent = request.known_version;
            // A zone change keeps the version: the runner gets the same version again with the
            // new zone (ADR-0118). After a reconnect the first assignment is sent once, as the
            // zone may have changed meanwhile.
            let mut sent_bytes: Option<Vec<u8>> = None;
            loop {
                heartbeat.beat(nodes.as_ref()).await;
                match signed(
                    runners.as_ref(),
                    &signer,
                    node.id,
                    &request.software_version,
                    internal_dns.as_deref(),
                )
                .await
                {
                    Ok(assignment)
                        if assignment.version > sent
                            || (assignment.version == sent
                                && assignment.version > 0
                                && internal_dns.is_some()
                                && sent_bytes.as_ref() != Some(&assignment.assignment)) =>
                    {
                        sent = assignment.version;
                        sent_bytes = Some(assignment.assignment.clone());
                        if tx.send(Ok(assignment)).await.is_err() {
                            return;
                        }
                    }
                    Ok(_) => {}
                    Err(status) => {
                        let _ = tx.send(Err(status)).await;
                        return;
                    }
                }
                tokio::select! {
                    result = changed.changed() => if result.is_err() { return },
                    () = tokio::time::sleep(POLL) => {}
                    () = tx.closed() => return,
                }
            }
        });
        Ok(Response::new(ReceiverStream::new(rx)))
    }

    async fn report(
        &self,
        request: Request<RunnerReport>,
    ) -> Result<Response<RunnerReportResponse>, Status> {
        let node = self.authenticate(&request).await?;
        let report = request.into_inner();
        if report.containers.len() > MAX_CONTAINERS {
            return Err(Status::invalid_argument("too many containers"));
        }
        let containers = report
            .containers
            .into_iter()
            .map(|c| container(node.id, c))
            .collect::<Result<Vec<_>, _>>()
            .map_err(Status::invalid_argument)?;
        let error: String = report.error.chars().take(1024).collect();
        let error = (!error.is_empty()).then_some(error);
        if let Some(error) = &error {
            tracing::warn!(node = %node.name, version = report.version, error, "runner could not apply its assignment");
        }
        self.runners
            .report_containers(node.id, report.version, error.as_deref(), &containers)
            .await
            .map_err(|err| {
                tracing::error!(error = %err, "cannot store the runner report");
                Status::internal("internal error")
            })?;
        if report.object_hosts.len() > MAX_CONTAINERS {
            return Err(Status::invalid_argument("too many object hosts"));
        }
        let hosts = report
            .object_hosts
            .into_iter()
            .map(|h| object_host(node.id, h))
            .collect::<Result<Vec<_>, _>>()
            .map_err(Status::invalid_argument)?;
        self.runners
            .report_object_hosts(node.id, &hosts)
            .await
            .map_err(|err| {
                tracing::error!(error = %err, "cannot store the runner's object hosts");
                Status::internal("internal error")
            })?;
        if let Some(runtime) = report.runtime {
            let runtime = runner_runtime(node.id, runtime);
            let previous = self.runners.report_runtime(&runtime).await.map_err(|err| {
                tracing::error!(error = %err, "cannot store the runner's runtime");
                Status::internal("internal error")
            })?;
            if previous
                .as_ref()
                .is_some_and(crate::store::RunnerRuntime::sandboxed)
                && !runtime.sandboxed()
            {
                tracing::warn!(
                    node = %node.name,
                    error = runtime.probe_error.as_deref().unwrap_or_default(),
                    "the runner's gVisor sandbox is no longer verified; sandboxed deployments avoid it"
                );
            }
        }
        if let Some(disk) = report.disk {
            let disk = runner_disk(node.id, disk);
            let change = self.runners.report_disk(&disk).await.map_err(|err| {
                tracing::error!(error = %err, "cannot store the runner's disk");
                Status::internal("internal error")
            })?;
            if change == Some(crate::store::DiskChange::Low) {
                tracing::warn!(node = %node.name, "the runner is low on disk space");
                self.alert_disk_low(&node.name, &disk).await;
            }
        }
        if let Some(memory) = report.memory {
            self.runners
                .report_memory(&runner_memory(node.id, &memory))
                .await
                .map_err(|err| {
                    tracing::error!(error = %err, "cannot store the runner's memory");
                    Status::internal("internal error")
                })?;
        }
        let capabilities = runner_capabilities(report.capabilities);
        self.runners
            .report_capabilities(node.id, &capabilities)
            .await
            .map_err(|err| {
                tracing::error!(error = %err, "cannot store the runner's capabilities");
                Status::internal("internal error")
            })?;
        // Ready containers reach the gateways without waiting for the next pass (ADR-0085).
        self.hub.kick();
        let reported: Vec<&str> = containers
            .iter()
            .filter_map(|c| c.address.as_deref())
            .collect();
        let (routed, routes_known) = self.routed(&reported).await;
        Ok(Response::new(RunnerReportResponse {
            routed,
            routes_known,
        }))
    }

    async fn secrets(
        &self,
        request: Request<SecretsRequest>,
    ) -> Result<Response<SecretsResponse>, Status> {
        let node = self.authenticate(&request).await?;
        let values = self
            .secret_values(&node, &request.into_inner().workload)
            .await?;
        Ok(Response::new(SecretsResponse { values }))
    }

    async fn identities(
        &self,
        request: Request<IdentitiesRequest>,
    ) -> Result<Response<IdentitiesResponse>, Status> {
        let node = self.authenticate(&request).await?;
        let requests = request.into_inner().requests;
        if requests.len() > MAX_IDENTITY_REQUESTS {
            return Err(Status::invalid_argument(format!(
                "at most {MAX_IDENTITY_REQUESTS} identities per call"
            )));
        }
        let (pki, vault) = self
            .identities
            .as_ref()
            .ok_or_else(|| Status::failed_precondition("the PKI is not configured"))?;
        let mut identities = Vec::with_capacity(requests.len());
        for request in &requests {
            identities.push(
                self.identity((pki.as_ref(), vault.as_ref()), &node, request)
                    .await?,
            );
        }
        Ok(Response::new(IdentitiesResponse { identities }))
    }
}

impl RunnerService {
    /// The passwords of a standalone PostgreSQL database (ADR-0081).
    async fn standalone_secrets(
        &self,
        node: &Node,
        vault: &opngw_pki::vault::Vault,
        workload: &opngw_core::workload::Workload,
    ) -> Result<std::collections::HashMap<String, String>, Status> {
        let internal = |err: &dyn std::fmt::Display| {
            tracing::error!(error = %err, "cannot read the passwords of a PostgreSQL database");
            Status::internal("internal error")
        };
        let store = self
            .postgres
            .as_ref()
            .ok_or_else(|| Status::failed_precondition("PostgreSQL is not configured"))?;
        let instance = store
            .postgres_instance_by_workload(&workload.id)
            .await
            .map_err(|e| internal(&e))?
            .ok_or_else(|| Status::not_found("no such workload on this runner"))?;
        let passwords =
            crate::postgres::open_passwords(vault, &instance).map_err(|e| internal(&e))?;
        let values: std::collections::HashMap<String, String> = passwords
            .into_iter()
            .filter(|(variable, _)| workload.secrets.contains_key(variable))
            .collect();
        tracing::info!(node = %node.name, workload = workload.id, count = values.len(), "secrets handed out");
        Ok(values)
    }

    async fn runners_builds(
        &self,
        node: Uuid,
        restart: bool,
    ) -> Result<Vec<crate::store::AppBuild>, Status> {
        let Some((hosting, _)) = &self.secrets else {
            return Ok(Vec::new());
        };
        hosting.claim_builds(node, restart).await.map_err(|err| {
            tracing::error!(error = %err, "cannot hand out builds");
            Status::internal("internal error")
        })
    }

    async fn secret_values(
        &self,
        node: &Node,
        workload: &str,
    ) -> Result<std::collections::HashMap<String, String>, Status> {
        let (hosting, vault) = self
            .secrets
            .as_ref()
            .ok_or_else(|| Status::failed_precondition("the vault is not configured"))?;
        let internal = |err: &dyn std::fmt::Display| {
            tracing::error!(error = %err, "cannot read application secrets");
            Status::internal("internal error")
        };
        let workload = self
            .runners
            .assigned_workload(node.id, workload)
            .await
            .map_err(|e| internal(&e))?
            .ok_or_else(|| Status::not_found("no such workload on this runner"))?;
        if workload.application.is_empty() {
            return self.standalone_secrets(node, vault, &workload).await;
        }
        let application: Uuid = workload
            .application
            .parse()
            .map_err(|_| Status::internal("internal error"))?;
        let mut values = std::collections::HashMap::new();
        for (variable, name) in &workload.secrets {
            let (sealed, _) = hosting
                .app_secret_value(application, &workload.environment, name)
                .await
                .map_err(|e| internal(&e))?
                .ok_or_else(|| {
                    Status::failed_precondition(format!(
                        "secret {name} is not set for {}",
                        workload.environment
                    ))
                })?;
            let value = crate::hosting::open_secret(
                vault,
                application,
                &workload.environment,
                name,
                &sealed,
            )
            .map_err(|e| internal(&e))?;
            let value = String::from_utf8(value)
                .map_err(|_| Status::failed_precondition(format!("secret {name} is not text")))?;
            values.insert(variable.clone(), value);
        }
        tracing::info!(node = %node.name, workload = workload.id, count = values.len(), "secrets handed out");
        Ok(values)
    }

    /// One component identity for a runner: only for a container component of an application
    /// that is assigned to it. A refused or failed request is answered in its `error`.
    async fn identity(
        &self,
        (pki, vault): (&dyn crate::store::PkiStore, &opngw_pki::vault::Vault),
        node: &Node,
        request: &IdentityRequest,
    ) -> Result<ComponentIdentity, Status> {
        let refused = |error: &str| ComponentIdentity {
            workload: request.workload.clone(),
            error: error.to_owned(),
            ..ComponentIdentity::default()
        };
        let workload = self
            .runners
            .assigned_workload(node.id, &request.workload)
            .await
            .map_err(|err| {
                tracing::error!(error = %err, "cannot read a runner's assignment");
                Status::internal("internal error")
            })?;
        let Some(workload) = workload else {
            return Ok(refused("no such workload on this runner"));
        };
        if workload.application.is_empty() || workload.isolate.is_some() || workload.postgres_backup
        {
            return Ok(refused("only application components have an identity"));
        }
        let names = self
            .runners
            .application_names(std::slice::from_ref(&workload.application))
            .await
            .unwrap_or_default();
        match component_identity(
            pki,
            vault,
            &workload,
            names.get(&workload.application).map(String::as_str),
            &request.csr_pem,
        )
        .await
        {
            Ok(identity) => {
                tracing::info!(node = %node.name, workload = workload.id, "component identity issued");
                Ok(identity)
            }
            Err(error) => {
                tracing::warn!(node = %node.name, workload = workload.id, error, "component identity refused");
                Ok(refused(&error))
            }
        }
    }
}

/// The pool targets of one configuration version.
type Targets = Arc<std::collections::BTreeSet<String>>;

impl RunnerService {
    /// Which of `addresses` every live gateway routes to (ADR-0086 addendum 2026-12-07): the
    /// pool targets of the configuration version all gateways seen in the last two minutes
    /// activated, and whether that is known. The targets of a version are kept once read.
    async fn routed(&self, addresses: &[&str]) -> (Vec<String>, bool) {
        let since = crate::clock::now() - time::Duration::minutes(2);
        let version = match self.nodes.gateways_activated(since).await {
            Ok(Some(0)) => return (Vec::new(), true),
            Ok(Some(version)) => version,
            Ok(None) => return (Vec::new(), false),
            Err(error) => {
                tracing::debug!(%error, "gateway versions unavailable");
                return (Vec::new(), false);
            }
        };
        let cached = self.routed_targets.lock().ok().and_then(|cache| {
            cache
                .as_ref()
                .filter(|(v, _)| *v == version)
                .map(|(_, targets)| Arc::clone(targets))
        });
        let targets = if let Some(targets) = cached {
            targets
        } else {
            let Ok(Some(bytes)) = self.nodes.config_snapshot(version).await else {
                return (Vec::new(), false);
            };
            let Ok(snapshot) = serde_json::from_slice::<serde_json::Value>(&bytes) else {
                return (Vec::new(), false);
            };
            let mut targets = std::collections::BTreeSet::new();
            pool_targets(&snapshot, &mut targets);
            let targets = Arc::new(targets);
            if let Ok(mut cache) = self.routed_targets.lock() {
                *cache = Some((version, Arc::clone(&targets)));
            }
            targets
        };
        let routed = addresses
            .iter()
            .filter(|a| targets.contains(**a))
            .map(|a| (*a).to_owned())
            .collect();
        (routed, true)
    }
}

/// Every pool target in a configuration snapshot (`"targets": ["host:port", …]` at any depth).
fn pool_targets(value: &serde_json::Value, out: &mut std::collections::BTreeSet<String>) {
    match value {
        serde_json::Value::Object(map) => {
            for (key, v) in map {
                if key == "targets"
                    && let Some(list) = v.as_array()
                {
                    out.extend(list.iter().filter_map(|t| t.as_str().map(str::to_owned)));
                } else {
                    pool_targets(v, out);
                }
            }
        }
        serde_json::Value::Array(list) => {
            for v in list {
                pool_targets(v, out);
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Reported capabilities (ADR-0170 §6) are kept sorted, unique and bounded.
    #[test]
    fn reported_capabilities_are_bounded() {
        let found = runner_capabilities(vec![
            "query-claims".into(),
            "Query-Claims".into(),
            String::new(),
            "x".repeat(65),
            "isolates".into(),
            "query-claims".into(),
        ]);
        assert_eq!(
            found,
            vec!["isolates".to_owned(), "query-claims".to_owned()]
        );
        let many: Vec<String> = (0..40).map(|i| format!("f{i:02}")).collect();
        assert_eq!(runner_capabilities(many).len(), MAX_CAPABILITIES);
    }

    /// Pool targets are found at any depth of a configuration snapshot.
    #[test]
    fn pool_targets_are_found_at_any_depth() {
        let snapshot = serde_json::json!({
            "pools": [{ "name": "p", "targets": ["10.0.0.5:32768"] }],
            "tenants": [{ "pools": [{ "targets": ["10.0.0.5:32800"] }] }],
        });
        let mut targets = std::collections::BTreeSet::new();
        pool_targets(&snapshot, &mut targets);
        assert_eq!(
            targets,
            std::collections::BTreeSet::from([
                "10.0.0.5:32768".to_owned(),
                "10.0.0.5:32800".to_owned()
            ])
        );
    }

    #[tokio::test]
    async fn statements_reach_the_runner_and_only_its_answer_counts() {
        let hub = Arc::new(RunnerHub::default());
        let (node, other) = (Uuid::new_v4(), Uuid::new_v4());
        assert!(
            hub.query(node, Query::default(), Duration::from_millis(50))
                .await
                .unwrap_err()
                .contains("0.1.5")
        );
        let (tx, mut rx) = mpsc::channel(4);
        let generation = hub.queries.register(node, tx);
        let runner = Arc::clone(&hub);
        tokio::spawn(async move {
            let query = rx.recv().await.unwrap();
            // Another runner cannot answer for it.
            runner.queries.answer(
                other,
                QueryAnswer {
                    id: query.id.clone(),
                    command: "FORGED".into(),
                    ..QueryAnswer::default()
                },
            );
            runner.queries.answer(
                node,
                QueryAnswer {
                    id: query.id,
                    command: format!("SELECT {}", query.sql.len()),
                    ..QueryAnswer::default()
                },
            );
        });
        let answer = hub
            .query(
                node,
                Query {
                    sql: "SELECT 1".into(),
                    ..Query::default()
                },
                Duration::from_secs(5),
            )
            .await
            .unwrap();
        assert_eq!(answer.command, "SELECT 8");
        hub.queries.unregister(node, generation);
        assert!(
            hub.query(node, Query::default(), Duration::from_millis(50))
                .await
                .is_err()
        );
    }

    #[test]
    fn reports_are_checked() {
        let node = Uuid::nil();
        let ok = opngw_proto::runner::Container {
            workload: "w-1".into(),
            replica: 0,
            state: "healthy".into(),
            fingerprint: "ab".into(),
            address: "10.0.0.2:32768".into(),
            exit_code: None,
            message: String::new(),
            restarted_at: None,
            restart_reason: String::new(),
            restarts: 0,
            isolate_host: String::new(),
            restart_exit_code: None,
            heap_used_peak_bytes: 0,
            heap_limit_bytes: 0,
        };
        let state = container(node, ok.clone()).unwrap();
        assert_eq!(state.address.as_deref(), Some("10.0.0.2:32768"));
        assert_eq!(state.message, None);
        assert_eq!(state.restart, None);
        let restarted = |at: i64, reason: &str, restarts: u32| {
            container(
                node,
                opngw_proto::runner::Container {
                    restarted_at: Some(at),
                    restart_reason: reason.into(),
                    restarts,
                    ..ok.clone()
                },
            )
            .unwrap()
            .restart
        };
        let oom = restarted(1_796_700_000, "memory", 2).unwrap();
        assert_eq!(
            (oom.at.unix_timestamp(), oom.reason.as_str(), oom.count),
            (1_796_700_000, "memory", 2)
        );
        let odd = restarted(1_796_700_000, "<b>gone</b>", 0).unwrap();
        assert_eq!((odd.reason.as_str(), odd.count), ("crashed", 1));
        assert_eq!(restarted(i64::MAX, "memory", 1), None);
        for reason in RESTART_REASONS {
            assert_eq!(restarted(1, reason, 1).unwrap().reason, reason);
        }
        // A crash keeps its exit code; another reason has none.
        let with_code = |reason: &str| {
            container(
                node,
                opngw_proto::runner::Container {
                    restarted_at: Some(1_796_700_000),
                    restart_reason: reason.into(),
                    restarts: 1,
                    restart_exit_code: Some(137),
                    ..ok.clone()
                },
            )
            .unwrap()
            .restart
            .unwrap()
            .exit_code
        };
        assert_eq!(with_code("crashed"), Some(137));
        assert_eq!(with_code("pids_limit"), None);
        // An isolate's heap, when the runner can tell; a peak above the limit is cut.
        let heap = |used: u64, limit: u64| {
            container(
                node,
                opngw_proto::runner::Container {
                    heap_used_peak_bytes: used,
                    heap_limit_bytes: limit,
                    ..ok.clone()
                },
            )
            .unwrap()
            .heap
        };
        assert_eq!(heap(5, 0), None);
        assert_eq!(
            heap(30 << 20, 20 << 20),
            Some(crate::store::Heap {
                used_peak_bytes: 20 << 20,
                limit_bytes: 20 << 20
            })
        );
        let unknown = opngw_proto::runner::Container {
            state: "dancing".into(),
            ..ok.clone()
        };
        assert!(container(node, unknown).is_err());
        let long = opngw_proto::runner::Container {
            workload: "w".repeat(64),
            ..ok
        };
        assert!(container(node, long).is_err());
    }

    /// The isolate host a runner reports is kept when it is a group name, else dropped.
    #[test]
    fn isolate_hosts_are_group_names() {
        assert_eq!(isolate_host("t1~512".into()).as_deref(), Some("t1~512"));
        assert_eq!(
            isolate_host("objects-net-a".into()).as_deref(),
            Some("objects-net-a")
        );
        assert_eq!(isolate_host(String::new()), None);
        assert_eq!(isolate_host("a/b".into()), None);
        assert_eq!(isolate_host("x".repeat(129)), None);
    }
}
