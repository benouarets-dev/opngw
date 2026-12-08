//! Desired and reported state of runner nodes (M18, ADR-0053).

use async_trait::async_trait;
use opngw_core::workload::Workload;
use serde::{Deserialize, Serialize};
use sqlx::FromRow;
use time::OffsetDateTime;
use uuid::Uuid;

use super::sqlite::{append_audit, ts, uuid};
use super::{SqliteStore, StoreError, StoreResult};
use crate::audit::AuditEntry;
use crate::clock;

/// What a runner reported about one container.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContainerState {
    pub node_id: Uuid,
    pub workload_id: String,
    pub replica: u32,
    /// `pulling`, `starting`, `running`, `healthy`, `unhealthy`, `exited` or `failed`.
    pub state: String,
    /// Fingerprint of the workload the container was created from.
    pub fingerprint: String,
    /// Published `host:port` on the runner's private address.
    pub address: Option<String>,
    pub exit_code: Option<i64>,
    pub message: Option<String>,
    /// The last time an isolate's host stopped and was started again (ADR-0086 addendum
    /// 2026-12-08), with why (`memory`, `crashed` or `stalled`) and how often, for the isolate's
    /// current generation.
    pub restart: Option<Restart>,
    /// The isolate host on the runner an isolate runs in (ADR-0086 addendum 2026-12-08): the
    /// gateways limit the requests in flight to all isolates of one host together.
    pub isolate_host: Option<String>,
    /// An isolate's V8 heap, when the runner can tell.
    pub heap: Option<Heap>,
    pub updated_at: OffsetDateTime,
}

/// The latest restart of a tenant's isolate host on a runner (ADR-0086 addendum 2026-12-08).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IsolateRestart {
    pub node_id: Uuid,
    pub tenant_id: Uuid,
    pub restart: Restart,
}

/// An isolate host's restarts as the runner reports them (ADR-0086 addendum 2026-12-08).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Restart {
    pub at: OffsetDateTime,
    /// `memory`, `pids_limit`, `heap`, `crashed` or `stalled`.
    pub reason: String,
    pub count: u32,
    /// The exit code of a `crashed` stop.
    pub exit_code: Option<i64>,
}

/// An isolate's V8 heap as the runner samples it (ADR-0086 addendum 2026-12-08).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Heap {
    /// The most it used in the current generation.
    pub used_peak_bytes: u64,
    pub limit_bytes: u64,
}

/// The container runtime a runner reported (ADR-0169 §3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunnerRuntime {
    pub node_id: Uuid,
    /// `docker`, later `containerd`.
    pub engine: String,
    /// OCI runtimes whose probe passed: `runc`, `runsc`.
    pub sandboxes: Vec<String>,
    pub runsc_version: Option<String>,
    pub probed_at: Option<OffsetDateTime>,
    /// The last probe that verified gVisor; `None` while none has.
    pub verified_at: Option<OffsetDateTime>,
    pub probe_error: Option<String>,
    pub updated_at: OffsetDateTime,
}

impl RunnerRuntime {
    /// Whether the runner runs workloads under gVisor, verified by its probe.
    #[must_use]
    pub fn sandboxed(&self) -> bool {
        self.sandboxes.iter().any(|s| s == "runsc")
    }
}

/// A file system of a runner and its free space (ADR-0169 addendum, requirement 3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct FileSystemSpace {
    /// The first watched directory on it (state directory, engine data).
    pub path: String,
    pub total_bytes: u64,
    /// Free for unprivileged writers.
    pub available_bytes: u64,
}

/// The space a named volume of a runner uses.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct VolumeUsage {
    pub name: String,
    pub used_bytes: u64,
}

/// The disk of a runner as it last measured it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunnerDisk {
    pub node_id: Uuid,
    pub file_systems: Vec<FileSystemSpace>,
    pub volumes: Vec<VolumeUsage>,
    pub measured_at: OffsetDateTime,
    pub updated_at: OffsetDateTime,
}

impl RunnerDisk {
    /// The file systems low on space (the agent's rule), with their free bytes.
    #[must_use]
    pub fn low(&self) -> Vec<&FileSystemSpace> {
        self.file_systems
            .iter()
            .filter(|f| crate::node_status::low_space(f.total_bytes, f.available_bytes))
            .collect()
    }

    /// Whether every file system has clearly more room than the low limit (the end of a low
    /// state; [`crate::node_status::recovered_space`]).
    #[must_use]
    pub fn recovered(&self) -> bool {
        self.file_systems
            .iter()
            .all(|f| crate::node_status::recovered_space(f.total_bytes, f.available_bytes))
    }
}

/// A change of a runner's low-space state, an event of the platform.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiskChange {
    /// A file system fell under the limit (`runner.disk_low`).
    Low,
    /// Every file system has clearly more room again (`runner.disk_recovered`).
    Recovered,
}

/// The memory of a runner as it last measured it (M18 placement by memory budget).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunnerMemory {
    pub node_id: Uuid,
    /// What its workloads may use: its cgroup's limit, else the machine's memory.
    pub total_bytes: u64,
    /// Available at the measurement.
    pub available_bytes: u64,
    pub measured_at: OffsetDateTime,
    pub updated_at: OffsetDateTime,
}

#[async_trait]
pub trait RunnerStore:
    super::RetiredVolumeStore
    + super::ScaleStore
    + super::TriggerStore
    + super::WorkflowStore
    + super::QueueStore
    + super::ChangeStore
    + super::WebhookStore
    + super::ObjectBackupStore
    + super::ObjectHostStore
    + super::InternalDnsStore
    + Send
    + Sync
    + std::fmt::Debug
{
    /// The version and the workloads assigned to a runner, by id.
    async fn assignment(&self, node: Uuid) -> StoreResult<(u64, Vec<Workload>)>;
    /// The assignment version of every runner, by id (the target of the node list's status).
    async fn assignment_versions(&self) -> StoreResult<Vec<(Uuid, u64)>>;
    /// Replaces the workloads of one application environment on a runner and increases the
    /// runner's version; an empty list removes them. Returns the new version.
    async fn assign(
        &self,
        node: Uuid,
        tenant: Uuid,
        application: Uuid,
        environment: &str,
        workloads: &[Workload],
    ) -> StoreResult<u64>;
    /// A workload assigned to this runner (the runner asks for its secrets).
    async fn assigned_workload(&self, node: Uuid, id: &str) -> StoreResult<Option<Workload>>;
    /// Replaces everything the runner reported, and records the version it applied.
    async fn report_containers(
        &self,
        node: Uuid,
        version: u64,
        error: Option<&str>,
        containers: &[ContainerState],
    ) -> StoreResult<()>;
    /// Reported containers of an application's workloads, by workload and replica.
    async fn application_containers(&self, application: Uuid) -> StoreResult<Vec<ContainerState>>;
    /// The latest restart of each tenant's isolate host on each runner at or after `since`, newest
    /// first, at most `limit` (ADR-0086 addendum 2026-12-08). Kept while the runner reports it:
    /// a new generation of the host (a deployment) drops it.
    async fn isolate_restarts(
        &self,
        since: OffsetDateTime,
        limit: usize,
    ) -> StoreResult<Vec<IsolateRestart>>;
    /// The reported containers of a tenant's standalone PostgreSQL databases (ADR-0081).
    async fn standalone_containers(&self, tenant: Uuid) -> StoreResult<Vec<ContainerState>>;
    /// Stores the runtime a runner reported (ADR-0169 §3); returns the previous report.
    async fn report_runtime(&self, runtime: &RunnerRuntime) -> StoreResult<Option<RunnerRuntime>>;
    /// The runtimes of all runners that reported one.
    async fn runner_runtimes(&self) -> StoreResult<Vec<RunnerRuntime>>;
    /// Stores the disk a runner measured (ADR-0169 addendum, requirement 3). A runner whose disk
    /// becomes low on space, or has clearly more room again, is an event of the platform
    /// (`runner.disk_low`, `runner.disk_recovered`); returns that change.
    async fn report_disk(&self, disk: &RunnerDisk) -> StoreResult<Option<DiskChange>>;
    /// The disks of all runners that measured one.
    async fn runner_disks(&self) -> StoreResult<Vec<RunnerDisk>>;
    /// Stores the memory a runner measured (M18 placement by memory budget).
    async fn report_memory(&self, memory: &RunnerMemory) -> StoreResult<()>;
    /// The memory of all runners that measured it.
    async fn runner_memory(&self) -> StoreResult<Vec<RunnerMemory>>;
    /// Stores the optional features a runner reported (ADR-0170 §6), sorted; written only when
    /// they changed.
    async fn report_capabilities(&self, node: Uuid, capabilities: &[String]) -> StoreResult<()>;
    /// The reported features of every runner that reported at least once since they exist, by
    /// node.
    async fn runner_capabilities(&self) -> StoreResult<Vec<(Uuid, Vec<String>)>>;
}

#[derive(FromRow)]
struct MemoryRow {
    node_id: String,
    total_bytes: i64,
    available_bytes: i64,
    measured_at: String,
    updated_at: String,
}

impl MemoryRow {
    fn into_memory(self) -> StoreResult<RunnerMemory> {
        Ok(RunnerMemory {
            node_id: uuid(&self.node_id)?,
            total_bytes: u64::try_from(self.total_bytes).unwrap_or(0),
            available_bytes: u64::try_from(self.available_bytes).unwrap_or(0),
            measured_at: ts(&self.measured_at)?,
            updated_at: ts(&self.updated_at)?,
        })
    }
}

#[derive(FromRow)]
struct DiskRow {
    node_id: String,
    file_systems: String,
    volumes: String,
    measured_at: String,
    updated_at: String,
}

impl DiskRow {
    fn into_disk(self) -> StoreResult<RunnerDisk> {
        let corrupt = |what: &str, e: &serde_json::Error| {
            StoreError::Corrupt(format!("runner disk {what}: {e}"))
        };
        Ok(RunnerDisk {
            node_id: uuid(&self.node_id)?,
            file_systems: serde_json::from_str(&self.file_systems)
                .map_err(|e| corrupt("file systems", &e))?,
            volumes: serde_json::from_str(&self.volumes).map_err(|e| corrupt("volumes", &e))?,
            measured_at: ts(&self.measured_at)?,
            updated_at: ts(&self.updated_at)?,
        })
    }
}

#[derive(FromRow)]
struct RuntimeRow {
    node_id: String,
    engine: String,
    sandboxes: String,
    runsc_version: Option<String>,
    probed_at: Option<String>,
    verified_at: Option<String>,
    probe_error: Option<String>,
    updated_at: String,
}

impl RuntimeRow {
    fn into_runtime(self) -> StoreResult<RunnerRuntime> {
        let opt = |v: Option<String>| v.as_deref().map(ts).transpose();
        Ok(RunnerRuntime {
            node_id: uuid(&self.node_id)?,
            engine: self.engine,
            sandboxes: serde_json::from_str(&self.sandboxes)
                .map_err(|e| StoreError::Corrupt(format!("runner sandboxes: {e}")))?,
            runsc_version: self.runsc_version,
            probed_at: opt(self.probed_at)?,
            verified_at: opt(self.verified_at)?,
            probe_error: self.probe_error,
            updated_at: ts(&self.updated_at)?,
        })
    }
}

#[derive(FromRow)]
struct ContainerRow {
    node_id: String,
    workload_id: String,
    replica: i64,
    state: String,
    fingerprint: String,
    address: Option<String>,
    exit_code: Option<i64>,
    message: Option<String>,
    restarted_at: Option<String>,
    restart_reason: Option<String>,
    restarts: i64,
    isolate_host: Option<String>,
    restart_exit_code: Option<i64>,
    heap_used_peak_bytes: Option<i64>,
    heap_limit_bytes: Option<i64>,
    updated_at: String,
}

impl ContainerRow {
    fn into_state(self) -> StoreResult<ContainerState> {
        Ok(ContainerState {
            node_id: uuid(&self.node_id)?,
            workload_id: self.workload_id,
            replica: u32::try_from(self.replica)
                .map_err(|_| StoreError::Corrupt(format!("replica {}", self.replica)))?,
            state: self.state,
            fingerprint: self.fingerprint,
            address: self.address,
            exit_code: self.exit_code,
            message: self.message,
            restart: match self.restarted_at {
                Some(at) => Some(Restart {
                    at: ts(&at)?,
                    reason: self.restart_reason.unwrap_or_default(),
                    count: u32::try_from(self.restarts).unwrap_or(u32::MAX),
                    exit_code: self.restart_exit_code,
                }),
                None => None,
            },
            isolate_host: self.isolate_host,
            heap: match (self.heap_used_peak_bytes, self.heap_limit_bytes) {
                (Some(used), Some(limit)) => Some(Heap {
                    used_peak_bytes: u64::try_from(used).unwrap_or(0),
                    limit_bytes: u64::try_from(limit).unwrap_or(0),
                }),
                _ => None,
            },
            updated_at: ts(&self.updated_at)?,
        })
    }
}

/// The audit event of a container's (or an isolate host's) restart, under its tenant.
/// How often a workload's restarts for one reason are an audit event at most.
pub const RESTART_EVENT_WINDOW: time::Duration = time::Duration::minutes(10);

/// A container's restarts as stored with it.
#[derive(Debug, Clone, FromRow)]
struct KnownRestart {
    workload_id: String,
    replica: i64,
    restarted_at: Option<String>,
    restarts: i64,
    restart_event_at: Option<String>,
    restart_event_reason: Option<String>,
    restart_unreported: i64,
}

/// What a container keeps of its restart events.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct RestartBook {
    event_at: Option<OffsetDateTime>,
    event_reason: Option<String>,
    /// Restarts not yet in an event.
    unreported: u32,
}

/// The restart events of a report, summarized: at most one per workload and reason in
/// [`RESTART_EVENT_WINDOW`], counting the restarts of all its containers since its last one
/// (a crash loop restarts many times a minute). Returns each container's book and the events as
/// (index of the container that names it, restarts since the last event).
fn restart_events(
    known: &[KnownRestart],
    containers: &[ContainerState],
    now: OffsetDateTime,
) -> (Vec<RestartBook>, Vec<(usize, u32)>) {
    let parse = |t: &Option<String>| t.as_deref().and_then(|t| ts(t).ok());
    let mut books: Vec<RestartBook> = containers
        .iter()
        .map(|c| {
            let old = known
                .iter()
                .find(|k| k.workload_id == c.workload_id && k.replica == i64::from(c.replica));
            let mut book = old.map_or_else(RestartBook::default, |k| RestartBook {
                event_at: parse(&k.restart_event_at),
                event_reason: k.restart_event_reason.clone(),
                unreported: u32::try_from(k.restart_unreported).unwrap_or(0),
            });
            if let Some(r) = &c.restart {
                let at = clock::format(r.at);
                let new = match old {
                    Some(k) if k.restarted_at.as_deref() == Some(at.as_str()) => 0,
                    // Further restarts of the same generation, or a new one counting from 1.
                    Some(k) => match u32::try_from(k.restarts) {
                        Ok(before) if r.count > before && k.restarted_at.is_some() => {
                            r.count - before
                        }
                        _ => r.count,
                    },
                    None => r.count,
                };
                book.unreported = book.unreported.saturating_add(new);
            }
            book
        })
        .collect();
    let mut events = Vec::new();
    for i in 0..containers.len() {
        let Some(reason) = containers[i].restart.as_ref().map(|r| r.reason.as_str()) else {
            continue;
        };
        if books[i].unreported == 0 {
            continue;
        }
        let workload = &containers[i].workload_id;
        let same = |j: usize| {
            containers[j].workload_id == *workload
                && containers[j].restart.as_ref().map(|r| r.reason.as_str()) == Some(reason)
        };
        let recent = (0..containers.len()).any(|j| {
            same(j)
                && books[j].event_reason.as_deref() == Some(reason)
                && books[j]
                    .event_at
                    .is_some_and(|at| now - at < RESTART_EVENT_WINDOW)
        });
        if recent {
            continue;
        }
        let mut count = 0u32;
        for j in (0..containers.len()).filter(|j| same(*j)) {
            count = count.saturating_add(books[j].unreported);
            books[j] = RestartBook {
                event_at: Some(now),
                event_reason: Some(reason.to_owned()),
                unreported: 0,
            };
        }
        events.push((i, count));
    }
    (books, events)
}

/// The audit event of a workload's restarts, under its tenant: the latest one, and how many
/// there were since its last event.
async fn restarted_event(
    tx: &mut super::db::Tx,
    node: Uuid,
    c: &ContainerState,
    count: u32,
) -> StoreResult<()> {
    let Some(restart) = &c.restart else {
        return Ok(());
    };
    let tenant: Option<String> = sqlx::query_scalar(
        "SELECT tenant_id FROM runner_workloads WHERE node_id = ?1 AND id = ?2 \
         UNION ALL SELECT tenant_id FROM postgres_instances WHERE node_id = ?1 AND workload_id = ?2",
    )
    .bind(node.to_string())
    .bind(&c.workload_id)
    .fetch_optional(&mut **tx)
    .await?;
    let mut entry = AuditEntry::new(
        None,
        "application.container.restarted",
        format!("workload:{}", c.workload_id),
    )
    .after(serde_json::json!({
        "node": node,
        "replica": c.replica,
        "reason": restart.reason,
        "exit_code": restart.exit_code,
        "count": count,
        "at": crate::clock::format(restart.at),
    }));
    entry.tenant_id = tenant.as_deref().and_then(|t| Uuid::parse_str(t).ok());
    append_audit(tx, entry).await
}

fn version(value: i64) -> StoreResult<u64> {
    u64::try_from(value).map_err(|_| StoreError::Corrupt(format!("assignment version {value}")))
}

/// A stored workload. Standalone PostgreSQL databases created before
/// [`crate::postgres::STANDALONE_ENVIRONMENT`] have an empty environment, which runners refuse
/// (with the rest of the assignment); they get it here.
fn decode_workload(spec: &str) -> StoreResult<Workload> {
    let mut workload: Workload =
        serde_json::from_str(spec).map_err(|e| StoreError::Corrupt(format!("workload: {e}")))?;
    if workload.application.is_empty() && workload.environment.is_empty() {
        crate::postgres::STANDALONE_ENVIRONMENT.clone_into(&mut workload.environment);
    }
    Ok(workload)
}

#[async_trait]
impl RunnerStore for SqliteStore {
    async fn report_runtime(&self, runtime: &RunnerRuntime) -> StoreResult<Option<RunnerRuntime>> {
        let mut tx = self.pool.begin_write().await?;
        let previous: Option<RuntimeRow> = sqlx::query_as(
            "SELECT node_id, engine, sandboxes, runsc_version, probed_at, verified_at, \
             probe_error, updated_at FROM runner_runtimes WHERE node_id = ?",
        )
        .bind(runtime.node_id.to_string())
        .fetch_optional(&mut *tx)
        .await?;
        let format = |t: Option<OffsetDateTime>| t.map(clock::format);
        sqlx::query(
            "INSERT INTO runner_runtimes (node_id, engine, sandboxes, runsc_version, probed_at, \
             verified_at, probe_error, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?) \
             ON CONFLICT (node_id) DO UPDATE SET engine = excluded.engine, \
             sandboxes = excluded.sandboxes, runsc_version = excluded.runsc_version, \
             probed_at = excluded.probed_at, verified_at = excluded.verified_at, \
             probe_error = excluded.probe_error, updated_at = excluded.updated_at",
        )
        .bind(runtime.node_id.to_string())
        .bind(&runtime.engine)
        .bind(serde_json::to_string(&runtime.sandboxes).unwrap_or_else(|_| "[]".into()))
        .bind(runtime.runsc_version.as_deref())
        .bind(format(runtime.probed_at))
        .bind(format(runtime.verified_at))
        .bind(runtime.probe_error.as_deref())
        .bind(clock::format(runtime.updated_at))
        .execute(&mut *tx)
        .await?;
        let previous = previous.map(RuntimeRow::into_runtime).transpose()?;
        // A change of the verified sandbox is an event of the platform (ADR-0169 §5).
        let was = previous.as_ref().is_some_and(RunnerRuntime::sandboxed);
        if was != runtime.sandboxed() {
            let action = if runtime.sandboxed() {
                "runner.sandbox_verified"
            } else {
                "runner.sandbox_unverified"
            };
            let entry = AuditEntry::new(None, action, format!("node:{}", runtime.node_id)).after(
                serde_json::json!({
                    "runsc_version": runtime.runsc_version,
                    "probe_error": runtime.probe_error,
                }),
            );
            append_audit(&mut tx, entry).await?;
        }
        tx.commit().await?;
        Ok(previous)
    }

    async fn runner_runtimes(&self) -> StoreResult<Vec<RunnerRuntime>> {
        let rows: Vec<RuntimeRow> = sqlx::query_as(
            "SELECT node_id, engine, sandboxes, runsc_version, probed_at, verified_at, \
             probe_error, updated_at FROM runner_runtimes ORDER BY node_id",
        )
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter().map(RuntimeRow::into_runtime).collect()
    }

    async fn report_disk(&self, disk: &RunnerDisk) -> StoreResult<Option<DiskChange>> {
        let json = |v: Result<String, serde_json::Error>| v.unwrap_or_else(|_| "[]".into());
        let mut tx = self.pool.begin_write().await?;
        let was: Option<i64> = sqlx::query_scalar("SELECT low FROM runner_disks WHERE node_id = ?")
            .bind(disk.node_id.to_string())
            .fetch_optional(&mut *tx)
            .await?;
        let was = was.unwrap_or(0) != 0;
        // Hysteresis: low at the agent's limit, back only with clearly more room.
        let low = if was {
            !disk.recovered()
        } else {
            !disk.low().is_empty()
        };
        sqlx::query(
            "INSERT INTO runner_disks (node_id, file_systems, volumes, measured_at, updated_at, \
             low) VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT (node_id) DO UPDATE SET \
             file_systems = excluded.file_systems, volumes = excluded.volumes, \
             measured_at = excluded.measured_at, updated_at = excluded.updated_at, \
             low = excluded.low",
        )
        .bind(disk.node_id.to_string())
        .bind(json(serde_json::to_string(&disk.file_systems)))
        .bind(json(serde_json::to_string(&disk.volumes)))
        .bind(clock::format(disk.measured_at))
        .bind(clock::format(disk.updated_at))
        .bind(i64::from(low))
        .execute(&mut *tx)
        .await?;
        let change = match (was, low) {
            (false, true) => Some(DiskChange::Low),
            (true, false) => Some(DiskChange::Recovered),
            _ => None,
        };
        if let Some(change) = change {
            let action = match change {
                DiskChange::Low => "runner.disk_low",
                DiskChange::Recovered => "runner.disk_recovered",
            };
            let entry = AuditEntry::new(None, action, format!("node:{}", disk.node_id))
                .after(serde_json::json!({ "file_systems": disk.file_systems }));
            append_audit(&mut tx, entry).await?;
        }
        tx.commit().await?;
        Ok(change)
    }

    async fn report_capabilities(&self, node: Uuid, capabilities: &[String]) -> StoreResult<()> {
        let list = serde_json::to_string(capabilities).unwrap_or_else(|_| "[]".into());
        // Reports come often: the row changes only with the features.
        sqlx::query(
            "INSERT INTO runner_capabilities (node_id, capabilities, updated_at) VALUES (?, ?, ?) \
             ON CONFLICT (node_id) DO UPDATE SET capabilities = excluded.capabilities, \
             updated_at = excluded.updated_at \
             WHERE runner_capabilities.capabilities <> excluded.capabilities",
        )
        .bind(node.to_string())
        .bind(list)
        .bind(clock::format(clock::now()))
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn runner_disks(&self) -> StoreResult<Vec<RunnerDisk>> {
        let rows: Vec<DiskRow> = sqlx::query_as(
            "SELECT node_id, file_systems, volumes, measured_at, updated_at FROM runner_disks \
             ORDER BY node_id",
        )
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter().map(DiskRow::into_disk).collect()
    }

    async fn report_memory(&self, memory: &RunnerMemory) -> StoreResult<()> {
        let bytes = |v: u64| i64::try_from(v).unwrap_or(i64::MAX);
        sqlx::query(
            "INSERT INTO runner_memory (node_id, total_bytes, available_bytes, measured_at, \
             updated_at) VALUES (?, ?, ?, ?, ?) ON CONFLICT (node_id) DO UPDATE SET \
             total_bytes = excluded.total_bytes, available_bytes = excluded.available_bytes, \
             measured_at = excluded.measured_at, updated_at = excluded.updated_at",
        )
        .bind(memory.node_id.to_string())
        .bind(bytes(memory.total_bytes))
        .bind(bytes(memory.available_bytes))
        .bind(clock::format(memory.measured_at))
        .bind(clock::format(memory.updated_at))
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn runner_memory(&self) -> StoreResult<Vec<RunnerMemory>> {
        let rows: Vec<MemoryRow> = sqlx::query_as(
            "SELECT node_id, total_bytes, available_bytes, measured_at, updated_at \
             FROM runner_memory ORDER BY node_id",
        )
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter().map(MemoryRow::into_memory).collect()
    }

    async fn runner_capabilities(&self) -> StoreResult<Vec<(Uuid, Vec<String>)>> {
        let rows: Vec<(String, String)> = sqlx::query_as(
            "SELECT node_id, capabilities FROM runner_capabilities ORDER BY node_id",
        )
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter()
            .map(|(node, list)| {
                Ok((
                    uuid(&node)?,
                    serde_json::from_str(&list)
                        .map_err(|e| StoreError::Corrupt(format!("runner capabilities: {e}")))?,
                ))
            })
            .collect()
    }

    async fn assignment(&self, node: Uuid) -> StoreResult<(u64, Vec<Workload>)> {
        let current: Option<i64> = sqlx::query_scalar(
            "SELECT assignment_version FROM nodes WHERE id = ? AND role = 'runner'",
        )
        .bind(node.to_string())
        .fetch_optional(&self.pool)
        .await?;
        let current = version(current.ok_or(StoreError::NotFound)?)?;
        // Workloads of application deployments and standalone PostgreSQL instances (ADR-0081);
        // components that run on demand only while they have it (ADR-0087).
        // Tenants suspended while they wait for their deletion run nothing; their volumes stay
        // (ADR-0164 addendum).
        let specs: Vec<String> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
            "SELECT spec FROM runner_workloads w WHERE node_id = ?1 AND NOT EXISTS (SELECT 1 \
             FROM component_demand d WHERE d.application_id = w.application_id \
             AND d.environment = w.environment \
             AND d.component = json_extract(w.spec, '$.component') AND d.until IS NULL) \
             AND w.tenant_id NOT IN ({suspended}) \
             UNION ALL SELECT spec FROM postgres_instances WHERE node_id = ?1 \
             AND tenant_id NOT IN ({suspended})",
            suspended = super::deletions::DELETION_SUSPENDED_TENANTS
        )))
        .bind(node.to_string())
        .fetch_all(&self.pool)
        .await?;
        let workloads = specs
            .iter()
            .map(|spec| decode_workload(spec))
            .collect::<StoreResult<_>>()?;
        Ok((current, workloads))
    }

    async fn assign(
        &self,
        node: Uuid,
        tenant: Uuid,
        application: Uuid,
        environment: &str,
        workloads: &[Workload],
    ) -> StoreResult<u64> {
        let mut tx = self.pool.begin_write().await?;
        let next: Option<i64> = sqlx::query_scalar(
            "UPDATE nodes SET assignment_version = assignment_version + 1 \
             WHERE id = ? AND role = 'runner' RETURNING assignment_version",
        )
        .bind(node.to_string())
        .fetch_optional(&mut *tx)
        .await?;
        let next = version(next.ok_or(StoreError::NotFound)?)?;
        sqlx::query(
            "DELETE FROM runner_workloads WHERE node_id = ? AND application_id = ? \
             AND environment = ?",
        )
        .bind(node.to_string())
        .bind(application.to_string())
        .bind(environment)
        .execute(&mut *tx)
        .await?;
        if !workloads.is_empty() {
            // An environment that runs again keeps its volumes (ADR-0120 addendum).
            sqlx::query(
                "DELETE FROM retired_volumes WHERE node_id = ? AND application_id = ? \
                 AND environment = ?",
            )
            .bind(node.to_string())
            .bind(application.to_string())
            .bind(environment)
            .execute(&mut *tx)
            .await?;
        }
        let now = clock::format(clock::now());
        for workload in workloads {
            let spec = serde_json::to_string(workload)
                .map_err(|e| StoreError::Corrupt(format!("workload: {e}")))?;
            sqlx::query(
                "INSERT INTO runner_workloads (id, node_id, tenant_id, application_id, \
                 environment, spec, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
            )
            .bind(&workload.id)
            .bind(node.to_string())
            .bind(tenant.to_string())
            .bind(application.to_string())
            .bind(environment)
            .bind(spec)
            .bind(&now)
            .execute(&mut *tx)
            .await
            .map_err(super::sqlite::map_conflict)?;
        }
        tx.commit().await?;
        Ok(next)
    }

    async fn assignment_versions(&self) -> StoreResult<Vec<(Uuid, u64)>> {
        let rows: Vec<(String, i64)> =
            sqlx::query_as("SELECT id, assignment_version FROM nodes WHERE role = 'runner'")
                .fetch_all(&self.pool)
                .await?;
        rows.into_iter()
            .map(|(id, v)| Ok((uuid(&id)?, version(v)?)))
            .collect()
    }

    async fn assigned_workload(&self, node: Uuid, id: &str) -> StoreResult<Option<Workload>> {
        let spec: Option<String> = sqlx::query_scalar(
            "SELECT spec FROM runner_workloads WHERE node_id = ?1 AND id = ?2 \
             UNION ALL SELECT spec FROM postgres_instances WHERE node_id = ?1 AND workload_id = ?2",
        )
        .bind(node.to_string())
        .bind(id)
        .fetch_optional(&self.pool)
        .await?;
        spec.map(|spec| decode_workload(&spec)).transpose()
    }

    async fn report_containers(
        &self,
        node: Uuid,
        version: u64,
        error: Option<&str>,
        containers: &[ContainerState],
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        let now = clock::format(clock::now());
        sqlx::query(
            "UPDATE nodes SET reported_version = ?, report_ok = ?, report_error = ?, \
             last_seen_at = ? WHERE id = ?",
        )
        .bind(i64::try_from(version).unwrap_or(i64::MAX))
        .bind(error.is_none())
        .bind(error)
        .bind(&now)
        .bind(node.to_string())
        .execute(&mut *tx)
        .await?;
        // The restarts known so far: later ones are summarized into events (ADR-0086 addendum
        // 2026-12-08).
        let known: Vec<KnownRestart> = sqlx::query_as(
            "SELECT workload_id, replica, restarted_at, restarts, restart_event_at, \
             restart_event_reason, restart_unreported FROM runner_containers WHERE node_id = ?",
        )
        .bind(node.to_string())
        .fetch_all(&mut *tx)
        .await?;
        sqlx::query("DELETE FROM runner_containers WHERE node_id = ?")
            .bind(node.to_string())
            .execute(&mut *tx)
            .await?;
        let (books, events) = restart_events(&known, containers, clock::now());
        for (i, count) in events {
            restarted_event(&mut tx, node, &containers[i], count).await?;
        }
        for (c, book) in containers.iter().zip(&books) {
            sqlx::query(
                "INSERT INTO runner_containers (node_id, workload_id, replica, state, \
                 fingerprint, address, exit_code, message, restarted_at, restart_reason, \
                 restarts, isolate_host, restart_exit_code, heap_used_peak_bytes, \
                 heap_limit_bytes, restart_event_at, restart_event_reason, restart_unreported, \
                 updated_at) \
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) \
                 ON CONFLICT (node_id, workload_id, replica) DO UPDATE SET state = excluded.state, \
                 fingerprint = excluded.fingerprint, address = excluded.address, \
                 exit_code = excluded.exit_code, message = excluded.message, \
                 restarted_at = excluded.restarted_at, restart_reason = excluded.restart_reason, \
                 restarts = excluded.restarts, isolate_host = excluded.isolate_host, \
                 restart_exit_code = excluded.restart_exit_code, \
                 heap_used_peak_bytes = excluded.heap_used_peak_bytes, \
                 heap_limit_bytes = excluded.heap_limit_bytes, \
                 restart_event_at = excluded.restart_event_at, \
                 restart_event_reason = excluded.restart_event_reason, \
                 restart_unreported = excluded.restart_unreported, updated_at = excluded.updated_at",
            )
            .bind(node.to_string())
            .bind(&c.workload_id)
            .bind(i64::from(c.replica))
            .bind(&c.state)
            .bind(&c.fingerprint)
            .bind(c.address.as_deref())
            .bind(c.exit_code)
            .bind(c.message.as_deref())
            .bind(c.restart.as_ref().map(|r| crate::clock::format(r.at)))
            .bind(c.restart.as_ref().map(|r| r.reason.as_str()))
            .bind(c.restart.as_ref().map_or(0, |r| i64::from(r.count)))
            .bind(c.isolate_host.as_deref())
            .bind(c.restart.as_ref().and_then(|r| r.exit_code))
            .bind(
                c.heap
                    .map(|h| i64::try_from(h.used_peak_bytes).unwrap_or(i64::MAX)),
            )
            .bind(
                c.heap
                    .map(|h| i64::try_from(h.limit_bytes).unwrap_or(i64::MAX)),
            )
            .bind(book.event_at.map(clock::format))
            .bind(book.event_reason.as_deref())
            .bind(i64::from(book.unreported))
            .bind(&now)
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        Ok(())
    }

    async fn application_containers(&self, application: Uuid) -> StoreResult<Vec<ContainerState>> {
        let rows: Vec<ContainerRow> = sqlx::query_as(
            "SELECT c.node_id, c.workload_id, c.replica, c.state, c.fingerprint, c.address, \
             c.exit_code, c.message, c.restarted_at, c.restart_reason, c.restarts, \
             c.isolate_host, c.restart_exit_code, c.heap_used_peak_bytes, c.heap_limit_bytes, \
             c.updated_at \
             FROM runner_containers c \
             JOIN runner_workloads w ON w.id = c.workload_id AND w.node_id = c.node_id \
             WHERE w.application_id = ? ORDER BY c.workload_id, c.replica",
        )
        .bind(application.to_string())
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter().map(ContainerRow::into_state).collect()
    }

    async fn isolate_restarts(
        &self,
        since: OffsetDateTime,
        limit: usize,
    ) -> StoreResult<Vec<IsolateRestart>> {
        // Every isolate of a tenant's host carries the host's restart: one per runner and tenant
        // (containers report their own restarts, without an isolate host).
        let rows: Vec<(String, String, String, Option<String>, i64)> = sqlx::query_as(
            "SELECT DISTINCT c.node_id, w.tenant_id, c.restarted_at, c.restart_reason, c.restarts \
             FROM runner_containers c \
             JOIN runner_workloads w ON w.id = c.workload_id AND w.node_id = c.node_id \
             WHERE c.restarted_at IS NOT NULL AND c.restarted_at >= ? \
             AND c.isolate_host IS NOT NULL \
             ORDER BY c.restarted_at DESC LIMIT 1000",
        )
        .bind(clock::format(since))
        .fetch_all(&self.pool)
        .await?;
        let mut out: Vec<IsolateRestart> = Vec::new();
        for (node, tenant, at, reason, count) in rows {
            let (node_id, tenant_id) = (uuid(&node)?, uuid(&tenant)?);
            if out.len() >= limit
                || out
                    .iter()
                    .any(|r| r.node_id == node_id && r.tenant_id == tenant_id)
            {
                continue;
            }
            out.push(IsolateRestart {
                node_id,
                tenant_id,
                restart: Restart {
                    at: ts(&at)?,
                    reason: reason.unwrap_or_default(),
                    count: u32::try_from(count).unwrap_or(u32::MAX),
                    exit_code: None,
                },
            });
        }
        Ok(out)
    }

    async fn standalone_containers(&self, tenant: Uuid) -> StoreResult<Vec<ContainerState>> {
        let rows: Vec<ContainerRow> = sqlx::query_as(
            "SELECT c.node_id, c.workload_id, c.replica, c.state, c.fingerprint, c.address, \
             c.exit_code, c.message, c.restarted_at, c.restart_reason, c.restarts, \
             c.isolate_host, c.restart_exit_code, c.heap_used_peak_bytes, c.heap_limit_bytes, \
             c.updated_at \
             FROM runner_containers c \
             JOIN postgres_instances w ON w.workload_id = c.workload_id AND w.node_id = c.node_id \
             WHERE w.tenant_id = ? ORDER BY c.workload_id, c.replica",
        )
        .bind(tenant.to_string())
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter().map(ContainerRow::into_state).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A container of `w-1` that restarted `count` times, the latest `second`s after the start.
    fn crashed(replica: u32, reason: &str, count: u32, second: i64) -> ContainerState {
        ContainerState {
            node_id: Uuid::nil(),
            workload_id: "w-1".into(),
            replica,
            state: "running".into(),
            fingerprint: "ab".into(),
            address: None,
            exit_code: None,
            message: None,
            restart: Some(Restart {
                at: OffsetDateTime::from_unix_timestamp(1_796_700_000 + second).unwrap(),
                reason: reason.into(),
                count,
                exit_code: Some(1),
            }),
            isolate_host: None,
            heap: None,
            updated_at: OffsetDateTime::UNIX_EPOCH,
        }
    }

    /// What the store keeps of a report, as the next report reads it.
    fn kept(containers: &[ContainerState], books: &[RestartBook]) -> Vec<KnownRestart> {
        containers
            .iter()
            .zip(books)
            .map(|(c, b)| KnownRestart {
                workload_id: c.workload_id.clone(),
                replica: i64::from(c.replica),
                restarted_at: c.restart.as_ref().map(|r| clock::format(r.at)),
                restarts: c.restart.as_ref().map_or(0, |r| i64::from(r.count)),
                restart_event_at: b.event_at.map(clock::format),
                restart_event_reason: b.event_reason.clone(),
                restart_unreported: i64::from(b.unreported),
            })
            .collect()
    }

    #[test]
    fn restart_events_of_a_crash_loop_are_summarized() {
        let start = OffsetDateTime::from_unix_timestamp(1_796_700_000).unwrap();
        let at = |second: i64| start + time::Duration::seconds(second);
        // The first restart is an event at once.
        let report = [crashed(0, "crashed", 1, 0)];
        let (books, events) = restart_events(&[], &report, at(0));
        assert_eq!(events, [(0, 1)]);
        let mut known = kept(&report, &books);
        // A crash loop: 7 restarts every 20 s for 9 minutes, then 3 more; the same report twice
        // adds nothing.
        let mut count = 1;
        for second in (20..540).step_by(20) {
            count += 7;
            let report = [crashed(0, "crashed", count, second)];
            for _ in 0..2 {
                let (books, events) = restart_events(&known, &report, at(second));
                assert_eq!(events, [], "at {second} s");
                known = kept(&report, &books);
            }
        }
        // After the window, one event counts every restart since the last one.
        count += 3;
        let report = [crashed(0, "crashed", count, 620)];
        let (books, events) = restart_events(&known, &report, at(620));
        assert_eq!(events, [(0, count - 1)]);
        known = kept(&report, &books);
        // Another reason is an event of its own, at once.
        let report = [crashed(0, "pids_limit", count + 1, 640)];
        let (_, events) = restart_events(&known, &report, at(640));
        assert_eq!(events, [(0, 1)]);
    }

    #[test]
    fn restart_events_count_every_replica_of_a_workload() {
        let now = OffsetDateTime::from_unix_timestamp(1_796_700_000).unwrap();
        let report = [crashed(0, "memory", 2, 0), crashed(1, "memory", 3, 0)];
        let (books, events) = restart_events(&[], &report, now);
        assert_eq!(events, [(0, 5)]);
        assert!(
            books
                .iter()
                .all(|b| b.unreported == 0 && b.event_at == Some(now))
        );
        // A new generation counts from 1 again.
        let known = kept(&report, &books);
        let later = now + RESTART_EVENT_WINDOW;
        let report = [crashed(0, "memory", 1, 900)];
        let (_, events) = restart_events(&known, &report, later);
        assert_eq!(events, [(0, 1)]);
    }

    #[test]
    fn standalone_workloads_of_older_versions_get_an_environment() {
        let mut stored = crate::postgres::standalone_workload(
            (Uuid::from_u128(7), Uuid::from_u128(1)),
            "shop",
            "18",
            (
                opngw_core::manifest::Grants::Default,
                opngw_core::manifest::Owner::Default,
            ),
            &format!("postgres:18-alpine@sha256:{}", "e".repeat(64)),
        );
        stored.environment.clear();
        let workload = decode_workload(&serde_json::to_string(&stored).unwrap()).unwrap();
        assert_eq!(
            workload.environment,
            crate::postgres::STANDALONE_ENVIRONMENT
        );
        workload.check().unwrap();
    }
}
