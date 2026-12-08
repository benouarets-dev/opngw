//! Sync status and liveness of nodes for the node list, by role.
//!
//! Every role syncs something else: gateways and edges the signed configuration snapshot (they
//! report the version they activated), runners their assignment (`Runner/Report` with the
//! version they applied), database and storage nodes the state on their watch stream (they have
//! no report call; the control plane records the version it delivered). Liveness comes from the
//! open streams: each one records contact at most every [`HEARTBEAT`].

use std::time::Duration;

use opngw_core::NodeRole;
use serde::Serialize;
use time::OffsetDateTime;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::gateway::Node;
use crate::store::ConfigStore;

/// How often an open stream records contact with its node.
pub const HEARTBEAT: Duration = Duration::from_mins(1);

/// A node without contact for this long is offline (three missed heartbeats).
pub const OFFLINE_AFTER: time::Duration = time::Duration::minutes(3);

/// Sync status of a node.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum NodeStatus {
    /// Connected and runs the version it should.
    InSync,
    /// Connected but still on an older version.
    Behind,
    /// Connected but rejected (or could not apply) its last version, see `status_reason`.
    Rejected,
    /// No contact for [`OFFLINE_AFTER`].
    Offline,
    /// Waits for approval or has never connected.
    Pending,
}

/// The versions nodes of each role should run.
#[derive(Debug, Clone, Default)]
pub struct Targets {
    /// Configuration snapshot of gateways and edges outside the canary regions.
    pub snapshot: u64,
    /// Configuration snapshot of the canaries (newer during a staged rollout).
    pub canary_snapshot: u64,
    /// Gateways and edges in a canary region.
    pub canaries: Vec<Uuid>,
    /// Assignment version per runner.
    pub assignments: Vec<(Uuid, u64)>,
    /// Database state (database nodes).
    pub database: u64,
    /// Storage state (storage nodes).
    pub storage: u64,
}

impl Targets {
    /// The version `node` should run.
    #[must_use]
    pub fn of(&self, node: &Node) -> u64 {
        match node.role {
            NodeRole::Edge | NodeRole::Gateway if self.canaries.contains(&node.id) => {
                self.canary_snapshot
            }
            NodeRole::Edge | NodeRole::Gateway => self.snapshot,
            NodeRole::Runner => self
                .assignments
                .iter()
                .find(|(id, _)| *id == node.id)
                .map_or(0, |(_, v)| *v),
            NodeRole::Database => self.database,
            NodeRole::Storage => self.storage,
            // Media and builder nodes have no versioned configuration (ADR-0155, ADR-0167).
            NodeRole::Media | NodeRole::Builder => 0,
        }
    }
}

/// A node with its sync status (`GET /api/v1/nodes`).
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct NodeView {
    /// The node.
    #[serde(flatten)]
    pub node: Node,
    /// Sync status by role.
    pub status: NodeStatus,
    /// Why the node is not in sync; `None` when it is.
    pub status_reason: Option<String>,
    /// The version the node should run: the configuration snapshot for gateways and edges, the
    /// assignment for runners, the state version for database and storage nodes.
    pub target_version: i64,
    /// Runners: the tenants' isolate hosts that stopped while serving and were started again in
    /// the last 24 hours, newest first, at most 20, while the runner still reports them (a new
    /// generation of the host drops it; ADR-0086 addendum 2026-12-08). Absent for other roles.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub isolate_restarts: Option<Vec<IsolateRestartView>>,
    /// Runners: the disk as the runner last measured it (every few minutes): the free space of
    /// its file systems and the space of its volumes (ADR-0169 addendum, requirement 3). Absent
    /// for other roles and before a runner's first measurement.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disk: Option<DiskView>,
    /// Optional features a runner reported, e.g. `query-claims` (ADR-0170 §6); empty for other
    /// roles and for agents before them.
    pub capabilities: Vec<String>,
    /// Runners: their memory budget (M18 placement by memory budget): what they reported, the
    /// reserve, and what their assigned workloads take. Absent for other roles.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub memory: Option<crate::memory_budget::MemoryView>,
}

/// A runner's disk.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct DiskView {
    /// RFC 3339 time of the measurement.
    pub measured_at: String,
    pub file_systems: Vec<FileSystemView>,
    /// The runner's volumes, largest first.
    pub volumes: Vec<crate::store::VolumeUsage>,
}

/// A file system of a runner.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct FileSystemView {
    #[serde(flatten)]
    pub space: crate::store::FileSystemSpace,
    /// Little space left: under 5 %, or under 1 GiB (a tenth of a file system smaller than
    /// 10 GiB); the runner then reports it as its error too.
    pub low: bool,
}

/// Whether a file system of `total` bytes with `available` free is low on space (the agent's
/// rule).
#[must_use]
pub fn low_space(total: u64, available: u64) -> bool {
    let share = total / 100 * 5;
    let floor = (1u64 << 30).min(total / 10);
    available < share.max(floor)
}

/// Whether a file system that was low on space has clearly more room again: over 7 % free and over
/// 1.5 GiB (or 15 % of a small one), so a runner at the limit does not go back and forth.
#[must_use]
pub fn recovered_space(total: u64, available: u64) -> bool {
    let share = total / 100 * 7;
    let floor = (3u64 << 29).min(total / 20 * 3);
    available > share.max(floor)
}

/// The latest restart of a tenant's isolate host on a runner.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct IsolateRestartView {
    pub tenant: Uuid,
    /// RFC 3339 time of the latest restart.
    pub at: String,
    /// `memory` (killed for its memory limit), `heap` (an isolate reached its V8 heap limit),
    /// `pids_limit`, `crashed` or `stalled` (stopped answering).
    pub reason: String,
    /// Restarts of the host's current generation.
    pub count: u32,
}

/// How far back and how many isolate host restarts the node list shows per runner.
pub const ISOLATE_RESTARTS_SINCE: time::Duration = time::Duration::hours(24);
pub const ISOLATE_RESTARTS_LIMIT: usize = 20;

impl NodeView {
    /// `node` with its status against `targets` at `now`.
    #[must_use]
    pub fn new(node: Node, targets: &Targets, now: OffsetDateTime) -> Self {
        let target = targets.of(&node);
        let (status, status_reason) = status(&node, target, now);
        Self {
            node,
            status,
            status_reason,
            target_version: i64::try_from(target).unwrap_or(i64::MAX),
            isolate_restarts: None,
            disk: None,
            capabilities: Vec::new(),
            memory: None,
        }
    }

    /// A runner's memory budget.
    #[must_use]
    pub fn with_memory(mut self, memory: Option<crate::memory_budget::MemoryView>) -> Self {
        if self.node.role == NodeRole::Runner {
            self.memory = memory;
        }
        self
    }

    /// A runner's entry of `disks` (every runner's).
    #[must_use]
    pub fn with_disk(mut self, disks: &[crate::store::RunnerDisk]) -> Self {
        if self.node.role == NodeRole::Runner
            && let Some(disk) = disks.iter().find(|d| d.node_id == self.node.id)
        {
            let mut volumes = disk.volumes.clone();
            volumes.sort_by(|a, b| b.used_bytes.cmp(&a.used_bytes).then(a.name.cmp(&b.name)));
            self.disk = Some(DiskView {
                measured_at: crate::clock::format(disk.measured_at),
                file_systems: disk
                    .file_systems
                    .iter()
                    .map(|f| FileSystemView {
                        low: low_space(f.total_bytes, f.available_bytes),
                        space: f.clone(),
                    })
                    .collect(),
                volumes,
            });
        }
        self
    }

    /// A runner's entries of `restarts` (every runner's), at most [`ISOLATE_RESTARTS_LIMIT`].
    #[must_use]
    pub fn with_restarts(mut self, restarts: &[crate::store::IsolateRestart]) -> Self {
        if self.node.role == NodeRole::Runner {
            self.isolate_restarts = Some(
                restarts
                    .iter()
                    .filter(|r| r.node_id == self.node.id)
                    .take(ISOLATE_RESTARTS_LIMIT)
                    .map(|r| IsolateRestartView {
                        tenant: r.tenant_id,
                        at: crate::clock::format(r.restart.at),
                        reason: r.restart.reason.clone(),
                        count: r.restart.count,
                    })
                    .collect(),
            );
        }
        self
    }
}

/// The sync status of `node`, which should run `target`, and why it is not in sync.
#[must_use]
pub fn status(node: &Node, target: u64, now: OffsetDateTime) -> (NodeStatus, Option<String>) {
    if !node.approved {
        return (NodeStatus::Pending, Some("waits for approval".into()));
    }
    let Some(seen) = node.last_seen_at else {
        return (NodeStatus::Pending, Some("has never connected".into()));
    };
    if now - seen >= OFFLINE_AFTER {
        let minutes = (now - seen).whole_minutes();
        return (
            NodeStatus::Offline,
            Some(format!("no contact for {minutes} minutes")),
        );
    }
    let target = i64::try_from(target).unwrap_or(i64::MAX);
    if node.report_ok == Some(false) {
        let version = node.reported_version.unwrap_or_default();
        let error = node.report_error.as_deref().unwrap_or("no reason given");
        return (
            NodeStatus::Rejected,
            Some(format!("rejected version {version}: {error}")),
        );
    }
    // Runners report only after their first assignment, so nothing reported is version 0;
    // gateways always receive a snapshot and report it.
    let reported = match node.role {
        NodeRole::Edge | NodeRole::Gateway => node.reported_version,
        NodeRole::Runner
        | NodeRole::Database
        | NodeRole::Storage
        | NodeRole::Media
        | NodeRole::Builder => Some(node.reported_version.unwrap_or_default()),
    };
    match reported {
        Some(version) if version >= target => (NodeStatus::InSync, None),
        Some(version) => (
            NodeStatus::Behind,
            Some(format!("runs version {version}, current is {target}")),
        ),
        None => (
            NodeStatus::Behind,
            Some(format!("has not reported version {target} yet")),
        ),
    }
}

/// Records contact for an open stream, at most every [`HEARTBEAT`].
#[derive(Debug)]
pub struct Heartbeat {
    node: Uuid,
    last: tokio::time::Instant,
}

impl Heartbeat {
    /// A heartbeat for `node`, whose stream just recorded contact.
    #[must_use]
    pub fn new(node: Uuid) -> Self {
        Self {
            node,
            last: tokio::time::Instant::now(),
        }
    }

    /// Records contact when the last one is [`HEARTBEAT`] old.
    pub async fn beat(&mut self, store: &dyn ConfigStore) {
        if self.last.elapsed() < HEARTBEAT {
            return;
        }
        self.last = tokio::time::Instant::now();
        if let Err(err) = store.node_alive(self.node).await {
            tracing::warn!(error = %err, node = %self.node, "cannot record node contact");
        }
    }
}

/// First wait after a node stream could not read its state; it doubles with every failure in
/// a row.
const RETRY_FIRST: Duration = Duration::from_millis(100);
/// Longest wait between reads of a state that keeps failing.
const RETRY_MAX: Duration = Duration::from_secs(2);
/// Failures in a row before they are logged as warnings: one is usually a busy database.
const RETRY_WARN_AFTER: u32 = 3;

/// Retries of a node stream's state reads (storage, databases). A failed read of the version
/// is retried within seconds, so a transient error (a busy database) does not leave the node
/// without its state until the next change or poll.
#[derive(Debug, Default)]
pub struct ReadRetry {
    failures: u32,
}

impl ReadRetry {
    /// The value of a good read, `None` for a failed one; counts failures in a row and logs
    /// `what` on failure, at warn level from the [`RETRY_WARN_AFTER`]th on.
    pub fn read<T, E: std::fmt::Display>(&mut self, read: Result<T, E>, what: &str) -> Option<T> {
        match read {
            Ok(value) => {
                self.failures = 0;
                Some(value)
            }
            Err(err) => {
                self.failures = self.failures.saturating_add(1);
                let failures = self.failures;
                if failures >= RETRY_WARN_AFTER {
                    tracing::warn!(error = %err, failures, "cannot read the {what}");
                } else {
                    tracing::debug!(error = %err, failures, "cannot read the {what}; retrying");
                }
                None
            }
        }
    }

    /// How long to wait for a change before reading again: `poll` after a good read, else
    /// [`retry_delay`].
    #[must_use]
    pub fn wait(&self, poll: Duration) -> Duration {
        if self.failures == 0 {
            poll
        } else {
            retry_delay(self.failures).min(poll)
        }
    }
}

/// Wait after `failures` failed reads in a row (at least one): doubling from [`RETRY_FIRST`]
/// up to [`RETRY_MAX`], less up to a quarter as jitter so the streams of many nodes do not
/// retry in step.
fn retry_delay(failures: u32) -> Duration {
    let base = RETRY_FIRST
        .saturating_mul(1 << failures.saturating_sub(1).min(16))
        .min(RETRY_MAX);
    let mut byte = [0u8; 1];
    let jitter =
        if ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut byte).is_ok() {
            base / 4 * u32::from(byte[0]) / 255
        } else {
            Duration::ZERO
        };
    base.saturating_sub(jitter)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn low_space_ends_only_with_clearly_more_room() {
        let gib = 1u64 << 30;
        // 100 GiB: low under 5 GiB, recovered over 7 GiB.
        assert!(low_space(100 * gib, 4 * gib));
        assert!(!low_space(100 * gib, 6 * gib));
        assert!(!recovered_space(100 * gib, 6 * gib));
        assert!(recovered_space(100 * gib, 8 * gib));
        // 10 GiB: low under 1 GiB, recovered over 1.5 GiB.
        assert!(low_space(10 * gib, gib - 1));
        assert!(!recovered_space(10 * gib, 3 * gib / 2));
        assert!(recovered_space(10 * gib, 3 * gib / 2 + 1));
    }

    #[test]
    fn failed_reads_retry_soon_and_back_off() {
        // Jitter takes off at most a quarter.
        let within = |failures, full: Duration| {
            let delay = retry_delay(failures);
            assert!(
                delay <= full && delay >= full * 3 / 4,
                "{failures}: {delay:?}"
            );
        };
        within(1, Duration::from_millis(100));
        within(2, Duration::from_millis(200));
        within(5, Duration::from_millis(1600));
        within(6, RETRY_MAX);
        within(u32::MAX, RETRY_MAX);

        let poll = Duration::from_secs(30);
        let mut retry = ReadRetry::default();
        assert_eq!(retry.wait(poll), poll);
        assert!(retry.read(Err::<u64, _>("busy"), "version").is_none());
        assert!(retry.wait(poll) <= RETRY_FIRST);
        assert_eq!(retry.read(Ok::<_, &str>(7), "version"), Some(7));
        assert_eq!(retry.wait(poll), poll);
    }

    fn node(role: NodeRole) -> Node {
        let now = OffsetDateTime::now_utc();
        Node {
            id: Uuid::now_v7(),
            name: "n".into(),
            role,
            created_at: now,
            last_seen_at: Some(now),
            software_version: Some("0.2.0".into()),
            reported_version: None,
            report_ok: None,
            report_error: None,
            region: None,
            approved: true,
            rotate_requested: false,
            token_issued_at: now,
        }
    }

    fn now() -> OffsetDateTime {
        OffsetDateTime::now_utc()
    }

    #[test]
    fn gateways_follow_the_snapshot() {
        let mut n = node(NodeRole::Gateway);
        assert_eq!(status(&n, 35, now()).0, NodeStatus::Behind);
        n.reported_version = Some(34);
        n.report_ok = Some(true);
        assert_eq!(status(&n, 35, now()).0, NodeStatus::Behind);
        n.reported_version = Some(35);
        assert_eq!(status(&n, 35, now()), (NodeStatus::InSync, None));
        n.report_ok = Some(false);
        n.report_error = Some("bad route".into());
        let (s, reason) = status(&n, 35, now());
        assert_eq!(s, NodeStatus::Rejected);
        assert_eq!(reason.as_deref(), Some("rejected version 35: bad route"));
    }

    #[test]
    fn runners_follow_their_assignment() {
        let mut n = node(NodeRole::Runner);
        // No assignment yet: nothing to report, in sync.
        assert_eq!(status(&n, 0, now()).0, NodeStatus::InSync);
        assert_eq!(status(&n, 2, now()).0, NodeStatus::Behind);
        n.reported_version = Some(2);
        n.report_ok = Some(true);
        assert_eq!(status(&n, 2, now()).0, NodeStatus::InSync);
        n.report_ok = Some(false);
        n.report_error = Some("pull failed".into());
        assert_eq!(status(&n, 2, now()).0, NodeStatus::Rejected);
    }

    #[test]
    fn database_and_storage_nodes_follow_the_delivered_state() {
        for role in [NodeRole::Database, NodeRole::Storage] {
            let mut n = node(role);
            assert_eq!(status(&n, 0, now()).0, NodeStatus::InSync);
            assert_eq!(status(&n, 1, now()).0, NodeStatus::Behind);
            n.reported_version = Some(1);
            n.report_ok = Some(true);
            assert_eq!(status(&n, 1, now()).0, NodeStatus::InSync);
        }
    }

    #[test]
    fn liveness_and_approval_come_first() {
        let mut n = node(NodeRole::Storage);
        n.last_seen_at = Some(now() - time::Duration::minutes(2));
        assert_eq!(status(&n, 0, now()).0, NodeStatus::InSync);
        n.last_seen_at = Some(now() - time::Duration::minutes(10));
        let (s, reason) = status(&n, 0, now());
        assert_eq!(s, NodeStatus::Offline);
        assert_eq!(reason.as_deref(), Some("no contact for 10 minutes"));
        n.last_seen_at = None;
        assert_eq!(status(&n, 0, now()).0, NodeStatus::Pending);
        n.approved = false;
        let (s, reason) = status(&n, 0, now());
        assert_eq!(s, NodeStatus::Pending);
        assert_eq!(reason.as_deref(), Some("waits for approval"));
    }

    #[test]
    fn targets_by_role() {
        let runner = node(NodeRole::Runner);
        let canary = node(NodeRole::Gateway);
        let targets = Targets {
            snapshot: 35,
            canary_snapshot: 36,
            canaries: vec![canary.id],
            assignments: vec![(runner.id, 4)],
            database: 7,
            storage: 9,
        };
        assert_eq!(targets.of(&runner), 4);
        assert_eq!(targets.of(&node(NodeRole::Runner)), 0);
        assert_eq!(targets.of(&node(NodeRole::Gateway)), 35);
        assert_eq!(targets.of(&node(NodeRole::Edge)), 35);
        assert_eq!(targets.of(&canary), 36);
        assert_eq!(targets.of(&node(NodeRole::Database)), 7);
        assert_eq!(targets.of(&node(NodeRole::Storage)), 9);
        let view = NodeView::new(runner, &targets, now());
        assert_eq!(view.status, NodeStatus::Behind);
        assert_eq!(view.target_version, 4);
        let json = serde_json::to_value(&view).unwrap();
        assert_eq!(json["status"], "behind");
        assert_eq!(json["role"], "runner");
        assert!(json.get("isolate_restarts").is_none());
        // A runner lists its own tenants' isolate host restarts, other roles none.
        let tenant = Uuid::from_u128(7);
        let restart = |node_id| crate::store::IsolateRestart {
            node_id,
            tenant_id: tenant,
            restart: crate::store::Restart {
                at: now(),
                reason: "memory".into(),
                count: 2,
                exit_code: None,
            },
        };
        let restarts = [restart(view.node.id), restart(Uuid::from_u128(99))];
        let json = serde_json::to_value(view.with_restarts(&restarts)).unwrap();
        assert_eq!(json["isolate_restarts"].as_array().unwrap().len(), 1);
        assert_eq!(json["isolate_restarts"][0]["tenant"], tenant.to_string());
        assert_eq!(json["isolate_restarts"][0]["reason"], "memory");
        assert_eq!(json["isolate_restarts"][0]["count"], 2);
        let gateway =
            NodeView::new(node(NodeRole::Gateway), &targets, now()).with_restarts(&restarts);
        assert!(gateway.isolate_restarts.is_none());
    }
}
