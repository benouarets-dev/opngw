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
}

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
        }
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

#[cfg(test)]
mod tests {
    use super::*;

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
    }
}
