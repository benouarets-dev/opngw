//! Builder nodes (M18, ADR-0167): where a build runs. A builder is an approved node of the role
//! `builder` that holds the build stream open; it refreshes its last contact every 30 seconds.
//! Builds go to the online builder with the fewest queued and running builds, and to the
//! deployment's runner while no builder is online. A build whose builder went away is queued
//! again on another builder or the runner.

use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use crate::api::AppState;
use crate::gateway::Node;
use crate::store::AppBuild;
use opngw_core::NodeRole;

/// How long a builder counts as online after its last contact.
pub const ONLINE: Duration = Duration::minutes(2);

/// Seconds a builder lets one build run before it stops it; below the deployment's hour so the
/// builder reports the timeout itself.
pub const BUILD_SECONDS: u32 = 55 * 60;

/// The registry host of an image reference (`ghcr.io/acme/web@sha256:…` → `ghcr.io`); `None`
/// for Docker Hub's short names, which have no host.
#[must_use]
pub fn image_host(image: &str) -> Option<&str> {
    let (first, _) = image.split_once('/')?;
    (first.contains(['.', ':']) || first == "localhost").then_some(first)
}

/// Whether `node` is an approved builder that was in contact within [`ONLINE`].
#[must_use]
pub fn online(node: &Node, now: OffsetDateTime) -> bool {
    node.role == NodeRole::Builder
        && node.approved
        && node.last_seen_at.is_some_and(|seen| now - seen <= ONLINE)
}

/// The online builder with the fewest builds (`load`: queued and running builds per node), ties
/// by id; `None` without one. `except` is left out (the builder that went away).
#[must_use]
pub fn least_loaded(
    nodes: &[Node],
    load: &[(Uuid, i64)],
    now: OffsetDateTime,
    except: Option<Uuid>,
) -> Option<Uuid> {
    nodes
        .iter()
        .filter(|n| online(n, now) && Some(n.id) != except)
        .map(|n| {
            let builds = load
                .iter()
                .find(|(id, _)| *id == n.id)
                .map_or(0, |(_, count)| *count);
            (builds, n.id)
        })
        .min()
        .map(|(_, id)| id)
}

/// The node a new build of a deployment on `runner` goes to, and the nodes (to check its agent
/// version).
pub async fn target(state: &AppState, runner: Uuid) -> (Uuid, Vec<Node>) {
    let nodes = state.config.nodes().await.unwrap_or_default();
    let load = state.hosting.build_load().await.unwrap_or_default();
    let node = least_loaded(&nodes, &load, crate::clock::now(), None).unwrap_or(runner);
    (node, nodes)
}

/// Queues the unfinished builds of a deployment on `runner` again elsewhere when their builder
/// is no longer online.
///
/// # Errors
///
/// The store failed.
pub async fn reassign(state: &AppState, runner: Uuid, builds: &[AppBuild]) -> Result<(), String> {
    let pending: Vec<&AppBuild> = builds
        .iter()
        .filter(|b| b.status == "queued" || b.status == "running")
        .collect();
    if pending.is_empty() {
        return Ok(());
    }
    let nodes = state.config.nodes().await.map_err(|e| e.to_string())?;
    let now = crate::clock::now();
    let mut changed = false;
    for build in pending {
        let gone = nodes
            .iter()
            .find(|n| n.id == build.node_id)
            .is_none_or(|n| n.role == NodeRole::Builder && !online(n, now));
        if !gone {
            continue;
        }
        let load = state
            .hosting
            .build_load()
            .await
            .map_err(|e| e.to_string())?;
        let to = least_loaded(&nodes, &load, now, Some(build.node_id)).unwrap_or(runner);
        if to == build.node_id {
            continue;
        }
        if state
            .hosting
            .reassign_build(build.id, build.node_id, to)
            .await
            .map_err(|e| e.to_string())?
        {
            tracing::warn!(build = %build.id, from = %build.node_id, to = %to,
                "builder went away; build queued again");
            changed = true;
        }
    }
    if changed {
        state.runner_hub.notify();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node(role: NodeRole, seen: Option<Duration>, approved: bool) -> Node {
        let now = crate::clock::now();
        Node {
            id: Uuid::now_v7(),
            name: "n".into(),
            role,
            created_at: now,
            last_seen_at: seen.map(|ago| now - ago),
            software_version: None,
            reported_version: None,
            report_ok: None,
            report_error: None,
            region: None,
            approved,
            rotate_requested: false,
            token_issued_at: now,
        }
    }

    #[test]
    fn image_hosts() {
        assert_eq!(image_host("ghcr.io/acme/web@sha256:00"), Some("ghcr.io"));
        assert_eq!(
            image_host("registry.example.com:5000/a:1"),
            Some("registry.example.com:5000")
        );
        assert_eq!(image_host("localhost:5000/a"), Some("localhost:5000"));
        assert_eq!(image_host("library/postgres:18"), None);
        assert_eq!(image_host("postgres"), None);
    }

    #[test]
    fn builds_go_to_the_least_loaded_online_builder() {
        let now = crate::clock::now();
        let busy = node(NodeRole::Builder, Some(Duration::seconds(10)), true);
        let idle = node(NodeRole::Builder, Some(Duration::seconds(40)), true);
        let offline = node(NodeRole::Builder, Some(Duration::minutes(5)), true);
        let unapproved = node(NodeRole::Builder, Some(Duration::seconds(1)), false);
        let runner = node(NodeRole::Runner, Some(Duration::seconds(1)), true);
        let nodes = vec![
            busy.clone(),
            idle.clone(),
            offline.clone(),
            unapproved,
            runner,
        ];
        let load = vec![(busy.id, 3), (idle.id, 1)];
        assert_eq!(least_loaded(&nodes, &load, now, None), Some(idle.id));
        assert_eq!(
            least_loaded(&nodes, &load, now, Some(idle.id)),
            Some(busy.id)
        );
        assert_eq!(
            least_loaded(std::slice::from_ref(&offline), &[], now, None),
            None,
            "an offline builder takes no builds"
        );
        assert!(!online(&offline, now));
    }
}
