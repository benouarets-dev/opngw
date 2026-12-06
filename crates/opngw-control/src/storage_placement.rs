//! Where buckets are kept (ADR-0139): replica sets of storage nodes in the bucket's region, the
//! primary first. [`plan`] is pure; the store applies its result in one transaction.

use std::collections::{BTreeMap, HashMap};
use std::time::Duration;

use time::OffsetDateTime;
use uuid::Uuid;

/// Defaults from `[storage]` in `control.toml`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PlacementParams {
    /// Replicas per bucket.
    pub factor: usize,
    /// A primary that has not reported for this long is replaced by a ready follower.
    pub failover_after: Duration,
    /// A replica that has not reported for this long is replaced by another node.
    pub replace_after: Duration,
}

impl Default for PlacementParams {
    fn default() -> Self {
        Self {
            factor: 3,
            failover_after: Duration::from_secs(30),
            replace_after: Duration::from_mins(15),
        }
    }
}

/// An approved storage node that has reported its addresses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StorageNodeInfo {
    pub id: Uuid,
    pub region: Option<String>,
    pub reported_at: OffsetDateTime,
}

/// A bucket and its region (its tenant's; `None` for platform buckets and tenants without one).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BucketRegion {
    pub id: Uuid,
    pub region: Option<String>,
}

/// A member of a replica set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PlannedReplica {
    pub node: Uuid,
    /// `false` while a replacement copies the bucket.
    pub ready: bool,
}

/// A bucket's replica set; the first replica is the primary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannedPlacement {
    pub epoch: i64,
    pub replicas: Vec<PlannedReplica>,
    /// Whether the stored primary is gone (its node was removed): the next primary needs a new
    /// epoch. Only set on loaded placements.
    pub primary_lost: bool,
}

fn age(now: OffsetDateTime, at: OffsetDateTime) -> Duration {
    Duration::try_from(now - at).unwrap_or(Duration::ZERO)
}

/// The placements every bucket should have now, given the current ones (with replicas on removed
/// nodes already left out). Buckets without eligible nodes have none.
#[must_use]
#[allow(clippy::too_many_lines)]
pub fn plan(
    buckets: &[BucketRegion],
    nodes: &[StorageNodeInfo],
    current: &BTreeMap<Uuid, PlannedPlacement>,
    params: PlacementParams,
    now: OffsetDateTime,
) -> BTreeMap<Uuid, PlannedPlacement> {
    let factor = params.factor.max(1);
    let by_id: HashMap<Uuid, &StorageNodeInfo> = nodes.iter().map(|n| (n.id, n)).collect();
    let online = |id: &Uuid| {
        by_id
            .get(id)
            .is_some_and(|n| age(now, n.reported_at) <= params.failover_after)
    };
    let replaceable = |id: &Uuid| {
        by_id
            .get(id)
            .is_none_or(|n| age(now, n.reported_at) > params.replace_after)
    };
    // Buckets per node, kept current while planning, so new replicas spread.
    let mut load: HashMap<Uuid, usize> = HashMap::new();
    for placement in current.values() {
        for replica in &placement.replicas {
            *load.entry(replica.node).or_default() += 1;
        }
    }
    let mut desired = BTreeMap::new();
    for bucket in buckets {
        let pick = |set: &[PlannedReplica], load: &HashMap<Uuid, usize>| {
            nodes
                .iter()
                .filter(|n| n.region == bucket.region && online(&n.id))
                .filter(|n| !set.iter().any(|r| r.node == n.id))
                .min_by_key(|n| (load.get(&n.id).copied().unwrap_or(0), n.id))
                .map(|n| n.id)
        };
        let existing = current.get(&bucket.id);
        let mut epoch = existing.map_or(0, |p| p.epoch);
        let mut replicas: Vec<PlannedReplica> =
            existing.map_or_else(Vec::new, |p| p.replicas.clone());
        if replicas.is_empty() {
            // A new bucket (or one whose every replica was removed): all ready, it starts empty.
            while replicas.len() < factor {
                let Some(node) = pick(&replicas, &load) else {
                    break;
                };
                *load.entry(node).or_default() += 1;
                replicas.push(PlannedReplica { node, ready: true });
            }
            if replicas.is_empty() {
                continue;
            }
            desired.insert(
                bucket.id,
                PlannedPlacement {
                    epoch: epoch + 1,
                    replicas,
                    primary_lost: false,
                },
            );
            continue;
        }
        // Failover: a ready follower that reports takes over from a primary that is gone or
        // silent.
        let primary_lost = existing.is_some_and(|p| p.primary_lost);
        if primary_lost || !online(&replicas[0].node) {
            if let Some(index) = replicas
                .iter()
                .skip(1)
                .position(|r| r.ready && online(&r.node))
            {
                let next = replicas.remove(index + 1);
                replicas.insert(0, next);
                epoch += 1;
            } else if primary_lost {
                // Nobody can take over yet; whoever is first must still recover under a new
                // epoch.
                epoch += 1;
            }
        }
        // Replacement of followers gone for long (or removed).
        for index in 1..replicas.len() {
            let node = replicas[index].node;
            if replaceable(&node)
                && let Some(new) = pick(&replicas, &load)
            {
                if let Some(count) = load.get_mut(&node) {
                    *count = count.saturating_sub(1);
                }
                *load.entry(new).or_default() += 1;
                replicas[index] = PlannedReplica {
                    node: new,
                    ready: false,
                };
            }
        }
        // Up to the factor (new nodes joined) and down to it (factor lowered).
        while replicas.len() < factor {
            let Some(node) = pick(&replicas, &load) else {
                break;
            };
            *load.entry(node).or_default() += 1;
            replicas.push(PlannedReplica { node, ready: false });
        }
        while replicas.len() > factor {
            let index = replicas
                .iter()
                .rposition(|r| !r.ready)
                .filter(|i| *i > 0)
                .unwrap_or(replicas.len() - 1);
            let removed = replicas.remove(index);
            if let Some(count) = load.get_mut(&removed.node) {
                *count = count.saturating_sub(1);
            }
        }
        desired.insert(
            bucket.id,
            PlannedPlacement {
                epoch: epoch.max(1),
                replicas,
                primary_lost: false,
            },
        );
    }
    desired
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node(n: u128, region: Option<&str>, age_s: i64, now: OffsetDateTime) -> StorageNodeInfo {
        StorageNodeInfo {
            id: Uuid::from_u128(n),
            region: region.map(str::to_owned),
            reported_at: now - time::Duration::seconds(age_s),
        }
    }

    fn ids(p: &PlannedPlacement) -> Vec<(u128, bool)> {
        p.replicas
            .iter()
            .map(|r| (r.node.as_u128(), r.ready))
            .collect()
    }

    #[test]
    fn places_fails_over_and_replaces() {
        let now = OffsetDateTime::now_utc();
        let params = PlacementParams::default();
        let bucket = BucketRegion {
            id: Uuid::from_u128(100),
            region: None,
        };
        let mut nodes: Vec<_> = (1..=4).map(|n| node(n, None, 0, now)).collect();
        nodes.push(node(9, Some("eu"), 0, now));
        // New bucket: three ready replicas of its region.
        let first = plan(
            std::slice::from_ref(&bucket),
            &nodes,
            &BTreeMap::new(),
            params,
            now,
        );
        let placement = &first[&bucket.id];
        assert_eq!(placement.epoch, 1);
        assert_eq!(ids(placement), vec![(1, true), (2, true), (3, true)]);

        // The primary is silent past failover_after: the next ready follower takes over.
        nodes[0].reported_at = now - time::Duration::seconds(60);
        let second = plan(std::slice::from_ref(&bucket), &nodes, &first, params, now);
        assert_eq!(second[&bucket.id].epoch, 2);
        assert_eq!(
            ids(&second[&bucket.id]),
            vec![(2, true), (1, true), (3, true)]
        );

        // Gone past replace_after: replaced by the free node as filling.
        nodes[0].reported_at = now - time::Duration::seconds(1000);
        let third = plan(std::slice::from_ref(&bucket), &nodes, &second, params, now);
        assert_eq!(third[&bucket.id].epoch, 2);
        assert_eq!(
            ids(&third[&bucket.id]),
            vec![(2, true), (4, false), (3, true)]
        );
        // Stable once settled.
        assert_eq!(
            plan(std::slice::from_ref(&bucket), &nodes, &third, params, now),
            third
        );

        // A removed primary needs a new epoch even without a follower to take over.
        let lonely = BTreeMap::from([(
            bucket.id,
            PlannedPlacement {
                epoch: 5,
                replicas: vec![PlannedReplica {
                    node: Uuid::from_u128(3),
                    ready: true,
                }],
                primary_lost: true,
            },
        )]);
        let after = plan(
            std::slice::from_ref(&bucket),
            &nodes[1..3],
            &lonely,
            params,
            now,
        );
        assert_eq!(after[&bucket.id].epoch, 6);
        assert_eq!(ids(&after[&bucket.id]), vec![(3, true), (2, false)]);

        // No storage node in the region: no placement.
        let other = BucketRegion {
            id: Uuid::from_u128(101),
            region: Some("us".to_owned()),
        };
        assert!(plan(&[other], &nodes, &BTreeMap::new(), params, now).is_empty());
    }

    #[test]
    fn spreads_and_respects_the_factor() {
        let now = OffsetDateTime::now_utc();
        let nodes: Vec<_> = (1..=3).map(|n| node(n, None, 0, now)).collect();
        let params = PlacementParams {
            factor: 1,
            ..PlacementParams::default()
        };
        let buckets: Vec<_> = (0..6)
            .map(|i| BucketRegion {
                id: Uuid::from_u128(200 + i),
                region: None,
            })
            .collect();
        let placed = plan(&buckets, &nodes, &BTreeMap::new(), params, now);
        let mut per_node: BTreeMap<u128, usize> = BTreeMap::new();
        for p in placed.values() {
            *per_node.entry(p.replicas[0].node.as_u128()).or_default() += 1;
        }
        assert_eq!(
            per_node.values().copied().collect::<Vec<_>>(),
            vec![2, 2, 2]
        );
        // Raising the factor adds filling replicas; lowering it removes them again.
        let three = PlacementParams::default();
        let grown = plan(&buckets, &nodes, &placed, three, now);
        assert!(
            grown
                .values()
                .all(|p| p.replicas.len() == 3 && p.replicas[0].ready)
        );
        assert!(
            grown
                .values()
                .all(|p| p.replicas.iter().filter(|r| !r.ready).count() == 2)
        );
        let shrunk = plan(&buckets, &nodes, &grown, params, now);
        assert_eq!(shrunk, placed);
    }
}
