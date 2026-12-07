//! Replication of the object storage (ADR-0139): storage nodes' addresses and reports, replica
//! sets of the buckets. The planning itself is [`crate::storage_placement::plan`].

use std::collections::{BTreeMap, HashMap};

use time::OffsetDateTime;
use uuid::Uuid;

use super::db::{DbConn, Flag};
use super::sqlite::{opt_ts, ts, uuid};
use super::{SqliteStore, StoreError, StoreResult};
use crate::clock;
use crate::storage_placement::{
    BucketRegion, PlacementParams, PlannedPlacement, PlannedReplica, StorageNodeInfo, plan,
};

/// A storage node's private addresses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoragePeerRow {
    pub node_id: Uuid,
    pub s3_url: String,
    pub replication_url: String,
    pub reported_at: OffsetDateTime,
    /// What the node's storage engine supports (ADR-0161): `chunks`.
    pub capabilities: Vec<String>,
}

/// A replica of a bucket as stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredReplica {
    pub node_id: Uuid,
    pub ready: bool,
    /// From the latest report: the primary serves, a follower is in sync.
    pub in_sync: bool,
    pub reported_at: Option<OffsetDateTime>,
    /// From the replica's own latest report (ADR-0161): bytes stored and scrub findings.
    pub stored_bytes: i64,
    pub scrub_repaired: i64,
    pub scrub_failed: i64,
}

/// A bucket's replica set as stored; the first replica is the primary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredPlacement {
    pub epoch: i64,
    pub replicas: Vec<StoredReplica>,
}

/// What a storage node reports about one bucket (ADR-0139).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BucketReportRow {
    pub bucket: String,
    pub epoch: i64,
    pub primary: bool,
    pub active: bool,
    /// Primary only: followers and whether each is in sync.
    pub replicas: Vec<(Uuid, bool)>,
    /// The reporting replica's bytes on disk and scrub findings (ADR-0161).
    pub stored_bytes: i64,
    pub scrub_repaired: i64,
    pub scrub_failed: i64,
}

/// A storage node's report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StorageReport {
    pub s3_url: String,
    pub replication_url: String,
    pub buckets: Vec<BucketReportRow>,
    /// What the node's storage engine supports (ADR-0161).
    pub capabilities: Vec<String>,
}

/// A bucket's replication for the API.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BucketReplication {
    pub bucket_id: Uuid,
    pub name: String,
    pub tenant_id: Option<Uuid>,
    pub placement: Option<StoredPlacement>,
}

type ReplicaRow = (
    String,
    String,
    i64,
    Flag,
    Flag,
    Option<String>,
    i64,
    i64,
    i64,
);

fn group_replicas(
    epochs: Vec<(String, i64)>,
    rows: Vec<ReplicaRow>,
) -> StoreResult<BTreeMap<Uuid, (StoredPlacement, bool)>> {
    let mut placements: BTreeMap<Uuid, (StoredPlacement, bool)> = BTreeMap::new();
    for (bucket, epoch) in epochs {
        placements.insert(
            uuid(&bucket)?,
            (
                StoredPlacement {
                    epoch,
                    replicas: Vec::new(),
                },
                true,
            ),
        );
    }
    // Rows come ordered by bucket and position; the primary was lost when no row has position 0.
    for (bucket, node, position, ready, in_sync, reported, stored, repaired, failed) in rows {
        let Some((placement, lost)) = placements.get_mut(&uuid(&bucket)?) else {
            continue;
        };
        if position == 0 {
            *lost = false;
        }
        placement.replicas.push(StoredReplica {
            node_id: uuid(&node)?,
            ready: ready.0,
            in_sync: in_sync.0,
            reported_at: opt_ts(reported.as_deref())?,
            stored_bytes: stored,
            scrub_repaired: repaired,
            scrub_failed: failed,
        });
    }
    Ok(placements)
}

async fn load_placements(
    conn: &mut DbConn,
) -> StoreResult<BTreeMap<Uuid, (StoredPlacement, bool)>> {
    let epochs: Vec<(String, i64)> =
        sqlx::query_as("SELECT bucket_id, epoch FROM storage_placements ORDER BY bucket_id")
            .fetch_all(&mut *conn)
            .await?;
    let rows: Vec<ReplicaRow> = sqlx::query_as(
        "SELECT bucket_id, node_id, position, ready, in_sync, reported_at, stored_bytes, \
         scrub_repaired, scrub_failed FROM storage_replicas ORDER BY bucket_id, position",
    )
    .fetch_all(&mut *conn)
    .await?;
    group_replicas(epochs, rows)
}

/// Stores a node's addresses and capabilities; returns whether they changed. New capabilities
/// change which buckets write chunks (ADR-0161), so they publish again like new addresses.
async fn record_addresses(
    conn: &mut DbConn,
    node: Uuid,
    report: &StorageReport,
    now: OffsetDateTime,
) -> StoreResult<bool> {
    let capabilities = serde_json::Value::from(report.capabilities.clone()).to_string();
    let stored: Option<(String, String, String)> = sqlx::query_as(
        "SELECT s3_url, replication_url, capabilities FROM storage_node_addresses \
             WHERE node_id = ?",
    )
    .bind(node.to_string())
    .fetch_optional(&mut *conn)
    .await?;
    let changed = stored.as_ref().is_none_or(|(s3, replication, caps)| {
        *s3 != report.s3_url || *replication != report.replication_url || *caps != capabilities
    });
    sqlx::query(
        "INSERT INTO storage_node_addresses (node_id, s3_url, replication_url, reported_at, \
             capabilities) VALUES (?, ?, ?, ?, ?) ON CONFLICT (node_id) DO UPDATE SET \
             s3_url = excluded.s3_url, replication_url = excluded.replication_url, \
             reported_at = excluded.reported_at, capabilities = excluded.capabilities",
    )
    .bind(node.to_string())
    .bind(&report.s3_url)
    .bind(&report.replication_url)
    .bind(clock::format(now))
    .bind(&capabilities)
    .execute(&mut *conn)
    .await?;
    Ok(changed)
}

async fn bump_version(conn: &mut DbConn) -> StoreResult<()> {
    sqlx::query("UPDATE storage_version SET version = version + 1 WHERE id = 1")
        .execute(&mut *conn)
        .await?;
    Ok(())
}

impl SqliteStore {
    /// Every storage node's private addresses.
    pub(super) async fn read_storage_peers(conn: &mut DbConn) -> StoreResult<Vec<StoragePeerRow>> {
        let rows: Vec<(String, String, String, String, String)> = sqlx::query_as(
            "SELECT a.node_id, a.s3_url, a.replication_url, a.reported_at, a.capabilities \
             FROM storage_node_addresses a JOIN nodes n ON n.id = a.node_id \
             WHERE n.role = 'storage' AND n.approved = 1 ORDER BY a.node_id",
        )
        .fetch_all(&mut *conn)
        .await?;
        rows.into_iter()
            .map(|(node, s3, replication, reported, capabilities)| {
                Ok(StoragePeerRow {
                    node_id: uuid(&node)?,
                    s3_url: s3,
                    replication_url: replication,
                    reported_at: ts(&reported)?,
                    capabilities: serde_json::from_str(&capabilities)
                        .map_err(|_| StoreError::Corrupt("storage node capabilities".to_owned()))?,
                })
            })
            .collect()
    }

    /// Every bucket's replica set.
    pub(super) async fn read_storage_placements(
        conn: &mut DbConn,
    ) -> StoreResult<BTreeMap<Uuid, StoredPlacement>> {
        Ok(load_placements(conn)
            .await?
            .into_iter()
            .map(|(id, (placement, _))| (id, placement))
            .collect())
    }

    /// Records a storage node's report: its addresses, and from a primary the state of its
    /// followers; a follower in sync becomes ready. Returns whether the storage state changed.
    pub(super) async fn record_storage_report(
        &self,
        node: Uuid,
        report: &StorageReport,
        platform: &[(String, Uuid)],
        now: OffsetDateTime,
    ) -> StoreResult<bool> {
        let mut tx = self.pool.begin_write().await?;
        let mut changed = record_addresses(&mut tx, node, report, now).await?;
        let names: Vec<(String, String)> = sqlx::query_as("SELECT name, id FROM storage_buckets")
            .fetch_all(&mut *tx)
            .await?;
        let mut ids: HashMap<String, String> = names.into_iter().collect();
        ids.extend(platform.iter().map(|(n, id)| (n.clone(), id.to_string())));
        let placements = load_placements(&mut tx).await?;
        let at = clock::format(now);
        for bucket in &report.buckets {
            let Some(id) = ids.get(&bucket.bucket) else {
                continue;
            };
            let Some((placement, _)) = placements.get(&uuid(id)?) else {
                continue;
            };
            if placement.epoch != bucket.epoch {
                continue;
            }
            let is_primary = placement.replicas.first().map(|r| r.node_id) == Some(node);
            if bucket.primary != is_primary {
                continue;
            }
            // Every replica reports its own bytes and scrub findings (ADR-0161).
            sqlx::query(
                "UPDATE storage_replicas SET stored_bytes = ?, scrub_repaired = ?, \
                 scrub_failed = ? WHERE bucket_id = ? AND node_id = ?",
            )
            .bind(bucket.stored_bytes)
            .bind(bucket.scrub_repaired)
            .bind(bucket.scrub_failed)
            .bind(id)
            .bind(node.to_string())
            .execute(&mut *tx)
            .await?;
            if !bucket.primary {
                // The primary's view of a follower counts; a follower only refreshes its time.
                sqlx::query(
                    "UPDATE storage_replicas SET reported_at = ? WHERE bucket_id = ? AND node_id = ?",
                )
                .bind(&at)
                .bind(id)
                .bind(node.to_string())
                .execute(&mut *tx)
                .await?;
                continue;
            }
            sqlx::query(
                "UPDATE storage_replicas SET in_sync = ?, reported_at = ? \
                 WHERE bucket_id = ? AND node_id = ?",
            )
            .bind(i64::from(bucket.active))
            .bind(&at)
            .bind(id)
            .bind(node.to_string())
            .execute(&mut *tx)
            .await?;
            for (follower, in_sync) in &bucket.replicas {
                sqlx::query(
                    "UPDATE storage_replicas SET in_sync = ?, reported_at = ? \
                     WHERE bucket_id = ? AND node_id = ?",
                )
                .bind(i64::from(*in_sync))
                .bind(&at)
                .bind(id)
                .bind(follower.to_string())
                .execute(&mut *tx)
                .await?;
                if *in_sync {
                    let promoted = sqlx::query(
                        "UPDATE storage_replicas SET ready = 1 \
                         WHERE bucket_id = ? AND node_id = ? AND ready = 0",
                    )
                    .bind(id)
                    .bind(follower.to_string())
                    .execute(&mut *tx)
                    .await?;
                    changed |= promoted.rows_affected() > 0;
                }
            }
        }
        if changed {
            bump_version(&mut tx).await?;
        }
        tx.commit().await?;
        Ok(changed)
    }

    /// Brings every bucket's replica set in line with [`plan`]; returns whether anything
    /// changed. `platform` are the platform buckets (no tenant, no region).
    #[allow(clippy::too_many_lines)]
    pub(super) async fn reconcile_placements(
        &self,
        params: PlacementParams,
        platform: &[Uuid],
        now: OffsetDateTime,
    ) -> StoreResult<bool> {
        let mut tx = self.pool.begin_write().await?;
        let rows: Vec<(String, Option<String>)> = sqlx::query_as(
            "SELECT b.id, t.region FROM storage_buckets b JOIN tenants t ON t.id = b.tenant_id \
             ORDER BY b.id",
        )
        .fetch_all(&mut *tx)
        .await?;
        let mut buckets: Vec<BucketRegion> = platform
            .iter()
            .map(|id| BucketRegion {
                id: *id,
                region: None,
            })
            .collect();
        for (id, region) in rows {
            buckets.push(BucketRegion {
                id: uuid(&id)?,
                region,
            });
        }
        let nodes: Vec<(String, Option<String>, String)> = sqlx::query_as(
            "SELECT n.id, n.region, a.reported_at FROM nodes n \
             JOIN storage_node_addresses a ON a.node_id = n.id \
             WHERE n.role = 'storage' AND n.approved = 1 ORDER BY n.id",
        )
        .fetch_all(&mut *tx)
        .await?;
        let nodes: Vec<StorageNodeInfo> = nodes
            .into_iter()
            .map(|(id, region, reported)| {
                Ok(StorageNodeInfo {
                    id: uuid(&id)?,
                    region,
                    reported_at: ts(&reported)?,
                })
            })
            .collect::<StoreResult<_>>()?;
        let stored = load_placements(&mut tx).await?;
        let current: BTreeMap<Uuid, PlannedPlacement> = stored
            .iter()
            .map(|(id, (placement, lost))| {
                (
                    *id,
                    PlannedPlacement {
                        epoch: placement.epoch,
                        replicas: placement
                            .replicas
                            .iter()
                            .map(|r| PlannedReplica {
                                node: r.node_id,
                                ready: r.ready,
                            })
                            .collect(),
                        primary_lost: *lost && !placement.replicas.is_empty(),
                    },
                )
            })
            .collect();
        let desired = plan(&buckets, &nodes, &current, params, now);
        // Replica sets that lost a member with its node (rows removed by the cascade) are
        // written again, so the storage nodes hear of it.
        let gapped: Vec<String> = sqlx::query_scalar(
            "SELECT bucket_id FROM storage_replicas GROUP BY bucket_id \
             HAVING COUNT(*) <> MAX(position) + 1",
        )
        .fetch_all(&mut *tx)
        .await?;
        let mut changed = false;
        for id in current.keys().filter(|id| !desired.contains_key(id)) {
            sqlx::query("DELETE FROM storage_replicas WHERE bucket_id = ?")
                .bind(id.to_string())
                .execute(&mut *tx)
                .await?;
            sqlx::query("DELETE FROM storage_placements WHERE bucket_id = ?")
                .bind(id.to_string())
                .execute(&mut *tx)
                .await?;
            changed = true;
        }
        let at = clock::format(now);
        for (id, placement) in &desired {
            if current.get(id) == Some(placement) && !gapped.contains(&id.to_string()) {
                continue;
            }
            changed = true;
            let keep: HashMap<Uuid, &StoredReplica> =
                stored.get(id).map_or_else(HashMap::new, |(p, _)| {
                    p.replicas.iter().map(|r| (r.node_id, r)).collect()
                });
            sqlx::query(
                "INSERT INTO storage_placements (bucket_id, epoch, updated_at) VALUES (?, ?, ?) \
                 ON CONFLICT (bucket_id) DO UPDATE SET epoch = excluded.epoch, \
                 updated_at = excluded.updated_at",
            )
            .bind(id.to_string())
            .bind(placement.epoch)
            .bind(&at)
            .execute(&mut *tx)
            .await?;
            sqlx::query("DELETE FROM storage_replicas WHERE bucket_id = ?")
                .bind(id.to_string())
                .execute(&mut *tx)
                .await?;
            for (position, replica) in placement.replicas.iter().enumerate() {
                let previous = keep.get(&replica.node);
                sqlx::query(
                    "INSERT INTO storage_replicas (bucket_id, node_id, position, ready, in_sync, \
                     reported_at) VALUES (?, ?, ?, ?, ?, ?)",
                )
                .bind(id.to_string())
                .bind(replica.node.to_string())
                .bind(i64::try_from(position).unwrap_or(i64::MAX))
                .bind(i64::from(replica.ready))
                .bind(i64::from(previous.is_some_and(|r| r.in_sync)))
                .bind(previous.and_then(|r| r.reported_at).map(clock::format))
                .execute(&mut *tx)
                .await?;
            }
        }
        if changed {
            bump_version(&mut tx).await?;
        }
        tx.commit().await?;
        Ok(changed)
    }

    /// Replication of buckets: one bucket of a tenant (`bucket`), a tenant's buckets, or every
    /// bucket (both `None`; platform buckets are named by the caller); paged by name.
    pub(super) async fn read_bucket_replication(
        &self,
        tenant: Option<Uuid>,
        bucket: Option<&str>,
        platform: &[(String, Uuid)],
        offset: i64,
        limit: i64,
    ) -> StoreResult<(Vec<BucketReplication>, i64)> {
        let mut conn = self.pool.acquire().await?;
        let rows: Vec<(String, String, String)> =
            sqlx::query_as("SELECT id, name, tenant_id FROM storage_buckets ORDER BY name")
                .fetch_all(&mut *conn)
                .await?;
        let wanted_tenant = tenant.map(|t| t.to_string());
        let rows = rows.into_iter().filter(|(_, name, owner)| {
            wanted_tenant.as_ref().is_none_or(|t| t == owner)
                && bucket.is_none_or(|b| b == name.as_str())
        });
        let mut all: Vec<(Uuid, String, Option<Uuid>)> = Vec::new();
        if tenant.is_none() && bucket.is_none() {
            all.extend(platform.iter().map(|(name, id)| (*id, name.clone(), None)));
        }
        for (id, name, tenant) in rows {
            all.push((uuid(&id)?, name, Some(uuid(&tenant)?)));
        }
        all.sort_by(|a, b| a.1.cmp(&b.1));
        let total = i64::try_from(all.len()).unwrap_or(i64::MAX);
        let placements = Self::read_storage_placements(&mut conn).await?;
        let page = all
            .into_iter()
            .skip(usize::try_from(offset).unwrap_or(0))
            .take(usize::try_from(limit).unwrap_or(0))
            .map(|(id, name, tenant)| BucketReplication {
                bucket_id: id,
                name,
                tenant_id: tenant,
                placement: placements.get(&id).cloned(),
            })
            .collect();
        Ok((page, total))
    }
}

#[cfg(test)]
mod tests {
    use opngw_core::NodeRole;

    use super::*;
    use crate::audit::AuditEntry;
    use crate::store::{ConfigStore, StorageStore};

    /// Reports, placement, failover and the API view, on SQLite and (with
    /// `OPNGW_TEST_POSTGRES_URL`) on PostgreSQL.
    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn placements_follow_reports() {
        let store = SqliteStore::open_for_tests().await.unwrap();
        let now = clock::now();
        let mut ids = Vec::new();
        for n in 0..3u8 {
            let node = crate::gateway::Node {
                id: Uuid::now_v7(),
                name: format!("storage-{n}"),
                role: NodeRole::Storage,
                created_at: now,
                last_seen_at: None,
                software_version: None,
                reported_version: None,
                report_ok: None,
                report_error: None,
                region: None,
                approved: true,
                rotate_requested: false,
                token_issued_at: now,
            };
            store
                .create_node(
                    &node,
                    &[n; 32],
                    AuditEntry::new(None, "node.create", "test"),
                )
                .await
                .unwrap();
            ids.push(node.id);
        }
        let bucket = Uuid::from_u128(9);
        let platform = [("opngw-backups".to_owned(), bucket)];
        let report = |n: usize, buckets: Vec<BucketReportRow>| StorageReport {
            s3_url: format!("http://10.0.0.{n}:9000"),
            replication_url: format!("http://10.0.0.{n}:9001"),
            buckets,
            capabilities: Vec::new(),
        };
        for (n, id) in ids.iter().enumerate() {
            assert!(
                store
                    .storage_report(*id, &report(n, Vec::new()), &platform, now)
                    .await
                    .unwrap()
            );
        }
        // The same addresses again change nothing; a new capability does (ADR-0161).
        assert!(
            !store
                .storage_report(ids[0], &report(0, Vec::new()), &platform, now)
                .await
                .unwrap()
        );
        let chunks = StorageReport {
            capabilities: vec!["chunks".to_owned()],
            ..report(0, Vec::new())
        };
        assert!(
            store
                .storage_report(ids[0], &chunks, &platform, now)
                .await
                .unwrap()
        );
        assert!(
            !store
                .storage_report(ids[0], &chunks, &platform, now)
                .await
                .unwrap()
        );
        let params = PlacementParams::default();
        assert!(
            store
                .reconcile_storage_placements(params, &[bucket], now)
                .await
                .unwrap()
        );
        assert!(
            !store
                .reconcile_storage_placements(params, &[bucket], now)
                .await
                .unwrap()
        );
        let state = store.storage_state().await.unwrap();
        assert_eq!(state.peers.len(), 3);
        let placement = &state.placements[&bucket];
        assert_eq!(placement.epoch, 1);
        assert!(placement.replicas.iter().all(|r| r.ready && !r.in_sync));
        let primary = placement.replicas[0].node_id;
        let followers: Vec<Uuid> = placement.replicas[1..].iter().map(|r| r.node_id).collect();
        let index = |id: Uuid| ids.iter().position(|n| *n == id).unwrap();

        let health = BucketReportRow {
            bucket: "opngw-backups".to_owned(),
            epoch: 1,
            primary: true,
            active: true,
            replicas: followers.iter().map(|f| (*f, true)).collect(),
            stored_bytes: 1234,
            scrub_repaired: 2,
            scrub_failed: 1,
        };
        store
            .storage_report(
                primary,
                &report(index(primary), vec![health]),
                &platform,
                now,
            )
            .await
            .unwrap();
        let (page, total) = store
            .bucket_replication(None, None, &platform, 0, 10)
            .await
            .unwrap();
        assert_eq!(total, 1);
        let shown = page[0].placement.as_ref().unwrap();
        assert!(
            shown
                .replicas
                .iter()
                .all(|r| r.in_sync && r.reported_at.is_some())
        );
        let own = &shown.replicas[0];
        assert_eq!(
            (own.stored_bytes, own.scrub_repaired, own.scrub_failed),
            (1234, 2, 1)
        );

        // The primary falls silent: a follower takes over under a new epoch.
        let later = now + std::time::Duration::from_secs(60);
        for id in &followers {
            store
                .storage_report(*id, &report(index(*id), Vec::new()), &platform, later)
                .await
                .unwrap();
        }
        assert!(
            store
                .reconcile_storage_placements(params, &[bucket], later)
                .await
                .unwrap()
        );
        let state = store.storage_state().await.unwrap();
        let placement = &state.placements[&bucket];
        assert_eq!(placement.epoch, 2);
        assert_ne!(placement.replicas[0].node_id, primary);
        assert_eq!(placement.replicas.len(), 3);

        // A removed node leaves the sets on the next pass.
        store
            .delete_node(primary, AuditEntry::new(None, "node.delete", "test"))
            .await
            .unwrap();
        assert!(
            store
                .reconcile_storage_placements(params, &[bucket], later)
                .await
                .unwrap()
        );
        let state = store.storage_state().await.unwrap();
        assert_eq!(state.placements[&bucket].replicas.len(), 2);
        assert_eq!(state.peers.len(), 2);
    }
}
