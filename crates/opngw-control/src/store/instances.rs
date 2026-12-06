//! Control plane instances, hub change counters and the staged rollout's candidate in the store
//! (ADR-0153, migration 0176).

use async_trait::async_trait;
use time::OffsetDateTime;
use uuid::Uuid;

use super::db::{Flag, Tx};
use super::{SqlStore, StoreError, StoreResult};
use crate::clock;

/// How old a connected node's `last_seen_at` may get before the reconcile tick refreshes it:
/// well inside the 30 s in which other instances count it as connected (ADR-0153 §3).
const TOUCH_EVERY: time::Duration = time::Duration::seconds(15);

/// A control plane instance as it last reported itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ControlInstance {
    /// Random id of the process (`leader::Leader::instance`).
    pub id: Uuid,
    /// `OPNGW_INSTANCE_NAME` or the host name.
    pub name: String,
    pub started_at: OffsetDateTime,
    pub last_seen: OffsetDateTime,
    /// Version of the binary.
    pub version: String,
    /// Internal API address for forwarding (ADR-0153 §3), if known.
    pub address: Option<String>,
    /// Fingerprint of the settings the instance routes by (migration 0184), once known.
    pub settings_sha: Option<String>,
}

/// The candidate of a staged rollout (ADR-0027) shared by all instances.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RolloutCandidate {
    pub version: i64,
    pub started_at: OffsetDateTime,
    /// A canary node rejected it.
    pub halted: bool,
}

fn time(text: &str) -> StoreResult<OffsetDateTime> {
    clock::parse(text).map_err(|_| StoreError::Corrupt(format!("timestamp {text}")))
}

impl SqlStore {
    /// Records that the instance is alive (every renewal of the jobs lease, ADR-0153 §4).
    ///
    /// # Errors
    ///
    /// Returns the database error.
    pub async fn heartbeat_instance(&self, instance: &ControlInstance) -> StoreResult<()> {
        sqlx::query(
            "INSERT INTO control_instances (id, name, started_at, last_seen, version, address, \
             settings_sha) VALUES (?, ?, ?, ?, ?, ?, ?) ON CONFLICT (id) DO UPDATE SET \
             name = excluded.name, last_seen = excluded.last_seen, version = excluded.version, \
             address = excluded.address, settings_sha = excluded.settings_sha",
        )
        .bind(instance.id.to_string())
        .bind(&instance.name)
        .bind(clock::format(instance.started_at))
        .bind(clock::format(instance.last_seen))
        .bind(&instance.version)
        .bind(instance.address.as_deref())
        .bind(instance.settings_sha.as_deref())
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Instances seen at or after `since`, newest start first; older rows are removed.
    ///
    /// # Errors
    ///
    /// Returns the database error.
    pub async fn control_instances(
        &self,
        since: OffsetDateTime,
    ) -> StoreResult<Vec<ControlInstance>> {
        let since = clock::format(since);
        sqlx::query("DELETE FROM control_instances WHERE last_seen < ?")
            .bind(&since)
            .execute(&self.pool)
            .await?;
        #[allow(clippy::type_complexity)]
        let rows: Vec<(
            String,
            String,
            String,
            String,
            String,
            Option<String>,
            Option<String>,
        )> = sqlx::query_as(
            "SELECT id, name, started_at, last_seen, version, address, settings_sha \
             FROM control_instances ORDER BY started_at DESC, id",
        )
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter()
            .map(
                |(id, name, started, seen, version, address, settings_sha)| {
                    Ok(ControlInstance {
                        id: Uuid::parse_str(&id).map_err(|e| StoreError::Corrupt(e.to_string()))?,
                        name,
                        started_at: time(&started)?,
                        last_seen: time(&seen)?,
                        version,
                        address,
                        settings_sha,
                    })
                },
            )
            .collect()
    }

    /// Increments the change counter of `hub` inside a write transaction and returns it.
    ///
    /// # Errors
    ///
    /// Returns the database error.
    pub async fn bump_hub(tx: &mut Tx, hub: &str) -> StoreResult<i64> {
        Ok(sqlx::query_scalar(
            "INSERT INTO hub_versions (hub, version) VALUES (?, 1) ON CONFLICT (hub) DO UPDATE \
             SET version = hub_versions.version + 1 RETURNING version",
        )
        .bind(hub)
        .fetch_one(&mut **tx)
        .await?)
    }

    /// The change counter of `hub` (0 before the first change).
    ///
    /// # Errors
    ///
    /// Returns the database error.
    pub async fn hub_version(&self, hub: &str) -> StoreResult<i64> {
        let version: Option<i64> =
            sqlx::query_scalar("SELECT version FROM hub_versions WHERE hub = ?")
                .bind(hub)
                .fetch_optional(&self.pool)
                .await?;
        Ok(version.unwrap_or(0))
    }

    /// Marks `nodes` as connected to `instance` now (their streams are open there).
    ///
    /// # Errors
    ///
    /// Returns the database error.
    pub async fn touch_connected_nodes(
        &self,
        instance: Uuid,
        nodes: &[Uuid],
        now: OffsetDateTime,
    ) -> StoreResult<()> {
        if nodes.is_empty() {
            return Ok(());
        }
        // Only rows that are stale or name another instance are written: this runs every
        // reconcile tick (5 s), and on SQLite each write takes the single write lock.
        let fresh_after = clock::format(now - TOUCH_EVERY);
        let instance = instance.to_string();
        let known: Vec<(String, Option<String>, Option<String>)> =
            sqlx::query_as("SELECT id, connected_instance, last_seen_at FROM nodes")
                .fetch_all(&self.pool)
                .await?;
        let wanted: std::collections::HashSet<String> =
            nodes.iter().map(ToString::to_string).collect();
        let stale: Vec<String> = known
            .into_iter()
            .filter(|(id, _, _)| wanted.contains(id))
            .filter(|(_, connected, seen)| {
                connected.as_deref() != Some(instance.as_str())
                    || seen
                        .as_deref()
                        .is_none_or(|seen| seen < fresh_after.as_str())
            })
            .map(|(id, _, _)| id)
            .collect();
        if stale.is_empty() {
            return Ok(());
        }
        let now = clock::format(now);
        let mut tx = self.pool.begin_write().await?;
        for node in &stale {
            sqlx::query("UPDATE nodes SET last_seen_at = ?, connected_instance = ? WHERE id = ?")
                .bind(&now)
                .bind(&instance)
                .bind(node)
                .execute(&mut *tx)
                .await?;
        }
        tx.commit().await?;
        Ok(())
    }

    /// Nodes per instance among those seen at or after `since`.
    ///
    /// # Errors
    ///
    /// Returns the database error.
    pub async fn nodes_per_instance(
        &self,
        since: OffsetDateTime,
    ) -> StoreResult<Vec<(String, i64)>> {
        Ok(sqlx::query_as(
            "SELECT connected_instance, COUNT(*) FROM nodes WHERE connected_instance IS NOT NULL \
             AND last_seen_at >= ? GROUP BY connected_instance ORDER BY connected_instance",
        )
        .bind(clock::format(since))
        .fetch_all(&self.pool)
        .await?)
    }

    /// Raises the counter of `hub` to `version` (never lowers it), e.g. the stable version of a
    /// staged rollout.
    ///
    /// # Errors
    ///
    /// Returns the database error.
    pub async fn raise_hub(&self, hub: &str, version: i64) -> StoreResult<()> {
        sqlx::query(
            "INSERT INTO hub_versions (hub, version) VALUES (?, ?) ON CONFLICT (hub) DO UPDATE \
             SET version = CASE WHEN excluded.version > hub_versions.version \
             THEN excluded.version ELSE hub_versions.version END",
        )
        .bind(hub)
        .bind(version)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Version of the newest stored snapshot (0 before the first).
    ///
    /// # Errors
    ///
    /// Returns the database error.
    pub async fn latest_snapshot_version(&self) -> StoreResult<i64> {
        let version: Option<i64> = sqlx::query_scalar("SELECT MAX(version) FROM config_versions")
            .fetch_one(&self.pool)
            .await?;
        Ok(version.unwrap_or(0))
    }

    /// Sends `payload` to the other instances (`NOTIFY opngw_hub` on PostgreSQL; nothing on
    /// SQLite, where one instance runs).
    ///
    /// # Errors
    ///
    /// Returns the database error.
    pub async fn notify_hub(&self, payload: &str) -> StoreResult<()> {
        if self.engine() == super::db::Engine::Postgres {
            sqlx::query("SELECT 1 FROM (SELECT pg_notify('opngw_hub', ?)) AS sent")
                .bind(payload)
                .execute(&self.pool)
                .await?;
        }
        Ok(())
    }

    /// Stores (or with `None` clears) the rollout candidate and bumps the hub `rollout`.
    ///
    /// # Errors
    ///
    /// Returns the database error.
    pub async fn set_rollout_candidate(
        &self,
        candidate: Option<RolloutCandidate>,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        match candidate {
            Some(c) => {
                sqlx::query(
                    "INSERT INTO rollout_candidates (id, version, started_at, halted) \
                     VALUES (1, ?, ?, ?) ON CONFLICT (id) DO UPDATE SET \
                     version = excluded.version, started_at = excluded.started_at, \
                     halted = excluded.halted",
                )
                .bind(c.version)
                .bind(clock::format(c.started_at))
                .bind(c.halted)
                .execute(&mut *tx)
                .await?;
            }
            None => {
                sqlx::query("DELETE FROM rollout_candidates")
                    .execute(&mut *tx)
                    .await?;
            }
        }
        Self::bump_hub(&mut tx, "rollout").await?;
        tx.commit().await?;
        Ok(())
    }

    /// The stored rollout candidate.
    ///
    /// # Errors
    ///
    /// Returns the database error.
    pub async fn rollout_candidate(&self) -> StoreResult<Option<RolloutCandidate>> {
        let row: Option<(i64, String, Flag)> = sqlx::query_as(
            "SELECT version, started_at, halted FROM rollout_candidates WHERE id = 1",
        )
        .fetch_optional(&self.pool)
        .await?;
        row.map(|(version, started, halted)| {
            Ok(RolloutCandidate {
                version,
                started_at: time(&started)?,
                halted: halted.0,
            })
        })
        .transpose()
    }
}

/// The instances of the control plane as the store sees them (platform API, ADR-0153 §4).
#[derive(Debug, Clone, Default)]
pub struct ClusterView {
    /// Instances seen in the last minute, newest start first.
    pub instances: Vec<ControlInstance>,
    /// Id of the instance holding the `jobs` lease and the lease's generation.
    pub jobs: Option<(String, i64)>,
    /// Nodes with an open sync stream per instance id.
    pub nodes: Vec<(String, i64)>,
}

/// Read access to [`ClusterView`] through the store trait objects.
#[async_trait]
pub trait ClusterStore {
    /// Instances seen since `since`, the `jobs` lease holder and the nodes per instance.
    async fn cluster_view(&self, since: OffsetDateTime) -> StoreResult<ClusterView>;
}

#[async_trait]
impl ClusterStore for SqlStore {
    async fn cluster_view(&self, since: OffsetDateTime) -> StoreResult<ClusterView> {
        Ok(ClusterView {
            instances: self.control_instances(since).await?,
            jobs: self
                .lease_holder(crate::leader::JOBS)
                .await?
                .map(|(holder, _, generation)| (holder, generation)),
            nodes: self.nodes_per_instance(since).await?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn connected_nodes_are_touched_only_when_stale_or_moved() {
        let store = SqlStore::open_for_tests().await.unwrap();
        let node = Uuid::now_v7();
        let created = clock::format(clock::now());
        sqlx::query(
            "INSERT INTO nodes (id, name, role, token_hash, created_at, token_issued_at) \
             VALUES (?, 'r', 'runner', ?, ?, ?)",
        )
        .bind(node.to_string())
        .bind(vec![1u8; 32])
        .bind(&created)
        .bind(&created)
        .execute(&store.pool)
        .await
        .unwrap();
        let seen = |store: &SqlStore| {
            let pool = store.pool.clone();
            async move {
                sqlx::query_as::<_, (Option<String>, Option<String>)>(
                    "SELECT connected_instance, last_seen_at FROM nodes",
                )
                .fetch_one(&pool)
                .await
                .unwrap()
            }
        };
        let (a, b) = (Uuid::now_v7(), Uuid::now_v7());
        let t0 = clock::now();
        store.touch_connected_nodes(a, &[node], t0).await.unwrap();
        let first = seen(&store).await;
        assert_eq!(first, (Some(a.to_string()), Some(clock::format(t0))));
        // Fresh: no write.
        let t1 = t0 + time::Duration::seconds(5);
        store.touch_connected_nodes(a, &[node], t1).await.unwrap();
        assert_eq!(seen(&store).await, first);
        // Another instance, or stale: written.
        store.touch_connected_nodes(b, &[node], t1).await.unwrap();
        assert_eq!(seen(&store).await.0, Some(b.to_string()));
        let t2 = t1 + TOUCH_EVERY + time::Duration::seconds(1);
        store.touch_connected_nodes(b, &[node], t2).await.unwrap();
        assert_eq!(seen(&store).await.1, Some(clock::format(t2)));
    }

    #[tokio::test]
    async fn instances_hub_versions_and_the_rollout_candidate() {
        let store = SqlStore::open_for_tests().await.unwrap();
        let now = clock::now();
        let instance = ControlInstance {
            id: Uuid::now_v7(),
            name: "control-1".into(),
            started_at: now,
            last_seen: now,
            version: "0.1.0".into(),
            address: None,
            settings_sha: Some("a".into()),
        };
        store.heartbeat_instance(&instance).await.unwrap();
        let old = ControlInstance {
            id: Uuid::now_v7(),
            last_seen: now - time::Duration::minutes(5),
            ..instance.clone()
        };
        store.heartbeat_instance(&old).await.unwrap();
        let seen = store
            .control_instances(now - time::Duration::minutes(1))
            .await
            .unwrap();
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].id, instance.id);
        assert_eq!(seen[0].settings_sha.as_deref(), Some("a"));

        assert_eq!(store.hub_version("sync").await.unwrap(), 0);
        let mut tx = store.pool.begin_write().await.unwrap();
        assert_eq!(SqlStore::bump_hub(&mut tx, "sync").await.unwrap(), 1);
        assert_eq!(SqlStore::bump_hub(&mut tx, "sync").await.unwrap(), 2);
        tx.commit().await.unwrap();
        assert_eq!(store.hub_version("sync").await.unwrap(), 2);

        assert_eq!(store.rollout_candidate().await.unwrap(), None);
        let candidate = RolloutCandidate {
            version: 7,
            started_at: now,
            halted: true,
        };
        store.set_rollout_candidate(Some(candidate)).await.unwrap();
        let stored = store.rollout_candidate().await.unwrap().unwrap();
        assert_eq!((stored.version, stored.halted), (7, true));
        assert_eq!(clock::format(stored.started_at), clock::format(now));
        assert_eq!(store.hub_version("rollout").await.unwrap(), 1);
        store.set_rollout_candidate(None).await.unwrap();
        assert_eq!(store.rollout_candidate().await.unwrap(), None);

        store.raise_hub("stable", 5).await.unwrap();
        store.raise_hub("stable", 3).await.unwrap();
        assert_eq!(store.hub_version("stable").await.unwrap(), 5);
        assert_eq!(store.latest_snapshot_version().await.unwrap(), 0);
        store.notify_hub("sync:1:x").await.unwrap();
    }
}
