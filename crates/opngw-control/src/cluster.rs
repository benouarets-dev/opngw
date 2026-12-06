//! Several control plane instances on one database (ADR-0153): every instance follows the
//! snapshots and the staged rollout that another instance stored, woken by `NOTIFY opngw_hub` on
//! PostgreSQL and at the latest by a reconciliation every few seconds.

use std::sync::Arc;
use std::time::Duration;

use tokio::sync::{mpsc, watch};

use crate::leader::Leader;
use crate::store::{ConfigStore, RolloutCandidate, SqlStore};
use crate::sync::SyncHub;

/// Reconciliation period without notifications.
pub const RECONCILE: Duration = Duration::from_secs(5);
/// Channel of the change notifications.
pub const CHANNEL: &str = "opngw_hub";

/// The local hubs whose changes the other instances hear about (ADR-0153 §1).
#[derive(Debug, Clone)]
pub struct Hubs {
    pub sync: Arc<SyncHub>,
    pub runner: Arc<crate::runner::RunnerHub>,
    pub storage: Arc<crate::storage::StorageHub>,
    pub database: Arc<crate::databases::DatabaseHub>,
}

/// Follows the other instances until `stop` changes.
pub async fn run(
    sql: SqlStore,
    config: Arc<dyn ConfigStore>,
    hubs: Hubs,
    leader: Arc<Leader>,
    database_url: Option<String>,
    mut stop: watch::Receiver<bool>,
) {
    let hub = Arc::clone(&hubs.sync);
    let (heard_tx, mut heard) = mpsc::channel::<String>(64);
    let listener = database_url.map(|url| tokio::spawn(listen(url, heard_tx, stop.clone())));
    let me = leader.instance.to_string();
    let mut runner = hubs.runner.watch_changes();
    let mut storage = hubs.storage.watch_changes();
    let mut database = hubs.database.watch_changes();
    let mut known = hub.version();
    let mut tick = tokio::time::interval(RECONCILE);
    loop {
        tokio::select! {
            _ = tick.tick() => {}
            payload = heard.recv() => {
                let Some(payload) = payload else { continue };
                let mut parts = payload.splitn(3, ':');
                let (name, from) = (parts.next().unwrap_or_default(), parts.nth(1));
                if from == Some(me.as_str()) {
                    continue;
                }
                // Poke the local hub; mark the change as seen so it is not announced back.
                match name {
                    "runner" => {
                        hubs.runner.notify();
                        runner.borrow_and_update();
                        continue;
                    }
                    "storage" => {
                        hubs.storage.notify();
                        storage.borrow_and_update();
                        continue;
                    }
                    "database" => {
                        hubs.database.notify();
                        database.borrow_and_update();
                        continue;
                    }
                    _ => {}
                }
            }
            changed = runner.changed() => {
                if changed.is_ok() {
                    let value = *runner.borrow_and_update();
                    announce(&sql, "runner", value, &me).await;
                }
                continue;
            }
            changed = storage.changed() => {
                if changed.is_ok() {
                    let value = *storage.borrow_and_update();
                    announce(&sql, "storage", value, &me).await;
                }
                continue;
            }
            changed = database.changed() => {
                if changed.is_ok() {
                    let value = *database.borrow_and_update();
                    announce(&sql, "database", value, &me).await;
                }
                continue;
            }
            _ = stop.changed() => break,
        }
        let connected = hub.connected_nodes();
        if let Err(error) = sql
            .touch_connected_nodes(leader.instance, &connected, crate::clock::now())
            .await
        {
            tracing::debug!(%error, "connected nodes not recorded");
        }
        // A version published by this instance: tell the others, and store the candidate of a
        // staged rollout for them.
        let mine = hub.version();
        if mine > known {
            if hub.staged() {
                let candidate = RolloutCandidate {
                    version: i64::try_from(mine).unwrap_or(i64::MAX),
                    started_at: crate::clock::now(),
                    halted: false,
                };
                if let Err(error) = sql.set_rollout_candidate(Some(candidate)).await {
                    tracing::warn!(%error, "rollout candidate not stored");
                }
            }
            announce(&sql, "sync", mine, &me).await;
            known = mine;
        }
        if let Err(error) = reconcile(&sql, config.as_ref(), &hub, &leader, &mut known, &me).await {
            tracing::warn!(%error, "reconciliation with the other instances failed");
        }
    }
    if let Some(listener) = listener {
        listener.abort();
    }
}

/// `NOTIFY opngw_hub, '<hub>:<value>:<instance>'`.
async fn announce(sql: &SqlStore, hub: &str, value: u64, me: &str) {
    if let Err(error) = sql.notify_hub(&format!("{hub}:{value}:{me}")).await {
        tracing::debug!(%error, hub, "change notification not sent");
    }
}

/// One pass: newer stored snapshots into the hub, the rollout state between store and hub.
async fn reconcile(
    sql: &SqlStore,
    config: &dyn ConfigStore,
    hub: &SyncHub,
    leader: &Leader,
    known: &mut u64,
    me: &str,
) -> crate::store::StoreResult<()> {
    let stored = u64::try_from(sql.latest_snapshot_version().await?).unwrap_or_default();
    if stored > hub.version()
        && let Some(snapshot) = config.latest_snapshot().await?
    {
        let version = snapshot.version;
        hub.publish(snapshot);
        // Published from the store, not by this instance: nothing to tell the others.
        *known = (*known).max(version);
        tracing::debug!(version, "snapshot of another instance published");
    }
    if !hub.staged() {
        return Ok(());
    }
    let status = hub.status();
    // Promotions: by the lease holder's evaluation or by hand on any instance; the newest stable
    // version wins and every instance follows it.
    let local = i64::try_from(status.stable_version).unwrap_or(i64::MAX);
    let stored = sql.hub_version("stable").await?;
    if local > stored {
        sql.raise_hub("stable", local).await?;
        if status.candidate_version.is_none() {
            sql.set_rollout_candidate(None).await?;
        }
        announce(sql, "rollout", status.stable_version, me).await;
    } else {
        hub.follow_promotion(u64::try_from(stored).unwrap_or_default());
    }
    // Halts: decided by the lease holder only (it evaluates the canaries).
    if leader.held() {
        if status.halted
            && let Some(version) = status.candidate_version
            && let Some(mut candidate) = sql.rollout_candidate().await?
            && candidate.version == i64::try_from(version).unwrap_or(i64::MAX)
            && !candidate.halted
        {
            candidate.halted = true;
            sql.set_rollout_candidate(Some(candidate)).await?;
            announce(sql, "rollout", version, me).await;
        }
    } else if let Some(candidate) = sql.rollout_candidate().await?
        && candidate.halted
    {
        hub.follow_halt(u64::try_from(candidate.version).unwrap_or_default());
    }
    Ok(())
}

/// `LISTEN opngw_hub` on PostgreSQL; every notification goes to the loop of [`run`]. Reconnects
/// after a lost connection (missed notifications are covered by the periodic reconciliation).
async fn listen(url: String, heard: mpsc::Sender<String>, mut stop: watch::Receiver<bool>) {
    loop {
        match sqlx::postgres::PgListener::connect(&url).await {
            Ok(mut listener) => {
                if let Err(error) = listener.listen(CHANNEL).await {
                    tracing::warn!(%error, "LISTEN opngw_hub failed");
                } else {
                    loop {
                        tokio::select! {
                            received = listener.recv() => match received {
                                Ok(notification) => {
                                    let _ = heard.try_send(notification.payload().to_owned());
                                }
                                Err(error) => {
                                    tracing::warn!(%error, "change notifications interrupted");
                                    break;
                                }
                            },
                            _ = stop.changed() => return,
                        }
                    }
                }
            }
            Err(error) => tracing::warn!(%error, "change notifications: cannot connect"),
        }
        tokio::select! {
            () = tokio::time::sleep(RECONCILE) => {}
            _ = stop.changed() => return,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sync::{RolloutPolicy, Signer};

    async fn publish(config: &dyn ConfigStore, signer: &Arc<Signer>) -> u64 {
        let key = Arc::clone(signer);
        let login = crate::gateway::LoginUpstream::default();
        let build = move |version: u64, input: &crate::gateway::SnapshotInput| {
            key.sign(&crate::gateway::merge(version, input, &login)?)
        };
        config.publish(&build, None).await.unwrap().version
    }

    /// Two instances on one store: B follows the snapshot A stored, A's promotion and A's halt.
    #[tokio::test]
    async fn instances_follow_snapshots_and_the_rollout_of_each_other() {
        let sql = SqlStore::open_for_tests().await.unwrap();
        let config: Arc<dyn ConfigStore> = Arc::new(sql.clone());
        let signer = Arc::new(Signer::ephemeral());
        let policy = || {
            Some(RolloutPolicy {
                canary_regions: vec!["eu".into()],
                bake_seconds: 0,
            })
        };
        let (a, b) = (
            SyncHub::new(None).with_rollout(policy()),
            SyncHub::new(None).with_rollout(policy()),
        );
        let (la, lb) = (Leader::new("a".into()), Leader::new("b".into()));
        let (mut ka, mut kb) = (0, 0);

        // A publishes version 1 (a candidate on the canaries) and stores it.
        let v1 = publish(config.as_ref(), &signer).await;
        a.publish(config.latest_snapshot().await.unwrap().unwrap());
        reconcile(&sql, config.as_ref(), &a, &la, &mut ka, "a")
            .await
            .unwrap();
        reconcile(&sql, config.as_ref(), &b, &lb, &mut kb, "b")
            .await
            .unwrap();
        assert_eq!((b.version(), b.stable_version()), (v1, 0));

        // A promotes; B follows.
        assert_eq!(a.promote(), Some(v1));
        reconcile(&sql, config.as_ref(), &a, &la, &mut ka, "a")
            .await
            .unwrap();
        assert_eq!(
            sql.hub_version("stable").await.unwrap(),
            i64::try_from(v1).unwrap()
        );
        reconcile(&sql, config.as_ref(), &b, &lb, &mut kb, "b")
            .await
            .unwrap();
        assert_eq!(b.stable_version(), v1);
        assert_eq!(b.status().candidate_version, None);

        // A halted candidate stored by the lease holder halts B's candidate as well.
        let v2 = publish(config.as_ref(), &signer).await;
        reconcile(&sql, config.as_ref(), &b, &lb, &mut kb, "b")
            .await
            .unwrap();
        assert_eq!(b.status().candidate_version, Some(v2));
        sql.set_rollout_candidate(Some(RolloutCandidate {
            version: i64::try_from(v2).unwrap(),
            started_at: crate::clock::now(),
            halted: true,
        }))
        .await
        .unwrap();
        reconcile(&sql, config.as_ref(), &b, &lb, &mut kb, "b")
            .await
            .unwrap();
        assert!(b.status().halted);
    }
}
