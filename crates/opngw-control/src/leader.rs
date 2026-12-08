//! The `jobs` lease (ADR-0151): of all control plane instances sharing one database, only the
//! lease holder runs the background jobs. The jobs themselves are unchanged; they get a stop
//! channel of their own that is closed when the instance loses the lease or shuts down.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::time::Duration;

use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio::time::Instant;
use uuid::Uuid;

use crate::clock;
use crate::store::SqlStore;

/// Name of the lease that gates the background jobs.
pub const JOBS: &str = "jobs";
/// Lease time.
pub const TTL: Duration = Duration::from_secs(15);
/// Renewal period.
pub const RENEW: Duration = Duration::from_secs(5);
/// Without a successful renewal for this long the instance stops its jobs, before another
/// instance can take the lease over (TTL).
pub const GRACE: Duration = Duration::from_secs(10);
/// After a failed renewal the next attempt comes this soon (not a whole [`RENEW`] later), so a
/// database that stalled for a moment costs the jobs as little of the grace period as possible
/// and stopped jobs resume as soon as it answers again.
pub const RETRY: Duration = Duration::from_secs(1);

/// The lease's timing; [`supervise`] uses the constants above.
#[derive(Debug, Clone, Copy)]
struct Timing {
    ttl: Duration,
    renew: Duration,
    grace: Duration,
    retry: Duration,
}

const TIMING: Timing = Timing {
    ttl: TTL,
    renew: RENEW,
    grace: GRACE,
    retry: RETRY,
};

/// This instance and whether it currently holds the `jobs` lease.
#[derive(Debug)]
pub struct Leader {
    /// Random id of this process (logged, not persisted).
    pub instance: Uuid,
    /// `[cluster] name` or the host name.
    pub name: String,
    /// Start of the process.
    pub started: time::OffsetDateTime,
    held: AtomicBool,
    generation: AtomicI64,
    /// Fingerprint of the settings this instance routes by, reported with every heartbeat.
    pub settings: std::sync::OnceLock<String>,
}

impl Leader {
    /// A new instance identity.
    #[must_use]
    pub fn new(name: String) -> Arc<Self> {
        Arc::new(Self {
            instance: Uuid::now_v7(),
            name,
            started: clock::now(),
            held: AtomicBool::new(false),
            generation: AtomicI64::new(0),
            settings: std::sync::OnceLock::new(),
        })
    }

    /// Whether this instance runs the background jobs.
    #[must_use]
    pub fn held(&self) -> bool {
        self.held.load(Ordering::Relaxed)
    }

    /// Generation of the lease while held (0 otherwise).
    #[must_use]
    pub fn generation(&self) -> i64 {
        if self.held() {
            self.generation.load(Ordering::Relaxed)
        } else {
            0
        }
    }
}

/// Default instance name: `OPNGW_INSTANCE_NAME`, else the host name, else `control`.
#[must_use]
pub fn default_name() -> String {
    std::env::var("OPNGW_INSTANCE_NAME")
        .ok()
        .or_else(|| std::env::var("HOSTNAME").ok())
        .or_else(|| {
            std::fs::read_to_string("/etc/hostname")
                .ok()
                .map(|h| h.trim().to_owned())
        })
        .filter(|n| !n.is_empty())
        .unwrap_or_else(|| "control".to_owned())
}

/// Runs `start` while this instance holds the `jobs` lease and stops the jobs it returned when
/// the lease is lost; returns after `stop` fired, the jobs ended and the lease was released.
///
/// Jobs stopped because the lease could not be renewed (a stalling database) or was taken over
/// start again as soon as this instance holds the lease again: the instance keeps trying (every
/// [`RETRY`] after a failure), logs `jobs_lease_lost` and `jobs_lease_regained` events and
/// records the pause in the audit log (`control.jobs.resume`). Work the jobs missed meanwhile is
/// caught up by the jobs themselves (cron fires within their catch-up window, queued work).
pub async fn supervise<F>(
    store: SqlStore,
    leader: Arc<Leader>,
    stop: watch::Receiver<bool>,
    start: F,
) where
    F: Fn(&watch::Receiver<bool>) -> Vec<JoinHandle<()>> + Send,
{
    supervise_with(store, leader, stop, start, TIMING).await;
}

#[allow(clippy::too_many_lines)] // one loop: renew, start, stop, resume
async fn supervise_with<F>(
    store: SqlStore,
    leader: Arc<Leader>,
    mut stop: watch::Receiver<bool>,
    start: F,
    timing: Timing,
) where
    F: Fn(&watch::Receiver<bool>) -> Vec<JoinHandle<()>> + Send,
{
    let mut running: Option<(watch::Sender<bool>, Vec<JoinHandle<()>>)> = None;
    let mut renewed: Option<Instant> = None;
    // When and why the jobs were stopped while the instance kept running.
    let mut lost: Option<(time::OffsetDateTime, Instant, &'static str)> = None;
    let ttl = time::Duration::try_from(timing.ttl).unwrap_or(time::Duration::seconds(15));
    loop {
        // A renewal that hangs counts as failed, so the grace period below also covers a database
        // that stopped answering.
        let attempt = tokio::time::timeout(
            timing.renew,
            store.acquire_lease(JOBS, leader.instance, &leader.name, clock::now(), ttl),
        )
        .await
        .unwrap_or_else(|_| {
            Err(crate::store::StoreError::Corrupt(
                "lease renewal timed out".to_owned(),
            ))
        });
        // Every instance reports itself on each renewal (ADR-0153 §4), holder or not.
        let seen = crate::store::ControlInstance {
            id: leader.instance,
            name: leader.name.clone(),
            started_at: leader.started,
            last_seen: clock::now(),
            version: env!("CARGO_PKG_VERSION").to_owned(),
            address: None,
            settings_sha: leader.settings.get().cloned(),
        };
        // Bounded like the renewal: a stalled database must not hold up the loop (on TST the
        // heartbeat waited 26 s for a write lock, and the jobs were stopped only after it).
        match tokio::time::timeout(timing.renew, store.heartbeat_instance(&seen)).await {
            Ok(Ok(())) => {}
            Ok(Err(error)) => tracing::debug!(%error, "instance heartbeat not stored"),
            Err(_) => tracing::debug!("instance heartbeat timed out"),
        }
        let failed = attempt.is_err();
        match attempt {
            Ok(Some(generation)) => {
                renewed = Some(Instant::now());
                leader.generation.store(generation, Ordering::Relaxed);
                if running.is_none() {
                    tracing::info!(
                        instance = %leader.instance,
                        name = %leader.name,
                        generation,
                        "jobs lease taken: this instance runs the background jobs"
                    );
                    leader.held.store(true, Ordering::Relaxed);
                    let (tx, rx) = watch::channel(false);
                    running = Some((tx, start(&rx)));
                    if let Some((at, since, reason)) = lost.take() {
                        resumed(&store, &leader, generation, (at, since, reason)).await;
                    }
                }
            }
            Ok(None) => {
                if running.is_some() {
                    tracing::warn!(
                        event = "jobs_lease_lost",
                        reason = "taken_over",
                        "jobs lease taken over by another instance"
                    );
                    stop_jobs(&leader, &mut running).await;
                    lost = Some((clock::now(), Instant::now(), "taken_over"));
                }
                renewed = None;
            }
            Err(error) => {
                tracing::warn!(%error, "jobs lease could not be renewed");
                if running.is_some() && renewed.is_none_or(|at| at.elapsed() >= timing.grace) {
                    tracing::warn!(
                        event = "jobs_lease_lost",
                        reason = "not_renewed",
                        "jobs stopped: lease not renewed within the grace period; they resume once \
                         the lease is renewed"
                    );
                    stop_jobs(&leader, &mut running).await;
                    lost = Some((clock::now(), Instant::now(), "not_renewed"));
                    renewed = None;
                }
            }
        }
        let pause = if failed { timing.retry } else { timing.renew };
        tokio::select! {
            () = tokio::time::sleep(pause) => {}
            _ = stop.changed() => break,
        }
        if *stop.borrow() {
            break;
        }
    }
    stop_jobs(&leader, &mut running).await;
    if let Err(error) = store.release_lease(JOBS, leader.instance).await {
        tracing::warn!(%error, "jobs lease not released; it expires on its own");
    }
}

/// Logs and audits that the jobs run again after `lost` (when, since, why they stopped).
async fn resumed(
    store: &SqlStore,
    leader: &Leader,
    generation: i64,
    (at, since, reason): (time::OffsetDateTime, Instant, &'static str),
) {
    let paused_ms = u64::try_from(since.elapsed().as_millis()).unwrap_or(u64::MAX);
    tracing::warn!(
        event = "jobs_lease_regained",
        reason,
        paused_ms,
        generation,
        "jobs lease regained: the background jobs run again"
    );
    let entry = crate::audit::AuditEntry::new(
        None,
        "control.jobs.resume",
        format!("control_instance:{}", leader.instance),
    )
    .after(serde_json::json!({
        "name": leader.name,
        "reason": reason,
        "stopped_at": clock::format(at),
        "paused_ms": paused_ms,
        "generation": generation,
    }));
    if let Err(error) = crate::store::Store::record_audit(store, entry).await {
        tracing::warn!(%error, "jobs resume not audited");
    }
}

async fn stop_jobs(
    leader: &Leader,
    running: &mut Option<(watch::Sender<bool>, Vec<JoinHandle<()>>)>,
) {
    leader.held.store(false, Ordering::Relaxed);
    if let Some((tx, jobs)) = running.take() {
        let _ = tx.send(true);
        for job in jobs {
            let _ = job.await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sqlx::{Connection, Executor};

    async fn wait_until(what: &str, done: impl Fn() -> bool) {
        let started = Instant::now();
        while !done() {
            assert!(started.elapsed() < Duration::from_secs(20), "{what}");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    /// TST, 2026-12-07: the control database was write-locked for 30 s; the lease could not be
    /// renewed and the jobs stopped. They start again once the database answers, and the pause
    /// is audited.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn jobs_resume_after_a_stalled_database_and_the_pause_is_audited() {
        let dir = std::env::temp_dir().join(format!("opngw-lease-{}", Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();
        let url = format!("sqlite://{}", dir.join("control.db").display());
        let store = SqlStore::open(&url).await.unwrap();
        let leader = Leader::new("test".into());
        let (stop, stopped) = watch::channel(false);
        let starts = Arc::new(AtomicI64::new(0));
        let counted = Arc::clone(&starts);
        let timing = Timing {
            ttl: Duration::from_secs(30),
            renew: Duration::from_millis(200),
            grace: Duration::from_millis(400),
            retry: Duration::from_millis(100),
        };
        let supervisor = tokio::spawn(supervise_with(
            store.clone(),
            Arc::clone(&leader),
            stopped,
            move |stop| {
                counted.fetch_add(1, Ordering::Relaxed);
                let mut stop = stop.clone();
                vec![tokio::spawn(async move {
                    let _ = stop.wait_for(|s| *s).await;
                })]
            },
            timing,
        ));
        wait_until("lease taken", || leader.held()).await;
        // Another connection holds the write lock: renewals time out and the jobs stop.
        let mut blocker = sqlx::SqliteConnection::connect(&url).await.unwrap();
        blocker.execute("BEGIN IMMEDIATE").await.unwrap();
        wait_until("jobs stopped", || !leader.held()).await;
        blocker.execute("ROLLBACK").await.unwrap();
        wait_until("jobs resumed", || {
            leader.held() && starts.load(Ordering::Relaxed) >= 2
        })
        .await;
        // Stop first, then look: the supervisor writes the audit entry after it marks the lease
        // held, and on a loaded machine a renewal may also miss its 200 ms besides the stall. So
        // the test checks what holds however often that happened: every start after the first
        // one is a resume, and every resume is audited, with the reason and the pause.
        stop.send(true).unwrap();
        supervisor.await.unwrap();
        let starts = starts.load(Ordering::Relaxed);
        let audited: Vec<(String, String)> = sqlx::query_as(
            "SELECT subject, after FROM audit_log WHERE action = 'control.jobs.resume'",
        )
        .fetch_all(&mut blocker)
        .await
        .unwrap();
        assert!(starts >= 2, "started again");
        assert_eq!(
            i64::try_from(audited.len()).unwrap(),
            starts - 1,
            "one audit entry per resume: {audited:?}"
        );
        for (subject, after) in &audited {
            assert_eq!(subject, &format!("control_instance:{}", leader.instance));
            let after: serde_json::Value = serde_json::from_str(after).unwrap();
            assert_eq!(after["reason"], "not_renewed");
            assert!(after["paused_ms"].as_u64().is_some(), "{after}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
