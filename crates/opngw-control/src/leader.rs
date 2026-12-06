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
pub async fn supervise<F>(
    store: SqlStore,
    leader: Arc<Leader>,
    mut stop: watch::Receiver<bool>,
    start: F,
) where
    F: Fn(&watch::Receiver<bool>) -> Vec<JoinHandle<()>> + Send,
{
    let mut running: Option<(watch::Sender<bool>, Vec<JoinHandle<()>>)> = None;
    let mut renewed: Option<Instant> = None;
    let ttl = time::Duration::try_from(TTL).unwrap_or(time::Duration::seconds(15));
    loop {
        // A renewal that hangs counts as failed, so the grace period below also covers a database
        // that stopped answering.
        let attempt = tokio::time::timeout(
            RENEW,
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
        if let Err(error) = store.heartbeat_instance(&seen).await {
            tracing::debug!(%error, "instance heartbeat not stored");
        }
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
                }
            }
            Ok(None) => {
                if running.is_some() {
                    tracing::warn!("jobs lease taken over by another instance");
                    stop_jobs(&leader, &mut running).await;
                }
                renewed = None;
            }
            Err(error) => {
                tracing::warn!(%error, "jobs lease could not be renewed");
                if running.is_some() && renewed.is_none_or(|at| at.elapsed() >= GRACE) {
                    tracing::warn!("jobs stopped: lease not renewed within the grace period");
                    stop_jobs(&leader, &mut running).await;
                    renewed = None;
                }
            }
        }
        tokio::select! {
            () = tokio::time::sleep(RENEW) => {}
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
