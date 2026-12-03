//! Scale to zero on the gateway (ADR-0085): pools marked `wake` belong to components that sleep.
//! The gateway records their activity for the control plane and holds requests while such a pool
//! has no targets, asking the control plane to start it and waiting for a snapshot that has them.

use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use tokio::sync::{mpsc, watch};

use crate::pool::Pool;

/// Longest a request waits for a cold start.
pub const HOLD: Duration = Duration::from_secs(30);
/// Requests waiting for one pool at most.
pub const MAX_HELD_PER_POOL: usize = 64;
/// Requests waiting on this gateway at most.
pub const MAX_HELD: usize = 1024;
/// A wake request is repeated this often while nothing changed.
pub const RESEND: Duration = Duration::from_secs(5);
/// `Retry-After` of a request that was not served.
pub const RETRY_AFTER_SECONDS: u32 = 5;
/// Wake requests waiting for the sync client at most.
const QUEUE: usize = 256;

/// Why a held request is answered with `503`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HoldError {
    /// The pool got no target within [`HOLD`].
    Timeout,
    /// Too many requests wait already.
    Full,
}

impl HoldError {
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::Timeout => "cold_start_timeout",
            Self::Full => "cold_start_full",
        }
    }
}

#[derive(Debug, Default, Clone, Copy)]
struct Activity {
    /// Unix milliseconds of the newest request (start or end).
    last_ms: i64,
    in_flight: u32,
    /// Changed since the last report.
    fresh: bool,
}

/// Activity of one pool as reported to the control plane.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PoolActivity {
    pub pool: String,
    pub last_request_ms: i64,
    pub in_flight: u32,
}

/// Wake pools of this gateway: activity, held requests and wake requests.
#[derive(Debug)]
pub struct Wakes {
    activity: Mutex<HashMap<String, Activity>>,
    held: Mutex<HashMap<String, usize>>,
    held_total: AtomicUsize,
    /// When a wake was last asked for, per pool.
    asked: Mutex<HashMap<String, Instant>>,
    requests: mpsc::Sender<String>,
    receiver: Mutex<Option<mpsc::Receiver<String>>>,
    /// Bumped with every applied snapshot.
    applied: watch::Sender<u64>,
}

impl Default for Wakes {
    fn default() -> Self {
        let (requests, receiver) = mpsc::channel(QUEUE);
        Self {
            activity: Mutex::default(),
            held: Mutex::default(),
            held_total: AtomicUsize::new(0),
            asked: Mutex::default(),
            requests,
            receiver: Mutex::new(Some(receiver)),
            applied: watch::channel(0).0,
        }
    }
}

fn unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

/// Counts a request (or an open WebSocket) of a wake pool until dropped.
#[derive(Debug)]
pub struct InFlight {
    wakes: Arc<Wakes>,
    pool: String,
}

impl Drop for InFlight {
    fn drop(&mut self) {
        let mut activity = self
            .wakes
            .activity
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let entry = activity.entry(self.pool.clone()).or_default();
        entry.in_flight = entry.in_flight.saturating_sub(1);
        entry.last_ms = unix_ms();
        entry.fresh = true;
    }
}

/// A place in the queue of held requests.
struct Held<'a> {
    wakes: &'a Wakes,
    pool: &'a str,
}

impl Drop for Held<'_> {
    fn drop(&mut self) {
        self.wakes.held_total.fetch_sub(1, Ordering::Relaxed);
        let mut held = self
            .wakes
            .held
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(count) = held.get_mut(self.pool) {
            *count -= 1;
            if *count == 0 {
                held.remove(self.pool);
            }
        }
    }
}

impl Wakes {
    /// Records a request of a wake pool; the activity lasts until the guard is dropped.
    #[must_use]
    pub fn enter(self: &Arc<Self>, pool: &str) -> InFlight {
        let mut activity = self.activity.lock().unwrap_or_else(PoisonError::into_inner);
        let entry = activity.entry(pool.to_owned()).or_default();
        entry.in_flight += 1;
        entry.last_ms = unix_ms();
        entry.fresh = true;
        InFlight {
            wakes: Arc::clone(self),
            pool: pool.to_owned(),
        }
    }

    /// Activity since the last call: pools with a request since then or one in flight now.
    /// Pools without either are forgotten.
    pub fn take_activity(&self) -> Vec<PoolActivity> {
        let mut activity = self.activity.lock().unwrap_or_else(PoisonError::into_inner);
        let now = unix_ms();
        let report = activity
            .iter_mut()
            .filter(|(_, a)| a.fresh || a.in_flight > 0)
            .map(|(pool, a)| {
                a.fresh = false;
                PoolActivity {
                    pool: pool.clone(),
                    last_request_ms: if a.in_flight > 0 { now } else { a.last_ms },
                    in_flight: a.in_flight,
                }
            })
            .collect();
        activity.retain(|_, a| a.in_flight > 0);
        report
    }

    /// Puts activity back that could not be delivered.
    pub fn restore(&self, report: &[PoolActivity]) {
        let mut activity = self.activity.lock().unwrap_or_else(PoisonError::into_inner);
        for a in report {
            let entry = activity.entry(a.pool.clone()).or_default();
            entry.last_ms = entry.last_ms.max(a.last_request_ms);
            entry.fresh = true;
        }
    }

    /// The receiver of wake requests (pool names); the sync client takes it once.
    pub fn take_requests(&self) -> Option<mpsc::Receiver<String>> {
        self.receiver
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
    }

    /// A new snapshot is in effect.
    pub fn applied(&self) {
        self.applied.send_modify(|n| *n = n.wrapping_add(1));
    }

    /// Asks the control plane to start the pool, at most every [`RESEND`].
    fn ask(&self, pool: &str) {
        let mut asked = self.asked.lock().unwrap_or_else(PoisonError::into_inner);
        let now = Instant::now();
        if asked
            .get(pool)
            .is_some_and(|at| now.duration_since(*at) < RESEND)
        {
            return;
        }
        if self.requests.try_send(pool.to_owned()).is_ok() {
            asked.insert(pool.to_owned(), now);
        }
        asked.retain(|_, at| now.duration_since(*at) < RESEND);
    }

    fn queue<'a>(&'a self, pool: &'a str) -> Result<Held<'a>, HoldError> {
        if self.held_total.fetch_add(1, Ordering::Relaxed) >= MAX_HELD {
            self.held_total.fetch_sub(1, Ordering::Relaxed);
            return Err(HoldError::Full);
        }
        let mut held = self.held.lock().unwrap_or_else(PoisonError::into_inner);
        let count = held.entry(pool.to_owned()).or_default();
        if *count >= MAX_HELD_PER_POOL {
            drop(held);
            self.held_total.fetch_sub(1, Ordering::Relaxed);
            return Err(HoldError::Full);
        }
        *count += 1;
        Ok(Held { wakes: self, pool })
    }

    /// Waits until `current` finds the pool with targets, asking the control plane to start it;
    /// gives up after `limit`.
    ///
    /// # Errors
    ///
    /// [`HoldError::Full`] when too many requests wait, [`HoldError::Timeout`] after `limit`.
    pub async fn hold(
        &self,
        pool: &str,
        limit: Duration,
        current: impl Fn() -> Option<Arc<Pool>>,
    ) -> Result<Arc<Pool>, HoldError> {
        let _place = self.queue(pool)?;
        let deadline = Instant::now() + limit;
        let mut applied = self.applied.subscribe();
        loop {
            if let Some(found) = current().filter(|p| !p.targets().is_empty()) {
                return Ok(found);
            }
            self.ask(pool);
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(HoldError::Timeout);
            }
            tokio::select! {
                _ = applied.changed() => {}
                () = tokio::time::sleep(left.min(RESEND)) => {}
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn held_requests_go_out_once_the_pool_has_targets() {
        let wakes = Arc::new(Wakes::default());
        let mut requests = wakes.take_requests().expect("receiver");
        let pool: Arc<Mutex<Arc<Pool>>> = Arc::new(Mutex::new(Arc::new(Pool::new("p", &[]))));
        let current = {
            let pool = Arc::clone(&pool);
            move || Some(Arc::clone(&pool.lock().expect("lock")))
        };
        let waiter = {
            let wakes = Arc::clone(&wakes);
            tokio::spawn(async move { wakes.hold("p", HOLD, current).await })
        };
        assert_eq!(requests.recv().await.as_deref(), Some("p"));
        *pool.lock().expect("lock") = Arc::new(Pool::new("p", &["10.0.0.1:8080".into()]));
        wakes.applied();
        let found = waiter.await.expect("join").expect("served");
        assert_eq!(found.targets().len(), 1);
        assert_eq!(wakes.held_total.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn held_requests_time_out() {
        let wakes = Wakes::default();
        let result = wakes
            .hold("p", Duration::from_millis(50), || {
                Some(Arc::new(Pool::new("p", &[])))
            })
            .await;
        assert_eq!(result.err(), Some(HoldError::Timeout));
    }

    #[tokio::test]
    async fn the_queue_is_bounded() {
        let wakes = Wakes::default();
        let places: Vec<_> = (0..MAX_HELD_PER_POOL)
            .map(|_| wakes.queue("p").expect("place"))
            .collect();
        assert_eq!(wakes.queue("p").err(), Some(HoldError::Full));
        assert!(wakes.queue("q").is_ok());
        drop(places);
        assert!(wakes.queue("p").is_ok());
    }

    #[test]
    fn activity_is_reported_once_and_open_requests_every_time() {
        let wakes = Arc::new(Wakes::default());
        drop(wakes.enter("a"));
        let open = wakes.enter("b");
        let mut first = wakes.take_activity();
        first.sort_by(|x, y| x.pool.cmp(&y.pool));
        assert_eq!(first.len(), 2);
        assert_eq!((first[0].pool.as_str(), first[0].in_flight), ("a", 0));
        assert_eq!((first[1].pool.as_str(), first[1].in_flight), ("b", 1));
        let second = wakes.take_activity();
        assert_eq!(second.len(), 1);
        assert_eq!(second[0].pool, "b");
        drop(open);
        assert_eq!(wakes.take_activity().len(), 1);
        assert_eq!(wakes.take_activity(), Vec::<PoolActivity>::new());
    }
}
