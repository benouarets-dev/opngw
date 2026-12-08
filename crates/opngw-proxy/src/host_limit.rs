//! The limit of requests in flight per isolate host (opngw ADR-0086 addendum 2026-12-08): the
//! pools of the isolates of one workerd process share it, and beyond it the gateway answers `503`
//! with `Retry-After` instead of the host running out of memory.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

/// How often a host's refusals are logged at most.
const LOG_EVERY: Duration = Duration::from_secs(10);

#[derive(Debug, Default)]
struct Host {
    in_flight: u32,
    /// Refused since the last log line.
    refused: u64,
    logged: Option<Instant>,
}

/// Requests in flight by isolate host, across configuration versions.
#[derive(Debug, Default)]
pub struct HostLimits {
    hosts: Mutex<HashMap<String, Host>>,
}

/// A request in flight to an isolate host; it counts until dropped.
#[derive(Debug)]
pub struct Slot {
    limits: Arc<HostLimits>,
    host: String,
}

impl Drop for Slot {
    fn drop(&mut self) {
        let mut hosts = self
            .limits
            .hosts
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(host) = hosts.get_mut(&self.host) {
            host.in_flight = host.in_flight.saturating_sub(1);
            if host.in_flight == 0 && host.refused == 0 {
                hosts.remove(&self.host);
            }
        }
    }
}

/// A refused request: how many the host refused since its last log line, when one is due.
#[derive(Debug, PartialEq, Eq)]
pub struct Refused {
    pub log: Option<u64>,
}

impl HostLimits {
    /// A slot at `host` while it has fewer than `max` requests in flight.
    ///
    /// # Errors
    ///
    /// [`Refused`] when the host is at its limit.
    pub fn enter(self: &Arc<Self>, host: &str, max: u32) -> Result<Slot, Refused> {
        let mut hosts = self.hosts.lock().unwrap_or_else(PoisonError::into_inner);
        let entry = hosts.entry(host.to_owned()).or_default();
        if entry.in_flight >= max {
            entry.refused += 1;
            let now = Instant::now();
            let due = entry
                .logged
                .is_none_or(|at| now.duration_since(at) >= LOG_EVERY);
            let log = due.then(|| {
                entry.logged = Some(now);
                std::mem::take(&mut entry.refused)
            });
            return Err(Refused { log });
        }
        entry.in_flight += 1;
        Ok(Slot {
            limits: Arc::clone(self),
            host: host.to_owned(),
        })
    }

    /// Requests in flight to `host` now.
    #[must_use]
    pub fn in_flight(&self, host: &str) -> u32 {
        self.hosts
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(host)
            .map_or(0, |h| h.in_flight)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_host_takes_requests_up_to_its_limit_across_its_pools() {
        let limits = Arc::new(HostLimits::default());
        let a: Vec<Slot> = (0..3).map(|_| limits.enter("r1/t1", 4).unwrap()).collect();
        let b = limits.enter("r1/t1", 4).unwrap();
        // The fifth is refused and logged; the next within ten seconds only counted.
        assert_eq!(
            limits.enter("r1/t1", 4).unwrap_err(),
            Refused { log: Some(1) }
        );
        assert_eq!(limits.enter("r1/t1", 4).unwrap_err(), Refused { log: None });
        // Another host is not affected.
        let other = limits.enter("r1/t1~512", 4).unwrap();
        assert_eq!(limits.in_flight("r1/t1"), 4);
        drop(b);
        let again = limits.enter("r1/t1", 4).unwrap();
        drop((a, again, other));
        assert_eq!(limits.in_flight("r1/t1"), 0);
        assert_eq!(limits.in_flight("r1/t1~512"), 0);
    }
}
