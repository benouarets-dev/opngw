//! Records on their way to the control plane (security events, traffic records): a bounded buffer
//! the request path fills without waiting and the sync client empties in batches. When the buffer
//! is full, records are dropped and counted (the gateway's own log keeps every record).

use std::sync::{Mutex, PoisonError};

use opngw_proto::sync::{SecurityEvent, TrafficRecord};

/// Security events kept at most between two batches.
pub const CAPACITY: usize = 2_000;
/// Traffic records kept at most between two batches (two seconds of 5 000 requests per second).
pub const TRAFFIC_CAPACITY: usize = 10_000;

/// Buffer of records.
#[derive(Debug)]
pub struct Buffer<T> {
    inner: Mutex<(Vec<T>, u64)>,
    capacity: usize,
}

/// Security events waiting for the next batch.
pub type Events = Buffer<SecurityEvent>;
/// Traffic records waiting for the next batch.
pub type Traffic = Buffer<TrafficRecord>;

impl<T> Buffer<T> {
    /// An empty buffer for at most `capacity` records.
    #[must_use]
    pub const fn new(capacity: usize) -> Self {
        Self {
            inner: Mutex::new((Vec::new(), 0)),
            capacity,
        }
    }

    /// Adds a record; drops it when the buffer is full.
    pub fn push(&self, record: T) {
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        if inner.0.len() < self.capacity {
            inner.0.push(record);
        } else {
            inner.1 += 1;
        }
    }

    /// Takes everything collected so far and the number of dropped records.
    pub fn take(&self) -> (Vec<T>, u64) {
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        (std::mem::take(&mut inner.0), std::mem::take(&mut inner.1))
    }

    /// Puts a batch back that could not be sent (as far as it fits).
    pub fn restore(&self, records: Vec<T>, dropped: u64) {
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let room = self.capacity.saturating_sub(inner.0.len());
        let lost = records.len().saturating_sub(room) as u64;
        let mut records = records;
        records.truncate(room);
        records.append(&mut inner.0);
        inner.0 = records;
        inner.1 += dropped + lost;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounded_and_restorable() {
        let events = Events::new(CAPACITY);
        for i in 0..CAPACITY + 5 {
            events.push(SecurityEvent {
                rule: i.to_string(),
                ..SecurityEvent::default()
            });
        }
        let (batch, dropped) = events.take();
        assert_eq!((batch.len(), dropped), (CAPACITY, 5));
        events.push(SecurityEvent::default());
        events.restore(batch, dropped);
        let (again, dropped) = events.take();
        assert_eq!(again.len(), CAPACITY);
        assert_eq!(again[0].rule, "0", "older events first");
        assert_eq!(dropped, 5 + 1, "one did not fit back");
    }
}
