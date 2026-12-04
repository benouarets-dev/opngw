//! Requests per API version, caller and day on their way to the control plane (usage statistics
//! per version, PLAN §5.3): the request path counts without waiting, the sync client takes the
//! counts with each usage report. Callers are credential ids, never client addresses.
//!
//! Next to them, requests and bytes per tenant and day for billing (ADR-0110): [`TenantCounts`]
//! and [`MeteredBody`], which adds the response body bytes once the body ends or is dropped.

use std::collections::HashMap;
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll};

use bytes::Bytes;
use hyper::body::{Body as HttpBody, Frame, SizeHint};
use opngw_core::ratelimit::QuotaPeriod;
use opngw_proto::sync::{TenantUsage, VersionUsage};

/// Counted (tenant, API, version, caller, day) entries at most between two reports; requests
/// beyond it are dropped and counted.
pub const CAPACITY: usize = 10_000;

/// (tenant, API, version, caller, day).
type Key = (String, String, String, String, String);

#[derive(Debug, Default)]
struct Inner {
    counts: HashMap<Key, (u64, i64)>,
    dropped: u64,
}

/// Request counters per API version.
#[derive(Debug, Default)]
pub struct VersionCounts {
    inner: Mutex<Inner>,
}

impl VersionCounts {
    /// Counts one request to `version` of `api` by `caller` at `now` (Unix seconds).
    pub fn record(&self, tenant: &str, api: &str, version: &str, caller: &str, now: u64) {
        let day = QuotaPeriod::Day.current(now).0;
        let at = i64::try_from(now).unwrap_or(i64::MAX);
        let key = (
            tenant.to_owned(),
            api.to_owned(),
            version.to_owned(),
            caller.to_owned(),
            day,
        );
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let full = inner.counts.len() >= CAPACITY;
        match inner.counts.get_mut(&key) {
            Some((count, last)) => {
                *count += 1;
                *last = (*last).max(at);
            }
            None if full => inner.dropped += 1,
            None => {
                inner.counts.insert(key, (1, at));
            }
        }
    }

    /// Takes everything counted so far and the number of dropped requests.
    pub fn take(&self) -> (Vec<VersionUsage>, u64) {
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let dropped = std::mem::take(&mut inner.dropped);
        let usage = inner
            .counts
            .drain()
            .map(
                |((tenant, api, version, caller, day), (count, last_at))| VersionUsage {
                    tenant,
                    api,
                    version,
                    caller,
                    day,
                    count,
                    last_at,
                },
            )
            .collect();
        (usage, dropped)
    }

    /// Puts counts back that could not be reported (merged with those counted meanwhile).
    pub fn restore(&self, usage: Vec<VersionUsage>) {
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        for u in usage {
            let full = inner.counts.len() >= CAPACITY;
            let key = (u.tenant, u.api, u.version, u.caller, u.day);
            match inner.counts.get_mut(&key) {
                Some((count, last)) => {
                    *count += u.count;
                    *last = (*last).max(u.last_at);
                }
                None if full => inner.dropped += u.count,
                None => {
                    inner.counts.insert(key, (u.count, u.last_at));
                }
            }
        }
    }
}

/// (tenant, day) → (requests, bytes in, bytes out).
#[derive(Debug, Default)]
struct TenantInner {
    counts: HashMap<(String, String), (u64, u64, u64)>,
    dropped: u64,
}

/// Requests and bytes per tenant and UTC day (ADR-0110).
#[derive(Debug, Default)]
pub struct TenantCounts {
    inner: Mutex<TenantInner>,
}

impl TenantCounts {
    fn add(&self, tenant: &str, now: u64, requests: u64, bytes_in: u64, bytes_out: u64) {
        let day = QuotaPeriod::Day.current(now).0;
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let full = inner.counts.len() >= CAPACITY;
        match inner.counts.get_mut(&(tenant.to_owned(), day.clone())) {
            Some(entry) => {
                entry.0 = entry.0.saturating_add(requests);
                entry.1 = entry.1.saturating_add(bytes_in);
                entry.2 = entry.2.saturating_add(bytes_out);
            }
            None if full => inner.dropped = inner.dropped.saturating_add(requests.max(1)),
            None => {
                inner
                    .counts
                    .insert((tenant.to_owned(), day), (requests, bytes_in, bytes_out));
            }
        }
    }

    /// Counts one request to `tenant` with `bytes_in` request body bytes at `now` (Unix seconds).
    pub fn request(&self, tenant: &str, bytes_in: u64, now: u64) {
        self.add(tenant, now, 1, bytes_in, 0);
    }

    /// Adds response body bytes sent for `tenant` at `now`.
    pub fn sent(&self, tenant: &str, bytes_out: u64, now: u64) {
        if bytes_out > 0 {
            self.add(tenant, now, 0, 0, bytes_out);
        }
    }

    /// Takes everything counted so far and the number of requests not counted (buffer full).
    pub fn take(&self) -> (Vec<TenantUsage>, u64) {
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let dropped = std::mem::take(&mut inner.dropped);
        let usage = inner
            .counts
            .drain()
            .map(
                |((tenant, day), (requests, bytes_in, bytes_out))| TenantUsage {
                    tenant,
                    day,
                    requests,
                    bytes_in,
                    bytes_out,
                },
            )
            .collect();
        (usage, dropped)
    }

    /// Puts counts back that could not be reported.
    pub fn restore(&self, usage: Vec<TenantUsage>) {
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        for u in usage {
            let full = inner.counts.len() >= CAPACITY;
            match inner.counts.get_mut(&(u.tenant.clone(), u.day.clone())) {
                Some(entry) => {
                    entry.0 = entry.0.saturating_add(u.requests);
                    entry.1 = entry.1.saturating_add(u.bytes_in);
                    entry.2 = entry.2.saturating_add(u.bytes_out);
                }
                None if full => inner.dropped = inner.dropped.saturating_add(u.requests),
                None => {
                    inner
                        .counts
                        .insert((u.tenant, u.day), (u.requests, u.bytes_in, u.bytes_out));
                }
            }
        }
    }
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// A response body that adds the bytes it yielded to its tenant's count when it ends or is
/// dropped (a client that goes away early is counted up to that point).
pub struct MeteredBody<B> {
    inner: B,
    sent: u64,
    meter: Option<(Arc<TenantCounts>, String)>,
}

impl<B> std::fmt::Debug for MeteredBody<B> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MeteredBody")
            .field("sent", &self.sent)
            .finish_non_exhaustive()
    }
}

impl<B> MeteredBody<B> {
    /// Wraps `inner`; the bytes count for `tenant` in `meter`.
    pub const fn new(inner: B, meter: Arc<TenantCounts>, tenant: String) -> Self {
        Self {
            inner,
            sent: 0,
            meter: Some((meter, tenant)),
        }
    }

    fn settle(&mut self) {
        if let Some((meter, tenant)) = self.meter.take() {
            meter.sent(&tenant, self.sent, unix_now());
        }
    }
}

impl<B> Drop for MeteredBody<B> {
    fn drop(&mut self) {
        self.settle();
    }
}

impl<B> HttpBody for MeteredBody<B>
where
    B: HttpBody<Data = Bytes> + Unpin,
{
    type Data = Bytes;
    type Error = B::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        let this = &mut *self;
        let polled = Pin::new(&mut this.inner).poll_frame(cx);
        match &polled {
            Poll::Ready(Some(Ok(frame))) => {
                if let Some(data) = frame.data_ref() {
                    this.sent = this.sent.saturating_add(data.len() as u64);
                }
            }
            Poll::Ready(None) => this.settle(),
            _ => {}
        }
        polled
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tenant_counts_add_requests_and_bytes_per_day() {
        let counts = TenantCounts::default();
        counts.request("t1", 100, 1_795_564_799);
        counts.request("t1", 0, 1_795_564_799);
        counts.sent("t1", 2_000, 1_795_564_799);
        counts.request("t1", 5, 1_795_564_800);
        counts.request("t2", 7, 1_795_564_800);
        let (mut usage, dropped) = counts.take();
        usage.sort_by(|a, b| (&a.tenant, &a.day).cmp(&(&b.tenant, &b.day)));
        assert_eq!(dropped, 0);
        assert_eq!(usage.len(), 3);
        assert_eq!(
            (
                usage[0].day.as_str(),
                usage[0].requests,
                usage[0].bytes_in,
                usage[0].bytes_out
            ),
            ("2026-11-24", 2, 100, 2_000)
        );
        assert_eq!((usage[1].requests, usage[1].bytes_in), (1, 5));
        assert_eq!(usage[2].tenant, "t2");
        counts.request("t2", 1, 1_795_564_800);
        counts.restore(usage);
        let (again, _) = counts.take();
        let t2 = again.iter().find(|u| u.tenant == "t2").unwrap();
        assert_eq!(
            (t2.requests, t2.bytes_in),
            (2, 8),
            "restored and new counts add up"
        );
    }

    #[tokio::test]
    async fn metered_body_counts_sent_bytes_once() {
        use http_body_util::{BodyExt, Full};
        let counts = Arc::new(TenantCounts::default());
        let body = MeteredBody::new(
            Full::new(Bytes::from_static(b"hello world")),
            Arc::clone(&counts),
            "t".into(),
        );
        let collected = body.collect().await.unwrap().to_bytes();
        assert_eq!(collected.len(), 11);
        let (usage, _) = counts.take();
        assert_eq!(usage.len(), 1);
        assert_eq!((usage[0].requests, usage[0].bytes_out), (0, 11));

        // Dropped before the end: counted up to that point (here nothing was read).
        drop(MeteredBody::new(
            Full::new(Bytes::from_static(b"unread")),
            Arc::clone(&counts),
            "t".into(),
        ));
        assert_eq!(counts.take().0.len(), 0);
    }

    #[test]
    fn counts_per_caller_and_day_and_survive_a_failed_report() {
        let counts = VersionCounts::default();
        // 2026-11-24 23:59:59 and the next day.
        counts.record("t", "api", "1", "key:a", 1_795_564_799);
        counts.record("t", "api", "1", "key:a", 1_795_564_799);
        counts.record("t", "api", "1", "", 1_795_564_800);
        let (mut usage, dropped) = counts.take();
        usage.sort_by(|a, b| a.day.cmp(&b.day));
        assert_eq!(dropped, 0);
        assert_eq!(usage.len(), 2);
        assert_eq!(
            (
                usage[0].day.as_str(),
                usage[0].caller.as_str(),
                usage[0].count
            ),
            ("2026-11-24", "key:a", 2)
        );
        assert_eq!((usage[1].day.as_str(), usage[1].count), ("2026-11-25", 1));
        assert!(counts.take().0.is_empty(), "taken counts are gone");

        counts.record("t", "api", "1", "key:a", 1_795_564_799);
        counts.restore(usage);
        let (again, _) = counts.take();
        let a = again.iter().find(|u| u.caller == "key:a").unwrap();
        assert_eq!(a.count, 3, "restored and new counts add up");
    }

    #[test]
    fn bounded() {
        let counts = VersionCounts::default();
        for i in 0..CAPACITY + 3 {
            counts.record("t", "api", "1", &format!("key:{i}"), 0);
        }
        counts.record("t", "api", "1", "key:0", 0);
        let (usage, dropped) = counts.take();
        assert_eq!((usage.len(), dropped), (CAPACITY, 3));
    }
}
