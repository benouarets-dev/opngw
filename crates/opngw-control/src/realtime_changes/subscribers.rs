//! The subscribers of realtime changes in this process (ADR-0170 §2, §3): their claims snapshot
//! with its generation, their bindings and a bounded queue of outgoing frames. Nothing here
//! knows sockets (the WebSocket protocol reads a [`Subscription`]); everything that decides
//! whether a frame may go out at all happens in [`Hub::deliver`]: the claims generation the
//! check used, the token's expiry, the rate limit and the queue's bounds.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use serde_json::{Map, Value, json};
use tokio::sync::mpsc;
use uuid::Uuid;

use super::filter::Binding;
use super::{EVENTS_PER_SECOND, EXPIRY_GRACE_MS, QUEUE_BYTES, QUEUE_FRAMES};

/// A stream: an application environment's database resource.
pub type StreamKey = (Uuid, String, String);

/// The clock the hub decides expiry and rates with, in Unix milliseconds (tests control it).
pub type Clock = Arc<dyn Fn() -> i64 + Send + Sync>;

/// The control plane's clock.
#[must_use]
pub fn system_clock() -> Clock {
    Arc::new(|| {
        i64::try_from(crate::clock::now().unix_timestamp_nanos() / 1_000_000).unwrap_or_default()
    })
}

/// A subscriber's claims (ADR-0129 §2) as the checks send them: canonical JSON (keys sorted at
/// every level, so equal claims make one check step) and what the control plane reads itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Claims {
    json: String,
    sub: Option<String>,
    iss: Option<String>,
    /// `exp` in Unix seconds.
    exp: Option<i64>,
    scopes: Vec<String>,
}

fn canonical(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let sorted: std::collections::BTreeMap<&String, Value> =
                map.iter().map(|(k, v)| (k, canonical(v))).collect();
            let mut out = Map::new();
            for (k, v) in sorted {
                out.insert(k.clone(), v);
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(items.iter().map(canonical).collect()),
        other => other.clone(),
    }
}

impl Claims {
    /// Claims of an accepted token (or `{}` without one: `anon`).
    #[must_use]
    pub fn new(claims: &Map<String, Value>) -> Self {
        let text = |key: &str| claims.get(key).and_then(Value::as_str).map(str::to_owned);
        let scopes = match claims.get("scopes").or_else(|| claims.get("scope")) {
            Some(Value::Array(items)) => items
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect(),
            Some(Value::String(s)) => s.split_whitespace().map(str::to_owned).collect(),
            _ => Vec::new(),
        };
        Self {
            json: canonical(&Value::Object(claims.clone())).to_string(),
            sub: text("sub").filter(|s| !s.is_empty()),
            iss: text("iss"),
            exp: claims.get("exp").and_then(Value::as_i64),
            scopes,
        }
    }

    /// Claims of an accepted token whose expiry is kept outside the JSON: the checks of two
    /// tokens of one identity that differ only in `exp` share a step (§2: many tabs of one user
    /// share a step), while delivery still stops at `exp`.
    #[must_use]
    pub fn with_exp(claims: &Map<String, Value>, exp: Option<i64>) -> Self {
        let mut out = Self::new(claims);
        out.exp = exp;
        out
    }

    /// No token: claims `{}` (`auth.role()` = `anon`).
    #[must_use]
    pub fn anon() -> Self {
        Self::new(&Map::new())
    }

    /// The canonical JSON the checks set as `request.jwt.claims`.
    #[must_use]
    pub fn json(&self) -> &str {
        &self.json
    }

    #[must_use]
    pub fn sub(&self) -> Option<&str> {
        self.sub.as_deref()
    }

    #[must_use]
    pub fn scopes(&self) -> &[String] {
        &self.scopes
    }

    /// `exp` in Unix seconds.
    #[must_use]
    pub const fn exp(&self) -> Option<i64> {
        self.exp
    }

    /// Without a token (`{}`): only streams with `anon: true` deliver to it.
    #[must_use]
    pub fn is_anon(&self) -> bool {
        self.json == "{}"
    }

    /// The identity a refresh may not change (§1: another `sub` or issuer closes the channels).
    #[must_use]
    pub fn identity(&self) -> (Option<&str>, Option<&str>) {
        (self.sub.as_deref(), self.iss.as_deref())
    }
}

/// Why a subscriber was closed; the WebSocket protocol turns it into its `system` notice and
/// `phx_close`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CloseReason {
    /// Its queue was full (§3): `slow_consumer`.
    SlowConsumer,
    /// Its checks failed, timed out or fell behind (§2, §3): `checks_behind`.
    ChecksBehind,
    /// The token expired and no new one came within the grace (§1): `token_expired`.
    TokenExpired,
    /// A refresh with another `sub` or issuer (§1).
    IdentityChanged,
    /// The stream no longer has realtime on, or its runner cannot check claims.
    Unavailable,
    /// The subscriber left.
    Unsubscribed,
}

impl CloseReason {
    /// The notice code.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::SlowConsumer => "slow_consumer",
            Self::ChecksBehind => "checks_behind",
            Self::TokenExpired => "token_expired",
            Self::IdentityChanged => "identity_changed",
            Self::Unavailable => "unavailable",
            Self::Unsubscribed => "unsubscribed",
        }
    }
}

/// A frame for a subscriber.
#[derive(Debug, Clone, PartialEq)]
pub enum Outgoing {
    /// A checked change (`postgres_changes`): the ids of the bindings it matched and its `data`.
    Change { ids: Vec<u32>, data: Value },
    /// A `system` notice: `token_expired`, `rate_limited`, `checks_behind`, `slow_consumer`,
    /// `refetch` and others, with details (`reason`, `dropped`).
    Notice { code: &'static str, details: Value },
}

impl Outgoing {
    /// Bytes it takes in the queue (its JSON).
    fn size(&self) -> usize {
        match self {
            Self::Change { data, .. } => data.to_string().len() + 32,
            Self::Notice { details, .. } => details.to_string().len() + 32,
        }
    }
}

/// What a subscriber and the hub share: queued bytes and, once closed, why.
#[derive(Debug, Default)]
struct Shared {
    queued: AtomicUsize,
    closed: OnceLock<CloseReason>,
}

/// The receiving end of a subscriber.
#[derive(Debug)]
pub struct Subscription {
    pub id: u64,
    frames: mpsc::Receiver<Outgoing>,
    shared: Arc<Shared>,
}

impl Subscription {
    /// The next frame; none once the subscriber is closed and its queue is drained.
    pub async fn recv(&mut self) -> Option<Outgoing> {
        let frame = self.frames.recv().await?;
        self.shared
            .queued
            .fetch_sub(frame.size(), Ordering::Relaxed);
        Some(frame)
    }

    /// The next frame if one is queued.
    pub fn try_recv(&mut self) -> Option<Outgoing> {
        let frame = self.frames.try_recv().ok()?;
        self.shared
            .queued
            .fetch_sub(frame.size(), Ordering::Relaxed);
        Some(frame)
    }

    /// Why the subscriber was closed, once it was.
    #[must_use]
    pub fn closed(&self) -> Option<CloseReason> {
        self.shared.closed.get().copied()
    }
}

/// Events per second of one connection (§3: 100/s); several subscribers of one connection
/// share one.
#[derive(Debug, Default)]
pub struct RateLimit {
    state: Mutex<RateWindow>,
}

#[derive(Debug, Default)]
struct RateWindow {
    second: i64,
    sent: u32,
    dropped: u32,
}

impl RateLimit {
    /// Whether one more event may go at `now_ms`; and the dropped count of the second before,
    /// once, when a new second starts after drops (one `rate_limited` notice per second).
    fn take(&self, now_ms: i64) -> (bool, Option<u32>) {
        let mut w = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let second = now_ms.div_euclid(1000);
        let mut report = None;
        if second != w.second {
            if w.dropped > 0 {
                report = Some(w.dropped);
            }
            *w = RateWindow {
                second,
                sent: 0,
                dropped: 0,
            };
        }
        if w.sent < EVENTS_PER_SECOND {
            w.sent += 1;
            (true, report)
        } else {
            w.dropped += 1;
            (false, report)
        }
    }
}

/// What a check needs of a subscriber, taken at the start of a check.
#[derive(Debug, Clone)]
pub struct Snapshot {
    pub id: u64,
    pub generation: u64,
    pub claims: Arc<Claims>,
    pub bindings: Arc<[Binding]>,
}

/// What became of a frame handed to [`Hub::deliver`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Delivery {
    Sent,
    /// The claims changed since the check: check again with the new ones.
    Stale,
    /// The token expired: not sent.
    Expired,
    /// Over the rate limit: not sent.
    Dropped,
    /// The subscriber is gone (closed now or before).
    Closed,
}

#[derive(Debug)]
struct Entry {
    stream: StreamKey,
    generation: u64,
    claims: Arc<Claims>,
    bindings: Arc<[Binding]>,
    sender: mpsc::Sender<Outgoing>,
    shared: Arc<Shared>,
    rate: Arc<RateLimit>,
    /// `token_expired` was sent for the current claims.
    expiry_noticed: bool,
}

#[derive(Debug, Default)]
struct Inner {
    /// Bytes a subscriber's queue holds.
    bytes: usize,
    next: u64,
    entries: HashMap<u64, Entry>,
    streams: HashMap<StreamKey, BTreeSet<u64>>,
    /// Per stream, whether its tables have row-level security, as the checks last read it.
    security: HashMap<StreamKey, BTreeMap<String, bool>>,
}

/// The subscribers of this process, by stream.
pub struct Hub {
    inner: Mutex<Inner>,
    clock: Clock,
    /// Frames a subscriber's queue holds.
    frames: usize,
    /// Whether the connections' rate limit applies (§3); a replay's own hub has none.
    metered: bool,
}

impl std::fmt::Debug for Hub {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Hub").finish_non_exhaustive()
    }
}

impl Default for Hub {
    fn default() -> Self {
        Self::new(system_clock())
    }
}

impl Hub {
    #[must_use]
    pub fn new(clock: Clock) -> Self {
        Self {
            inner: Mutex::new(Inner {
                bytes: QUEUE_BYTES,
                ..Inner::default()
            }),
            clock,
            frames: QUEUE_FRAMES,
            metered: true,
        }
    }

    /// The hub of one replay (§4): its single subscriber's queue holds what one chunk of at
    /// most [`super::CHECK_CHUNK`] events of [`crate::changes::MAX_EVENT`] each yields, and no
    /// rate applies (the frames go out through [`Hub::admit_replay`] of the connection's hub,
    /// which applies the claims and expiry checks).
    #[must_use]
    pub fn replay(clock: Clock) -> Self {
        Self {
            inner: Mutex::new(Inner {
                bytes: 2 * super::CHECK_CHUNK * (crate::changes::MAX_EVENT + 1024),
                ..Inner::default()
            }),
            clock,
            frames: 4 * super::CHECK_CHUNK,
            metered: false,
        }
    }

    fn inner(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Unix milliseconds by the hub's clock.
    #[must_use]
    pub fn now_ms(&self) -> i64 {
        (self.clock)()
    }

    /// Adds a subscriber of `stream` with its claims and bindings; `rate` is its connection's
    /// limit (none: one of its own).
    pub fn subscribe(
        &self,
        stream: StreamKey,
        claims: Claims,
        bindings: Vec<Binding>,
        rate: Option<Arc<RateLimit>>,
    ) -> Subscription {
        let (sender, frames) = mpsc::channel(self.frames);
        let shared = Arc::new(Shared::default());
        let mut inner = self.inner();
        inner.next += 1;
        let id = inner.next;
        inner.streams.entry(stream.clone()).or_default().insert(id);
        inner.entries.insert(
            id,
            Entry {
                stream,
                generation: 1,
                claims: Arc::new(claims),
                bindings: bindings.into(),
                sender,
                shared: Arc::clone(&shared),
                rate: rate.unwrap_or_default(),
                expiry_noticed: false,
            },
        );
        Subscription { id, frames, shared }
    }

    /// Replaces a subscriber's claims (an `access_token` refresh) and returns the new
    /// generation: checks under the old claims are no longer delivered. Claims of another
    /// identity close the subscriber (§1).
    ///
    /// # Errors
    ///
    /// The subscriber is gone, or was closed for another identity.
    pub fn update_claims(&self, id: u64, claims: Claims) -> Result<u64, CloseReason> {
        let mut inner = self.inner();
        let entry = inner
            .entries
            .get_mut(&id)
            .ok_or(CloseReason::Unsubscribed)?;
        if entry.claims.identity() != claims.identity() {
            close(&mut inner, id, CloseReason::IdentityChanged);
            return Err(CloseReason::IdentityChanged);
        }
        entry.generation += 1;
        entry.claims = Arc::new(claims);
        entry.expiry_noticed = false;
        Ok(entry.generation)
    }

    /// Removes a subscriber.
    pub fn unsubscribe(&self, id: u64) {
        close(&mut self.inner(), id, CloseReason::Unsubscribed);
    }

    /// Closes a subscriber with a notice of why (if its queue has room for it).
    pub fn close(&self, id: u64, reason: CloseReason) {
        close(&mut self.inner(), id, reason);
    }

    /// Closes every subscriber of a stream.
    pub fn close_stream(&self, stream: &StreamKey, reason: CloseReason) {
        let mut inner = self.inner();
        let ids: Vec<u64> = inner
            .streams
            .get(stream)
            .map_or_else(Vec::new, |s| s.iter().copied().collect());
        for id in ids {
            close(&mut inner, id, reason);
        }
    }

    /// Records whether tables of a stream have row-level security, as the checks read it of the
    /// instance (ADR-0170 §2): the API warns of realtime tables without it.
    pub fn record_row_security(
        &self,
        stream: &StreamKey,
        tables: impl IntoIterator<Item = (String, bool)>,
    ) {
        let mut inner = self.inner();
        let known = inner.security.entry(stream.clone()).or_default();
        known.extend(tables);
    }

    /// The tables of a stream with whether they have row-level security, as last recorded in
    /// this process ([`Hub::record_row_security`]); empty: none was checked yet.
    #[must_use]
    pub fn row_security(&self, stream: &StreamKey) -> Vec<(String, bool)> {
        self.inner()
            .security
            .get(stream)
            .map_or_else(Vec::new, |m| {
                m.iter().map(|(t, rls)| (t.clone(), *rls)).collect()
            })
    }

    /// Whether a stream has subscribers in this process.
    #[must_use]
    pub fn has_subscribers(&self, stream: &StreamKey) -> bool {
        self.inner()
            .streams
            .get(stream)
            .is_some_and(|s| !s.is_empty())
    }

    /// The subscribers of a stream as a check sees them.
    #[must_use]
    pub fn snapshot(&self, stream: &StreamKey) -> Vec<Snapshot> {
        let inner = self.inner();
        inner
            .streams
            .get(stream)
            .into_iter()
            .flatten()
            .filter_map(|id| {
                let e = inner.entries.get(id)?;
                Some(Snapshot {
                    id: *id,
                    generation: e.generation,
                    claims: Arc::clone(&e.claims),
                    bindings: Arc::clone(&e.bindings),
                })
            })
            .collect()
    }

    /// One subscriber as a check sees it now.
    #[must_use]
    pub fn snapshot_of(&self, id: u64) -> Option<Snapshot> {
        let inner = self.inner();
        let e = inner.entries.get(&id)?;
        Some(Snapshot {
            id,
            generation: e.generation,
            claims: Arc::clone(&e.claims),
            bindings: Arc::clone(&e.bindings),
        })
    }

    /// A notice to every subscriber of a stream (`refetch {reason}` after a reset); one whose
    /// queue is full is closed as a slow consumer.
    pub fn notify_stream(&self, stream: &StreamKey, code: &'static str, details: &Value) {
        let mut inner = self.inner();
        let ids: Vec<u64> = inner
            .streams
            .get(stream)
            .map_or_else(Vec::new, |s| s.iter().copied().collect());
        for id in ids {
            push(
                &mut inner,
                id,
                Outgoing::Notice {
                    code,
                    details: details.clone(),
                },
            );
        }
    }

    /// A notice to one subscriber.
    pub fn notify(&self, id: u64, code: &'static str, details: Value) {
        push(&mut self.inner(), id, Outgoing::Notice { code, details });
    }

    /// Hands a checked change to a subscriber. It goes out only if the claims are still those
    /// of `generation` (the check's), the token has not expired (checked now, before every
    /// send, §1), the connection is within its rate and the queue within its bounds; a full
    /// queue closes the subscriber (`slow_consumer`, §3).
    pub fn deliver(&self, id: u64, generation: u64, frame: Outgoing) -> Delivery {
        let mut inner = self.inner();
        match self.admit(&mut inner, id, generation, self.metered) {
            Delivery::Sent if push(&mut inner, id, frame) => Delivery::Sent,
            Delivery::Sent => Delivery::Closed,
            other => other,
        }
    }

    /// Whether a replayed change (§4), checked under the claims of `generation`, may go to a
    /// subscriber now: the claims and expiry checks of [`Hub::deliver`] without the rate (a
    /// replay is bounded and asked for) and without queueing (the connection writes it).
    pub fn admit_replay(&self, id: u64, generation: u64) -> Delivery {
        let mut inner = self.inner();
        self.admit(&mut inner, id, generation, false)
    }

    fn admit(&self, inner: &mut Inner, id: u64, generation: u64, metered: bool) -> Delivery {
        let now = self.now_ms();
        let Some(entry) = inner.entries.get_mut(&id) else {
            return Delivery::Closed;
        };
        if entry.generation != generation {
            return Delivery::Stale;
        }
        if let Some(exp) = entry.claims.exp
            && now >= exp.saturating_mul(1000)
        {
            let notice = !entry.expiry_noticed;
            entry.expiry_noticed = true;
            if now >= exp.saturating_mul(1000).saturating_add(EXPIRY_GRACE_MS) {
                close(inner, id, CloseReason::TokenExpired);
            } else if notice {
                push(
                    inner,
                    id,
                    Outgoing::Notice {
                        code: "token_expired",
                        details: json!({}),
                    },
                );
            }
            return Delivery::Expired;
        }
        if !metered {
            return Delivery::Sent;
        }
        let (allowed, dropped) = entry.rate.take(now);
        if let Some(dropped) = dropped {
            push(
                inner,
                id,
                Outgoing::Notice {
                    code: "rate_limited",
                    details: json!({ "dropped": dropped }),
                },
            );
        }
        if allowed {
            Delivery::Sent
        } else {
            Delivery::Dropped
        }
    }

    /// Time-driven work: `token_expired` at `exp` and the close after the grace for subscribers
    /// that get no events; the `rate_limited` notice of a second with drops.
    pub fn sweep(&self) {
        let ids: Vec<u64> = self.inner().entries.keys().copied().collect();
        self.sweep_some(&ids);
    }

    /// [`Hub::sweep`] for some subscribers (a connection's own, every tick).
    pub fn sweep_some(&self, ids: &[u64]) {
        let now = self.now_ms();
        let mut inner = self.inner();
        for &id in ids {
            let Some(entry) = inner.entries.get_mut(&id) else {
                continue;
            };
            let dropped = entry.rate.peek(now);
            let expired = entry
                .claims
                .exp
                .map(|exp| exp.saturating_mul(1000))
                .filter(|at| now >= *at);
            let notice = expired.is_some() && !entry.expiry_noticed;
            if expired.is_some() {
                entry.expiry_noticed = true;
            }
            if let Some(dropped) = dropped {
                push(
                    &mut inner,
                    id,
                    Outgoing::Notice {
                        code: "rate_limited",
                        details: json!({ "dropped": dropped }),
                    },
                );
            }
            match expired {
                Some(at) if now >= at.saturating_add(EXPIRY_GRACE_MS) => {
                    close(&mut inner, id, CloseReason::TokenExpired);
                }
                Some(_) if notice => {
                    push(
                        &mut inner,
                        id,
                        Outgoing::Notice {
                            code: "token_expired",
                            details: json!({}),
                        },
                    );
                }
                _ => {}
            }
        }
    }

    /// Subscribers of a stream (for the API's counts).
    #[must_use]
    pub fn count(&self, stream: &StreamKey) -> usize {
        self.inner().streams.get(stream).map_or(0, BTreeSet::len)
    }
}

impl RateLimit {
    /// The dropped count of a finished second, once, without taking a slot.
    fn peek(&self, now_ms: i64) -> Option<u32> {
        let mut w = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let second = now_ms.div_euclid(1000);
        if second != w.second && w.dropped > 0 {
            let dropped = w.dropped;
            *w = RateWindow {
                second,
                sent: 0,
                dropped: 0,
            };
            return Some(dropped);
        }
        None
    }
}

/// Queues a frame; a full queue (frames or bytes) closes the subscriber. False when the frame
/// did not go into the queue.
fn push(inner: &mut Inner, id: u64, frame: Outgoing) -> bool {
    let Some(entry) = inner.entries.get(&id) else {
        return false;
    };
    let size = frame.size();
    let queued = entry.shared.queued.load(Ordering::Relaxed);
    if queued.saturating_add(size) > inner.bytes {
        close(inner, id, CloseReason::SlowConsumer);
        return false;
    }
    if entry.sender.try_send(frame).is_ok() {
        entry.shared.queued.fetch_add(size, Ordering::Relaxed);
        true
    } else {
        close(inner, id, CloseReason::SlowConsumer);
        false
    }
}

/// Removes a subscriber: its notice goes last if the queue has room (a slow consumer's has
/// not), then its queue ends.
fn close(inner: &mut Inner, id: u64, reason: CloseReason) {
    let Some(entry) = inner.entries.remove(&id) else {
        return;
    };
    if let Some(ids) = inner.streams.get_mut(&entry.stream) {
        ids.remove(&id);
        if ids.is_empty() {
            inner.streams.remove(&entry.stream);
        }
    }
    let _ = entry.shared.closed.set(reason);
    if !matches!(
        reason,
        CloseReason::SlowConsumer | CloseReason::Unsubscribed
    ) {
        let notice = Outgoing::Notice {
            code: reason.code(),
            details: json!({}),
        };
        let size = notice.size();
        if entry.sender.try_send(notice).is_ok() {
            entry.shared.queued.fetch_add(size, Ordering::Relaxed);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicI64;

    use super::*;

    fn clock() -> (Arc<AtomicI64>, Clock) {
        let now = Arc::new(AtomicI64::new(1_000_000));
        let read = Arc::clone(&now);
        (now, Arc::new(move || read.load(Ordering::SeqCst)))
    }

    fn stream() -> StreamKey {
        (Uuid::nil(), "production".into(), "db".into())
    }

    fn claims(sub: &str, exp: i64) -> Claims {
        Claims::new(
            json!({ "sub": sub, "exp": exp, "role": "authenticated", "iss": "https://id" })
                .as_object()
                .unwrap_or(&Map::new()),
        )
    }

    fn change(n: u64) -> Outgoing {
        Outgoing::Change {
            ids: vec![1],
            data: json!({ "n": n }),
        }
    }

    #[test]
    fn claims_are_canonical_and_anon_is_empty() {
        let a = Claims::new(
            json!({ "b": 1, "a": { "y": 2, "x": 1 } })
                .as_object()
                .unwrap(),
        );
        let b = Claims::new(
            json!({ "a": { "x": 1, "y": 2 }, "b": 1 })
                .as_object()
                .unwrap(),
        );
        assert_eq!(a.json(), b.json());
        assert_eq!(a.json(), r#"{"a":{"x":1,"y":2},"b":1}"#);
        assert!(Claims::anon().is_anon() && !a.is_anon());
        let scoped = Claims::new(json!({ "sub": "u", "scope": "a b" }).as_object().unwrap());
        assert_eq!(scoped.scopes(), ["a", "b"]);
        assert_eq!(scoped.sub(), Some("u"));
    }

    #[test]
    fn a_new_generation_makes_checks_under_old_claims_stale() {
        let (_, clock) = clock();
        let hub = Hub::new(clock);
        let mut s = hub.subscribe(stream(), claims("u1", 2_000), Vec::new(), None);
        let checked = hub.snapshot(&stream())[0].generation;
        let generation = hub.update_claims(s.id, claims("u1", 3_000)).unwrap();
        assert!(generation > checked);
        assert_eq!(hub.deliver(s.id, checked, change(1)), Delivery::Stale);
        assert_eq!(hub.deliver(s.id, generation, change(2)), Delivery::Sent);
        assert_eq!(s.try_recv(), Some(change(2)));
        assert_eq!(s.try_recv(), None);
        // Another identity closes it.
        assert_eq!(
            hub.update_claims(s.id, claims("u2", 3_000)),
            Err(CloseReason::IdentityChanged)
        );
        assert_eq!(s.closed(), Some(CloseReason::IdentityChanged));
        assert_eq!(hub.deliver(s.id, generation, change(3)), Delivery::Closed);
        assert!(!hub.has_subscribers(&stream()));
    }

    #[test]
    fn nothing_goes_out_after_exp_and_the_grace_closes() {
        let (now, clock) = clock();
        let hub = Hub::new(clock);
        let exp = 2_000; // seconds; the clock starts at 1,000 s.
        let mut s = hub.subscribe(stream(), claims("u1", exp), Vec::new(), None);
        let g = hub.snapshot_of(s.id).unwrap().generation;
        assert_eq!(hub.deliver(s.id, g, change(1)), Delivery::Sent);
        now.store(exp * 1000, Ordering::SeqCst);
        assert_eq!(hub.deliver(s.id, g, change(2)), Delivery::Expired);
        assert_eq!(hub.deliver(s.id, g, change(3)), Delivery::Expired);
        assert_eq!(s.try_recv(), Some(change(1)));
        assert!(matches!(
            s.try_recv(),
            Some(Outgoing::Notice {
                code: "token_expired",
                ..
            })
        ));
        assert_eq!(s.try_recv(), None, "one notice, no event after exp");
        // A refresh within the grace delivers again.
        let g = hub.update_claims(s.id, claims("u1", exp + 60)).unwrap();
        assert_eq!(hub.deliver(s.id, g, change(4)), Delivery::Sent);
        assert_eq!(s.try_recv(), Some(change(4)));
        // Without one, the sweep closes after the grace.
        now.store((exp + 60) * 1000 + EXPIRY_GRACE_MS - 1, Ordering::SeqCst);
        hub.sweep();
        assert!(matches!(
            s.try_recv(),
            Some(Outgoing::Notice {
                code: "token_expired",
                ..
            })
        ));
        assert_eq!(s.closed(), None);
        now.store((exp + 60) * 1000 + EXPIRY_GRACE_MS, Ordering::SeqCst);
        hub.sweep();
        assert_eq!(s.closed(), Some(CloseReason::TokenExpired));
    }

    #[test]
    fn a_slow_consumer_is_closed() {
        let (_, clock) = clock();
        let hub = Hub::new(clock);
        let mut s = hub.subscribe(stream(), Claims::anon(), Vec::new(), None);
        let g = hub.snapshot_of(s.id).unwrap().generation;
        let mut sent = 0;
        // Spread over seconds so the rate limit does not drop them.
        for n in 0..u64::try_from(QUEUE_FRAMES).unwrap() {
            if hub.deliver(s.id, g, change(n)) == Delivery::Sent {
                sent += 1;
            }
        }
        assert_eq!(sent, usize::try_from(EVENTS_PER_SECOND).unwrap());
        assert_eq!(s.closed(), None);
        // A queue of big frames reaches the byte bound first.
        let mut big = hub.subscribe(stream(), Claims::anon(), Vec::new(), None);
        let g = hub.snapshot_of(big.id).unwrap().generation;
        let frame = Outgoing::Change {
            ids: vec![1],
            data: json!({ "x": "x".repeat(60 << 10) }),
        };
        let mut outcomes = Vec::new();
        for _ in 0..20 {
            outcomes.push(hub.deliver(big.id, g, frame.clone()));
        }
        assert!(outcomes.contains(&Delivery::Closed), "{outcomes:?}");
        assert_eq!(big.closed(), Some(CloseReason::SlowConsumer));
        let mut queued = 0;
        while big.try_recv().is_some() {
            queued += 1;
        }
        assert!(queued * (60 << 10) <= QUEUE_BYTES);
        // Draining keeps a consumer alive.
        while s.try_recv().is_some() {}
        assert_eq!(s.closed(), None);
    }

    #[test]
    fn frames_beyond_the_queue_close_the_subscriber() {
        let (now, clock) = clock();
        let hub = Hub::new(clock);
        let s = hub.subscribe(stream(), Claims::anon(), Vec::new(), None);
        let g = hub.snapshot_of(s.id).unwrap().generation;
        let mut last = Delivery::Sent;
        for n in 0..=u64::try_from(QUEUE_FRAMES).unwrap() {
            // A new second for every event: the rate limit is not what stops them.
            now.fetch_add(1000, Ordering::SeqCst);
            last = hub.deliver(s.id, g, change(n));
        }
        assert_eq!(last, Delivery::Closed);
        assert_eq!(s.closed(), Some(CloseReason::SlowConsumer));
    }

    #[test]
    fn the_rate_limit_drops_and_reports_once_per_second() {
        let (now, clock) = clock();
        let hub = Hub::new(clock);
        let rate = Arc::new(RateLimit::default());
        let mut a = hub.subscribe(
            stream(),
            Claims::anon(),
            Vec::new(),
            Some(Arc::clone(&rate)),
        );
        let b = hub.subscribe(stream(), Claims::anon(), Vec::new(), Some(rate));
        let (ga, gb) = (1, 1);
        let mut outcomes = Vec::new();
        for n in 0..u64::from(EVENTS_PER_SECOND) {
            let (id, g) = if n % 2 == 0 { (a.id, ga) } else { (b.id, gb) };
            outcomes.push(hub.deliver(id, g, change(n)));
        }
        assert!(outcomes.iter().all(|d| *d == Delivery::Sent));
        assert_eq!(
            hub.deliver(a.id, ga, change(0)),
            Delivery::Dropped,
            "the connection's limit"
        );
        assert_eq!(hub.deliver(a.id, ga, change(0)), Delivery::Dropped);
        now.fetch_add(1000, Ordering::SeqCst);
        hub.sweep();
        // One notice for the connection, on whichever of its subscribers the sweep met first.
        let mut b = b;
        let notices: Vec<Outgoing> = std::iter::from_fn(|| a.try_recv())
            .chain(std::iter::from_fn(|| b.try_recv()))
            .filter(|f| matches!(f, Outgoing::Notice { .. }))
            .collect();
        assert_eq!(
            notices,
            [Outgoing::Notice {
                code: "rate_limited",
                details: json!({ "dropped": 2 })
            }]
        );
    }

    #[test]
    fn unsubscribing_and_closing_a_stream() {
        let (_, clock) = clock();
        let hub = Hub::new(clock);
        let a = hub.subscribe(stream(), Claims::anon(), Vec::new(), None);
        let mut b = hub.subscribe(stream(), Claims::anon(), Vec::new(), None);
        hub.unsubscribe(a.id);
        assert_eq!(a.closed(), Some(CloseReason::Unsubscribed));
        assert_eq!(hub.count(&stream()), 1);
        hub.notify_stream(&stream(), "refetch", &json!({ "reason": "reset" }));
        hub.close_stream(&stream(), CloseReason::ChecksBehind);
        assert!(matches!(
            b.try_recv(),
            Some(Outgoing::Notice {
                code: "refetch",
                ..
            })
        ));
        assert!(matches!(
            b.try_recv(),
            Some(Outgoing::Notice {
                code: "checks_behind",
                ..
            })
        ));
        assert_eq!(b.closed(), Some(CloseReason::ChecksBehind));
        assert!(!hub.has_subscribers(&stream()));
    }
}
