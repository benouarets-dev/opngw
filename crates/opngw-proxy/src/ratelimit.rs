//! Rate limiter (PLAN §5.6, ADR-0015): sliding window approximated from the current and the
//! previous fixed window, so every key needs constant memory and there is no burst at window edges.
//!
//! Counters live in sharded maps keyed by a hash of rule and value; memory is bounded by
//! [`MAX_ENTRIES`]. Entries older than two windows are dropped when a shard is full.
//!
//! Gateways of a region share their counts (D5, ADR-0025): windows follow the wall clock and keys
//! are hashed the same way on every node, so each node can add the increments of its peers
//! ([`Limiter::take_deltas`], [`Limiter::merge`]) – an operation-based grow-only counter.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, PoisonError};

use opngw_core::ratelimit::RateLimit;

const SHARDS: usize = 64;
/// Upper bound of tracked keys per gateway (≈ 40 MB).
pub const MAX_ENTRIES: usize = 512 * 1024;

#[derive(Debug, Clone, Copy)]
struct Counter {
    window: u64,
    current: u32,
    previous: u32,
    /// Counts of the peers in the region (current and previous window).
    remote_current: u32,
    remote_previous: u32,
    window_ms: u64,
}

impl Counter {
    const fn new(window: u64, window_ms: u64) -> Self {
        Self {
            window,
            current: 0,
            previous: 0,
            remote_current: 0,
            remote_previous: 0,
            window_ms,
        }
    }

    const fn stale(&self, now_ms: u64) -> bool {
        now_ms / self.window_ms > self.window + 1
    }

    /// Moves the counter to window `index` (≥ its own).
    fn advance(&mut self, index: u64) {
        if self.window + 1 == index {
            *self = Self {
                previous: self.current,
                remote_previous: self.remote_current,
                ..Self::new(index, self.window_ms)
            };
        } else if self.window + 1 < index {
            *self = Self::new(index, self.window_ms);
        }
    }
}

/// Requests a node counted for one key in one window since its last report to the region.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Delta {
    /// Hash of rule and value ([`key_hash`]).
    pub hash: u64,
    /// Window index (Unix time / window length).
    pub window: u64,
    /// Window length in seconds.
    pub window_seconds: u32,
    /// Requests counted.
    pub count: u32,
}

/// Size of an encoded [`Delta`].
const DELTA_BYTES: usize = 24;
/// Most deltas accepted in one message.
pub const MAX_DELTAS: usize = 65_536;

/// Encodes deltas for the region (big endian, fixed size).
#[must_use]
pub fn encode(deltas: &[Delta]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(deltas.len() * DELTA_BYTES);
    for d in deltas {
        bytes.extend_from_slice(&d.hash.to_be_bytes());
        bytes.extend_from_slice(&d.window.to_be_bytes());
        bytes.extend_from_slice(&d.window_seconds.to_be_bytes());
        bytes.extend_from_slice(&d.count.to_be_bytes());
    }
    bytes
}

/// Decodes what [`encode`] produced; `None` for malformed or oversized input.
#[must_use]
pub fn decode(bytes: &[u8]) -> Option<Vec<Delta>> {
    let (chunks, rest) = bytes.as_chunks::<DELTA_BYTES>();
    if !rest.is_empty() || chunks.len() > MAX_DELTAS {
        return None;
    }
    chunks
        .iter()
        .map(|c| {
            let u64_at = |i: usize| c.get(i..i + 8)?.try_into().ok().map(u64::from_be_bytes);
            let u32_at = |i: usize| c.get(i..i + 4)?.try_into().ok().map(u32::from_be_bytes);
            Some(Delta {
                hash: u64_at(0)?,
                window: u64_at(8)?,
                window_seconds: u32_at(16).filter(|w| *w > 0)?,
                count: u32_at(20)?,
            })
        })
        .collect()
}

/// Hash of a rule and a counting value, the same on every node (truncated SHA-256: values come
/// from clients, so colliding them on purpose must be infeasible).
#[must_use]
pub fn key_hash(rule_id: &str, value: &str) -> u64 {
    let mut ctx = ring::digest::Context::new(&ring::digest::SHA256);
    ctx.update(rule_id.as_bytes());
    ctx.update(&[0]);
    ctx.update(value.as_bytes());
    let digest = ctx.finish();
    let mut first = [0u8; 8];
    first.copy_from_slice(&digest.as_ref()[..8]);
    u64::from_be_bytes(first)
}

fn unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

#[derive(Debug, Default)]
struct Shard {
    counters: HashMap<u64, Counter>,
    /// Increments not yet sent to the region, by key and window.
    pending: HashMap<(u64, u64), (u32, u32)>,
}

/// Outcome of one check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Decision {
    /// Whether the request may pass (it was counted).
    pub allowed: bool,
    /// Requests left in the current window.
    pub remaining: u32,
    /// Seconds until the current window ends (at least 1).
    pub reset: u32,
}

/// Sharded sliding-window counters.
#[derive(Debug)]
pub struct Limiter {
    shards: Box<[Mutex<Shard>]>,
    per_shard: usize,
    /// Peers exist: record increments for them.
    shared: AtomicBool,
}

impl Default for Limiter {
    fn default() -> Self {
        Self::with_capacity(MAX_ENTRIES)
    }
}

impl Limiter {
    /// Limiter tracking at most `entries` keys.
    #[must_use]
    pub fn with_capacity(entries: usize) -> Self {
        Self {
            shards: (0..SHARDS).map(|_| Mutex::new(Shard::default())).collect(),
            per_shard: entries.div_ceil(SHARDS).max(1),
            shared: AtomicBool::new(false),
        }
    }

    /// Turns recording of increments for the region on (peers exist) or off.
    pub fn share(&self, on: bool) {
        if !self.shared.swap(on, Ordering::Relaxed) || on {
            return;
        }
        for shard in &self.shards {
            shard
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .pending
                .clear();
        }
    }

    fn shard(&self, hash: u64) -> std::sync::MutexGuard<'_, Shard> {
        self.shards[usize::try_from(hash % SHARDS as u64).unwrap_or_default()]
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// The increments since the last call, for the peers in the region.
    #[must_use]
    pub fn take_deltas(&self) -> Vec<Delta> {
        let mut deltas = Vec::new();
        for shard in &self.shards {
            let pending =
                std::mem::take(&mut shard.lock().unwrap_or_else(PoisonError::into_inner).pending);
            deltas.extend(
                pending
                    .into_iter()
                    .map(|((hash, window), (window_seconds, count))| Delta {
                        hash,
                        window,
                        window_seconds,
                        count,
                    }),
            );
        }
        deltas
    }

    /// Adds the increments of a peer.
    pub fn merge(&self, deltas: &[Delta]) {
        self.merge_at(deltas, unix_ms());
    }

    fn merge_at(&self, deltas: &[Delta], now_ms: u64) {
        for d in deltas {
            let window_ms = u64::from(d.window_seconds) * 1000;
            let index = now_ms / window_ms;
            // Older than the previous window: no longer part of any estimate.
            if d.window + 1 < index || d.window > index + 1 {
                continue;
            }
            let mut shard = self.shard(d.hash);
            let per_shard = self.per_shard;
            if !shard.counters.contains_key(&d.hash) && shard.counters.len() >= per_shard {
                shard.counters.retain(|_, c| !c.stale(now_ms));
                if shard.counters.len() >= per_shard {
                    continue;
                }
            }
            let counter = shard
                .counters
                .entry(d.hash)
                .or_insert_with(|| Counter::new(d.window, window_ms));
            if counter.window_ms != window_ms {
                continue;
            }
            counter.advance(d.window);
            if counter.window == d.window {
                counter.remote_current = counter.remote_current.saturating_add(d.count);
            } else if counter.window == d.window + 1 {
                counter.remote_previous = counter.remote_previous.saturating_add(d.count);
            }
        }
    }

    /// Counts one request for `value` under the rule identified by `rule_id`. If the key cannot be
    /// tracked because the limiter is full of live keys, the request passes uncounted
    /// (`remaining == u32::MAX`).
    #[must_use]
    pub fn check(&self, rule_id: &str, rule: &RateLimit, value: &str) -> Decision {
        self.check_at(rule_id, rule, value, unix_ms())
    }

    fn check_at(&self, rule_id: &str, rule: &RateLimit, value: &str, now_ms: u64) -> Decision {
        let window_ms = u64::from(rule.window_seconds) * 1000;
        let index = now_ms / window_ms;
        let elapsed = now_ms % window_ms;
        let reset = u32::try_from((window_ms - elapsed).div_ceil(1000))
            .unwrap_or(u32::MAX)
            .max(1);
        let hash = key_hash(rule_id, value);
        let mut shard = self.shard(hash);
        let per_shard = self.per_shard;
        if !shard.counters.contains_key(&hash) && shard.counters.len() >= per_shard {
            shard.counters.retain(|_, c| !c.stale(now_ms));
            if shard.counters.len() >= per_shard {
                return Decision {
                    allowed: true,
                    remaining: u32::MAX,
                    reset,
                };
            }
        }
        let counter = shard
            .counters
            .entry(hash)
            .or_insert_with(|| Counter::new(index, window_ms));
        if counter.window_ms != window_ms {
            *counter = Counter::new(index, window_ms);
        }
        counter.advance(index);
        // Weight of the previous window: the part of it still inside the sliding window, rounded up
        // so that rounding never lets an extra request through.
        let previous = u64::from(counter.previous) + u64::from(counter.remote_previous);
        let carried = (previous * (window_ms - elapsed)).div_ceil(window_ms);
        let estimate = carried + u64::from(counter.current) + u64::from(counter.remote_current);
        let limit = u64::from(rule.requests);
        if estimate >= limit {
            return Decision {
                allowed: false,
                remaining: 0,
                reset,
            };
        }
        counter.current = counter.current.saturating_add(1);
        if self.shared.load(Ordering::Relaxed) {
            let entry = shard
                .pending
                .entry((hash, index))
                .or_insert((rule.window_seconds, 0));
            entry.1 = entry.1.saturating_add(1);
        }
        let remaining = u32::try_from(limit - estimate - 1).unwrap_or(u32::MAX);
        Decision {
            allowed: true,
            remaining,
            reset,
        }
    }
}

/// Counting value of a client address: IPv4 as is, IPv6 per /64 (one subscriber usually owns a
/// whole /64, so counting single addresses would be trivial to evade).
#[must_use]
pub fn client_key(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or_else(
            || {
                let s = v6.segments();
                format!("{:x}:{:x}:{:x}:{:x}::/64", s[0], s[1], s[2], s[3])
            },
            |v4| v4.to_string(),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use opngw_core::ratelimit::RateKey;

    const RULE: RateLimit = RateLimit {
        key: RateKey::Ip,
        requests: 3,
        window_seconds: 10,
    };

    #[test]
    fn allows_up_to_the_limit_per_key() {
        let limiter = Limiter::default();
        let results: Vec<_> = (0..4)
            .map(|_| limiter.check_at("r", &RULE, "a", 1_000))
            .collect();
        assert_eq!(
            results.iter().map(|d| d.remaining).collect::<Vec<_>>(),
            [2, 1, 0, 0]
        );
        assert!(!results[3].allowed);
        assert_eq!(results[0].reset, 9);
        assert!(
            limiter.check_at("r", &RULE, "b", 1_000).allowed,
            "other keys are independent"
        );
        assert!(
            limiter.check_at("other rule", &RULE, "a", 1_000).allowed,
            "other rules too"
        );
    }

    #[test]
    fn previous_window_fades_out() {
        let limiter = Limiter::default();
        for _ in 0..3 {
            assert!(limiter.check_at("r", &RULE, "a", 9_000).allowed);
        }
        // Just after the window edge the previous window still counts almost fully: no burst.
        assert!(!limiter.check_at("r", &RULE, "a", 10_500).allowed);
        // Two thirds into the next window about one of the previous 3 still counts: two fit.
        assert!(limiter.check_at("r", &RULE, "a", 16_700).allowed);
        assert!(limiter.check_at("r", &RULE, "a", 16_800).allowed);
        assert!(!limiter.check_at("r", &RULE, "a", 16_900).allowed);
        // Two windows later everything is forgotten.
        assert_eq!(limiter.check_at("r", &RULE, "a", 30_000).remaining, 2);
    }

    #[test]
    fn memory_is_bounded() {
        let limiter = Limiter::with_capacity(SHARDS);
        let passed_uncounted = (0..1000)
            .map(|i| limiter.check_at("r", &RULE, &i.to_string(), 0))
            .filter(|d| d.remaining == u32::MAX)
            .count();
        assert!(passed_uncounted > 0);
        let total: usize = limiter
            .shards
            .iter()
            .map(|s| s.lock().unwrap().counters.len())
            .sum();
        assert!(total <= SHARDS);
        // Stale entries make room again.
        assert_eq!(limiter.check_at("r", &RULE, "fresh", 100_000).remaining, 2);
    }

    #[test]
    fn peers_in_the_region_share_counts() {
        let (a, b) = (Limiter::default(), Limiter::default());
        a.share(true);
        b.share(true);
        assert!(a.check_at("r", &RULE, "x", 1_000).allowed);
        assert!(a.check_at("r", &RULE, "x", 1_100).allowed);
        assert!(b.check_at("r", &RULE, "x", 1_200).allowed);
        let from_a = a.take_deltas();
        assert_eq!(
            from_a,
            [Delta {
                hash: key_hash("r", "x"),
                window: 0,
                window_seconds: 10,
                count: 2
            }]
        );
        assert_eq!(a.take_deltas(), [], "sent once");
        // b now knows of a's two requests: its own second one exceeds the limit of 3.
        b.merge_at(&decode(&encode(&from_a)).unwrap(), 1_300);
        assert!(!b.check_at("r", &RULE, "x", 1_400).allowed);
        a.merge_at(&b.take_deltas(), 1_500);
        assert!(!a.check_at("r", &RULE, "x", 1_600).allowed);
        // Remote counts fade out like local ones.
        assert!(b.check_at("r", &RULE, "x", 16_700).allowed);
        assert_eq!(b.check_at("r", &RULE, "x", 30_000).remaining, 2);

        // Stale and future windows and other window lengths are ignored.
        let c = Limiter::default();
        let stale = Delta {
            hash: key_hash("r", "y"),
            window: 0,
            window_seconds: 10,
            count: 99,
        };
        c.merge_at(&[stale], 25_000);
        c.merge_at(&[Delta { window: 9, ..stale }], 25_000);
        assert!(c.check_at("r", &RULE, "y", 25_000).allowed);
        // Without peers nothing is recorded.
        assert_eq!(c.take_deltas(), []);
        assert!(decode(&[0; 23]).is_none());
        assert!(decode(&[0; 24]).is_none(), "zero window");
    }

    #[test]
    fn ipv6_counts_per_slash_64() {
        let a = client_key("2001:db8:1:2:aaaa::1".parse().unwrap());
        let b = client_key("2001:db8:1:2:bbbb::9".parse().unwrap());
        assert_eq!(a, b);
        assert_eq!(a, "2001:db8:1:2::/64");
        assert_eq!(client_key("::ffff:10.0.0.1".parse().unwrap()), "10.0.0.1");
        assert_eq!(client_key("10.0.0.1".parse().unwrap()), "10.0.0.1");
    }
}
