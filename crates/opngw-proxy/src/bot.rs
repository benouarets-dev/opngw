//! Bounded per-client behavioral signal tracker for bot scoring (PLAN §5.7, M12).
//!
//! Tracks privacy-minimized client keys (IPv4 `/32` or IPv6 `/64`) over a 60-second sliding
//! window using only 64-bit hashes of paths, JA4 fingerprints, and User-Agent strings—never
//! storing plaintext request content or headers.

use std::collections::{HashMap, VecDeque};
use std::sync::{Mutex, PoisonError};

use opngw_waf::bot::Behavior;

/// Sliding observation window in milliseconds (60 seconds).
const WINDOW_MS: u64 = 60_000;
/// Maximum number of clients tracked concurrently in memory.
const MAX_CLIENTS: usize = 16_384;
/// Maximum distinct hashes kept per client per dimension.
const MAX_DISTINCT: usize = 64;
/// Maximum recent timestamps kept per client for cadence regularity checks.
const MAX_TIMESTAMPS: usize = 16;

#[derive(Debug, Default)]
struct ClientState {
    window_start_ms: u64,
    last_seen_ms: u64,
    requests: u32,
    errors_4xx: u32,
    ever_had_cookie: bool,
    paths: Vec<u64>,
    ja4s: Vec<u64>,
    uas: Vec<u64>,
    timestamps: VecDeque<u64>,
}

impl ClientState {
    fn reset(&mut self, now_ms: u64) {
        self.window_start_ms = now_ms;
        self.last_seen_ms = now_ms;
        self.requests = 0;
        self.errors_4xx = 0;
        self.ever_had_cookie = false;
        self.paths.clear();
        self.ja4s.clear();
        self.uas.clear();
        self.timestamps.clear();
    }

    fn push_unique(bucket: &mut Vec<u64>, hash: u64) {
        if bucket.len() < MAX_DISTINCT && !bucket.contains(&hash) {
            bucket.push(hash);
        }
    }

    fn uniform_cadence(&self) -> bool {
        if self.timestamps.len() < 7 {
            return false;
        }
        let mut min_gap = u64::MAX;
        let mut max_gap = 0u64;
        let mut sum = 0u64;
        let mut count = 0u64;
        let mut iter = self.timestamps.iter();
        let Some(&first) = iter.next() else {
            return false;
        };
        let mut prev = first;
        for &ts in iter {
            let gap = ts.saturating_sub(prev);
            min_gap = min_gap.min(gap);
            max_gap = max_gap.max(gap);
            sum = sum.saturating_add(gap);
            count += 1;
            prev = ts;
        }
        if count < 6 || min_gap < 10 || max_gap > 5_000 {
            return false;
        }
        let mean = sum / count;
        let spread = max_gap.saturating_sub(min_gap);
        spread <= (mean / 5).max(25)
    }

    fn snapshot(&self) -> Behavior {
        Behavior {
            recent_requests: self.requests,
            recent_4xx: self.errors_4xx,
            distinct_paths: u32::try_from(self.paths.len()).unwrap_or(u32::MAX),
            distinct_ja4: u32::try_from(self.ja4s.len()).unwrap_or(u32::MAX),
            distinct_user_agents: u32::try_from(self.uas.len()).unwrap_or(u32::MAX),
            uniform_cadence: self.uniform_cadence(),
            cookieless_burst: !self.ever_had_cookie && self.requests >= 15,
        }
    }
}

/// Non-cryptographic FNV-1a 64-bit hash used strictly for distinctness counting inside one window.
fn fnv1a(bytes: &[u8]) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    for &b in bytes {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

/// Bounded in-memory tracker of per-client request behavior.
#[derive(Debug, Default)]
pub struct BotTracker {
    clients: Mutex<HashMap<String, ClientState>>,
}

impl BotTracker {
    /// Records an incoming request for `client` and returns the updated behavioral summary.
    #[must_use]
    pub fn observe_request(
        &self,
        client: &str,
        now_ms: u64,
        path: &str,
        ja4: &str,
        user_agent: &str,
        has_cookie: bool,
    ) -> Behavior {
        let mut map = self.clients.lock().unwrap_or_else(PoisonError::into_inner);
        if !map.contains_key(client) && map.len() >= MAX_CLIENTS {
            evict_stale(&mut map, now_ms);
        }
        let state = map.entry(client.to_owned()).or_default();
        if state.window_start_ms == 0 || now_ms.saturating_sub(state.window_start_ms) >= WINDOW_MS {
            state.reset(now_ms);
        }
        state.last_seen_ms = now_ms;
        state.requests = state.requests.saturating_add(1);
        if has_cookie {
            state.ever_had_cookie = true;
        }
        if !path.is_empty() {
            ClientState::push_unique(&mut state.paths, fnv1a(path.as_bytes()));
        }
        if !ja4.is_empty() {
            ClientState::push_unique(&mut state.ja4s, fnv1a(ja4.as_bytes()));
        }
        if !user_agent.is_empty() {
            ClientState::push_unique(&mut state.uas, fnv1a(user_agent.as_bytes()));
        }
        if state.timestamps.len() >= MAX_TIMESTAMPS {
            state.timestamps.pop_front();
        }
        state.timestamps.push_back(now_ms);
        state.snapshot()
    }

    /// Records the response status for an already-tracked `client` (no-op if not tracked).
    pub fn observe_status(&self, client: &str, status: u16) {
        if !(400..=499).contains(&status) {
            return;
        }
        let mut map = self.clients.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(state) = map.get_mut(client) {
            state.errors_4xx = state.errors_4xx.saturating_add(1);
        }
    }
}

fn evict_stale(map: &mut HashMap<String, ClientState>, now_ms: u64) {
    map.retain(|_, s| now_ms.saturating_sub(s.last_seen_ms) < WINDOW_MS);
    if map.len() >= MAX_CLIENTS
        && let Some(oldest) = map
            .iter()
            .min_by_key(|(_, s)| s.last_seen_ms)
            .map(|(k, _)| k.clone())
    {
        map.remove(&oldest);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_uniform_cadence_error_ratio_and_rotation() {
        let tracker = BotTracker::default();
        let mut last = Behavior::default();
        for i in 0u64..16 {
            let path = format!("/item/{i}");
            let ja4 = if i % 2 == 0 { "t13d_a" } else { "t13d_b" };
            let ua = format!("UA/{}", i % 4);
            last = tracker.observe_request("198.51.100.7", 1_000 + i * 200, &path, ja4, &ua, false);
            if i < 10 {
                tracker.observe_status("198.51.100.7", 404);
            }
        }
        assert_eq!(last.recent_requests, 16);
        assert_eq!(last.recent_4xx, 10);
        assert_eq!(last.distinct_paths, 16);
        assert_eq!(last.distinct_ja4, 2);
        assert_eq!(last.distinct_user_agents, 4);
        assert!(last.uniform_cadence, "200 ms exact intervals are robotic");
        assert!(last.cookieless_burst);
    }

    #[test]
    fn human_jitter_and_window_rollover_do_not_trigger_uniform_cadence() {
        let tracker = BotTracker::default();
        let gaps = [120u64, 950, 310, 2_400, 180, 1_300, 620, 410];
        let mut now = 10_000u64;
        let mut last = Behavior::default();
        for (i, gap) in gaps.iter().enumerate() {
            now += gap;
            last =
                tracker.observe_request("203.0.113.5", now, "/page", "t13d_chrome", "Chrome", true);
            if i == 0 {
                tracker.observe_status("203.0.113.5", 200);
            }
        }
        assert!(!last.uniform_cadence);
        assert!(!last.cookieless_burst);
        assert_eq!(last.recent_4xx, 0);

        // After 60 seconds the sliding window resets cleanly.
        let reset = tracker.observe_request(
            "203.0.113.5",
            now + WINDOW_MS + 1,
            "/page",
            "t13d_chrome",
            "Chrome",
            true,
        );
        assert_eq!(reset.recent_requests, 1);
    }
}
