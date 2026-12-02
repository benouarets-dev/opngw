//! Counters of the spam heuristics (PLAN §5.6) on this node: identical bodies to the same path,
//! bursts of bodies from one client and the reputation of clients that already triggered security
//! findings. Fixed windows, bounded memory; counts are per node (like rate limits until M6).

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use opngw_core::firewall::SpamConfig;
use opngw_waf::managed::Body;

/// Window of the duplicate check.
const DUPLICATE_WINDOW: Duration = Duration::from_mins(10);
/// Window of the burst check.
const BURST_WINDOW: Duration = Duration::from_mins(1);
/// How long findings count against a client.
const REPUTATION_WINDOW: Duration = Duration::from_hours(1);
/// Findings within the window after which a client's bodies are treated as spam.
pub const REPUTATION_LIMIT: u32 = 5;
/// Counters kept at most; expired ones are dropped first, then all.
const MAX_COUNTERS: usize = 200_000;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum Key {
    Duplicate(String, String, u64),
    Burst(String, IpAddr),
    Reputation(IpAddr),
}

impl Key {
    const fn window(&self) -> Duration {
        match self {
            Self::Duplicate(..) => DUPLICATE_WINDOW,
            Self::Burst(..) => BURST_WINDOW,
            Self::Reputation(_) => REPUTATION_WINDOW,
        }
    }
}

/// A spam finding: rule and location (for security events and exceptions).
pub type Finding = (&'static str, String);

/// Spam counters of the node.
#[derive(Debug, Default)]
pub struct Spam {
    counters: Mutex<HashMap<Key, (u32, Instant)>>,
}

impl Spam {
    /// Adds `by` to a counter and returns the count in its current window.
    fn count(&self, key: Key, by: u32, now: Instant) -> u32 {
        let mut counters = self.counters.lock().unwrap_or_else(PoisonError::into_inner);
        if counters.len() >= MAX_COUNTERS {
            counters.retain(|k, (_, start)| now.duration_since(*start) < k.window());
            if counters.len() >= MAX_COUNTERS {
                counters.clear();
            }
        }
        let window = key.window();
        let entry = counters.entry(key).or_insert((0, now));
        if now.duration_since(entry.1) >= window {
            *entry = (0, now);
        }
        entry.0 = entry.0.saturating_add(by);
        entry.0
    }

    /// Records a security finding of a client (blocked request or spam).
    pub fn note(&self, client: IpAddr) {
        self.count(Key::Reputation(client), 1, Instant::now());
    }

    /// Checks a body; `client` is the counting key of the client address.
    #[must_use]
    pub fn check(
        &self,
        config: &SpamConfig,
        (tenant, path, client): (&str, &str, IpAddr),
        body: &Body<'_>,
        raw: &[u8],
    ) -> Vec<Finding> {
        let now = Instant::now();
        let mut findings = Vec::new();
        if let Some(field) = opngw_waf::spam::honeypot(body, &config.honeypots) {
            findings.push(("spam.honeypot", format!("body:{field}")));
        }
        if config.duplicates > 0 {
            let key = Key::Duplicate(
                tenant.to_owned(),
                path.to_owned(),
                opngw_waf::spam::fingerprint(raw),
            );
            if self.count(key, 1, now) > config.duplicates {
                findings.push(("spam.duplicate", "body".to_owned()));
            }
        }
        if config.bursts > 0
            && self.count(Key::Burst(tenant.to_owned(), client), 1, now) > config.bursts
        {
            findings.push(("spam.burst", "client".to_owned()));
        }
        if self.count(Key::Reputation(client), 0, now) >= REPUTATION_LIMIT {
            findings.push(("spam.reputation", "client".to_owned()));
        }
        findings
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config() -> SpamConfig {
        SpamConfig {
            enabled: true,
            honeypots: vec!["website".into()],
            duplicates: 2,
            bursts: 3,
        }
    }

    #[test]
    fn duplicates_bursts_honeypots_and_reputation() {
        let spam = Spam::default();
        let (a, b): (IpAddr, IpAddr) = (
            "203.0.113.1".parse().unwrap(),
            "203.0.113.2".parse().unwrap(),
        );
        let form = "comment=Buy+cheap";
        let check = |client, path, body: &str| {
            spam.check(
                &config(),
                ("t1", path, client),
                &Body::Form(body),
                body.as_bytes(),
            )
            .into_iter()
            .map(|f| f.0)
            .collect::<Vec<_>>()
        };
        // The same body from two clients: the third one is a duplicate, other paths count apart.
        assert_eq!(check(a, "/comments", form), Vec::<&str>::new());
        assert_eq!(check(b, "/comments", form), Vec::<&str>::new());
        assert_eq!(check(b, "/comments", form), ["spam.duplicate"]);
        assert_eq!(check(b, "/contact", form), Vec::<&str>::new());
        // Client b sent its fourth body within a minute: burst.
        assert_eq!(check(b, "/other", "x=1"), ["spam.burst"]);
        assert_eq!(
            check(a, "/x", "website=http%3A%2F%2Fspam"),
            ["spam.honeypot"]
        );
        // Earlier findings of a client lower its reputation.
        for _ in 0..REPUTATION_LIMIT {
            spam.note(a);
        }
        assert_eq!(check(a, "/y", "z=1"), ["spam.reputation"]);
    }
}
