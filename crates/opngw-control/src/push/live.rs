//! Live Activities of sign-in requests (ADR-0163 addendum "Live Activity"): the payloads sent to
//! APNs directly, the bodies for the relay, and the per-token rate limits. A Live Activity names
//! the console's surface and host, the deadline and the status: never the account, the numbers
//! or the browser's address.

use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use time::OffsetDateTime;

/// The Swift `ActivityAttributes` type the apps declare.
pub const ATTRIBUTES_TYPE: &str = "SignInActivity";
/// How long an ended activity stays on the lock screen.
pub const DISMISS_AFTER: time::Duration = time::Duration::seconds(30);

/// What happens to a sign-in request's Live Activity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LiveEvent<'a> {
    /// A new request: started with the push-to-start token.
    Start {
        /// `console` or `platform`.
        surface: &'a str,
        /// The console's host name.
        host: &'a str,
        /// The request's deadline.
        expires_at: OffsetDateTime,
    },
    /// The request was answered or expired: ended with the activity token.
    End {
        /// The final status.
        status: Outcome,
        /// The request's deadline.
        expires_at: OffsetDateTime,
    },
}

/// The final status of a request, a fixed set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// Approved in the app.
    Approved,
    /// Denied (or a wrong number).
    Denied,
    /// Not answered in time.
    Expired,
}

impl Outcome {
    /// The wire name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Approved => "approved",
            Self::Denied => "denied",
            Self::Expired => "expired",
        }
    }
}

impl LiveEvent<'_> {
    /// The relay's token kind for this event: the push-to-start token starts, the activity token
    /// ends (the relay answers `400 kind_mismatch` otherwise).
    #[must_use]
    pub const fn kind(&self) -> &'static str {
        match self {
            Self::Start { .. } => "liveactivity_start",
            Self::End { .. } => "liveactivity_update",
        }
    }

    const fn name(&self) -> &'static str {
        match self {
            Self::Start { .. } => "start",
            Self::End { .. } => "end",
        }
    }

    const fn expires_at(&self) -> OffsetDateTime {
        match self {
            Self::Start { expires_at, .. } | Self::End { expires_at, .. } => *expires_at,
        }
    }
}

/// The APNs payload (`apns-push-type: liveactivity`, topic `<bundle>.push-type.liveactivity`).
#[must_use]
pub fn apns_payload(event: &LiveEvent<'_>, now: OffsetDateTime) -> Value {
    let expires = event.expires_at().unix_timestamp();
    match event {
        LiveEvent::Start { surface, host, .. } => json!({
            "aps": {
                "timestamp": now.unix_timestamp(),
                "event": "start",
                "attributes-type": ATTRIBUTES_TYPE,
                "attributes": { "surface": surface, "host": host },
                "content-state": { "expires_at": expires, "status": "pending" },
                "stale-date": expires,
                "alert": { "title": "opngw", "body": "New activity" },
            }
        }),
        LiveEvent::End { status, .. } => json!({
            "aps": {
                "timestamp": now.unix_timestamp(),
                "event": "end",
                "content-state": { "expires_at": expires, "status": status.as_str() },
                "dismissal-date": (now + DISMISS_AFTER).unix_timestamp(),
            }
        }),
    }
}

/// The relay's `POST /v1/push` body: the token, its kind, the event and the deadline (and the
/// final status); the relay builds a fixed payload without any host.
#[must_use]
pub fn relay_body(token: &str, event: &LiveEvent<'_>) -> Value {
    let mut body = json!({
        "relay_token": token,
        "kind": event.kind(),
        "event": event.name(),
        "expires_at": event.expires_at().unix_timestamp(),
    });
    if let LiveEvent::End { status, .. } = event {
        body["status"] = json!(status.as_str());
    }
    body
}

/// Starts per push-to-start token, and updates or ends per activity token, in a sliding window.
#[derive(Debug, Default)]
pub struct Limiter {
    sent: Mutex<HashMap<(String, bool), VecDeque<Instant>>>,
}

/// Starts per token in [`START_WINDOW`].
pub const START_LIMIT: usize = 5;
/// The window of [`START_LIMIT`] (the challenge limit's).
pub const START_WINDOW: Duration = Duration::from_mins(10);
/// Updates and ends per token in [`UPDATE_WINDOW`].
pub const UPDATE_LIMIT: usize = 10;
/// The window of [`UPDATE_LIMIT`].
pub const UPDATE_WINDOW: Duration = Duration::from_mins(1);

impl Limiter {
    /// Whether `event` may go to `token` now; counts it if so.
    ///
    /// # Panics
    ///
    /// If the lock was poisoned by a panic elsewhere.
    pub fn allow(&self, token: &str, event: &LiveEvent<'_>, now: Instant) -> bool {
        let start = matches!(event, LiveEvent::Start { .. });
        let (limit, window) = if start {
            (START_LIMIT, START_WINDOW)
        } else {
            (UPDATE_LIMIT, UPDATE_WINDOW)
        };
        #[allow(clippy::unwrap_used)] // a poisoned lock means a panic elsewhere already
        let mut sent = self.sent.lock().unwrap();
        sent.retain(|_, times| {
            times
                .back()
                .is_some_and(|last| now.duration_since(*last) < START_WINDOW)
        });
        let times = sent.entry((token.to_owned(), start)).or_default();
        while times
            .front()
            .is_some_and(|t| now.duration_since(*t) >= window)
        {
            times.pop_front();
        }
        if times.len() >= limit {
            return false;
        }
        times.push_back(now);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(seconds: i64) -> OffsetDateTime {
        OffsetDateTime::from_unix_timestamp(seconds).unwrap()
    }

    #[test]
    fn the_start_names_surface_host_and_deadline_only() {
        let start = LiveEvent::Start {
            surface: "console",
            host: "console.example.com",
            expires_at: at(1_000_120),
        };
        let payload = apns_payload(&start, at(1_000_000));
        assert_eq!(
            payload,
            json!({ "aps": {
                "timestamp": 1_000_000,
                "event": "start",
                "attributes-type": "SignInActivity",
                "attributes": { "surface": "console", "host": "console.example.com" },
                "content-state": { "expires_at": 1_000_120, "status": "pending" },
                "stale-date": 1_000_120,
                "alert": { "title": "opngw", "body": "New activity" },
            }})
        );
        let text = payload.to_string();
        for private in ["@", "number", "ip", "account", "email"] {
            assert!(!text.contains(private), "{private} in {text}");
        }
    }

    #[test]
    fn the_end_carries_the_status_and_dismisses_after_30_seconds() {
        for status in [Outcome::Approved, Outcome::Denied, Outcome::Expired] {
            let end = LiveEvent::End {
                status,
                expires_at: at(1_000_120),
            };
            let payload = apns_payload(&end, at(1_000_050));
            assert_eq!(payload["aps"]["event"], "end");
            assert_eq!(payload["aps"]["content-state"]["status"], status.as_str());
            assert_eq!(payload["aps"]["dismissal-date"], 1_000_080);
            assert!(payload["aps"].get("attributes").is_none());
        }
    }

    #[test]
    fn relay_bodies_name_the_kind_of_each_event_and_no_host() {
        let start = LiveEvent::Start {
            surface: "platform",
            host: "platform.example.com",
            expires_at: at(1_000_120),
        };
        assert_eq!(
            relay_body("start-token", &start),
            json!({ "relay_token": "start-token", "kind": "liveactivity_start",
                    "event": "start", "expires_at": 1_000_120 })
        );
        let end = LiveEvent::End {
            status: Outcome::Denied,
            expires_at: at(1_000_120),
        };
        assert_eq!(
            relay_body("activity-token", &end),
            json!({ "relay_token": "activity-token", "kind": "liveactivity_update",
                    "event": "end", "expires_at": 1_000_120, "status": "denied" })
        );
    }

    #[test]
    fn tokens_are_rate_limited_per_kind() {
        let limiter = Limiter::default();
        let now = Instant::now();
        let start = LiveEvent::Start {
            surface: "console",
            host: "h",
            expires_at: at(0),
        };
        let end = LiveEvent::End {
            status: Outcome::Expired,
            expires_at: at(0),
        };
        assert!((0..5).all(|_| limiter.allow("t", &start, now)));
        assert!(!limiter.allow("t", &start, now));
        assert!(limiter.allow("t", &start, now + START_WINDOW));
        assert!(limiter.allow("other", &start, now));
        assert!((0..10).all(|_| limiter.allow("t", &end, now)));
        assert!(!limiter.allow("t", &end, now + Duration::from_secs(30)));
        assert!(limiter.allow("t", &end, now + UPDATE_WINDOW));
    }
}
