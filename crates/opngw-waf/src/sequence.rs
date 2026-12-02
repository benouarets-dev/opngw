//! Multi-step abuse sequence detection (PLAN §5.8, M11).
//!
//! Pure, bounded matching of ordered request sequences within a sliding time window (e.g.
//! repeated failed logins followed by sensitive endpoint access, or recon followed by destructive
//! calls). Evaluates in `O(steps * trail_len)` with small fixed caps.

/// One completed prior request in a client's sliding trail.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrailEvent {
    /// Unix timestamp in seconds when the request completed.
    pub at_secs: u64,
    /// Uppercase HTTP method.
    pub method: String,
    /// Normalized route path (without version segment).
    pub path: String,
    /// HTTP response status code returned to the client.
    pub status: u16,
}

/// One step of an abuse sequence rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Step {
    /// Uppercase HTTP method, or empty / `"*"` for any method.
    pub method: String,
    /// Path prefix (starts with `/`).
    pub path_prefix: String,
    /// Optional status code required on prior steps (`None` = any status).
    pub status: Option<u16>,
}

impl Step {
    fn matches_incoming(&self, method: &str, path: &str) -> bool {
        let method_ok = self.method.is_empty()
            || self.method == "*"
            || self.method.eq_ignore_ascii_case(method);
        method_ok && path.starts_with(self.path_prefix.as_str())
    }

    fn matches_event(&self, event: &TrailEvent) -> bool {
        self.matches_incoming(&event.method, &event.path)
            && self.status.is_none_or(|code| event.status == code)
    }
}

/// Compiled abuse sequence rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule {
    /// Rule identifier.
    pub id: String,
    /// Ordered steps (`steps.len() >= 2`).
    pub steps: Vec<Step>,
    /// Sliding window length in seconds.
    pub window_seconds: u32,
}

/// Returns `true` if the incoming `(now_secs, method, path)` completes `rule` given the client's
/// chronological `trail` of completed prior requests.
///
/// The final step in `rule.steps` must match the incoming request; all preceding steps must appear
/// in chronological order inside `trail` within `[now_secs - window_seconds, now_secs]`.
#[must_use]
pub fn matches_sequence(
    rule: &Rule,
    trail: &[TrailEvent],
    now_secs: u64,
    method: &str,
    path: &str,
) -> bool {
    let Some((last, prior)) = rule.steps.split_last() else {
        return false;
    };
    if prior.is_empty() || !last.matches_incoming(method, path) {
        return false;
    }
    let cutoff = now_secs.saturating_sub(u64::from(rule.window_seconds));
    let mut step_idx = 0;
    for event in trail {
        if event.at_secs < cutoff {
            continue;
        }
        if prior[step_idx].matches_event(event) {
            step_idx += 1;
            if step_idx == prior.len() {
                return true;
            }
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event(at_secs: u64, method: &str, path: &str, status: u16) -> TrailEvent {
        TrailEvent {
            at_secs,
            method: method.into(),
            path: path.into(),
            status,
        }
    }

    #[test]
    fn matches_ordered_sequence_within_window_and_respects_status_and_expiry() {
        let rule = Rule {
            id: "cred-stuff-then-export".into(),
            steps: vec![
                Step {
                    method: "POST".into(),
                    path_prefix: "/auth/login".into(),
                    status: Some(401),
                },
                Step {
                    method: "POST".into(),
                    path_prefix: "/auth/login".into(),
                    status: Some(401),
                },
                Step {
                    method: "GET".into(),
                    path_prefix: "/api/export".into(),
                    status: None,
                },
            ],
            window_seconds: 60,
        };

        // Only 1 failed login so far -> does not match yet.
        let one = vec![event(100, "POST", "/auth/login", 401)];
        assert!(!matches_sequence(
            &rule,
            &one,
            110,
            "GET",
            "/api/export/users"
        ));

        // 2 failed logins within 60s -> matches on /api/export.
        let two = vec![
            event(100, "POST", "/auth/login", 401),
            event(105, "GET", "/health", 200),
            event(110, "POST", "/auth/login", 401),
        ];
        assert!(matches_sequence(
            &rule,
            &two,
            150,
            "GET",
            "/api/export/users"
        ));
        // Wrong incoming path -> no match.
        assert!(!matches_sequence(&rule, &two, 150, "GET", "/api/profile"));
        // Expired first event (165 - 60 = 105 > 100) -> no match.
        assert!(!matches_sequence(
            &rule,
            &two,
            165,
            "GET",
            "/api/export/users"
        ));
        // 200 login does not satisfy status: 401.
        let ok_logins = vec![
            event(100, "POST", "/auth/login", 200),
            event(110, "POST", "/auth/login", 200),
        ];
        assert!(!matches_sequence(
            &rule,
            &ok_logins,
            120,
            "GET",
            "/api/export"
        ));
    }
}
