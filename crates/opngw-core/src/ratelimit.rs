//! Rate limiting rules of a route (PLAN §5.6, ADR-0015).

use serde::{Deserialize, Serialize};

/// Most rules per route.
pub const MAX_RULES: usize = 5;
/// Largest window (one day); longer periods are quotas, which need central counting.
pub const MAX_WINDOW_SECONDS: u32 = 86_400;
/// Largest number of requests per window.
pub const MAX_REQUESTS: u32 = 10_000_000;

/// What a rule counts per.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RateKey {
    /// Client address (IPv6 per /64 prefix); checked before authentication.
    Ip,
    /// Authenticated credential (API key or OAuth client); per address without one.
    Credential,
    /// All callers of the route together (protects the target); checked before authentication.
    Route,
}

impl RateKey {
    /// Name in headers and metrics.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ip => "ip",
            Self::Credential => "credential",
            Self::Route => "route",
        }
    }
}

/// At most `requests` requests per `window_seconds` and key (sliding window).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RateLimit {
    /// Counting key.
    pub key: RateKey,
    /// Allowed requests per window.
    pub requests: u32,
    /// Window length in seconds.
    pub window_seconds: u32,
}

/// Checks the rules of one route.
///
/// # Errors
///
/// Returns a message for the first invalid rule.
pub fn validate(rules: &[RateLimit]) -> Result<(), String> {
    if rules.len() > MAX_RULES {
        return Err(format!("at most {MAX_RULES} rate limits per route"));
    }
    for rule in rules {
        if rule.requests == 0 || rule.requests > MAX_REQUESTS {
            return Err(format!("rate limit requests must be 1–{MAX_REQUESTS}"));
        }
        if rule.window_seconds == 0 || rule.window_seconds > MAX_WINDOW_SECONDS {
            return Err(format!(
                "rate limit window must be 1–{MAX_WINDOW_SECONDS} seconds"
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(requests: u32, window_seconds: u32) -> RateLimit {
        RateLimit {
            key: RateKey::Ip,
            requests,
            window_seconds,
        }
    }

    #[test]
    fn bounds_are_enforced() {
        assert!(validate(&[rule(100, 60)]).is_ok());
        assert!(validate(&[rule(0, 60)]).is_err());
        assert!(validate(&[rule(1, 0)]).is_err());
        assert!(validate(&[rule(1, MAX_WINDOW_SECONDS + 1)]).is_err());
        assert!(validate(&[rule(1, 1); MAX_RULES + 1]).is_err());
    }

    #[test]
    fn serializes_as_snake_case() {
        let text = serde_json::to_string(&RateLimit {
            key: RateKey::Credential,
            requests: 5,
            window_seconds: 1,
        })
        .unwrap();
        assert_eq!(
            text,
            r#"{"key":"credential","requests":5,"window_seconds":1}"#
        );
    }
}

/// Calendar period of a quota (UTC).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuotaPeriod {
    /// UTC day.
    Day,
    /// UTC calendar month.
    Month,
}

/// At most `requests` requests per calendar period and key, counted across all gateways by the
/// control plane. Gateways report their counts every few seconds, so with several gateways a quota
/// can be exceeded by the traffic of those seconds (a soft limit).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Quota {
    /// Counting key (usually `credential`).
    pub key: RateKey,
    /// Allowed requests per period.
    pub requests: u64,
    /// Period.
    pub period: QuotaPeriod,
}

/// Upper bound of quotas per route.
pub const MAX_QUOTAS: usize = 3;
/// Upper bound of requests per quota period.
pub const MAX_QUOTA_REQUESTS: u64 = 1_000_000_000_000;

/// Checks the quotas of one route.
///
/// # Errors
///
/// Returns a message for the first invalid quota.
pub fn validate_quotas(quotas: &[Quota]) -> Result<(), String> {
    if quotas.len() > MAX_QUOTAS {
        return Err(format!("at most {MAX_QUOTAS} quotas per route"));
    }
    if quotas
        .iter()
        .any(|q| q.requests == 0 || q.requests > MAX_QUOTA_REQUESTS)
    {
        return Err(format!("quota requests must be 1–{MAX_QUOTA_REQUESTS}"));
    }
    Ok(())
}

/// `(year, month, day)` of a day number since 1970-01-01 (H. Hinnant's `civil_from_days`).
fn civil(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    // Both are within 1–31 and 1–12 by construction.
    let day = u32::try_from(doy - (153 * mp + 2) / 5 + 1).unwrap_or(1);
    let month = u32::try_from(if mp < 10 { mp + 3 } else { mp - 9 }).unwrap_or(1);
    let year = yoe + era * 400 + i64::from(month <= 2);
    (year, month, day)
}

/// Day number of `(year, month, 1)` (H. Hinnant's `days_from_civil`).
const fn first_of_month(year: i64, month: u32) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let m = month as i64;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

impl QuotaPeriod {
    /// Label of the period containing `unix_seconds` (`2026-11-22` or `2026-11`) and the seconds
    /// until it ends (at least 1).
    #[must_use]
    pub fn current(self, unix_seconds: u64) -> (String, u64) {
        let secs = i64::try_from(unix_seconds).unwrap_or(i64::MAX);
        let days = secs.div_euclid(86_400);
        let (year, month, day) = civil(days);
        match self {
            Self::Day => {
                let end = (days + 1) * 86_400;
                (
                    format!("{year:04}-{month:02}-{day:02}"),
                    (end - secs).max(1).unsigned_abs(),
                )
            }
            Self::Month => {
                let (ny, nm) = if month == 12 {
                    (year + 1, 1)
                } else {
                    (year, month + 1)
                };
                let end = first_of_month(ny, nm) * 86_400;
                (
                    format!("{year:04}-{month:02}"),
                    (end - secs).max(1).unsigned_abs(),
                )
            }
        }
    }

    /// Name for headers and logs.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Day => "day",
            Self::Month => "month",
        }
    }
}

#[cfg(test)]
mod quota_tests {
    use super::*;

    #[test]
    fn periods_follow_the_utc_calendar() {
        // 2026-11-22T21:30:00Z
        let t = 1_795_383_000;
        assert_eq!(QuotaPeriod::Day.current(t), ("2026-11-22".into(), 9_000));
        let (label, left) = QuotaPeriod::Month.current(t);
        assert_eq!(label, "2026-11");
        assert_eq!(left, 8 * 86_400 + 9_000, "until 2026-12-01");
        // Leap day and year end.
        assert_eq!(QuotaPeriod::Day.current(1_709_164_800).0, "2024-02-29");
        assert_eq!(
            QuotaPeriod::Month.current(1_798_761_599),
            ("2026-12".into(), 1)
        );
        assert!(
            validate_quotas(&[Quota {
                key: RateKey::Credential,
                requests: 0,
                period: QuotaPeriod::Day
            }])
            .is_err()
        );
    }
}
