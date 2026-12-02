//! UTC timestamps with millisecond precision, stored as RFC 3339 text (portable, ADR-0003).

use time::format_description::well_known::Rfc3339;
use time::{Duration, OffsetDateTime};

/// Current UTC time truncated to milliseconds, so that stored and in-memory values are identical
/// (the audit hash chain depends on it).
#[must_use]
pub fn now() -> OffsetDateTime {
    let now = OffsetDateTime::now_utc();
    now.replace_nanosecond(now.nanosecond() / 1_000_000 * 1_000_000)
        .unwrap_or(now)
}

/// Formats a timestamp for storage: UTC, always three fractional digits
/// (`2026-11-22T14:37:31.290Z`). The fixed width keeps SQL text comparisons (`expires_at > ?`) and
/// ordering chronological; RFC 3339 output of `time` drops trailing zeros (`.29Z`, `31Z`), which
/// sorts wrong.
#[must_use]
pub fn format(at: OffsetDateTime) -> String {
    let at = at.to_offset(time::UtcOffset::UTC);
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}Z",
        at.year(),
        u8::from(at.month()),
        at.day(),
        at.hour(),
        at.minute(),
        at.second(),
        at.millisecond()
    )
}

/// Parses a stored timestamp.
///
/// # Errors
///
/// Returns an error if the text is not RFC 3339.
pub fn parse(text: &str) -> Result<OffsetDateTime, time::error::Parse> {
    OffsetDateTime::parse(text, &Rfc3339)
}

/// Shorthand for durations in hours.
#[must_use]
pub const fn hours(h: i64) -> Duration {
    Duration::hours(h)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn storage_format_is_fixed_width_and_sorts_chronologically() {
        let base = parse("2026-11-22T14:37:31Z").unwrap();
        let texts: Vec<String> = [0, 290, 298, 1000]
            .into_iter()
            .map(|ms| format(base + Duration::milliseconds(ms)))
            .collect();
        assert_eq!(texts[0], "2026-11-22T14:37:31.000Z");
        assert_eq!(texts[1], "2026-11-22T14:37:31.290Z");
        assert!(texts.windows(2).all(|w| w[0] < w[1]), "{texts:?}");
        for text in &texts {
            assert_eq!(format(parse(text).unwrap()), *text);
        }
    }
}
