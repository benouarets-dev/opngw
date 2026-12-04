//! Cron expressions of `triggers.cron` (ADR-0087): five fields (minute, hour, day of month,
//! month, day of week), evaluated in UTC, with `*`, numbers, ranges, lists and steps. As in
//! classic cron, when both day fields are restricted a day matches if either matches; day of
//! week 0 and 7 are Sunday.

/// A parsed cron expression.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Schedule {
    minutes: u64,
    hours: u32,
    days: u32,
    months: u16,
    weekdays: u8,
    any_day: bool,
    any_weekday: bool,
}

const RANGES: [(u32, u32); 5] = [(0, 59), (0, 23), (1, 31), (1, 12), (0, 7)];
/// How far [`Schedule::next`] looks ahead: eight years, so that a 29th of February on a given
/// weekday is found.
pub const NEXT_DAYS: i64 = 8 * 366;

/// The bits a field selects, and whether it is `*`.
fn field(text: &str, (min, max): (u32, u32)) -> Option<(u64, bool)> {
    let mut bits = 0u64;
    for part in text.split(',') {
        let (range, step) = match part.split_once('/') {
            Some((range, step)) => match step.parse::<u32>() {
                Ok(step) if (1..=max).contains(&step) => (range, Some(step)),
                _ => return None,
            },
            None => (part, None),
        };
        let number = |s: &str| s.parse::<u32>().ok().filter(|n| (min..=max).contains(n));
        let (from, to) = match range.split_once('-') {
            _ if range == "*" => (min, max),
            Some((from, to)) => match (number(from), number(to)) {
                (Some(a), Some(b)) if a <= b => (a, b),
                _ => return None,
            },
            None if step.is_none() => {
                let n = number(range)?;
                (n, n)
            }
            None => return None,
        };
        let step = step.unwrap_or(1) as usize;
        for value in (from..=to).step_by(step) {
            bits |= 1u64 << value;
        }
    }
    Some((bits, text == "*"))
}

impl Schedule {
    /// Parses five fields separated by white space; `None` if the expression is not valid.
    #[must_use]
    pub fn parse(expression: &str) -> Option<Self> {
        let fields: Vec<&str> = expression.split_whitespace().collect();
        if fields.len() != 5 {
            return None;
        }
        let (minutes, _) = field(fields[0], RANGES[0])?;
        let (hours, _) = field(fields[1], RANGES[1])?;
        let (days, any_day) = field(fields[2], RANGES[2])?;
        let (months, _) = field(fields[3], RANGES[3])?;
        let (mut weekdays, any_weekday) = field(fields[4], RANGES[4])?;
        if weekdays & (1 << 7) != 0 {
            weekdays |= 1;
        }
        Some(Self {
            minutes,
            hours: u32::try_from(hours).ok()?,
            days: u32::try_from(days).ok()?,
            months: u16::try_from(months).ok()?,
            weekdays: u8::try_from(weekdays & 0x7f).ok()?,
            any_day,
            any_weekday,
        })
    }

    /// Whether the schedule fires in the minute that contains `unix_seconds` (UTC).
    #[must_use]
    pub fn matches(&self, unix_seconds: i64) -> bool {
        let minutes = unix_seconds.div_euclid(60);
        self.fires_on(minutes.div_euclid(1440)) && self.fires_at(minutes.rem_euclid(1440))
    }

    /// Whether the schedule fires on the day `days` after 1970-01-01.
    fn fires_on(&self, days: i64) -> bool {
        // 1970-01-01 was a Thursday.
        let weekday = (days + 4).rem_euclid(7);
        let (_, month, day) = civil(days);
        let day_ok = self.days & (1 << day) != 0;
        let weekday_ok = self.weekdays & (1 << weekday) != 0;
        let date_ok = match (self.any_day, self.any_weekday) {
            (true, true) => true,
            (true, false) => weekday_ok,
            (false, true) => day_ok,
            (false, false) => day_ok || weekday_ok,
        };
        self.months & (1 << month) != 0 && date_ok
    }

    /// Whether the schedule fires in minute `minute` (0–1439) of a day it fires on.
    fn fires_at(&self, minute: i64) -> bool {
        self.minutes & (1 << minute.rem_euclid(60)) != 0 && self.hours & (1 << (minute / 60)) != 0
    }

    /// The first minute (as unix seconds, a multiple of 60) after `after` in which the schedule
    /// fires, looking at most [`NEXT_DAYS`] ahead; `None` when it never fires (`0 0 30 2 *`).
    #[must_use]
    pub fn next(&self, after: i64) -> Option<i64> {
        let first = after.div_euclid(60) + 1;
        let first_day = first.div_euclid(1440);
        (first_day..first_day + NEXT_DAYS)
            .filter(|day| self.fires_on(*day))
            .find_map(|day| {
                let start = if day == first_day {
                    first.rem_euclid(1440)
                } else {
                    0
                };
                (start..1440)
                    .find(|minute| self.fires_at(*minute))
                    .map(|minute| (day * 1440 + minute) * 60)
            })
    }

    /// The newest minute (as unix seconds, a multiple of 60) in `(after, until]` in which the
    /// schedule fires, looking back at most `limit` minutes from `until`.
    #[must_use]
    pub fn latest(&self, after: i64, until: i64, limit: u32) -> Option<i64> {
        let mut minute = until.div_euclid(60) * 60;
        for _ in 0..=limit {
            if minute <= after {
                return None;
            }
            if self.matches(minute) {
                return Some(minute);
            }
            minute -= 60;
        }
        None
    }
}

/// Year, month (1–12) and day (1–31) of a day count since 1970-01-01 (Howard Hinnant's
/// `civil_from_days`).
fn civil(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    (
        year,
        u32::try_from(month).unwrap_or(1),
        u32::try_from(day).unwrap_or(1),
    )
}

#[cfg(test)]
mod tests {

    #[test]
    fn next_fires_are_found_ahead() {
        let next = |expression: &str, after: i64| Schedule::parse(expression).unwrap().next(after);
        let quarter = Schedule::parse("*/15 * * * *").unwrap();
        assert_eq!(
            quarter.next(at(2026, 12, 4, 10, 7) + 30),
            Some(at(2026, 12, 4, 10, 15))
        );
        // Strictly after: a fire in the minute itself is not the next one.
        assert_eq!(
            quarter.next(at(2026, 12, 4, 10, 15)),
            Some(at(2026, 12, 4, 10, 30))
        );
        assert_eq!(
            next("0 3 * * *", at(2026, 12, 4, 3, 0) + 1),
            Some(at(2026, 12, 5, 3, 0))
        );
        assert_eq!(
            next("0 0 29 2 *", at(2026, 12, 4, 0, 0)),
            Some(at(2028, 2, 29, 0, 0))
        );
        // 2026-12-07 is a Monday.
        assert_eq!(
            next("30 9 * * 1", at(2026, 12, 4, 0, 0)),
            Some(at(2026, 12, 7, 9, 30))
        );
        assert_eq!(next("0 0 30 2 *", at(2026, 12, 4, 0, 0)), None);
    }

    use super::*;

    /// Unix seconds of a UTC time.
    fn at(year: i64, month: i64, day: i64, hour: i64, minute: i64) -> i64 {
        // Days from civil (inverse of `civil`).
        let y = if month <= 2 { year - 1 } else { year };
        let era = y.div_euclid(400);
        let yoe = y - era * 400;
        let mp = (month + 9) % 12;
        let doy = (153 * mp + 2) / 5 + day - 1;
        let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
        let days = era * 146_097 + doe - 719_468;
        days * 86_400 + hour * 3600 + minute * 60
    }

    #[test]
    fn fields_select_minutes_hours_and_days() {
        let every_quarter = Schedule::parse("*/15 * * * *").unwrap();
        assert!(every_quarter.matches(at(2026, 12, 4, 10, 45) + 59));
        assert!(!every_quarter.matches(at(2026, 12, 4, 10, 46)));
        let nightly = Schedule::parse("0 3 * * *").unwrap();
        assert!(nightly.matches(at(2026, 2, 28, 3, 0)));
        assert!(!nightly.matches(at(2026, 2, 28, 4, 0)));
        // 2026-12-06 is a Sunday: 0 and 7 both name it.
        for sunday in ["0 12 * * 0", "0 12 * * 7", "0 12 * * 6-7"] {
            assert!(
                Schedule::parse(sunday)
                    .unwrap()
                    .matches(at(2026, 12, 6, 12, 0)),
                "{sunday}"
            );
        }
        assert!(
            !Schedule::parse("0 12 * * 1-5")
                .unwrap()
                .matches(at(2026, 12, 6, 12, 0))
        );
        // Both day fields restricted: either matches.
        let either = Schedule::parse("0 0 1 * 1").unwrap();
        assert!(either.matches(at(2026, 12, 1, 0, 0))); // a Tuesday, the 1st
        assert!(either.matches(at(2026, 12, 7, 0, 0))); // a Monday
        assert!(!either.matches(at(2026, 12, 8, 0, 0)));
        let leap = Schedule::parse("30 6 29 2 *").unwrap();
        assert!(leap.matches(at(2028, 2, 29, 6, 30)));
        let lists = Schedule::parse("5,10-12/2 * * 1,6 *").unwrap();
        assert!(lists.matches(at(2026, 6, 1, 0, 12)));
        assert!(!lists.matches(at(2026, 6, 1, 0, 11)));
        assert!(!lists.matches(at(2026, 7, 1, 0, 12)));
    }

    #[test]
    fn invalid_expressions_are_refused() {
        for bad in [
            "* * * *",
            "60 * * * *",
            "5/10 * * * *",
            "1-0 * * * *",
            "* * * * 8",
            "a * * * *",
            "*/0 * * * *",
        ] {
            assert!(Schedule::parse(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn the_latest_fire_in_a_window() {
        let hourly = Schedule::parse("0 * * * *").unwrap();
        let now = at(2026, 12, 4, 10, 3) + 20;
        assert_eq!(
            hourly.latest(now - 600, now, 5),
            Some(at(2026, 12, 4, 10, 0))
        );
        assert_eq!(hourly.latest(at(2026, 12, 4, 10, 0), now, 5), None);
        assert_eq!(hourly.latest(now - 600, now, 2), None);
    }
}
