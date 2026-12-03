//! `opngw logs` (ADR-0089, step 2): the output of the linked application's containers, read from
//! its runner through the console's endpoint, or the build output of its newest deployment.
//! `--follow` asks again every two seconds and shows only new lines.

use std::collections::HashSet;
use std::fmt::Write as _;
use std::io::Write;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use http::{Method, StatusCode};
use serde::{Deserialize, Serialize};

use crate::deploy::{self, Deployment};
use crate::project::Target;
use crate::{Error, write};

/// How often `--follow` asks for new lines.
const POLL: Duration = Duration::from_secs(2);

/// What `opngw logs` was asked for.
#[derive(Debug, Default)]
pub(crate) struct Request<'a> {
    pub environment: Option<&'a str>,
    pub component: Option<&'a str>,
    pub follow: bool,
    pub since: Option<&'a str>,
    pub build: bool,
    pub tail: u32,
    pub json: bool,
}

#[derive(Debug, Deserialize)]
struct Logs {
    lines: Vec<RawLine>,
}

#[derive(Debug, Deserialize)]
struct RawLine {
    replica: u32,
    stream: String,
    time: String,
    text: String,
}

/// A line of a component's output.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
pub(crate) struct Line {
    pub component: String,
    pub replica: u32,
    pub stream: String,
    pub time: String,
    pub text: String,
}

#[derive(Debug, Deserialize)]
struct DeploymentPage {
    deployments: Vec<Deployment>,
}

/// Parses `--since`: a number with `s`, `m`, `h` or `d`.
pub(crate) fn duration(text: &str) -> Result<Duration, Error> {
    let text = text.trim();
    let invalid = || Error::Usage(format!("--since {text:?}: use e.g. 30s, 15m, 1h or 2d"));
    let unit = text.chars().last().ok_or_else(invalid)?;
    let factor = match unit {
        's' => 1,
        'm' => 60,
        'h' => 3600,
        'd' => 86_400,
        _ => return Err(invalid()),
    };
    let n: u64 = text[..text.len() - 1].parse().map_err(|_| invalid())?;
    Ok(Duration::from_secs(n.saturating_mul(factor)))
}

/// Seconds since 1970 of an RFC 3339 time (`2026-12-03T10:00:00.123Z`, `…+01:00`).
pub(crate) fn unix_seconds(text: &str) -> Option<i64> {
    let b = text.as_bytes();
    if b.len() < 19 || b[4] != b'-' || b[7] != b'-' || !matches!(b[10], b'T' | b't' | b' ') {
        return None;
    }
    let num = |range: std::ops::Range<usize>| -> Option<i64> { text.get(range)?.parse().ok() };
    let (year, month, day) = (num(0..4)?, num(5..7)?, num(8..10)?);
    let (hour, minute, second) = (num(11..13)?, num(14..16)?, num(17..19)?);
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    let mut rest = &text[19..];
    if let Some(fraction) = rest.strip_prefix('.') {
        rest = fraction.trim_start_matches(|c: char| c.is_ascii_digit());
    }
    let offset = match rest {
        "Z" | "z" => 0,
        _ if rest.len() == 6 && matches!(&rest[..1], "+" | "-") && &rest[3..4] == ":" => {
            let sign = if rest.starts_with('-') { -1 } else { 1 };
            sign * (rest[1..3].parse::<i64>().ok()? * 3600 + rest[4..6].parse::<i64>().ok()? * 60)
        }
        _ => return None,
    };
    // Days from civil (Howard Hinnant).
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Some(days * 86_400 + hour * 3600 + minute * 60 + second - offset)
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

/// Lines of `batch` not shown yet: not in the previous batch and not older than the newest line
/// shown. Updates what was shown.
pub(crate) fn unseen(
    batch: Vec<Line>,
    shown: &mut HashSet<Line>,
    newest: &mut String,
) -> Vec<Line> {
    let fresh: Vec<Line> = batch
        .iter()
        .filter(|l| !shown.contains(*l) && l.time >= *newest)
        .cloned()
        .collect();
    if let Some(last) = batch.iter().map(|l| &l.time).max()
        && *last > *newest
    {
        newest.clone_from(last);
    }
    *shown = batch.into_iter().collect();
    fresh
}

/// `opngw logs`.
pub(crate) async fn logs(
    target: &Target,
    request: &Request<'_>,
    out: &mut dyn Write,
) -> Result<(), Error> {
    let environment = deploy::environment(request.environment, false, &target.app.environments)?;
    let since = request.since.map(duration).transpose()?;
    if request.build {
        return build(target, &environment, request, out).await;
    }
    let components: Vec<String> = match request.component {
        Some(c) => {
            if !target.app.components.iter().any(|x| x.name == c) {
                return Err(Error::Usage(format!(
                    "{} has no component {c:?}; it has: {}",
                    target.app.name,
                    names(target)
                )));
            }
            vec![c.to_owned()]
        }
        None => target
            .app
            .components
            .iter()
            .map(|c| c.name.clone())
            .collect(),
    };
    let mut shown = HashSet::new();
    let mut newest = String::new();
    let from = since.map(|d| now().saturating_sub(i64::try_from(d.as_secs()).unwrap_or(i64::MAX)));
    loop {
        let batch = fetch(target, &environment, &components, request.tail).await?;
        let mut lines = unseen(batch, &mut shown, &mut newest);
        if let Some(from) = from {
            lines.retain(|l| unix_seconds(&l.time).is_none_or(|t| t >= from));
        }
        print(&lines, request.json, components.len() > 1, out)?;
        if !request.follow {
            return Ok(());
        }
        tokio::time::sleep(POLL).await;
    }
}

fn names(target: &Target) -> String {
    target
        .app
        .components
        .iter()
        .map(|c| c.name.as_str())
        .collect::<Vec<_>>()
        .join(", ")
}

/// Recent lines of the components, oldest first. Components without running containers (a
/// workflow between runs) are left out when several are asked for.
async fn fetch(
    target: &Target,
    environment: &str,
    components: &[String],
    tail: u32,
) -> Result<Vec<Line>, Error> {
    let mut lines = Vec::new();
    for component in components {
        let path = format!(
            "{}/logs?environment={}&component={}&tail={}",
            target.base(),
            url::form_urlencoded::byte_serialize(environment.as_bytes()).collect::<String>(),
            url::form_urlencoded::byte_serialize(component.as_bytes()).collect::<String>(),
            tail.clamp(1, 1000)
        );
        let logs: Logs = match target.client.call(Method::GET, &path, None::<&()>).await {
            Ok(logs) => logs,
            Err(Error::Api(StatusCode::BAD_REQUEST, _)) if components.len() > 1 => continue,
            Err(Error::Api(StatusCode::NOT_FOUND, message)) => {
                return Err(Error::Usage(format!(
                    "{message}; run `opngw deploy --env {environment}` (build output: \
                     `opngw logs --build`)"
                )));
            }
            Err(e) => return Err(e),
        };
        lines.extend(logs.lines.into_iter().map(|l| Line {
            component: component.clone(),
            replica: l.replica,
            stream: l.stream,
            time: l.time,
            text: l.text,
        }));
    }
    lines.sort_by(|a, b| a.time.cmp(&b.time));
    Ok(lines)
}

fn print(lines: &[Line], json: bool, component: bool, out: &mut dyn Write) -> Result<(), Error> {
    let mut text = String::new();
    for line in lines {
        if json {
            let _ = writeln!(
                text,
                "{}",
                serde_json::to_string(line).map_err(|e| Error::Usage(e.to_string()))?
            );
        } else if component {
            let _ = writeln!(
                text,
                "{} {}#{} {}",
                line.time, line.component, line.replica, line.text
            );
        } else {
            let _ = writeln!(text, "{} #{} {}", line.time, line.replica, line.text);
        }
    }
    write(out, &text)?;
    let _ = out.flush();
    Ok(())
}

/// Build output of the environment's newest deployment; with `--follow` until it ends.
async fn build(
    target: &Target,
    environment: &str,
    request: &Request<'_>,
    out: &mut dyn Write,
) -> Result<(), Error> {
    let base = format!("{}/deployments", target.base());
    let page: DeploymentPage = target
        .client
        .call(Method::GET, &format!("{base}?limit=50"), None::<&()>)
        .await?;
    let newest = page
        .deployments
        .into_iter()
        .find(|d| d.environment == environment)
        .ok_or_else(|| {
            Error::Usage(format!(
                "{environment} has no deployments yet; run `opngw deploy --env {environment}`"
            ))
        })?;
    let path = format!("{base}/{}", newest.id);
    if request.follow && !deploy::finished(&newest.status) && !request.json {
        write(out, &format!("Deployment {} ({environment}):\n", newest.id))?;
        let ended = deploy::follow(&target.client, &path, out).await?;
        return if ended.status == "succeeded" {
            Ok(())
        } else {
            Err(Error::Invalid(format!(
                "deployment {} {}",
                ended.id, ended.status
            )))
        };
    }
    let current: Deployment = target.client.call(Method::GET, &path, None::<&()>).await?;
    let builds = current.builds.unwrap_or_default();
    if request.json {
        let list: Vec<serde_json::Value> = builds
            .iter()
            .map(|b| {
                serde_json::json!({
                    "deployment": current.id,
                    "component": b.component,
                    "status": b.status,
                    "error": b.error,
                    "log": b.log,
                })
            })
            .collect();
        return write(out, &format!("{:#}\n", serde_json::Value::Array(list)));
    }
    let mut text = format!(
        "Deployment {} ({environment}): {}\n",
        current.id,
        current.status.replace('_', " ")
    );
    if builds.is_empty() {
        text.push_str("No builds: every component runs a prebuilt image.\n");
    }
    for b in &builds {
        let _ = writeln!(text, "[{}] build {}", b.component, b.status);
        for line in b.log.as_deref().unwrap_or_default().lines() {
            let _ = writeln!(text, "[{}] {line}", b.component);
        }
        if let Some(error) = &b.error {
            let _ = writeln!(text, "[{}] error: {error}", b.component);
        }
    }
    write(out, &text)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An RFC 3339 time in UTC (comparable as text with the runner's times).
    fn rfc3339(seconds: i64) -> String {
        let days = seconds.div_euclid(86_400);
        let rest = seconds.rem_euclid(86_400);
        // Civil from days (Howard Hinnant).
        let z = days + 719_468;
        let era = z.div_euclid(146_097);
        let doe = z - era * 146_097;
        let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let day = doy - (153 * mp + 2) / 5 + 1;
        let month = if mp < 10 { mp + 3 } else { mp - 9 };
        let year = yoe + era * 400 + i64::from(month <= 2);
        format!(
            "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
            rest / 3600,
            rest % 3600 / 60,
            rest % 60
        )
    }

    #[test]
    fn since_durations() {
        assert_eq!(duration("30s").unwrap(), Duration::from_secs(30));
        assert_eq!(duration("15m").unwrap(), Duration::from_mins(15));
        assert_eq!(duration("1h").unwrap(), Duration::from_secs(3600));
        assert_eq!(duration("2d").unwrap(), Duration::from_hours(48));
        assert!(duration("1w").is_err());
        assert!(duration("h").is_err());
        assert!(duration("").is_err());
    }

    #[test]
    fn times_round_trip() {
        assert_eq!(unix_seconds("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(
            unix_seconds("2026-12-03T10:00:00.123456789Z"),
            Some(1_796_292_000)
        );
        assert_eq!(
            unix_seconds("2026-12-03T11:00:00+01:00"),
            Some(1_796_292_000)
        );
        assert_eq!(unix_seconds("2026-12-03"), None);
        assert_eq!(rfc3339(1_796_292_000), "2026-12-03T10:00:00Z");
        assert_eq!(rfc3339(951_782_400), "2000-02-29T00:00:00Z");
        for t in [0, 951_782_400, 1_796_292_000, 4_102_444_799] {
            assert_eq!(unix_seconds(&rfc3339(t)), Some(t));
        }
    }

    fn line(time: &str, text: &str) -> Line {
        Line {
            component: "web".into(),
            replica: 0,
            stream: "stdout".into(),
            time: time.into(),
            text: text.into(),
        }
    }

    #[test]
    fn following_shows_each_line_once() {
        let mut shown = HashSet::new();
        let mut newest = String::new();
        let first = vec![
            line("2026-12-03T10:00:01Z", "a"),
            line("2026-12-03T10:00:02Z", "b"),
        ];
        assert_eq!(unseen(first.clone(), &mut shown, &mut newest).len(), 2);
        let second = vec![
            first[1].clone(),
            line("2026-12-03T10:00:02Z", "b2"),
            line("2026-12-03T10:00:03Z", "c"),
        ];
        let fresh = unseen(second, &mut shown, &mut newest);
        assert_eq!(
            fresh.iter().map(|l| l.text.as_str()).collect::<Vec<_>>(),
            ["b2", "c"]
        );
        // A line older than the newest shown is not shown again.
        let fresh = unseen(
            vec![
                line("2026-12-03T10:00:01Z", "late"),
                line("2026-12-03T10:00:05Z", "new"),
            ],
            &mut shown,
            &mut newest,
        );
        assert_eq!(fresh.len(), 1);
        assert_eq!(fresh[0].text, "new");
    }
}
