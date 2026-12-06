//! Request metrics of hosted applications (ADR-0158): the series the gateways report, per
//! environment and component, in steps over a range, with status classes and latency percentiles.

use opngw_core::app_metrics::{HOUR, LATENCY_BUCKETS, MINUTE, percentile_ms};
use opngw_core::manifest::{Manifest, Protocol};
use serde::Serialize;
use time::OffsetDateTime;
use utoipa::ToSchema;
use uuid::Uuid;

use super::{ApiError, ApiResult, AppStateRef};
use crate::store::AppRequestBucket;

/// Points of one answer at most.
pub const MAX_POINTS: i64 = 1_440;
/// Longest range (the per-hour series is kept that long).
const MAX_RANGE: i64 = crate::store::APP_REQUEST_HOUR_DAYS * 86_400;

/// Requests, status classes and latency of a range or of one step.
#[derive(Debug, Clone, Default, PartialEq, Serialize, ToSchema)]
pub struct RequestStats {
    pub requests: u64,
    pub status_2xx: u64,
    pub status_3xx: u64,
    pub status_4xx: u64,
    pub status_5xx: u64,
    /// Mean time to the response head; `null` without requests.
    pub mean_ms: Option<f64>,
    /// Percentiles of the time to the response head, from latency buckets (interpolated within
    /// a bucket); `null` without requests.
    pub p50_ms: Option<f64>,
    pub p95_ms: Option<f64>,
    pub p99_ms: Option<f64>,
}

/// One step of the series.
#[derive(Debug, Serialize, ToSchema)]
pub struct RequestPoint {
    /// RFC 3339: start of the step.
    pub at: String,
    #[serde(flatten)]
    pub stats: RequestStats,
}

/// The range of one component.
#[derive(Debug, Serialize, ToSchema)]
pub struct ComponentRequests {
    pub component: String,
    #[serde(flatten)]
    pub stats: RequestStats,
}

/// Requests to an environment's routed components (ADR-0158), counted by the gateways.
#[derive(Debug, Serialize, ToSchema)]
pub struct RequestMetrics {
    /// RFC 3339: start of the first step.
    pub from: String,
    /// RFC 3339: end of the last step.
    pub to: String,
    /// Seconds per point.
    pub step: i64,
    /// Seconds per stored bucket the points are made of: 60 (kept 2 days) or 3600 (kept 30 days).
    pub resolution: i64,
    /// The whole range, all components (or the one asked for).
    pub total: RequestStats,
    /// The whole range per routed component.
    pub components: Vec<ComponentRequests>,
    /// Every step of the range, oldest first, empty steps included.
    pub points: Vec<RequestPoint>,
}

/// A range and step as asked for.
#[derive(Debug, Default)]
pub struct RangeQuery<'a> {
    pub from: Option<&'a str>,
    pub to: Option<&'a str>,
    pub step: Option<&'a str>,
    pub component: Option<&'a str>,
}

/// Sums of counts and latency buckets.
#[derive(Debug, Clone, Default)]
struct Sum {
    requests: u64,
    status: [u64; 4],
    duration_us: u64,
    latency: [u64; LATENCY_BUCKETS],
}

impl Sum {
    fn add(&mut self, b: &AppRequestBucket) {
        self.requests = self.requests.saturating_add(b.requests);
        for (a, s) in self.status.iter_mut().zip(b.status) {
            *a = a.saturating_add(s);
        }
        self.duration_us = self.duration_us.saturating_add(b.duration_us);
        for (a, l) in self.latency.iter_mut().zip(b.latency) {
            *a = a.saturating_add(l);
        }
    }

    #[allow(clippy::cast_precision_loss)]
    fn stats(&self) -> RequestStats {
        let round = |ms: f64| (ms * 100.0).round() / 100.0;
        RequestStats {
            requests: self.requests,
            status_2xx: self.status[0],
            status_3xx: self.status[1],
            status_4xx: self.status[2],
            status_5xx: self.status[3],
            mean_ms: (self.requests > 0)
                .then(|| round(self.duration_us as f64 / self.requests as f64 / 1_000.0)),
            p50_ms: percentile_ms(&self.latency, 0.50),
            p95_ms: percentile_ms(&self.latency, 0.95),
            p99_ms: percentile_ms(&self.latency, 0.99),
        }
    }
}

/// Seconds of a step: `90`, `30s`, `5m`, `1h` or `1d`.
fn parse_step(text: &str) -> Option<i64> {
    let text = text.trim();
    let (number, unit) = match text.char_indices().last()? {
        (i, 's') => (&text[..i], 1),
        (i, 'm') => (&text[..i], 60),
        (i, 'h') => (&text[..i], 3_600),
        (i, 'd') => (&text[..i], 86_400),
        _ => (text, 1),
    };
    number.parse::<i64>().ok()?.checked_mul(unit)
}

fn time(text: &str, name: &str) -> ApiResult<i64> {
    if let Ok(seconds) = text.parse::<i64>() {
        return Ok(seconds);
    }
    crate::clock::parse(text)
        .map(OffsetDateTime::unix_timestamp)
        .map_err(|_| ApiError::bad_request(format!("{name}: an RFC 3339 time or Unix seconds")))
}

/// `a / b` rounded up, for positive numbers.
const fn ceil_div(a: i64, b: i64) -> i64 {
    (a + b - 1) / b
}

fn rfc3339(seconds: i64) -> String {
    OffsetDateTime::from_unix_timestamp(seconds)
        .map_or_else(|_| String::new(), crate::clock::format)
}

/// The routed components of the manifest (those with a gateway pool).
fn routed(manifest: &Manifest) -> Vec<String> {
    manifest
        .components
        .iter()
        .filter(|c| !c.routes.is_empty() && c.protocol != Protocol::Tcp)
        .map(|c| c.name.clone())
        .collect()
}

/// The request metrics of `environment` of application `id` over the range of `query`, at `now`.
///
/// Defaults: the last hour up to `now`, about 60 points. The step is rounded up to the stored
/// resolution: minutes while the range starts within the last 2 days, else hours.
///
/// # Errors
///
/// `400` for an unreadable time or step, an empty or too long range (30 days) or more than
/// [`MAX_POINTS`] points; `404` for a component the manifest does not route.
pub async fn request_metrics(
    state: &AppStateRef,
    (tenant, id): (Uuid, Uuid),
    manifest: &Manifest,
    environment: &str,
    query: &RangeQuery<'_>,
    now: i64,
) -> ApiResult<RequestMetrics> {
    let to = query.to.map(|t| time(t, "to")).transpose()?.unwrap_or(now);
    let from = query
        .from
        .map(|t| time(t, "from"))
        .transpose()?
        .unwrap_or(to - HOUR);
    if from >= to {
        return Err(ApiError::bad_request("from must be before to"));
    }
    if to - from > MAX_RANGE {
        return Err(ApiError::bad_request("the range is at most 30 days"));
    }
    let resolution = if from >= now - crate::store::APP_REQUEST_MINUTE_DAYS * 86_400 {
        MINUTE
    } else {
        HOUR
    };
    let asked = match query.step {
        Some(text) => parse_step(text)
            .filter(|s| *s > 0)
            .ok_or_else(|| ApiError::bad_request("step: seconds or 30s, 5m, 1h, 1d"))?,
        None => ceil_div(to - from, 60),
    };
    let step = ceil_div(asked.max(resolution), resolution) * resolution;
    let from = from - from.rem_euclid(step.min(HOUR).max(resolution));
    let points = ceil_div(to - from, step);
    if points > MAX_POINTS {
        return Err(ApiError::bad_request(format!(
            "{points} points: at most {MAX_POINTS}, choose a longer step"
        )));
    }
    let to = from + points * step;

    let mut components = routed(manifest);
    if let Some(only) = query.component {
        if !components.iter().any(|c| c == only) {
            return Err(ApiError::not_found());
        }
        components.retain(|c| c == only);
    }
    let slots = usize::try_from(points).unwrap_or(0);
    let mut total = Sum::default();
    let mut series = vec![Sum::default(); slots];
    let mut per_component = Vec::with_capacity(components.len());
    for component in components {
        let pool = crate::hosting::pool_name(id, environment, &component);
        let buckets = state
            .config
            .app_requests(tenant, &pool, resolution, (from, to))
            .await?;
        let mut sum = Sum::default();
        for b in &buckets {
            sum.add(b);
            total.add(b);
            if let Some(slot) = usize::try_from((b.bucket - from) / step)
                .ok()
                .and_then(|i| series.get_mut(i))
            {
                slot.add(b);
            }
        }
        per_component.push(ComponentRequests {
            component,
            stats: sum.stats(),
        });
    }
    Ok(RequestMetrics {
        from: rfc3339(from),
        to: rfc3339(to),
        step,
        resolution,
        total: total.stats(),
        components: per_component,
        points: (0_i64..)
            .zip(series)
            .map(|(i, sum)| RequestPoint {
                at: rfc3339(from + i * step),
                stats: sum.stats(),
            })
            .collect(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn steps_read_with_units() {
        assert_eq!(parse_step("90"), Some(90));
        assert_eq!(parse_step("30s"), Some(30));
        assert_eq!(parse_step("5m"), Some(300));
        assert_eq!(parse_step("1h"), Some(3_600));
        assert_eq!(parse_step("2d"), Some(172_800));
        assert_eq!(parse_step("m"), None);
        assert_eq!(parse_step("five"), None);
    }

    #[test]
    fn stats_of_counts() {
        let mut sum = Sum::default();
        let mut latency = [0; LATENCY_BUCKETS];
        latency[4] = 2;
        sum.add(&AppRequestBucket {
            bucket: 0,
            requests: 2,
            status: [1, 0, 0, 1],
            duration_us: 30_000,
            latency,
        });
        let stats = sum.stats();
        assert_eq!((stats.requests, stats.status_5xx), (2, 1));
        assert_eq!(stats.mean_ms, Some(15.0));
        assert_eq!(stats.p50_ms, Some(17.5));
        assert_eq!(Sum::default().stats().p99_ms, None);
    }
}
