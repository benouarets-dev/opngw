//! Request metrics of hosted applications (ADR-0158): the latency buckets the gateways count
//! requests in and the percentiles the control plane reads from them.
//!
//! A fixed set of buckets lets the counts of several gateways and of several minutes be added up
//! before a percentile is taken, which averages of percentiles cannot.

/// Upper bounds of the latency buckets in microseconds (inclusive); one more bucket counts
/// everything slower than the last bound.
pub const LATENCY_BOUNDS_US: [u64; 13] = [
    1_000, 2_500, 5_000, 10_000, 25_000, 50_000, 100_000, 250_000, 500_000, 1_000_000, 2_500_000,
    5_000_000, 10_000_000,
];

/// Number of latency buckets (the bounds plus the open-ended last one).
pub const LATENCY_BUCKETS: usize = LATENCY_BOUNDS_US.len() + 1;

/// Bucket width in seconds of the per-minute series.
pub const MINUTE: i64 = 60;

/// Bucket width in seconds of the per-hour series.
pub const HOUR: i64 = 3_600;

/// The bucket a request of `duration_us` is counted in.
#[must_use]
pub fn latency_bucket(duration_us: u64) -> usize {
    LATENCY_BOUNDS_US
        .iter()
        .position(|bound| duration_us <= *bound)
        .unwrap_or(LATENCY_BOUNDS_US.len())
}

/// The status class index of an HTTP status: 0 for 2xx, 1 for 3xx, 2 for 4xx, 3 for 5xx; 1xx and
/// anything outside 100..=599 count as requests only.
#[must_use]
pub const fn status_class(status: u16) -> Option<usize> {
    match status {
        200..=299 => Some(0),
        300..=399 => Some(1),
        400..=499 => Some(2),
        500..=599 => Some(3),
        _ => None,
    }
}

/// The `q` quantile (0 < q ≤ 1) of the requests counted in `buckets`, in milliseconds,
/// interpolated linearly within its bucket; requests in the open-ended bucket count as its lower
/// bound. `None` without requests.
#[must_use]
#[allow(clippy::cast_precision_loss)]
pub fn percentile_ms(buckets: &[u64], q: f64) -> Option<f64> {
    let total: u64 = buckets.iter().sum();
    if total == 0 {
        return None;
    }
    let rank = (q.clamp(0.0, 1.0) * total as f64).max(1.0);
    let mut seen = 0.0;
    for (i, count) in buckets.iter().enumerate() {
        let count = *count as f64;
        if count > 0.0 && seen + count >= rank {
            let lower = if i == 0 { 0 } else { LATENCY_BOUNDS_US[i - 1] };
            let Some(upper) = LATENCY_BOUNDS_US.get(i) else {
                return Some(lower as f64 / 1_000.0);
            };
            let within = (rank - seen) / count;
            let us = ((upper - lower) as f64).mul_add(within, lower as f64);
            return Some((us / 10.0).round() / 100.0);
        }
        seen += count;
    }
    LATENCY_BOUNDS_US.last().map(|b| *b as f64 / 1_000.0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requests_land_in_their_bucket() {
        assert_eq!(latency_bucket(0), 0);
        assert_eq!(latency_bucket(1_000), 0);
        assert_eq!(latency_bucket(1_001), 1);
        assert_eq!(latency_bucket(99_999), 6);
        assert_eq!(latency_bucket(10_000_000), 12);
        assert_eq!(latency_bucket(60_000_000), 13);
        assert_eq!(LATENCY_BUCKETS, 14);
    }

    #[test]
    fn status_classes() {
        assert_eq!(status_class(204), Some(0));
        assert_eq!(status_class(301), Some(1));
        assert_eq!(status_class(429), Some(2));
        assert_eq!(status_class(502), Some(3));
        assert_eq!(status_class(101), None);
    }

    #[test]
    fn percentiles_interpolate_within_a_bucket() {
        let mut buckets = [0u64; LATENCY_BUCKETS];
        assert_eq!(percentile_ms(&buckets, 0.5), None);
        // 100 requests between 10 and 25 ms.
        buckets[4] = 100;
        assert_eq!(percentile_ms(&buckets, 0.5), Some(17.5));
        assert_eq!(percentile_ms(&buckets, 0.99), Some(24.85));
        // One slow request beyond the last bound reads as that bound.
        buckets[13] = 1;
        assert_eq!(percentile_ms(&buckets, 1.0), Some(10_000.0));
        // A single fast request.
        let mut one = [0u64; LATENCY_BUCKETS];
        one[0] = 1;
        assert_eq!(percentile_ms(&one, 0.5), Some(1.0));
    }
}
