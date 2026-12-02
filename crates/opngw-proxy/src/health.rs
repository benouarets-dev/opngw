//! Health state machine with hysteresis (PLAN §5.9).
//!
//! ```text
//! Healthy --N failures--> Unhealthy --M successes--> Probation --probation time--> Healthy
//!                                ^-------------one failure-------------|
//! ```
//!
//! Only healthy targets receive traffic. Slow start after probation follows with weighted
//! balancing (M7).

use std::time::{Duration, Instant};

use opngw_core::config::HealthCheckConfig;

/// Health of a target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HealthState {
    /// In rotation.
    Healthy,
    /// Out of rotation after repeated failures.
    Unhealthy,
    /// Recovering: successful again, but must stay so for the probation time.
    Probation,
}

impl HealthState {
    /// Name used in logs.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Healthy => "healthy",
            Self::Unhealthy => "unhealthy",
            Self::Probation => "probation",
        }
    }
}

/// Thresholds of the state machine.
#[derive(Debug, Clone, Copy)]
pub struct Thresholds {
    /// Consecutive failures before a healthy target becomes unhealthy (*N*).
    pub unhealthy: u32,
    /// Consecutive successes before an unhealthy target enters probation (*M*).
    pub healthy: u32,
    /// Minimum failure-free time in probation.
    pub probation: Duration,
}

impl From<&HealthCheckConfig> for Thresholds {
    fn from(c: &HealthCheckConfig) -> Self {
        Self {
            unhealthy: c.unhealthy_threshold,
            healthy: c.healthy_threshold,
            probation: Duration::from_millis(c.probation_ms),
        }
    }
}

/// Tracks check results of one target. New targets start healthy so that traffic flows
/// immediately after start; a dead target is taken out after *N* failed checks.
#[derive(Debug)]
pub struct HealthTracker {
    thresholds: Thresholds,
    state: HealthState,
    failures: u32,
    successes: u32,
    probation_since: Option<Instant>,
}

impl HealthTracker {
    /// Creates a tracker in state [`HealthState::Healthy`].
    #[must_use]
    pub const fn new(thresholds: Thresholds) -> Self {
        Self {
            thresholds,
            state: HealthState::Healthy,
            failures: 0,
            successes: 0,
            probation_since: None,
        }
    }

    /// Current state.
    #[must_use]
    pub const fn state(&self) -> HealthState {
        self.state
    }

    /// Records a check result and returns the new state if it changed.
    pub fn record(&mut self, ok: bool, now: Instant) -> Option<HealthState> {
        let next = match (self.state, ok) {
            (HealthState::Healthy, true) => {
                self.failures = 0;
                None
            }
            (HealthState::Healthy, false) => {
                self.failures += 1;
                (self.failures >= self.thresholds.unhealthy).then_some(HealthState::Unhealthy)
            }
            (HealthState::Unhealthy, true) => {
                self.successes += 1;
                (self.successes >= self.thresholds.healthy).then_some(HealthState::Probation)
            }
            (HealthState::Unhealthy, false) => {
                self.successes = 0;
                None
            }
            (HealthState::Probation, true) => self
                .probation_since
                .is_some_and(|since| now.duration_since(since) >= self.thresholds.probation)
                .then_some(HealthState::Healthy),
            (HealthState::Probation, false) => Some(HealthState::Unhealthy),
        }?;
        self.state = next;
        self.failures = 0;
        self.successes = 0;
        self.probation_since = (next == HealthState::Probation).then_some(now);
        Some(next)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const T: Thresholds = Thresholds {
        unhealthy: 3,
        healthy: 2,
        probation: Duration::from_secs(10),
    };

    #[test]
    fn full_cycle() {
        let t0 = Instant::now();
        let at = |s| t0 + Duration::from_secs(s);
        let mut h = HealthTracker::new(T);

        assert_eq!(h.record(false, at(0)), None);
        assert_eq!(h.record(false, at(1)), None);
        assert_eq!(h.record(false, at(2)), Some(HealthState::Unhealthy));

        assert_eq!(h.record(true, at(3)), None);
        assert_eq!(h.record(true, at(4)), Some(HealthState::Probation));

        assert_eq!(h.record(true, at(10)), None, "probation time not yet over");
        assert_eq!(h.record(true, at(14)), Some(HealthState::Healthy));
    }

    #[test]
    fn success_resets_failure_count() {
        let now = Instant::now();
        let mut h = HealthTracker::new(T);
        h.record(false, now);
        h.record(false, now);
        h.record(true, now);
        assert_eq!(h.record(false, now), None);
        assert_eq!(h.record(false, now), None);
        assert_eq!(h.state(), HealthState::Healthy);
    }

    #[test]
    fn failure_in_probation_or_recovery_restarts() {
        let now = Instant::now();
        let mut h = HealthTracker::new(T);
        for _ in 0..3 {
            h.record(false, now);
        }
        h.record(true, now);
        h.record(false, now);
        assert_eq!(h.record(true, now), None, "success streak was reset");
        assert_eq!(h.record(true, now), Some(HealthState::Probation));
        assert_eq!(h.record(false, now), Some(HealthState::Unhealthy));
    }
}
