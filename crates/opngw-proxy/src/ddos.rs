//! Adaptive L7 `DDoS` mitigation shared by edge (`opngw-edge`) and gateway (`opngw-gateway`)
//! nodes (PLAN §9.1, M12).
//!
//! Tracks per-scope request volume in 10-second windows against an exponentially weighted moving
//! average (EWMA) baseline. During a detected surge, the baseline is frozen so the attack cannot
//! normalize itself, hysteresis prevents flapping, and excess or low-reputation bursts are
//! adaptively challenged or shed before reaching upstream targets.

use std::collections::HashMap;
use std::sync::{Mutex, PoisonError};

use opngw_core::config::RouteConfig;
use opngw_core::firewall::{DdosAction, DdosConfig, DdosMode, WafConfig};

/// Observation window length in seconds.
pub const WINDOW_SECS: u64 = 10;
/// Maximum number of scopes (tenants/hosts) tracked concurrently.
const MAX_SCOPES: usize = 4_096;
/// Maximum per-client counters kept per scope in one window.
const MAX_CLIENTS_PER_SCOPE: usize = 16_384;
/// Consecutive calm windows required before leaving surge mode (hysteresis).
const CALM_WINDOWS_TO_CLEAR: u8 = 2;
/// Bot score below which unverified clients are mitigated immediately during an active surge.
const SURGE_BOT_SCORE_THRESHOLD: u8 = 40;

/// Verdict of adaptive L7 `DDoS` evaluation for one request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DdosDecision {
    /// Normal traffic (or cleared client within burst allowance).
    Allow,
    /// Surge detected in `monitor` mode: record event/metric and forward.
    Monitor {
        /// Total requests in the current 10 s window for this scope.
        window_requests: u32,
        /// Current EWMA baseline requests per 10 s window.
        baseline: u32,
        /// Requests from this client in the current window.
        client_requests: u32,
    },
    /// Surge detected in `mitigate` + `challenge` mode: browsers get an elevated `PoW` challenge,
    /// non-browser clients get `429 Too Many Requests`.
    Challenge {
        /// Leading-zero-bit difficulty for the proof of work.
        difficulty: u32,
        /// Suggested retry interval in seconds.
        retry_after: u32,
    },
    /// Surge detected in `mitigate` + `block` mode (or edge flood shedding): reject with 429.
    Block {
        /// Suggested retry interval in seconds.
        retry_after: u32,
    },
}

#[derive(Debug, Default)]
struct ScopeState {
    /// Current 10-second bucket index (`now_secs / WINDOW_SECS`).
    bucket: u64,
    /// Requests observed in `bucket`.
    window_requests: u32,
    /// EWMA baseline requests per window (scaled by 100 for exact integer math; 0 = uninitialized).
    baseline_x100: u64,
    /// Whether this scope is currently under adaptive mitigation.
    under_attack: bool,
    /// Consecutive completed windows below threshold while `under_attack`.
    calm_windows: u8,
    /// Per-client request counts in the current window.
    clients: HashMap<String, u32>,
}

impl ScopeState {
    fn advance(&mut self, bucket: u64, threshold: u32) {
        if self.bucket == 0 {
            self.bucket = bucket;
            return;
        }
        if bucket <= self.bucket {
            return;
        }
        let elapsed = bucket - self.bucket;
        let finished_count = self.window_requests;

        if self.under_attack {
            if finished_count < threshold {
                self.calm_windows = self.calm_windows.saturating_add(1);
                if elapsed > 1 {
                    let quiet_gap = u8::try_from(elapsed - 1).unwrap_or(u8::MAX);
                    self.calm_windows = self.calm_windows.saturating_add(quiet_gap);
                }
                if self.calm_windows >= CALM_WINDOWS_TO_CLEAR {
                    self.under_attack = false;
                    self.calm_windows = 0;
                }
            } else {
                self.calm_windows = 0;
            }
        } else {
            // Update EWMA only from non-attack windows (alpha = 0.2).
            let sample_x100 = u64::from(finished_count) * 100;
            if self.baseline_x100 == 0 {
                self.baseline_x100 = sample_x100;
            } else {
                self.baseline_x100 = (self.baseline_x100 * 8 + sample_x100 * 2) / 10;
            }
            // Decay gently across idle windows without dropping straight to zero.
            let idle = (elapsed - 1).min(10);
            for _ in 0..idle {
                self.baseline_x100 = (self.baseline_x100 * 8) / 10;
            }
        }

        self.bucket = bucket;
        self.window_requests = 0;
        self.clients.clear();
    }

    fn surge_threshold(&self, config: &DdosConfig) -> u32 {
        let min_trigger = config.effective_trigger_requests();
        let sensitivity = u64::from(config.effective_sensitivity());
        let scaled = (self.baseline_x100.saturating_mul(sensitivity)) / 100;
        let baseline_trigger = u32::try_from(scaled).unwrap_or(u32::MAX);
        min_trigger.max(baseline_trigger)
    }

    fn baseline_rounded(&self) -> u32 {
        u32::try_from(self.baseline_x100 / 100).unwrap_or(u32::MAX)
    }
}

/// Bounded in-memory adaptive L7 `DDoS` tracker.
#[derive(Debug, Default)]
pub struct AdaptiveDdos {
    scopes: Mutex<HashMap<String, ScopeState>>,
}

impl AdaptiveDdos {
    /// Evaluates one request for `scope` under `config`.
    ///
    /// - `client`: privacy-minimized client key (`client_key(ip)`).
    /// - `cleared`: whether the client holds a valid `opngw_clearance` cookie.
    /// - `bot_score`: optional bot score (`1..=99`); when low during a surge, mitigation engages
    ///   immediately before waiting for `client_burst_limit`.
    /// - `now_secs`: current Unix timestamp in seconds.
    #[must_use]
    pub fn check(
        &self,
        scope: &str,
        config: &DdosConfig,
        client: &str,
        cleared: bool,
        bot_score: Option<u8>,
        now_secs: u64,
    ) -> DdosDecision {
        if config.is_off() {
            return DdosDecision::Allow;
        }
        let bucket = now_secs / WINDOW_SECS;
        let retry_after = u32::try_from(WINDOW_SECS - (now_secs % WINDOW_SECS)).unwrap_or(10);

        let mut scopes = self.scopes.lock().unwrap_or_else(PoisonError::into_inner);
        if !scopes.contains_key(scope) && scopes.len() >= MAX_SCOPES {
            evict_oldest_scope(&mut scopes, bucket);
        }
        let state = scopes.entry(scope.to_owned()).or_default();
        let threshold = state.surge_threshold(config);
        state.advance(bucket, threshold);

        state.window_requests = state.window_requests.saturating_add(1);
        let client_requests = if let Some(entry) = state.clients.get_mut(client) {
            *entry = entry.saturating_add(1);
            *entry
        } else if state.clients.len() < MAX_CLIENTS_PER_SCOPE {
            state.clients.insert(client.to_owned(), 1);
            1
        } else {
            // Under extreme IP-spoofed flood saturation, treat unindexed clients conservatively.
            config.effective_client_burst_limit().saturating_add(1)
        };

        let active_threshold = state.surge_threshold(config);
        if !state.under_attack && state.window_requests >= active_threshold {
            state.under_attack = true;
            state.calm_windows = 0;
        }
        if !state.under_attack {
            return DdosDecision::Allow;
        }

        let burst_limit = config.effective_client_burst_limit();
        // Cleared clients get 4x burst headroom so real users finish browsing during an attack.
        if cleared && client_requests <= burst_limit.saturating_mul(4) {
            return DdosDecision::Allow;
        }

        let low_reputation = bot_score.is_some_and(|s| s < SURGE_BOT_SCORE_THRESHOLD);
        if client_requests <= burst_limit && !low_reputation {
            return DdosDecision::Allow;
        }

        match config.mode {
            DdosMode::Off => DdosDecision::Allow,
            DdosMode::Monitor => DdosDecision::Monitor {
                window_requests: state.window_requests,
                baseline: state.baseline_rounded(),
                client_requests,
            },
            DdosMode::Mitigate => match config.action {
                DdosAction::Challenge => DdosDecision::Challenge {
                    difficulty: crate::challenge::ELEVATED_DIFFICULTY,
                    retry_after,
                },
                DdosAction::Block => DdosDecision::Block { retry_after },
            },
        }
    }
}

fn evict_oldest_scope(map: &mut HashMap<String, ScopeState>, current_bucket: u64) {
    map.retain(|_, s| current_bucket.saturating_sub(s.bucket) <= 12);
    if map.len() >= MAX_SCOPES
        && let Some(oldest) = map
            .iter()
            .min_by_key(|(_, s)| s.bucket)
            .map(|(k, _)| k.clone())
    {
        map.remove(&oldest);
    }
}

/// Host-to-`DDoS`-policy lookup table built on `opngw-edge` from `RoutingSnapshot`.
#[derive(Debug, Default)]
pub struct EdgeDdosPolicies {
    exact: HashMap<String, (String, DdosConfig)>,
    wildcard: Vec<(String, String, DdosConfig)>,
    fallback: Option<(String, DdosConfig)>,
}

impl EdgeDdosPolicies {
    /// Builds edge host policies from the snapshot's routes and tenant WAF settings.
    #[must_use]
    pub fn from_snapshot(routes: &[RouteConfig], waf: &[WafConfig]) -> Self {
        let by_tenant: HashMap<&str, &DdosConfig> = waf
            .iter()
            .filter(|w| !w.ddos.is_off())
            .map(|w| (w.tenant.as_deref().unwrap_or_default(), &w.ddos))
            .collect();
        let mut table = Self::default();
        if by_tenant.is_empty() {
            return table;
        }
        for route in routes {
            let tenant = route.tenant.as_deref().unwrap_or_default();
            let Some(&cfg) = by_tenant.get(tenant) else {
                continue;
            };
            match &route.host {
                Some(host) => {
                    let lower = host.to_ascii_lowercase();
                    if let Some(suffix) = lower.strip_prefix('*') {
                        table
                            .wildcard
                            .push((suffix.to_owned(), tenant.to_owned(), cfg.clone()));
                    } else {
                        table.exact.insert(lower, (tenant.to_owned(), cfg.clone()));
                    }
                }
                None => {
                    if table.fallback.is_none() {
                        table.fallback = Some((tenant.to_owned(), cfg.clone()));
                    }
                }
            }
        }
        table
            .wildcard
            .sort_by_key(|(suffix, _, _)| std::cmp::Reverse(suffix.len()));
        table
    }

    /// Resolves `(tenant, DdosConfig)` for a normalized request `host` (without port).
    #[must_use]
    pub fn for_host(&self, host: Option<&str>) -> Option<(&str, &DdosConfig)> {
        if let Some(host) = host {
            let lower = host.to_ascii_lowercase();
            if let Some((tenant, cfg)) = self.exact.get(&lower) {
                return Some((tenant.as_str(), cfg));
            }
            if let Some((_, tenant, cfg)) = self
                .wildcard
                .iter()
                .find(|(suffix, _, _)| lower.len() > suffix.len() && lower.ends_with(suffix))
            {
                return Some((tenant.as_str(), cfg));
            }
        }
        self.fallback
            .as_ref()
            .map(|(tenant, cfg)| (tenant.as_str(), cfg))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(mode: DdosMode, action: DdosAction) -> DdosConfig {
        DdosConfig {
            mode,
            sensitivity: 3,
            trigger_requests: 10,
            client_burst_limit: 3,
            action,
        }
    }

    #[test]
    fn ewma_baseline_triggers_surge_and_recovers_with_hysteresis() {
        let ddos = AdaptiveDdos::default();
        let config = cfg(DdosMode::Mitigate, DdosAction::Block);

        // Two calm baseline windows of 5 requests each -> baseline ~5, surge threshold max(10, 15)=15.
        for i in 0..5 {
            assert_eq!(
                ddos.check(
                    "t1",
                    &config,
                    &format!("198.51.100.{i}"),
                    false,
                    Some(90),
                    100
                ),
                DdosDecision::Allow
            );
        }
        for i in 0..5 {
            assert_eq!(
                ddos.check(
                    "t1",
                    &config,
                    &format!("198.51.100.{i}"),
                    false,
                    Some(90),
                    110
                ),
                DdosDecision::Allow
            );
        }

        // Surge window at t=120: 14 normal requests + attacker burst -> enters surge at 15th.
        for i in 0..14 {
            assert_eq!(
                ddos.check(
                    "t1",
                    &config,
                    &format!("203.0.113.{i}"),
                    false,
                    Some(90),
                    120
                ),
                DdosDecision::Allow
            );
        }
        // Attacker with low bot score is immediately blocked once surge activates.
        assert!(matches!(
            ddos.check("t1", &config, "192.0.2.99", false, Some(10), 120),
            DdosDecision::Block { .. }
        ));
        // Cleared human client stays allowed even during the surge.
        assert_eq!(
            ddos.check("t1", &config, "203.0.113.200", true, Some(90), 120),
            DdosDecision::Allow
        );
        // Unverified browser exceeding client_burst_limit (3) is blocked.
        for _ in 0..3 {
            assert_eq!(
                ddos.check("t1", &config, "192.0.2.50", false, Some(90), 120),
                DdosDecision::Allow
            );
        }
        assert!(matches!(
            ddos.check("t1", &config, "192.0.2.50", false, Some(90), 120),
            DdosDecision::Block { .. }
        ));

        // After 2 calm windows (t=130, t=140 -> checked at t=150), surge clears cleanly.
        assert_eq!(
            ddos.check("t1", &config, "192.0.2.1", false, Some(90), 130),
            DdosDecision::Allow
        );
        assert_eq!(
            ddos.check("t1", &config, "192.0.2.1", false, Some(90), 140),
            DdosDecision::Allow
        );
        assert_eq!(
            ddos.check("t1", &config, "192.0.2.2", false, Some(10), 150),
            DdosDecision::Allow
        );
    }

    #[test]
    fn monitor_and_challenge_modes_return_expected_verdicts() {
        let ddos = AdaptiveDdos::default();
        let mon = cfg(DdosMode::Monitor, DdosAction::Challenge);
        for i in 0..9 {
            assert_eq!(
                ddos.check("t2", &mon, &format!("198.51.100.{i}"), false, Some(90), 200),
                DdosDecision::Allow
            );
        }
        assert!(matches!(
            ddos.check("t2", &mon, "198.51.100.99", false, Some(5), 200),
            DdosDecision::Monitor { .. }
        ));

        let chal = cfg(DdosMode::Mitigate, DdosAction::Challenge);
        assert!(matches!(
            ddos.check("t2", &chal, "198.51.100.99", false, Some(5), 200),
            DdosDecision::Challenge { difficulty: 18, .. }
        ));
    }
}
