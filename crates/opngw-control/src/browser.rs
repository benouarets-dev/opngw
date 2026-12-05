//! Browser Run (ADR-0130): the limits of a tenant's browser sessions, which runners' agents
//! enforce for the `browser` bindings.

use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

/// A tenant's browser limits (ADR-0130 §4); the ceilings are Cloudflare's paid plan.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct BrowserLimits {
    /// Open sessions at once, connected or not: 1–200 (default 10).
    pub max_concurrent_sessions: u32,
    /// New sessions per minute: 1–180 (default 60).
    pub new_sessions_per_minute: u32,
    /// Longest `keep_alive` a session may ask for, ms: 10 000–1 200 000 (default 600 000).
    pub max_keep_alive_ms: u32,
    /// Quick actions per minute: 1–1 800 (default 600).
    pub quick_actions_per_minute: u32,
}

impl Default for BrowserLimits {
    fn default() -> Self {
        Self {
            max_concurrent_sessions: 10,
            new_sessions_per_minute: 60,
            max_keep_alive_ms: 600_000,
            quick_actions_per_minute: 600,
        }
    }
}

impl BrowserLimits {
    /// Checks the ranges.
    ///
    /// # Errors
    ///
    /// Returns a message for the first limit out of range.
    pub fn validate(&self) -> Result<(), String> {
        for (name, value, range) in [
            (
                "max_concurrent_sessions",
                self.max_concurrent_sessions,
                1..=200,
            ),
            (
                "new_sessions_per_minute",
                self.new_sessions_per_minute,
                1..=180,
            ),
            (
                "max_keep_alive_ms",
                self.max_keep_alive_ms,
                10_000..=1_200_000,
            ),
            (
                "quick_actions_per_minute",
                self.quick_actions_per_minute,
                1..=1_800,
            ),
        ] {
            if !range.contains(&value) {
                return Err(format!(
                    "{name} must be between {} and {}",
                    range.start(),
                    range.end()
                ));
            }
        }
        Ok(())
    }

    /// The settings of a `browser` binding (runner.proto `Binding.settings`): the tenant and its
    /// limits as JSON.
    #[must_use]
    pub fn settings(&self, tenant: Uuid) -> String {
        let mut value = serde_json::to_value(self).unwrap_or_default();
        value["tenant"] = serde_json::Value::String(tenant.to_string());
        value.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn limits_and_settings() {
        let limits = BrowserLimits::default();
        assert!(limits.validate().is_ok());
        let too_many = BrowserLimits {
            max_concurrent_sessions: 201,
            ..limits
        };
        assert_eq!(
            too_many.validate(),
            Err("max_concurrent_sessions must be between 1 and 200".into())
        );
        let short = BrowserLimits {
            max_keep_alive_ms: 9_999,
            ..limits
        };
        assert!(short.validate().is_err());
        let tenant = Uuid::nil();
        let settings: serde_json::Value =
            serde_json::from_str(&limits.settings(tenant)).unwrap_or_default();
        assert_eq!(settings["tenant"], tenant.to_string());
        assert_eq!(settings["max_keep_alive_ms"], 600_000);
        assert!(serde_json::from_str::<BrowserLimits>(r#"{"max_concurrent_sessions":1}"#).is_err());
    }
}
