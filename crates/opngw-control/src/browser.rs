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

    /// The settings of a `browser` binding (runner.proto `Binding.settings`): the tenant, its
    /// limits and the environment's private networks (addendum E1) as JSON.
    #[must_use]
    pub fn settings(&self, tenant: Uuid, allow_networks: &[String]) -> String {
        let mut value = serde_json::to_value(self).unwrap_or_default();
        value["tenant"] = serde_json::Value::String(tenant.to_string());
        if !allow_networks.is_empty() {
            value["allow_networks"] = serde_json::json!(allow_networks);
        }
        value.to_string()
    }
}

/// Private networks an environment's browsers may reach (ADR-0130 addendum E1): CIDRs, at
/// most [`MAX_EGRESS_NETWORKS`]; everything else that is not public stays out of reach.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct BrowserEgress {
    /// Networks such as `10.0.5.0/24` or `fd12:3456::/48`; IPv4 prefixes of at least /8, IPv6
    /// of at least /16. Loopback, the runner's own and the control plane's addresses stay
    /// refused whatever is listed.
    pub allow_networks: Vec<String>,
}

/// Most networks of a [`BrowserEgress`].
pub const MAX_EGRESS_NETWORKS: usize = 32;

impl BrowserEgress {
    /// Checks and normalizes the networks (`10.0.5.7/24` stays as given, a bare address gets
    /// its full prefix).
    ///
    /// # Errors
    ///
    /// Returns a message for the first invalid network.
    pub fn validate(&mut self) -> Result<(), String> {
        if self.allow_networks.len() > MAX_EGRESS_NETWORKS {
            return Err(format!(
                "allow_networks takes at most {MAX_EGRESS_NETWORKS} networks"
            ));
        }
        for network in &mut self.allow_networks {
            let text = network.trim();
            let (address, prefix) = match text.split_once('/') {
                Some((a, p)) => (a, Some(p)),
                None => (text, None),
            };
            let address: std::net::IpAddr = address
                .parse()
                .map_err(|_| format!("{text} is not a network in CIDR notation"))?;
            let (min, max) = if address.is_ipv4() {
                (8, 32)
            } else {
                (16, 128)
            };
            let prefix = match prefix {
                Some(p) => p
                    .parse::<u8>()
                    .ok()
                    .filter(|p| (min..=max).contains(p))
                    .ok_or_else(|| {
                        format!("{text}: the prefix must be between /{min} and /{max}")
                    })?,
                None => max,
            };
            *network = format!("{address}/{prefix}");
        }
        self.allow_networks.sort();
        self.allow_networks.dedup();
        Ok(())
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
            serde_json::from_str(&limits.settings(tenant, &[])).unwrap_or_default();
        assert_eq!(settings["tenant"], tenant.to_string());
        assert_eq!(settings["max_keep_alive_ms"], 600_000);
        assert!(serde_json::from_str::<BrowserLimits>(r#"{"max_concurrent_sessions":1}"#).is_err());
        assert!(settings.get("allow_networks").is_none());
        let settings: serde_json::Value =
            serde_json::from_str(&limits.settings(tenant, &["10.0.5.0/24".into()]))
                .unwrap_or_default();
        assert_eq!(settings["allow_networks"][0], "10.0.5.0/24");
    }

    #[test]
    fn egress_networks() {
        let mut egress = BrowserEgress {
            allow_networks: vec![
                "10.0.5.0/24".into(),
                " 192.168.1.7".into(),
                "fd00::/16".into(),
            ],
        };
        assert!(egress.validate().is_ok());
        assert_eq!(
            egress.allow_networks,
            ["10.0.5.0/24", "192.168.1.7/32", "fd00::/16"]
        );
        for bad in ["0.0.0.0/0", "10.0.0.0/7", "::/0", "intranet", "10.0.0.0/33"] {
            let mut egress = BrowserEgress {
                allow_networks: vec![bad.into()],
            };
            assert!(egress.validate().is_err(), "{bad}");
        }
    }
}
