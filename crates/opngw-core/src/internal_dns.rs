//! A runner's part of the internal DNS zone (ADR-0118), carried as field `internal_dns` of its
//! signed assignment: the runner answers `<name>.<environment>.<application>.internal` for the
//! tenant that owns the application, `smtp.opngw` for every tenant and `<node>.node.opngw` for the
//! platform, also while the control plane is away.

use std::net::{IpAddr, SocketAddr};

use serde::{Deserialize, Serialize};

/// Private namespace of tenant names.
pub const TENANT_ZONE: &str = "internal";
/// Private namespace of opngw's own names.
pub const PLATFORM_ZONE: &str = "opngw";
/// Most environments, services, nodes or upstreams one zone may carry.
pub const MAX_ENTRIES: usize = 4096;

/// A runner's part of the internal zone.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunnerZone {
    /// TTL of service and node records in seconds.
    pub ttl: u32,
    /// TTL of component and binding records in seconds.
    pub component_ttl: u32,
    /// Resolvers for every other name; empty: the runner host's own.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub upstreams: Vec<SocketAddr>,
    /// The environment networks on this runner and whose they are.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub environments: Vec<ZoneEnvironment>,
    /// Names every tenant resolves (`smtp.opngw`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub services: Vec<ZoneRecord>,
    /// Names only the platform view resolves (`<node>.node.opngw`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub nodes: Vec<ZoneRecord>,
}

/// One environment network: the runner answers `<name>.<environment>.<application>.internal`
/// with the endpoints it finds in `network` under `name`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ZoneEnvironment {
    pub network: String,
    /// Tenant id: names resolve only among networks of the same tenant.
    pub tenant: String,
    /// Application name (a DNS label).
    pub application: String,
    /// Environment name (a DNS label).
    pub environment: String,
}

/// A name with its addresses.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ZoneRecord {
    /// Fully qualified, lowercase, without the trailing dot.
    pub name: String,
    pub addresses: Vec<IpAddr>,
}

/// Whether `name` is a DNS name of at most 253 characters made of labels of lowercase letters,
/// digits and `-` (not at either end of a label), at most 63 characters each.
#[must_use]
pub fn valid_name(name: &str) -> bool {
    name.len() <= 253
        && name.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}

impl RunnerZone {
    /// Checks sizes and names.
    ///
    /// # Errors
    ///
    /// Returns what is wrong.
    pub fn check(&self) -> Result<(), String> {
        if [
            self.upstreams.len(),
            self.environments.len(),
            self.services.len(),
            self.nodes.len(),
        ]
        .iter()
        .any(|n| *n > MAX_ENTRIES)
        {
            return Err(format!("internal_dns: more than {MAX_ENTRIES} entries"));
        }
        for env in &self.environments {
            let probe = format!("c.{}.{}.{TENANT_ZONE}", env.environment, env.application);
            if !valid_name(&probe) {
                return Err(format!("internal_dns: {probe:?} is not a DNS name"));
            }
        }
        for record in self.services.iter().chain(&self.nodes) {
            let platform = record
                .name
                .strip_suffix(PLATFORM_ZONE)
                .is_some_and(|rest| rest.ends_with('.'));
            if !valid_name(&record.name) || !platform {
                return Err(format!(
                    "internal_dns: {:?} is not a name under .{PLATFORM_ZONE}",
                    record.name
                ));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_checked() {
        assert!(valid_name("web.production.shop.internal"));
        assert!(!valid_name("Web.production.shop.internal"));
        assert!(!valid_name("web..shop.internal"));
        assert!(!valid_name(&format!("{}.internal", "a".repeat(64))));
        assert!(!valid_name("-web.shop.internal"));
        let mut zone = RunnerZone {
            services: vec![ZoneRecord {
                name: "smtp.opngw".into(),
                addresses: vec!["10.0.0.2".parse().unwrap()],
            }],
            ..RunnerZone::default()
        };
        assert!(zone.check().is_ok());
        zone.services[0].name = "smtp.example.com".into();
        assert!(zone.check().is_err());
        zone.services[0].name = "xopngw".into();
        assert!(zone.check().is_err());
    }
}
