//! The internal DNS zone (ADR-0118): `<component>.<environment>.<application>.internal` for the
//! tenant that owns the application, `smtp.opngw` for every tenant and `<node>.node.opngw` for the
//! platform. The control plane builds each runner's part from what it knows and signs it into the
//! runner's assignment; the runner answers it from there, also while the control plane is away.

use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, SocketAddr};

use hickory_resolver::proto::rr::Name;
pub use opngw_core::internal_dns::{
    PLATFORM_ZONE, RunnerZone, TENANT_ZONE, ZoneEnvironment, ZoneRecord,
};
use opngw_core::workload::Workload;
use serde::Deserialize;

use crate::store::ZoneNode;

/// The first agent release that serves the internal zone; older ones refuse an assignment with a
/// field they do not know (ADR-0120 addendum).
pub const INTERNAL_DNS_AGENT: &str = "0.1.6";

/// The SMTP submission listener's private name (ADR-0108 §10).
pub const SMTP_NAME: &str = "smtp.opngw";
/// TTL of component and binding records: containers come and go with deployments.
pub const COMPONENT_TTL: u32 = 5;
/// Most upstream resolvers.
const MAX_UPSTREAMS: usize = 4;
/// Upstreams without configured ones (ADR-0118 addendum 2026-12-06): Cloudflare's resolvers; the
/// runner's resolver skips the IPv6 ones at once on hosts without an IPv6 route.
pub const DEFAULT_UPSTREAMS: [&str; 4] = [
    "1.1.1.1",
    "1.0.0.1",
    "2606:4700:4700::1111",
    "2606:4700:4700::1001",
];
/// The upstream entry that keeps the runner host's own resolvers.
pub const SYSTEM_UPSTREAMS: &str = "system";

const fn default_enabled() -> bool {
    true
}
const fn default_ttl() -> u32 {
    60
}

/// `[hosting.internal_dns]`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InternalDnsConfig {
    /// Whether runners serve the internal zone (default `true`).
    #[serde(default = "default_enabled")]
    pub enabled: bool,
    /// Resolvers runners forward every other name to, `ip` or `ip:port` (at most 4); empty:
    /// Cloudflare's ([`DEFAULT_UPSTREAMS`]); `["system"]`: the resolver container's own, i.e. the
    /// runner host's.
    #[serde(default)]
    pub upstreams: Vec<String>,
    /// Addresses under which containers reach the control plane's own services (`smtp.opngw`).
    #[serde(default)]
    pub service_addresses: Vec<IpAddr>,
    /// TTL of service and node records in seconds (default 60).
    #[serde(default = "default_ttl")]
    pub ttl_seconds: u32,
}

impl Default for InternalDnsConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            upstreams: Vec::new(),
            service_addresses: Vec::new(),
            ttl_seconds: default_ttl(),
        }
    }
}

impl InternalDnsConfig {
    /// The upstreams as socket addresses (port 53 unless given): Cloudflare's without configured
    /// ones, none (the runner host's) for `["system"]`; invalid entries are reported.
    ///
    /// # Errors
    ///
    /// Returns the first entry that is neither an address nor `address:port`, or too many.
    pub fn upstream_addresses(&self) -> Result<Vec<SocketAddr>, String> {
        if self.upstreams.len() > MAX_UPSTREAMS {
            return Err(format!("at most {MAX_UPSTREAMS} upstreams"));
        }
        if self.upstreams.iter().any(|u| u.trim() == SYSTEM_UPSTREAMS) {
            if self.upstreams.len() > 1 {
                return Err(format!(
                    "upstream {SYSTEM_UPSTREAMS:?} cannot be combined with addresses"
                ));
            }
            return Ok(Vec::new());
        }
        let configured: Vec<&str> = if self.upstreams.is_empty() {
            DEFAULT_UPSTREAMS.to_vec()
        } else {
            self.upstreams.iter().map(|u| u.trim()).collect()
        };
        configured
            .into_iter()
            .map(|text: &str| {
                text.parse::<SocketAddr>()
                    .or_else(|_| text.parse::<IpAddr>().map(|ip| SocketAddr::new(ip, 53)))
                    .map_err(|_| format!("upstream {text:?} is not an address"))
            })
            .collect()
    }

    /// Checks the settings once at startup.
    ///
    /// # Errors
    ///
    /// Returns what is wrong.
    pub fn validate(&self) -> Result<(), String> {
        self.upstream_addresses()?;
        if self.ttl_seconds == 0 || self.ttl_seconds > 86_400 {
            return Err("ttl_seconds must be between 1 and 86400".into());
        }
        Ok(())
    }
}

/// Whether `name` is a valid internal name (see [`opngw_core::internal_dns::valid_name`]) that
/// hickory parses as well, the same way the runner will.
#[must_use]
pub fn valid_name(name: &str) -> bool {
    opngw_core::internal_dns::valid_name(name) && Name::from_ascii(format!("{name}.")).is_ok()
}

/// A node name as a DNS label: lowercased, other characters than letters, digits and `-` become
/// `-`; `None` when nothing usable is left.
fn node_label(name: &str) -> Option<String> {
    let label: String = name
        .to_ascii_lowercase()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' {
                c
            } else {
                '-'
            }
        })
        .collect();
    let label = label.trim_matches('-').to_owned();
    (!label.is_empty() && label.len() <= 63).then_some(label)
}

/// A node's address: its recorded internal address, else the host of its edge endpoint when that
/// is an address.
fn node_address(node: &ZoneNode) -> Option<IpAddr> {
    node.internal_address.or_else(|| {
        let endpoint = node.edge_endpoint.as_deref()?;
        endpoint
            .parse::<SocketAddr>()
            .map(|a| a.ip())
            .or_else(|_| endpoint.parse::<IpAddr>())
            .ok()
    })
}

/// Builds a runner's part of the internal zone.
///
/// `applications` maps application ids to names; `smtp` says whether the SMTP submission listener
/// runs. Names that do not form valid DNS names are left out and logged.
#[must_use]
pub fn runner_zone<S: std::hash::BuildHasher>(
    config: &InternalDnsConfig,
    smtp: bool,
    workloads: &[Workload],
    applications: &HashMap<String, String, S>,
    nodes: &[ZoneNode],
) -> RunnerZone {
    let mut environments = BTreeMap::new();
    for workload in workloads {
        let Some(application) = applications.get(&workload.application) else {
            continue;
        };
        let probe = format!("c.{}.{application}.{TENANT_ZONE}", workload.environment);
        if !valid_name(&probe) {
            tracing::warn!(
                application,
                environment = workload.environment,
                "no internal DNS name for this environment"
            );
            continue;
        }
        environments
            .entry(workload.network.clone())
            .or_insert_with(|| ZoneEnvironment {
                network: workload.network.clone(),
                tenant: workload.tenant.clone(),
                application: application.clone(),
                environment: workload.environment.clone(),
            });
    }
    let mut services = Vec::new();
    if smtp && !config.service_addresses.is_empty() {
        services.push(ZoneRecord {
            name: SMTP_NAME.into(),
            addresses: config.service_addresses.clone(),
        });
    }
    let mut seen = std::collections::BTreeSet::new();
    let node_records = nodes
        .iter()
        .filter_map(|node| {
            let label = node_label(&node.name)?;
            let address = node_address(node)?;
            let name = format!("{label}.node.{PLATFORM_ZONE}");
            (valid_name(&name) && seen.insert(name.clone())).then(|| ZoneRecord {
                name,
                addresses: vec![address],
            })
        })
        .collect();
    RunnerZone {
        ttl: config.ttl_seconds,
        component_ttl: COMPONENT_TTL,
        upstreams: config.upstream_addresses().unwrap_or_default(),
        environments: environments.into_values().collect(),
        services,
        nodes: node_records,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn workload(id: &str, application: &str, environment: &str, network: &str) -> Workload {
        Workload {
            id: id.into(),
            tenant: "t1".into(),
            application: application.into(),
            environment: environment.into(),
            component: "web".into(),
            network: network.into(),
            replicas: 1,
            ..Workload::default()
        }
    }

    fn node(name: &str, internal: Option<&str>, edge: Option<&str>) -> ZoneNode {
        ZoneNode {
            name: name.into(),
            internal_address: internal.map(|a| a.parse().unwrap()),
            edge_endpoint: edge.map(str::to_owned),
        }
    }

    #[test]
    fn environments_services_and_nodes_make_the_zone() {
        let config = InternalDnsConfig {
            upstreams: vec!["9.9.9.9".into(), "[2620:fe::fe]:53".into()],
            service_addresses: vec!["10.0.0.2".parse().unwrap()],
            ..InternalDnsConfig::default()
        };
        let apps = HashMap::from([("a1".to_owned(), "shop".to_owned())]);
        let workloads = [
            workload("w1", "a1", "production", "opngw-a1-production"),
            workload("w2", "a1", "production", "opngw-a1-production"),
            workload("w3", "a1", "staging", "opngw-a1-staging"),
            workload("w4", "unknown", "production", "opngw-x"),
        ];
        let nodes = [
            node("Runner_1", Some("10.0.0.5"), None),
            node("gw", None, Some("10.0.0.7:8443")),
            node("edge", None, Some("edge.example.com:8443")),
        ];
        let zone = runner_zone(&config, true, &workloads, &apps, &nodes);
        assert_eq!(zone.ttl, 60);
        assert_eq!(zone.component_ttl, COMPONENT_TTL);
        assert_eq!(
            zone.upstreams,
            vec![
                "9.9.9.9:53".parse().unwrap(),
                "[2620:fe::fe]:53".parse().unwrap()
            ]
        );
        assert_eq!(zone.environments.len(), 2);
        assert_eq!(zone.environments[0].network, "opngw-a1-production");
        assert_eq!(zone.environments[0].application, "shop");
        assert_eq!(zone.environments[0].tenant, "t1");
        assert_eq!(zone.services[0].name, "smtp.opngw");
        let names: Vec<_> = zone.nodes.iter().map(|r| r.name.as_str()).collect();
        assert_eq!(names, ["runner-1.node.opngw", "gw.node.opngw"]);
        assert_eq!(
            zone.nodes[1].addresses,
            ["10.0.0.7".parse::<IpAddr>().unwrap()]
        );
    }

    #[test]
    fn smtp_needs_the_listener_and_an_address() {
        let config = InternalDnsConfig::default();
        let zone = runner_zone(&config, true, &[], &HashMap::new(), &[]);
        assert_eq!(zone.services, Vec::<ZoneRecord>::new());
        let config = InternalDnsConfig {
            service_addresses: vec!["10.0.0.2".parse().unwrap()],
            ..InternalDnsConfig::default()
        };
        let zone = runner_zone(&config, false, &[], &HashMap::new(), &[]);
        assert_eq!(zone.services, Vec::<ZoneRecord>::new());
    }

    #[test]
    fn names_are_checked() {
        assert!(valid_name("web.production.shop.internal"));
        assert!(!valid_name("Web.production.shop.internal"));
        let apps = HashMap::from([("a1".to_owned(), "Not A Label".to_owned())]);
        let zone = runner_zone(
            &InternalDnsConfig::default(),
            false,
            &[workload("w1", "a1", "production", "n")],
            &apps,
            &[],
        );
        assert_eq!(zone.environments, Vec::<ZoneEnvironment>::new());
    }

    #[test]
    fn upstreams_default_to_cloudflare_and_system_keeps_the_hosts() {
        let config = InternalDnsConfig::default();
        let expected: Vec<SocketAddr> = [
            "1.1.1.1:53",
            "1.0.0.1:53",
            "[2606:4700:4700::1111]:53",
            "[2606:4700:4700::1001]:53",
        ]
        .iter()
        .map(|a| a.parse().unwrap())
        .collect();
        assert_eq!(config.upstream_addresses().unwrap(), expected);
        let zone = runner_zone(&config, false, &[], &HashMap::new(), &[]);
        assert_eq!(zone.upstreams, expected);
        let system = InternalDnsConfig {
            upstreams: vec!["system".into()],
            ..InternalDnsConfig::default()
        };
        assert_eq!(system.upstream_addresses().unwrap(), Vec::new());
        let lan = InternalDnsConfig {
            upstreams: vec!["10.0.0.10".into()],
            ..InternalDnsConfig::default()
        };
        assert_eq!(
            lan.upstream_addresses().unwrap(),
            ["10.0.0.10:53".parse::<SocketAddr>().unwrap()]
        );
    }

    #[test]
    fn upstreams_are_validated() {
        let mut config = InternalDnsConfig {
            upstreams: vec!["resolver.example".into()],
            ..InternalDnsConfig::default()
        };
        assert!(config.validate().is_err());
        config.upstreams = vec!["1.1.1.1".into(); 5];
        assert!(config.validate().is_err());
        config.upstreams = vec!["1.1.1.1:5353".into()];
        assert!(config.validate().is_ok());
        config.upstreams = vec!["system".into(), "1.1.1.1".into()];
        assert!(config.validate().is_err());
        config.ttl_seconds = 0;
        assert!(config.validate().is_err());
    }

    #[test]
    fn the_zone_rides_in_the_assignment() {
        let zone = runner_zone(
            &InternalDnsConfig {
                service_addresses: vec!["10.0.0.2".parse().unwrap()],
                ..InternalDnsConfig::default()
            },
            true,
            &[workload("w1", "a1", "production", "n1")],
            &HashMap::from([("a1".to_owned(), "shop".to_owned())]),
            &[],
        );
        let assignment = opngw_core::workload::Assignment {
            version: 3,
            internal_dns: Some(zone.clone()),
            ..opngw_core::workload::Assignment::default()
        };
        let bytes = serde_json::to_vec(&assignment).unwrap();
        let back = opngw_core::workload::Assignment::from_json(&bytes).unwrap();
        assert_eq!(back.internal_dns, Some(zone));
    }
}
