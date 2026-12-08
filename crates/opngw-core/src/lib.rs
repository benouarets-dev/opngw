//! Shared types and configuration schema of opngw.

pub mod app_metrics;
pub mod audit;
pub mod auth;
pub mod config;
pub mod cron;
pub mod delta;
pub mod dns;
pub mod firewall;
pub mod internal_dns;
pub mod manifest;
pub mod net;
pub mod ratelimit;
pub mod regional;
pub mod snapshot;
pub mod transform;
pub mod turn;
pub mod workers_runtime;
pub mod workload;

/// Version of the opngw components: `OPNGW_BUILD_VERSION` at build time when set (a release built
/// for a version that is not in `Cargo.toml`, such as a lab build `0.2.0-dev.202612051200`), else
/// the workspace version.
pub const VERSION: &str = match option_env!("OPNGW_BUILD_VERSION") {
    Some(version) if !version.is_empty() => version,
    _ => env!("CARGO_PKG_VERSION"),
};

/// Role of a network node in the cluster (PLAN §6.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NodeRole {
    /// Load balancer in front of the gateways.
    Edge,
    /// Data plane of a region.
    Gateway,
    /// Runs hosted applications (M18).
    Runner,
    /// Serves object storage (M19).
    Storage,
    /// Serves SQLite databases (M19).
    Database,
    /// Runs the WebRTC SFU (M27, ADR-0155).
    Media,
    /// Builds images only and receives nothing but build jobs (M18, ADR-0167).
    Builder,
}

impl NodeRole {
    /// Name of the role as used in setup keys and certificates.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Edge => "edge",
            Self::Gateway => "gateway",
            Self::Runner => "runner",
            Self::Storage => "storage",
            Self::Database => "database",
            Self::Media => "media",
            Self::Builder => "builder",
        }
    }

    /// Whether nodes of this role serve traffic and receive routing configuration, tenant
    /// secrets and log queries (gateways and edges).
    #[must_use]
    pub const fn is_data_plane(self) -> bool {
        matches!(self, Self::Edge | Self::Gateway)
    }

    /// Parses the name produced by [`NodeRole::as_str`].
    #[must_use]
    pub fn parse(name: &str) -> Option<Self> {
        match name {
            "edge" => Some(Self::Edge),
            "gateway" => Some(Self::Gateway),
            "runner" => Some(Self::Runner),
            "storage" => Some(Self::Storage),
            "database" => Some(Self::Database),
            "media" => Some(Self::Media),
            "builder" => Some(Self::Builder),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_is_set() {
        assert_ne!(VERSION, "");
    }

    #[test]
    fn role_names() {
        assert_eq!(NodeRole::Edge.as_str(), "edge");
        assert_eq!(NodeRole::Gateway.as_str(), "gateway");
        assert_eq!(NodeRole::parse("runner"), Some(NodeRole::Runner));
        assert_eq!(NodeRole::parse("storage"), Some(NodeRole::Storage));
        assert_eq!(NodeRole::parse("database"), Some(NodeRole::Database));
        assert_eq!(NodeRole::parse("media"), Some(NodeRole::Media));
        assert!(!NodeRole::Database.is_data_plane());
        assert!(NodeRole::Gateway.is_data_plane() && NodeRole::Edge.is_data_plane());
        assert!(!NodeRole::Runner.is_data_plane() && !NodeRole::Storage.is_data_plane());
    }
}
