//! Realtime (M27): TURN keys and credentials (ADR-0154). The control plane issues time-limited
//! credentials from the installation's TURN master; the edges' relay checks them.

use serde::{Deserialize, Serialize};

/// `[realtime]` in `control.toml`.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RealtimeConfig {
    /// The edges' relay as clients reach it.
    #[serde(default)]
    pub turn: TurnApiConfig,
    /// Own listener of the public realtime API (`/realtime/v1`: TURN credentials, the SFU API and
    /// the meeting join WebSocket) for the gateways, e.g. `0.0.0.0:8090`; nothing else of the
    /// management API is served there (ADR-0155 addendum 2026-12-06).
    #[serde(default)]
    pub listen: Option<std::net::SocketAddr>,
    /// Hosts whose `/realtime/v1` the gateways route to `upstream`, usually the console's host
    /// (the API host of an installation).
    #[serde(default)]
    pub hosts: Vec<String>,
    /// `host:port` of `listen` as the gateways reach it, e.g. `control:8090`.
    #[serde(default)]
    pub upstream: Vec<String>,
    /// Realtime database changes (ADR-0170 §3).
    #[serde(default)]
    pub changes: RealtimeChangesConfig,
}

/// `[realtime.changes]`: the connection limits of realtime database changes.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RealtimeChangesConfig {
    /// Open WebSocket connections per application environment (default 500).
    #[serde(default = "default_per_environment")]
    pub connections_per_environment: usize,
    /// Open WebSocket connections per tenant (default 2,000).
    #[serde(default = "default_per_tenant")]
    pub connections_per_tenant: usize,
}

const fn default_per_environment() -> usize {
    crate::realtime_changes::CONNECTIONS_PER_ENVIRONMENT
}

const fn default_per_tenant() -> usize {
    crate::realtime_changes::CONNECTIONS_PER_TENANT
}

impl Default for RealtimeChangesConfig {
    fn default() -> Self {
        Self {
            connections_per_environment: default_per_environment(),
            connections_per_tenant: default_per_tenant(),
        }
    }
}

/// The path below which the public realtime API lives.
pub const PUBLIC_PREFIX: &str = "/realtime/v1";

impl RealtimeConfig {
    /// The platform routes of `hosts`: `/realtime/v1` to `upstream` (HTTP and WebSocket).
    #[must_use]
    pub fn platform_routes(&self) -> Vec<crate::config::PlatformRoute> {
        if self.listen.is_none() {
            return Vec::new();
        }
        self.hosts
            .iter()
            .map(|host| crate::config::PlatformRoute {
                host: host.clone(),
                prefix: PUBLIC_PREFIX.into(),
                upstream: self.upstream.clone(),
                upstream_tls: false,
                max_body_bytes: Some(1 << 20),
                timeout_ms: None,
                cache: false,
            })
            .collect()
    }
}

/// `[realtime.turn]`: the URLs the credentials API answers.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TurnApiConfig {
    /// Public names or addresses of the edges running `[turn]` (empty: the API answers 503).
    #[serde(default)]
    pub hosts: Vec<String>,
    #[serde(default = "default_port")]
    pub udp_port: u16,
    #[serde(default = "default_port")]
    pub tcp_port: u16,
    /// Port of TURN over TLS (the edges' HTTPS listener by default); 0 leaves `turns:` out.
    #[serde(default = "default_tls_port")]
    pub tls_port: u16,
    /// Only STUN URLs (no relay).
    #[serde(default)]
    pub stun_only: bool,
}

const fn default_port() -> u16 {
    3478
}
const fn default_tls_port() -> u16 {
    443
}

impl Default for TurnApiConfig {
    fn default() -> Self {
        Self {
            hosts: Vec::new(),
            udp_port: default_port(),
            tcp_port: default_port(),
            tls_port: default_tls_port(),
            stun_only: false,
        }
    }
}

/// The realm of the long-term credential mechanism.
pub const REALM: &str = "opngw";

/// Realtime state of the control plane.
#[derive(Debug, Default)]
pub struct Realtime {
    pub config: RealtimeConfig,
    /// Connected media nodes (ADR-0155).
    pub media: std::sync::Arc<crate::media::MediaHub>,
    /// Joined meeting participants (ADR-0156).
    pub rooms: crate::kit::SharedRooms,
    /// Subscribers of realtime database changes (ADR-0170).
    pub changes: std::sync::Arc<crate::realtime_changes::Hub>,
    /// Their WebSocket connections (ADR-0170 §1, §3, §7).
    pub sockets: std::sync::Arc<crate::realtime_changes::Sockets>,
}

impl Realtime {
    #[must_use]
    pub fn new(config: RealtimeConfig) -> Self {
        Self::with_hub(config, std::sync::Arc::default())
    }

    /// With the hub of realtime changes given (tests control its clock).
    #[must_use]
    pub fn with_hub(
        config: RealtimeConfig,
        changes: std::sync::Arc<crate::realtime_changes::Hub>,
    ) -> Self {
        let sockets = crate::realtime_changes::Sockets::new(
            config.changes.connections_per_environment,
            config.changes.connections_per_tenant,
        );
        Self {
            config,
            media: std::sync::Arc::default(),
            rooms: std::sync::Arc::default(),
            changes,
            sockets: std::sync::Arc::new(sockets),
        }
    }
}

/// One entry of `iceServers`, as WebRTC's `RTCIceServer` and Cloudflare's answer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct IceServer {
    pub urls: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential: Option<String>,
}

/// STUN URLs and TURN URLs of the configured hosts.
#[must_use]
pub fn urls(config: &TurnApiConfig) -> (Vec<String>, Vec<String>) {
    let host = |h: &str| {
        if h.contains(':') && !h.starts_with('[') {
            format!("[{h}]")
        } else {
            h.to_owned()
        }
    };
    let stun = config
        .hosts
        .iter()
        .map(|h| format!("stun:{}:{}", host(h), config.udp_port))
        .collect();
    let mut turn = Vec::new();
    if !config.stun_only {
        for h in &config.hosts {
            let h = host(h);
            turn.push(format!("turn:{h}:{}?transport=udp", config.udp_port));
            turn.push(format!("turn:{h}:{}?transport=tcp", config.tcp_port));
            if config.tls_port != 0 {
                turn.push(format!("turns:{h}:{}?transport=tcp", config.tls_port));
            }
        }
    }
    (stun, turn)
}

/// A fresh credential for a key: username, password and the ICE servers.
#[must_use]
pub fn ice_servers(
    config: &TurnApiConfig,
    master: &[u8],
    key_uid: &str,
    expires: i64,
) -> (String, Vec<IceServer>) {
    let mut random = [0u8; 6];
    let _ = ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut random);
    let nonce = base64::Engine::encode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, random);
    let username = opngw_core::turn::username(expires, key_uid, &nonce);
    let secret = opngw_core::turn::key_secret(master, key_uid);
    let credential = opngw_core::turn::credential(&secret, &username);
    let (stun, turn) = urls(config);
    let mut servers = vec![IceServer {
        urls: stun,
        username: None,
        credential: None,
    }];
    if !turn.is_empty() {
        servers.push(IceServer {
            urls: turn,
            username: Some(username.clone()),
            credential: Some(credential),
        });
    }
    (username, servers)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn urls_per_host_and_credentials_the_edges_accept() {
        let config = TurnApiConfig {
            hosts: vec!["turn.example.com".into(), "2001:db8::1".into()],
            ..TurnApiConfig::default()
        };
        let (stun, turn) = urls(&config);
        assert_eq!(
            stun,
            ["stun:turn.example.com:3478", "stun:[2001:db8::1]:3478"]
        );
        assert_eq!(turn.len(), 6);
        assert_eq!(turn[2], "turns:turn.example.com:443?transport=tcp");
        let (username, servers) = ice_servers(&config, &[1; 32], "k1", 2_000_000_000);
        assert_eq!(
            opngw_core::turn::parse_username(&username),
            Some((2_000_000_000, "k1"))
        );
        let relay = &servers[1];
        let expected =
            opngw_core::turn::credential(&opngw_core::turn::key_secret(&[1; 32], "k1"), &username);
        assert_eq!(relay.credential.as_deref(), Some(expected.as_str()));
        let stun_only = TurnApiConfig {
            stun_only: true,
            ..config
        };
        assert_eq!(ice_servers(&stun_only, &[1; 32], "k1", 1).1.len(), 1);
    }
}
