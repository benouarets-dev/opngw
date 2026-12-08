//! Gateway configuration schema (PLAN §5).
//!
//! In M1 the configuration is read from a TOML file; from M2 the same schema is delivered as signed
//! snapshots by the sync API. Unknown fields are rejected so that typos never silently disable a
//! setting.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::auth::{ApiKeyConfig, DirectoryConfig, RouteAccess, validate_access};

/// Errors while loading or validating a configuration.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    /// The file could not be read.
    #[error("cannot read {path}: {source}")]
    Io {
        /// Path of the configuration file.
        path: PathBuf,
        /// Underlying I/O error.
        source: std::io::Error,
    },
    /// The file is not valid TOML or does not match the schema.
    #[error("invalid configuration: {0}")]
    Parse(#[from] toml::de::Error),
    /// The configuration is well-formed but semantically invalid.
    #[error("invalid configuration: {0}")]
    Invalid(String),
}

/// Complete gateway configuration.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GatewayConfig {
    /// Public HTTPS listener.
    pub listener: ListenerConfig,
    /// Connection and request limits.
    #[serde(default)]
    pub limits: Limits,
    /// Internal endpoint for metrics and probes.
    #[serde(default)]
    pub admin: AdminConfig,
    /// Target pools that routes forward to.
    #[serde(default, rename = "pool")]
    pub pools: Vec<PoolConfig>,
    /// Routes, matched by host and longest path prefix.
    #[serde(default, rename = "route")]
    pub routes: Vec<RouteConfig>,
    /// API keys (static mode; with `[sync]` they come from the control plane).
    #[serde(default, rename = "api_key")]
    pub api_keys: Vec<ApiKeyConfig>,
    /// OAuth/OIDC directories (static mode; with `[sync]` they come from the control plane).
    #[serde(default, rename = "directory")]
    pub directories: Vec<DirectoryConfig>,
    /// Signing of the identity header sent to targets.
    #[serde(default)]
    pub identity: IdentityConfig,
    /// mTLS to targets in static mode (with `[sync]` the control plane provides trust and certificate).
    pub upstream_tls: Option<UpstreamTlsFiles>,
    /// Local web applications for a reserved management host, available alongside sync routes.
    pub local_management: Option<LocalManagementConfig>,
    /// Receive pools and routes from the control plane instead of this file.
    pub sync: Option<SyncClientConfig>,
    /// PEM file with additional CA certificates trusted for identity provider endpoints (JWKS,
    /// token introspection), e.g. an internal Keycloak; public CA roots are always trusted.
    #[serde(default)]
    pub idp_ca: Option<std::path::PathBuf>,
    /// Country and network databases for the rule fields `ip.country`, `ip.asn` and `ip.as_org`.
    #[serde(default)]
    pub geoip: Option<GeoIpConfig>,
    /// Local password hash lists (SHA-1 HIBP or SHA-256) for leaked-credential checks (M11).
    #[serde(default)]
    pub leaked_credentials: Option<LeakedCredentialsFiles>,
    /// Optional authoritative DNS server (UDP/TCP + `DNSSEC`, M14).
    #[serde(default)]
    pub dns: Option<crate::dns::DnsServerConfig>,
    /// Optional inbound SMTP listener for email routing on a gateway, e.g. of a single-host
    /// installation without edges (ADR-0157); requires `[sync]`.
    #[serde(default)]
    pub smtp: Option<SmtpConfig>,
}

/// Routes for management web applications on this gateway's own host.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalManagementConfig {
    /// Exact hostname, reserved for these routes alone.
    pub host: String,
    /// Plain HTTP pools on numeric loopback addresses.
    #[serde(rename = "pool")]
    pub pools: Vec<PoolConfig>,
    /// Routes on the reserved hostname, with authentication enforced by the application.
    #[serde(rename = "route")]
    pub routes: Vec<RouteConfig>,
}

impl LocalManagementConfig {
    fn validate(&mut self) -> Result<(), ConfigError> {
        self.host = normalize_host(&self.host)
            .filter(|host| !host.starts_with("*."))
            .ok_or_else(|| {
                ConfigError::Invalid("local_management.host must be an exact hostname".into())
            })?;
        for pool in &self.pools {
            if pool.tls
                || pool.health_check.is_some()
                || pool.targets.iter().any(|target| {
                    !target
                        .parse::<std::net::SocketAddr>()
                        .is_ok_and(|address| address.ip().is_loopback())
                })
            {
                return Err(ConfigError::Invalid("local_management pools require loopback HTTP targets without active health checks".into()));
            }
        }
        for route in &mut self.routes {
            if route.host.is_some()
                || route.tenant.is_some()
                || route.version.is_some()
                || !route.access.public
            {
                return Err(ConfigError::Invalid("local_management routes inherit the host and require public application access without a tenant or version".into()));
            }
            route.host = Some(self.host.clone());
        }
        validate_routing(&self.pools, &mut self.routes)?;
        validate_access(&self.routes, &[], &[])
    }
}

/// Configuration file of an edge node (`opngw-edge`, PLAN §6.1): terminates TLS with the listener
/// certificates of the control plane and forwards to healthy gateways over node mTLS.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EdgeConfig {
    /// Public HTTPS listener (`edge_address` and `edge_advertise` do not apply).
    pub listener: ListenerConfig,
    /// Connection and request limits.
    #[serde(default)]
    pub limits: Limits,
    /// Internal endpoint for metrics and probes; `/readyz` reports whether a gateway is healthy.
    #[serde(default)]
    pub admin: AdminConfig,
    /// Connection to the control plane (required: gateways and certificates come from there).
    pub sync: SyncClientConfig,
    /// Geo and latency steering across gateway regions (PLAN §9.1, M13).
    #[serde(default)]
    pub steering: SteeringConfig,
    /// Optional authoritative DNS server (UDP/TCP + `DNSSEC`, M14).
    #[serde(default)]
    pub dns: Option<crate::dns::DnsServerConfig>,
    /// Optional inbound SMTP listener for email routing (M26, ADR-0111).
    #[serde(default)]
    pub smtp: Option<SmtpConfig>,
    /// Optional STUN/TURN relay (M27, ADR-0154).
    #[serde(default)]
    pub turn: Option<crate::turn::TurnServerConfig>,
}

fn default_smtp_address() -> String {
    "[::]:25".to_owned()
}
const fn default_smtp_message_bytes() -> usize {
    25 * 1024 * 1024
}
const fn default_smtp_recipients() -> usize {
    50
}
const fn default_smtp_rate() -> u32 {
    30
}
const fn default_smtp_connections() -> usize {
    512
}
const fn default_smtp_connections_per_ip() -> usize {
    8
}

/// `[smtp]` of `opngw-edge` and `opngw-gateway`: inbound mail for the routing domains of tenants
/// (ADR-0111, ADR-0157).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SmtpConfig {
    /// Listen address (default `[::]:25`; development and tests use a high port).
    #[serde(default = "default_smtp_address")]
    pub address: String,
    /// The edge's public mail host name: banner, `EHLO` answer, `Received` and the authserv-id of
    /// `Authentication-Results`; one of the control plane's `[email.routing] mx` hosts.
    pub hostname: String,
    /// Largest message in bytes (default and at most 25 MiB).
    #[serde(default = "default_smtp_message_bytes")]
    pub max_message_bytes: usize,
    /// Recipients per message (default 50, at most 100).
    #[serde(default = "default_smtp_recipients")]
    pub max_recipients: usize,
    /// Messages per minute from one client address (default 30).
    #[serde(default = "default_smtp_rate")]
    pub messages_per_minute_per_ip: u32,
    /// Open connections at most (default 512).
    #[serde(default = "default_smtp_connections")]
    pub max_connections: usize,
    /// Open connections from one client address at most (default 8).
    #[serde(default = "default_smtp_connections_per_ip")]
    pub max_connections_per_ip: usize,
    /// Refuse `MAIL FROM` before `STARTTLS` (default off).
    #[serde(default)]
    pub require_tls: bool,
    /// DNS blocklist zones queried for every public client address (ADR-0157 §3; at most 8,
    /// default none): a listed client is refused with `554 5.7.1` at the greeting.
    #[serde(default)]
    pub dnsbl: Vec<String>,
}

/// DNS blocklist zones of `[smtp] dnsbl` at most.
pub const MAX_DNSBL_ZONES: usize = 8;

/// Largest message the inbound SMTP listener takes (ADR-0111).
pub const MAX_SMTP_MESSAGE_BYTES: usize = 25 * 1024 * 1024;

impl SmtpConfig {
    /// Checks the settings.
    ///
    /// # Errors
    ///
    /// Returns what is wrong.
    pub fn validate(&self) -> Result<(), ConfigError> {
        let invalid = |m: &str| Err(ConfigError::Invalid(format!("smtp: {m}")));
        let host = self.hostname.trim_end_matches('.');
        if host.is_empty()
            || host.len() > 253
            || !host.contains('.')
            || !host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
        {
            return invalid("hostname is the edge's public mail host name, e.g. mx1.example.com");
        }
        if !(1024..=MAX_SMTP_MESSAGE_BYTES).contains(&self.max_message_bytes) {
            return invalid("max_message_bytes is between 1 KiB and 25 MiB");
        }
        if !(1..=100).contains(&self.max_recipients) {
            return invalid("max_recipients is between 1 and 100");
        }
        if self.messages_per_minute_per_ip == 0
            || self.max_connections == 0
            || self.max_connections_per_ip == 0
        {
            return invalid(
                "messages_per_minute_per_ip, max_connections and max_connections_per_ip are positive",
            );
        }
        if self.dnsbl.len() > MAX_DNSBL_ZONES {
            return invalid("dnsbl lists at most 8 zones");
        }
        if self.dnsbl.iter().any(|zone| {
            let zone = zone.trim_end_matches('.');
            zone.is_empty()
                || zone.len() > 200
                || !zone.contains('.')
                || zone.starts_with('.')
                || zone.contains("..")
                || !zone
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.' || b == b'_')
        }) {
            return invalid("dnsbl lists DNS zones, e.g. zen.dnsbl.example");
        }
        Ok(())
    }
}

/// How `opngw-edge` chooses among healthy gateways across regions (M13).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SteeringPolicy {
    /// Prefer gateways in the edge's own region (lowest latency first), else lowest latency overall.
    #[default]
    LocalFirst,
    /// Always pick the lowest-latency healthy gateway(s) across all regions.
    LowestLatency,
    /// Map client country via `geo_regions` to a preferred region (lowest latency within it),
    /// falling back to `lowest_latency` when no mapping or healthy gateway exists.
    GeoLatency,
}

/// Geo/latency steering settings for `opngw-edge` (M13).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct SteeringConfig {
    /// Region selection strategy (`local_first`, `lowest_latency`, `geo_latency`).
    pub policy: SteeringPolicy,
    /// ISO 3166-1 alpha-2 country code (e.g. `"DE"`, `"US"`) to preferred gateway region name.
    pub geo_regions: HashMap<String, String>,
    /// Local `MaxMind` `.mmdb` country database files used for `geo_latency` steering.
    pub geoip_databases: Vec<PathBuf>,
}

impl EdgeConfig {
    /// Reads, parses and validates a TOML configuration file.
    ///
    /// # Errors
    ///
    /// Returns an error if the file cannot be read, is not valid TOML or fails validation.
    pub fn load(path: &std::path::Path) -> Result<Self, ConfigError> {
        let text = std::fs::read_to_string(path).map_err(|source| ConfigError::Io {
            path: path.into(),
            source,
        })?;
        Self::from_toml(&text)
    }

    /// Parses and validates a TOML configuration.
    ///
    /// # Errors
    ///
    /// Returns an error if the text is not valid TOML or fails validation.
    pub fn from_toml(text: &str) -> Result<Self, ConfigError> {
        let config: Self = toml::from_str(text)?;
        if config.listener.edge_address.is_some() || config.listener.edge_advertise.is_some() {
            return Err(ConfigError::Invalid(
                "listener.edge_address and edge_advertise are gateway options".to_owned(),
            ));
        }
        if config.limits.max_connections == 0 || config.limits.request_timeout_ms == 0 {
            return Err(ConfigError::Invalid(
                "limits: max_connections and request_timeout_ms must be positive".to_owned(),
            ));
        }
        config.sync.validate()?;
        if let Some(smtp) = &config.smtp {
            smtp.validate()?;
        }
        if let Some(turn) = &config.turn {
            turn.validate().map_err(ConfigError::Invalid)?;
        }
        for (country, region) in &config.steering.geo_regions {
            let country_ok = country.len() == 2 && country.bytes().all(|b| b.is_ascii_uppercase());
            let region_ok = !region.is_empty()
                && region.len() <= 32
                && region
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
            if !country_ok || !region_ok {
                return Err(ConfigError::Invalid(format!(
                    "steering.geo_regions: invalid mapping {country:?} -> {region:?}"
                )));
            }
        }
        Ok(config)
    }
}

/// Database files in the `MaxMind` DB format (`.mmdb`, e.g. `GeoLite2` Country and ASN, DB-IP Lite,
/// `IPinfo` Lite); combined in order, reloaded when they change.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GeoIpConfig {
    /// Database files.
    pub databases: Vec<PathBuf>,
}

/// Local password hash list files (line-delimited 40-hex SHA-1 HIBP or 64-hex SHA-256 digests,
/// optional `:count` suffix); merged and reloaded on change without third-party calls (M11).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LeakedCredentialsFiles {
    /// Hash list files.
    pub lists: Vec<PathBuf>,
}

/// Files for mTLS to targets in static mode.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpstreamTlsFiles {
    /// PEM file with the CA certificates that target certificates must chain to.
    pub ca: PathBuf,
    /// PEM file with the gateway's client certificate chain.
    pub cert: PathBuf,
    /// PEM file with its private key.
    pub key: PathBuf,
}

/// Signed identity header (PLAN §5.5).
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdentityConfig {
    /// PKCS#8 file of this gateway's Ed25519 key, created on first start. Defaults to
    /// `<sync.state_dir>/identity.pk8`; without `[sync]` an ephemeral key is used.
    pub key_file: Option<PathBuf>,
}

/// Connection of a node to the sync API of the control plane (PLAN §3.5).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SyncClientConfig {
    /// Sync API endpoint, e.g. `https://control.internal:8444`.
    pub endpoint: String,
    /// PEM file with the CA certificate that signed the sync API certificate.
    pub ca: PathBuf,
    /// Server name expected in the sync API certificate (defaults to the endpoint host).
    pub server_name: Option<String>,
    /// File containing the node token (never put it into this file). Defaults to
    /// `<state_dir>/node.token`; a node that joins with a setup key writes its token there.
    pub token_file: Option<PathBuf>,
    /// File with a setup key (PLAN §6.5); alternatively the `OPNGW_SETUP_KEY` environment
    /// variable. Only used while the node has no token yet.
    pub setup_key_file: Option<PathBuf>,
    /// Name a joining node suggests (defaults to the host name).
    pub node_name: Option<String>,
    /// Ed25519 public key (base64) of the control plane; snapshots with other signatures are
    /// rejected. A node that joins with a setup key receives it over the pinned TLS connection.
    pub signing_key: Option<String>,
    /// Directory for the last valid snapshot (static stability after a restart).
    pub state_dir: PathBuf,
}

impl SyncClientConfig {
    /// The node token file.
    #[must_use]
    pub fn token_path(&self) -> PathBuf {
        self.token_file
            .clone()
            .unwrap_or_else(|| self.state_dir.join("node.token"))
    }
}

impl SyncClientConfig {
    fn validate(&self) -> Result<(), ConfigError> {
        if !self.endpoint.starts_with("https://") {
            return Err(ConfigError::Invalid(
                "sync.endpoint must use https".to_owned(),
            ));
        }
        if self
            .signing_key
            .as_deref()
            .is_some_and(|k| k.trim().is_empty())
        {
            return Err(ConfigError::Invalid(
                "sync.signing_key must not be empty (leave it out to receive it on join)"
                    .to_owned(),
            ));
        }
        Ok(())
    }
}

/// Public HTTPS listener.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListenerConfig {
    /// Socket address, e.g. `0.0.0.0:8443`.
    pub address: String,
    /// Plain HTTP listener (e.g. `0.0.0.0:80`): answers ACME HTTP-01 challenges and redirects
    /// everything else to HTTPS.
    pub http_address: Option<String>,
    /// Listener for edge nodes (e.g. `0.0.0.0:8444`): TLS 1.3 with this node's identity, only
    /// accepting edge nodes of the cluster (mTLS with node certificates, needs `[sync]`).
    pub edge_address: Option<String>,
    /// Address edges use to reach the edge listener (`host:port`), if it differs from
    /// `edge_address`; by default the control plane combines the port with the address the node
    /// connects from.
    pub edge_advertise: Option<String>,
    /// No longer used: the public PostgreSQL listener was removed (ADR-0083). Accepted so that
    /// older configuration files still load; the gateway warns when it is set.
    #[serde(default)]
    pub postgres_address: Option<String>,
    /// Bindings listener (e.g. `0.0.0.0:7443`, ADR-0083): TLS 1.3 with this node's identity,
    /// only for the runners' bindings proxies (environment identities of the infrastructure CA);
    /// reachable inside the installation only.
    #[serde(default)]
    pub bindings_address: Option<String>,
    /// Load balancers in HTTP mode in front of the gateway: from these networks the client address
    /// is taken from `X-Forwarded-For` (the rightmost address outside these networks).
    #[serde(default)]
    pub trusted_proxies: Vec<crate::net::Network>,
    /// Load balancers in TCP mode: connections from these networks must start with a PROXY
    /// protocol v2 header carrying the client address; other connections are served as usual.
    #[serde(default)]
    pub proxy_protocol: Vec<crate::net::Network>,
    /// Enable HTTP/3 over QUIC (UDP) on the same address/port as `address` and advertise
    /// `Alt-Svc` on HTTP/1.1 and HTTP/2 responses (M13).
    #[serde(default)]
    pub http3: bool,
    /// TLS settings; plain-text listeners are not supported.
    #[serde(default)]
    pub tls: TlsConfig,
}

/// Default TLS certificate of the listener (certificates from the control plane are selected by
/// SNI). Without `cert` and `key`, a self-signed certificate is generated at start.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TlsConfig {
    /// PEM file with the certificate chain (leaf first).
    pub cert: Option<PathBuf>,
    /// PEM file with the private key.
    pub key: Option<PathBuf>,
    /// Minimum TLS version. Defaults to 1.3; 1.2 can be enabled for legacy clients.
    #[serde(default)]
    pub min_version: TlsVersion,
    /// Optional PEM file of CA certificate(s) trusted for consumer mTLS in static mode (M11).
    #[serde(default)]
    pub client_ca: Option<PathBuf>,
}

/// Minimum accepted TLS protocol version.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
pub enum TlsVersion {
    /// TLS 1.2 (AEAD cipher suites only) and TLS 1.3.
    #[serde(rename = "1.2")]
    Tls12,
    /// TLS 1.3 only.
    #[default]
    #[serde(rename = "1.3")]
    Tls13,
}

/// Connection and request limits (ADR-0007: every buffer is bounded).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Limits {
    /// Maximum number of concurrent client connections.
    pub max_connections: usize,
    /// Maximum concurrent connections per client address (IPv6: per /64); 0 = no limit.
    pub max_connections_per_ip: usize,
    /// Maximum size of the request head (HTTP/1.1) or header list (HTTP/2) in bytes.
    pub max_header_bytes: usize,
    /// Maximum request body size in bytes.
    pub max_body_bytes: u64,
    /// Maximum concurrent HTTP/2 streams per connection.
    pub max_concurrent_streams: u32,
    /// HTTP/2 flow-control window per stream in bytes.
    pub h2_stream_window_bytes: u32,
    /// HTTP/2 flow-control window per connection in bytes.
    pub h2_connection_window_bytes: u32,
    /// Time allowed for the TLS handshake and the request head (Slowloris protection).
    pub header_timeout_ms: u64,
    /// Time allowed for a whole request including the upstream response head.
    pub request_timeout_ms: u64,
    /// Idle keep-alive connections kept per target.
    pub upstream_idle_per_target: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_connections: 10_000,
            max_connections_per_ip: 256,
            max_header_bytes: 16 * 1024,
            max_body_bytes: 10 * 1024 * 1024,
            max_concurrent_streams: 100,
            h2_stream_window_bytes: 256 * 1024,
            h2_connection_window_bytes: 1024 * 1024,
            header_timeout_ms: 10_000,
            request_timeout_ms: 30_000,
            upstream_idle_per_target: 256,
        }
    }
}

impl Limits {
    /// Header timeout as [`Duration`].
    #[must_use]
    pub const fn header_timeout(&self) -> Duration {
        Duration::from_millis(self.header_timeout_ms)
    }

    /// Request timeout as [`Duration`].
    #[must_use]
    pub const fn request_timeout(&self) -> Duration {
        Duration::from_millis(self.request_timeout_ms)
    }
}

/// Internal plain-HTTP endpoint for `/metrics`, `/healthz` and `/readyz`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct AdminConfig {
    /// Socket address; keep it on a loopback or private interface.
    pub address: String,
}

impl Default for AdminConfig {
    fn default() -> Self {
        Self {
            address: "127.0.0.1:9090".to_owned(),
        }
    }
}

/// A pool of interchangeable targets, balanced round robin.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PoolConfig {
    /// Unique name referenced by routes.
    pub name: String,
    /// Target addresses as `host:port` (plain HTTP/1.1 in M1, mTLS follows in M4).
    pub targets: Vec<String>,
    /// Active health check; without it every target counts as healthy.
    pub health_check: Option<HealthCheckConfig>,
    /// Connect to the targets with TLS 1.3 and a client certificate (mTLS, PLAN §7.2). Target
    /// certificates must chain to the opngw root (or `upstream_tls.ca` in static mode).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub tls: bool,
    /// With `tls`: the name the targets' certificates must carry, in place of the target address
    /// (a hosted component's name, whose containers are reached by published address; ADR-0162
    /// §3). Also sent as SNI.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_name: Option<String>,
    /// Passive circuit breaker per target (ADR-0029); without it failed requests do not take
    /// targets out of rotation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub circuit_breaker: Option<CircuitBreakerConfig>,
    /// Slow start (1 s – 10 min): a target that returns to rotation (after probation or a closed
    /// circuit) gets a share of the traffic that grows linearly to its full share (ADR-0029).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slow_start_ms: Option<u64>,
    /// HTTP version towards the targets (ADR-0031): `http2` for gRPC (h2c without `tls`, h2 by
    /// ALPN with it).
    #[serde(default, skip_serializing_if = "UpstreamProtocol::is_default")]
    pub protocol: UpstreamProtocol,
    /// The pool of a component that sleeps (ADR-0085): it may have no targets, and the gateway
    /// holds its requests and asks the control plane to start it while it has none.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub wake: bool,
    /// The pool of a component whose isolate host stopped and is starting again (ADR-0086
    /// addendum 2026-12-08): it may have no targets, and the gateway answers `503` with
    /// `Retry-After` instead of the route disappearing (`404` means there is no such route).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub restarting: bool,
    /// The isolate host the pool's isolate runs in, as `<runner>/<host>` (ADR-0086 addendum
    /// 2026-12-08): the gateway lets at most [`ISOLATE_HOST_MAX_IN_FLIGHT`] requests be in flight
    /// to all pools of one host together and answers `503` with `Retry-After` beyond that. Sent
    /// only when set, as for `restarting`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub isolate_host: Option<String>,
}

/// Requests in flight a gateway lets through to one isolate host (ADR-0086 addendum 2026-12-08):
/// a host's memory has a native share for them (`manifest::ISOLATE_HOST_NATIVE_MEMORY`, about
/// 0.1 MiB each).
pub const ISOLATE_HOST_MAX_IN_FLIGHT: u32 = 256;

/// HTTP version the gateway speaks with the targets of a pool.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum UpstreamProtocol {
    /// HTTP/1.1 (default).
    #[default]
    Http1,
    /// HTTP/2 only (gRPC); WebSocket handshakes still use HTTP/1.1.
    Http2,
}

impl UpstreamProtocol {
    /// Whether this is HTTP/1.1.
    #[must_use]
    pub const fn is_default(&self) -> bool {
        matches!(self, Self::Http1)
    }

    /// Name in configurations and the API.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Http1 => "http1",
            Self::Http2 => "http2",
        }
    }
}

/// Takes a target out of rotation after consecutive gateway failures (connection errors, timeouts,
/// `502`/`503`/`504`) and lets one trial request through after the open time (ADR-0029).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CircuitBreakerConfig {
    /// Consecutive failures that open the circuit (1–100).
    #[serde(default = "default_breaker_failures")]
    pub consecutive_failures: u32,
    /// How long an open circuit rejects requests before the trial request (1 s – 10 min).
    #[serde(default = "default_breaker_open_ms")]
    pub open_ms: u64,
}

const fn default_breaker_failures() -> u32 {
    5
}
const fn default_breaker_open_ms() -> u64 {
    30_000
}

/// Retries of failed upstream requests (ADR-0029). Only requests without a body are retried:
/// connection failures for every method, timeouts and the listed statuses for idempotent methods.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RetryConfig {
    /// Additional attempts after the first one (1–5); each prefers another target.
    #[serde(default = "default_retry_attempts")]
    pub attempts: u32,
    /// Timeout of a single attempt; absent = the rest of the route timeout.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub per_try_timeout_ms: Option<u64>,
    /// Response statuses that are retried (500–599).
    #[serde(default = "default_retry_on")]
    pub on: Vec<u16>,
}

const fn default_retry_attempts() -> u32 {
    2
}
fn default_retry_on() -> Vec<u16> {
    vec![502, 503, 504]
}

/// Longest route timeout (time to the response head, all attempts included).
pub const MAX_ROUTE_TIMEOUT_MS: u64 = 300_000;

/// Checks a route's timeout and retries.
///
/// # Errors
///
/// Returns a message for values out of range.
pub fn validate_traffic(
    timeout_ms: Option<u64>,
    retries: Option<&RetryConfig>,
) -> Result<(), String> {
    if timeout_ms.is_some_and(|t| t == 0 || t > MAX_ROUTE_TIMEOUT_MS) {
        return Err("timeout_ms must be between 1 ms and 300000 ms".to_owned());
    }
    let Some(retries) = retries else {
        return Ok(());
    };
    if !(1..=5).contains(&retries.attempts) {
        return Err("retries.attempts must be between 1 and 5".to_owned());
    }
    if retries
        .per_try_timeout_ms
        .is_some_and(|t| t == 0 || t > timeout_ms.unwrap_or(MAX_ROUTE_TIMEOUT_MS))
    {
        return Err("retries.per_try_timeout_ms must be positive and within timeout_ms".to_owned());
    }
    if retries.on.iter().any(|s| !(500..=599).contains(s)) {
        return Err("retries.on may only list statuses 500-599".to_owned());
    }
    Ok(())
}

/// Checks a pool's circuit breaker.
///
/// # Errors
///
/// Returns a message for values out of range.
pub fn validate_breaker(breaker: &CircuitBreakerConfig) -> Result<(), String> {
    if !(1..=100).contains(&breaker.consecutive_failures) {
        return Err("circuit_breaker.consecutive_failures must be between 1 and 100".to_owned());
    }
    if !(1_000..=600_000).contains(&breaker.open_ms) {
        return Err("circuit_breaker.open_ms must be between 1000 ms and 600000 ms".to_owned());
    }
    Ok(())
}

/// Active HTTP health check with hysteresis (PLAN §5.9).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HealthCheckConfig {
    /// Path requested with `GET`.
    #[serde(default = "default_health_path")]
    pub path: String,
    /// Expected response status.
    #[serde(default = "default_expected_status")]
    pub expected_status: u16,
    /// Interval between checks.
    #[serde(default = "default_interval_ms")]
    pub interval_ms: u64,
    /// Timeout of a single check.
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
    /// Consecutive failures before a healthy target is taken out (*N*).
    #[serde(default = "default_unhealthy_threshold")]
    pub unhealthy_threshold: u32,
    /// Consecutive successes before an unhealthy target enters probation (*M*).
    #[serde(default = "default_healthy_threshold")]
    pub healthy_threshold: u32,
    /// Minimum time a target must stay successful in probation before it is healthy again.
    #[serde(default = "default_probation_ms")]
    pub probation_ms: u64,
}

fn default_health_path() -> String {
    "/healthz".to_owned()
}
const fn default_expected_status() -> u16 {
    200
}
const fn default_interval_ms() -> u64 {
    5_000
}
const fn default_timeout_ms() -> u64 {
    1_000
}
const fn default_unhealthy_threshold() -> u32 {
    3
}
const fn default_healthy_threshold() -> u32 {
    2
}
const fn default_probation_ms() -> u64 {
    10_000
}

/// A route from host + path prefix to a target pool.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RouteConfig {
    /// Exact host (`api.example.com`), wildcard (`*.example.com`) or absent for any host.
    pub host: Option<String>,
    /// Path prefix starting with `/`; matches whole segments only.
    pub prefix: String,
    /// Name of the target pool.
    pub pool: String,
    /// Remove the prefix before forwarding (`/auth/login` → `/login`).
    #[serde(default)]
    pub strip_prefix: bool,
    /// Who may call the route; routes without an explicit choice are rejected (default-deny).
    #[serde(default)]
    pub access: RouteAccess,
    /// Owning tenant (set in snapshots; API keys and directories must belong to the same tenant).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant: Option<String>,
    /// Owning API id (set in snapshots for tenant-wide usage metering, M13).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api: Option<String>,
    /// Rate limits (all must pass).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rate_limits: Vec<crate::ratelimit::RateLimit>,
    /// Quotas per day or month, counted across all gateways.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub quotas: Vec<crate::ratelimit::Quota>,
    /// Largest request body in bytes (413 above it); never more than the node's
    /// `limits.max_body_bytes` on tenant routes (routes without a tenant may allow more).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_body_bytes: Option<u64>,
    /// Request validation (`SchemaConfig` id of the route's API), if the API has a document.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schema: Option<String>,
    /// Imported inbound `SecLang` rules for this route.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub crs: Option<CrsConfig>,
    /// API version the route belongs to (ADR-0028); unversioned routes have none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<RouteVersion>,
    /// Time to the response head, all attempts included; absent = the node's
    /// `limits.request_timeout_ms`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u64>,
    /// Retries of failed upstream requests.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retries: Option<RetryConfig>,
    /// Path and header rewrites (ADR-0030).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rewrite: Option<crate::transform::RewriteConfig>,
    /// Cross-origin resource sharing (ADR-0030).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cors: Option<crate::transform::CorsConfig>,
    /// Forward WebSocket upgrades (ADR-0031); without it the `Upgrade` header is removed.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub websockets: bool,
    /// Data region of the tenant (ADR-0042): only gateways of this region serve the route, others
    /// answer 421; edges send its host there.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
    /// Waiting room for traffic peaks (M12): bounds concurrent active users and queues excess
    /// visitors in FIFO order with a signed session cookie.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub waiting_room: Option<WaitingRoomConfig>,
    /// Tenant-isolated response caching (with optional L1 edge + L2 gateway tiered cache, M13).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache: Option<CacheConfig>,
    /// `proxy-wasm` plugins executed on request/response headers for this route (M13).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub wasm_plugins: Vec<WasmPluginConfig>,
    /// A public bucket served on this host (ADR-0127): only `GET` and `HEAD` of objects, signed by
    /// the gateway for the storage nodes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bucket: Option<PublicBucketConfig>,
    /// CORS per bucket on the S3 endpoint (path-style `/<bucket>/<key>`; ADR-0127 addendum):
    /// browsers use presigned URLs only with the bucket's CORS rule. Unused when `cors` is set.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bucket_cors: Vec<BucketCorsConfig>,
}

/// The CORS rule of one bucket on the S3 endpoint (ADR-0127 addendum).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BucketCorsConfig {
    /// Bucket name (the first path segment).
    pub bucket: String,
    pub cors: crate::transform::CorsConfig,
}

/// The bucket behind a public host (ADR-0127). The secret of the read key is not part of the
/// snapshot: gateways fetch it by `secret_id` from the control plane.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublicBucketConfig {
    /// Bucket name (path-style addressing at the storage nodes).
    pub name: String,
    /// Id of the bucket's public read key.
    pub access_key: String,
    /// Id under which gateways fetch the key's secret (hex).
    pub secret_id: String,
    /// Lowest TLS version a client must offer (`1.2` or `1.3`); absent: no check.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_tls: Option<String>,
    /// Key prefixes anyone may read (ADR-0127 addendum, the bucket policy's `public_prefixes`);
    /// empty: every key. Other keys answer 404.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub prefixes: Vec<String>,
}

/// Maximum decoded size of a single `proxy-wasm` module in bytes (512 KiB).
pub const MAX_WASM_MODULE_BYTES: usize = 512 * 1024;
/// Maximum number of WASM plugins attached to one route.
pub const MAX_WASM_PLUGINS_PER_ROUTE: usize = 4;

/// A `proxy-wasm` (ABI v0.2.1) plugin executed in-process on a route (PLAN §9.1, M13).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WasmPluginConfig {
    /// Plugin identifier (`a-z`, `0-9`, `-`, `_`, 1–64 characters).
    pub name: String,
    /// Standard base64-encoded WebAssembly binary (`.wasm`, at most 512 KiB decoded).
    pub wasm_base64: String,
    /// Optional plugin configuration string exposed via `PluginConfiguration` buffer (at most 16 KiB).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub config: String,
    /// If `true`, allow traffic through when the plugin traps or exhausts fuel; otherwise return 500.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub fail_open: bool,
    /// Deterministic instruction fuel budget per phase (1 000–10 000 000, default 1 000 000).
    #[serde(default = "default_wasm_max_fuel")]
    pub max_fuel: u64,
}

const fn default_wasm_max_fuel() -> u64 {
    1_000_000
}

/// Validates the `proxy-wasm` plugin list of a route (metadata, base64 decoding, WASM magic, bounds).
///
/// # Errors
///
/// Returns a message describing the first invalid plugin entry.
pub fn validate_wasm_plugins(plugins: &[WasmPluginConfig]) -> Result<(), String> {
    use base64::Engine as _;

    if plugins.len() > MAX_WASM_PLUGINS_PER_ROUTE {
        return Err(format!(
            "wasm_plugins: at most {MAX_WASM_PLUGINS_PER_ROUTE} plugins per route"
        ));
    }
    let mut seen = HashSet::new();
    for plugin in plugins {
        let name_ok = (1..=64).contains(&plugin.name.len())
            && plugin
                .name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_');
        if !name_ok || !seen.insert(plugin.name.as_str()) {
            return Err(format!(
                "wasm_plugins: invalid or duplicate plugin name {:?}",
                plugin.name
            ));
        }
        if !(1_000..=10_000_000).contains(&plugin.max_fuel) {
            return Err(format!(
                "wasm_plugins[{}]: max_fuel must be between 1000 and 10000000",
                plugin.name
            ));
        }
        if plugin.config.len() > 16 * 1024 {
            return Err(format!(
                "wasm_plugins[{}]: config exceeds 16 KiB",
                plugin.name
            ));
        }
        if plugin.wasm_base64.is_empty()
            || plugin.wasm_base64.len() > (MAX_WASM_MODULE_BYTES / 3 + 2) * 4
        {
            return Err(format!(
                "wasm_plugins[{}]: wasm_base64 is empty or exceeds 512 KiB decoded limit",
                plugin.name
            ));
        }
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(plugin.wasm_base64.trim())
            .map_err(|e| format!("wasm_plugins[{}]: invalid base64: {e}", plugin.name))?;
        if bytes.len() > MAX_WASM_MODULE_BYTES {
            return Err(format!(
                "wasm_plugins[{}]: module exceeds 512 KiB limit",
                plugin.name
            ));
        }
        if !bytes.starts_with(b"\0asm") {
            return Err(format!(
                "wasm_plugins[{}]: binary does not start with WebAssembly magic header",
                plugin.name
            ));
        }
    }
    Ok(())
}

/// Response caching settings for a route (PLAN §9.1, M13).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CacheConfig {
    /// Whether response caching is active for this route (default `true`).
    #[serde(default = "default_cache_enabled")]
    pub enabled: bool,
    /// Default TTL in seconds when upstream omits `Cache-Control` freshness (1–86 400, default 60).
    #[serde(default = "default_cache_ttl")]
    pub default_ttl_seconds: u32,
    /// Upper TTL bound in seconds even when upstream advertises a longer lifetime (1–604 800, default 3600).
    #[serde(default = "default_cache_max_ttl")]
    pub max_ttl_seconds: u32,
    /// Maximum response body size cached in bytes (1024–10 485 760, default 1 MiB).
    #[serde(default = "default_cache_max_body")]
    pub max_body_bytes: usize,
    /// Serve stale entries for up to this many seconds on upstream errors (0–86 400, default 0).
    #[serde(default)]
    pub stale_while_error_seconds: u32,
    /// Cache on both edge (L1) and gateway (L2) tiers (default `true`).
    #[serde(default = "default_cache_tiered")]
    pub tiered: bool,
    /// Extra request header names included in the cache key (e.g. `["accept-encoding"]`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub vary: Vec<String>,
}

const fn default_cache_enabled() -> bool {
    true
}
const fn default_cache_ttl() -> u32 {
    60
}
const fn default_cache_max_ttl() -> u32 {
    3_600
}
const fn default_cache_max_body() -> usize {
    1_048_576
}
const fn default_cache_tiered() -> bool {
    true
}

/// Checks a route's response caching settings.
///
/// # Errors
///
/// Returns a message for values out of range or unsafe `vary` headers.
pub fn validate_cache(config: &CacheConfig) -> Result<(), String> {
    if !(1..=86_400).contains(&config.default_ttl_seconds) {
        return Err("cache.default_ttl_seconds must be between 1 and 86400".to_owned());
    }
    if !(1..=604_800).contains(&config.max_ttl_seconds)
        || config.max_ttl_seconds < config.default_ttl_seconds
    {
        return Err(
            "cache.max_ttl_seconds must be between default_ttl_seconds and 604800".to_owned(),
        );
    }
    if !(1_024..=10_485_760).contains(&config.max_body_bytes) {
        return Err("cache.max_body_bytes must be between 1024 and 10485760".to_owned());
    }
    if config.stale_while_error_seconds > 86_400 {
        return Err("cache.stale_while_error_seconds must be at most 86400".to_owned());
    }
    if config.vary.len() > 10 {
        return Err("cache.vary may list at most 10 headers".to_owned());
    }
    for header in &config.vary {
        let lower = header.to_ascii_lowercase();
        let ok = !lower.is_empty()
            && lower.len() <= 64
            && lower
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            && !matches!(
                lower.as_str(),
                "authorization" | "cookie" | "proxy-authorization"
            );
        if !ok {
            return Err(format!("cache.vary: invalid or unsafe header {header:?}"));
        }
    }
    Ok(())
}

/// Waiting room configuration for a route during traffic peaks (PLAN §9.1, M12).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WaitingRoomConfig {
    /// Whether the waiting room is active (default `true`).
    #[serde(default = "default_waiting_room_enabled")]
    pub enabled: bool,
    /// Maximum concurrent active users allowed through to the target (1–1 000 000).
    pub max_active_users: u32,
    /// Maximum new users admitted from the queue per minute (1–100 000).
    pub new_users_per_minute: u32,
    /// Idle session lifetime in seconds before an active slot expires (30–3600, default 300).
    #[serde(default = "default_waiting_room_session_ttl")]
    pub session_ttl_seconds: u32,
    /// Optional custom heading on the waiting room HTML page (max 120 chars).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub title: String,
    /// Optional custom message on the waiting room HTML page (max 500 chars).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub message: String,
}

const fn default_waiting_room_enabled() -> bool {
    true
}

const fn default_waiting_room_session_ttl() -> u32 {
    300
}

/// Checks a route's waiting room settings.
///
/// # Errors
///
/// Returns a message for values out of range.
pub fn validate_waiting_room(config: &WaitingRoomConfig) -> Result<(), String> {
    if !(1..=1_000_000).contains(&config.max_active_users) {
        return Err("waiting_room.max_active_users must be between 1 and 1000000".to_owned());
    }
    if !(1..=100_000).contains(&config.new_users_per_minute) {
        return Err("waiting_room.new_users_per_minute must be between 1 and 100000".to_owned());
    }
    if !(30..=3600).contains(&config.session_ttl_seconds) {
        return Err("waiting_room.session_ttl_seconds must be between 30 and 3600".to_owned());
    }
    let safe_text = |s: &str, max: usize| {
        s.chars().count() <= max
            && !s
                .chars()
                .any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
    };
    if !safe_text(&config.title, 120) {
        return Err(
            "waiting_room.title must be at most 120 characters without control characters"
                .to_owned(),
        );
    }
    if !safe_text(&config.message, 500) {
        return Err(
            "waiting_room.message must be at most 500 characters without control characters"
                .to_owned(),
        );
    }
    Ok(())
}

/// Inbound anomaly scoring for a route's imported `SecLang` rules.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CrsConfig {
    /// Inline `SecLang` source, or the exact upstream file for the chosen profile.
    pub rules: String,
    /// Explicit opt-in to a profile that imports only its reviewed upstream rules.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upstream: Option<CrsUpstream>,
    /// Monitor by default. Block mode returns 403 at the threshold.
    #[serde(default)]
    pub mode: crate::firewall::WafMode,
    /// Maximum enabled paranoia level (1–4); omitted uses 1.
    pub paranoia: Option<u8>,
    /// Inbound anomaly threshold; omitted uses 5.
    pub threshold: Option<std::num::NonZeroU16>,
}

/// Audited upstream sources for a route's imported rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CrsUpstream {
    /// Rules 920290 and 920330 from the OWASP CRS v4.25.2 protocol enforcement file.
    #[serde(rename = "owasp_crs_4_25_2_protocol_subset")]
    OwaspCrs4252ProtocolSubset,
}

/// Lifecycle of an API version (PLAN §5.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum VersionStatus {
    /// Prepared, not reachable.
    Draft,
    /// Reachable only when selected explicitly.
    Beta,
    /// Selected explicitly or on the default path (at most one per API).
    Stable,
    /// Reachable when selected explicitly; answers carry `Deprecation` and `Sunset`.
    Deprecated,
    /// Answers `410 Gone`.
    Retired,
}

/// The version a route belongs to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RouteVersion {
    /// Id of the API the version belongs to (usage statistics per version).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub api: String,
    /// Name, e.g. `2`: path `/v2/…`, header `Api-Version: 2`.
    pub name: String,
    /// Lifecycle state (`draft` versions are not deployed).
    pub status: VersionStatus,
    /// Deprecation time (Unix seconds) for the `Deprecation` header.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deprecated_at: Option<i64>,
    /// Sunset time (Unix seconds) for the `Sunset` header.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sunset_at: Option<i64>,
    /// Migration documentation (`Link: <…>; rel="deprecation"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub link: Option<String>,
}

impl RouteVersion {
    /// Whether the version answers `410 Gone` at `now` (Unix seconds): retired, or deprecated with
    /// a sunset that has passed (PLAN §5.3: deprecated → retired when the sunset date is reached).
    #[must_use]
    pub fn is_retired(&self, now: i64) -> bool {
        self.status == VersionStatus::Retired
            || (self.status == VersionStatus::Deprecated
                && self.sunset_at.is_some_and(|sunset| sunset <= now))
    }
}

/// Whether a version name is valid: 1–32 characters `a-z`, `0-9`, `.` and `-`, starting with a
/// letter or digit.
#[must_use]
pub fn is_version_name(name: &str) -> bool {
    (1..=32).contains(&name.len())
        && name.starts_with(|c: char| c.is_ascii_alphanumeric())
        && name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '.' || c == '-')
}

/// Upper bound of a route's body limit (1 GiB).
pub const MAX_ROUTE_BODY_BYTES: u64 = 1 << 30;

impl GatewayConfig {
    /// Reads, parses and validates a TOML configuration file.
    ///
    /// # Errors
    ///
    /// Returns an error if the file cannot be read, is not valid TOML or fails validation.
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let text = std::fs::read_to_string(path).map_err(|source| ConfigError::Io {
            path: path.to_owned(),
            source,
        })?;
        Self::from_toml(&text)
    }

    /// Parses and validates a TOML configuration. Host names and prefixes are normalized.
    ///
    /// # Errors
    ///
    /// Returns an error if the text is not valid TOML or fails validation.
    pub fn from_toml(text: &str) -> Result<Self, ConfigError> {
        let mut config: Self = toml::from_str(text)?;
        config.validate()?;
        Ok(config)
    }

    fn validate(&mut self) -> Result<(), ConfigError> {
        let invalid = |msg: String| Err(ConfigError::Invalid(msg));
        let limits = &self.limits;
        if limits.max_connections == 0
            || limits.max_header_bytes < 8192
            || limits.max_concurrent_streams == 0
            || limits.h2_stream_window_bytes == 0
            || limits.h2_connection_window_bytes < limits.h2_stream_window_bytes
            || limits.header_timeout_ms == 0
            || limits.request_timeout_ms == 0
        {
            return invalid("limits: values must be positive, max_header_bytes >= 8192 and the h2 connection window >= the stream window".to_owned());
        }
        let static_parts = self.pools.is_empty()
            && self.routes.is_empty()
            && self.api_keys.is_empty()
            && self.directories.is_empty();
        if self.sync.is_some() && !static_parts {
            return invalid(
                "with [sync], pools, routes, API keys and directories come from the control plane and must not be configured in the file".to_owned(),
            );
        }
        if let Some(leaked) = &self.leaked_credentials
            && leaked.lists.is_empty()
        {
            return invalid("leaked_credentials.lists must not be empty".to_owned());
        }
        if let Some(sync) = &self.sync {
            sync.validate()?;
        }
        if let Some(local) = &mut self.local_management {
            if self.sync.is_none() {
                return invalid("local_management requires [sync]".into());
            }
            local.validate()?;
        }
        if let Some(smtp) = &self.smtp {
            if self.sync.is_none() {
                return invalid("[smtp] requires [sync]: the control plane routes the mail".into());
            }
            smtp.validate()?;
        }
        validate_routing(&self.pools, &mut self.routes)?;
        validate_access(&self.routes, &self.api_keys, &self.directories)
    }
}

fn validate_pools(pools: &[PoolConfig]) -> Result<HashSet<&str>, ConfigError> {
    let invalid = |msg: String| Err(ConfigError::Invalid(msg));
    let mut names = HashSet::new();
    for pool in pools {
        if pool.name.is_empty() || !names.insert(pool.name.as_str()) {
            return invalid(format!("pool {:?}: name is empty or not unique", pool.name));
        }
        if pool.targets.is_empty() && !pool.wake && !pool.restarting {
            return invalid(format!(
                "pool {:?}: at least one target is required",
                pool.name
            ));
        }
        for target in &pool.targets {
            if !is_host_port(target) {
                return invalid(format!(
                    "pool {:?}: target {target:?} must be host:port",
                    pool.name
                ));
            }
        }
        if let Some(hc) = &pool.health_check
            && (!hc.path.starts_with('/')
                || !(100..=599).contains(&hc.expected_status)
                || hc.interval_ms == 0
                || hc.timeout_ms == 0
                || hc.unhealthy_threshold == 0
                || hc.healthy_threshold == 0)
        {
            return invalid(format!("pool {:?}: invalid health_check", pool.name));
        }
        if pool
            .slow_start_ms
            .is_some_and(|ms| !(1_000..=600_000).contains(&ms))
        {
            return invalid(format!(
                "pool {:?}: slow_start_ms must be between 1000 ms and 600000 ms",
                pool.name
            ));
        }
        if let Some(breaker) = &pool.circuit_breaker {
            validate_breaker(breaker)
                .map_err(|e| ConfigError::Invalid(format!("pool {:?}: {e}", pool.name)))?;
        }
    }
    Ok(names)
}

/// Validates pools and routes and normalizes route hosts and prefixes in place. Shared by the
/// configuration file and the snapshots of the sync API.
///
/// # Errors
///
/// Returns an error describing the first invalid pool or route.
pub fn validate_routing(
    pools: &[PoolConfig],
    routes: &mut [RouteConfig],
) -> Result<(), ConfigError> {
    let invalid = |msg: String| Err(ConfigError::Invalid(msg));
    let names = validate_pools(pools)?;
    let mut seen = HashSet::new();
    for route in routes.iter_mut() {
        if !names.contains(route.pool.as_str()) {
            return invalid(format!(
                "route {:?}: unknown pool {:?}",
                route.prefix, route.pool
            ));
        }
        route.prefix = normalize_prefix(&route.prefix).ok_or_else(|| {
            ConfigError::Invalid(format!(
                "route {:?}: prefix must start with '/' and must not contain '?', '#', '//' or dot segments",
                route.prefix
            ))
        })?;
        if let Some(host) = &route.host {
            route.host = Some(normalize_host(host).ok_or_else(|| {
                ConfigError::Invalid(format!("route {:?}: invalid host {host:?}", route.prefix))
            })?);
        }
        crate::ratelimit::validate_quotas(&route.quotas)
            .map_err(|e| ConfigError::Invalid(format!("route {:?}: {e}", route.prefix)))?;
        crate::ratelimit::validate(&route.rate_limits)
            .map_err(|e| ConfigError::Invalid(format!("route {:?}: {e}", route.prefix)))?;
        validate_traffic(route.timeout_ms, route.retries.as_ref())
            .map_err(|e| ConfigError::Invalid(format!("route {:?}: {e}", route.prefix)))?;
        if let Some(rewrite) = &route.rewrite {
            crate::transform::validate_rewrite(rewrite, route.strip_prefix)
                .map_err(|e| ConfigError::Invalid(format!("route {:?}: {e}", route.prefix)))?;
        }
        if let Some(cors) = &route.cors {
            crate::transform::validate_cors(cors)
                .map_err(|e| ConfigError::Invalid(format!("route {:?}: {e}", route.prefix)))?;
        }
        for rule in &route.bucket_cors {
            crate::transform::validate_cors(&rule.cors).map_err(|e| {
                ConfigError::Invalid(format!(
                    "route {:?}, bucket {}: {e}",
                    route.prefix, rule.bucket
                ))
            })?;
        }
        if let Some(waiting_room) = &route.waiting_room {
            validate_waiting_room(waiting_room)
                .map_err(|e| ConfigError::Invalid(format!("route {:?}: {e}", route.prefix)))?;
        }
        if let Some(cache) = &route.cache {
            validate_cache(cache)
                .map_err(|e| ConfigError::Invalid(format!("route {:?}: {e}", route.prefix)))?;
        }
        if !route.wasm_plugins.is_empty() {
            validate_wasm_plugins(&route.wasm_plugins)
                .map_err(|e| ConfigError::Invalid(format!("route {:?}: {e}", route.prefix)))?;
        }
        if let Some(version) = &route.version
            && (!is_version_name(&version.name) || version.status == VersionStatus::Draft)
        {
            return invalid(format!(
                "route {:?}: invalid or undeployable version {:?}",
                route.prefix, version.name
            ));
        }
        let version = route.version.as_ref().map(|v| v.name.clone());
        if !seen.insert((route.host.clone(), route.prefix.clone(), version)) {
            return invalid(format!(
                "route {:?} (host {:?}) is defined twice",
                route.prefix, route.host
            ));
        }
    }
    Ok(())
}

/// Normalizes a route prefix: no trailing slash (except for `/`), no empty or dot segments.
#[must_use]
pub fn normalize_prefix(prefix: &str) -> Option<String> {
    if !prefix.starts_with('/') || prefix.contains(['?', '#']) {
        return None;
    }
    let trimmed = prefix.trim_end_matches('/');
    if trimmed.is_empty() {
        return Some("/".to_owned());
    }
    let valid = trimmed[1..]
        .split('/')
        .all(|seg| !seg.is_empty() && seg != "." && seg != "..");
    valid.then(|| trimmed.to_owned())
}

/// Lower-cases a host name and checks it; `*.` is allowed as the first label only.
#[must_use]
pub fn normalize_host(host: &str) -> Option<String> {
    let host = host.to_ascii_lowercase();
    let name = host.strip_prefix("*.").unwrap_or(&host);
    let valid = !name.is_empty()
        && name.len() <= 253
        && name.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        });
    valid.then_some(host)
}

/// Checks a target address `host:port`.
#[must_use]
pub fn is_host_port(target: &str) -> bool {
    target.rsplit_once(':').is_some_and(|(host, port)| {
        !host.is_empty() && !host.contains('/') && port.parse::<u16>().is_ok_and(|p| p != 0)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `restarting` goes over the wire only when set: gateways older than the field (which
    /// refuse unknown fields) keep accepting every configuration without a restarting pool
    /// (opngw ADR-0086 addendum 2026-12-08).
    #[test]
    fn restarting_is_serialized_only_when_set() {
        let mut pool = PoolConfig {
            name: "web".into(),
            targets: vec!["10.0.0.1:80".into()],
            health_check: None,
            tls: false,
            tls_name: None,
            circuit_breaker: None,
            slow_start_ms: None,
            protocol: UpstreamProtocol::Http1,
            wake: false,
            restarting: false,
            isolate_host: None,
        };
        let normal = serde_json::to_value(&pool).unwrap();
        assert!(normal.get("restarting").is_none(), "{normal}");
        let back: PoolConfig = serde_json::from_value(normal).unwrap();
        assert!(!back.restarting);
        pool.targets.clear();
        pool.restarting = true;
        let restarting = serde_json::to_value(&pool).unwrap();
        assert_eq!(restarting["restarting"], true);
    }

    #[test]
    fn deprecated_versions_retire_at_their_sunset() {
        let version = |status, sunset_at| RouteVersion {
            api: String::new(),
            name: "1".into(),
            status,
            deprecated_at: None,
            sunset_at,
            link: None,
        };
        let deprecated = version(VersionStatus::Deprecated, Some(1_000));
        assert!(!deprecated.is_retired(999));
        assert!(deprecated.is_retired(1_000));
        assert!(!version(VersionStatus::Deprecated, None).is_retired(i64::MAX));
        assert!(
            !version(VersionStatus::Stable, Some(1_000)).is_retired(2_000),
            "a sunset only applies once deprecated"
        );
        assert!(version(VersionStatus::Retired, None).is_retired(0));
    }

    const BASE: &str = r#"
        [listener]
        address = "127.0.0.1:8443"
        tls = { cert = "cert.pem", key = "key.pem" }

        [[pool]]
        name = "auth"
        targets = ["127.0.0.1:9001"]
        health_check = { path = "/healthz" }

        [[pool]]
        name = "users"
        targets = ["127.0.0.1:9002", "localhost:9003"]
    "#;

    fn parse(routes: &str) -> Result<GatewayConfig, ConfigError> {
        GatewayConfig::from_toml(&format!("{BASE}\n{routes}"))
    }

    #[test]
    fn parses_example_and_normalizes() {
        let config = parse(
            r#"
            [[route]]
            prefix = "/auth/"
            pool = "auth"
            access = { public = true }

            [[route]]
            host = "API.Example.com"
            prefix = "/users"
            pool = "users"
            strip_prefix = true
            access = { public = true }
            "#,
        )
        .unwrap();
        assert_eq!(config.listener.tls.min_version, TlsVersion::Tls13);
        assert_eq!(config.routes[0].prefix, "/auth");
        assert_eq!(config.routes[1].host.as_deref(), Some("api.example.com"));
        assert_eq!(config.limits.max_header_bytes, 16 * 1024);
        let hc = config.pools[0].health_check.as_ref().unwrap();
        assert_eq!((hc.unhealthy_threshold, hc.healthy_threshold), (3, 2));
    }

    #[test]
    fn example_file_is_valid() {
        let text = include_str!("../../../deploy/config/gateway.example.toml");
        GatewayConfig::from_toml(text).unwrap();
    }

    #[test]
    fn edge_example_is_valid() {
        let text = include_str!("../../../deploy/config/edge.example.toml");
        let config = EdgeConfig::from_toml(text).unwrap();
        assert_eq!(
            config.sync.token_path(),
            Path::new("/var/lib/opngw/edge/node.token")
        );
        let gateway_only = text.replace("[admin]", "[admin]\n").replace(
            "http_address = \"0.0.0.0:80\"",
            "http_address = \"0.0.0.0:80\"\nedge_address = \"0.0.0.0:8444\"",
        );
        assert!(EdgeConfig::from_toml(&gateway_only).is_err());
    }

    #[test]
    fn edge_smtp_settings() {
        let text = include_str!("../../../deploy/config/edge.example.toml");
        assert!(EdgeConfig::from_toml(text).unwrap().smtp.is_none());
        let with = |extra: &str| {
            EdgeConfig::from_toml(&format!(
                "{text}\n[smtp]\nhostname = \"mx1.example.com\"\n{extra}"
            ))
        };
        let smtp = with("").unwrap().smtp.unwrap();
        assert_eq!(smtp.address, "[::]:25");
        assert_eq!(smtp.max_message_bytes, MAX_SMTP_MESSAGE_BYTES);
        assert_eq!(
            (smtp.max_recipients, smtp.messages_per_minute_per_ip),
            (50, 30)
        );
        assert!(!smtp.require_tls);
        for bad in [
            "max_message_bytes = 26214401",
            "max_recipients = 0",
            "messages_per_minute_per_ip = 0",
            "max_connections_per_ip = 0",
        ] {
            assert!(with(bad).is_err(), "{bad}");
        }
        assert!(
            EdgeConfig::from_toml(&format!("{text}\n[smtp]\nhostname = \"localhost\"\n")).is_err()
        );
        assert_eq!(smtp.dnsbl, Vec::<String>::new());
        let zones = with("dnsbl = [\"zen.dnsbl.example\", \"b.barracuda.example.\"]").unwrap();
        assert_eq!(zones.smtp.unwrap().dnsbl.len(), 2);
        for bad in [
            "dnsbl = [\"\"]",
            "dnsbl = [\"nodot\"]",
            "dnsbl = [\"a..b\"]",
            "dnsbl = [\"a b.example\"]",
            "dnsbl = [\"1.x\", \"2.x\", \"3.x\", \"4.x\", \"5.x\", \"6.x\", \"7.x\", \"8.x\", \"9.x\"]",
        ] {
            assert!(with(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn gateway_smtp_requires_sync() {
        let smtp = "[smtp]\naddress = \"0.0.0.0:2525\"\nhostname = \"mx.example.com\"\n";
        let base = "[listener]\naddress = \"0.0.0.0:8443\"\n";
        assert!(GatewayConfig::from_toml(&format!("{base}{smtp}")).is_err());
        let synced = format!(
            "{base}[sync]\nendpoint = \"https://control:8444\"\nca = \"/shared/sync-ca.pem\"\nnode_name = \"gw-1\"\nstate_dir = \"/var/lib/opngw\"\n{smtp}"
        );
        let config = GatewayConfig::from_toml(&synced).unwrap();
        assert_eq!(config.smtp.unwrap().address, "0.0.0.0:2525");
    }

    #[test]
    fn rejects_unknown_fields() {
        let err =
            parse("[[route]]\nprefix = \"/a\"\npool = \"auth\"\npublik = true\n").unwrap_err();
        assert!(matches!(err, ConfigError::Parse(_)));
    }

    #[test]
    fn rejects_unknown_pool_and_duplicates() {
        assert!(
            parse("[[route]]\nprefix = \"/a\"\npool = \"nope\"\naccess = { public = true }\n")
                .is_err()
        );
        let dup = "[[route]]\nprefix = \"/a\"\npool = \"auth\"\naccess = { public = true }\n[[route]]\nprefix = \"/a/\"\npool = \"users\"\naccess = { public = true }\n";
        assert!(parse(dup).is_err());
    }

    #[test]
    fn routes_are_denied_by_default() {
        let err = parse("[[route]]\nprefix = \"/a\"\npool = \"auth\"\n").unwrap_err();
        assert!(err.to_string().contains("denied by default"), "{err}");
        let both = "[[route]]\nprefix = \"/a\"\npool = \"auth\"\naccess = { public = true, api_key = {} }\n";
        assert!(
            parse(both).is_err(),
            "public and authenticated at the same time"
        );
    }

    #[test]
    fn api_keys_and_directories() {
        let ok = r#"
            [[api_key]]
            id = "k1a2b3c4d5"
            sha256 = "4a44dc15364204a80fe80e9039455cc1608281820fe2b24f1e5233ade6af1dd5"
            scopes = ["users:read"]

            [[directory]]
            name = "corp"
            issuer = "https://login.example.com/"
            jwks_uri = "https://login.example.com/jwks"
            audiences = ["api://users"]

            [[route]]
            prefix = "/users"
            pool = "users"
            access = { api_key = { scopes = ["users:read"] }, oauth = { directory = "corp", scopes = ["users.read"] } }
        "#;
        let config = parse(ok).unwrap();
        assert_eq!(
            config.directories[0].algorithms,
            ["RS256", "ES256", "EdDSA"]
        );

        let unknown = ok.replace(
            r#"directory = "corp", scopes"#,
            r#"directory = "nope", scopes"#,
        );
        assert!(parse(&unknown).is_err());
        let no_aud = ok.replace(r#"audiences = ["api://users"]"#, "audiences = []");
        assert!(parse(&no_aud).is_err(), "audience is mandatory");
        let http = ok.replace("jwks_uri = \"https://", "jwks_uri = \"http://");
        assert!(parse(&http).is_err());
        let bad_hash = ok.replace("4a44dc15", "4A44DC15");
        assert!(parse(&bad_hash).is_err());
        let alg = ok.replace(
            r#"audiences = ["api://users"]"#,
            "audiences = [\"a\"]\nalgorithms = [\"none\"]",
        );
        assert!(parse(&alg).is_err(), "alg none is never accepted");
    }

    #[test]
    fn prefix_rules() {
        assert_eq!(normalize_prefix("/").as_deref(), Some("/"));
        assert_eq!(normalize_prefix("///").as_deref(), Some("/"));
        assert_eq!(normalize_prefix("/a/b/").as_deref(), Some("/a/b"));
        for bad in ["a", "/a//b", "/a/../b", "/./a", "/a?x", ""] {
            assert_eq!(normalize_prefix(bad), None, "{bad}");
        }
    }

    #[test]
    fn host_rules() {
        assert_eq!(
            normalize_host("*.Example.COM").as_deref(),
            Some("*.example.com")
        );
        for bad in ["", "*.", "a..b", "a.*.b", "exa mple.com", "a_b.com"] {
            assert_eq!(normalize_host(bad), None, "{bad}");
        }
    }

    #[test]
    fn target_rules() {
        assert!(is_host_port("10.0.0.1:80"));
        assert!(is_host_port("users.internal:8080"));
        for bad in ["10.0.0.1", ":80", "a:0", "a:99999", "http://a:80"] {
            assert!(!is_host_port(bad), "{bad}");
        }
    }
}
