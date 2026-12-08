//! Configuration of `opngw-control` (TOML, same conventions as the gateway, ADR-0008).

use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use serde::Deserialize;
use url::Url;

/// Errors while loading the configuration.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    /// The file could not be read.
    #[error("cannot read {path}: {source}")]
    Io {
        /// File path.
        path: PathBuf,
        /// I/O error.
        source: std::io::Error,
    },
    /// The file does not match the schema.
    #[error("invalid configuration: {0}")]
    Parse(#[from] toml::de::Error),
    /// The configuration is semantically invalid.
    #[error("invalid configuration: {0}")]
    Invalid(String),
}

/// Complete control plane configuration.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ControlConfig {
    /// Management API listener of the tenant console (public).
    pub listener: ListenerConfig,
    /// Origin under which the tenant console is served, e.g. `https://console.example.com`.
    /// Used as WebAuthn origin, for the CSRF origin check and in invitation links.
    pub public_origin: Url,
    /// Platform API for the platform console (ADR-0017); keep it on a private network.
    #[serde(default)]
    pub platform: PlatformConfig,
    /// WebAuthn relying party id (default: host of `public_origin`). Set the common parent domain
    /// (e.g. `example.com`) when the two consoles run on different subdomains, so passkeys work on
    /// both.
    pub rp_id: Option<String>,
    /// Database.
    pub database: DatabaseConfig,
    /// Sessions.
    #[serde(default)]
    pub sessions: SessionConfig,
    /// Operator MFA through the mobile apps (ADR-0163 §5).
    #[serde(default)]
    pub mfa: MfaConfig,
    /// Organizations people create themselves on the tenant surface (ADR-0165).
    #[serde(default)]
    pub organizations: OrganizationsConfig,
    /// PKCS#8 file of the Ed25519 key that signs configuration snapshots (created on first start).
    pub signing_key: PathBuf,
    /// Sync API for the nodes; without it, deployments are stored but not distributed.
    pub sync: Option<SyncServerConfig>,
    /// Sign-in pages of user directories (ADR-0048); needs `[pki]`.
    pub login: Option<LoginConfig>,
    /// Mail server for user directories; without it no mails are sent.
    pub mail: Option<crate::mail::MailConfig>,
    /// Email sending for applications (ADR-0108): an upstream relay, the SPF of the return
    /// paths and limits; needs `[pki]`. Without it the email API answers 503.
    pub email: Option<crate::email::EmailConfig>,
    /// Own certificate authority; without it, the PKI endpoints are disabled.
    pub pki: Option<PkiConfig>,
    /// ACME client for public listener certificates (requires `[pki]` for sealing keys).
    pub acme: Option<AcmeConfig>,
    /// Platform ACME directory (ADR-0114): issues certificates from the installation's own PKI
    /// after real HTTP-01/DNS-01 validation, for installations without a public CA; needs `[pki]`.
    pub acme_directory: Option<AcmeDirectoryConfig>,
    /// DNS providers of tenants (ADR-0116): which Technitium servers they may use.
    #[serde(default)]
    pub dns: DnsConfig,
    /// Domains the installation trusts without a TXT record (ADR-0115 §5).
    #[serde(default)]
    pub domains: DomainsConfig,
    /// Staged rollout of new configuration versions by region (ADR-0027).
    pub rollout: Option<crate::sync::RolloutPolicy>,
    /// Setup keys declared in the file (unattended clusters, provisioning; ADR-0026).
    #[serde(default, rename = "setup_key")]
    pub setup_keys: Vec<DeclaredSetupKey>,
    /// Platform services the gateways serve on their own host, such as the consoles (ADR-0056).
    /// With `[acme]` the control plane obtains their certificates.
    #[serde(default, rename = "platform_route")]
    pub platform_routes: Vec<PlatformRoute>,
    /// Builds of hosted applications (ADR-0058); without it, deployments need ready images.
    pub hosting: Option<HostingConfig>,
    /// Image registries of the organizations (ADR-0077): an authenticating proxy in front of the
    /// internal registry; without it there is none.
    pub registry: Option<RegistryConfig>,
    /// Push notifications to the mobile app (ADR-0078).
    #[serde(default)]
    pub push: PushConfig,
    /// In-dashboard updates through the updater container (ADR-0079); without it the platform
    /// console reports updates as not available.
    pub updates: Option<UpdatesConfig>,
    /// Object storage replication (ADR-0139).
    #[serde(default)]
    pub storage: StorageConfig,
    /// Realtime (M27): the URLs the TURN credentials API answers (ADR-0154).
    #[serde(default)]
    pub realtime: crate::realtime::RealtimeConfig,
    /// Analytics Engine (M30): retention and size of the tenants' analytics databases
    /// (ADR-0140).
    #[serde(default)]
    pub analytics_engine: crate::analytics_engine::AnalyticsEngineConfig,
}

/// `[storage]`: replication of buckets over the storage nodes of their region (ADR-0139).
#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StorageConfig {
    /// Replicas per bucket (fewer while the region has fewer storage nodes).
    #[serde(default = "default_replication_factor")]
    pub replication_factor: u32,
    /// A primary silent for this long is replaced by a ready follower.
    #[serde(default = "default_failover_after")]
    pub failover_after_secs: u64,
    /// A replica silent for this long is replaced by another storage node.
    #[serde(default = "default_replace_after")]
    pub replace_after_secs: u64,
}

const fn default_replication_factor() -> u32 {
    3
}

const fn default_failover_after() -> u64 {
    30
}

const fn default_replace_after() -> u64 {
    900
}

impl Default for StorageConfig {
    fn default() -> Self {
        Self {
            replication_factor: default_replication_factor(),
            failover_after_secs: default_failover_after(),
            replace_after_secs: default_replace_after(),
        }
    }
}

impl StorageConfig {
    /// The planning parameters.
    #[must_use]
    pub fn params(&self) -> crate::storage_placement::PlacementParams {
        crate::storage_placement::PlacementParams {
            factor: usize::try_from(self.replication_factor.max(1)).unwrap_or(1),
            failover_after: std::time::Duration::from_secs(self.failover_after_secs.max(10)),
            replace_after: std::time::Duration::from_secs(self.replace_after_secs.max(60)),
        }
    }
}

/// In-dashboard updates (ADR-0079): the directory shared with the updater container and where
/// releases are listed.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdatesConfig {
    /// Directory shared with the updater: the control plane writes `request.json` there, the
    /// updater `status.json` and `log.txt`.
    pub dir: PathBuf,
    /// The GitHub releases API of opngw (a list of releases, newest first), or a private feed in
    /// the same format.
    #[serde(default = "default_releases_url")]
    pub releases_url: Url,
    /// Release channel until one is chosen in the platform console (`final`, `beta`, `dev`).
    #[serde(default)]
    pub channel: Option<crate::updates::Channel>,
    /// Whether the installation updates itself to the newest release of its channel until this is
    /// switched in the platform console (ADR-0079 addendum; default off).
    #[serde(default)]
    pub auto: bool,
    /// How often automatic updates look for a new release, in seconds (at least 30).
    #[serde(default = "default_auto_interval")]
    pub auto_interval_secs: u64,
}

const fn default_auto_interval() -> u64 {
    900
}

fn default_releases_url() -> Url {
    #[allow(clippy::expect_used)] // a constant URL
    Url::parse("https://api.github.com/repos/benouarets-dev/opngw/releases").expect("valid URL")
}

/// Push notifications to the mobile apps (ADR-0078, ADR-0163): APNs directly, the opngw relay, or
/// the deprecated Expo push service. Every push is content-free; the apps fetch the content.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct PushConfig {
    /// What new registrations use (default `relay`); delivery follows each registration.
    pub provider: Option<PushProvider>,
    /// Legacy switch: `false` is `provider = "none"`.
    pub enabled: bool,
    /// The Expo push service's send endpoint (deprecated provider `expo`).
    pub endpoint: Url,
    /// File with an access token of the Expo push service ("enhanced security"), if required.
    pub access_token_file: Option<PathBuf>,
    /// Environment variable with that access token.
    pub access_token_env: Option<String>,
    /// `[push.apns]`: the installation's own app build talks to APNs with this key.
    pub apns: Option<ApnsConfig>,
    /// `[push.relay]`: the opngw relay for the published apps.
    pub relay: RelayConfig,
}

/// `[push] provider`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PushProvider {
    /// APNs directly with the installation's `.p8` key (`[push.apns]`).
    Apns,
    /// The opngw relay (`[push.relay]`), default.
    Relay,
    /// The Expo push service (deprecated; kept for old registrations).
    Expo,
    /// No notifications.
    None,
}

impl PushProvider {
    /// Name in the API and the configuration.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Apns => "apns",
            Self::Relay => "relay",
            Self::Expo => "expo",
            Self::None => "none",
        }
    }
}

/// `[push.apns]`: token-based APNs authentication (ADR-0163 §3).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApnsConfig {
    /// The `.p8` key file (PKCS#8, P-256) from the Apple developer account.
    pub key_file: PathBuf,
    /// Its key id (10 characters).
    pub key_id: String,
    /// The team id (10 characters).
    pub team_id: String,
    /// Bundle ids (APNs topics) devices may register with; the first one is offered to the apps.
    pub topics: Vec<String>,
    /// Base URL instead of Apple's hosts (tests); `None` picks
    /// `https://api.push.apple.com` or `https://api.sandbox.push.apple.com` by environment.
    pub endpoint: Option<Url>,
}

/// `[push.relay]`: the push relay (`opngw-apn`, ADR-0163 §3).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct RelayConfig {
    /// The relay, default `https://apn.opngw.com`.
    pub url: Url,
    /// The installation's Ed25519 key (PKCS#8), created on first use; default `push-relay.key`
    /// next to `signing_key`.
    pub installation_key_file: Option<PathBuf>,
}

/// The default relay.
pub const DEFAULT_RELAY: &str = "https://apn.opngw.com";

impl Default for RelayConfig {
    fn default() -> Self {
        Self {
            #[allow(clippy::expect_used)] // a constant URL
            url: Url::parse(DEFAULT_RELAY).expect("valid URL"),
            installation_key_file: None,
        }
    }
}

impl Default for PushConfig {
    fn default() -> Self {
        Self {
            provider: None,
            enabled: true,
            #[allow(clippy::expect_used)] // a constant URL
            endpoint: Url::parse("https://exp.host/--/api/v2/push/send").expect("valid URL"),
            access_token_file: None,
            access_token_env: None,
            apns: None,
            relay: RelayConfig::default(),
        }
    }
}

impl PushConfig {
    /// The provider new registrations use: `none` when switched off, `relay` by default.
    #[must_use]
    pub fn effective_provider(&self) -> PushProvider {
        if !self.enabled {
            return PushProvider::None;
        }
        self.provider.unwrap_or(PushProvider::Relay)
    }

    /// The relay URL without a trailing slash.
    #[must_use]
    pub fn relay_url(&self) -> String {
        self.relay.url.as_str().trim_end_matches('/').to_owned()
    }

    /// The access token of the push service, if one is configured.
    ///
    /// # Errors
    ///
    /// Returns an error if both or an unreadable source are set.
    pub fn access_token(&self) -> Result<Option<String>, String> {
        let token = match (&self.access_token_file, &self.access_token_env) {
            (None, None) => return Ok(None),
            (Some(path), None) => std::fs::read_to_string(path)
                .map_err(|e| format!("push.access_token_file {}: {e}", path.display()))?,
            (None, Some(var)) => std::env::var(var)
                .map_err(|_| format!("push.access_token_env: ${var} is not set"))?,
            (Some(_), Some(_)) => {
                return Err(
                    "push: set at most one of access_token_file and access_token_env".into(),
                );
            }
        };
        Ok(Some(token.trim().to_owned()))
    }
}

/// The public registry listener and the internal registry behind it (ADR-0077).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegistryConfig {
    /// Listener; registries need the root path `/v2/`, so it gets its own, e.g. `0.0.0.0:5080`
    /// behind the gateway.
    pub address: SocketAddr,
    /// TLS of the listener; without it plain HTTP (behind the gateway, which terminates TLS).
    pub tls: Option<TlsFiles>,
    /// Host the docker CLI uses, e.g. `registry.example.com`; images are named
    /// `<public_host>/<organization>/<path>`.
    pub public_host: String,
    /// The internal registry, e.g. `https://registry:5000`.
    pub upstream: Url,
    /// PEM file with the CA of the internal registry's certificate.
    pub upstream_ca: Option<PathBuf>,
    /// Login at the internal registry.
    #[serde(default = "default_registry_user")]
    pub upstream_username: String,
    /// File with the password of that login.
    pub upstream_password_file: Option<PathBuf>,
    /// Environment variable with the password of that login.
    pub upstream_password_env: Option<String>,
    /// Lifetime of the access tokens in seconds (60–3600).
    #[serde(default = "default_registry_token_seconds")]
    pub token_seconds: i64,
}

fn default_registry_user() -> String {
    "opngw".into()
}

const fn default_registry_token_seconds() -> i64 {
    300
}

impl RegistryConfig {
    /// The password of the internal registry's login, if one is configured.
    ///
    /// # Errors
    ///
    /// Returns an error if both or an unreadable source are set.
    pub fn upstream_password(&self) -> Result<Option<String>, String> {
        let password = match (&self.upstream_password_file, &self.upstream_password_env) {
            (None, None) => return Ok(None),
            (Some(path), None) => std::fs::read_to_string(path)
                .map_err(|e| format!("registry.upstream_password_file {}: {e}", path.display()))?,
            (None, Some(var)) => std::env::var(var)
                .map_err(|_| format!("registry.upstream_password_env: ${var} is not set"))?,
            (Some(_), Some(_)) => {
                return Err(
                    "registry: set at most one of upstream_password_file and upstream_password_env"
                        .into(),
                );
            }
        };
        Ok(Some(password.trim().to_owned()))
    }

    /// Whether the public host is local (development): the token realm then uses plain HTTP.
    #[must_use]
    pub fn local(&self) -> bool {
        let host = self
            .public_host
            .rsplit_once(':')
            .filter(|(_, port)| port.bytes().all(|b| b.is_ascii_digit()))
            .map_or(self.public_host.as_str(), |(host, _)| host);
        host == "localhost" || host == "127.0.0.1"
    }
}

/// The operator's gVisor policy (`[hosting] sandbox`, ADR-0169 §4).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SandboxPolicy {
    /// Sandboxed when the manifest asks; refused without a verified runner.
    #[default]
    Available,
    /// Every component sandboxed; refused without a verified runner.
    Required,
    /// Sandboxed when the manifest asks; without a verified runner on the default runtime, with
    /// a warning on the deployment and in the audit log.
    Preferred,
}

/// Where built images go and where runners pull them from.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostingConfig {
    /// Registry the builder pushes to, e.g. `registry:5000`.
    pub build_registry: String,
    /// The same registry as runners pull from, e.g. `localhost:5000`.
    pub pull_registry: String,
    /// Public S3 endpoint of the object storage (e.g. `https://s3.example.com`), handed to
    /// applications that declare buckets; without it such deployments are refused.
    #[serde(default)]
    pub storage_endpoint: Option<String>,
    /// Public address of the database query API (e.g. `https://db.example.com`), handed to
    /// applications that declare SQLite databases; without it such deployments are refused.
    #[serde(default)]
    pub database_endpoint: Option<String>,
    /// S3 endpoint database nodes ship backups to (e.g. `http://storage:9000`, opngw's own
    /// object storage); without it databases have no backups (ADR-0067).
    #[serde(default)]
    pub backup_endpoint: Option<String>,
    /// Minutes between scheduled backups of Durable Objects (ADR-0092; default 15, at most 1440);
    /// `0` leaves only backups requested through the API.
    #[serde(default)]
    pub objects_backup_minutes: Option<u32>,
    /// Bytes each tenant may store in buckets (objects and unfinished uploads together, e.g.
    /// `107374182400` for 100 GiB); without it there is no limit.
    #[serde(default)]
    pub storage_quota_bytes: Option<u64>,
    /// Public buckets through the gateways (ADR-0127): managed URLs and custom domains.
    #[serde(default)]
    pub public_buckets: Option<PublicBucketsConfig>,
    /// PostgreSQL images by major version, pinned by digest (install.sh resolves them), e.g.
    /// `{ "18" = "docker.io/library/postgres:18-alpine@sha256:…" }`; resources of
    /// `kind: postgres` need their version here.
    #[serde(default)]
    pub postgres_images: std::collections::BTreeMap<String, String>,
    /// No longer used: standalone PostgreSQL databases have no public host (ADR-0083). Accepted
    /// so that older configuration files still load.
    #[serde(default)]
    pub postgres_domain: Option<String>,
    /// No longer used (ADR-0083).
    #[serde(default = "default_postgres_port")]
    pub postgres_port: u16,
    /// Bindings of hosted applications (ADR-0083): data services reached only inside the
    /// installation. Without it buckets and SQLite databases use the public endpoints above and
    /// references to standalone PostgreSQL databases are refused.
    #[serde(default)]
    pub bindings: Option<BindingsConfig>,
    /// The internal DNS zone runners answer (ADR-0118).
    #[serde(default)]
    pub internal_dns: crate::internal_dns::InternalDnsConfig,
    /// When components run under gVisor (ADR-0169 §4): `available` (default) when the manifest
    /// asks (`isolation: sandboxed`), `required` always, `preferred` when the manifest asks but on
    /// the default runtime with a warning while no runner has a verified sandbox.
    #[serde(default)]
    pub sandbox: SandboxPolicy,
    /// Memory each runner keeps free of workload budgets (M18 placement by memory budget), in
    /// bytes; default the larger of 512 MiB and a tenth of the runner's memory.
    #[serde(default)]
    pub memory_reserve_bytes: Option<u64>,
    /// Stream (ADR-0131 §4–§6): the playback host, transcoder containers and their image.
    /// Without it Stream works with the defaults (playback below the console origin, videos wait
    /// in `queued` until a transcoder image is set).
    #[serde(default)]
    pub stream: Option<crate::stream::StreamConfig>,
    /// Turnstile-like challenges (ADR-0160): the host of the widget script and `siteverify`.
    /// Without it they answer below the console origin's `/api/v1/turnstile/v0/`.
    #[serde(default)]
    pub challenges: Option<crate::turnstile::ChallengesConfig>,
    /// Where application hosts point in DNS (ADR-0168 §3): a host name, e.g.
    /// `gateways.example.net`; environments with a DNS binding get CNAME records to it. Hosts at
    /// a zone's apex need [`HostingConfig::dns_addresses`] instead.
    #[serde(default)]
    pub dns_target: Option<String>,
    /// The gateways' public addresses (ADR-0168 §3), at most one IPv4 and one IPv6 address:
    /// environments with a DNS binding get A and AAAA records for hosts at a zone's apex, and for
    /// every host when `dns_target` is not set.
    #[serde(default)]
    pub dns_addresses: Vec<std::net::IpAddr>,
    /// GitHub REST API (only changed for tests).
    #[serde(default = "default_github_api")]
    pub github_api: String,
    /// GitHub web address for OAuth and app creation (only changed for tests).
    #[serde(default = "default_github_web")]
    pub github_web: String,
    /// Whether repositories outside GitHub may be on private addresses (labs): the control plane
    /// resolves their branches itself (ADR-0054 addendum 2026-12-08) and otherwise reaches only
    /// public addresses, like Stream webhooks.
    #[serde(default)]
    pub allow_private_repositories: bool,
    /// CA certificates (PEM) the control plane trusts for repository hosts outside GitHub in
    /// addition to the web PKI: an installation's own GitLab or Gitea. Only repository access
    /// uses them; read at every resolution, so a renewed CA needs no restart.
    #[serde(default)]
    pub repository_ca_file: Option<PathBuf>,
    /// Issuer of GitHub Actions' OIDC ID tokens (ADR-0113; only changed for tests).
    #[serde(default = "default_github_oidc")]
    pub github_oidc: String,
}

/// Minutes between scheduled backups of Durable Objects without a setting (ADR-0092).
pub const OBJECTS_BACKUP_MINUTES: u32 = 15;

impl HostingConfig {
    /// Whether application environments can be published in DNS (ADR-0168 §3): a target host
    /// name or addresses are configured.
    #[must_use]
    pub fn publishes_dns(&self) -> bool {
        self.dns_target.is_some() || !self.dns_addresses.is_empty()
    }

    /// Checks `dns_target` (a lower-case host name with a dot, no wildcard) and `dns_addresses`
    /// (public unicast, at most one per family).
    ///
    /// # Errors
    ///
    /// The message for the configuration error.
    pub fn validate_dns(&self) -> Result<(), String> {
        if let Some(target) = &self.dns_target
            && (crate::domains::normalize(target).as_deref() != Some(target.as_str())
                || !target.contains('.')
                || target.starts_with("*."))
        {
            return Err(
                "hosting.dns_target is a lower-case host name such as gateways.example.net".into(),
            );
        }
        let v4 = self.dns_addresses.iter().filter(|a| a.is_ipv4()).count();
        let v6 = self.dns_addresses.len() - v4;
        if v4 > 1 || v6 > 1 {
            return Err("hosting.dns_addresses holds at most one IPv4 and one IPv6 address".into());
        }
        if self
            .dns_addresses
            .iter()
            .any(|a| a.is_unspecified() || a.is_loopback() || a.is_multicast())
        {
            return Err(
                "hosting.dns_addresses must be unicast addresses the gateways answer on".into(),
            );
        }
        Ok(())
    }

    /// Public buckets with the storage nodes as the gateways reach them (ADR-0127), if
    /// configured: `[hosting.public_buckets]` with its own `upstream` or the bindings' storage.
    #[must_use]
    pub fn public_buckets(&self) -> Option<crate::gateway::PublicBuckets> {
        let config = self.public_buckets.as_ref()?;
        let upstream = if config.upstream.is_empty() {
            vec![self.bindings.as_ref()?.storage.clone()]
        } else {
            config.upstream.clone()
        };
        Some(crate::gateway::PublicBuckets {
            domain: config.domain.clone(),
            upstream,
            rate_limit_per_minute: config.rate_limit_per_minute,
        })
    }

    /// The interval of scheduled Durable Object backups; `None` when they are off.
    #[must_use]
    pub fn objects_backup_interval(&self) -> Option<time::Duration> {
        let minutes = self
            .objects_backup_minutes
            .unwrap_or(OBJECTS_BACKUP_MINUTES);
        (minutes > 0).then(|| time::Duration::minutes(i64::from(minutes)))
    }
}

/// Public buckets (ADR-0127). Custom domains work once the gateways know where the storage
/// nodes are (`upstream`, or `[hosting.bindings] storage`); managed URLs need `domain`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublicBucketsConfig {
    /// Parent of the managed URLs, `https://<bucket id>.<domain>` (a wildcard DNS record
    /// `*.<domain>` points at the gateways); without it buckets have no managed URL.
    #[serde(default)]
    pub domain: Option<String>,
    /// The storage nodes' S3 API as the gateways reach it (`host:port`, e.g. `storage:9000`);
    /// default: `[hosting.bindings] storage`.
    #[serde(default)]
    pub upstream: Vec<String>,
    /// Requests per minute and client address on a managed URL (default 1200).
    #[serde(default = "default_public_rate_limit")]
    pub rate_limit_per_minute: u32,
}

const fn default_public_rate_limit() -> u32 {
    1200
}

/// Where the bindings of hosted applications lead (ADR-0083), as the gateways and the runners'
/// bindings proxies reach them inside the installation.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BindingsConfig {
    /// The gateways' bindings listener as the bindings proxies reach it (`host:port`, e.g.
    /// `gateway:7443`).
    pub address: String,
    /// The storage node's S3 API as the gateways reach it (e.g. `storage:9000`).
    pub storage: String,
    /// The database node's query API as the gateways and the control plane reach it (e.g.
    /// `database:9100`).
    pub database: String,
    /// The control plane's bindings API as the gateways reach it (e.g. `control:8447`): workflow
    /// bindings (ADR-0091). Without it workflow bindings are refused at deployment.
    #[serde(default)]
    pub control: Option<String>,
    /// Where the control plane serves its bindings API (e.g. `0.0.0.0:8447`): plain HTTP inside
    /// the installation, never published; it answers only calls with an environment's workflows
    /// token.
    #[serde(default)]
    pub control_listen: Option<std::net::SocketAddr>,
}

const fn default_postgres_port() -> u16 {
    5432
}

fn default_github_web() -> String {
    "https://github.com".into()
}

fn default_github_oidc() -> String {
    crate::api::GITHUB_OIDC_ISSUER.to_owned()
}

fn default_github_api() -> String {
    "https://api.github.com".into()
}

fn default_platform_prefix() -> String {
    "/".into()
}

/// A host the gateways route to a platform service (no tenant can route it).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlatformRoute {
    /// Fully qualified host, e.g. `console.example.com`.
    pub host: String,
    /// `host:port` of the service as the gateways reach it.
    /// Path prefix on `host` (whole segments; `/` by default): a platform service under one path
    /// of a host whose other paths go elsewhere, e.g. `/realtime/v1` of the console's host.
    #[serde(default = "default_platform_prefix")]
    pub prefix: String,
    pub upstream: Vec<String>,
    /// mTLS with the opngw CA towards `upstream`.
    #[serde(default)]
    pub upstream_tls: bool,
    /// Largest request body; unlike tenant routes it may exceed the gateways'
    /// `limits.max_body_bytes` (object storage uploads).
    #[serde(default)]
    pub max_body_bytes: Option<u64>,
    /// Time to the response head (at most 300 000 ms); absent: the gateways' request timeout.
    #[serde(default)]
    pub timeout_ms: Option<u64>,
    /// Cache `GET` answers by their `Cache-Control` (the Stream host, ADR-0131 §6).
    #[serde(default)]
    pub cache: bool,
}

/// Platform API listener and the origin of the platform console.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct PlatformConfig {
    /// Listener address, e.g. the VPN address (`100.64.0.10:8081`); loopback by default.
    pub address: SocketAddr,
    /// TLS; required unless bound to a loopback address.
    pub tls: Option<TlsFiles>,
    /// Origin of the platform console, e.g. `https://platform.example.com`.
    pub public_origin: Url,
}

impl Default for PlatformConfig {
    fn default() -> Self {
        Self {
            address: SocketAddr::from(([127, 0, 0, 1], 8081)),
            tls: None,
            public_origin: Url::parse("http://localhost:3001").unwrap_or_else(|_| unreachable!()),
        }
    }
}

/// Sign-in API of user directories and where gateways reach the sign-in application.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoginConfig {
    /// Listener of the sign-in API, for the sign-in application only.
    pub address: SocketAddr,
    /// TLS; required unless bound to a loopback address.
    pub tls: Option<TlsFiles>,
    /// `host:port` of the sign-in application as gateways reach it. Without it, gateways get no routes
    /// for sign-in domains.
    #[serde(default)]
    pub upstream: Vec<String>,
    /// Gateways use mTLS with the opngw CA towards `upstream`.
    #[serde(default)]
    pub upstream_tls: bool,
    /// Development: domains `localhost[:port]` need no proof and no TLS.
    #[serde(default)]
    pub allow_localhost: bool,
    /// Trusted HTTPS authorities for remote OIDC discovery, authorization, token and JWKS endpoints.
    #[serde(default)]
    pub oidc_upstream_hosts: Vec<String>,
}

/// ACME client (RFC 8555) for certificates of the public listener.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AcmeConfig {
    /// Directory URL, e.g. `https://acme-v02.api.letsencrypt.org/directory`.
    pub directory: Url,
    /// Contact URIs for the account (e.g. `mailto:ops@example.com`).
    #[serde(default)]
    pub contact: Vec<String>,
    /// Must be `true`: the terms of service of the CA are accepted.
    pub accept_terms: bool,
    /// PEM file with the root of the directory's TLS certificate (test CAs such as Pebble).
    pub ca_bundle: Option<PathBuf>,
    /// URL prefixes that tenants' webhook DNS providers may call (DNS-01). Empty: webhook providers
    /// are disabled. Tenants choose the URL, so only list services meant for them.
    #[serde(default)]
    pub dns_webhooks: Vec<String>,
    /// Cloudflare API base (only changed for tests).
    #[serde(default = "default_cloudflare_api")]
    pub cloudflare_api: String,
}

fn default_cloudflare_api() -> String {
    crate::dns::CLOUDFLARE_API.to_owned()
}

impl AcmeConfig {
    /// Allowed webhook prefixes, normalized (see [`crate::dns::normalize_prefix`]).
    #[must_use]
    pub fn webhook_prefixes(&self) -> Vec<String> {
        self.dns_webhooks
            .iter()
            .filter_map(|p| crate::dns::normalize_prefix(p))
            .collect()
    }
}

/// Domain verification of the installation (ADR-0115 §5).
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DomainsConfig {
    /// Domains at or below one of these suffixes count as verified without a TXT record: user
    /// directory, organization and bucket custom domains. For lab and private installations whose
    /// zones only the operator controls (e.g. `["app.lab", "opngw.lab"]`); empty by default, and
    /// never a public suffix every tenant could claim names under.
    #[serde(default)]
    pub trusted_suffixes: Vec<String>,
}

impl DomainsConfig {
    /// The suffixes, normalized; entries that are not domains are dropped with a warning.
    #[must_use]
    pub fn suffixes(&self) -> Vec<String> {
        self.trusted_suffixes
            .iter()
            .filter_map(|s| {
                let normalized = crate::domains::normalize(s);
                if normalized.is_none() {
                    tracing::warn!(
                        suffix = s,
                        "[domains] trusted_suffixes: not a domain, ignored"
                    );
                }
                normalized
            })
            .collect()
    }
}

/// DNS providers (ADR-0018, ADR-0116).
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DnsConfig {
    /// Technitium DNS Server providers.
    #[serde(default)]
    pub technitium: TechnitiumConfig,
}

/// Technitium DNS Server providers (ADR-0116).
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TechnitiumConfig {
    /// URL prefixes of the Technitium servers tenants may use, e.g. `http://10.0.0.10:5380/`.
    /// Empty: Technitium providers are disabled. These servers are usually inside the LAN and
    /// tenants choose the URL, so list only servers meant for them (otherwise the control plane
    /// could be used to send requests into internal networks).
    #[serde(default)]
    pub allowed_urls: Vec<String>,
}

impl TechnitiumConfig {
    /// Allowed prefixes, normalized (see [`crate::dns::normalize_prefix`]).
    #[must_use]
    pub fn prefixes(&self) -> Vec<String> {
        self.allowed_urls
            .iter()
            .filter_map(|p| crate::dns::normalize_prefix(p))
            .collect()
    }
}

/// Platform ACME directory (RFC 8555, ADR-0114) on its own TLS listener.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AcmeDirectoryConfig {
    /// Socket address of the TLS listener (its certificate comes from the infrastructure CA).
    pub address: SocketAddr,
    /// Host names (or addresses) of the listener's certificate; clients use one of them. The
    /// directory's URLs name the host the client connected to, if it is one of these.
    pub names: Vec<String>,
    /// Domains certificates may be ordered for: the names themselves and every name below them.
    pub domains: Vec<String>,
    /// DNS server (`ip:port`) for validation (A/AAAA for HTTP-01, TXT for DNS-01). Default: the
    /// system resolver.
    pub resolver: Option<SocketAddr>,
    /// Port HTTP-01 validation connects to (only changed for tests).
    #[serde(default = "default_http01_port")]
    pub http_port: u16,
    /// Validity of issued certificates in days (1 to 90).
    #[serde(default = "default_directory_validity")]
    pub validity_days: i64,
    /// New orders per account and hour.
    #[serde(default = "default_orders_per_hour")]
    pub orders_per_hour: u32,
    /// New accounts per hour (all clients together).
    #[serde(default = "default_accounts_per_hour")]
    pub accounts_per_hour: u32,
}

const fn default_http01_port() -> u16 {
    80
}

const fn default_directory_validity() -> i64 {
    30
}

const fn default_orders_per_hour() -> u32 {
    300
}

const fn default_accounts_per_hour() -> u32 {
    50
}

impl AcmeDirectoryConfig {
    /// Allowed domains, normalized (lower case, without a trailing dot).
    #[must_use]
    pub fn normalized_domains(&self) -> Vec<String> {
        self.domains
            .iter()
            .filter_map(|d| opngw_core::config::normalize_host(d.trim_end_matches('.')))
            .collect()
    }

    fn check(&self) -> Result<(), &'static str> {
        if self.names.is_empty() || self.names.iter().any(|n| n.trim().is_empty()) {
            return Err("acme_directory.names needs at least one host name");
        }
        if self.domains.is_empty() || self.normalized_domains().len() != self.domains.len() {
            return Err("acme_directory.domains needs at least one valid domain");
        }
        if self.domains.iter().any(|d| d.starts_with("*.")) {
            return Err("acme_directory.domains takes domains, not wildcards");
        }
        if !(1..=90).contains(&self.validity_days) {
            return Err("acme_directory.validity_days must be between 1 and 90");
        }
        if self.orders_per_hour == 0 || self.accounts_per_hour == 0 {
            return Err("acme_directory rate limits must be positive");
        }
        Ok(())
    }
}

/// Own PKI (ADR-0012).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PkiConfig {
    /// File with the 256-bit master key that seals CA keys (created with mode 0600).
    pub master_key: PathBuf,
    /// Public base URL of the management API (e.g. `https://control.example.com`); written into
    /// certificates as CRL distribution point.
    pub public_url: Option<Url>,
    /// Creates the certificate authorities on the first start instead of waiting for the console.
    #[serde(default)]
    pub auto_setup: bool,
}

/// A setup key from the configuration file; created on start if no key with this secret exists.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeclaredSetupKey {
    /// Label.
    pub name: String,
    /// `gateway` or `edge`.
    pub role: opngw_core::NodeRole,
    /// Region of the joining nodes.
    pub region: Option<String>,
    /// File with the secret (at least 32 characters).
    pub secret_file: Option<PathBuf>,
    /// Environment variable with the secret (at least 32 characters).
    pub secret_env: Option<String>,
    /// Joins allowed.
    #[serde(default = "default_declared_uses")]
    pub max_uses: i64,
    /// Validity in days from its creation.
    #[serde(default = "default_declared_days")]
    pub valid_days: i64,
    /// Nodes wait for approval.
    #[serde(default)]
    pub requires_approval: bool,
}

const fn default_declared_uses() -> i64 {
    1000
}
const fn default_declared_days() -> i64 {
    365
}

impl DeclaredSetupKey {
    /// Reads the secret from its file or environment variable.
    ///
    /// # Errors
    ///
    /// Returns an error if neither is set, it cannot be read or it is shorter than 32 characters.
    pub fn secret(&self) -> Result<String, String> {
        let secret = match (&self.secret_file, &self.secret_env) {
            (Some(path), None) => std::fs::read_to_string(path)
                .map_err(|e| format!("setup key {}: {}: {e}", self.name, path.display()))?,
            (None, Some(var)) => std::env::var(var)
                .map_err(|_| format!("setup key {}: ${var} is not set", self.name))?,
            _ => {
                return Err(format!(
                    "setup key {}: set exactly one of secret_file and secret_env",
                    self.name
                ));
            }
        };
        let secret = secret.trim().to_owned();
        if secret.len() < 32 {
            return Err(format!(
                "setup key {}: the secret must have at least 32 characters",
                self.name
            ));
        }
        Ok(secret)
    }
}

/// Sync API listener (gRPC, always TLS 1.3).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SyncServerConfig {
    /// Socket address.
    pub address: SocketAddr,
    /// TLS certificate of the sync API (nodes pin the issuing CA). Without it, the control plane
    /// issues its own from the infrastructure CA (requires `[pki]`) and renews it.
    pub tls: Option<TlsFiles>,
    /// Host names (or IP addresses) of the issued certificate; nodes connect with one of them.
    #[serde(default = "default_sync_names")]
    pub names: Vec<String>,
    /// Writes the root CA certificate here, for nodes' `sync.ca` (e.g. a shared volume).
    pub ca_out: Option<PathBuf>,
}

fn default_sync_names() -> Vec<String> {
    vec!["localhost".to_owned()]
}

/// Management API listener.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListenerConfig {
    /// Socket address.
    pub address: SocketAddr,
    /// TLS certificate; may only be omitted on loopback addresses (console BFF on the same host).
    pub tls: Option<TlsFiles>,
}

/// PEM files of a TLS server certificate.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TlsFiles {
    /// Certificate chain.
    pub cert: PathBuf,
    /// Private key.
    pub key: PathBuf,
}

/// Database connection.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DatabaseConfig {
    /// `sqlite://path/to/control.db` (default engine) or `postgres://user@host:5432/db` (ADR-0150;
    /// the password may come from `OPNGW_DATABASE_PASSWORD`).
    pub url: String,
    /// Size of the PostgreSQL connection pool (default 16; SQLite uses 8).
    #[serde(default)]
    pub max_connections: Option<u32>,
}

/// `[mfa]`: sign-in approval in the mobile apps (ADR-0163 §5).
#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct MfaConfig {
    /// Platform admins and organization owners and admins must connect an app (default `true`);
    /// `false` for labs and development. Enrolled accounts are asked either way.
    pub required_for_admins: bool,
}

impl Default for MfaConfig {
    fn default() -> Self {
        Self {
            required_for_admins: true,
        }
    }
}

/// `[organizations]`: whether people create organizations themselves (ADR-0165). Platform admins
/// on the platform surface always may.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct OrganizationsConfig {
    /// `POST /api/v1/organizations` on the tenant surface (default `false`).
    pub self_service: bool,
    /// Organizations one person may own through self-service; none: no limit.
    pub max_per_user: Option<u32>,
}

/// Session lifetimes.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct SessionConfig {
    /// Absolute lifetime in minutes (sessions without "stay signed in").
    pub lifetime_minutes: i64,
    /// Idle timeout in minutes (sessions without "stay signed in").
    pub idle_minutes: i64,
    /// Absolute lifetime in days of "stay signed in" sessions.
    pub persistent_lifetime_days: i64,
    /// Idle timeout in days of "stay signed in" sessions.
    pub persistent_idle_days: i64,
}

impl SessionConfig {
    /// Absolute lifetime and idle timeout of a session.
    #[must_use]
    pub const fn limits(&self, persistent: bool) -> (time::Duration, time::Duration) {
        if persistent {
            (
                time::Duration::days(self.persistent_lifetime_days),
                time::Duration::days(self.persistent_idle_days),
            )
        } else {
            (
                time::Duration::minutes(self.lifetime_minutes),
                time::Duration::minutes(self.idle_minutes),
            )
        }
    }
}

impl Default for SessionConfig {
    fn default() -> Self {
        Self {
            lifetime_minutes: 12 * 60,
            idle_minutes: 60,
            persistent_lifetime_days: 30,
            persistent_idle_days: 7,
        }
    }
}

impl ControlConfig {
    /// Reads and validates a TOML file.
    ///
    /// # Errors
    ///
    /// Returns an error if the file cannot be read or is invalid.
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let text = std::fs::read_to_string(path).map_err(|source| ConfigError::Io {
            path: path.to_owned(),
            source,
        })?;
        Self::from_toml(&text)
    }

    /// Parses and validates TOML.
    ///
    /// # Errors
    ///
    /// Returns an error if the text is invalid.
    pub fn from_toml(text: &str) -> Result<Self, ConfigError> {
        let config: Self = toml::from_str(text)?;
        config.validate()?;
        Ok(config)
    }

    #[allow(clippy::too_many_lines)]
    fn validate(&self) -> Result<(), ConfigError> {
        let invalid = |m: &str| Err(ConfigError::Invalid(m.to_owned()));
        self.analytics_engine
            .validate()
            .map_err(ConfigError::Invalid)?;
        if let Some(hosting) = &self.hosting {
            hosting
                .internal_dns
                .validate()
                .map_err(|m| ConfigError::Invalid(format!("hosting.internal_dns: {m}")))?;
        }
        if self.listener.tls.is_none() && !self.listener.address.ip().is_loopback() {
            return invalid(
                "listener.tls is required unless the listener is bound to a loopback address",
            );
        }
        if self.platform.tls.is_none() && !self.platform.address.ip().is_loopback() {
            return invalid(
                "platform.tls is required unless the platform listener is bound to a loopback address",
            );
        }
        for (name, origin) in [
            ("public_origin", &self.public_origin),
            ("platform.public_origin", &self.platform.public_origin),
        ] {
            let local = origin
                .host_str()
                .is_some_and(|h| h == "localhost" || h == "127.0.0.1");
            if origin.scheme() != "https" && !local {
                return invalid(&format!(
                    "{name} must use https (http is only allowed for localhost)"
                ));
            }
            if origin.path() != "/" || origin.query().is_some() || origin.fragment().is_some() {
                return invalid(&format!(
                    "{name} must be an origin without path, query or fragment"
                ));
            }
        }
        if self.platform.address == self.listener.address {
            return invalid("listener and platform must use different addresses");
        }
        let s = &self.sessions;
        if s.lifetime_minutes <= 0
            || s.idle_minutes <= 0
            || s.persistent_lifetime_days <= 0
            || s.persistent_idle_days <= 0
            || s.persistent_lifetime_days > 400
        {
            return invalid("session lifetimes must be positive");
        }
        if let Some(sync) = &self.sync
            && sync.tls.is_none()
            && (self.pki.is_none() || sync.names.is_empty())
        {
            return invalid("sync without tls needs [pki] and at least one name in sync.names");
        }
        if let Some(login) = &self.login {
            if login.tls.is_none() && !login.address.ip().is_loopback() {
                return invalid("login.tls is required unless it is bound to a loopback address");
            }
            if self.pki.is_none() {
                return invalid("[login] requires [pki] (signing keys are sealed)");
            }
            if login
                .upstream
                .iter()
                .any(|t| !opngw_core::config::is_host_port(t))
            {
                return invalid("login.upstream must contain host:port");
            }
        }
        if let Some(Err(message)) = self.mail.as_ref().map(crate::mail::MailConfig::check) {
            return invalid(message);
        }
        if let Some(email) = &self.email {
            if self.pki.is_none() {
                return invalid("[email] requires [pki] (DKIM keys are sealed)");
            }
            if let Err(message) = email.check() {
                return invalid(message);
            }
        }
        if !self.realtime.hosts.is_empty()
            && (self.realtime.listen.is_none() || self.realtime.upstream.is_empty())
        {
            return invalid("realtime.hosts requires realtime.listen and realtime.upstream");
        }
        let mut platform_routes = self.platform_routes.clone();
        platform_routes.extend(self.realtime.platform_routes());
        check_platform_routes(&platform_routes)?;
        if let Some(hosting) = &self.hosting
            && [&hosting.build_registry, &hosting.pull_registry]
                .iter()
                .any(|r| r.is_empty() || r.contains('/') || r.contains(char::is_whitespace))
        {
            return invalid("hosting registries are host[:port] without a path");
        }
        if self
            .hosting
            .as_ref()
            .and_then(|h| h.objects_backup_minutes)
            .is_some_and(|m| m > 1440)
        {
            return invalid("hosting.objects_backup_minutes is at most 1440 (a day)");
        }
        if let Some(public) = self
            .hosting
            .as_ref()
            .and_then(|h| h.public_buckets.as_ref())
        {
            if public.domain.as_deref().is_some_and(|d| {
                crate::domains::normalize(d).as_deref() != Some(d) || !d.contains('.')
            }) {
                return invalid(
                    "hosting.public_buckets.domain is a lower-case DNS name such as pub.example.com",
                );
            }
            if public
                .upstream
                .iter()
                .any(|u| u.is_empty() || u.contains('/') || u.contains(char::is_whitespace))
            {
                return invalid("hosting.public_buckets.upstream lists host:port without a path");
            }
            if public.rate_limit_per_minute == 0 {
                return invalid("hosting.public_buckets.rate_limit_per_minute is at least 1");
            }
        }
        if let Some(hosting) = &self.hosting {
            hosting.validate_dns().map_err(ConfigError::Invalid)?;
        }
        if let Some(stream) = self.hosting.as_ref().and_then(|h| h.stream.as_ref())
            && let Err(e) = stream.validate()
        {
            return Err(ConfigError::Invalid(e));
        }
        if let Some(challenges) = self.hosting.as_ref().and_then(|h| h.challenges.as_ref())
            && let Err(e) = challenges.validate()
        {
            return Err(ConfigError::Invalid(e));
        }
        if let Some(registry) = &self.registry {
            check_registry(registry, self)?;
        }
        if let Some(updates) = &self.updates {
            if !matches!(updates.releases_url.scheme(), "https" | "http") {
                return invalid("updates.releases_url must be an http(s) URL");
            }
            if !updates.dir.is_absolute() {
                return invalid("updates.dir must be an absolute path");
            }
        }
        if !matches!(self.push.endpoint.scheme(), "https" | "http") {
            return invalid("push.endpoint must be an http(s) URL");
        }
        if self.push.access_token_file.is_some() && self.push.access_token_env.is_some() {
            return invalid("push: set at most one of access_token_file and access_token_env");
        }
        if !matches!(self.push.relay.url.scheme(), "https" | "http") {
            return invalid("push.relay.url must be an http(s) URL");
        }
        match &self.push.apns {
            Some(apns) => {
                if apns.key_id.trim().is_empty() || apns.team_id.trim().is_empty() {
                    return invalid("push.apns: key_id and team_id are required");
                }
                if apns.topics.is_empty() || apns.topics.iter().any(|t| t.trim().is_empty()) {
                    return invalid("push.apns.topics: list the app's bundle ids");
                }
            }
            None if self.push.provider == Some(PushProvider::Apns) => {
                return invalid("push: provider = \"apns\" needs [push.apns]");
            }
            None => {}
        }
        for key in &self.setup_keys {
            if key.max_uses < 1 || key.valid_days < 1 {
                return invalid("setup_key: max_uses and valid_days must be positive");
            }
            if key
                .region
                .as_deref()
                .is_some_and(|r| !crate::domain::is_valid_slug(r))
            {
                return invalid("setup_key.region must be 1–63 characters a-z, 0-9 and '-'");
            }
        }
        if let Some(directory) = &self.acme_directory {
            if self.pki.is_none() {
                return invalid("[acme_directory] requires [pki] (it issues from the own PKI)");
            }
            if let Err(message) = directory.check() {
                return invalid(message);
            }
        }
        if let Some(acme) = &self.acme {
            if self.pki.is_none() {
                return invalid("[acme] requires [pki] (account and certificate keys are sealed)");
            }
            if !acme.accept_terms {
                return invalid("acme.accept_terms must be true");
            }
            if acme.directory.scheme() != "https" {
                return invalid("acme.directory must use https");
            }
            if acme.webhook_prefixes().len() != acme.dns_webhooks.len() {
                return invalid("acme.dns_webhooks must contain absolute URLs");
            }
        }
        Ok(())
    }

    /// The origin as sent by browsers in the `Origin` header (no trailing slash).
    #[must_use]
    pub fn origin(&self) -> String {
        self.public_origin.origin().ascii_serialization()
    }

    /// Origin of the platform console (no trailing slash).
    #[must_use]
    pub fn platform_origin(&self) -> String {
        self.platform.public_origin.origin().ascii_serialization()
    }
}

/// The registry: a lowercase host (with an optional port), an HTTP(S) upstream, its own listener.
fn check_registry(registry: &RegistryConfig, config: &ControlConfig) -> Result<(), ConfigError> {
    let invalid = |m: &str| Err(ConfigError::Invalid(m.to_owned()));
    let host = &registry.public_host;
    let valid_host = !host.is_empty()
        && host.len() <= 253
        && host.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'-' | b':')
        })
        && !host.starts_with(['.', '-', ':']);
    if !valid_host {
        return invalid("registry.public_host must be a lowercase host[:port] without a scheme");
    }
    if !matches!(registry.upstream.scheme(), "http" | "https")
        || registry.upstream.host_str().is_none()
        || registry.upstream.path() != "/"
        || registry.upstream.query().is_some()
    {
        return invalid("registry.upstream must be an http(s) URL without a path");
    }
    if [config.listener.address, config.platform.address].contains(&registry.address)
        || config
            .login
            .as_ref()
            .is_some_and(|l| l.address == registry.address)
    {
        return invalid("registry.address must differ from the other listeners");
    }
    if !(60..=3600).contains(&registry.token_seconds) {
        return invalid("registry.token_seconds must be between 60 and 3600");
    }
    if registry.upstream_password_file.is_some() && registry.upstream_password_env.is_some() {
        return invalid(
            "registry: set at most one of upstream_password_file and upstream_password_env",
        );
    }
    Ok(())
}

/// Platform hosts: lowercase, fully qualified, unique per prefix, with `host:port` upstreams.
fn check_platform_routes(routes: &[PlatformRoute]) -> Result<(), ConfigError> {
    let invalid = |m: &str| Err(ConfigError::Invalid(m.to_owned()));
    let mut hosts = std::collections::BTreeSet::new();
    for route in routes {
        let host = opngw_core::config::normalize_host(&route.host)
            .filter(|h| h.contains('.') && !h.contains('*') && *h == route.host);
        let Some(host) = host else {
            return invalid("platform_route.host must be a lowercase fully qualified host");
        };
        let prefix = route.prefix.as_str();
        if !prefix.starts_with('/')
            || prefix.contains("//")
            || prefix.contains('*')
            || (prefix.len() > 1 && prefix.ends_with('/'))
        {
            return invalid("platform_route.prefix must be a path like /realtime/v1");
        }
        if !hosts.insert((host, prefix.to_owned())) {
            return invalid("platform_route.host and prefix must be unique");
        }
        if route.upstream.is_empty()
            || route
                .upstream
                .iter()
                .any(|t| !opngw_core::config::is_host_port(t))
        {
            return invalid("platform_route.upstream must contain host:port");
        }
        if route.max_body_bytes == Some(0) {
            return invalid("platform_route.max_body_bytes must be positive");
        }
        if let Err(message) = opngw_core::config::validate_traffic(route.timeout_ms, None) {
            return invalid(&format!("platform_route.{message}"));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(listener: &str, origin: &str) -> Result<ControlConfig, ConfigError> {
        ControlConfig::from_toml(&format!(
            "public_origin = \"{origin}\"\nsigning_key = \"k.pk8\"\n[listener]\n{listener}\n[database]\nurl = \"sqlite::memory:\"\n"
        ))
    }

    #[test]
    fn example_file_is_valid() {
        let text = include_str!("../../../deploy/config/control.example.toml");
        ControlConfig::from_toml(text).unwrap();
    }

    #[test]
    fn email_needs_pki_and_a_valid_relay() {
        let base = "public_origin = \"http://localhost:3000\"\nsigning_key = \"k.pk8\"\n[listener]\naddress = \"127.0.0.1:8080\"\n[database]\nurl = \"sqlite::memory:\"\n";
        let email = "[email]\nspf = \"include:spf.relay.example\"\n[email.relay]\nhost = \"127.0.0.1\"\nport = 1025\nsecurity = \"none\"\n";
        assert!(ControlConfig::from_toml(&format!("{base}{email}")).is_err());
        let pki = "[pki]\nmaster_key = \"m.key\"\n";
        let config = ControlConfig::from_toml(&format!("{base}{pki}{email}")).unwrap();
        assert_eq!(config.email.unwrap().return_path, "opngw-bounce");
        let remote = email.replace("127.0.0.1", "relay.example.com");
        assert!(ControlConfig::from_toml(&format!("{base}{pki}{remote}")).is_err());
        // Without [email.delivery] the relay stays; direct delivery is the default otherwise
        // (ADR-0123 §1).
        let email = config_email(&format!("{base}{pki}{email}"));
        assert_eq!(email.mode(), crate::email::mta::Mode::Relay);
        let direct = "[email]\n[email.delivery]\nsource_addresses = [\"192.0.2.7\"]\n";
        let email = config_email(&format!("{base}{pki}{direct}"));
        assert_eq!(email.mode(), crate::email::mta::Mode::Direct);
        assert_eq!(email.spf_mechanisms(), "ip4:192.0.2.7");
        // Direct without source addresses needs the SPF mechanisms; relay mode needs a relay.
        assert!(ControlConfig::from_toml(&format!("{base}{pki}[email]\n")).is_err());
        assert!(
            ControlConfig::from_toml(&format!(
                "{base}{pki}[email]\nspf = \"ip4:192.0.2.7\"\n[email.delivery]\nmode = \"relay\"\n"
            ))
            .is_err()
        );
    }

    fn config_email(text: &str) -> crate::email::EmailConfig {
        ControlConfig::from_toml(text).unwrap().email.unwrap()
    }

    #[test]
    fn acme_directory_needs_pki_names_and_domains() {
        // As written by install.sh --internal-acme.
        let base = "public_origin = \"http://localhost:3000\"\nsigning_key = \"k.pk8\"\n[listener]\naddress = \"127.0.0.1:8080\"\n[database]\nurl = \"sqlite::memory:\"\n";
        let pki = "[pki]\nmaster_key = \"m.key\"\n";
        let acme = "[acme]\ndirectory = \"https://control:8446/acme/platform/directory\"\ncontact = []\naccept_terms = true\nca_bundle = \"/shared/sync-ca.pem\"\n";
        let directory = "[acme_directory]\naddress = \"0.0.0.0:8446\"\nnames = [\"control\", \"control.opngw.lab\"]\ndomains = [\"opngw.lab\", \"App.Lab.\"]\nresolver = \"10.0.0.10:53\"\n";
        let config = ControlConfig::from_toml(&format!("{base}{pki}{acme}{directory}")).unwrap();
        let parsed = config.acme_directory.unwrap();
        assert_eq!(parsed.normalized_domains(), ["opngw.lab", "app.lab"]);
        assert_eq!((parsed.http_port, parsed.validity_days), (80, 30));
        assert!(ControlConfig::from_toml(&format!("{base}{directory}")).is_err());
        for bad in [
            directory.replace("names = [\"control\", \"control.opngw.lab\"]", "names = []"),
            directory.replace("\"opngw.lab\", \"App.Lab.\"", "\"*.opngw.lab\""),
            directory.replace("\"opngw.lab\", \"App.Lab.\"", ""),
            format!("{directory}validity_days = 365\n"),
        ] {
            assert!(
                ControlConfig::from_toml(&format!("{base}{pki}{bad}")).is_err(),
                "{bad}"
            );
        }
    }

    #[test]
    fn plain_http_only_on_loopback() {
        assert!(config("address = \"127.0.0.1:8080\"", "http://localhost:3000").is_ok());
        assert!(config("address = \"0.0.0.0:8080\"", "https://console.example.com").is_err());
        let tls = "address = \"0.0.0.0:8443\"\ntls = { cert = \"c.pem\", key = \"k.pem\" }";
        assert!(config(tls, "https://console.example.com").is_ok());
    }

    #[test]
    fn origin_rules() {
        let l = "address = \"127.0.0.1:8080\"";
        assert!(config(l, "http://console.example.com").is_err());
        assert!(config(l, "https://console.example.com/app").is_err());
        assert_eq!(
            config(l, "https://console.example.com").unwrap().origin(),
            "https://console.example.com"
        );
    }

    #[test]
    fn updates_section_is_checked() {
        let base = "public_origin = \"http://localhost:3000\"\nsigning_key = \"k.pk8\"\n[listener]\naddress = \"127.0.0.1:8080\"\n[database]\nurl = \"sqlite::memory:\"\n";
        let config = ControlConfig::from_toml(&format!(
            "{base}[updates]\ndir = \"/var/lib/opngw/updates\"\n"
        ))
        .unwrap();
        let updates = config.updates.unwrap();
        assert_eq!(updates.dir, PathBuf::from("/var/lib/opngw/updates"));
        assert_eq!(
            updates.releases_url.as_str(),
            "https://api.github.com/repos/benouarets-dev/opngw/releases"
        );
        assert_eq!(updates.channel, None);
        assert!(!updates.auto);
        assert_eq!(updates.auto_interval_secs, 900);
        assert!(ControlConfig::from_toml(base).unwrap().updates.is_none());
        // As install.sh writes it for automatic updates (ADR-0079 addendum).
        let auto = ControlConfig::from_toml(&format!(
            "{base}[updates]\ndir = \"/u\"\nchannel = \"dev\"\nauto = true\nauto_interval_secs = 120\n"
        ))
        .unwrap()
        .updates
        .unwrap();
        assert_eq!(auto.channel, Some(crate::updates::Channel::Dev));
        assert!(auto.auto);
        assert_eq!(auto.auto_interval_secs, 120);
        for bad in [
            "dir = \"updates\"",
            "dir = \"/u\"\nreleases_url = \"ftp://example.com/releases\"",
            "dir = \"/u\"\nchannel = \"nightly\"",
            "dir = \"/u\"\nautomatic = true",
        ] {
            assert!(
                ControlConfig::from_toml(&format!("{base}[updates]\n{bad}\n")).is_err(),
                "{bad}"
            );
        }
    }

    #[test]
    fn registry_section_is_checked() {
        let base = "public_origin = \"http://localhost:3000\"\nsigning_key = \"k.pk8\"\n[listener]\naddress = \"127.0.0.1:8080\"\n[database]\nurl = \"sqlite::memory:\"\n[registry]\n";
        // As install.sh writes it.
        let ok = ControlConfig::from_toml(&format!(
            "{base}address = \"0.0.0.0:5080\"\npublic_host = \"registry.example.com\"\nupstream = \"https://registry:5000\"\nupstream_ca = \"/etc/opngw/registry-ca.crt\"\nupstream_password_env = \"OPNGW_REGISTRY_PASSWORD\"\n"
        ))
        .unwrap();
        let registry = ok.registry.unwrap();
        assert_eq!(registry.upstream_username, "opngw");
        assert_eq!(registry.token_seconds, 300);
        assert!(!registry.local());
        for bad in [
            "address = \"0.0.0.0:5080\"\npublic_host = \"https://registry.example.com\"\nupstream = \"https://registry:5000\"\n",
            "address = \"0.0.0.0:5080\"\npublic_host = \"Registry.example.com\"\nupstream = \"https://registry:5000\"\n",
            "address = \"127.0.0.1:8080\"\npublic_host = \"registry.example.com\"\nupstream = \"https://registry:5000\"\n",
            "address = \"0.0.0.0:5080\"\npublic_host = \"registry.example.com\"\nupstream = \"https://registry:5000/v2\"\n",
            "address = \"0.0.0.0:5080\"\npublic_host = \"registry.example.com\"\nupstream = \"https://registry:5000\"\ntoken_seconds = 10\n",
            "address = \"0.0.0.0:5080\"\npublic_host = \"registry.example.com\"\nupstream = \"https://registry:5000\"\nupstream_password_env = \"A\"\nupstream_password_file = \"b\"\n",
        ] {
            assert!(
                ControlConfig::from_toml(&format!("{base}{bad}")).is_err(),
                "{bad}"
            );
        }
        let local = ControlConfig::from_toml(&format!(
            "{base}address = \"127.0.0.1:5080\"\npublic_host = \"localhost:5080\"\nupstream = \"http://127.0.0.1:5000\"\n"
        ))
        .unwrap();
        assert!(local.registry.unwrap().local());
    }

    #[test]
    fn platform_routes_need_unique_hosts_and_upstreams() {
        let base = "public_origin = \"http://localhost:3000\"\nsigning_key = \"k.pk8\"\n[listener]\naddress = \"127.0.0.1:8080\"\n[database]\nurl = \"sqlite::memory:\"\n";
        let route = |host: &str, upstream: &str| {
            format!("[[platform_route]]\nhost = \"{host}\"\nupstream = [\"{upstream}\"]\n")
        };
        // As install.sh writes them.
        let storage = format!(
            "{}max_body_bytes = 5905580032\ntimeout_ms = 300000\n",
            route("s3.example.com", "storage:9000")
        );
        let ok = ControlConfig::from_toml(&format!(
            "{base}{}{}{storage}",
            route("console.example.com", "control:3000"),
            route("platform.example.com", "control:3001")
        ))
        .unwrap();
        assert_eq!(ok.platform_routes.len(), 3);
        // One host, two prefixes: the console and its public realtime API (as install.sh writes it).
        let realtime = ControlConfig::from_toml(&format!(
            "{base}{}[realtime]\nlisten = \"0.0.0.0:8090\"\nhosts = [\"console.example.com\"]\nupstream = [\"control:8090\"]\n",
            route("console.example.com", "control:3000")
        ))
        .unwrap();
        let routes = realtime.realtime.platform_routes();
        assert_eq!(
            (routes[0].host.as_str(), routes[0].prefix.as_str()),
            ("console.example.com", "/realtime/v1")
        );
        assert_eq!(realtime.platform_routes[0].prefix, "/");
        assert_eq!(ok.platform_routes[2].max_body_bytes, Some(5_905_580_032));
        for bad in [
            route("Console.example.com", "control:3000"),
            route("*.example.com", "control:3000"),
            route("localhost", "control:3000"),
            route("console.example.com", "control"),
            format!(
                "{}timeout_ms = 0\n",
                route("s3.example.com", "storage:9000")
            ),
            format!(
                "{}max_body_bytes = 0\n",
                route("s3.example.com", "storage:9000")
            ),
            format!(
                "{}{}",
                route("console.example.com", "control:3000"),
                route("console.example.com", "control:3001")
            ),
            format!(
                "{}prefix = \"realtime/v1\"\n",
                route("console.example.com", "control:8090")
            ),
            format!(
                "{}prefix = \"/realtime/v1/\"\n",
                route("console.example.com", "control:8090")
            ),
            // The realtime route of a host needs the listener and its upstream.
            "[realtime]\nhosts = [\"console.example.com\"]\n".to_owned(),
            format!(
                "{}prefix = \"/realtime/v1\"\n[realtime]\nlisten = \"0.0.0.0:8090\"\nhosts = [\"console.example.com\"]\nupstream = [\"control:8090\"]\n",
                route("console.example.com", "control:8090")
            ),
        ] {
            assert!(
                ControlConfig::from_toml(&format!("{base}{bad}")).is_err(),
                "{bad}"
            );
        }
    }
}
