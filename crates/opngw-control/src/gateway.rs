//! Gateway configuration managed by the control plane: pools, APIs, routes, deployments, nodes,
//! and the signed snapshots built from them (PLAN §3.5, §5.2).

use std::collections::{HashMap, HashSet};

use opngw_core::NodeRole;
use opngw_core::auth::{ApiKeyConfig, DirectoryConfig, IdentityKey, RouteAccess, validate_access};
use opngw_core::config::{
    CircuitBreakerConfig, CrsConfig, CrsUpstream, HealthCheckConfig, PoolConfig, RetryConfig,
    RouteConfig, RouteVersion, UpstreamProtocol, VersionStatus, validate_routing,
};
use opngw_core::firewall::{ListConfig, RuleAction, RuleConfig, WafConfig, WafException, WafMode};
use opngw_core::ratelimit::RateLimit;
use opngw_core::snapshot::RoutingSnapshot;
use opngw_core::transform::{CorsConfig, RewriteConfig};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use utoipa::ToSchema;
use uuid::Uuid;

/// A target pool of a tenant.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct Pool {
    /// Id; used as pool name in snapshots (globally unique).
    pub id: Uuid,
    /// Tenant.
    pub tenant_id: Uuid,
    /// Name, unique within the tenant.
    pub name: String,
    /// Target addresses `host:port`.
    pub targets: Vec<String>,
    /// Active health check.
    #[schema(value_type = Option<Object>)]
    pub health_check: Option<HealthCheckConfig>,
    /// mTLS to the targets.
    pub tls: bool,
    /// Passive circuit breaker per target (ADR-0029).
    #[serde(default)]
    #[schema(value_type = Option<Object>)]
    pub circuit_breaker: Option<CircuitBreakerConfig>,
    /// Slow start in ms for targets returning to rotation (ADR-0029).
    #[serde(default)]
    pub slow_start_ms: Option<u64>,
    /// HTTP version towards the targets: `http1` or `http2` (gRPC, ADR-0031).
    #[serde(default)]
    #[schema(value_type = String)]
    pub protocol: UpstreamProtocol,
    /// Last change.
    #[serde(with = "time::serde::rfc3339")]
    pub updated_at: OffsetDateTime,
}

/// An API groups routes (versions follow in M7).
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct Api {
    /// Id.
    pub id: Uuid,
    /// Tenant.
    pub tenant_id: Uuid,
    /// Name, unique within the tenant.
    pub name: String,
    /// OpenAPI document and validation mode.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schema: Option<ApiSchema>,
    /// Versions with their lifecycle (ADR-0028).
    #[serde(default)]
    pub versions: Vec<ApiVersion>,
    /// Creation time.
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
}

/// Self-hosted developer portal settings of a tenant (PLAN §9.1, M13).
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct PortalSettings {
    /// Owning tenant.
    pub tenant_id: Uuid,
    /// Whether the developer portal is active.
    pub enabled: bool,
    /// Portal heading shown to developers.
    pub title: String,
    /// Short description shown on the portal landing page.
    pub description: String,
    /// Allow unauthenticated read-only access to the HTML catalog and `OpenAPI` specs at `/portal/{tenant}`.
    pub public_docs: bool,
    /// Allow authenticated tenant members to mint and revoke their own scoped API keys.
    pub self_service_keys: bool,
    /// Scopes developers may request when creating self-service API keys.
    pub allowed_scopes: Vec<String>,
    /// Maximum active self-service keys per developer user (1–50).
    pub max_keys_per_user: u32,
    /// Default lifetime in days for self-service API keys (1–365).
    pub default_key_ttl_days: u32,
    /// Last change.
    #[serde(with = "time::serde::rfc3339")]
    pub updated_at: OffsetDateTime,
}

impl PortalSettings {
    /// Default disabled portal settings for a tenant.
    #[must_use]
    pub fn disabled(tenant_id: Uuid, now: OffsetDateTime) -> Self {
        Self {
            tenant_id,
            enabled: false,
            title: String::new(),
            description: String::new(),
            public_docs: true,
            self_service_keys: false,
            allowed_scopes: Vec::new(),
            max_keys_per_user: 5,
            default_key_ttl_days: 90,
            updated_at: now,
        }
    }
}

/// A version of an API (PLAN §5.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct ApiVersion {
    /// Name, e.g. `2` (path `/v2/…`, header `Api-Version: 2`).
    pub name: String,
    /// `draft`, `beta`, `stable`, `deprecated` or `retired`.
    #[schema(value_type = String)]
    pub status: VersionStatus,
    /// When it was deprecated (`Deprecation` header).
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub deprecated_at: Option<OffsetDateTime>,
    /// Planned end (`Sunset` header).
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub sunset_at: Option<OffsetDateTime>,
    /// Migration documentation (`Link: <…>; rel="deprecation"`).
    #[serde(default)]
    pub link: Option<String>,
    /// OpenAPI document of this version; replaces the API's document for its routes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schema: Option<ApiSchema>,
}

impl ApiVersion {
    /// The version of API `api` as carried by a deployed route.
    #[must_use]
    pub fn to_config(&self, api: Uuid) -> RouteVersion {
        RouteVersion {
            api: api.to_string(),
            name: self.name.clone(),
            status: self.status,
            deprecated_at: self.deprecated_at.map(OffsetDateTime::unix_timestamp),
            sunset_at: self.sunset_at.map(OffsetDateTime::unix_timestamp),
            link: self.link.clone(),
        }
    }
}

/// OpenAPI document of an API and what happens to requests it does not describe.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct ApiSchema {
    /// `off`, `monitor` (violations are security events) or `block` (400).
    #[schema(value_type = String)]
    pub mode: WafMode,
    /// The OpenAPI 3.x document (JSON).
    #[schema(value_type = Object)]
    pub document: serde_json::Value,
}

/// A route of a tenant.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct Route {
    /// Id.
    pub id: Uuid,
    /// Tenant.
    pub tenant_id: Uuid,
    /// API the route belongs to.
    pub api_id: Uuid,
    /// Exact or wildcard host; `None` = any host.
    pub host: Option<String>,
    /// Path prefix.
    pub prefix: String,
    /// Target pool.
    pub pool_id: Uuid,
    /// Remove the prefix before forwarding.
    pub strip_prefix: bool,
    /// Who may call the route (`oauth.directory` is a directory id).
    #[schema(value_type = Object)]
    pub access: RouteAccess,
    /// Rate limits (all must pass).
    #[schema(value_type = Vec<Object>)]
    pub rate_limits: Vec<RateLimit>,
    /// Quotas per day or month (counted centrally).
    #[serde(default)]
    #[schema(value_type = Vec<Object>)]
    pub quotas: Vec<opngw_core::ratelimit::Quota>,
    /// Largest request body in bytes; `None` = the node's limit.
    #[serde(default)]
    pub max_body_bytes: Option<u64>,
    /// Optional inbound anomaly rules in this route's draft.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<Object>)]
    pub crs: Option<CrsConfig>,
    /// Version of the route's API it belongs to; `None` = unversioned.
    #[serde(default)]
    pub version: Option<String>,
    /// Time to the response head in ms, all attempts included; `None` = the node's timeout.
    #[serde(default)]
    pub timeout_ms: Option<u64>,
    /// Retries of failed upstream requests (ADR-0029).
    #[serde(default)]
    #[schema(value_type = Option<Object>)]
    pub retries: Option<RetryConfig>,
    /// Path and header rewrites (ADR-0030).
    #[serde(default)]
    #[schema(value_type = Option<Object>)]
    pub rewrite: Option<RewriteConfig>,
    /// Cross-origin resource sharing (ADR-0030).
    #[serde(default)]
    #[schema(value_type = Option<Object>)]
    pub cors: Option<CorsConfig>,
    /// Forward WebSocket upgrades (ADR-0031).
    #[serde(default)]
    pub websockets: bool,
    /// Waiting room for traffic peaks (M12).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<Object>)]
    pub waiting_room: Option<opngw_core::config::WaitingRoomConfig>,
    /// Tenant-isolated response caching (M13).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<Object>)]
    pub cache: Option<opngw_core::config::CacheConfig>,
    /// `proxy-wasm` plugins attached to this route (M13).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[schema(value_type = Vec<Object>)]
    pub wasm_plugins: Vec<opngw_core::config::WasmPluginConfig>,
    /// Last change.
    #[serde(with = "time::serde::rfc3339")]
    pub updated_at: OffsetDateTime,
}

/// Checks the route CRS settings with the same importers as the gateway.
pub(crate) fn validate_crs(config: &CrsConfig) -> Result<(), String> {
    if config
        .paranoia
        .is_some_and(|level| !(1..=4).contains(&level))
    {
        return Err("paranoia must be between 1 and 4".into());
    }
    match config.upstream {
        None => opngw_waf::crs::RuleSet::import(&config.rules),
        Some(CrsUpstream::OwaspCrs4252ProtocolSubset) => {
            opngw_waf::crs::RuleSet::import_owasp_crs_4_25_2_protocol_subset(&config.rules)
        }
    }
    .map(|_| ())
    .map_err(|error| error.to_string())
}

/// A custom firewall rule of a tenant (PLAN §5.8, ADR-0019).
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct Rule {
    /// Id.
    pub id: Uuid,
    /// Tenant.
    pub tenant_id: Uuid,
    /// Order: lower runs first.
    pub position: i64,
    /// Shown in security events.
    pub description: String,
    /// Condition, e.g. `http.path starts_with "/admin" and not ip.src in $office`.
    pub expression: String,
    /// `{"type": "block", "status": 403}`, `{"type": "log"}`, `{"type": "skip"}` or
    /// `{"type": "set_header", "name": …, "value": …}`.
    #[schema(value_type = Object)]
    pub action: RuleAction,
    /// Disabled rules are kept but not deployed.
    pub enabled: bool,
    /// Last change.
    #[serde(with = "time::serde::rfc3339")]
    pub updated_at: OffsetDateTime,
}

/// A named list of a tenant for rule expressions (`$name`).
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct RuleList {
    /// Id.
    pub id: Uuid,
    /// Tenant.
    pub tenant_id: Uuid,
    /// Name (`a-z`, `0-9`, `_`), unique per tenant.
    pub name: String,
    /// Items, e.g. IP addresses and networks.
    pub items: Vec<String>,
    /// Last change.
    #[serde(with = "time::serde::rfc3339")]
    pub updated_at: OffsetDateTime,
}

/// Managed ruleset settings of a tenant (without settings: monitor mode, all categories).
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct WafSettings {
    /// Tenant.
    pub tenant_id: Uuid,
    /// `off`, `monitor` or `block`.
    #[schema(value_type = String)]
    pub mode: WafMode,
    /// Disabled categories.
    pub disabled: Vec<String>,
    /// Ignored findings: `{"rule": "sqli", "path_prefix": "/search", "location": "arg:q"}`.
    #[schema(value_type = Vec<Object>)]
    pub exceptions: Vec<WafException>,
    /// Spam heuristics.
    #[serde(default)]
    #[schema(value_type = Object)]
    pub spam: opngw_core::firewall::SpamConfig,
    /// Response inspection (sensitive data detection and masking).
    #[serde(default)]
    #[schema(value_type = Object)]
    pub response: opngw_core::firewall::ResponseInspectionConfig,
    /// Leaked-credential checks for sign-in endpoints (local hash list).
    #[serde(default)]
    #[schema(value_type = Object)]
    pub leaked_credentials: opngw_core::firewall::LeakedCredentialsConfig,
    /// Multi-step abuse sequence detection rules.
    #[serde(default)]
    #[schema(value_type = Vec<Object>)]
    pub sequences: Vec<opngw_core::firewall::SequenceRuleConfig>,
    /// Client-side script monitoring (CSP reports and script inventory).
    #[serde(default)]
    #[schema(value_type = Object)]
    pub script_monitoring: opngw_core::firewall::ScriptMonitoringConfig,
    /// Adaptive L7 `DDoS` protection (edge and gateway, M12).
    #[serde(default)]
    #[schema(value_type = Object)]
    pub ddos: opngw_core::firewall::DdosConfig,
    /// Last change.
    #[serde(with = "time::serde::rfc3339")]
    pub updated_at: OffsetDateTime,
}

/// A security event reported by a node (rule match); no client address, no request content.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct SecurityEvent {
    /// Id (increasing; used for paging).
    pub id: i64,
    /// Tenant.
    pub tenant_id: String,
    /// Time on the node.
    #[serde(with = "time::serde::rfc3339")]
    pub at: OffsetDateTime,
    /// Request id (also in the gateway's access log and in the response header).
    pub request_id: String,
    /// Route (host and prefix).
    pub route: String,
    /// Rule id; managed rules as `managed:<id>`.
    pub rule: String,
    /// `block`, `log`, `skip` or `set_header`.
    pub action: String,
    /// Where a managed rule matched (`arg:q`, `body:comment`, …); empty for custom rules.
    pub location: String,
    /// HTTP method.
    pub method: String,
}

/// One routed request in the traffic log (PLAN §5.10): no path, query, headers or bodies.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct TrafficEntry {
    /// Id (increasing; used for paging).
    pub id: i64,
    /// Time on the node.
    #[serde(with = "time::serde::rfc3339")]
    pub at: OffsetDateTime,
    /// Request id (also in the response header `x-request-id`).
    pub request_id: String,
    /// Route (host and prefix, `@v<version>` for versioned routes).
    pub route: String,
    /// API version name; empty for unversioned routes.
    pub version: String,
    /// HTTP method.
    pub method: String,
    /// Response status.
    pub status: u16,
    /// Time to the response head in microseconds.
    pub duration_us: u64,
    /// `api_key`, `oauth` or empty.
    pub auth: String,
    /// API key id or OAuth client id; empty without a credential.
    pub credential: String,
    /// Pseudonymized client network (`203.0.113.0/24`, `2001:db8:1::/48`).
    pub client: String,
    /// Target address that answered; empty if none did.
    pub upstream: String,
}

/// How long a tenant's operational data is kept, in days (PLAN §8.2, ADR-0038). The audit log is
/// not part of it: it is evidence and its hash chain covers all tenants.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct Retention {
    /// Traffic log: 1–90 days (default 14).
    pub traffic_days: u16,
    /// Security events: 1–365 days (default 90).
    pub security_event_days: u16,
    /// Requests per API version: 30–400 days (default 90).
    pub usage_days: u16,
}

impl Default for Retention {
    fn default() -> Self {
        Self {
            traffic_days: 14,
            security_event_days: 90,
            usage_days: 90,
        }
    }
}

impl Retention {
    /// Checks the limits.
    ///
    /// # Errors
    ///
    /// Returns a message for the first period out of range.
    pub fn validate(&self) -> Result<(), String> {
        for (name, days, range) in [
            ("traffic_days", self.traffic_days, 1..=90),
            ("security_event_days", self.security_event_days, 1..=365),
            ("usage_days", self.usage_days, 30..=400),
        ] {
            if !range.contains(&days) {
                return Err(format!(
                    "{name} must be {}–{} days",
                    range.start(),
                    range.end()
                ));
            }
        }
        Ok(())
    }
}

/// One deletion of expired data of a tenant (recorded in the audit log as evidence).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetentionRun {
    /// Tenant.
    pub tenant: Uuid,
    /// `traffic_log`, `security_events` or `version_usage`.
    pub kind: &'static str,
    /// Records before this time (or day) were deleted.
    pub cutoff: String,
    /// Records deleted.
    pub deleted: u64,
}

impl TrafficEntry {
    /// A record kept on a gateway of a data region (ADR-0042); `id` is that gateway's.
    #[must_use]
    pub fn from_line(line: opngw_core::regional::TrafficLine) -> Self {
        Self {
            id: line.id,
            at: from_ms(line.at_ms),
            request_id: line.request_id,
            route: line.route,
            version: line.version,
            method: line.method,
            status: line.status,
            duration_us: line.duration_us,
            auth: line.auth,
            credential: line.credential,
            client: line.client,
            upstream: line.upstream,
        }
    }
}

impl SecurityEvent {
    /// An event kept on a gateway of a data region (ADR-0042).
    #[must_use]
    pub fn from_line(tenant: Uuid, line: opngw_core::regional::EventLine) -> Self {
        Self {
            id: line.id,
            tenant_id: tenant.to_string(),
            at: from_ms(line.at_ms),
            request_id: line.request_id,
            route: line.route,
            rule: line.rule,
            action: line.action,
            location: line.location,
            method: line.method,
        }
    }
}

/// Unix milliseconds as a time.
#[must_use]
pub fn from_ms(ms: i64) -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp_nanos(i128::from(ms) * 1_000_000)
        .unwrap_or(OffsetDateTime::UNIX_EPOCH)
}

/// Filter for listing the traffic log.
#[derive(Debug, Clone, Default)]
pub struct TrafficFilter {
    /// Only entries with an id below (next page).
    pub before: Option<i64>,
    /// Only entries before this time (paging across gateways, ADR-0042).
    pub before_at: Option<OffsetDateTime>,
    /// Status range `[from, to]`, e.g. 500–599.
    pub status: Option<(u16, u16)>,
    /// Route prefix.
    pub route: Option<String>,
    /// Exact request id.
    pub request_id: Option<String>,
    /// Exact credential id.
    pub credential: Option<String>,
    /// Page size.
    pub limit: i64,
}

/// Quota usage of one key in one period (reported by a node, or the total of all nodes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsageCount {
    /// Quota id (`<route>#q<index>`).
    pub quota: String,
    /// Tenant.
    pub tenant: String,
    /// Credential id or hashed client address.
    pub key: String,
    /// Period label.
    pub period: String,
    /// Requests.
    pub count: u64,
}

/// Requests to one API version by one caller on one UTC day (reported by a node, or the sum of
/// all nodes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VersionUsageCount {
    /// Tenant.
    pub tenant: String,
    /// API id.
    pub api: String,
    /// Version name.
    pub version: String,
    /// `key:<API key id>`, `client:<OAuth client id>` or empty (no credential).
    pub caller: String,
    /// Day, e.g. `2026-11-24`.
    pub day: String,
    /// Requests.
    pub count: u64,
    /// Last request (Unix seconds).
    pub last_at: i64,
}

/// Filter for listing security events.
#[derive(Debug, Clone, Default)]
pub struct EventFilter {
    /// Only ids below this (next page).
    pub before: Option<i64>,
    /// Only events before this time (paging across gateways, ADR-0042).
    pub before_at: Option<OffsetDateTime>,
    /// Only this action.
    pub action: Option<String>,
    /// Only rules starting with this.
    pub rule: Option<String>,
    /// At most this many (1–500).
    pub limit: i64,
}

/// Compiles the key expressions of a `rate_limit` action (other actions have none).
///
/// # Errors
///
/// Returns the first key that does not compile, with its position.
pub fn check_rule_keys(action: &RuleAction) -> Result<(), String> {
    if let RuleAction::RateLimit { keys, .. } = action {
        for key in keys {
            opngw_waf::expr::ValueExpression::compile(key)
                .map_err(|e| format!("key {key:?} {e}"))?;
        }
    }
    Ok(())
}

/// Lists of a tenant in the form rule expressions resolve `$name` with.
#[must_use]
pub fn expression_lists(lists: &[RuleList]) -> opngw_waf::expr::Lists {
    lists
        .iter()
        .map(|l| (l.name.clone(), l.items.clone()))
        .collect()
}

/// An API key of a tenant (the secret is only shown once, on creation).
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct ApiKey {
    /// Public key id (part of `opngw_live_<id>_<secret>`).
    pub id: String,
    /// Tenant.
    pub tenant_id: Uuid,
    /// Label.
    pub name: String,
    /// SHA-256 of the secret part (never returned by the API).
    #[serde(skip)]
    pub sha256: String,
    /// Granted scopes.
    pub scopes: Vec<String>,
    /// Creation time.
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    /// Creating user.
    pub created_by: Uuid,
    /// Expiry.
    #[serde(with = "time::serde::rfc3339::option")]
    pub expires_at: Option<OffsetDateTime>,
}

/// An OAuth 2.0 / OIDC directory of a tenant.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct Directory {
    /// Id (used in route access rules).
    pub id: Uuid,
    /// Tenant.
    pub tenant_id: Uuid,
    /// Name, unique within the tenant.
    pub name: String,
    /// Expected `iss`.
    pub issuer: String,
    /// HTTPS URL of the JWKS.
    pub jwks_uri: String,
    /// Accepted audiences.
    pub audiences: Vec<String>,
    /// Accepted algorithms.
    pub algorithms: Vec<String>,
    /// Token introspection for opaque tokens (the secret is never returned).
    pub introspection: Option<Introspection>,
    /// Last change.
    #[serde(with = "time::serde::rfc3339")]
    pub updated_at: OffsetDateTime,
}

/// Token introspection endpoint of a directory (RFC 7662).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct Introspection {
    /// HTTPS URL of the endpoint.
    pub endpoint: String,
    /// Client id (HTTP Basic).
    pub client_id: String,
    /// Reference of the sealed client secret (changes with the secret).
    pub secret_id: String,
}

impl Directory {
    /// Form distributed to the gateways (name = id).
    #[must_use]
    pub fn to_config(&self) -> DirectoryConfig {
        DirectoryConfig {
            name: self.id.to_string(),
            tenant: Some(self.tenant_id.to_string()),
            issuer: self.issuer.clone(),
            jwks_uri: self.jwks_uri.clone(),
            audiences: self.audiences.clone(),
            algorithms: self.algorithms.clone(),
            introspection: self.introspection.as_ref().map(|i| {
                opngw_core::auth::IntrospectionConfig {
                    endpoint: i.endpoint.clone(),
                    client_id: i.client_id.clone(),
                    secret_id: i.secret_id.clone(),
                }
            }),
            keys: Vec::new(),
            sign_in: None,
            revoked: Vec::new(),
        }
    }
}

impl ApiKey {
    /// Form distributed to the gateways.
    #[must_use]
    pub fn to_config(&self) -> ApiKeyConfig {
        ApiKeyConfig {
            id: self.id.clone(),
            tenant: Some(self.tenant_id.to_string()),
            sha256: self.sha256.clone(),
            scopes: self.scopes.clone(),
            expires_at: self
                .expires_at
                .map(|t| u64::try_from(t.unix_timestamp()).unwrap_or(0)),
        }
    }
}

/// Everything a snapshot is built from (loaded in the publishing transaction).
#[derive(Debug, Clone, Default)]
pub struct SnapshotInput {
    /// Newest deployed revision of every tenant.
    pub tenants: Vec<TenantRouting>,
    /// API keys of all tenants that have not expired.
    pub api_keys: Vec<ApiKeyConfig>,
    /// Directories of all tenants.
    pub directories: Vec<DirectoryConfig>,
    /// Identity keys reported by all nodes.
    pub identity_keys: Vec<IdentityKey>,
    /// Root CA (PEM) for target certificates, once the PKI is set up.
    pub upstream_trust: Vec<String>,
    /// Valid public listener certificates (ACME).
    pub listener_certificates: Vec<opngw_core::snapshot::ListenerCertificate>,
    /// Pending ACME challenges.
    pub acme_challenges: Vec<opngw_core::snapshot::AcmeChallenge>,
    /// Pending TLS-ALPN-01 challenges.
    pub acme_tls_alpn: Vec<opngw_core::snapshot::AcmeTlsAlpnChallenge>,
    /// Trust for node-to-node mTLS (once the PKI is set up).
    pub node_trust: Option<opngw_core::snapshot::NodeTrust>,
    /// Data region per pinned tenant (ADR-0042).
    pub tenant_regions: HashMap<String, String>,
    /// Retention of the regional logs of pinned tenants.
    pub regional_retention: Vec<opngw_core::snapshot::RegionalRetention>,
    /// Consumer mTLS client trust per tenant (M11).
    pub client_trust: Vec<opngw_core::snapshot::ClientTrust>,
    /// User directories with a proven domain (ADR-0048).
    pub realms: Vec<RealmRouting>,
    /// User directories whose domain is not proven yet: gateways never learn them, so routes that
    /// sign in with them are closed (and their domain has no certificate) until it is verified.
    pub unverified_realms: Vec<UnverifiedRealm>,
    /// Authoritative DNS zones with optional sealed `DNSSEC` keys (M14).
    pub dns_zones: Vec<SnapshotDnsZone>,
    /// Pools and routes of live hosted application environments (M18, ADR-0054).
    pub applications: Vec<TenantRouting>,
    /// Bindings of application environments that run (ADR-0083).
    pub bindings: Vec<crate::store::BindingRoute>,
    /// Public buckets (ADR-0127): managed URL on, or active custom domains.
    pub public_buckets: Vec<crate::store::PublicBucketRouting>,
    /// Buckets' CORS rules on the S3 endpoint (ADR-0127 addendum).
    pub bucket_cors: Vec<opngw_core::config::BucketCorsConfig>,
    /// TURN keys for the edges' relay (ADR-0154).
    pub turn: Option<opngw_core::turn::TurnSnapshot>,
}

/// Public `DNSSEC` metadata of an authoritative DNS zone (never contains the private key).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct DnssecInfo {
    /// RFC 4034 key tag.
    pub key_tag: u16,
    /// `DNSSEC` algorithm number (`13` = `ECDSAP256SHA256`).
    pub algorithm: u8,
    /// `DNSKEY` flags (`257` = CSK/SEP).
    pub flags: u16,
    /// Base64 of the 64-byte raw P-256 public key.
    pub public_key: String,
    /// Delegation Signer (`DS`) record ready for registrar upload.
    pub ds_record: String,
}

/// Authoritative DNS record set stored in the control plane (M14).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct DnsRecord {
    /// Record id.
    pub id: Uuid,
    /// Owning zone id.
    pub zone_id: Uuid,
    /// Owner name relative to the zone (`"@"` for apex).
    pub name: String,
    /// Record type (`A`, `AAAA`, `CNAME`, `TXT`, `MX`, `NS`, `SRV`, `CAA`).
    #[schema(value_type = String)]
    pub rtype: opngw_core::dns::DnsRecordType,
    /// Record TTL in seconds.
    pub ttl: u32,
    /// Record values in presentation format.
    pub values: Vec<String>,
    /// Optional target pool id or `"@gateways"` for live health-based resolution.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub health_pool: Option<String>,
    /// Last modification time.
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String)]
    pub updated_at: OffsetDateTime,
}

/// Authoritative DNS zone stored in the control plane (M14).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct DnsZone {
    /// Zone id.
    pub id: Uuid,
    /// Owning tenant id.
    pub tenant_id: Uuid,
    /// Zone apex domain (e.g. `example.com`).
    pub name: String,
    /// Default zone & SOA TTL in seconds.
    pub ttl: u32,
    /// Monotonic SOA serial number.
    pub soa_serial: u32,
    /// Primary nameserver FQDN in SOA.
    pub soa_mname: String,
    /// Responsible mailbox in SOA DNS format.
    pub soa_rname: String,
    /// Optional public `DNSSEC` metadata and `DS` record.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dnssec: Option<DnssecInfo>,
    /// Records in this zone.
    #[serde(default)]
    pub records: Vec<DnsRecord>,
    /// Creation time.
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String)]
    pub created_at: OffsetDateTime,
    /// Last modification time.
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String)]
    pub updated_at: OffsetDateTime,
}

/// DNS zone loaded during snapshot publication, carrying its optional Vault-sealed `DNSSEC` key.
#[derive(Debug, Clone)]
pub struct SnapshotDnsZone {
    /// Zone id (AAD context for unsealing).
    pub id: Uuid,
    /// Public zone config (without private signing key until unsealed).
    pub config: opngw_core::dns::DnsZoneConfig,
    /// Optional Vault-sealed P-256 PKCS#8 signing key.
    pub sealed_dnssec_key: Option<Vec<u8>>,
    /// Public `DNSSEC` metadata if `DNSSEC` is enabled.
    pub dnssec_info: Option<DnssecInfo>,
}

/// A user directory whose domain is not verified yet (only reported, never routed).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnverifiedRealm {
    /// Id (the name its directory would have).
    pub id: Uuid,
    /// Domain of its sign-in pages.
    pub domain: String,
    /// Name of the TXT record that proves the domain.
    pub record_name: String,
}

/// A user directory as gateways need it.
#[derive(Debug, Clone)]
pub struct RealmRouting {
    /// Id (the name of its directory).
    pub id: Uuid,
    /// Tenant.
    pub tenant: Uuid,
    /// Host of the sign-in pages.
    pub domain: String,
    /// Issuer.
    pub issuer: String,
    /// `aud` of access tokens.
    pub audience: String,
    /// Keys that sign or signed until recently.
    pub keys: Vec<opngw_core::auth::TokenKey>,
    /// People whose Zero Trust sessions end (ADR-0112), recent ones only.
    pub revoked: Vec<opngw_core::auth::SessionRevocation>,
}

/// Where gateways reach the sign-in application.
#[derive(Debug, Clone, Default)]
pub struct LoginUpstream {
    /// `host:port` of the sign-in application.
    pub targets: Vec<String>,
    /// TLS with the opngw CA towards it.
    pub tls: bool,
    /// Platform services on their own hosts, such as the consoles (ADR-0056).
    pub platform_routes: Vec<crate::config::PlatformRoute>,
    /// Public buckets, if configured (ADR-0127).
    pub public_buckets: Option<PublicBuckets>,
    /// Host of the public S3 endpoint (`[hosting] storage_endpoint`): its platform route carries
    /// the buckets' CORS rules (ADR-0127 addendum).
    pub s3_host: Option<String>,
}

/// Where gateways send public bucket requests and how managed URLs look (ADR-0127).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicBuckets {
    /// Parent domain of the managed URLs, if any.
    pub domain: Option<String>,
    /// The storage nodes (`host:port`) as gateways reach them.
    pub upstream: Vec<String>,
    /// Requests per minute and client address on a managed URL.
    pub rate_limit_per_minute: u32,
}

/// Pool of the storage nodes behind public buckets.
const PUBLIC_BUCKETS_POOL: &str = "opngw-public-buckets";

/// Routes every host of a public bucket (ADR-0127): its managed URL and its active custom
/// domains. A host that another route serves already keeps that route.
fn add_public_buckets(
    snapshot: &mut RoutingSnapshot,
    input: &SnapshotInput,
    login: &LoginUpstream,
) {
    let Some(config) = &login.public_buckets else {
        return;
    };
    let mut added = false;
    for bucket in &input.public_buckets {
        let managed = config
            .domain
            .as_deref()
            .filter(|_| bucket.public_url)
            .map(|domain| (crate::public_buckets::managed_host(bucket.id, domain), None));
        let custom = bucket.domains.iter().map(|d| (d.host.clone(), Some(d)));
        for (host, domain) in managed.into_iter().chain(custom) {
            if snapshot
                .routes
                .iter()
                .any(|r| r.host.as_deref() == Some(host.as_str()))
            {
                tracing::warn!(host, bucket = %bucket.id, "another route serves this host; the bucket's domain is left out");
                continue;
            }
            snapshot
                .routes
                .push(public_bucket_route(config, bucket, host, domain));
            added = true;
        }
    }
    if added {
        snapshot.pools.push(opngw_core::config::PoolConfig {
            name: PUBLIC_BUCKETS_POOL.into(),
            targets: config.upstream.clone(),
            health_check: None,
            tls: false,
            tls_name: None,
            circuit_breaker: None,
            slow_start_ms: None,
            protocol: opngw_core::config::UpstreamProtocol::Http1,
            wake: false,
            restarting: false,
            isolate_host: None,
        });
    }
}

/// The route of one public bucket host: the managed URL (`domain` = `None`) is rate limited and
/// never cached; a custom domain has its own cache and TLS settings.
fn public_bucket_route(
    config: &PublicBuckets,
    bucket: &crate::store::PublicBucketRouting,
    host: String,
    domain: Option<&crate::store::BucketDomain>,
) -> RouteConfig {
    RouteConfig {
        host: Some(host),
        prefix: "/".into(),
        pool: PUBLIC_BUCKETS_POOL.into(),
        strip_prefix: false,
        access: opngw_core::auth::RouteAccess {
            public: true,
            ..Default::default()
        },
        tenant: Some(bucket.tenant_id.to_string()),
        api: None,
        rate_limits: if domain.is_none() {
            vec![opngw_core::ratelimit::RateLimit {
                key: opngw_core::ratelimit::RateKey::Ip,
                requests: config.rate_limit_per_minute,
                window_seconds: 60,
            }]
        } else {
            Vec::new()
        },
        quotas: Vec::new(),
        max_body_bytes: None,
        schema: None,
        crs: None,
        version: None,
        timeout_ms: Some(300_000),
        retries: None,
        rewrite: None,
        cors: bucket.policy.public_cors(),
        websockets: false,
        region: None,
        waiting_room: None,
        cache: domain
            .filter(|d| d.cache_enabled)
            .map(|d| opngw_core::config::CacheConfig {
                enabled: true,
                default_ttl_seconds: d.cache_default_ttl,
                max_ttl_seconds: d.cache_max_ttl,
                max_body_bytes: 10_485_760,
                stale_while_error_seconds: 0,
                tiered: true,
                vary: Vec::new(),
            }),
        wasm_plugins: Vec::new(),
        bucket: Some(opngw_core::config::PublicBucketConfig {
            name: bucket.name.clone(),
            access_key: crate::storage::public_key_id(bucket.id),
            secret_id: crate::storage::public_secret_id(bucket.id),
            min_tls: domain.map(|d| d.min_tls.clone()),
            prefixes: bucket.policy.public_prefixes.clone(),
        }),
        bucket_cors: Vec::new(),
    }
}

impl RealmRouting {
    fn directory(&self) -> DirectoryConfig {
        DirectoryConfig {
            name: self.id.to_string(),
            tenant: Some(self.tenant.to_string()),
            issuer: self.issuer.clone(),
            jwks_uri: format!("{}/oauth2/jwks", self.issuer),
            audiences: vec![self.audience.clone()],
            algorithms: vec!["ES256".into()],
            introspection: None,
            keys: self.keys.clone(),
            sign_in: Some(opngw_core::auth::DirectorySignIn {
                client_id: crate::realm::zero_trust::client_id(self.id).to_string(),
                authorization_endpoint: format!("{}/oauth2/authorize", self.issuer),
                token_endpoint: format!("{}/oauth2/token", self.issuer),
            }),
            revoked: self.revoked.clone(),
        }
    }

    /// The route of the sign-in pages.
    fn route(&self) -> RouteConfig {
        RouteConfig {
            host: Some(self.domain.clone()),
            prefix: "/".into(),
            pool: LOGIN_POOL.into(),
            strip_prefix: false,
            access: opngw_core::auth::RouteAccess {
                public: true,
                ..Default::default()
            },
            tenant: Some(self.tenant.to_string()),
            api: None,
            rate_limits: vec![opngw_core::ratelimit::RateLimit {
                key: opngw_core::ratelimit::RateKey::Ip,
                requests: 300,
                window_seconds: 60,
            }],
            quotas: Vec::new(),
            max_body_bytes: Some(256 * 1024),
            schema: None,
            crs: None,
            version: None,
            timeout_ms: None,
            retries: None,
            rewrite: None,
            cors: None,
            websockets: false,
            region: None,
            waiting_room: None,
            cache: None,
            wasm_plugins: Vec::new(),
            bucket: None,
            bucket_cors: Vec::new(),
        }
    }
}

/// Pool of the sign-in application in every snapshot that has sign-in domains.
const LOGIN_POOL: &str = "opngw-login";

/// Routes every platform host (a console) to its service. Tenants cannot route these hosts.
fn add_platform_routes(
    snapshot: &mut RoutingSnapshot,
    input: &SnapshotInput,
    login: &LoginUpstream,
) -> Result<(), String> {
    // Hosts routed before the platform's own: a platform host may carry several platform routes
    // (one per prefix), but no other route.
    let taken: std::collections::BTreeSet<String> = snapshot
        .routes
        .iter()
        .filter_map(|r| r.host.clone())
        .collect();
    for route in &login.platform_routes {
        if taken.contains(&route.host) {
            return Err(format!(
                "{} is a host of the platform and cannot have routes",
                route.host
            ));
        }
        let mut pool = format!("opngw-platform-{}", route.host.replace('.', "-"));
        if route.prefix != "/" {
            pool.push_str(&route.prefix.replace('/', "-"));
        }
        snapshot.pools.push(opngw_core::config::PoolConfig {
            name: pool.clone(),
            targets: route.upstream.clone(),
            health_check: None,
            tls: route.upstream_tls,
            tls_name: None,
            circuit_breaker: None,
            slow_start_ms: None,
            protocol: opngw_core::config::UpstreamProtocol::Http1,
            wake: false,
            restarting: false,
            isolate_host: None,
        });
        let mut config = serde_json::json!({
            "host": route.host,
            "prefix": route.prefix,
            "pool": pool,
            // The services authenticate themselves (passkeys and sessions, S3 signatures).
            "access": { "public": true },
            "websockets": true,
            "max_body_bytes": route.max_body_bytes,
            "timeout_ms": route.timeout_ms,
        });
        if login.s3_host.as_deref() == Some(route.host.as_str()) && !input.bucket_cors.is_empty() {
            config["bucket_cors"] =
                serde_json::to_value(&input.bucket_cors).map_err(|e| e.to_string())?;
        }
        if route.cache {
            // Segments are a few MiB and immutable; manifests say how long they stay.
            config["cache"] = serde_json::json!({
                "enabled": true,
                "default_ttl_seconds": 60,
                "max_ttl_seconds": 604_800,
                "max_body_bytes": 10_485_760,
            });
        }
        snapshot
            .routes
            .push(serde_json::from_value(config).map_err(|e| e.to_string())?);
    }
    Ok(())
}

/// The editable configuration of a tenant. Stored with every deployment, so that the draft can be
/// reset to what is deployed ("discard").
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Draft {
    /// APIs.
    pub apis: Vec<Api>,
    /// Pools.
    pub pools: Vec<Pool>,
    /// Routes.
    pub routes: Vec<Route>,
    /// Firewall rules (stored drafts from before rules existed have none).
    #[serde(default)]
    pub rules: Vec<Rule>,
    /// Named lists.
    #[serde(default)]
    pub lists: Vec<RuleList>,
    /// Managed ruleset settings.
    #[serde(default)]
    pub waf: Option<WafSettings>,
    /// Public DNS declarations; provider writes occur only through a separate apply step.
    #[serde(default)]
    pub dns: Vec<DnsDeclaration>,
}

/// One desired public record linked to a configured tenant DNS provider.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct DnsDeclaration {
    pub dns_provider_id: Uuid,
    pub name: String,
    pub kind: String,
    pub content: String,
}

#[cfg(test)]
mod dns_declaration_tests {
    use super::*;

    #[test]
    fn old_deployment_drafts_default_to_no_dns_and_new_drafts_track_changes() {
        let old: Draft = serde_json::from_str(
            r#"{"apis":[],"pools":[],"routes":[],"rules":[],"lists":[],"waf":null}"#,
        )
        .unwrap();
        assert_eq!(old.dns, []);
        let mut new = old.clone();
        new.dns.push(DnsDeclaration {
            dns_provider_id: Uuid::now_v7(),
            name: "api.example.com".into(),
            kind: "A".into(),
            content: "192.0.2.10".into(),
        });
        assert_eq!(DraftChanges::between(&new, &old).dns.added, 1);
        let round_trip: Draft =
            serde_json::from_value(serde_json::to_value(&new).unwrap()).unwrap();
        assert_eq!(round_trip.dns, new.dns);
    }
}

/// An object as JSON without its timestamps (`created_at`, `updated_at`).
fn untimed<T: Serialize>(item: &T) -> Option<serde_json::Value> {
    let mut value = serde_json::to_value(item).ok()?;
    let object = value.as_object_mut()?;
    object.remove("created_at");
    object.remove("updated_at");
    Some(value)
}

/// Whether two objects are equal apart from their timestamps.
#[must_use]
pub fn same_content<T: Serialize>(a: &T, b: &T) -> bool {
    untimed(a).is_some_and(|a| untimed(b).is_some_and(|b| a == b))
}

/// Differences of one kind of object between draft and deployment.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, ToSchema)]
pub struct Changes {
    /// Only in the draft.
    pub added: usize,
    /// In both, but different.
    pub changed: usize,
    /// Only in the deployment.
    pub removed: usize,
}

impl Changes {
    /// Compares two lists by `id`, ignoring timestamps.
    fn of<T: Serialize>(draft: &[T], deployed: &[T]) -> Self {
        let index = |items: &[T]| -> std::collections::HashMap<String, serde_json::Value> {
            items
                .iter()
                .filter_map(|item| {
                    let value = untimed(item)?;
                    Some((value.get("id")?.as_str()?.to_owned(), value))
                })
                .collect()
        };
        let (now, then) = (index(draft), index(deployed));
        Self {
            added: now.keys().filter(|id| !then.contains_key(*id)).count(),
            changed: now
                .iter()
                .filter(|(id, v)| then.get(*id).is_some_and(|t| t != *v))
                .count(),
            removed: then.keys().filter(|id| !now.contains_key(*id)).count(),
        }
    }

    /// Whether anything differs.
    #[must_use]
    pub const fn any(&self) -> bool {
        self.added + self.changed + self.removed > 0
    }
}

/// Differences between two drafts, per kind of object.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, ToSchema)]
pub struct DraftChanges {
    /// APIs.
    pub apis: Changes,
    /// Pools.
    pub pools: Changes,
    /// Routes.
    pub routes: Changes,
    /// Firewall rules.
    pub rules: Changes,
    /// Named lists.
    pub lists: Changes,
    /// Managed ruleset settings (`changed` is 1 when they differ).
    pub waf: Changes,
    /// Public DNS declarations.
    pub dns: Changes,
}

impl DraftChanges {
    /// What differs in `draft` compared with `base`.
    #[must_use]
    pub fn between(draft: &Draft, base: &Draft) -> Self {
        Self {
            apis: Changes::of(&draft.apis, &base.apis),
            pools: Changes::of(&draft.pools, &base.pools),
            routes: Changes::of(&draft.routes, &base.routes),
            rules: Changes::of(&draft.rules, &base.rules),
            lists: Changes::of(&draft.lists, &base.lists),
            waf: waf_changes(draft.waf.as_ref(), base.waf.as_ref()),
            dns: dns_changes(&draft.dns, &base.dns),
        }
    }

    /// Whether anything differs.
    #[must_use]
    pub const fn any(&self) -> bool {
        self.apis.any()
            || self.pools.any()
            || self.routes.any()
            || self.rules.any()
            || self.lists.any()
            || self.waf.any()
            || self.dns.any()
    }
}

/// Undeployed changes of a tenant.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct PendingChanges {
    /// Newest deployed revision; `None` before the first deployment.
    pub deployed_revision: Option<i64>,
    /// Differences per kind of object.
    #[serde(flatten)]
    pub changes: DraftChanges,
    /// Whether the draft can be reset to the deployed revision (revisions deployed before this
    /// feature have no stored draft).
    pub discardable: bool,
}

impl PendingChanges {
    /// Compares the current draft with the draft of the newest deployment.
    #[must_use]
    pub fn compare(draft: &Draft, deployed: Option<(i64, Option<&Draft>)>) -> Self {
        let empty = Draft::default();
        let (revision, base) = match deployed {
            Some((revision, base)) => (Some(revision), base),
            None => (None, Some(&empty)),
        };
        Self {
            deployed_revision: revision,
            changes: DraftChanges::between(draft, base.unwrap_or(&empty)),
            discardable: revision.is_some() && base.is_some(),
        }
    }

    /// Whether the draft differs from the deployment.
    #[must_use]
    pub const fn pending(&self) -> bool {
        self.changes.any()
    }
}

/// Whether the managed ruleset settings differ (the time of the change does not count).
fn waf_changes(draft: Option<&WafSettings>, deployed: Option<&WafSettings>) -> Changes {
    let key = |w: Option<&WafSettings>| {
        w.map(|w| {
            (
                w.mode,
                w.disabled.clone(),
                w.exceptions.clone(),
                w.spam.clone(),
                w.response.clone(),
                w.leaked_credentials.clone(),
                w.sequences.clone(),
                w.script_monitoring.clone(),
                w.ddos.clone(),
            )
        })
    };
    Changes {
        changed: usize::from(key(draft) != key(deployed)),
        ..Changes::default()
    }
}

fn dns_changes(draft: &[DnsDeclaration], deployed: &[DnsDeclaration]) -> Changes {
    let index = |records: &[DnsDeclaration]| {
        records
            .iter()
            .map(|record| {
                (
                    (
                        record.dns_provider_id,
                        record.name.clone(),
                        record.kind.clone(),
                    ),
                    record.content.clone(),
                )
            })
            .collect::<std::collections::HashMap<_, _>>()
    };
    let (now, then) = (index(draft), index(deployed));
    Changes {
        added: now.keys().filter(|key| !then.contains_key(*key)).count(),
        changed: now
            .iter()
            .filter(|(key, value)| then.get(*key).is_some_and(|old| old != *value))
            .count(),
        removed: then.keys().filter(|key| !now.contains_key(*key)).count(),
    }
}

/// Pools and routes of one tenant as deployed (pool names are pool ids).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TenantRouting {
    /// Pools.
    pub pools: Vec<PoolConfig>,
    /// Routes.
    pub routes: Vec<RouteConfig>,
    /// Enabled firewall rules in order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rules: Vec<RuleConfig>,
    /// Named lists.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub lists: Vec<ListConfig>,
    /// Managed ruleset settings.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub waf: Option<WafConfig>,
    /// OpenAPI request validation of the tenant's APIs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub schemas: Vec<opngw_core::firewall::SchemaConfig>,
    /// Hosts with `/cdn-cgi/image/` URL transformations (applications with an `images`
    /// resource, ADR-0131 §3).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub images: Vec<opngw_core::snapshot::ImageHost>,
}

impl TenantRouting {
    /// Builds the deployable configuration from the draft; fails on invalid entries.
    ///
    /// # Errors
    ///
    /// Returns a message describing the first invalid pool or route.
    pub fn from_draft(draft: &Draft, directories: &[Directory]) -> Result<Self, String> {
        let (pools, routes) = (&draft.pools, &draft.routes);
        let used: HashSet<Uuid> = routes.iter().map(|r| r.pool_id).collect();
        let mut routing = Self {
            // Unused pools are not deployed (no health checks against them).
            pools: pools
                .iter()
                .filter(|p| used.contains(&p.id))
                .map(|p| PoolConfig {
                    name: p.id.to_string(),
                    targets: p.targets.clone(),
                    health_check: p.health_check.clone(),
                    tls: p.tls,
                    tls_name: None,
                    circuit_breaker: p.circuit_breaker,
                    slow_start_ms: p.slow_start_ms,
                    protocol: p.protocol,
                    wake: false,
                    restarting: false,
                    isolate_host: None,
                })
                .collect(),
            routes: routes
                .iter()
                .filter_map(|r| Some((r, route_version(draft, r).ok()?)))
                .map(|(r, version)| RouteConfig {
                    host: r.host.clone(),
                    prefix: r.prefix.clone(),
                    pool: r.pool_id.to_string(),
                    strip_prefix: r.strip_prefix,
                    access: r.access.clone(),
                    tenant: Some(r.tenant_id.to_string()),
                    api: Some(r.api_id.to_string()),
                    rate_limits: r.rate_limits.clone(),
                    quotas: r.quotas.clone(),
                    max_body_bytes: r.max_body_bytes,
                    schema: route_schema(draft, r),
                    crs: r.crs.clone(),
                    version,
                    timeout_ms: r.timeout_ms,
                    retries: r.retries.clone(),
                    rewrite: r.rewrite.clone(),
                    cors: r.cors.clone(),
                    websockets: r.websockets,
                    region: None,
                    waiting_room: r.waiting_room.clone(),
                    cache: r.cache.clone(),
                    wasm_plugins: r.wasm_plugins.clone(),
                    bucket: None,
                    bucket_cors: Vec::new(),
                })
                .collect(),
            rules: firewall_rules(&draft.rules),
            lists: draft
                .lists
                .iter()
                .map(|l| ListConfig {
                    name: l.name.clone(),
                    tenant: Some(l.tenant_id.to_string()),
                    items: l.items.clone(),
                })
                .collect(),
            waf: draft.waf.as_ref().map(|w| WafConfig {
                tenant: Some(w.tenant_id.to_string()),
                mode: w.mode,
                disabled: w.disabled.clone(),
                exceptions: w.exceptions.clone(),
                spam: w.spam.clone(),
                response: w.response.clone(),
                leaked_credentials: w.leaked_credentials.clone(),
                sequences: w.sequences.clone(),
                script_monitoring: w.script_monitoring.clone(),
                ddos: w.ddos.clone(),
            }),
            schemas: draft.apis.iter().flat_map(api_schemas).collect(),
            images: Vec::new(),
        };
        validate_routing(&routing.pools, &mut routing.routes).map_err(|e| e.to_string())?;
        let dirs: Vec<DirectoryConfig> = directories.iter().map(Directory::to_config).collect();
        validate_access(&routing.routes, &[], &dirs).map_err(|e| e.to_string())?;
        opngw_core::firewall::validate(&routing.rules, &routing.lists)
            .map_err(|e| e.to_string())?;
        if let Some(waf) = &routing.waf {
            opngw_core::firewall::validate_waf(waf).map_err(|e| e.to_string())?;
        }
        let lists = expression_lists(&draft.lists);
        for rule in &draft.rules {
            opngw_waf::expr::Expression::compile(&rule.expression, &lists)
                .map_err(|e| format!("firewall rule {:?}: {e}", rule.description))?;
            check_rule_keys(&rule.action)
                .map_err(|e| format!("firewall rule {:?}: {e}", rule.description))?;
        }
        Ok(routing)
    }
}

/// A route that is not deployed: its version is a draft or no longer exists.
struct Undeployed;

/// The deployed version of a route (`None` = unversioned).
fn route_version(draft: &Draft, route: &Route) -> Result<Option<RouteVersion>, Undeployed> {
    let Some(name) = &route.version else {
        return Ok(None);
    };
    let version = draft
        .apis
        .iter()
        .find(|a| a.id == route.api_id)
        .and_then(|a| a.versions.iter().find(|v| &v.name == name))
        .ok_or(Undeployed)?;
    if version.status == VersionStatus::Draft {
        return Err(Undeployed);
    }
    Ok(Some(version.to_config(route.api_id)))
}

/// Id of the OpenAPI document a route is validated against: its version's document if it has one,
/// else its API's; `None` without a document or in mode `off`.
fn route_schema(draft: &Draft, route: &Route) -> Option<String> {
    let api = draft.apis.iter().find(|a| a.id == route.api_id)?;
    let version = route
        .version
        .as_ref()
        .and_then(|name| api.versions.iter().find(|v| &v.name == name))
        .filter(|v| v.schema.is_some());
    match version {
        Some(v) => v
            .schema
            .as_ref()
            .filter(|s| s.mode != WafMode::Off)
            .map(|_| format!("{}@{}", api.id, v.name)),
        None => api
            .schema
            .as_ref()
            .filter(|s| s.mode != WafMode::Off)
            .map(|_| api.id.to_string()),
    }
}

/// Deployed OpenAPI documents of an API: its own and those of its versions that are not drafts.
fn api_schemas(api: &Api) -> Vec<opngw_core::firewall::SchemaConfig> {
    let config = |id: String, s: &ApiSchema| opngw_core::firewall::SchemaConfig {
        id,
        tenant: Some(api.tenant_id.to_string()),
        mode: s.mode,
        document: s.document.clone(),
    };
    let versions = api
        .versions
        .iter()
        .filter(|v| v.status != VersionStatus::Draft)
        .filter_map(|v| Some((v, v.schema.as_ref()?)))
        .map(|(v, s)| (format!("{}@{}", api.id, v.name), s));
    api.schema
        .as_ref()
        .map(|s| (api.id.to_string(), s))
        .into_iter()
        .chain(versions)
        .filter(|(_, s)| s.mode != WafMode::Off)
        .map(|(id, s)| config(id, s))
        .collect()
}

/// Enabled rules in deployment order.
fn firewall_rules(rules: &[Rule]) -> Vec<RuleConfig> {
    let mut enabled: Vec<&Rule> = rules.iter().filter(|r| r.enabled).collect();
    enabled.sort_by_key(|r| (r.position, r.id));
    enabled
        .into_iter()
        .map(|r| RuleConfig {
            id: r.id.to_string(),
            tenant: Some(r.tenant_id.to_string()),
            description: r.description.clone(),
            expression: r.expression.clone(),
            action: r.action.clone(),
        })
        .collect()
}

/// User directories: their tokens are known to every gateway, and their domains lead to the sign-in
/// pages alone.
fn add_realms(
    snapshot: &mut RoutingSnapshot,
    input: &SnapshotInput,
    login: &LoginUpstream,
) -> Result<(), String> {
    snapshot
        .directories
        .extend(input.realms.iter().map(RealmRouting::directory));
    let public: Vec<&RealmRouting> = input
        .realms
        .iter()
        .filter(|r| !crate::realm::is_localhost(&r.domain))
        .collect();
    for realm in &public {
        if snapshot
            .routes
            .iter()
            .any(|r| r.host.as_deref() == Some(realm.domain.as_str()))
        {
            return Err(format!(
                "{} is the domain of sign-in pages and cannot have routes",
                realm.domain
            ));
        }
    }
    if login.targets.is_empty() || public.is_empty() {
        return Ok(());
    }
    snapshot.pools.push(opngw_core::config::PoolConfig {
        name: LOGIN_POOL.into(),
        targets: login.targets.clone(),
        health_check: serde_json::from_value(serde_json::json!({ "path": "/healthz" })).ok(),
        tls: login.tls,
        tls_name: None,
        circuit_breaker: None,
        slow_start_ms: None,
        protocol: opngw_core::config::UpstreamProtocol::Http1,
        wake: false,
        restarting: false,
        isolate_host: None,
    });
    snapshot
        .routes
        .extend(public.iter().map(|realm| realm.route()));
    Ok(())
}

/// The API key scope of an application route whose access configuration is invalid: keys do not
/// carry it unless a tenant creates one with it on purpose, so the route answers 401/403.
const CLOSED_SCOPE: &str = "opngw-route-closed";

/// Adds the routing of hosted applications. A host and prefix the tenant configuration (or an
/// earlier application) already routes stays theirs, and so do the domains of sign-in pages. Each
/// route is checked on its own: a route that conflicts is left out, a route that names an unknown
/// directory (a user directory whose domain is not verified yet) is served closed
/// ([`CLOSED_SCOPE`]); both are logged and the application's other routes are served. An application with no route left adds nothing. Nothing here fails the
/// whole snapshot (and with it every tenant and certificate).
fn add_applications(snapshot: &mut RoutingSnapshot, input: &SnapshotInput) {
    let directories: Vec<DirectoryConfig> = snapshot
        .directories
        .iter()
        .cloned()
        .chain(input.realms.iter().map(RealmRouting::directory))
        .collect();
    for app in &input.applications {
        let mut kept = Vec::with_capacity(app.routes.len());
        for route in &app.routes {
            let host = route.host.as_deref().unwrap_or_default();
            let mut route = route.clone();
            if let Err(err) = validate_access(std::slice::from_ref(&route), &[], &directories) {
                // Usually a user directory whose domain is not verified yet. The route stays,
                // closed: leaving it out would hand its paths to a shorter, maybe public, prefix
                // of the same host. Only an API key with the closed scope passes.
                if let Some(realm) =
                    unverified_directory(std::slice::from_ref(&route), &input.unverified_realms)
                {
                    tracing::warn!(
                        host,
                        prefix = route.prefix,
                        directory = %realm.id,
                        domain = realm.domain,
                        record = realm.record_name,
                        "application route closed: the domain of its user directory is not \
                         verified (publish the TXT record and verify it; until then the domain \
                         has no certificate)"
                    );
                } else {
                    tracing::warn!(
                        host,
                        prefix = route.prefix,
                        error = %err,
                        "application route closed until its access configuration is valid"
                    );
                }
                route.access = RouteAccess {
                    api_key: Some(opngw_core::auth::ScopeRule {
                        scopes: vec![CLOSED_SCOPE.into()],
                    }),
                    ..RouteAccess::default()
                };
                if validate_access(std::slice::from_ref(&route), &[], &directories).is_err() {
                    continue;
                }
            }
            let route = &route;
            if input
                .realms
                .iter()
                .any(|realm| route.host.as_deref() == Some(realm.domain.as_str()))
            {
                tracing::warn!(
                    host,
                    prefix = route.prefix,
                    "application route on the domain of sign-in pages; left out"
                );
                continue;
            }
            if snapshot
                .routes
                .iter()
                .chain(kept.iter())
                .any(|t| t.host == route.host && t.prefix == route.prefix)
            {
                tracing::warn!(
                    host,
                    prefix = route.prefix,
                    "application route already routed elsewhere; left out"
                );
                continue;
            }
            kept.push(route.clone());
        }
        if kept.is_empty() {
            continue;
        }
        snapshot.pools.extend(app.pools.iter().cloned());
        // OpenAPI validation of `api` components (ADR-0082).
        snapshot.schemas.extend(app.schemas.iter().cloned());
        // URL transformations of the application's hosts (ADR-0131 §3), one entry per host.
        for image in &app.images {
            if !snapshot.image_hosts.iter().any(|h| h.host == image.host) {
                snapshot.image_hosts.push(image.clone());
            }
        }
        snapshot.routes.extend(kept.into_iter().map(|mut r| {
            r.region = r
                .tenant
                .as_ref()
                .and_then(|t| input.tenant_regions.get(t).cloned());
            r
        }));
    }
}

/// The first unverified user directory a route signs in with, if any.
fn unverified_directory<'a>(
    routes: &[RouteConfig],
    unverified: &'a [UnverifiedRealm],
) -> Option<&'a UnverifiedRealm> {
    routes
        .iter()
        .filter_map(|r| r.access.oauth.as_ref())
        .find_map(|oauth| {
            unverified
                .iter()
                .find(|realm| realm.id.to_string() == oauth.directory)
        })
}

/// Merges the deployed configurations of all tenants into one snapshot. Fails if two tenants use
/// the same host + prefix.
///
/// # Errors
///
/// Returns a message describing the conflict.
pub fn merge(
    version: u64,
    input: &SnapshotInput,
    login: &LoginUpstream,
) -> Result<RoutingSnapshot, String> {
    let mut snapshot = RoutingSnapshot {
        version,
        pools: input.tenants.iter().flat_map(|t| t.pools.clone()).collect(),
        routes: input
            .tenants
            .iter()
            .flat_map(|t| t.routes.clone())
            .map(|mut r| {
                r.region = r
                    .tenant
                    .as_ref()
                    .and_then(|t| input.tenant_regions.get(t).cloned());
                r
            })
            .collect(),
        api_keys: input.api_keys.clone(),
        directories: input.directories.clone(),
        identity_keys: input.identity_keys.clone(),
        upstream_trust: input.upstream_trust.clone(),
        listener_certificates: input.listener_certificates.clone(),
        acme_challenges: input.acme_challenges.clone(),
        acme_tls_alpn: input.acme_tls_alpn.clone(),
        rules: input.tenants.iter().flat_map(|t| t.rules.clone()).collect(),
        lists: input.tenants.iter().flat_map(|t| t.lists.clone()).collect(),
        waf: input.tenants.iter().filter_map(|t| t.waf.clone()).collect(),
        schemas: input
            .tenants
            .iter()
            .flat_map(|t| t.schemas.clone())
            .collect(),
        node_trust: input.node_trust.clone(),
        regional_retention: input.regional_retention.clone(),
        client_trust: input.client_trust.clone(),
        dns_zones: input.dns_zones.iter().map(|z| z.config.clone()).collect(),
        bindings: input
            .bindings
            .iter()
            .map(|b| opngw_core::snapshot::BindingRoute {
                environment: format!("{}/{}", b.application, b.environment),
                name: b.name.clone(),
                kind: b.kind.clone(),
                targets: b.targets.clone(),
                tls_name: b.tls_name.clone(),
                regional: b
                    .regional
                    .iter()
                    .map(|(region, targets)| opngw_core::snapshot::RegionalTargets {
                        region: region.clone(),
                        targets: targets.clone(),
                    })
                    .collect(),
            })
            .collect(),
        image_hosts: Vec::new(),
        turn: input.turn.clone(),
    };
    add_platform_routes(&mut snapshot, input, login)?;
    add_applications(&mut snapshot, input);
    add_realms(&mut snapshot, input, login)?;
    add_public_buckets(&mut snapshot, input, login);
    validate_routing(&snapshot.pools, &mut snapshot.routes)
        .map_err(|e| format!("conflicts with the deployed configuration of another tenant: {e}"))?;
    // Versions share host and prefix only within a tenant.
    let mut owners: std::collections::HashMap<(Option<&str>, &str), Option<&str>> =
        std::collections::HashMap::new();
    for route in &snapshot.routes {
        let owner = owners
            .entry((route.host.as_deref(), route.prefix.as_str()))
            .or_insert(route.tenant.as_deref());
        if *owner != route.tenant.as_deref() {
            return Err(format!(
                "conflicts with the deployed configuration of another tenant: route {:?} (host {:?}) is defined twice",
                route.prefix, route.host
            ));
        }
    }
    validate_access(&snapshot.routes, &snapshot.api_keys, &snapshot.directories)
        .map_err(|e| e.to_string())?;
    opngw_core::dns::validate_dns_zones(&mut snapshot.dns_zones).map_err(|e| e.to_string())?;
    Ok(snapshot)
}

/// A signed configuration version.
#[derive(Debug, Clone)]
pub struct SignedSnapshot {
    /// Version.
    pub version: u64,
    /// JSON bytes of the [`RoutingSnapshot`].
    pub bytes: Vec<u8>,
    /// SHA-256 of `bytes`.
    pub sha256: Vec<u8>,
    /// Ed25519 signature of `bytes`.
    pub signature: Vec<u8>,
}

/// A deployed revision of a tenant.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct Deployment {
    /// Revision within the tenant (1, 2, …).
    pub revision: i64,
    /// Global configuration version that first contained it.
    pub config_version: i64,
    /// Time of the deployment.
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    /// Deploying user.
    pub created_by: Uuid,
    /// Number of routes.
    pub routes: usize,
}

/// A registered node and its last report (rollout status).
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct Node {
    /// Id.
    pub id: Uuid,
    /// Unique name.
    pub name: String,
    /// Role.
    #[schema(value_type = String)]
    pub role: NodeRole,
    /// Registration time.
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    /// Last contact: a call or, while a sync or watch stream is open, at least every minute.
    #[serde(with = "time::serde::rfc3339::option")]
    pub last_seen_at: Option<OffsetDateTime>,
    /// Reported software version.
    pub software_version: Option<String>,
    /// Last reported version: of the configuration snapshot (gateways and edges), of the
    /// assignment (runners), or of the state delivered on the watch stream (database and storage
    /// nodes, which have no report call).
    pub reported_version: Option<i64>,
    /// Whether that version was activated (`false` = rejected, see `report_error`).
    pub report_ok: Option<bool>,
    /// Reason of the last rejection.
    pub report_error: Option<String>,
    /// Region (PLAN §6.1); `None` = not assigned.
    pub region: Option<String>,
    /// `false` while the node waits for approval (joined with an approval-requiring setup key).
    pub approved: bool,
    /// An administrator asked for new credentials; cleared when the node picks them up.
    pub rotate_requested: bool,
    /// When the current node token was issued.
    #[serde(with = "time::serde::rfc3339")]
    pub token_issued_at: OffsetDateTime,
}

/// A setup key for joining nodes (PLAN §6.5). The secret is shown once and stored as a hash.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct SetupKey {
    /// Id.
    pub id: Uuid,
    /// Label.
    pub name: String,
    /// Role of the nodes that join with it.
    #[schema(value_type = String)]
    pub role: NodeRole,
    /// Region of the nodes that join with it.
    pub region: Option<String>,
    /// End of validity.
    #[serde(with = "time::serde::rfc3339")]
    pub expires_at: OffsetDateTime,
    /// Joins allowed.
    pub max_uses: i64,
    /// Joins so far.
    pub uses: i64,
    /// Nodes that join with it wait for approval.
    pub requires_approval: bool,
    /// Revocation time.
    #[serde(with = "time::serde::rfc3339::option")]
    pub revoked_at: Option<OffsetDateTime>,
    /// Creation time.
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
}

/// Whether nodes can join with a setup key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum SetupKeyState {
    /// Usable.
    Active,
    /// Past its lifetime.
    Expired,
    /// All uses taken.
    UsedUp,
    /// Revoked by an administrator.
    Revoked,
}

impl SetupKey {
    /// The state of the key at `now`.
    #[must_use]
    pub fn state(&self, now: OffsetDateTime) -> SetupKeyState {
        if self.revoked_at.is_some() {
            SetupKeyState::Revoked
        } else if now >= self.expires_at {
            SetupKeyState::Expired
        } else if self.uses >= self.max_uses {
            SetupKeyState::UsedUp
        } else {
            SetupKeyState::Active
        }
    }

    /// Whether a node can still join with this key at `now`.
    #[must_use]
    pub fn usable(&self, now: OffsetDateTime) -> bool {
        self.state(now) == SetupKeyState::Active
    }
}

#[cfg(test)]
mod application_routing_tests {
    use super::*;

    fn routing(pool: &str, host: &str) -> TenantRouting {
        serde_json::from_value(serde_json::json!({
            "pools": [{ "name": pool, "targets": ["127.0.0.1:30000"], "health_check": null }],
            "routes": [{ "host": host, "prefix": "/", "pool": pool, "tenant": "t",
                         "access": { "public": true } }],
        }))
        .unwrap()
    }

    #[test]
    fn routes_name_the_unverified_directory_they_sign_in_with() {
        let id = Uuid::now_v7();
        let mut app = routing("app-a", "api.example.com");
        app.routes[0].access = serde_json::from_value(serde_json::json!({
            "oauth": { "directory": id.to_string() }
        }))
        .unwrap();
        let unverified = vec![UnverifiedRealm {
            id,
            domain: "id.example.com".into(),
            record_name: crate::domains::record_name("id.example.com"),
        }];
        assert_eq!(
            unverified_directory(&app.routes, &unverified).map(|r| r.domain.as_str()),
            Some("id.example.com")
        );
        assert!(unverified_directory(&app.routes, &[]).is_none());
        let public = routing("app-b", "free.example.com");
        assert!(unverified_directory(&public.routes, &unverified).is_none());
        let input = SnapshotInput {
            applications: vec![app, public],
            unverified_realms: unverified,
            ..SnapshotInput::default()
        };
        let snapshot = merge(1, &input, &LoginUpstream::default()).unwrap();
        assert_eq!(snapshot.routes.len(), 2, "the route stays, closed");
    }

    #[test]
    fn application_routes_never_take_over_routed_hosts() {
        let input = SnapshotInput {
            tenants: vec![routing("tenant-pool", "taken.example.com")],
            applications: vec![
                routing("app-a", "taken.example.com"),
                routing("app-b", "free.example.com"),
            ],
            ..SnapshotInput::default()
        };
        let snapshot = merge(1, &input, &LoginUpstream::default()).unwrap();
        let pools: Vec<&str> = snapshot.pools.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(pools, ["tenant-pool", "app-b"]);
        let taken = snapshot
            .routes
            .iter()
            .find(|r| r.host.as_deref() == Some("taken.example.com"))
            .unwrap();
        assert_eq!(taken.pool, "tenant-pool");
    }

    #[test]
    fn an_application_with_an_unknown_directory_leaves_the_others_alone() {
        let mut broken = routing("app-a", "a.example.com");
        broken.routes[0].access = serde_json::from_value(serde_json::json!({
            "oauth": { "directory": "Manduo", "scopes": ["manduo:api"] }
        }))
        .unwrap();
        let input = SnapshotInput {
            tenants: vec![routing("tenant-pool", "tenant.example.com")],
            applications: vec![broken, routing("app-b", "b.example.com")],
            ..SnapshotInput::default()
        };
        let snapshot = merge(1, &input, &LoginUpstream::default()).unwrap();
        let pools: Vec<&str> = snapshot.pools.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(pools, ["tenant-pool", "app-a", "app-b"]);
        let a = snapshot
            .routes
            .iter()
            .find(|r| r.host.as_deref() == Some("a.example.com"))
            .unwrap();
        assert!(a.access.oauth.is_none(), "served closed");
    }

    #[test]
    fn only_the_routes_of_an_unverified_directory_are_left_out() {
        // Manduo on TST: `/v1` of the API needs the user directory whose domain is not verified
        // yet; the web host and the API's other routes must still be served.
        let mut app = routing("app-a", "web.example.com");
        let mut api = app.routes[0].clone();
        api.host = Some("api.example.com".into());
        api.prefix = "/v1".into();
        api.access = serde_json::from_value(serde_json::json!({
            "oauth": { "directory": "unverified", "scopes": ["api"] }
        }))
        .unwrap();
        let mut health = app.routes[0].clone();
        health.host = Some("api.example.com".into());
        health.prefix = "/healthz".into();
        app.routes.extend([api, health]);
        let input = SnapshotInput {
            applications: vec![app],
            ..SnapshotInput::default()
        };
        let snapshot = merge(1, &input, &LoginUpstream::default()).unwrap();
        let routes: Vec<(Option<&str>, &str)> = snapshot
            .routes
            .iter()
            .map(|r| (r.host.as_deref(), r.prefix.as_str()))
            .collect();
        assert!(routes.contains(&(Some("web.example.com"), "/")));
        assert!(routes.contains(&(Some("api.example.com"), "/healthz")));
        // `/v1` stays routed but closed, so it never falls through to a public `/`.
        let v1 = snapshot
            .routes
            .iter()
            .find(|r| r.host.as_deref() == Some("api.example.com") && r.prefix == "/v1")
            .unwrap();
        assert!(v1.access.oauth.is_none() && !v1.access.public);
        assert_eq!(
            v1.access.api_key.as_ref().unwrap().scopes,
            [CLOSED_SCOPE.to_owned()]
        );
        assert!(snapshot.pools.iter().any(|p| p.name == "app-a"));
    }

    #[test]
    fn public_buckets_get_routes_that_never_take_over_routed_hosts() {
        let id = Uuid::now_v7();
        let domain = |host: &str, cache: bool| crate::store::BucketDomain {
            host: host.into(),
            bucket_id: id,
            token: "t".into(),
            verified_at: Some(crate::clock::now()),
            enabled: true,
            min_tls: "1.3".into(),
            cache_enabled: cache,
            cache_default_ttl: 60,
            cache_max_ttl: 600,
            created_at: crate::clock::now(),
        };
        let input = SnapshotInput {
            tenants: vec![routing("tenant-pool", "taken.example.org")],
            public_buckets: vec![crate::store::PublicBucketRouting {
                id,
                tenant_id: Uuid::nil(),
                name: "site".into(),
                public_url: true,
                domains: vec![
                    domain("assets.example.org", true),
                    domain("taken.example.org", false),
                ],
                policy: serde_json::from_value(serde_json::json!({
                    "public_prefixes": ["public/"],
                    "cors": { "allowed_origins": ["https://app.example.org"],
                              "allowed_methods": ["GET", "PUT"] }
                }))
                .unwrap(),
            }],
            ..SnapshotInput::default()
        };
        // Not configured: nothing is routed.
        let snapshot = merge(1, &input, &LoginUpstream::default()).unwrap();
        assert_eq!(snapshot.routes.len(), 1);
        let login = LoginUpstream {
            public_buckets: Some(PublicBuckets {
                domain: Some("pub.example.com".into()),
                upstream: vec!["storage:9000".into()],
                rate_limit_per_minute: 100,
            }),
            ..LoginUpstream::default()
        };
        let snapshot = merge(1, &input, &login).unwrap();
        let hosts: Vec<&str> = snapshot
            .routes
            .iter()
            .filter(|r| r.bucket.is_some())
            .filter_map(|r| r.host.as_deref())
            .collect();
        let managed = format!("{}.pub.example.com", id.simple());
        assert_eq!(hosts, [managed.as_str(), "assets.example.org"]);
        let taken = snapshot
            .routes
            .iter()
            .find(|r| r.host.as_deref() == Some("taken.example.org"))
            .unwrap();
        assert_eq!(taken.pool, "tenant-pool");
        let route = |host: &str| {
            snapshot
                .routes
                .iter()
                .find(|r| r.host.as_deref() == Some(host))
                .unwrap()
        };
        let (managed, custom) = (route(&managed), route("assets.example.org"));
        assert_eq!(managed.rate_limits[0].requests, 100);
        assert!(managed.cache.is_none() && managed.bucket.as_ref().unwrap().min_tls.is_none());
        assert_eq!(custom.rate_limits, []);
        assert_eq!(custom.cache.as_ref().unwrap().default_ttl_seconds, 60);
        let bucket = custom.bucket.as_ref().unwrap();
        assert_eq!(
            (bucket.name.as_str(), bucket.min_tls.as_deref()),
            ("site", Some("1.3"))
        );
        assert_eq!(bucket.access_key, crate::storage::public_key_id(id));
        // The policy: public prefixes and a read-only CORS rule on the public hosts.
        assert_eq!(bucket.prefixes, ["public/"]);
        assert_eq!(custom.cors.as_ref().unwrap().methods, ["GET"]);
        assert!(
            snapshot
                .routes
                .iter()
                .all(|r| r.access.public || r.bucket.is_none())
        );
        let pool = snapshot
            .pools
            .iter()
            .find(|p| p.name == PUBLIC_BUCKETS_POOL)
            .unwrap();
        assert_eq!(pool.targets, ["storage:9000"]);
    }

    #[test]
    fn platform_hosts_belong_to_the_platform() {
        let login = LoginUpstream {
            platform_routes: vec![crate::config::PlatformRoute {
                host: "console.example.com".into(),
                prefix: "/".into(),
                upstream: vec!["control:3000".into()],
                upstream_tls: false,
                max_body_bytes: None,
                timeout_ms: None,
                cache: false,
            }],
            ..LoginUpstream::default()
        };
        let input = SnapshotInput {
            applications: vec![routing("app-a", "console.example.com")],
            ..SnapshotInput::default()
        };
        let snapshot = merge(1, &input, &login).unwrap();
        assert_eq!(
            snapshot.routes.len(),
            1,
            "the application route is left out"
        );
        assert_eq!(
            snapshot.routes[0].pool,
            "opngw-platform-console-example-com"
        );
        assert!(snapshot.routes[0].access.public);
        assert!(snapshot.routes[0].websockets);
        assert_eq!(snapshot.pools[0].targets, ["control:3000"]);
        assert_eq!(snapshot.routes[0].bucket_cors, Vec::new());
        // The console's host with the public realtime API under its own prefix (ADR-0155
        // addendum 2026-12-06): both routes, two pools, WebSockets on both.
        let mut both = login.clone();
        both.platform_routes.push(crate::config::PlatformRoute {
            host: "console.example.com".into(),
            prefix: "/realtime/v1".into(),
            upstream: vec!["control:8090".into()],
            upstream_tls: false,
            max_body_bytes: Some(1 << 20),
            timeout_ms: None,
            cache: false,
        });
        let snapshot = merge(1, &SnapshotInput::default(), &both).unwrap();
        let realtime = snapshot
            .routes
            .iter()
            .find(|r| r.prefix == "/realtime/v1")
            .unwrap();
        assert_eq!(
            realtime.pool,
            "opngw-platform-console-example-com-realtime-v1"
        );
        assert!(realtime.websockets);
        assert_eq!(snapshot.routes.len(), 2);
        assert_eq!(snapshot.pools[1].targets, ["control:8090"]);
        // The S3 endpoint carries the buckets' CORS rules (ADR-0127 addendum).
        let s3 = LoginUpstream {
            platform_routes: vec![crate::config::PlatformRoute {
                host: "s3.example.com".into(),
                prefix: "/".into(),
                upstream: vec!["storage:9000".into()],
                upstream_tls: false,
                max_body_bytes: None,
                timeout_ms: None,
                cache: false,
            }],
            s3_host: Some("s3.example.com".into()),
            ..LoginUpstream::default()
        };
        let rule = opngw_core::config::BucketCorsConfig {
            bucket: "uploads".into(),
            cors: serde_json::from_value(serde_json::json!({
                "origins": ["https://app.example.com"], "methods": ["PUT"]
            }))
            .unwrap(),
        };
        let input = SnapshotInput {
            bucket_cors: vec![rule.clone()],
            ..SnapshotInput::default()
        };
        let snapshot = merge(1, &input, &s3).unwrap();
        assert_eq!(snapshot.routes[0].bucket_cors, [rule]);
        let tenant = SnapshotInput {
            tenants: vec![routing("tenant-pool", "console.example.com")],
            ..SnapshotInput::default()
        };
        assert!(
            merge(1, &tenant, &login)
                .unwrap_err()
                .contains("host of the platform")
        );
    }
}
