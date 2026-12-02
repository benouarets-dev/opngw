//! Logs of tenants pinned to a data region (ADR-0042): kept by the gateways of that region and
//! queried by the control plane over the sync API. Shared between both sides.

use serde::{Deserialize, Serialize};

/// What the control plane asks a gateway for.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct QueryFilter {
    /// Only records before this time (Unix milliseconds; paging).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub before_ms: Option<i64>,
    /// Status range (traffic).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<(u16, u16)>,
    /// Route prefix.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub route: Option<String>,
    /// Exact request id.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    /// Exact credential id (traffic; erasure).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential: Option<String>,
    /// Action (security events).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<String>,
    /// Rule id prefix (security events).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule: Option<String>,
    /// Only records with an id above this (log export, with `oldest_first`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after_id: Option<i64>,
    /// Oldest records first (log export); otherwise newest first.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub oldest_first: bool,
    /// Records at most.
    pub limit: usize,
}

/// A traffic record kept on a gateway.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrafficLine {
    /// Id on this gateway (increasing).
    pub id: i64,
    /// Unix milliseconds.
    pub at_ms: i64,
    /// Request id.
    pub request_id: String,
    /// Route.
    pub route: String,
    /// API version.
    pub version: String,
    /// Method.
    pub method: String,
    /// Status.
    pub status: u16,
    /// Duration in microseconds.
    pub duration_us: u64,
    /// Auth method.
    pub auth: String,
    /// Credential id.
    pub credential: String,
    /// Pseudonymized client network.
    pub client: String,
    /// Target address.
    pub upstream: String,
}

/// A security event kept on a gateway.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventLine {
    /// Id on this gateway (increasing).
    pub id: i64,
    /// Unix milliseconds.
    pub at_ms: i64,
    /// Request id.
    pub request_id: String,
    /// Route.
    pub route: String,
    /// Rule id.
    pub rule: String,
    /// Action.
    pub action: String,
    /// Where a managed rule matched.
    pub location: String,
    /// Method.
    pub method: String,
}

/// A sanitized, privacy-minimized request sample held in memory on a gateway for rule simulation
/// before activation (M11, PLAN §5.8). Never persisted to disk; carries no request body and no
/// authentication/cookie headers; client IP is pseudonymized (/24 or /48).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrafficSample {
    /// Unix milliseconds.
    pub at_ms: i64,
    /// Request id.
    pub request_id: String,
    /// Matched route key (`host/prefix`).
    pub route: String,
    /// API version name (empty if unversioned).
    #[serde(default)]
    pub version: String,
    /// HTTP method.
    pub method: String,
    /// Request host (without port).
    #[serde(default)]
    pub host: String,
    /// Path without the API version segment.
    pub path: String,
    /// Query string without `?` (bounded).
    #[serde(default)]
    pub query: String,
    /// Sanitized non-sensitive request headers (lowercased names; auth/cookie headers stripped).
    #[serde(default)]
    pub headers: Vec<(String, String)>,
    /// Pseudonymized client network IP (e.g. `198.51.100.0` or `2001:db8::`).
    pub client_ip: String,
    /// Auth method (`api_key`, `oauth`, or empty).
    #[serde(default)]
    pub auth_method: String,
    /// OAuth client id, if authenticated via OAuth.
    #[serde(default)]
    pub auth_client_id: String,
    /// API key id, if authenticated via API key.
    #[serde(default)]
    pub auth_key_id: String,
    /// ISO country code, if resolved.
    #[serde(default)]
    pub country: String,
    /// Autonomous system number, if resolved.
    #[serde(default)]
    pub asn: u32,
    /// Autonomous system organization, if resolved.
    #[serde(default)]
    pub as_org: String,
    /// Bot score (1–99; 99 = neutral/human).
    #[serde(default = "default_bot_score")]
    pub bot_score: u8,
    /// Verified crawler name, if any.
    #[serde(default)]
    pub bot_verified: String,
    /// TLS JA4 fingerprint, if recorded.
    #[serde(default)]
    pub ja4: String,
}

const fn default_bot_score() -> u8 {
    99
}

/// Discovered API endpoint summary held in memory on a gateway and queried over the sync API
/// (`kind = "api_discovery"`, M11). Carries structural metadata and learned JSON types only —
/// never raw request values or personal data.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveredEndpoint {
    /// Request host (without port).
    #[serde(default)]
    pub host: String,
    /// Matched route key (`host/prefix`).
    #[serde(default)]
    pub route: String,
    /// Uppercase HTTP method (`GET`, `POST`, …).
    pub method: String,
    /// Normalized OpenAPI path template (e.g. `/users/{uuid}/orders/{id}`).
    pub path_template: String,
    /// Total observed requests matching this endpoint.
    pub hits: u64,
    /// First observation timestamp (Unix milliseconds).
    pub first_seen_ms: i64,
    /// Most recent observation timestamp (Unix milliseconds).
    pub last_seen_ms: i64,
    /// Observed HTTP response status codes (sorted, deduplicated).
    #[serde(default)]
    pub statuses: Vec<u16>,
    /// Observed authentication methods (`public`, `api_key`, `oauth`).
    #[serde(default)]
    pub auth_methods: Vec<String>,
    /// Observed query parameters `(name, scalar_type)`.
    #[serde(default)]
    pub query_params: Vec<(String, String)>,
    /// Observed request content types (e.g. `application/json`).
    #[serde(default)]
    pub content_types: Vec<String>,
    /// Optional learned JSON Schema for `application/json` request bodies (types only, no values).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_schema: Option<serde_json::Value>,
}

/// One client-side script entry observed passively in HTML responses or via CSP reports (M11).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScriptInventoryEntry {
    /// Page host where the script was observed.
    #[serde(default)]
    pub host: String,
    /// Sanitized script URL (query & fragment stripped).
    pub url: String,
    /// Extracted host of the script URL (empty for same-origin relative URLs).
    #[serde(default)]
    pub script_host: String,
    /// Whether the script source matches `waf.script_monitoring.allowed_sources`.
    pub approved: bool,
    /// Subresource Integrity hash(es) observed on `<script integrity="...">` tags.
    #[serde(default)]
    pub integrity: Vec<String>,
    /// Sample page paths where the script appeared (bounded).
    #[serde(default)]
    pub pages: Vec<String>,
    /// Number of times observed.
    pub hits: u64,
    /// First observed timestamp (Unix milliseconds).
    pub first_seen_ms: i64,
    /// Most recent observed timestamp (Unix milliseconds).
    pub last_seen_ms: i64,
}

/// One aggregated CSP violation report received at `/.well-known/opngw/csp-report` (M11).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CspReportEntry {
    /// Page host where the violation occurred.
    #[serde(default)]
    pub host: String,
    /// Sanitized document URL.
    pub document_uri: String,
    /// Violated/effective CSP directive (e.g. `script-src-elem`).
    pub directive: String,
    /// Sanitized blocked resource URL (or `inline`/`eval`/`data`).
    pub blocked_uri: String,
    /// Sanitized source file URL, if reported.
    #[serde(default)]
    pub source_file: String,
    /// Source line number, if reported.
    #[serde(default)]
    pub line_number: u32,
    /// Number of matching reports received.
    pub count: u64,
    /// Most recent report timestamp (Unix milliseconds).
    pub last_seen_ms: i64,
}

/// Wire payload returned by gateways for `kind = "script_inventory"` (M11).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScriptInventorySnapshot {
    /// Discovered scripts across HTML pages.
    #[serde(default)]
    pub scripts: Vec<ScriptInventoryEntry>,
    /// Aggregated CSP violation reports.
    #[serde(default)]
    pub violations: Vec<CspReportEntry>,
}

/// Purge request sent to edge and gateway nodes over `kind = "cache_purge"` (M13).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CachePurgeRequest {
    /// Purge all cached entries belonging to the tenant.
    #[serde(default)]
    pub all: bool,
    /// Exact paths (`/catalog/1`) or prefix wildcards (`/catalog/*`) to purge.
    #[serde(default)]
    pub paths: Vec<String>,
    /// Cache tags (`Cache-Tag` / `Surrogate-Key` values) to purge.
    #[serde(default)]
    pub tags: Vec<String>,
    /// Optional normalized host filter (without port).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
}

/// Acknowledgement returned by one node for `kind = "cache_purge"` (M13).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CachePurgeAck {
    /// Number of tenant-owned cache entries removed on this node.
    pub purged: u64,
}

impl QueryFilter {
    /// Whether a traffic record passes the filter (`before_ms` and `limit` are applied by the caller).
    #[must_use]
    pub fn traffic(&self, line: &TrafficLine) -> bool {
        self.status
            .is_none_or(|(from, to)| (from..=to).contains(&line.status))
            && self
                .route
                .as_ref()
                .is_none_or(|r| line.route.starts_with(r.as_str()))
            && self
                .request_id
                .as_ref()
                .is_none_or(|r| *r == line.request_id)
            && self
                .credential
                .as_ref()
                .is_none_or(|c| *c == line.credential)
    }

    /// Whether a security event passes the filter.
    #[must_use]
    pub fn event(&self, line: &EventLine) -> bool {
        self.action.as_ref().is_none_or(|a| *a == line.action)
            && self
                .rule
                .as_ref()
                .is_none_or(|r| line.rule.starts_with(r.as_str()))
            && self
                .request_id
                .as_ref()
                .is_none_or(|r| *r == line.request_id)
    }
}
