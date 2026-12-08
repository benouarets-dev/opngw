//! Routing snapshot distributed by the sync API (PLAN §3.5).
//!
//! The control plane serializes a snapshot to JSON and signs exactly these bytes with Ed25519; nodes
//! verify the signature over the received bytes before parsing them.
//!
//! The types of this module exist only in snapshots and accept unknown fields: a node that has not
//! been updated yet keeps taking new snapshots from a newer control plane and ignores the sections
//! it does not know (multi-node installations update control first, ADR-0010 addendum
//! 2026-12-06). Pools, routes and the other types shared with the nodes' TOML files keep
//! rejecting unknown fields; their new fields are left out of a snapshot while unused.

use serde::{Deserialize, Serialize};

use crate::auth::{ApiKeyConfig, DirectoryConfig, IdentityKey, validate_access};
use crate::config::{ConfigError, PoolConfig, RouteConfig, validate_routing};

/// Pools and routes of all tenants at one configuration version.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoutingSnapshot {
    /// Monotonic configuration version.
    pub version: u64,
    /// Target pools; names are globally unique ids.
    pub pools: Vec<PoolConfig>,
    /// Routes.
    pub routes: Vec<RouteConfig>,
    /// API keys of all tenants (hashes only).
    #[serde(default)]
    pub api_keys: Vec<ApiKeyConfig>,
    /// OAuth/OIDC directories of all tenants.
    #[serde(default)]
    pub directories: Vec<DirectoryConfig>,
    /// Public keys of all gateways for the identity header (served as JWKS by every gateway).
    #[serde(default)]
    pub identity_keys: Vec<IdentityKey>,
    /// CA certificates (PEM) that target certificates must chain to (pools with `tls`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub upstream_trust: Vec<String>,
    /// Public certificates for the listener, selected by SNI (keys are fetched over the sync API).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub listener_certificates: Vec<ListenerCertificate>,
    /// Pending ACME HTTP-01 challenges answered by every gateway.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub acme_challenges: Vec<AcmeChallenge>,
    /// Pending ACME TLS-ALPN-01 challenges answered by every gateway on the TLS listener.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub acme_tls_alpn: Vec<AcmeTlsAlpnChallenge>,
    /// Custom firewall rules of all tenants (in order per tenant).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rules: Vec<crate::firewall::RuleConfig>,
    /// Named lists of all tenants for rule expressions.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub lists: Vec<crate::firewall::ListConfig>,
    /// Managed ruleset settings of the tenants that have them (others: monitor mode).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub waf: Vec<crate::firewall::WafConfig>,
    /// OpenAPI documents of APIs with request validation (routes refer to them by `schema`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub schemas: Vec<crate::firewall::SchemaConfig>,
    /// Trust for node-to-node mTLS (edge ↔ gateway), once the PKI is set up.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_trust: Option<NodeTrust>,
    /// Retention of the logs that gateways keep for tenants pinned to a data region (ADR-0042).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub regional_retention: Vec<RegionalRetention>,
    /// Trusted client CAs and allowed/revoked serials for consumer mTLS per tenant (M11).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub client_trust: Vec<ClientTrust>,
    /// Authoritative DNS zones with optional `DNSSEC` keys and health-based records (M14).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dns_zones: Vec<crate::dns::DnsZoneConfig>,
    /// Bindings of application environments, reached through the gateways' bindings listener
    /// (ADR-0083). Left out while empty, so older gateways accept snapshots without them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bindings: Vec<BindingRoute>,
    /// Hosts of applications with an `images` resource: `/cdn-cgi/image/` URL transformations
    /// (ADR-0131 §3). Left out while empty, so older gateways accept snapshots without them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub image_hosts: Vec<ImageHost>,
    /// TURN keys and the master's id for the edges' relay (ADR-0154). Left out while no key
    /// exists, so older nodes accept snapshots without it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub turn: Option<crate::turn::TurnSnapshot>,
}

/// A host whose `/cdn-cgi/image/<options>/<source>` paths the gateway transforms (ADR-0131 §3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImageHost {
    /// Exact host name.
    pub host: String,
    /// Owning tenant (cache isolation and metering).
    pub tenant: String,
    /// Remote origins sources may come from (`images.example.com`, `*.example.com`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub origins: Vec<String>,
}

/// URI SAN prefix of an environment's identity: `spiffe://opngw/environment/<application id>/
/// <environment>` (ADR-0083).
pub const ENVIRONMENT_IDENTITY: &str = "spiffe://opngw/environment/";

/// URI SAN prefix of a component's identity: `spiffe://opngw/component/<application id>/
/// <environment>/<component>` (ADR-0162 §2).
pub const COMPONENT_IDENTITY: &str = "spiffe://opngw/component/";

/// Suffix of the SNI that names a binding: `<binding>.binding.opngw`.
pub const BINDING_SNI_SUFFIX: &str = ".binding.opngw";

/// One binding of an application environment: an environment identity (mutual TLS) that names
/// the binding by SNI is passed on to `targets`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BindingRoute {
    /// `<application id>/<environment>`, the path of the environment's identity.
    pub environment: String,
    /// Binding (resource) name.
    pub name: String,
    /// `bucket`, `sqlite` or `postgres`.
    pub kind: String,
    /// `host:port` of the data service; empty while a PostgreSQL instance does not run.
    pub targets: Vec<String>,
    /// SQLite: the database nodes holding a copy per region, the primary's first (ADR-0125
    /// addendum). A gateway tries those of its own region before `targets`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub regional: Vec<RegionalTargets>,
    /// A service binding to a component with `mtls` (ADR-0162 §3): the gateway speaks TLS to the
    /// target with its target client certificate and checks this name in the target's
    /// certificate.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_name: Option<String>,
}

/// Targets of a binding in one region (ADR-0125 addendum).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegionalTargets {
    pub region: String,
    pub targets: Vec<String>,
}

/// Consumer mTLS trust configuration of one tenant (or static gateway when `tenant` is empty).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientTrust {
    /// Tenant id (empty in static standalone gateway mode).
    #[serde(default)]
    pub tenant: String,
    /// CA certificate bundle (PEM) trusted to sign API consumer client certificates.
    pub ca_pem: String,
    /// Optional explicit allowlist of active client certificate serial numbers (lowercase hex)
    /// issued for this tenant. Enforces tenant isolation and instant revocation on shared CAs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowed_serials: Option<Vec<String>>,
    /// Revoked client certificate serial numbers (lowercase hex); rejected immediately.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub revoked_serials: Vec<String>,
}

/// How long the gateways of a pinned tenant's region keep its logs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegionalRetention {
    /// Tenant id.
    pub tenant: String,
    /// Traffic records, days.
    pub traffic_days: u16,
    /// Security events, days.
    pub security_event_days: u16,
}

/// Trust anchor and current members for node-to-node mTLS. Node certificates carry the URI SAN
/// `spiffe://opngw/<role>/<node id>`; only nodes listed here are accepted, so a removed node is
/// rejected with the next configuration version, before its certificate expires.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeTrust {
    /// Infrastructure CA certificate (PEM) that issues node certificates.
    pub ca_pem: String,
    /// Ids of registered edge nodes.
    pub edges: Vec<String>,
    /// Ids of registered gateway nodes.
    pub gateways: Vec<String>,
    /// Region and edge listener address of every node (edges pick gateways from it).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub endpoints: Vec<NodeEndpoint>,
}

/// Where a node runs and how edges reach it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeEndpoint {
    /// Node id (as in the node certificate).
    pub id: String,
    /// Role.
    pub role: crate::NodeRole,
    /// Region (PLAN §6.1).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
    /// Edge listener `host:port` of a gateway.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
}

/// A certificate for the public listener (e.g. issued via ACME).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListenerCertificate {
    /// Id; the private key is requested with it.
    pub id: String,
    /// Host names the certificate is used for (SNI, exact or `*.` wildcard).
    pub hosts: Vec<String>,
    /// Leaf and intermediates (PEM).
    pub chain_pem: String,
}

/// An ACME HTTP-01 challenge (RFC 8555 §8.3); not secret.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AcmeChallenge {
    /// Token from the URL `/.well-known/acme-challenge/<token>`.
    pub token: String,
    /// Response body (`<token>.<account key thumbprint>`).
    pub key_authorization: String,
}

/// An ACME TLS-ALPN-01 challenge (RFC 8737): a handshake for `host` offering only the ALPN
/// protocol `acme-tls/1` gets a self-signed certificate carrying the key authorization's digest.
/// Not secret.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AcmeTlsAlpnChallenge {
    /// Host name being validated (SNI).
    pub host: String,
    /// Key authorization (`<token>.<account key thumbprint>`).
    pub key_authorization: String,
}

impl RoutingSnapshot {
    /// Parses and validates snapshot bytes (after the signature has been verified).
    ///
    /// # Errors
    ///
    /// Returns an error if the bytes are not a valid snapshot.
    pub fn from_json(bytes: &[u8]) -> Result<Self, ConfigError> {
        let mut snapshot: Self = serde_json::from_slice(bytes)
            .map_err(|e| ConfigError::Invalid(format!("snapshot: {e}")))?;
        validate_routing(&snapshot.pools, &mut snapshot.routes)?;
        validate_access(&snapshot.routes, &snapshot.api_keys, &snapshot.directories)?;
        crate::dns::validate_dns_zones(&mut snapshot.dns_zones)?;
        Ok(snapshot)
    }

    /// Canonical bytes to sign and distribute.
    ///
    /// # Errors
    ///
    /// Returns an error if serialization fails (it cannot for these types).
    pub fn to_json(&self) -> Result<Vec<u8>, ConfigError> {
        serde_json::to_vec(self).map_err(|e| ConfigError::Invalid(format!("snapshot: {e}")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_validation() {
        let snapshot = RoutingSnapshot {
            version: 3,
            pools: vec![PoolConfig {
                name: "p1".into(),
                targets: vec!["10.0.0.1:80".into()],
                health_check: None,
                tls: false,
                tls_name: None,
                circuit_breaker: None,
                slow_start_ms: None,
                protocol: crate::config::UpstreamProtocol::Http1,
                wake: false,
                restarting: false,
                isolate_host: None,
            }],
            routes: vec![RouteConfig {
                host: None,
                prefix: "/a".into(),
                pool: "p1".into(),
                strip_prefix: false,
                access: crate::auth::RouteAccess {
                    public: true,
                    ..Default::default()
                },
                tenant: None,
                api: None,
                rate_limits: Vec::new(),
                quotas: Vec::new(),
                max_body_bytes: None,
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
            }],
            api_keys: vec![],
            directories: vec![],
            identity_keys: vec![],
            upstream_trust: vec![],
            listener_certificates: Vec::new(),
            acme_challenges: Vec::new(),
            acme_tls_alpn: Vec::new(),
            rules: Vec::new(),
            lists: Vec::new(),
            waf: Vec::new(),
            schemas: Vec::new(),
            node_trust: None,
            regional_retention: Vec::new(),
            client_trust: Vec::new(),
            dns_zones: Vec::new(),
            bindings: Vec::new(),
            image_hosts: Vec::new(),
            turn: None,
        };
        let bytes = snapshot.to_json().unwrap();
        assert_eq!(RoutingSnapshot::from_json(&bytes).unwrap(), snapshot);

        let mut broken = snapshot;
        broken.routes[0].pool = "missing".into();
        assert!(RoutingSnapshot::from_json(&broken.to_json().unwrap()).is_err());
        assert!(RoutingSnapshot::from_json(b"{\"version\":1}").is_err());
    }

    /// A newer control plane adds a section and a field; a node built before them still takes the
    /// snapshot and ignores what it does not know (ADR-0010 addendum 2026-12-06). This is what
    /// broke when `turn` arrived: nodes rejected every snapshot until they were updated.
    #[test]
    fn a_newer_control_planes_snapshot_is_accepted() {
        let newer = serde_json::json!({
            "version": 7,
            "pools": [],
            "routes": [],
            "bindings": [{
                "environment": "app/prod", "name": "db", "kind": "sqlite",
                "targets": ["10.0.0.9:9100"], "a_later_field": true
            }],
            "turn": { "realm": "opngw", "secret_id": "m1", "keys": [], "revoked": [],
                      "a_later_field": 1 },
            "a_later_section": { "anything": [1, 2, 3] }
        });
        let parsed = RoutingSnapshot::from_json(newer.to_string().as_bytes()).unwrap();
        assert_eq!(parsed.version, 7);
        assert_eq!(parsed.bindings[0].name, "db");
        assert!(parsed.turn.is_some());
    }
}
