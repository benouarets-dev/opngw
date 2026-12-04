//! Access control schema (PLAN §5.4, §5.5): who may call a route, API keys, OAuth/OIDC directories
//! and the public keys of the identity header.
//!
//! Default-deny: every route must choose explicitly – `public`, API keys and/or OAuth.

use std::collections::HashSet;

use serde::{Deserialize, Serialize};

use crate::config::{ConfigError, RouteConfig};

/// Algorithms accepted for OAuth access tokens.
pub const JWT_ALGORITHMS: [&str; 3] = ["RS256", "ES256", "EdDSA"];

/// Who may call a route.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RouteAccess {
    /// No authentication (rate limits and WAF still apply).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub public: bool,
    /// Accept API keys of the route's tenant.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_key: Option<ScopeRule>,
    /// Accept access tokens of a directory.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oauth: Option<OAuthRule>,
    /// Accept or require client certificates (mTLS) for API consumers (M11).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mtls: Option<MtlsRule>,
    /// Identity-aware Zero Trust access policy for internal web applications (M14).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub zero_trust: Option<ZeroTrustRule>,
}

/// Identity-aware Zero Trust access policy for internal web applications (PLAN §9.1, M14).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ZeroTrustRule {
    /// Directory / user-directory (realm) name (in snapshots: id) authenticating visitors.
    pub directory: String,
    /// Allowed exact email addresses (case-insensitive). Empty = any user matching other rules.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub emails: Vec<String>,
    /// Allowed email domains without `@` (e.g. `["acme.example"]`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub email_domains: Vec<String>,
    /// Required groups (visitor must hold at least one when non-empty).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<String>,
    /// Required roles (visitor must hold at least one when non-empty).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub roles: Vec<String>,
    /// Optional source IP CIDR allowlist (empty = any IP).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_cidrs: Vec<crate::net::Network>,
    /// Require MFA authentication method claim (`amr` / `mfa`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub require_mfa: bool,
    /// Signed `opngw_zt` gateway session cookie lifetime in seconds (300–86 400, default 3600).
    #[serde(default = "default_zt_session_ttl")]
    pub session_ttl_seconds: u32,
    /// Optional sign-in redirect URL (`https://...` or relative `/...`) for unauthenticated browsers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub login_url: Option<String>,
}

const fn default_zt_session_ttl() -> u32 {
    3_600
}

/// Client certificate (mTLS) access rule for API consumers (PLAN §5.4, M11).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MtlsRule {
    /// Optional allowlist of client certificate Common Names (CN) or DNS/URI/email SANs.
    /// Empty accepts any valid, non-revoked client certificate issued for the tenant.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub subjects: Vec<String>,
}

/// Required scopes (all of them).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScopeRule {
    /// Scopes the credential must have.
    #[serde(default)]
    pub scopes: Vec<String>,
}

/// Access tokens of a directory with required scopes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OAuthRule {
    /// Directory name (in snapshots: directory id).
    pub directory: String,
    /// Scopes the token must have.
    #[serde(default)]
    pub scopes: Vec<String>,
    /// Permissions the person must have (`permissions` of the token; user directories take them from
    /// roles).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub permissions: Vec<String>,
    /// Whether the token must be for an organization of the directory.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub organization: bool,
}

/// An API key as distributed to the gateways: only the SHA-256 of the secret part.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApiKeyConfig {
    /// Public key id, the middle part of `opngw_live_<id>_<secret>`.
    pub id: String,
    /// Owning tenant; routes only accept keys of their own tenant.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant: Option<String>,
    /// Lower-case hex SHA-256 of the secret part.
    pub sha256: String,
    /// Granted scopes.
    #[serde(default)]
    pub scopes: Vec<String>,
    /// Expiry as Unix time in seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<u64>,
}

/// An OAuth 2.0 / OIDC directory whose access tokens (JWT) the gateway validates.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DirectoryConfig {
    /// Unique name (in snapshots: directory id).
    pub name: String,
    /// Owning tenant.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant: Option<String>,
    /// Expected `iss` claim.
    pub issuer: String,
    /// HTTPS URL of the JSON Web Key Set.
    pub jwks_uri: String,
    /// Accepted `aud` values (at least one).
    pub audiences: Vec<String>,
    /// Accepted signature algorithms (subset of RS256, ES256, EdDSA).
    #[serde(default = "default_algorithms")]
    pub algorithms: Vec<String>,
    /// Token introspection (RFC 7662) for opaque access tokens.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub introspection: Option<IntrospectionConfig>,
    /// Fixed ES256 keys (user directories of opngw, ADR-0048): nothing is fetched from `jwks_uri`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub keys: Vec<TokenKey>,
    /// Browser sign-in of Zero Trust routes (user directories of opngw, ADR-0112).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sign_in: Option<DirectorySignIn>,
    /// People whose Zero Trust sessions end (ADR-0112): sessions of `sub` issued at or before `at`
    /// are no longer accepted.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub revoked: Vec<SessionRevocation>,
}

/// The OpenID provider of a user directory as the gateways use it for Zero Trust routes (ADR-0112):
/// authorization code flow with PKCE, a public client of the directory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DirectorySignIn {
    /// `client_id` of the directory's Zero Trust client.
    pub client_id: String,
    /// Where browsers sign in.
    pub authorization_endpoint: String,
    /// Where gateways exchange codes.
    pub token_endpoint: String,
}

/// Zero Trust sessions of a person that end before they expire (ADR-0112).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionRevocation {
    /// Subject (`sub`).
    pub sub: String,
    /// Sessions issued at or before this Unix time end.
    pub at: u64,
}

/// Whether `url` may be an endpoint of an OpenID provider: https, or http on the own device (user
/// directories on `localhost` during development).
#[must_use]
pub fn endpoint_ok(url: &str) -> bool {
    if url.len() > 2048 || url.bytes().any(|b| b.is_ascii_whitespace() || b == b'#') {
        return false;
    }
    let authority = |rest: &str| rest.split(['/', '?']).next().unwrap_or_default().to_owned();
    if let Some(rest) = url.strip_prefix("https://") {
        let host = authority(rest);
        return !host.is_empty() && !host.contains('@');
    }
    url.strip_prefix("http://").is_some_and(|rest| {
        let host = authority(rest);
        let name = host
            .rsplit_once(':')
            .filter(|(_, port)| port.bytes().all(|b| b.is_ascii_digit()))
            .map_or(host.as_str(), |(name, _)| name);
        matches!(name, "localhost" | "127.0.0.1" | "[::1]")
    })
}

/// A P-256 key that signs tokens.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TokenKey {
    /// Key id (`kid`).
    pub kid: String,
    /// X coordinate, base64url.
    pub x: String,
    /// Y coordinate, base64url.
    pub y: String,
}

/// Token introspection endpoint of a directory (RFC 7662). The client secret is not part of the
/// configuration: nodes fetch it by `secret_id` over the authenticated sync API.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IntrospectionConfig {
    /// HTTPS URL of the introspection endpoint.
    pub endpoint: String,
    /// Client id for HTTP Basic authentication at the endpoint.
    pub client_id: String,
    /// Reference of the client secret; changes whenever the secret changes.
    pub secret_id: String,
}

fn default_algorithms() -> Vec<String> {
    JWT_ALGORITHMS.iter().map(|a| (*a).to_owned()).collect()
}

/// Public key of a gateway for the identity header (JWKS distributed to all gateways).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdentityKey {
    /// Key id (`kid`).
    pub kid: String,
    /// Ed25519 public key, base64url without padding (JWK `x`).
    pub x: String,
}

#[must_use]
pub fn valid_scope(scope: &str) -> bool {
    !scope.is_empty() && scope.len() <= 128 && scope.bytes().all(|b| b.is_ascii_graphic())
}

/// Checks names, endpoints, audiences and algorithms of directories.
fn validate_directories(directories: &[DirectoryConfig]) -> Result<(), ConfigError> {
    let invalid = |msg: String| Err(ConfigError::Invalid(msg));
    let mut names = HashSet::new();
    for dir in directories {
        if dir.name.is_empty() || !names.insert(dir.name.as_str()) {
            return invalid(format!(
                "directory {:?}: name is empty or not unique",
                dir.name
            ));
        }
        let remote = dir.keys.is_empty();
        if dir.issuer.trim().is_empty() || (remote && !dir.jwks_uri.starts_with("https://")) {
            return invalid(format!(
                "directory {:?}: issuer is required and jwks_uri must use https",
                dir.name
            ));
        }
        if let Some(i) = &dir.introspection
            && (!i.endpoint.starts_with("https://")
                || i.client_id.trim().is_empty()
                || i.secret_id.is_empty())
        {
            return invalid(format!(
                "directory {:?}: introspection needs an https endpoint, a client id and a secret",
                dir.name
            ));
        }
        if let Some(s) = &dir.sign_in
            && (s.client_id.trim().is_empty()
                || !endpoint_ok(&s.authorization_endpoint)
                || !endpoint_ok(&s.token_endpoint))
        {
            return invalid(format!(
                "directory {:?}: sign-in needs a client id and https endpoints",
                dir.name
            ));
        }
        if dir.audiences.is_empty() || dir.audiences.iter().any(String::is_empty) {
            return invalid(format!(
                "directory {:?}: at least one audience is required (tokens for other APIs would be accepted otherwise)",
                dir.name
            ));
        }
        if dir.algorithms.is_empty()
            || !dir
                .algorithms
                .iter()
                .all(|a| JWT_ALGORITHMS.contains(&a.as_str()))
        {
            return invalid(format!(
                "directory {:?}: algorithms must be a subset of RS256, ES256, EdDSA",
                dir.name
            ));
        }
    }
    Ok(())
}

/// Checks the access rules of all routes against the configured API keys and directories.
///
/// # Errors
///
/// Returns an error describing the first route, key or directory that is invalid.
pub fn validate_access(
    routes: &[RouteConfig],
    api_keys: &[ApiKeyConfig],
    directories: &[DirectoryConfig],
) -> Result<(), ConfigError> {
    let invalid = |msg: String| Err(ConfigError::Invalid(msg));

    let mut ids = HashSet::new();
    for key in api_keys {
        let id_ok =
            (8..=32).contains(&key.id.len()) && key.id.bytes().all(|b| b.is_ascii_alphanumeric());
        if !id_ok || !ids.insert(key.id.as_str()) {
            return invalid(format!(
                "api key {:?}: id must be 8–32 alphanumeric characters and unique",
                key.id
            ));
        }
        if key.sha256.len() != 64
            || !key
                .sha256
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        {
            return invalid(format!(
                "api key {:?}: sha256 must be 64 lower-case hex characters",
                key.id
            ));
        }
        if !key.scopes.iter().all(|s| valid_scope(s)) {
            return invalid(format!("api key {:?}: invalid scope", key.id));
        }
    }

    validate_directories(directories)?;

    for route in routes {
        let access = &route.access;
        let authenticated = access.api_key.is_some()
            || access.oauth.is_some()
            || access.mtls.is_some()
            || access.zero_trust.is_some();
        if access.public == authenticated {
            return invalid(format!(
                "route {:?}: choose either access = {{ public = true }} or api_key/oauth/mtls/zero_trust (routes are denied by default)",
                route.prefix
            ));
        }
        if let Some(mtls) = &access.mtls
            && (mtls.subjects.len() > 100
                || mtls.subjects.iter().any(|s| {
                    s.trim().is_empty()
                        || s.len() > 256
                        || s.bytes().any(|b| !(0x20..=0x7e).contains(&b))
                }))
        {
            return invalid(format!(
                "route {:?}: mtls.subjects may contain at most 100 printable subject names",
                route.prefix
            ));
        }
        let scopes = access.api_key.iter().flat_map(|r| &r.scopes).chain(
            access
                .oauth
                .iter()
                .flat_map(|r| r.scopes.iter().chain(&r.permissions)),
        );
        if !scopes.into_iter().all(|s| valid_scope(s)) {
            return invalid(format!("route {:?}: invalid scope", route.prefix));
        }
        if let Some(oauth) = &access.oauth {
            let dir = directories.iter().find(|d| d.name == oauth.directory);
            match dir {
                Some(d) if d.tenant == route.tenant => {}
                Some(_) => {
                    return invalid(format!(
                        "route {:?}: directory belongs to another tenant",
                        route.prefix
                    ));
                }
                None => {
                    return invalid(format!(
                        "route {:?}: unknown directory {:?}",
                        route.prefix, oauth.directory
                    ));
                }
            }
        }
        if let Some(zt) = &access.zero_trust {
            validate_zero_trust(route, zt, directories)?;
        }
    }
    Ok(())
}

fn validate_zero_trust(
    route: &RouteConfig,
    zt: &ZeroTrustRule,
    directories: &[DirectoryConfig],
) -> Result<(), ConfigError> {
    let invalid = |msg: String| Err(ConfigError::Invalid(msg));
    let dir = directories.iter().find(|d| d.name == zt.directory);
    match dir {
        Some(d) if d.tenant == route.tenant => {}
        Some(_) => {
            return invalid(format!(
                "route {:?}: zero_trust directory belongs to another tenant",
                route.prefix
            ));
        }
        None => {
            return invalid(format!(
                "route {:?}: unknown zero_trust directory {:?}",
                route.prefix, zt.directory
            ));
        }
    }
    if !(300..=86_400).contains(&zt.session_ttl_seconds) {
        return invalid(format!(
            "route {:?}: zero_trust.session_ttl_seconds must be between 300 and 86400",
            route.prefix
        ));
    }
    if zt.emails.len() > 100
        || zt.email_domains.len() > 100
        || zt.groups.len() > 100
        || zt.roles.len() > 100
        || zt.allowed_cidrs.len() > 100
    {
        return invalid(format!(
            "route {:?}: zero_trust allowlists may contain at most 100 entries each",
            route.prefix
        ));
    }
    if zt
        .emails
        .iter()
        .any(|e| !e.contains('@') || e.len() > 254 || e.bytes().any(|b| b.is_ascii_whitespace()))
    {
        return invalid(format!(
            "route {:?}: zero_trust.emails contains an invalid email address",
            route.prefix
        ));
    }
    if zt.email_domains.iter().any(|d| {
        d.is_empty()
            || d.contains('@')
            || d.len() > 253
            || d.bytes().any(|b| b.is_ascii_whitespace())
    }) {
        return invalid(format!(
            "route {:?}: zero_trust.email_domains contains an invalid domain",
            route.prefix
        ));
    }
    if let Some(url) = &zt.login_url
        && !((url.starts_with("https://") || url.starts_with('/'))
            && !url.starts_with("//")
            && url.len() <= 2048)
    {
        return invalid(format!(
            "route {:?}: zero_trust.login_url must be an https URL or relative path",
            route.prefix
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::endpoint_ok;

    #[test]
    fn provider_endpoints_are_https_or_on_the_own_device() {
        for ok in [
            "https://id.example.com/oauth2/token",
            "http://localhost:8080/oauth2/token",
            "http://127.0.0.1/oauth2/token",
            "http://[::1]:3000/x",
        ] {
            assert!(endpoint_ok(ok), "{ok}");
        }
        for refused in [
            "http://id.example.com/oauth2/token",
            "http://localhost.evil.example/x",
            "https:///x",
            "https://user@id.example.com/x",
            "ftp://localhost/x",
            "https://id.example.com/x#frag",
        ] {
            assert!(!endpoint_ok(refused), "{refused}");
        }
    }
}
