//! Request routing by host and longest path prefix (PLAN §5.2).
//!
//! The most specific host wins (exact > longest wildcard > any host); among the routes of that host
//! match, the longest prefix wins. Prefixes match whole path segments only.

use std::sync::Arc;

use opngw_core::auth::RouteAccess;
use opngw_core::config::{
    CrsConfig, CrsUpstream, RouteConfig, RouteVersion, VersionStatus, is_version_name,
};
use opngw_core::firewall::WafMode;
use opngw_core::ratelimit::RateLimit;
use opngw_waf::crs::{ParanoiaLevel, Policy, RuleSet};

use crate::pool::Pool;

/// How a route matches the request host.
#[derive(Debug, Clone, PartialEq, Eq)]
enum HostMatch {
    Any,
    Exact(String),
    /// Suffix including the leading dot, e.g. `.example.com`.
    Wildcard(String),
}

impl HostMatch {
    fn parse(host: Option<&str>) -> Self {
        match host {
            None => Self::Any,
            Some(h) => h.strip_prefix('*').map_or_else(
                || Self::Exact(h.to_owned()),
                |s| Self::Wildcard(s.to_owned()),
            ),
        }
    }

    /// Specificity of a match, or `None` if the host does not match. Higher is more specific.
    fn rank(&self, host: Option<&str>) -> Option<usize> {
        match (self, host) {
            (Self::Any, _) => Some(0),
            (Self::Exact(h), Some(req)) if h == req => Some(usize::MAX),
            (Self::Wildcard(suffix), Some(req))
                if req.len() > suffix.len() && req.ends_with(suffix.as_str()) =>
            {
                Some(suffix.len())
            }
            _ => None,
        }
    }
}

/// Compiled inbound rules and their route's enforcement settings.
#[derive(Debug)]
pub(crate) struct RouteCrs {
    pub(crate) rules: RuleSet,
    pub(crate) policy: Policy,
    pub(crate) mode: WafMode,
}

impl RouteCrs {
    fn compile(config: &CrsConfig) -> Result<Self, String> {
        let paranoia = match config.paranoia.unwrap_or(1) {
            1 => ParanoiaLevel::One,
            2 => ParanoiaLevel::Two,
            3 => ParanoiaLevel::Three,
            4 => ParanoiaLevel::Four,
            _ => return Err("paranoia must be between 1 and 4".into()),
        };
        let rules = match config.upstream {
            None => RuleSet::import(&config.rules),
            Some(CrsUpstream::OwaspCrs4252ProtocolSubset) => {
                RuleSet::import_owasp_crs_4_25_2_protocol_subset(&config.rules)
            }
        }
        .map_err(|err| err.to_string())?;
        let policy = Policy {
            paranoia,
            threshold: config.threshold.unwrap_or(Policy::default().threshold),
        };
        Ok(Self {
            rules,
            policy,
            mode: config.mode,
        })
    }
}

/// A compiled route.
#[derive(Debug)]
pub struct Route {
    /// Stable identifier used in logs and metrics, e.g. `*/auth` or `api.example.com/users`.
    pub id: Arc<str>,
    host: HostMatch,
    prefix: String,
    /// Target pool the route forwards to.
    pub pool: Arc<Pool>,
    strip_prefix: bool,
    /// Who may call the route.
    pub access: RouteAccess,
    /// Owning tenant.
    pub tenant: Option<String>,
    /// Owning API id (for usage metering on both versioned and unversioned routes, M13).
    pub api: Option<String>,
    /// Rate limits with a stable id each: counters survive configuration swaps while a rule stays
    /// unchanged.
    pub rate_limits: Vec<(Arc<str>, RateLimit)>,
    /// Quotas with their id (`<route id>#q<index>`), the key of the central usage counters.
    pub quotas: Vec<(Arc<str>, opngw_core::ratelimit::Quota)>,
    /// Body limit of the route, if lower than the node's.
    pub max_body_bytes: Option<u64>,
    /// Request validation: id of the API's OpenAPI document.
    pub schema: Option<String>,
    pub(crate) crs: Option<RouteCrs>,
    /// API version of the route (ADR-0028).
    pub version: Option<RouteVersion>,
    /// Time to the response head, all attempts included; `None` = the node's request timeout.
    pub timeout: Option<std::time::Duration>,
    /// Retries of failed upstream requests (ADR-0029).
    pub retries: Option<opngw_core::config::RetryConfig>,
    /// Path and header rewrites (ADR-0030).
    pub rewrite: Option<crate::transform::Rewrite>,
    /// Cross-origin resource sharing (ADR-0030).
    pub cors: Option<Arc<crate::transform::Cors>>,
    /// Forward WebSocket upgrades (ADR-0031).
    pub websockets: bool,
    /// Data region of the tenant (ADR-0042): only gateways of this region serve the route.
    pub region: Option<String>,
    /// Waiting room for traffic peaks (M12).
    pub waiting_room: Option<opngw_core::config::WaitingRoomConfig>,
    /// Tenant-isolated response caching (M13).
    pub cache: Option<opngw_core::config::CacheConfig>,
    /// Compiled `proxy-wasm` plugins for request/response header phases (M13).
    pub wasm_plugins: Vec<Arc<crate::wasm::CompiledPlugin>>,
    /// Public bucket served on the route's host (ADR-0127).
    pub bucket: Option<crate::bucket::PublicBucket>,
    /// CORS per bucket on the S3 endpoint (ADR-0127 addendum), by bucket name.
    pub bucket_cors: std::collections::HashMap<String, Arc<crate::transform::Cors>>,
}

/// A route chosen for a request.
#[derive(Debug, Clone, Copy)]
pub struct Match<'a> {
    /// The route.
    pub route: &'a Route,
    /// Length of the version segment (`/v2`) at the start of the path; the rest is the path the
    /// route sees.
    pub offset: usize,
}

impl Match<'_> {
    /// The request path without the version segment.
    #[must_use]
    pub fn path<'p>(&self, path: &'p str) -> &'p str {
        match path.get(self.offset..) {
            Some("") | None => "/",
            Some(rest) => rest,
        }
    }
}

impl Route {
    /// Path to forward upstream: the prefix is removed if `strip_prefix` is set, or replaced by
    /// the rewrite prefix (ADR-0030).
    #[must_use]
    pub fn upstream_path<'a>(&self, path: &'a str) -> std::borrow::Cow<'a, str> {
        let to = match (
            self.rewrite.as_ref().and_then(|r| r.prefix.as_deref()),
            self.strip_prefix,
        ) {
            (Some(to), _) => to,
            (None, true) => "/",
            (None, false) => return path.into(),
        };
        // The rest is empty or starts with '/' (prefixes match whole segments).
        let rest = if self.prefix == "/" {
            path
        } else {
            &path[self.prefix.len()..]
        };
        match (to, rest) {
            ("/", "") => "/".into(),
            ("/", rest) => rest.into(),
            (to, rest) => format!("{to}{rest}").into(),
        }
    }
}

/// Routing table.
#[derive(Debug, Default)]
pub struct Router {
    routes: Vec<Route>,
}

impl Router {
    /// Builds the routing table. `pool` resolves a pool name (validated by the config loader).
    ///
    /// # Errors
    /// Returns an error if the `SecLang` rules or scoring policy of a route are invalid.
    pub fn new<'a>(
        routes: impl IntoIterator<Item = &'a RouteConfig>,
        pool: impl Fn(&str) -> Arc<Pool>,
    ) -> Result<Self, String> {
        let routes = routes
            .into_iter()
            .map(|r| {
                let id: Arc<str> = match &r.version {
                    Some(v) => format!(
                        "{}{}@v{}",
                        r.host.as_deref().unwrap_or("*"),
                        r.prefix,
                        v.name
                    ),
                    None => format!("{}{}", r.host.as_deref().unwrap_or("*"), r.prefix),
                }
                .into();
                let rate_limits = r
                    .rate_limits
                    .iter()
                    .map(|l| {
                        let rule_id = format!(
                            "{id}|{}|{}/{}",
                            l.key.as_str(),
                            l.requests,
                            l.window_seconds
                        );
                        (Arc::from(rule_id), *l)
                    })
                    .collect();
                let quotas = r
                    .quotas
                    .iter()
                    .enumerate()
                    .map(|(i, q)| (Arc::from(format!("{id}#q{i}")), *q))
                    .collect();
                let crs = r
                    .crs
                    .as_ref()
                    .map(RouteCrs::compile)
                    .transpose()
                    .map_err(|err| format!("CRS for route {id}: {err}"))?;
                let wasm_plugins = r
                    .wasm_plugins
                    .iter()
                    .map(|p| crate::wasm::CompiledPlugin::compile(p).map(Arc::new))
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(|err| format!("WASM plugins for route {id}: {err}"))?;
                let bucket = r
                    .bucket
                    .as_ref()
                    .map(crate::bucket::PublicBucket::new)
                    .transpose()
                    .map_err(|err| format!("bucket of route {id}: {err}"))?;
                Ok(Route {
                    id,
                    rate_limits,
                    quotas,
                    max_body_bytes: r.max_body_bytes,
                    schema: r.schema.clone(),
                    crs,
                    version: r.version.clone(),
                    timeout: r.timeout_ms.map(std::time::Duration::from_millis),
                    retries: r.retries.clone(),
                    rewrite: r.rewrite.as_ref().map(crate::transform::Rewrite::new),
                    cors: r
                        .cors
                        .as_ref()
                        .map(|c| Arc::new(crate::transform::Cors::new(c))),
                    websockets: r.websockets,
                    region: r.region.clone(),
                    waiting_room: r.waiting_room.clone(),
                    cache: r.cache.clone(),
                    wasm_plugins,
                    bucket,
                    bucket_cors: r
                        .bucket_cors
                        .iter()
                        .map(|b| {
                            (
                                b.bucket.clone(),
                                Arc::new(crate::transform::Cors::new(&b.cors)),
                            )
                        })
                        .collect(),
                    host: HostMatch::parse(r.host.as_deref()),
                    prefix: r.prefix.clone(),
                    pool: pool(&r.pool),
                    strip_prefix: r.strip_prefix,
                    access: r.access.clone(),
                    tenant: r.tenant.clone(),
                    api: r.api.clone(),
                })
            })
            .collect::<Result<_, String>>()?;
        Ok(Self { routes })
    }

    /// Finds the route for a normalized host (lower case, without port) and a request path on the
    /// default path (unversioned routes and stable versions).
    #[must_use]
    pub fn find(&self, host: Option<&str>, path: &str) -> Option<&Route> {
        self.select(host, path, None).map(|m| m.route)
    }

    /// Resolves the owning tenant for a normalized host (used by `/.well-known/opngw/csp-report`),
    /// preferring exact host matches, then longest wildcard, then any-host routes.
    #[must_use]
    pub fn tenant_for_host(&self, host: Option<&str>) -> Option<&str> {
        self.routes
            .iter()
            .filter_map(|r| Some((r.host.rank(host)?, r.tenant.as_deref()?)))
            .max_by_key(|(rank, _)| *rank)
            .map(|(_, tenant)| tenant)
    }

    /// Finds the most specific Zero Trust route matching `host` (for session exchange at
    /// `/.well-known/opngw/zt/session`).
    #[must_use]
    pub fn zero_trust_for_host(
        &self,
        host: Option<&str>,
    ) -> Option<(&Route, &opngw_core::auth::ZeroTrustRule)> {
        self.routes
            .iter()
            .filter_map(|r| {
                let zt = r.access.zero_trust.as_ref()?;
                Some((r.host.rank(host)?, (r, zt)))
            })
            .max_by_key(|(rank, _)| *rank)
            .map(|(_, hit)| hit)
    }

    /// Chooses the route for a request (ADR-0028): a version named in the path (`/v2/…`) or in the
    /// `api-version` query / `Api-Version` header (`requested`), otherwise unversioned routes and
    /// stable versions.
    #[must_use]
    pub fn select(
        &self,
        host: Option<&str>,
        path: &str,
        requested: Option<&str>,
    ) -> Option<Match<'_>> {
        if let Some(rest) = path.strip_prefix("/v") {
            let end = rest.find('/').unwrap_or(rest.len());
            let name = &rest[..end];
            if is_version_name(name) {
                let offset = 2 + end;
                let sub = if offset == path.len() {
                    "/"
                } else {
                    &path[offset..]
                };
                if let Some(route) = self.best(host, sub, |r| has_version(r, name)) {
                    return Some(Match { route, offset });
                }
            }
        }
        if let Some(name) = requested
            && let Some(route) = self.best(host, path, |r| has_version(r, name))
        {
            return Some(Match { route, offset: 0 });
        }
        self.best(host, path, |r| {
            r.version
                .as_ref()
                .is_none_or(|v| v.status == VersionStatus::Stable)
        })
        .map(|route| Match { route, offset: 0 })
    }

    fn best(
        &self,
        host: Option<&str>,
        path: &str,
        keep: impl Fn(&Route) -> bool,
    ) -> Option<&Route> {
        self.routes
            .iter()
            .filter(|r| keep(r) && prefix_matches(&r.prefix, path))
            .filter_map(|r| r.host.rank(host).map(|rank| ((rank, r.prefix.len()), r)))
            .max_by_key(|(key, _)| *key)
            .map(|(_, r)| r)
    }
}

fn has_version(route: &Route, name: &str) -> bool {
    route.version.as_ref().is_some_and(|v| v.name == name)
}

fn prefix_matches(prefix: &str, path: &str) -> bool {
    prefix == "/"
        || path
            .strip_prefix(prefix)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

/// Extracts the host from an authority or `Host` header value: lower case, without port and
/// trailing dot. Returns `None` for empty or malformed values.
#[must_use]
pub fn normalize_request_host(value: &str) -> Option<String> {
    let host = if let Some(rest) = value.strip_prefix('[') {
        // IPv6 literal: [::1]:8443
        &value[..=rest.find(']')? + 1]
    } else {
        value.rsplit_once(':').map_or(value, |(h, port)| {
            if port.bytes().all(|b| b.is_ascii_digit()) {
                h
            } else {
                value
            }
        })
    };
    let host = host.strip_suffix('.').unwrap_or(host);
    (!host.is_empty() && !host.contains(['/', '@', ' '])).then(|| host.to_ascii_lowercase())
}

/// Rejects request paths that could be interpreted differently by the target than by the router:
/// dot segments, encoded slashes, dots or backslashes, and paths not starting with `/`.
#[must_use]
pub fn is_safe_path(path: &str) -> bool {
    if !path.starts_with('/') || path.contains('\\') {
        return false;
    }
    let lower = path.to_ascii_lowercase();
    if ["%2f", "%2e", "%5c", "%00"]
        .iter()
        .any(|p| lower.contains(p))
    {
        return false;
    }
    path.split('/').all(|seg| seg != "." && seg != "..")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn route(host: Option<&str>, prefix: &str, pool: &str) -> RouteConfig {
        RouteConfig {
            host: host.map(str::to_owned),
            prefix: prefix.to_owned(),
            pool: pool.to_owned(),
            strip_prefix: false,
            access: RouteAccess::default(),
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
        }
    }

    fn router(routes: &[RouteConfig]) -> Router {
        Router::new(routes, |name| {
            Arc::new(Pool::new(name, &["127.0.0.1:1".to_owned()]))
        })
        .unwrap()
    }

    fn pool_of(router: &Router, host: Option<&str>, path: &str) -> Option<String> {
        router.find(host, path).map(|r| r.pool.name().to_owned())
    }

    #[test]
    fn longest_prefix_on_segment_boundary() {
        let r = router(&[
            route(None, "/", "root"),
            route(None, "/auth", "auth"),
            route(None, "/auth/admin", "admin"),
        ]);
        assert_eq!(pool_of(&r, None, "/auth").as_deref(), Some("auth"));
        assert_eq!(pool_of(&r, None, "/auth/login").as_deref(), Some("auth"));
        assert_eq!(pool_of(&r, None, "/authx").as_deref(), Some("root"));
        assert_eq!(pool_of(&r, None, "/auth/admin/x").as_deref(), Some("admin"));
        assert_eq!(pool_of(&r, None, "/other").as_deref(), Some("root"));
    }

    #[test]
    fn host_specificity() {
        let r = router(&[
            route(None, "/", "any"),
            route(Some("*.example.com"), "/", "wild"),
            route(Some("*.eu.example.com"), "/", "wild-eu"),
            route(Some("api.example.com"), "/", "exact"),
        ]);
        let host = |h| pool_of(&r, Some(h), "/x");
        assert_eq!(host("api.example.com").as_deref(), Some("exact"));
        assert_eq!(host("www.example.com").as_deref(), Some("wild"));
        assert_eq!(host("a.eu.example.com").as_deref(), Some("wild-eu"));
        assert_eq!(host("example.com").as_deref(), Some("any"));
        assert_eq!(pool_of(&r, None, "/x").as_deref(), Some("any"));
    }

    #[test]
    fn versions_by_path_header_and_default() {
        let version = |name: &str, status| RouteVersion {
            api: String::new(),
            name: name.into(),
            status,
            deprecated_at: None,
            sunset_at: None,
            link: None,
        };
        let mut v1 = route(None, "/users", "one");
        v1.version = Some(version("1", VersionStatus::Stable));
        let mut v2 = route(None, "/users", "two");
        v2.version = Some(version("2", VersionStatus::Beta));
        let other = route(None, "/v2", "plain");
        let router = router(&[v1, v2, other]);
        let pick = |path: &str, header: Option<&str>| {
            router
                .select(None, path, header)
                .map(|m| (m.route.pool.name().to_owned(), m.path(path).to_owned()))
        };
        // Default path: the stable version; beta only when selected.
        assert_eq!(
            pick("/users/7", None),
            Some(("one".into(), "/users/7".into()))
        );
        assert_eq!(
            pick("/v2/users/7", None),
            Some(("two".into(), "/users/7".into()))
        );
        assert_eq!(
            pick("/v1/users", None),
            Some(("one".into(), "/users".into()))
        );
        assert_eq!(
            pick("/users/7", Some("2")),
            Some(("two".into(), "/users/7".into()))
        );
        // Unknown versions fall back to ordinary routes (a real `/v2` prefix still works).
        assert_eq!(
            pick("/v2/other", None),
            Some(("plain".into(), "/v2/other".into()))
        );
        assert_eq!(
            pick("/users/7", Some("9")),
            Some(("one".into(), "/users/7".into()))
        );
        assert_eq!(
            router
                .find(None, "/users")
                .map(|r| r.id.to_string())
                .as_deref(),
            Some("*/users@v1")
        );
    }

    #[test]
    fn no_match() {
        let r = router(&[route(Some("api.example.com"), "/users", "users")]);
        assert!(r.find(Some("api.example.com"), "/orders").is_none());
        assert!(r.find(Some("other.com"), "/users").is_none());
    }

    #[test]
    fn strip_prefix() {
        let mut cfg = route(None, "/auth", "auth");
        cfg.strip_prefix = true;
        let r = router(&[cfg]);
        let route = r.find(None, "/auth/login").unwrap();
        assert_eq!(route.upstream_path("/auth/login"), "/login");
        assert_eq!(route.upstream_path("/auth"), "/");
    }

    #[test]
    fn rewrite_prefix() {
        let rewrite = |prefix: &str, to: &str| {
            let mut cfg = route(None, prefix, "p");
            cfg.rewrite = Some(opngw_core::transform::RewriteConfig {
                prefix: Some(to.to_owned()),
                ..Default::default()
            });
            router(&[cfg])
        };
        let r = rewrite("/api", "/internal/v1");
        let route = r.find(None, "/api/users").unwrap();
        assert_eq!(route.upstream_path("/api/users"), "/internal/v1/users");
        assert_eq!(route.upstream_path("/api"), "/internal/v1");
        let r = rewrite("/", "/app");
        assert_eq!(r.find(None, "/x").unwrap().upstream_path("/x"), "/app/x");
        let r = rewrite("/old", "/");
        assert_eq!(
            r.find(None, "/old/a").unwrap().upstream_path("/old/a"),
            "/a"
        );
    }

    #[test]
    fn request_host_normalization() {
        assert_eq!(
            normalize_request_host("API.example.com:8443").as_deref(),
            Some("api.example.com")
        );
        assert_eq!(
            normalize_request_host("example.com.").as_deref(),
            Some("example.com")
        );
        assert_eq!(
            normalize_request_host("[::1]:8443").as_deref(),
            Some("[::1]")
        );
        assert_eq!(normalize_request_host(""), None);
        assert_eq!(normalize_request_host("[::1"), None);
        assert_eq!(normalize_request_host("user@host"), None);
    }

    #[test]
    fn safe_paths() {
        assert!(is_safe_path("/users/42"));
        assert!(is_safe_path("/a.b/c..d"));
        for bad in [
            "users",
            "/a/../b",
            "/a/./b",
            "/a/%2e%2e/b",
            "/a%2Fb",
            "/a\\b",
            "/a%00",
        ] {
            assert!(!is_safe_path(bad), "{bad}");
        }
    }
}
