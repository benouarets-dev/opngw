//! Header rewrites and CORS of a route (ADR-0030), compiled once per configuration.

use http::header::{self, HeaderMap, HeaderName, HeaderValue};
use http::{Method, Response, StatusCode};
use opngw_core::transform::{CorsConfig, HeaderRewrite};

use crate::proxy::{Body, full};

/// Headers to set and remove, parsed.
#[derive(Debug, Default)]
pub struct HeaderEdits {
    set: Vec<(HeaderName, HeaderValue)>,
    remove: Vec<HeaderName>,
}

impl HeaderEdits {
    /// Parses validated settings; invalid entries are skipped.
    #[must_use]
    pub fn new(rewrite: &HeaderRewrite) -> Self {
        Self {
            set: rewrite
                .set
                .iter()
                .filter_map(|(name, value)| {
                    Some((
                        HeaderName::try_from(name.as_str()).ok()?,
                        HeaderValue::try_from(value.as_str()).ok()?,
                    ))
                })
                .collect(),
            remove: rewrite
                .remove
                .iter()
                .filter_map(|name| HeaderName::try_from(name.as_str()).ok())
                .collect(),
        }
    }

    /// Removes, then sets.
    pub fn apply(&self, headers: &mut HeaderMap) {
        for name in &self.remove {
            headers.remove(name);
        }
        for (name, value) in &self.set {
            headers.insert(name.clone(), value.clone());
        }
    }
}

/// Rewrites of a route.
#[derive(Debug, Default)]
pub struct Rewrite {
    /// Replacement of the route prefix.
    pub prefix: Option<String>,
    /// Request headers.
    pub request: HeaderEdits,
    /// Response headers.
    pub response: HeaderEdits,
}

impl Rewrite {
    /// Compiles validated settings.
    #[must_use]
    pub fn new(config: &opngw_core::transform::RewriteConfig) -> Self {
        Self {
            prefix: config.prefix.clone(),
            request: HeaderEdits::new(&config.request_headers),
            response: HeaderEdits::new(&config.response_headers),
        }
    }
}

enum Origins {
    Any,
    /// Exact origins and `scheme://` + `.suffix` pairs of wildcard patterns.
    List {
        exact: Vec<String>,
        suffixes: Vec<(String, String)>,
    },
}

/// Request headers a preflight may ask for.
enum AllowHeaders {
    /// Only CORS-safelisted headers.
    Safelisted,
    /// Every header (`*`): the requested ones are echoed.
    Any,
    /// The safelisted ones and this list.
    List(HeaderValue),
}

/// CORS of a route.
pub struct Cors {
    origins: Origins,
    methods: HeaderValue,
    method_list: Vec<Method>,
    headers: AllowHeaders,
    header_list: Vec<String>,
    expose: Option<HeaderValue>,
    credentials: bool,
    max_age: HeaderValue,
}

impl std::fmt::Debug for Cors {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Cors")
            .field("methods", &self.methods)
            .field("credentials", &self.credentials)
            .finish_non_exhaustive()
    }
}

fn join(items: &[String]) -> Option<HeaderValue> {
    (!items.is_empty())
        .then(|| HeaderValue::try_from(items.join(", ")).ok())
        .flatten()
}

impl Cors {
    /// Compiles validated settings.
    #[must_use]
    pub fn new(config: &CorsConfig) -> Self {
        let origins = if config.origins.iter().any(|o| o == "*") {
            Origins::Any
        } else {
            let (patterns, exact): (Vec<_>, Vec<_>) =
                config.origins.iter().partition(|o| o.contains("://*."));
            Origins::List {
                exact: exact.into_iter().cloned().collect(),
                suffixes: patterns
                    .iter()
                    .filter_map(|p| {
                        let (scheme, rest) = p.split_once("://*")?;
                        Some((format!("{scheme}://"), rest.to_owned()))
                    })
                    .collect(),
            }
        };
        let headers = if config.headers.iter().any(|h| h == "*") {
            AllowHeaders::Any
        } else {
            join(&config.headers).map_or(AllowHeaders::Safelisted, AllowHeaders::List)
        };
        Self {
            origins,
            methods: join(&config.methods).unwrap_or(HeaderValue::from_static("GET")),
            method_list: config
                .methods
                .iter()
                .filter_map(|m| Method::from_bytes(m.as_bytes()).ok())
                .collect(),
            headers,
            header_list: config
                .headers
                .iter()
                .map(|h| h.to_ascii_lowercase())
                .collect(),
            expose: join(&config.expose_headers),
            credentials: config.credentials,
            max_age: HeaderValue::from(config.max_age_seconds),
        }
    }

    /// The `Access-Control-Allow-Origin` value for a request's `Origin`, if it is allowed.
    #[must_use]
    pub fn allow(&self, origin: &HeaderValue) -> Option<HeaderValue> {
        match &self.origins {
            // With `*`, credentials are never allowed, so the wildcard answer is enough.
            Origins::Any => Some(HeaderValue::from_static("*")),
            Origins::List { exact, suffixes } => {
                let text = origin.to_str().ok()?;
                let allowed = exact.iter().any(|o| o == text)
                    || suffixes.iter().any(|(scheme, suffix)| {
                        text.strip_prefix(scheme.as_str())
                            .and_then(|host| host.strip_suffix(suffix.as_str()))
                            .is_some_and(|label| {
                                !label.is_empty() && !label.contains(['.', ':', '/'])
                            })
                    });
                allowed.then(|| origin.clone())
            }
        }
    }

    /// Adds the headers of an actual (non-preflight) response; `allowed` comes from [`Self::allow`].
    pub fn decorate(&self, headers: &mut HeaderMap, allowed: HeaderValue) {
        strip_cors(headers);
        headers.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, allowed);
        if self.credentials {
            headers.insert(
                header::ACCESS_CONTROL_ALLOW_CREDENTIALS,
                HeaderValue::from_static("true"),
            );
        }
        if let Some(expose) = &self.expose {
            headers.insert(header::ACCESS_CONTROL_EXPOSE_HEADERS, expose.clone());
        }
        if !matches!(self.origins, Origins::Any) {
            headers.append(header::VARY, HeaderValue::from_static("Origin"));
        }
    }

    /// Answers a preflight request: `204` with the allowed methods and headers, or `204` without
    /// CORS headers (the browser then blocks the request) if origin, method or a header is not
    /// allowed.
    #[must_use]
    pub fn preflight(&self, request: &HeaderMap) -> Response<Body> {
        let mut response = Response::new(full(""));
        *response.status_mut() = StatusCode::NO_CONTENT;
        let headers = response.headers_mut();
        headers.insert(
            header::VARY,
            HeaderValue::from_static(
                "Origin, Access-Control-Request-Method, Access-Control-Request-Headers",
            ),
        );
        let allowed = request
            .get(header::ORIGIN)
            .and_then(|origin| self.allow(origin));
        let method_ok = request
            .get(header::ACCESS_CONTROL_REQUEST_METHOD)
            .and_then(|m| Method::from_bytes(m.as_bytes()).ok())
            .is_some_and(|m| self.method_list.contains(&m));
        let requested = request.get(header::ACCESS_CONTROL_REQUEST_HEADERS);
        let headers_ok = requested.is_none_or(|value| self.headers_allowed(value));
        let Some(allowed) = allowed.filter(|_| method_ok && headers_ok) else {
            return response;
        };
        headers.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, allowed);
        headers.insert(header::ACCESS_CONTROL_ALLOW_METHODS, self.methods.clone());
        match (&self.headers, requested) {
            (AllowHeaders::Any, Some(requested)) => {
                headers.insert(header::ACCESS_CONTROL_ALLOW_HEADERS, requested.clone());
            }
            (AllowHeaders::List(list), Some(_)) => {
                headers.insert(header::ACCESS_CONTROL_ALLOW_HEADERS, list.clone());
            }
            _ => {}
        }
        if self.credentials {
            headers.insert(
                header::ACCESS_CONTROL_ALLOW_CREDENTIALS,
                HeaderValue::from_static("true"),
            );
        }
        headers.insert(header::ACCESS_CONTROL_MAX_AGE, self.max_age.clone());
        response
    }

    fn headers_allowed(&self, requested: &HeaderValue) -> bool {
        let Ok(text) = requested.to_str() else {
            return false;
        };
        match &self.headers {
            AllowHeaders::Any => true,
            AllowHeaders::Safelisted | AllowHeaders::List(_) => text
                .split(',')
                .map(|h| h.trim().to_ascii_lowercase())
                .filter(|h| !h.is_empty())
                .all(|h| is_safelisted(&h) || self.header_list.contains(&h)),
        }
    }
}

/// Request headers browsers send without asking (Fetch standard, CORS-safelisted).
fn is_safelisted(name: &str) -> bool {
    matches!(
        name,
        "accept" | "accept-language" | "content-language" | "content-type" | "range"
    )
}

/// Whether a request is a CORS preflight.
#[must_use]
pub fn is_preflight(method: &Method, headers: &HeaderMap) -> bool {
    method == Method::OPTIONS
        && headers.contains_key(header::ORIGIN)
        && headers.contains_key(header::ACCESS_CONTROL_REQUEST_METHOD)
}

/// Removes `Access-Control-*` headers of the target: the gateway's CORS settings apply.
fn strip_cors(headers: &mut HeaderMap) {
    let names: Vec<HeaderName> = headers
        .keys()
        .filter(|n| n.as_str().starts_with("access-control-"))
        .cloned()
        .collect();
    for name in names {
        headers.remove(name);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cors(origins: &[&str], headers: &[&str], credentials: bool) -> Cors {
        Cors::new(&CorsConfig {
            origins: origins.iter().map(|o| (*o).to_owned()).collect(),
            methods: vec!["GET".into(), "POST".into()],
            headers: headers.iter().map(|o| (*o).to_owned()).collect(),
            expose_headers: vec!["x-total".into()],
            credentials,
            max_age_seconds: 600,
        })
    }

    fn preflight(cors: &Cors, origin: &str, method: &str, headers: Option<&str>) -> HeaderMap {
        let mut request = HeaderMap::new();
        request.insert(header::ORIGIN, HeaderValue::from_str(origin).unwrap());
        request.insert(
            header::ACCESS_CONTROL_REQUEST_METHOD,
            HeaderValue::from_str(method).unwrap(),
        );
        if let Some(h) = headers {
            request.insert(
                header::ACCESS_CONTROL_REQUEST_HEADERS,
                HeaderValue::from_str(h).unwrap(),
            );
        }
        cors.preflight(&request).headers().clone()
    }

    #[test]
    fn origin_patterns() {
        let c = cors(
            &["https://app.example.com", "https://*.example.org"],
            &[],
            true,
        );
        let allow = |o: &str| c.allow(&HeaderValue::from_str(o).unwrap());
        assert!(allow("https://app.example.com").is_some());
        assert!(allow("https://a.example.org").is_some());
        assert!(allow("https://example.org").is_none());
        assert!(allow("https://a.b.example.org").is_none());
        assert!(allow("http://a.example.org").is_none());
        assert!(allow("https://evil.com").is_none());
        assert!(allow("https://app.example.com.evil.com").is_none());
        let any = cors(&["*"], &[], false);
        assert_eq!(
            any.allow(&HeaderValue::from_static("https://x.dev"))
                .unwrap(),
            "*"
        );
    }

    #[test]
    fn preflights() {
        let c = cors(&["https://app.example.com"], &["x-api-key"], true);
        let ok = preflight(
            &c,
            "https://app.example.com",
            "POST",
            Some("X-Api-Key, content-type"),
        );
        assert_eq!(
            ok[header::ACCESS_CONTROL_ALLOW_ORIGIN],
            "https://app.example.com"
        );
        assert_eq!(ok[header::ACCESS_CONTROL_ALLOW_METHODS], "GET, POST");
        assert_eq!(ok[header::ACCESS_CONTROL_ALLOW_HEADERS], "x-api-key");
        assert_eq!(ok[header::ACCESS_CONTROL_ALLOW_CREDENTIALS], "true");
        assert_eq!(ok[header::ACCESS_CONTROL_MAX_AGE], "600");
        for (origin, method, headers) in [
            ("https://evil.com", "POST", None),
            ("https://app.example.com", "DELETE", None),
            ("https://app.example.com", "GET", Some("x-secret")),
        ] {
            let denied = preflight(&c, origin, method, headers);
            assert!(!denied.contains_key(header::ACCESS_CONTROL_ALLOW_ORIGIN));
        }
        let any_header = cors(&["*"], &["*"], false);
        let ok = preflight(&any_header, "https://x.dev", "GET", Some("x-whatever"));
        assert_eq!(ok[header::ACCESS_CONTROL_ALLOW_HEADERS], "x-whatever");
    }

    #[test]
    fn responses_carry_the_gateway_settings() {
        let c = cors(&["https://app.example.com"], &[], false);
        let mut headers = HeaderMap::new();
        headers.insert(
            header::ACCESS_CONTROL_ALLOW_ORIGIN,
            HeaderValue::from_static("*"),
        );
        let origin = HeaderValue::from_static("https://app.example.com");
        c.decorate(&mut headers, c.allow(&origin).unwrap());
        assert_eq!(
            headers[header::ACCESS_CONTROL_ALLOW_ORIGIN],
            "https://app.example.com"
        );
        assert_eq!(headers[header::ACCESS_CONTROL_EXPOSE_HEADERS], "x-total");
        assert_eq!(headers[header::VARY], "Origin");
        assert!(!headers.contains_key(header::ACCESS_CONTROL_ALLOW_CREDENTIALS));
    }

    #[test]
    fn header_edits() {
        let mut rewrite = HeaderRewrite::default();
        rewrite.set.insert("x-tenant".into(), "acme".into());
        rewrite.remove.push("server".into());
        let edits = HeaderEdits::new(&rewrite);
        let mut headers = HeaderMap::new();
        headers.insert("server", HeaderValue::from_static("nginx"));
        headers.insert("x-tenant", HeaderValue::from_static("spoofed"));
        edits.apply(&mut headers);
        assert!(!headers.contains_key("server"));
        assert_eq!(headers["x-tenant"], "acme");
    }
}
