//! Rewrites and CORS of a route (ADR-0030).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// Changes to a request before it is forwarded and to the target's response.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RewriteConfig {
    /// Replaces the route prefix before forwarding: prefix `/api` with `prefix = "/v1"` sends
    /// `/api/users` as `/v1/users`. Not combined with `strip_prefix` (which is `prefix = "/"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prefix: Option<String>,
    /// Headers of the forwarded request.
    #[serde(default, skip_serializing_if = "HeaderRewrite::is_empty")]
    pub request_headers: HeaderRewrite,
    /// Headers of the target's response.
    #[serde(default, skip_serializing_if = "HeaderRewrite::is_empty")]
    pub response_headers: HeaderRewrite,
}

/// Headers to set (replacing existing values) and to remove.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HeaderRewrite {
    /// Name → value; replaces all values of the header.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub set: BTreeMap<String, String>,
    /// Names to remove.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub remove: Vec<String>,
}

impl HeaderRewrite {
    /// Whether nothing is changed.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.set.is_empty() && self.remove.is_empty()
    }
}

/// Cross-origin resource sharing: the gateway answers preflight requests itself and adds the
/// `Access-Control-*` headers to every response of the route, its own rejections included.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CorsConfig {
    /// Allowed origins: `https://app.example.com`, `https://*.example.com` (any subdomain) or `*`
    /// (any origin, not with `credentials`).
    pub origins: Vec<String>,
    /// Allowed methods.
    #[serde(default = "default_cors_methods")]
    pub methods: Vec<String>,
    /// Allowed request headers beyond the CORS-safelisted ones; `*` allows every header.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub headers: Vec<String>,
    /// Response headers scripts may read beyond the safelisted ones.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub expose_headers: Vec<String>,
    /// Allow cookies and `Authorization` (`Access-Control-Allow-Credentials: true`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub credentials: bool,
    /// How long browsers may cache a preflight result (0–86400 s).
    #[serde(default = "default_cors_max_age")]
    pub max_age_seconds: u32,
}

fn default_cors_methods() -> Vec<String> {
    ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"]
        .map(str::to_owned)
        .to_vec()
}
const fn default_cors_max_age() -> u32 {
    600
}

/// Most headers per list.
const MAX_HEADERS: usize = 32;
/// Longest header value.
const MAX_VALUE: usize = 4096;

/// Headers that apply to one connection or that the gateway owns; never rewritten.
const PROTECTED: [&str; 13] = [
    "connection",
    "keep-alive",
    "proxy-connection",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "content-length",
    "host",
    "x-request-id",
    "x-forwarded-for",
];

/// Whether `name` is a valid header name (RFC 9110 token).
#[must_use]
pub fn is_header_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

fn is_header_value(value: &str) -> bool {
    value.len() <= MAX_VALUE
        && value
            .bytes()
            .all(|b| b == b'\t' || (b' '..=b'~').contains(&b))
}

fn check_rewrite_names(what: &str, rewrite: &HeaderRewrite) -> Result<(), String> {
    if rewrite.set.len() + rewrite.remove.len() > MAX_HEADERS {
        return Err(format!("{what}: at most {MAX_HEADERS} headers"));
    }
    for name in rewrite.set.keys().chain(&rewrite.remove) {
        let lower = name.to_ascii_lowercase();
        if !is_header_name(name) {
            return Err(format!("{what}: invalid header name {name:?}"));
        }
        if PROTECTED.contains(&lower.as_str())
            || lower.starts_with("x-opngw-")
            || lower.starts_with("access-control-")
        {
            return Err(format!("{what}: header {name:?} cannot be rewritten"));
        }
    }
    if let Some((name, _)) = rewrite.set.iter().find(|(_, v)| !is_header_value(v)) {
        return Err(format!("{what}: invalid value for {name:?}"));
    }
    Ok(())
}

/// Checks a route's rewrites.
///
/// # Errors
///
/// Returns a message for an invalid prefix or header.
pub fn validate_rewrite(rewrite: &RewriteConfig, strip_prefix: bool) -> Result<(), String> {
    if let Some(prefix) = &rewrite.prefix {
        if strip_prefix {
            return Err("rewrite.prefix and strip_prefix exclude each other".to_owned());
        }
        if crate::config::normalize_prefix(prefix).as_deref() != Some(prefix.as_str()) {
            return Err(
                "rewrite.prefix must start with '/', without a trailing slash, '?', '#', '//' or dot segments"
                    .to_owned(),
            );
        }
    }
    check_rewrite_names("rewrite.request_headers", &rewrite.request_headers)?;
    check_rewrite_names("rewrite.response_headers", &rewrite.response_headers)
}

/// Whether `origin` is a valid origin pattern: `scheme://host[:port]`, optionally with `*.` as the
/// first host label.
fn is_origin_pattern(origin: &str) -> bool {
    let Some((scheme, rest)) = origin.split_once("://") else {
        return false;
    };
    if !matches!(scheme, "http" | "https") || rest.is_empty() {
        return false;
    }
    let (host, port) = match rest.rsplit_once(':') {
        Some((host, port)) => (host, Some(port)),
        None => (rest, None),
    };
    port.is_none_or(|p| !p.is_empty() && p.len() <= 5 && p.bytes().all(|b| b.is_ascii_digit()))
        && crate::config::normalize_host(host).as_deref() == Some(host)
}

/// Checks a route's CORS settings.
///
/// # Errors
///
/// Returns a message for an invalid origin, method or header, or `*` with credentials.
pub fn validate_cors(cors: &CorsConfig) -> Result<(), String> {
    if cors.origins.is_empty() || cors.origins.len() > MAX_HEADERS {
        return Err(format!("cors.origins: 1–{MAX_HEADERS} origins"));
    }
    let any = cors.origins.iter().any(|o| o == "*");
    if any && cors.origins.len() > 1 {
        return Err("cors.origins: '*' must be the only origin".to_owned());
    }
    if any && cors.credentials {
        return Err("cors: credentials cannot be allowed for every origin ('*')".to_owned());
    }
    if let Some(bad) = cors
        .origins
        .iter()
        .find(|o| *o != "*" && !is_origin_pattern(o))
    {
        return Err(format!(
            "cors.origins: {bad:?} must be scheme://host[:port] in lower case"
        ));
    }
    if cors.methods.is_empty()
        || cors.methods.len() > MAX_HEADERS
        || cors
            .methods
            .iter()
            .any(|m| !is_header_name(m) || m.bytes().any(|b| b.is_ascii_lowercase()))
    {
        return Err("cors.methods: 1–32 upper-case methods".to_owned());
    }
    for (what, names) in [
        ("cors.headers", &cors.headers),
        ("cors.expose_headers", &cors.expose_headers),
    ] {
        if names.len() > MAX_HEADERS {
            return Err(format!("{what}: at most {MAX_HEADERS} headers"));
        }
        if let Some(bad) = names.iter().find(|n| *n != "*" && !is_header_name(n)) {
            return Err(format!("{what}: invalid header name {bad:?}"));
        }
    }
    if cors.max_age_seconds > 86_400 {
        return Err("cors.max_age_seconds must be at most 86400".to_owned());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cors(origins: &[&str]) -> CorsConfig {
        CorsConfig {
            origins: origins.iter().map(|o| (*o).to_owned()).collect(),
            methods: default_cors_methods(),
            headers: Vec::new(),
            expose_headers: Vec::new(),
            credentials: false,
            max_age_seconds: 600,
        }
    }

    #[test]
    fn origins() {
        assert!(validate_cors(&cors(&["https://app.example.com"])).is_ok());
        assert!(validate_cors(&cors(&["https://*.example.com", "http://localhost:3000"])).is_ok());
        assert!(validate_cors(&cors(&["*"])).is_ok());
        for bad in [
            "app.example.com",
            "https://app.example.com/",
            "https://App.example.com",
            "ftp://x.example.com",
            "https://x.example.com:",
            "https://a.*.example.com",
        ] {
            assert!(validate_cors(&cors(&[bad])).is_err(), "{bad}");
        }
        assert!(validate_cors(&cors(&["*", "https://a.example.com"])).is_err());
        let mut any = cors(&["*"]);
        any.credentials = true;
        assert!(validate_cors(&any).is_err());
    }

    #[test]
    fn methods_and_headers() {
        let mut c = cors(&["*"]);
        c.methods = vec!["get".into()];
        assert!(validate_cors(&c).is_err());
        c.methods = vec!["GET".into()];
        c.headers = vec!["*".into(), "x-api-key".into()];
        assert!(validate_cors(&c).is_ok());
        c.expose_headers = vec!["bad header".into()];
        assert!(validate_cors(&c).is_err());
    }

    #[test]
    fn rewrites() {
        let mut r = RewriteConfig {
            prefix: Some("/v1".into()),
            ..RewriteConfig::default()
        };
        assert!(validate_rewrite(&r, false).is_ok());
        assert!(validate_rewrite(&r, true).is_err(), "excludes strip_prefix");
        r.prefix = Some("/v1/".into());
        assert!(validate_rewrite(&r, false).is_err());
        r.prefix = None;
        r.request_headers
            .set
            .insert("X-Tenant".into(), "acme".into());
        r.response_headers.remove.push("server".into());
        assert!(validate_rewrite(&r, false).is_ok());
        for bad in ["Host", "X-Opngw-Identity", "transfer-encoding", "bad name"] {
            let mut r = RewriteConfig::default();
            r.request_headers.remove.push(bad.into());
            assert!(validate_rewrite(&r, false).is_err(), "{bad}");
        }
        r.request_headers
            .set
            .insert("x-a".into(), "line\r\nbreak".into());
        assert!(validate_rewrite(&r, false).is_err());
    }
}
