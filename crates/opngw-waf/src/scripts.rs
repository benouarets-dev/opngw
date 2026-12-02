//! Client-side script monitoring: CSP report parsing, report-only header generation, and passive
//! HTML `<script>` inventory extraction (PLAN §9.1 Page Shield counterpart, M11).
//!
//! Pure, bounded, privacy-minimized: strips query strings and fragments from every observed
//! script/document URL so tokens or personal data in URLs are never retained.

use std::sync::LazyLock;

use regex::Regex;
use serde_json::Value;

/// Well-known gateway path that collects browser CSP violation reports.
pub const CSP_REPORT_PATH: &str = "/.well-known/opngw/csp-report";

/// Maximum CSP report request body accepted by the collector (64 KiB).
pub const MAX_REPORT_BODY_BYTES: usize = 64 * 1024;

/// Maximum violations accepted from one Reporting API batch.
pub const MAX_REPORTS_PER_BATCH: usize = 32;

/// Maximum `<script>` tags extracted from one HTML response.
pub const MAX_SCRIPTS_PER_PAGE: usize = 128;

/// Error returned when parsing a browser CSP report payload.
#[derive(Debug, thiserror::Error)]
pub enum ReportError {
    /// Payload exceeded [`MAX_REPORT_BODY_BYTES`].
    #[error("CSP report exceeds {MAX_REPORT_BODY_BYTES} bytes")]
    TooLarge,
    /// Payload was not valid JSON or did not match CSP report formats.
    #[error("invalid CSP report JSON")]
    InvalidJson,
}

/// One parsed, URL-sanitized CSP violation report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CspViolation {
    /// Sanitized page URL (`scheme://host/path`, query & fragment stripped).
    pub document_uri: String,
    /// Violated or effective directive (e.g. `script-src`, `script-src-elem`).
    pub directive: String,
    /// Sanitized blocked resource URL (or `inline` / `eval` / `data`).
    pub blocked_uri: String,
    /// Sanitized source script file, if reported.
    pub source_file: String,
    /// Source line number, if reported.
    pub line_number: u32,
}

/// One external `<script>` reference passively discovered in an HTML response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObservedScript {
    /// Sanitized script URL (`scheme://host/path` or relative `/path`, query & fragment stripped).
    pub url: String,
    /// Subresource Integrity (`integrity="..."`) attribute value, if present.
    pub integrity: Option<String>,
}

struct HtmlPatterns {
    script_tag: Regex,
    src_attr: Regex,
    integrity_attr: Regex,
}

#[allow(clippy::expect_used)]
static HTML_PATTERNS: LazyLock<HtmlPatterns> = LazyLock::new(|| HtmlPatterns {
    script_tag: Regex::new(r"(?is)<script\b([^>]{0,2048})>").expect("static script tag regex"),
    src_attr: Regex::new(
        r#"(?i)\bsrc\s*=\s*(?:"([^"]{1,1024})"|'([^']{1,1024})'|([^\s"'=<>`]{1,1024}))"#,
    )
    .expect("static src attr regex"),
    integrity_attr: Regex::new(r#"(?i)\bintegrity\s*=\s*(?:"([^"]{1,256})"|'([^']{1,256})')"#)
        .expect("static integrity attr regex"),
});

/// Builds a `Content-Security-Policy-Report-Only` header value for client-side script monitoring.
#[must_use]
pub fn build_report_only_header(allowed_sources: &[String], report_uri: &str) -> String {
    let mut tokens: Vec<String> = Vec::with_capacity(allowed_sources.len() + 1);
    let mut has_self = false;
    for src in allowed_sources {
        let trimmed = src.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.eq_ignore_ascii_case("self") || trimmed.eq_ignore_ascii_case("'self'") {
            if !has_self {
                tokens.push("'self'".to_owned());
                has_self = true;
            }
        } else {
            tokens.push(trimmed.to_owned());
        }
    }
    if tokens.is_empty() {
        tokens.push("'self'".to_owned());
    }
    format!("script-src {}; report-uri {report_uri}", tokens.join(" "))
}

/// Parses either a legacy `application/csp-report` object (`{"csp-report": {...}}`) or a modern
/// W3C Reporting API `application/reports+json` array (`[{"type": "csp-violation", "body": {...}}]`).
///
/// # Errors
///
/// Returns [`ReportError`] if the body exceeds [`MAX_REPORT_BODY_BYTES`] or is not valid JSON.
pub fn parse_csp_report(bytes: &[u8]) -> Result<Vec<CspViolation>, ReportError> {
    if bytes.len() > MAX_REPORT_BODY_BYTES {
        return Err(ReportError::TooLarge);
    }
    let value: Value = serde_json::from_slice(bytes).map_err(|_| ReportError::InvalidJson)?;
    let mut out = Vec::new();
    match &value {
        Value::Object(obj) => {
            if let Some(Value::Object(inner)) = obj.get("csp-report") {
                if let Some(v) = parse_legacy_object(inner) {
                    out.push(v);
                }
            } else if let Some(v) = parse_reporting_api_item(obj) {
                out.push(v);
            } else {
                return Err(ReportError::InvalidJson);
            }
        }
        Value::Array(items) => {
            for item in items.iter().take(MAX_REPORTS_PER_BATCH) {
                if let Some(obj) = item.as_object()
                    && let Some(v) = parse_reporting_api_item(obj)
                {
                    out.push(v);
                }
            }
        }
        _ => return Err(ReportError::InvalidJson),
    }
    Ok(out)
}

fn parse_legacy_object(obj: &serde_json::Map<String, Value>) -> Option<CspViolation> {
    let directive = str_field(obj, "effective-directive")
        .or_else(|| str_field(obj, "violated-directive"))
        .unwrap_or("unknown");
    let blocked = str_field(obj, "blocked-uri").unwrap_or_default();
    let doc = str_field(obj, "document-uri").unwrap_or_default();
    if blocked.is_empty() && doc.is_empty() {
        return None;
    }
    Some(CspViolation {
        document_uri: sanitize_url(doc),
        directive: truncate_clean(directive.split_whitespace().next().unwrap_or(directive), 64),
        blocked_uri: sanitize_url(blocked),
        source_file: sanitize_url(str_field(obj, "source-file").unwrap_or_default()),
        line_number: u32_field(obj, "line-number"),
    })
}

fn parse_reporting_api_item(obj: &serde_json::Map<String, Value>) -> Option<CspViolation> {
    if let Some(ty) = str_field(obj, "type")
        && ty != "csp-violation"
    {
        return None;
    }
    let body = obj.get("body").and_then(Value::as_object).unwrap_or(obj);
    let directive = str_field(body, "effectiveDirective")
        .or_else(|| str_field(body, "effective-directive"))
        .or_else(|| str_field(body, "violatedDirective"))
        .unwrap_or("unknown");
    let blocked = str_field(body, "blockedURL")
        .or_else(|| str_field(body, "blocked-uri"))
        .unwrap_or_default();
    let doc = str_field(body, "documentURL")
        .or_else(|| str_field(obj, "url"))
        .unwrap_or_default();
    if blocked.is_empty() && doc.is_empty() {
        return None;
    }
    Some(CspViolation {
        document_uri: sanitize_url(doc),
        directive: truncate_clean(directive.split_whitespace().next().unwrap_or(directive), 64),
        blocked_uri: sanitize_url(blocked),
        source_file: sanitize_url(str_field(body, "sourceFile").unwrap_or_default()),
        line_number: u32_field(body, "lineNumber"),
    })
}

/// Extracts external `<script src="...">` tags from an HTML document, sanitizing URLs (query and
/// fragment stripped) and capturing optional Subresource Integrity hashes.
#[must_use]
pub fn extract_html_scripts(html: &str) -> Vec<ObservedScript> {
    let mut out = Vec::new();
    for cap in HTML_PATTERNS
        .script_tag
        .captures_iter(html)
        .take(MAX_SCRIPTS_PER_PAGE)
    {
        let attrs = cap.get(1).map_or("", |m| m.as_str());
        let Some(src_cap) = HTML_PATTERNS.src_attr.captures(attrs) else {
            continue;
        };
        let raw_src = src_cap
            .get(1)
            .or_else(|| src_cap.get(2))
            .or_else(|| src_cap.get(3))
            .map_or("", |m| m.as_str())
            .trim();
        if raw_src.is_empty() {
            continue;
        }
        let url = sanitize_url(raw_src);
        let integrity = HTML_PATTERNS.integrity_attr.captures(attrs).and_then(|c| {
            c.get(1)
                .or_else(|| c.get(2))
                .map(|m| truncate_clean(m.as_str().trim(), 128))
        });
        out.push(ObservedScript { url, integrity });
    }
    out
}

/// Strips query string, fragment, and embedded credentials from a URL so tokens/PII are never
/// stored in the script inventory.
#[must_use]
pub fn sanitize_url(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    // Preserve CSP pseudo-sources like `inline`, `eval`, `data`, `blob`.
    if matches!(
        trimmed,
        "inline" | "eval" | "wasm-eval" | "data" | "blob" | "about" | "self"
    ) {
        return trimmed.to_owned();
    }
    if trimmed.starts_with("data:") {
        return "data".to_owned();
    }
    let no_frag = trimmed.split('#').next().unwrap_or(trimmed);
    let no_query = no_frag.split('?').next().unwrap_or(no_frag);
    // Strip userinfo (`scheme://user:pass@host/...` -> `scheme://host/...`).
    let cleaned = if let Some((scheme, rest)) = no_query.split_once("://") {
        let (authority, path) = match rest.find('/') {
            Some(idx) => (&rest[..idx], &rest[idx..]),
            None => (rest, ""),
        };
        let host = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
        format!("{scheme}://{host}{path}")
    } else {
        no_query.to_owned()
    };
    truncate_clean(&cleaned, 512)
}

/// Extracts the lowercase host name from a sanitized script URL, if it is an absolute URL.
#[must_use]
pub fn script_host(url: &str) -> Option<String> {
    let rest = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))
        .or_else(|| url.strip_prefix("//"))?;
    let authority = rest.split('/').next()?;
    let host = authority.split(':').next()?;
    (!host.is_empty()).then(|| host.to_ascii_lowercase())
}

/// Checks whether `script_url` is permitted by `allowed_sources` (relative to `page_host`).
#[must_use]
pub fn is_source_allowed(script_url: &str, page_host: &str, allowed_sources: &[String]) -> bool {
    let host = script_host(script_url);
    let is_self = match &host {
        None => {
            script_url.starts_with('/')
                || (!script_url.contains(':') && !matches!(script_url, "inline" | "eval" | "data"))
        }
        Some(h) => !page_host.is_empty() && h.eq_ignore_ascii_case(page_host),
    };
    if allowed_sources.is_empty() {
        return is_self;
    }
    for raw in allowed_sources {
        let src = raw.trim();
        if (src.eq_ignore_ascii_case("self") || src.eq_ignore_ascii_case("'self'")) && is_self {
            return true;
        }
        if let Some(h) = &host {
            let pattern = src
                .strip_prefix("https://")
                .or_else(|| src.strip_prefix("http://"))
                .unwrap_or(src)
                .split('/')
                .next()
                .unwrap_or_default()
                .split(':')
                .next()
                .unwrap_or_default()
                .to_ascii_lowercase();
            if let Some(suffix) = pattern.strip_prefix("*.") {
                if h.ends_with(suffix)
                    && h.len() > suffix.len()
                    && h.as_bytes()[h.len() - suffix.len() - 1] == b'.'
                {
                    return true;
                }
            } else if !pattern.is_empty() && *h == pattern {
                return true;
            }
        }
    }
    false
}

fn str_field<'a>(obj: &'a serde_json::Map<String, Value>, key: &str) -> Option<&'a str> {
    obj.get(key).and_then(Value::as_str)
}

fn u32_field(obj: &serde_json::Map<String, Value>, key: &str) -> u32 {
    obj.get(key)
        .and_then(Value::as_u64)
        .and_then(|v| u32::try_from(v).ok())
        .unwrap_or(0)
}

fn truncate_clean(s: &str, max: usize) -> String {
    let end = s.floor_char_boundary(max.min(s.len()));
    s[..end].chars().filter(|c| !c.is_control()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_report_only_header_and_checks_allowed_sources() {
        let header = build_report_only_header(
            &[
                "self".into(),
                "https://cdn.example.com".into(),
                "*.stripe.com".into(),
            ],
            CSP_REPORT_PATH,
        );
        assert_eq!(
            header,
            "script-src 'self' https://cdn.example.com *.stripe.com; report-uri /.well-known/opngw/csp-report"
        );
        let sources = vec![
            "self".into(),
            "https://cdn.example.com".into(),
            "*.stripe.com".into(),
        ];
        assert!(is_source_allowed(
            "/assets/app.js",
            "app.example.com",
            &sources
        ));
        assert!(is_source_allowed(
            "https://cdn.example.com/v1.js",
            "app.example.com",
            &sources
        ));
        assert!(is_source_allowed(
            "https://js.stripe.com/v3/",
            "app.example.com",
            &sources
        ));
        assert!(!is_source_allowed(
            "https://evil.example/skimmer.js",
            "app.example.com",
            &sources
        ));
        assert!(!is_source_allowed("inline", "app.example.com", &sources));
    }

    #[test]
    fn parses_legacy_and_reporting_api_csp_reports_and_strips_queries() {
        let legacy = br#"{
            "csp-report": {
                "document-uri": "https://shop.example/checkout?token=secret#step2",
                "effective-directive": "script-src-elem",
                "blocked-uri": "https://evil.example/skim.js?k=123",
                "source-file": "https://shop.example/app.js?v=1",
                "line-number": 42
            }
        }"#;
        let parsed = parse_csp_report(legacy).unwrap();
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].document_uri, "https://shop.example/checkout");
        assert_eq!(parsed[0].blocked_uri, "https://evil.example/skim.js");
        assert_eq!(parsed[0].directive, "script-src-elem");
        assert_eq!(parsed[0].line_number, 42);

        let modern = br#"[{
            "type": "csp-violation",
            "url": "https://shop.example/pay?sid=abc",
            "body": {
                "effectiveDirective": "script-src",
                "blockedURL": "https://rogue.cdn/inject.js?x=1",
                "sourceFile": "https://shop.example/pay",
                "lineNumber": 7
            }
        }]"#;
        let parsed = parse_csp_report(modern).unwrap();
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].document_uri, "https://shop.example/pay");
        assert_eq!(parsed[0].blocked_uri, "https://rogue.cdn/inject.js");
    }

    #[test]
    fn extracts_html_scripts_with_sri_and_strips_queries() {
        let html = r#"<html><head>
            <script src="/static/app.js?v=2" integrity="sha384-abc123"></script>
            <script src='https://cdn.example.com/lib.js?key=secret'></script>
            <script>console.log("inline")</script>
        </head></html>"#;
        let scripts = extract_html_scripts(html);
        assert_eq!(scripts.len(), 2);
        assert_eq!(scripts[0].url, "/static/app.js");
        assert_eq!(scripts[0].integrity.as_deref(), Some("sha384-abc123"));
        assert_eq!(scripts[1].url, "https://cdn.example.com/lib.js");
        assert_eq!(scripts[1].integrity, None);
    }
}
