//! Managed ruleset v1 (PLAN §5.8): SQL injection, XSS, command injection, path traversal / local
//! file inclusion, SSRF and protocol violations.
//!
//! [`inspect`] walks the parts of a request (path, query arguments, cookies, selected headers,
//! form/JSON body fields) within a byte and parameter budget, so the cost per request is bounded
//! regardless of its size. Findings carry the rule id and where it matched – never the value.

pub mod normalize;
mod patterns;
mod sqli;

use http::HeaderMap;

use self::normalize::url_decode;

/// Rule categories of the managed ruleset.
pub const CATEGORIES: [&str; 6] = ["sqli", "xss", "cmdi", "lfi", "ssrf", "protocol"];

/// Bytes of request data inspected at most; the rest is skipped with a `budget` finding.
pub const MAX_INSPECTED_BYTES: usize = 256 * 1024;
/// Cookies of the gateway itself (e.g. the challenge clearance); never inspected or forwarded.
pub const GATEWAY_COOKIE_PREFIX: &str = "opngw_";

/// Parameters (arguments, cookies, body fields) inspected at most.
pub const MAX_PARAMETERS: usize = 512;

/// Headers whose values are inspected (others are too noisy or set by the gateway).
const HEADERS: [&str; 4] = ["user-agent", "referer", "x-forwarded-host", "origin"];

/// Where a finding was made, e.g. `arg:q`, `cookie:session`, `header:user-agent`, `body:name`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Location(pub String);

/// A match of the managed ruleset.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    /// Rule id, e.g. `sqli.union` (category before the dot).
    pub rule: &'static str,
    /// Where it matched.
    pub location: Location,
}

impl Finding {
    /// Category (`sqli`, `xss`, …).
    #[must_use]
    pub fn category(&self) -> &'static str {
        self.rule.split('.').next().unwrap_or(self.rule)
    }
}

/// Which categories run (all by default), in the order of [`CATEGORIES`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Categories([bool; 6]);

impl Default for Categories {
    fn default() -> Self {
        Self::all()
    }
}

impl Categories {
    /// Every category.
    #[must_use]
    pub const fn all() -> Self {
        Self([true; 6])
    }

    /// All categories except the named ones (unknown names are ignored).
    #[must_use]
    pub fn without(disabled: &[String]) -> Self {
        Self(CATEGORIES.map(|c| !disabled.iter().any(|d| d == c)))
    }

    fn on(self, category: &str) -> bool {
        CATEGORIES
            .iter()
            .position(|c| *c == category)
            .is_some_and(|i| self.0[i])
    }

    fn except(mut self, category: &str) -> Self {
        if let Some(i) = CATEGORIES.iter().position(|c| *c == category) {
            self.0[i] = false;
        }
        self
    }
}

/// The parts of a request the managed rules look at.
#[derive(Debug, Clone, Copy)]
pub struct Target<'a> {
    /// Raw path.
    pub path: &'a str,
    /// Raw query string (may be empty).
    pub query: &'a str,
    /// Request headers.
    pub headers: &'a HeaderMap,
    /// Body, if buffered (form or JSON).
    pub body: Option<Body<'a>>,
}

/// A buffered request body.
#[derive(Debug, Clone, Copy)]
pub enum Body<'a> {
    /// `application/x-www-form-urlencoded`.
    Form(&'a str),
    /// `application/json`.
    Json(&'a [u8]),
}

/// `kind:name` with the client-chosen name cut to 64 characters (it ends up in logs).
fn place(kind: &str, name: &str) -> String {
    let name: String = name.chars().take(64).collect();
    format!("{kind}:{name}")
}

struct Budget {
    bytes: usize,
    parameters: usize,
    exhausted: bool,
}

impl Budget {
    /// Takes `len` bytes for one parameter; false once the budget is used up.
    fn take(&mut self, len: usize) -> bool {
        if self.exhausted
            || self.parameters >= MAX_PARAMETERS
            || self.bytes + len > MAX_INSPECTED_BYTES
        {
            self.exhausted = true;
            return false;
        }
        self.bytes += len;
        self.parameters += 1;
        true
    }
}

fn check(value: &str, categories: Categories) -> Option<&'static str> {
    (categories.on("sqli").then(|| sqli::detect(value)).flatten())
        .or_else(|| categories.on("xss").then(|| patterns::xss(value)).flatten())
        .or_else(|| {
            categories
                .on("cmdi")
                .then(|| patterns::cmdi(value))
                .flatten()
        })
        .or_else(|| categories.on("lfi").then(|| patterns::lfi(value)).flatten())
        .or_else(|| {
            categories
                .on("ssrf")
                .then(|| patterns::ssrf(value))
                .flatten()
        })
}

/// Inspects a request; returns every finding (at most one per location).
#[must_use]
pub fn inspect(target: &Target<'_>, categories: Categories) -> Vec<Finding> {
    let mut findings = Vec::new();
    let mut budget = Budget {
        bytes: 0,
        parameters: 0,
        exhausted: false,
    };
    let mut push = |rule: Option<&'static str>, location: String| {
        if let Some(rule) = rule {
            findings.push(Finding {
                rule,
                location: Location(location),
            });
        }
    };
    if categories.on("protocol") {
        for rule in protocol(target.headers) {
            push(Some(rule), "headers".into());
        }
    }
    let path = url_decode(target.path, false);
    if categories.on("protocol") && path.contains(['\0', '\r', '\n']) {
        push(Some("protocol.control"), "path".into());
    }
    if budget.take(path.len()) {
        let lfi = categories.on("lfi").then(|| patterns::lfi(&path)).flatten();
        let other = categories.except("lfi");
        push(lfi.or_else(|| check(&path, other)), "path".into());
    }
    for pair in target.query.split('&').filter(|p| !p.is_empty()) {
        let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
        let (name, value) = (url_decode(name, true), url_decode(value, true));
        if !budget.take(name.len() + value.len()) {
            break;
        }
        push(
            check(&value, categories).or_else(|| check(&name, categories)),
            place("arg", &name),
        );
    }
    for cookie in target.headers.get_all(http::header::COOKIE) {
        let text = String::from_utf8_lossy(cookie.as_bytes());
        for pair in text.split(';') {
            let (name, value) = pair.trim().split_once('=').unwrap_or((pair.trim(), ""));
            if name.starts_with(GATEWAY_COOKIE_PREFIX) {
                // The gateway's own cookies (signed tokens, checked by the gateway itself).
                continue;
            }
            let value = url_decode(value, false);
            if !budget.take(name.len() + value.len()) {
                break;
            }
            push(check(&value, categories), place("cookie", name));
        }
    }
    // The server never fetches these headers' URLs (a referer of the site itself is normal), so
    // SSRF does not apply to them.
    let header_categories = categories.except("ssrf");
    for name in HEADERS {
        for value in target.headers.get_all(name) {
            let value = String::from_utf8_lossy(value.as_bytes());
            if !budget.take(value.len()) {
                break;
            }
            push(check(&value, header_categories), format!("header:{name}"));
        }
    }
    match target.body {
        Some(Body::Form(form)) => {
            for pair in form.split('&').filter(|p| !p.is_empty()) {
                let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
                let (name, value) = (url_decode(name, true), url_decode(value, true));
                if !budget.take(name.len() + value.len()) {
                    break;
                }
                push(check(&value, categories), place("body", &name));
            }
        }
        Some(Body::Json(json)) => {
            for (key, value) in json_strings(json) {
                if !budget.take(key.len() + value.len()) {
                    break;
                }
                push(check(&value, categories), place("body", &key));
            }
        }
        None => {}
    }
    if budget.exhausted {
        findings.push(Finding {
            rule: "protocol.budget",
            location: Location("request".into()),
        });
    }
    findings
}

/// Request smuggling and framing violations in the headers.
fn protocol(headers: &HeaderMap) -> Vec<&'static str> {
    let mut found = Vec::new();
    let lengths: Vec<_> = headers
        .get_all(http::header::CONTENT_LENGTH)
        .iter()
        .collect();
    let encodings: Vec<_> = headers
        .get_all(http::header::TRANSFER_ENCODING)
        .iter()
        .collect();
    if !lengths.is_empty() && !encodings.is_empty() {
        found.push("protocol.smuggling");
    }
    if lengths.windows(2).any(|w| w[0] != w[1])
        || lengths.iter().any(|v| {
            v.to_str()
                .map_or(true, |s| s.trim().parse::<u64>().is_err())
        })
    {
        found.push("protocol.content_length");
    }
    if encodings.iter().any(|v| {
        !v.to_str()
            .is_ok_and(|s| s.trim().eq_ignore_ascii_case("chunked"))
    }) {
        found.push("protocol.transfer_encoding");
    }
    found
}

/// String values of a JSON document with their dotted key path (`user.name`, `items.0`); numbers
/// and booleans cannot carry the injections looked for. Nesting is bounded.
fn json_strings(json: &[u8]) -> Vec<(String, String)> {
    fn walk(value: &serde_json::Value, path: &str, depth: usize, out: &mut Vec<(String, String)>) {
        if depth > 32 || out.len() >= MAX_PARAMETERS {
            return;
        }
        match value {
            serde_json::Value::String(s) => out.push((path.to_owned(), s.clone())),
            serde_json::Value::Array(items) => {
                for (i, item) in items.iter().enumerate() {
                    walk(item, &format!("{path}.{i}"), depth + 1, out);
                }
            }
            serde_json::Value::Object(map) => {
                for (key, item) in map {
                    // Keys can carry injections too (e.g. NoSQL operators, SQL in sort fields).
                    out.push((format!("{path}.{key}#key"), key.clone()));
                    let child = if path.is_empty() {
                        key.clone()
                    } else {
                        format!("{path}.{key}")
                    };
                    walk(item, &child, depth + 1, out);
                }
            }
            _ => {}
        }
    }
    let mut out = Vec::new();
    if let Ok(value) = serde_json::from_slice(json) {
        walk(&value, "", 0, &mut out);
    }
    out
}

#[cfg(test)]
mod tests;
