//! Pattern-based detectors: XSS, command injection, path traversal / local file inclusion and SSRF.
//! Inputs are normalized first (decoding, case, whitespace); the regexes run in linear time.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::LazyLock;

use regex::{Regex, RegexSet};

use super::normalize::{compact, html_decode, path_form};

fn set(patterns: &[&str]) -> RegexSet {
    // The patterns are constants of this module; a broken one is a bug caught by the tests.
    RegexSet::new(patterns).unwrap_or_else(|_| RegexSet::empty())
}

static XSS: LazyLock<RegexSet> = LazyLock::new(|| {
    set(&[
        r"<\s*/?\s*script\b",
        r"<[a-z][^>]*?[\s/'\x22]on[a-z]{3,}\s*=",
        r"<\s*(iframe|frame|object|embed|applet|meta|base|link|form|svg|math|template|frameset)\b",
        r"\bsrcdoc\s*=",
        r"\bstyle\s*=[^>]*expression\s*\(",
        r"<\s*img\b[^>]*\bsrc\s*=",
    ])
});

const XSS_IDS: [&str; 6] = [
    "xss.script",
    "xss.event",
    "xss.tag",
    "xss.srcdoc",
    "xss.css",
    "xss.tag",
];

/// Rule id if `input` (already URL-decoded) looks like cross-site scripting.
#[must_use]
pub fn xss(input: &str) -> Option<&'static str> {
    if !input.contains(['<', '&', ':', '=']) {
        return None;
    }
    let decoded = html_decode(input).to_lowercase();
    if let Some(i) = XSS.matches(&decoded).iter().next() {
        return Some(XSS_IDS[i]);
    }
    // Script URLs, also with whitespace/control characters inside the scheme.
    let compacted = compact(&decoded);
    for scheme in [
        "javascript:",
        "vbscript:",
        "livescript:",
        "data:text/html",
        "data:image/svg+xml",
    ] {
        if compacted.contains(scheme) {
            return Some("xss.url");
        }
    }
    None
}

static CMDI: LazyLock<RegexSet> = LazyLock::new(|| {
    set(&[
        // ; | || && followed by a command (optionally with a path such as /bin/).
        r"(?:^|[;&|\n`]|\$\()\s*(?:/[a-z0-9_.-]+)*/?(?:cat|ls|id|whoami|uname|wget|curl|nc|ncat|netcat|bash|sh|zsh|ksh|dash|python[0-9.]*|perl|php|ruby|node|powershell|pwsh|cmd(?:\.exe)?|rm|chmod|chown|ping|nslookup|dig|sleep|echo|touch|kill|ifconfig|ipconfig|net|whoami|base64|telnet|ssh|scp|tftp|systeminfo|tasklist|certutil|bitsadmin)\b",
        // $(…) and `…` command substitution.
        r"\$\([^)]*\)|`[^`]+`",
        // Shell tricks: ${IFS}, $IFS$9, {cat,/etc/passwd}
        r"\$\{?ifs\}?|\{[a-z]+,[^}]+\}",
        // Windows: & dir, | type c:\…
        r"[&|]\s*(?:dir|type|copy|del|net\s+user|reg\s+query)\b",
    ])
});

/// Rule id if `input` looks like OS command injection.
#[must_use]
pub fn cmdi(input: &str) -> Option<&'static str> {
    if !input.contains([';', '|', '&', '$', '`', '\n', '{']) {
        return None;
    }
    let lower = input.to_lowercase();
    CMDI.is_match(&lower).then_some("cmdi")
}

static LFI_FILES: LazyLock<RegexSet> = LazyLock::new(|| {
    set(&[
        // ../../ (twice) or /../ inside a path; a single leading ../ is a normal relative link.
        r"(?:^|/)\.\.(?:/\.\.)+(?:/|$)|[^/]/\.\.(?:/|$)",
        r"(?:^|/)(?:etc/(?:passwd|shadow|group|hosts|sudoers|crontab)|proc/self/|proc/[0-9]+/(?:environ|cmdline|maps)|var/log/|root/\.ssh/)",
        r"(?:^|/)(?:windows/(?:win\.ini|system32/)|boot\.ini|web\.config|\.htaccess|\.htpasswd|\.env|\.git/(?:config|head))",
        r"^(?:php|file|zip|phar|expect|data|glob|zlib|compress\.zlib)://",
    ])
});

const LFI_IDS: [&str; 4] = ["lfi.traversal", "lfi.file", "lfi.file", "lfi.wrapper"];

/// Rule id if `input` looks like path traversal or local file inclusion.
#[must_use]
pub fn lfi(input: &str) -> Option<&'static str> {
    if input.contains('\0') {
        return Some("lfi.null");
    }
    if !input.contains(['.', '/', '\\', ':']) {
        return None;
    }
    let path = path_form(input);
    LFI_FILES.matches(&path).iter().next().map(|i| LFI_IDS[i])
}

static URL: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r"^\s*([a-z][a-z0-9+.-]{1,15})://(?:[^@/?#]*@)?(\[[^\]]+\]|[^:/?#]+)").ok()
});

/// Rule id if `input` is a URL to an internal address or with a dangerous scheme.
#[must_use]
pub fn ssrf(input: &str) -> Option<&'static str> {
    if !input.contains("://") {
        return None;
    }
    let lower = input.to_lowercase();
    let captures = URL.as_ref()?.captures(&lower)?;
    let scheme = captures.get(1)?.as_str();
    if matches!(
        scheme,
        "gopher" | "dict" | "file" | "ldap" | "tftp" | "jar" | "netdoc"
    ) {
        return Some("ssrf.scheme");
    }
    let host = captures.get(2)?.as_str().trim_matches(['[', ']']);
    internal_host(host).then_some("ssrf.internal")
}

fn internal_host(host: &str) -> bool {
    let host = host.trim_end_matches('.');
    let top_level = host.rsplit('.').next().unwrap_or_default();
    if matches!(top_level, "localhost" | "internal" | "local")
        || matches!(host, "metadata" | "instance-data")
    {
        return true;
    }
    let ip = host
        .parse::<IpAddr>()
        .ok()
        .or_else(|| numeric_ipv4(host).map(IpAddr::V4));
    ip.is_some_and(|ip| match ip {
        IpAddr::V4(v4) => internal_v4(v4),
        IpAddr::V6(v6) => v6.to_ipv4_mapped().is_some_and(internal_v4) || internal_v6(v6),
    })
}

/// `2130706433`, `0x7f000001`, `0177.0.0.1` and `127.1` – forms URL parsers accept.
fn numeric_ipv4(host: &str) -> Option<Ipv4Addr> {
    let parse = |part: &str| -> Option<u32> {
        if let Some(hex) = part.strip_prefix("0x") {
            u32::from_str_radix(hex, 16).ok()
        } else if part.len() > 1 && part.starts_with('0') {
            u32::from_str_radix(&part[1..], 8).ok()
        } else {
            part.parse().ok()
        }
    };
    let parts: Vec<u32> = host.split('.').map(parse).collect::<Option<_>>()?;
    let value = match parts.as_slice() {
        [a] => *a,
        [a, b] if *a < 256 && *b < (1 << 24) => (a << 24) | b,
        [a, b, c] if *a < 256 && *b < 256 && *c < (1 << 16) => (a << 24) | (b << 16) | c,
        [a, b, c, d] if [a, b, c, d].iter().all(|p| **p < 256) => {
            (a << 24) | (b << 16) | (c << 8) | d
        }
        _ => return None,
    };
    Some(Ipv4Addr::from(value))
}

const fn internal_v4(ip: Ipv4Addr) -> bool {
    ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_broadcast()
        // 100.64.0.0/10 (carrier-grade NAT), often internal in clouds.
        || (ip.octets()[0] == 100 && ip.octets()[1] & 0xc0 == 64)
}

const fn internal_v6(ip: Ipv6Addr) -> bool {
    ip.is_loopback()
        || ip.is_unspecified()
        || (ip.segments()[0] & 0xfe00) == 0xfc00
        || (ip.segments()[0] & 0xffc0) == 0xfe80
}
