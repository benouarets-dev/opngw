//! Record types a DNS provider manages for a tenant (ADR-0115): names and values checked per type,
//! one canonical text form per value.
//!
//! The canonical forms are the zone-file presentation of the record data:
//!
//! - `A` `192.0.2.10`, `AAAA` `2001:db8::1` (compressed), `CNAME`/`NS` `target.example.com`
//! - `TXT` the text itself (one string; providers split it into character-strings)
//! - `MX` `10 mail.example.com` (preference, exchange)
//! - `SRV` `10 5 5060 sip.example.com` (priority, weight, port, target)
//! - `CAA` `0 issue "letsencrypt.org"` (flags, tag, quoted value)
//!
//! Host names are lower case and without the trailing dot.

use std::net::{Ipv4Addr, Ipv6Addr};

/// Every record type a provider manages through opngw.
pub const KINDS: [&str; 8] = ["A", "AAAA", "CNAME", "TXT", "MX", "SRV", "CAA", "NS"];

/// Longest TXT value opngw writes (Cloudflare's limit for one TXT record's content).
pub const MAX_TXT: usize = 2048;

/// Whether several values of `kind` may share a name. `A`/`AAAA` stay single-valued for managed
/// records (one opngw-owned address per name and type, as for route records), `CNAME` is single by
/// definition.
#[must_use]
pub fn is_set_kind(kind: &str) -> bool {
    matches!(kind, "TXT" | "MX" | "SRV" | "CAA" | "NS")
}

/// One record value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    A(Ipv4Addr),
    Aaaa(Ipv6Addr),
    Cname(String),
    Txt(String),
    Mx {
        preference: u16,
        exchange: String,
    },
    Srv {
        priority: u16,
        weight: u16,
        port: u16,
        target: String,
    },
    Caa {
        flags: u8,
        tag: String,
        value: String,
    },
    Ns(String),
}

impl Value {
    /// The record type.
    #[must_use]
    pub const fn kind(&self) -> &'static str {
        match self {
            Self::A(_) => "A",
            Self::Aaaa(_) => "AAAA",
            Self::Cname(_) => "CNAME",
            Self::Txt(_) => "TXT",
            Self::Mx { .. } => "MX",
            Self::Srv { .. } => "SRV",
            Self::Caa { .. } => "CAA",
            Self::Ns(_) => "NS",
        }
    }

    /// The canonical text form.
    #[must_use]
    pub fn canonical(&self) -> String {
        match self {
            Self::A(ip) => ip.to_string(),
            Self::Aaaa(ip) => ip.to_string(),
            Self::Cname(host) | Self::Ns(host) => host.clone(),
            Self::Txt(text) => text.clone(),
            Self::Mx {
                preference,
                exchange,
            } => format!("{preference} {exchange}"),
            Self::Srv {
                priority,
                weight,
                port,
                target,
            } => format!("{priority} {weight} {port} {target}"),
            Self::Caa { flags, tag, value } => format!("{flags} {tag} \"{value}\""),
        }
    }
}

/// A record name as entered (`Mail.Example.COM.` → `mail.example.com`): at least two labels of
/// letters, digits, `-` and `_` (service labels like `_dmarc`, `_sip._tcp`), optionally a leading
/// `*` label (wildcard), at most 253 characters.
///
/// # Errors
///
/// Returns why the name is not usable.
pub fn normalize_name(input: &str) -> Result<String, String> {
    let name = input.trim().trim_end_matches('.').to_ascii_lowercase();
    let labels: Vec<&str> = name.split('.').collect();
    let valid = !name.is_empty()
        && name.len() <= 253
        && labels.len() >= 2
        && labels.iter().enumerate().all(|(i, label)| {
            (i == 0 && *label == "*")
                || ((1..=63).contains(&label.len())
                    && !label.starts_with('-')
                    && !label.ends_with('-')
                    && label
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'))
        })
        && labels
            .last()
            .is_some_and(|tld| tld.bytes().any(|b| b.is_ascii_alphabetic()));
    if valid {
        Ok(name)
    } else {
        Err("name must be a fully qualified DNS name like www.example.com".into())
    }
}

/// A target host (CNAME, MX, SRV, NS): a fully qualified name without wildcard.
fn target(input: &str, what: &str) -> Result<String, String> {
    normalize_name(input)
        .ok()
        .filter(|host| !host.starts_with("*."))
        .ok_or_else(|| format!("{what} must be a fully qualified host"))
}

/// Checks that `name` may carry a record of `kind` (e.g. SRV names start with
/// `_service._proto`, wildcards cannot be CNAME/NS targets).
///
/// # Errors
///
/// Returns why the combination is not allowed.
pub fn check_name(kind: &str, name: &str) -> Result<(), String> {
    let labels: Vec<&str> = name.split('.').collect();
    match kind {
        "SRV" => {
            if labels.len() < 3 || !labels[0].starts_with('_') || !labels[1].starts_with('_') {
                return Err(
                    "an SRV name starts with _service._proto, like _sip._tcp.example.com".into(),
                );
            }
        }
        "NS" if name.starts_with("*.") => {
            return Err("NS records cannot be wildcards".into());
        }
        _ => {}
    }
    Ok(())
}

/// Parses and validates the content of one record.
///
/// # Errors
///
/// Returns why the content is not valid for `kind`.
pub fn parse(kind: &str, content: &str) -> Result<Value, String> {
    let content = content.trim();
    match kind {
        "A" => content
            .parse::<Ipv4Addr>()
            .map(Value::A)
            .map_err(|_| "A content must be an IPv4 address".into()),
        "AAAA" => content
            .parse::<Ipv6Addr>()
            .map(Value::Aaaa)
            .map_err(|_| "AAAA content must be an IPv6 address".into()),
        "CNAME" => target(content, "CNAME content").map(Value::Cname),
        "NS" => target(content, "NS content").map(Value::Ns),
        "TXT" => {
            if content.is_empty() || content.len() > MAX_TXT {
                return Err(format!("TXT content must have 1 to {MAX_TXT} characters"));
            }
            if content
                .chars()
                .any(|c| c.is_control() || c == '"' || c == '\\')
            {
                return Err(
                    "TXT content must not contain quotes, backslashes or control characters".into(),
                );
            }
            Ok(Value::Txt(content.to_owned()))
        }
        "MX" => {
            let mut parts = content.split_whitespace();
            let (Some(preference), Some(exchange), None) =
                (parts.next(), parts.next(), parts.next())
            else {
                return Err(
                    "MX content is `<preference> <exchange>`, like 10 mail.example.com".into(),
                );
            };
            let preference = preference
                .parse::<u16>()
                .map_err(|_| "MX preference must be 0 to 65535".to_owned())?;
            Ok(Value::Mx {
                preference,
                exchange: target(exchange, "MX exchange")?,
            })
        }
        "SRV" => {
            let parts: Vec<&str> = content.split_whitespace().collect();
            let [priority, weight, port, host] = parts.as_slice() else {
                return Err(
                    "SRV content is `<priority> <weight> <port> <target>`, like 10 5 5060 sip.example.com"
                        .into(),
                );
            };
            let number = |text: &str, what: &str| {
                text.parse::<u16>()
                    .map_err(|_| format!("SRV {what} must be 0 to 65535"))
            };
            Ok(Value::Srv {
                priority: number(priority, "priority")?,
                weight: number(weight, "weight")?,
                port: number(port, "port")?,
                target: target(host, "SRV target")?,
            })
        }
        "CAA" => parse_caa(content),
        other => Err(format!(
            "record type {other} is not managed; use one of {}",
            KINDS.join(", ")
        )),
    }
}

fn parse_caa(content: &str) -> Result<Value, String> {
    const SHAPE: &str =
        "CAA content is `<flags> <tag> \"<value>\"`, like 0 issue \"letsencrypt.org\"";
    let (flags, rest) = content.split_once(char::is_whitespace).ok_or(SHAPE)?;
    let (tag, value) = rest
        .trim_start()
        .split_once(char::is_whitespace)
        .ok_or(SHAPE)?;
    let Ok(flags @ (0 | 128)) = flags.parse::<u8>() else {
        return Err("CAA flags must be 0 or 128".into());
    };
    let tag = tag.to_ascii_lowercase();
    if !matches!(tag.as_str(), "issue" | "issuewild" | "iodef") {
        return Err("CAA tag must be issue, issuewild or iodef".into());
    }
    let value = value.trim();
    let value = value
        .strip_prefix('"')
        .and_then(|v| v.strip_suffix('"'))
        .unwrap_or(value);
    if value.len() > 255
        || value
            .chars()
            .any(|c| c.is_control() || c == '"' || c == '\\')
    {
        return Err("CAA value must have at most 255 characters without quotes".into());
    }
    if tag == "iodef" && !(value.starts_with("mailto:") || value.starts_with("https://")) {
        return Err("a CAA iodef value is a mailto: or https:// URL".into());
    }
    Ok(Value::Caa {
        flags,
        tag,
        value: value.to_owned(),
    })
}

/// The canonical form of `content` of `kind` if it parses, else `content` as it is (records
/// written outside opngw may use forms opngw does not write).
#[must_use]
pub fn canonical_or_raw(kind: &str, content: &str) -> String {
    parse(kind, content).map_or_else(|_| content.trim().to_owned(), |value| value.canonical())
}

/// `TXT` policy records that must stay single at a name: a second `v=spf1` (or DKIM, DMARC, …)
/// value breaks the policy, so it is a conflict instead of a second value.
#[must_use]
pub fn txt_policy_tag(text: &str) -> Option<String> {
    let tag = text.trim().split(';').next()?.trim();
    let tag = tag.split_whitespace().next()?;
    let lower = tag.to_ascii_lowercase();
    lower
        .starts_with("v=")
        .then(|| lower.trim_start_matches("v=").to_owned())
        .filter(|t| !t.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_kind_parses_to_its_canonical_form() {
        let cases = [
            ("A", " 192.0.2.10 ", "192.0.2.10"),
            ("AAAA", "2001:0db8::0001", "2001:db8::1"),
            ("CNAME", "Target.Example.COM.", "target.example.com"),
            ("TXT", "opngw-verification=abc", "opngw-verification=abc"),
            ("MX", "10  Mail.Example.com.", "10 mail.example.com"),
            (
                "SRV",
                "10 5 5060 sip.example.com",
                "10 5 5060 sip.example.com",
            ),
            (
                "CAA",
                "0 ISSUE letsencrypt.org",
                "0 issue \"letsencrypt.org\"",
            ),
            (
                "CAA",
                "128 iodef \"mailto:sec@example.com\"",
                "128 iodef \"mailto:sec@example.com\"",
            ),
            ("NS", "ns1.example.net", "ns1.example.net"),
        ];
        for (kind, content, canonical) in cases {
            let value = parse(kind, content).unwrap_or_else(|e| panic!("{kind} {content}: {e}"));
            assert_eq!(value.kind(), kind);
            assert_eq!(value.canonical(), canonical, "{kind}");
            assert_eq!(
                parse(kind, &value.canonical()).unwrap(),
                value,
                "{kind} round trip"
            );
        }
    }

    #[test]
    fn invalid_contents_are_rejected() {
        for (kind, content) in [
            ("A", "2001:db8::1"),
            ("AAAA", "192.0.2.1"),
            ("CNAME", "*.example.com"),
            ("CNAME", "localhost"),
            ("TXT", ""),
            ("TXT", "say \"hi\""),
            ("MX", "mail.example.com"),
            ("MX", "70000 mail.example.com"),
            ("SRV", "10 5 sip.example.com"),
            ("SRV", "10 5 99999 sip.example.com"),
            ("CAA", "1 issue \"x\""),
            ("CAA", "0 tbs \"x\""),
            ("CAA", "0 iodef \"ftp://x\""),
            ("NS", "192.0.2.1"),
            ("PTR", "host.example.com"),
        ] {
            assert!(parse(kind, content).is_err(), "{kind} {content} must fail");
        }
        assert!(parse("TXT", &"x".repeat(MAX_TXT + 1)).is_err());
    }

    #[test]
    fn names_allow_service_labels_and_leading_wildcards() {
        assert_eq!(
            normalize_name("_opngw-verification.Id.Example.com.").unwrap(),
            "_opngw-verification.id.example.com"
        );
        assert_eq!(
            normalize_name("*.apps.example.com").unwrap(),
            "*.apps.example.com"
        );
        for bad in [
            "example",
            "a.*.example.com",
            "-a.example.com",
            "a..example.com",
            "1.2.3.4",
        ] {
            assert!(normalize_name(bad).is_err(), "{bad}");
        }
        assert!(check_name("SRV", "_sip._tcp.example.com").is_ok());
        assert!(check_name("SRV", "sip.example.com").is_err());
        assert!(check_name("NS", "*.example.com").is_err());
    }

    #[test]
    fn txt_policy_tags_are_found() {
        assert_eq!(txt_policy_tag("v=spf1 -all").as_deref(), Some("spf1"));
        assert_eq!(
            txt_policy_tag("v=DMARC1; p=none").as_deref(),
            Some("dmarc1")
        );
        assert_eq!(txt_policy_tag("opngw-verification=abc"), None);
    }
}
