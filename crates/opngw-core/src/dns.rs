//! Authoritative DNS zones, records, `DNSSEC` (`ECDSAP256SHA256`), and health-based record
//! configuration (PLAN §9.1, M14).

use std::collections::{HashMap, HashSet};
use std::net::{Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};

use crate::config::ConfigError;

/// `DNSSEC` algorithm number for `ECDSAP256SHA256` (RFC 6605).
pub const DNSSEC_ALG_ECDSAP256SHA256: u8 = 13;
/// `DNSKEY` flags for a combined signing key (CSK / SEP = Zone Key + Secure Entry Point).
pub const DNSSEC_FLAGS_CSK: u16 = 257;
/// Default record / SOA TTL (5 minutes).
pub const DEFAULT_TTL: u32 = 300;
/// Maximum records allowed in a single zone.
pub const MAX_RECORDS_PER_ZONE: usize = 500;
/// Maximum values allowed on a single `RRset`.
pub const MAX_VALUES_PER_RECORD: usize = 64;

/// Optional authoritative DNS server listener settings on `opngw-gateway` or `opngw-edge` (M14).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DnsServerConfig {
    /// UDP (and optional TCP) listen address, e.g. `0.0.0.0:53` or `127.0.0.1:5353`.
    pub address: String,
    /// Also serve DNS over TCP on the same address (RFC 1035 / RFC 7766, default `true`).
    #[serde(default = "default_true")]
    pub tcp: bool,
    /// Advertised EDNS0 UDP payload size (512–4096, default `1232` per DNS Flag Day 2020).
    #[serde(default = "default_udp_payload")]
    pub max_udp_payload: u16,
}

const fn default_true() -> bool {
    true
}

const fn default_udp_payload() -> u16 {
    1232
}

const fn default_ttl() -> u32 {
    DEFAULT_TTL
}

const fn default_serial() -> u32 {
    1
}

/// Supported authoritative DNS resource record types.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum DnsRecordType {
    /// IPv4 address (`1`).
    A,
    /// IPv6 address (`28`).
    Aaaa,
    /// Canonical name alias (`5`).
    Cname,
    /// Text string (`16`).
    Txt,
    /// Mail exchange (`15`), formatted as `<preference> <exchange>`.
    Mx,
    /// Authoritative name server (`2`).
    Ns,
    /// Service locator (`33`), formatted as `<priority> <weight> <port> <target>`.
    Srv,
    /// Certification authority authorization (`257`), formatted as `<flags> <tag> <value>`.
    Caa,
}

impl DnsRecordType {
    /// Standard IANA DNS RR type number.
    #[must_use]
    pub const fn wire_code(self) -> u16 {
        match self {
            Self::A => 1,
            Self::Ns => 2,
            Self::Cname => 5,
            Self::Mx => 15,
            Self::Txt => 16,
            Self::Aaaa => 28,
            Self::Srv => 33,
            Self::Caa => 257,
        }
    }

    /// Upper-case canonical name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::A => "A",
            Self::Aaaa => "AAAA",
            Self::Cname => "CNAME",
            Self::Txt => "TXT",
            Self::Mx => "MX",
            Self::Ns => "NS",
            Self::Srv => "SRV",
            Self::Caa => "CAA",
        }
    }

    /// Parses a record type name (case-insensitive).
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_uppercase().as_str() {
            "A" => Some(Self::A),
            "AAAA" => Some(Self::Aaaa),
            "CNAME" => Some(Self::Cname),
            "TXT" => Some(Self::Txt),
            "MX" => Some(Self::Mx),
            "NS" => Some(Self::Ns),
            "SRV" => Some(Self::Srv),
            "CAA" => Some(Self::Caa),
            _ => None,
        }
    }
}

/// One `RRset` within an authoritative DNS zone.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DnsRecordConfig {
    /// Owner name relative to the zone (`"@"` for apex, `"api"`, `"*.app"`, etc.).
    pub name: String,
    /// Record type (`A`, `AAAA`, `CNAME`, `TXT`, `MX`, `NS`, `SRV`, `CAA`).
    pub rtype: DnsRecordType,
    /// Record TTL in seconds (30–86400).
    #[serde(default = "default_ttl")]
    pub ttl: u32,
    /// One or more record values in standard presentation format.
    pub values: Vec<String>,
    /// Optional health-check pool name (or `"@gateways"`): when set on `A`/`AAAA` records,
    /// only IP addresses belonging to currently healthy targets are returned (falling back to all
    /// configured values if every target is unhealthy).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub health_pool: Option<String>,
}

/// `DNSSEC` combined signing key (`ECDSAP256SHA256`) carried in signed internal snapshots.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DnssecZoneKey {
    /// RFC 4034 key tag.
    pub key_tag: u16,
    /// Algorithm number (`13` = `ECDSAP256SHA256`).
    pub algorithm: u8,
    /// `DNSKEY` flags (`257` = CSK/SEP).
    pub flags: u16,
    /// Base64 of the 64-byte raw P-256 public key (`X || Y`).
    pub public_key_b64: String,
    /// Delegation Signer (`DS`) record in presentation format (`<tag> 13 2 <sha256-hex>`).
    pub ds_record: String,
    /// Base64 of the PKCS#8 P-256 private signing key (internal snapshot only; never returned by API).
    pub private_pkcs8_b64: String,
}

/// Authoritative DNS zone distributed in a signed [`crate::snapshot::RoutingSnapshot`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DnsZoneConfig {
    /// Zone apex domain (e.g. `example.com`; normalized lowercase without trailing dot).
    pub name: String,
    /// Owning tenant id (when managed by the control plane).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant: Option<String>,
    /// Default zone & SOA negative-cache TTL in seconds (30–86400).
    #[serde(default = "default_ttl")]
    pub ttl: u32,
    /// Monotonic SOA serial number.
    #[serde(default = "default_serial")]
    pub soa_serial: u32,
    /// Primary name server FQDN in SOA (defaults to `ns1.<zone>`).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub soa_mname: String,
    /// Responsible mailbox in SOA DNS format (defaults to `hostmaster.<zone>`).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub soa_rname: String,
    /// Optional `DNSSEC` (`ECDSAP256SHA256`) signing material for live `RRSIG`/`DNSKEY`/`NSEC`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dnssec: Option<DnssecZoneKey>,
    /// Authoritative resource record sets in this zone.
    #[serde(default)]
    pub records: Vec<DnsRecordConfig>,
}

/// Normalizes a DNS domain name (trimmed, lowercase, trailing dot stripped) and checks RFC 1035
/// label syntax. Allows a single leading wildcard label (`*.example.com`) when `allow_wildcard` is
/// `true`.
///
/// # Errors
///
/// Returns [`ConfigError::Invalid`] if the name is empty, too long, or contains invalid labels.
pub fn normalize_domain(raw: &str, allow_wildcard: bool) -> Result<String, ConfigError> {
    let trimmed = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    if trimmed.is_empty() || trimmed.len() > 253 {
        return Err(ConfigError::Invalid(format!("invalid DNS name {raw:?}")));
    }
    for (idx, label) in trimmed.split('.').enumerate() {
        if allow_wildcard && idx == 0 && label == "*" {
            continue;
        }
        let valid_label = !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_');
        if !valid_label {
            return Err(ConfigError::Invalid(format!(
                "invalid DNS label {label:?} in {raw:?}"
            )));
        }
    }
    Ok(trimmed)
}

/// Normalizes a record owner name relative to `zone_name` (`"@"` for apex).
///
/// # Errors
///
/// Returns [`ConfigError::Invalid`] if the owner name is syntactically invalid or outside the zone.
pub fn normalize_record_name(raw: &str, zone_name: &str) -> Result<String, ConfigError> {
    let trimmed = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    if trimmed.is_empty() || trimmed == "@" || trimmed == zone_name {
        return Ok("@".to_owned());
    }
    let relative = trimmed
        .strip_suffix(&format!(".{zone_name}"))
        .unwrap_or(&trimmed);
    normalize_domain(relative, true)
}

/// Validates a single DNS record's owner, TTL, health pool, and presentation-format values.
///
/// # Errors
///
/// Returns [`ConfigError::Invalid`] describing the first violation.
pub fn validate_record(record: &mut DnsRecordConfig, zone_name: &str) -> Result<(), ConfigError> {
    record.name = normalize_record_name(&record.name, zone_name)?;
    if !(30..=86_400).contains(&record.ttl) {
        return Err(ConfigError::Invalid(format!(
            "record {:?}: ttl must be between 30 and 86400",
            record.name
        )));
    }
    if record.values.is_empty() || record.values.len() > MAX_VALUES_PER_RECORD {
        return Err(ConfigError::Invalid(format!(
            "record {:?}: must have between 1 and {MAX_VALUES_PER_RECORD} values",
            record.name
        )));
    }
    if record.rtype == DnsRecordType::Cname && record.name == "@" {
        return Err(ConfigError::Invalid(
            "CNAME record is not allowed at zone apex (@)".into(),
        ));
    }
    if record.rtype == DnsRecordType::Cname && record.values.len() > 1 {
        return Err(ConfigError::Invalid(format!(
            "record {:?}: CNAME may have only one target value",
            record.name
        )));
    }
    if let Some(pool) = &record.health_pool {
        if !matches!(record.rtype, DnsRecordType::A | DnsRecordType::Aaaa) {
            return Err(ConfigError::Invalid(format!(
                "record {:?}: health_pool is only supported for A and AAAA records",
                record.name
            )));
        }
        if pool.trim().is_empty() || pool.len() > 128 {
            return Err(ConfigError::Invalid(format!(
                "record {:?}: invalid health_pool name",
                record.name
            )));
        }
    }
    for value in &mut record.values {
        validate_rdata(record.rtype, value)?;
    }
    Ok(())
}

fn validate_rdata(rtype: DnsRecordType, value: &mut String) -> Result<(), ConfigError> {
    let v = value.trim();
    match rtype {
        DnsRecordType::A => {
            let ip: Ipv4Addr = v
                .parse()
                .map_err(|_| ConfigError::Invalid(format!("invalid A record IPv4 {v:?}")))?;
            *value = ip.to_string();
        }
        DnsRecordType::Aaaa => {
            let ip: Ipv6Addr = v
                .parse()
                .map_err(|_| ConfigError::Invalid(format!("invalid AAAA record IPv6 {v:?}")))?;
            *value = ip.to_string();
        }
        DnsRecordType::Cname | DnsRecordType::Ns => {
            *value = normalize_domain(v, false)?;
        }
        DnsRecordType::Txt => {
            if v.is_empty() || v.len() > 1024 {
                return Err(ConfigError::Invalid(
                    "TXT record value must be 1–1024 bytes".into(),
                ));
            }
            *value = v.to_owned();
        }
        DnsRecordType::Mx => {
            let mut parts = v.split_whitespace();
            let pref: u16 = parts
                .next()
                .and_then(|s| s.parse().ok())
                .ok_or_else(|| ConfigError::Invalid(format!("invalid MX preference in {v:?}")))?;
            let host = parts
                .next()
                .ok_or_else(|| ConfigError::Invalid(format!("missing MX exchange in {v:?}")))?;
            if parts.next().is_some() {
                return Err(ConfigError::Invalid(format!(
                    "unexpected trailing tokens in MX {v:?}"
                )));
            }
            let host = normalize_domain(host, false)?;
            *value = format!("{pref} {host}");
        }
        DnsRecordType::Srv => {
            let mut parts = v.split_whitespace();
            let prio: u16 = parts
                .next()
                .and_then(|s| s.parse().ok())
                .ok_or_else(|| ConfigError::Invalid(format!("invalid SRV priority in {v:?}")))?;
            let weight: u16 = parts
                .next()
                .and_then(|s| s.parse().ok())
                .ok_or_else(|| ConfigError::Invalid(format!("invalid SRV weight in {v:?}")))?;
            let port: u16 = parts
                .next()
                .and_then(|s| s.parse().ok())
                .ok_or_else(|| ConfigError::Invalid(format!("invalid SRV port in {v:?}")))?;
            let target = parts
                .next()
                .ok_or_else(|| ConfigError::Invalid(format!("missing SRV target in {v:?}")))?;
            if parts.next().is_some() {
                return Err(ConfigError::Invalid(format!(
                    "unexpected trailing tokens in SRV {v:?}"
                )));
            }
            let target = normalize_domain(target, false)?;
            *value = format!("{prio} {weight} {port} {target}");
        }
        DnsRecordType::Caa => {
            let mut parts = v.splitn(3, char::is_whitespace);
            let flags: u8 = parts
                .next()
                .and_then(|s| s.parse().ok())
                .ok_or_else(|| ConfigError::Invalid(format!("invalid CAA flags in {v:?}")))?;
            let tag = parts
                .next()
                .filter(|t| {
                    !t.is_empty() && t.len() <= 15 && t.bytes().all(|b| b.is_ascii_alphanumeric())
                })
                .ok_or_else(|| ConfigError::Invalid(format!("invalid CAA tag in {v:?}")))?
                .to_ascii_lowercase();
            let val = parts
                .next()
                .map(|s| s.trim().trim_matches('"'))
                .filter(|s| !s.is_empty() && s.len() <= 255)
                .ok_or_else(|| ConfigError::Invalid(format!("invalid CAA value in {v:?}")))?;
            *value = format!("{flags} {tag} {val}");
        }
    }
    Ok(())
}

/// Validates and normalizes all authoritative DNS zones in a snapshot.
///
/// # Errors
///
/// Returns [`ConfigError::Invalid`] if any zone or record is invalid or duplicated.
pub fn validate_dns_zones(zones: &mut [DnsZoneConfig]) -> Result<(), ConfigError> {
    let mut seen_zones = HashSet::new();
    for zone in zones {
        zone.name = normalize_domain(&zone.name, false)?;
        if !seen_zones.insert(zone.name.clone()) {
            return Err(ConfigError::Invalid(format!(
                "duplicate DNS zone {:?}",
                zone.name
            )));
        }
        if !(30..=86_400).contains(&zone.ttl) {
            return Err(ConfigError::Invalid(format!(
                "DNS zone {:?}: ttl must be between 30 and 86400",
                zone.name
            )));
        }
        if zone.records.len() > MAX_RECORDS_PER_ZONE {
            return Err(ConfigError::Invalid(format!(
                "DNS zone {:?}: at most {MAX_RECORDS_PER_ZONE} records allowed",
                zone.name
            )));
        }
        if !zone.soa_mname.is_empty() {
            zone.soa_mname = normalize_domain(&zone.soa_mname, false)?;
        }
        if !zone.soa_rname.is_empty() {
            zone.soa_rname = normalize_domain(&zone.soa_rname, false)?;
        }
        if let Some(key) = &zone.dnssec
            && (key.algorithm != DNSSEC_ALG_ECDSAP256SHA256
                || key.flags != DNSSEC_FLAGS_CSK
                || key.public_key_b64.is_empty()
                || key.private_pkcs8_b64.is_empty())
        {
            return Err(ConfigError::Invalid(format!(
                "DNS zone {:?}: invalid DNSSEC key metadata",
                zone.name
            )));
        }
        let mut by_owner: HashMap<String, HashSet<DnsRecordType>> = HashMap::new();
        for rec in &mut zone.records {
            validate_record(rec, &zone.name)?;
            let set = by_owner.entry(rec.name.clone()).or_default();
            if !set.insert(rec.rtype) {
                return Err(ConfigError::Invalid(format!(
                    "DNS zone {:?}: duplicate {} record for {:?}",
                    zone.name,
                    rec.rtype.as_str(),
                    rec.name
                )));
            }
        }
        for (owner, types) in &by_owner {
            if types.contains(&DnsRecordType::Cname) && types.len() > 1 {
                return Err(ConfigError::Invalid(format!(
                    "DNS zone {:?}: CNAME at {owner:?} cannot coexist with other record types",
                    zone.name
                )));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_and_normalizes_zone_records() {
        let mut zones = vec![DnsZoneConfig {
            name: "Example.COM.".into(),
            tenant: Some("t1".into()),
            ttl: 300,
            soa_serial: 1,
            soa_mname: String::new(),
            soa_rname: String::new(),
            dnssec: None,
            records: vec![
                DnsRecordConfig {
                    name: "API.Example.COM.".into(),
                    rtype: DnsRecordType::A,
                    ttl: 60,
                    values: vec!["203.0.113.10".into()],
                    health_pool: Some("api-pool".into()),
                },
                DnsRecordConfig {
                    name: "@".into(),
                    rtype: DnsRecordType::Mx,
                    ttl: 300,
                    values: vec!["10 MAIL.Example.COM.".into()],
                    health_pool: None,
                },
                DnsRecordConfig {
                    name: "@".into(),
                    rtype: DnsRecordType::Caa,
                    ttl: 300,
                    values: vec!["0 ISSUE \"letsencrypt.org\"".into()],
                    health_pool: None,
                },
            ],
        }];
        validate_dns_zones(&mut zones).unwrap();
        assert_eq!(zones[0].name, "example.com");
        assert_eq!(zones[0].records[0].name, "api");
        assert_eq!(zones[0].records[1].values[0], "10 mail.example.com");
        assert_eq!(zones[0].records[2].values[0], "0 issue letsencrypt.org");
    }

    #[test]
    fn rejects_cname_conflict_and_apex_cname() {
        let mut apex_cname = vec![DnsZoneConfig {
            name: "example.com".into(),
            tenant: None,
            ttl: 300,
            soa_serial: 1,
            soa_mname: String::new(),
            soa_rname: String::new(),
            dnssec: None,
            records: vec![DnsRecordConfig {
                name: "@".into(),
                rtype: DnsRecordType::Cname,
                ttl: 60,
                values: vec!["other.example.com".into()],
                health_pool: None,
            }],
        }];
        assert!(validate_dns_zones(&mut apex_cname).is_err());

        let mut conflict = vec![DnsZoneConfig {
            name: "example.com".into(),
            tenant: None,
            ttl: 300,
            soa_serial: 1,
            soa_mname: String::new(),
            soa_rname: String::new(),
            dnssec: None,
            records: vec![
                DnsRecordConfig {
                    name: "www".into(),
                    rtype: DnsRecordType::Cname,
                    ttl: 60,
                    values: vec!["app.example.com".into()],
                    health_pool: None,
                },
                DnsRecordConfig {
                    name: "www".into(),
                    rtype: DnsRecordType::A,
                    ttl: 60,
                    values: vec!["203.0.113.1".into()],
                    health_pool: None,
                },
            ],
        }];
        assert!(validate_dns_zones(&mut conflict).is_err());
    }
}
