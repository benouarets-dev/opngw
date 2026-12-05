//! Verified domains of organizations (ADR-0043): proven with a DNS TXT record, optionally with a
//! home tenant whose IdP signs in unknown addresses of the domain and makes them members
//! (just-in-time).

use async_trait::async_trait;
use serde::Serialize;
use time::OffsetDateTime;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::domain::TenantRole;

/// Label in front of the domain that holds the TXT record.
pub const RECORD_LABEL: &str = "_opngw-verification";

/// A domain of an organization.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct OrgDomain {
    /// Organization.
    pub organization_id: Uuid,
    /// Domain, e.g. `example.com` (lower case).
    pub domain: String,
    /// Name of the TXT record to create.
    pub record_name: String,
    /// Value of the TXT record.
    pub record_value: String,
    /// Home tenant for just-in-time members (its IdP signs them in).
    pub tenant_id: Option<Uuid>,
    /// Their role in the home tenant.
    #[schema(value_type = Option<String>)]
    pub tenant_role: Option<TenantRole>,
    /// Creation time.
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    /// When the TXT record was found.
    #[serde(with = "time::serde::rfc3339::option")]
    pub verified_at: Option<OffsetDateTime>,
}

impl OrgDomain {
    /// A new, unverified domain with its record.
    #[must_use]
    pub fn new(organization_id: Uuid, domain: String, token: &str) -> Self {
        Self {
            organization_id,
            record_name: record_name(&domain),
            record_value: record_value(token),
            domain,
            tenant_id: None,
            tenant_role: None,
            created_at: crate::clock::now(),
            verified_at: None,
        }
    }
}

/// `_opngw-verification.<domain>`.
#[must_use]
pub fn record_name(domain: &str) -> String {
    format!("{RECORD_LABEL}.{domain}")
}

/// `opngw-verification=<token>`.
#[must_use]
pub fn record_value(token: &str) -> String {
    format!("opngw-verification={token}")
}

/// The suffix of `suffixes` that `domain` is equal to or below (installation trust, ADR-0115 §5).
#[must_use]
pub fn trusted_by<'a>(domain: &str, suffixes: &'a [String]) -> Option<&'a str> {
    let domain = domain.trim_end_matches('.').to_ascii_lowercase();
    suffixes
        .iter()
        .find(|s| domain == **s || domain.ends_with(&format!(".{s}")))
        .map(String::as_str)
}

/// The audit detail of a verification by installation trust.
#[must_use]
pub fn trust_detail(suffix: &str) -> serde_json::Value {
    serde_json::json!({
        "verified_by": format!("installation trust (suffix {suffix})"),
        "trusted_suffix": suffix,
    })
}

/// The domain of an e-mail address (lower case).
#[must_use]
pub fn of_email(email: &str) -> Option<&str> {
    email.rsplit_once('@').map(|(_, domain)| domain)
}

/// A domain as entered (`Example.COM.` → `example.com`), or `None` if it is not a host name with at
/// least two labels.
#[must_use]
pub fn normalize(input: &str) -> Option<String> {
    let domain = input.trim().trim_end_matches('.').to_ascii_lowercase();
    let labels: Vec<&str> = domain.split('.').collect();
    let valid = domain.len() <= 253
        && labels.len() >= 2
        && labels.iter().all(|l| {
            (1..=63).contains(&l.len())
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
        && labels
            .last()
            .is_some_and(|tld| tld.bytes().any(|b| b.is_ascii_alphabetic()));
    valid.then_some(domain)
}

/// TXT lookups (the system resolver; tests use a fixed table).
#[async_trait]
pub trait TxtLookup: Send + Sync + std::fmt::Debug {
    /// The TXT strings of `name`.
    ///
    /// # Errors
    ///
    /// Returns why the lookup failed (no record is not an error: an empty list).
    async fn txt(&self, name: &str) -> Result<Vec<String>, String>;
}

/// The operating system's resolver configuration (`/etc/resolv.conf`).
#[derive(Debug)]
pub struct SystemDns;

#[async_trait]
impl TxtLookup for SystemDns {
    async fn txt(&self, name: &str) -> Result<Vec<String>, String> {
        use hickory_resolver::proto::rr::RData;
        let resolver = hickory_resolver::TokioResolver::builder_tokio()
            .and_then(hickory_resolver::ResolverBuilder::build)
            .map_err(|e| e.to_string())?;
        match resolver.txt_lookup(format!("{name}.")).await {
            Ok(found) => Ok(found
                .answers()
                .iter()
                .filter_map(|record| match &record.data {
                    RData::TXT(txt) => Some(
                        txt.txt_data
                            .iter()
                            .map(|part| String::from_utf8_lossy(part).into_owned())
                            .collect::<String>(),
                    ),
                    _ => None,
                })
                .collect()),
            Err(e) if e.is_no_records_found() => Ok(Vec::new()),
            Err(e) => Err(e.to_string()),
        }
    }
}

/// A fixed table of TXT records (tests).
#[derive(Debug, Default)]
pub struct StaticDns(std::sync::Mutex<std::collections::HashMap<String, Vec<String>>>);

impl StaticDns {
    /// Sets the TXT strings of `name`.
    pub fn set(&self, name: &str, values: &[&str]) {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(
                name.to_owned(),
                values.iter().map(|v| (*v).to_owned()).collect(),
            );
    }
}

#[async_trait]
impl TxtLookup for StaticDns {
    async fn txt(&self, name: &str) -> Result<Vec<String>, String> {
        Ok(self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(name)
            .cloned()
            .unwrap_or_default())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn domains_are_normalized() {
        assert_eq!(normalize(" Example.COM. ").as_deref(), Some("example.com"));
        assert_eq!(
            normalize("sub.example.co.uk").as_deref(),
            Some("sub.example.co.uk")
        );
        for bad in [
            "localhost",
            "-a.example.com",
            "a..com",
            "*.example.com",
            "1.2.3.4",
            "a b.com",
        ] {
            assert_eq!(normalize(bad), None, "{bad}");
        }
        assert_eq!(of_email("ada@Example.com"), Some("Example.com"));
        assert_eq!(
            record_name("example.com"),
            "_opngw-verification.example.com"
        );
    }
}

#[cfg(test)]
mod trust_tests {
    use super::trusted_by;

    #[test]
    fn trusted_suffixes_cover_the_domain_and_below_only() {
        let suffixes = vec!["app.lab".to_owned(), "opngw.lab".to_owned()];
        assert_eq!(trusted_by("app.lab", &suffixes), Some("app.lab"));
        assert_eq!(trusted_by("Id.Manduo.App.Lab.", &suffixes), Some("app.lab"));
        assert_eq!(trusted_by("login.opngw.lab", &suffixes), Some("opngw.lab"));
        assert_eq!(trusted_by("evilapp.lab", &suffixes), None);
        assert_eq!(trusted_by("app.lab.example.com", &suffixes), None);
        assert_eq!(trusted_by("example.com", &[]), None);
    }
}
