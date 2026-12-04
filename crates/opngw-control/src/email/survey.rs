//! What a zone already has for mail (ADR-0108 §1, ADR-0111 §3): before opngw proposes a record it
//! looks at the names a mail provider typically uses — the MX and SPF of the domain, its DMARC
//! policy, the DKIM selectors and Autodiscover/enrollment names of Microsoft 365, Google
//! Workspace's DKIM and verification, and the sending subdomains of other services such as
//! Cloudflare's `cf-bounce` — and classifies what it finds.
//!
//! Everything found here is **foreign**: it is shown as "kept, not touched" next to the plan and
//! never becomes an input of a change. opngw edits, replaces or deletes only records it created
//! itself (see [`super::plan::PlannedRecord::managed_id`]); a zone cannot be listed over DNS, so
//! the survey is a look at well-known names, not an inventory.

use std::sync::Arc;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use super::routing::MxLookup;
use crate::domains::{StaticDns, SystemDns, TxtLookup};

/// CNAME lookups for the survey.
#[async_trait]
pub trait CnameLookup: Send + Sync + std::fmt::Debug {
    /// The target of the CNAME record at `name` (lower case, without a trailing dot).
    ///
    /// # Errors
    ///
    /// Returns why the lookup failed (no record is `None`).
    async fn cname(&self, name: &str) -> Result<Option<String>, String>;
}

#[async_trait]
impl CnameLookup for SystemDns {
    async fn cname(&self, name: &str) -> Result<Option<String>, String> {
        use hickory_resolver::proto::rr::{RData, RecordType};
        let resolver = hickory_resolver::TokioResolver::builder_tokio()
            .and_then(hickory_resolver::ResolverBuilder::build)
            .map_err(|e| e.to_string())?;
        match resolver.lookup(format!("{name}."), RecordType::CNAME).await {
            Ok(found) => Ok(found
                .answers()
                .iter()
                .find_map(|record| match &record.data {
                    RData::CNAME(target) => Some(
                        target
                            .0
                            .to_ascii()
                            .trim_end_matches('.')
                            .to_ascii_lowercase(),
                    ),
                    _ => None,
                })),
            Err(e) if e.is_no_records_found() => Ok(None),
            Err(e) => Err(e.to_string()),
        }
    }
}

/// Tests keep CNAME records in the TXT table under `cname:<name>`.
#[async_trait]
impl CnameLookup for StaticDns {
    async fn cname(&self, name: &str) -> Result<Option<String>, String> {
        Ok(self
            .txt(&format!("cname:{name}"))
            .await?
            .first()
            .map(|t| t.trim_end_matches('.').to_ascii_lowercase()))
    }
}

/// Every lookup the email service makes.
pub trait Dns: TxtLookup + MxLookup + CnameLookup {}
impl<T: TxtLookup + MxLookup + CnameLookup> Dns for T {}

/// Who a record belongs to, as far as its name and content tell.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub enum Provider {
    #[serde(rename = "microsoft_365")]
    Microsoft365,
    #[serde(rename = "google_workspace")]
    GoogleWorkspace,
    #[serde(rename = "cloudflare")]
    Cloudflare,
    #[serde(rename = "amazon_ses")]
    AmazonSes,
    #[serde(rename = "sendgrid")]
    SendGrid,
    #[serde(rename = "mailgun")]
    Mailgun,
    #[serde(rename = "mailchimp")]
    Mailchimp,
    #[serde(rename = "zoho")]
    Zoho,
}

/// What a record does for the zone's mail.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    /// MX: where the domain's mail arrives.
    InboundMx,
    /// The SPF record of a name.
    Spf,
    /// A DKIM key (or a CNAME to one).
    Dkim,
    /// The DMARC policy.
    Dmarc,
    /// Proof of the domain for a provider (`MS=…`, `google-site-verification=…`).
    Verification,
    /// Outlook's Autodiscover.
    Autodiscover,
    /// Device enrollment and registration (Intune, Entra ID).
    DeviceManagement,
    /// Another service's own sending (return-path) subdomain, e.g. Cloudflare's `cf-bounce`.
    SendingSubdomain,
}

/// A record the zone already has. opngw keeps it as it is.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct ExistingRecord {
    /// `MX`, `TXT` or `CNAME`.
    #[serde(rename = "type")]
    pub kind: String,
    /// Fully qualified name, without a trailing dot.
    pub name: String,
    /// The content (TXT value, MX host or CNAME target).
    pub value: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub priority: Option<u16>,
    pub role: Role,
    /// The provider it belongs to, when its name or content says so.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub provider: Option<Provider>,
}

/// The DMARC policy that applies to the sending domain and how opngw's mail meets it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[allow(clippy::struct_excessive_bools)]
pub struct DmarcPolicy {
    /// Where the record was found (`_dmarc.<domain>` or, for a subdomain, `_dmarc.<zone>`).
    pub name: String,
    /// The record as found.
    pub record: String,
    /// The policy that applies: `p`, or `sp` when inherited from the zone.
    pub policy: String,
    /// Inherited from the zone (the organizational domain).
    pub inherited: bool,
    /// `r` (relaxed, the default) or `s`.
    pub adkim: String,
    /// `r` (relaxed, the default) or `s`.
    pub aspf: String,
    /// DKIM signs with `d=` the From domain, so it aligns in both modes.
    pub dkim_aligned: bool,
    /// The return path is a subdomain of the From domain: aligned under relaxed SPF alignment.
    pub spf_aligned: bool,
    /// Mail from opngw passes this policy (DKIM or SPF aligned and passing).
    pub passes: bool,
    /// For people.
    pub detail: String,
}

/// The result of a survey, stored with the sending domain.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct Survey {
    /// Mail records of the zone that opngw keeps as they are.
    pub existing: Vec<ExistingRecord>,
    /// The DMARC policy that applies, if any (then opngw proposes none).
    pub dmarc: Option<DmarcPolicy>,
    /// MX hosts at the sending domain itself that are not opngw's: another provider receives
    /// its mail, so routing suggests a subdomain.
    pub foreign_mx: Vec<String>,
    /// A free subdomain label for routing when [`Survey::foreign_mx`] is not empty.
    pub suggested_subdomain: Option<String>,
    /// Lookups that failed.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub errors: Vec<String>,
}

/// Names opngw plans itself, which the survey does not report.
#[derive(Debug, Clone, Copy)]
pub struct Ours<'a> {
    /// Label of the return-path subdomain (`opngw-bounce`).
    pub return_path: &'a str,
    /// The edges' mail hosts (`[email.routing] mx`).
    pub mx: &'a [String],
}

/// Labels routing suggests, in order, when the sending domain receives mail elsewhere.
pub const ROUTING_LABELS: [&str; 5] = ["mail", "in", "inbound", "inbox", "route"];

/// DKIM selectors and other names of mail providers, relative to the zone.
const CNAME_PROBES: [&str; 9] = [
    "autodiscover",
    "enterpriseenrollment",
    "enterpriseregistration",
    "selector1._domainkey",
    "selector2._domainkey",
    "s1._domainkey",
    "s2._domainkey",
    "k1._domainkey",
    "zmail._domainkey",
];
const TXT_PROBES: [&str; 7] = [
    "google._domainkey",
    "cf-bounce",
    "cf-bounce._domainkey",
    "_amazonses",
    "mx._domainkey",
    "pm._domainkey",
    "mandrill._domainkey",
];
const MX_PROBES: [&str; 1] = ["cf-bounce"];

fn under(label: &str, zone: &str) -> String {
    if label.is_empty() {
        zone.to_owned()
    } else {
        format!("{label}.{zone}")
    }
}

fn host(value: &str) -> String {
    value.trim().trim_end_matches('.').to_ascii_lowercase()
}

fn ends(host: &str, suffix: &str) -> bool {
    host == suffix || host.ends_with(&format!(".{suffix}"))
}

/// The provider of a mail host (MX target).
#[must_use]
pub fn mx_provider(mx: &str) -> Option<Provider> {
    let mx = host(mx);
    if ends(&mx, "mail.protection.outlook.com") || ends(&mx, "mx.microsoft") {
        Some(Provider::Microsoft365)
    } else if ends(&mx, "aspmx.l.google.com")
        || ends(&mx, "googlemail.com")
        || mx == "smtp.google.com"
    {
        Some(Provider::GoogleWorkspace)
    } else if ends(&mx, "mx.cloudflare.net") {
        Some(Provider::Cloudflare)
    } else if ends(&mx, "amazonses.com") || ends(&mx, "amazonaws.com") {
        Some(Provider::AmazonSes)
    } else if ends(&mx, "mailgun.org") {
        Some(Provider::Mailgun)
    } else if ends(&mx, "sendgrid.net") {
        Some(Provider::SendGrid)
    } else if ends(&mx, "zoho.com") || ends(&mx, "zoho.eu") {
        Some(Provider::Zoho)
    } else {
        None
    }
}

/// The provider an SPF record authorizes first, by its `include:` mechanisms.
#[must_use]
pub fn spf_provider(spf: &str) -> Option<Provider> {
    spf.split_whitespace().find_map(|term| {
        let include = term
            .trim_start_matches(['+', '~', '?'])
            .strip_prefix("include:")?;
        let include = host(include);
        if ends(&include, "spf.protection.outlook.com") {
            Some(Provider::Microsoft365)
        } else if ends(&include, "_spf.google.com") {
            Some(Provider::GoogleWorkspace)
        } else if ends(&include, "_spf.mx.cloudflare.net") {
            Some(Provider::Cloudflare)
        } else if ends(&include, "amazonses.com") {
            Some(Provider::AmazonSes)
        } else if ends(&include, "sendgrid.net") {
            Some(Provider::SendGrid)
        } else if ends(&include, "mailgun.org") {
            Some(Provider::Mailgun)
        } else if ends(&include, "servers.mcsv.net") {
            Some(Provider::Mailchimp)
        } else if ends(&include, "zoho.com") || ends(&include, "zoho.eu") {
            Some(Provider::Zoho)
        } else {
            None
        }
    })
}

/// The provider of a CNAME target.
#[must_use]
pub fn cname_provider(target: &str) -> Option<Provider> {
    let target = host(target);
    if ends(&target, "outlook.com")
        || ends(&target, "onmicrosoft.com")
        || ends(&target, "manage.microsoft.com")
        || ends(&target, "windows.net")
        || ends(&target, "microsoft.com")
    {
        Some(Provider::Microsoft365)
    } else if ends(&target, "google.com") || ends(&target, "googlehosted.com") {
        Some(Provider::GoogleWorkspace)
    } else if ends(&target, "sendgrid.net") {
        Some(Provider::SendGrid)
    } else if ends(&target, "mcsv.net") || ends(&target, "mandrillapp.com") {
        Some(Provider::Mailchimp)
    } else if ends(&target, "amazonses.com") {
        Some(Provider::AmazonSes)
    } else if ends(&target, "mailgun.org") {
        Some(Provider::Mailgun)
    } else if ends(&target, "zoho.com") || ends(&target, "zoho.eu") {
        Some(Provider::Zoho)
    } else {
        None
    }
}

/// The role and provider of a TXT record at `name` (`relative` to the zone, empty for the apex);
/// `None` for TXT records that have nothing to do with mail.
fn classify_txt(relative: &str, value: &str) -> Option<(Role, Option<Provider>)> {
    let lower = value.trim().to_ascii_lowercase();
    let first = lower.split_whitespace().next().unwrap_or_default();
    if first == "v=spf1" {
        let role = if relative.is_empty() || relative.starts_with('_') {
            Role::Spf
        } else {
            Role::SendingSubdomain
        };
        return Some((role, spf_provider(&lower)));
    }
    if lower.starts_with("v=dmarc1") {
        return Some((Role::Dmarc, None));
    }
    if lower.starts_with("v=dkim1") || relative.contains("._domainkey") && lower.contains("p=") {
        let selector = relative.split('.').next().unwrap_or_default();
        let provider = match selector {
            "selector1" | "selector2" => Some(Provider::Microsoft365),
            "google" => Some(Provider::GoogleWorkspace),
            "cf-bounce" => Some(Provider::Cloudflare),
            "s1" | "s2" => Some(Provider::SendGrid),
            "k1" | "mandrill" => Some(Provider::Mailchimp),
            "zmail" => Some(Provider::Zoho),
            _ => None,
        };
        return Some((Role::Dkim, provider));
    }
    if lower.starts_with("ms=ms") {
        return Some((Role::Verification, Some(Provider::Microsoft365)));
    }
    if lower.starts_with("google-site-verification=") {
        return Some((Role::Verification, Some(Provider::GoogleWorkspace)));
    }
    if relative == "_amazonses" {
        return Some((Role::Verification, Some(Provider::AmazonSes)));
    }
    if lower.starts_with("zoho-verification=") {
        return Some((Role::Verification, Some(Provider::Zoho)));
    }
    None
}

fn classify_cname(relative: &str, target: &str) -> Option<(Role, Option<Provider>)> {
    let provider = cname_provider(target);
    let role = match relative.split('.').next().unwrap_or_default() {
        "autodiscover" => Role::Autodiscover,
        "enterpriseenrollment" | "enterpriseregistration" => Role::DeviceManagement,
        _ if relative.contains("._domainkey") => Role::Dkim,
        _ => return None,
    };
    Some((role, provider))
}

/// One lookup of the survey.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Mx,
    Txt,
    Cname,
}

#[derive(Debug)]
enum Answer {
    Mx(Vec<(u16, String)>),
    Txt(Vec<String>),
    Cname(Option<String>),
}

async fn run(
    dns: Arc<dyn Dns>,
    probes: Vec<(Kind, String)>,
) -> Vec<(Kind, String, Result<Answer, String>)> {
    let mut set = tokio::task::JoinSet::new();
    for (i, (kind, name)) in probes.into_iter().enumerate() {
        let dns = Arc::clone(&dns);
        set.spawn(async move {
            let answer = match kind {
                Kind::Mx => dns.mx(&name).await.map(Answer::Mx),
                Kind::Txt => dns.txt(&name).await.map(Answer::Txt),
                Kind::Cname => dns.cname(&name).await.map(Answer::Cname),
            };
            (i, kind, name, answer)
        });
    }
    let mut out = Vec::new();
    while let Some(done) = set.join_next().await {
        if let Ok(found) = done {
            out.push(found);
        }
    }
    out.sort_by_key(|(i, ..)| *i);
    out.into_iter().map(|(_, k, n, a)| (k, n, a)).collect()
}

fn tag<'a>(tags: &'a [(String, String)], name: &str) -> Option<&'a str> {
    tags.iter()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.as_str())
}

/// How opngw's mail from `domain` (DKIM `d=domain`, envelope sender at
/// `<return_path>.<domain>`) meets the DMARC record `record` found at `name`.
#[must_use]
pub fn dmarc_policy(
    name: &str,
    record: &str,
    inherited: bool,
    domain: &str,
    return_path: &str,
) -> DmarcPolicy {
    let tags = super::plan::tags(record);
    let p = tag(&tags, "p").unwrap_or("none").to_ascii_lowercase();
    let policy = if inherited {
        tag(&tags, "sp").map_or_else(|| p.clone(), str::to_ascii_lowercase)
    } else {
        p
    };
    let mode = |name: &str| {
        if tag(&tags, name).is_some_and(|v| v.eq_ignore_ascii_case("s")) {
            "s".to_owned()
        } else {
            "r".to_owned()
        }
    };
    let (adkim, aspf) = (mode("adkim"), mode("aspf"));
    let bounce = format!("{return_path}.{domain}");
    let spf_aligned = aspf == "r";
    let detail = format!(
        "{name} ({policy}) is kept. DKIM signs with d={domain}, the From domain, so DKIM is aligned \
         ({}) and mail from opngw passes it through DKIM. {}",
        if adkim == "s" { "strict" } else { "relaxed" },
        if spf_aligned {
            format!("SPF of the return path {bounce} aligns as well (relaxed alignment).")
        } else {
            format!(
                "SPF of the return path {bounce} does not align under aspf=s; DKIM alone carries DMARC."
            )
        }
    );
    DmarcPolicy {
        name: name.to_owned(),
        record: record.to_owned(),
        policy,
        inherited,
        adkim,
        aspf,
        dkim_aligned: true,
        spf_aligned,
        passes: true,
        detail,
    }
}

/// Looks at the mail records of `zone` around the sending domain `domain` (the zone itself or a
/// subdomain of it).
#[allow(clippy::too_many_lines)]
pub async fn survey(dns: Arc<dyn Dns>, zone: &str, domain: &str, ours: Ours<'_>) -> Survey {
    let relative = |name: &str| -> String {
        if name == zone {
            String::new()
        } else {
            name.strip_suffix(&format!(".{zone}"))
                .unwrap_or(name)
                .to_owned()
        }
    };
    let mut probes = vec![(Kind::Mx, zone.to_owned()), (Kind::Txt, zone.to_owned())];
    if domain != zone {
        probes.push((Kind::Mx, domain.to_owned()));
        probes.push((Kind::Txt, domain.to_owned()));
    }
    probes.push((Kind::Txt, format!("_dmarc.{domain}")));
    if domain != zone {
        probes.push((Kind::Txt, format!("_dmarc.{zone}")));
    }
    probes.extend(CNAME_PROBES.iter().map(|l| (Kind::Cname, under(l, zone))));
    probes.extend(TXT_PROBES.iter().map(|l| (Kind::Txt, under(l, zone))));
    probes.extend(MX_PROBES.iter().map(|l| (Kind::Mx, under(l, zone))));
    // DKIM keys behind a CNAME answer a TXT lookup as well; the CNAME is what the zone holds.
    probes.extend(
        CNAME_PROBES
            .iter()
            .filter(|l| l.ends_with("._domainkey"))
            .map(|l| (Kind::Txt, under(l, zone))),
    );
    let answers = run(Arc::clone(&dns), probes).await;

    let mut survey = Survey::default();
    let cnames: Vec<String> = answers
        .iter()
        .filter_map(|(k, n, a)| match (k, a) {
            (Kind::Cname, Ok(Answer::Cname(Some(_)))) => Some(n.clone()),
            _ => None,
        })
        .collect();
    let mut dmarc_at_domain = None;
    let mut dmarc_at_zone = None;
    let mut seen = std::collections::HashSet::new();
    for (_, name, answer) in &answers {
        let rel = relative(name);
        let answer = match answer {
            Ok(answer) => answer,
            Err(error) => {
                survey.errors.push(format!("{name}: {error}"));
                continue;
            }
        };
        let mut push = |record: ExistingRecord| {
            if seen.insert((
                record.kind.clone(),
                record.name.clone(),
                record.value.clone(),
            )) {
                survey.existing.push(record);
            }
        };
        match answer {
            Answer::Mx(found) => {
                for (priority, mx) in found {
                    let mx = host(mx);
                    if ours.mx.contains(&mx) {
                        continue;
                    }
                    if *name == domain {
                        survey.foreign_mx.push(mx.clone());
                    }
                    let role = if rel.is_empty() || *name == domain {
                        Role::InboundMx
                    } else {
                        Role::SendingSubdomain
                    };
                    push(ExistingRecord {
                        kind: "MX".into(),
                        name: name.clone(),
                        provider: mx_provider(&mx),
                        value: mx,
                        priority: Some(*priority),
                        role,
                    });
                }
            }
            Answer::Txt(found) => {
                if cnames.contains(name) {
                    continue;
                }
                for value in found {
                    if *name == format!("_dmarc.{domain}") || *name == format!("_dmarc.{zone}") {
                        if value.trim().to_ascii_lowercase().starts_with("v=dmarc1") {
                            if *name == format!("_dmarc.{domain}") {
                                dmarc_at_domain
                                    .get_or_insert_with(|| (name.clone(), value.clone()));
                            } else {
                                dmarc_at_zone.get_or_insert_with(|| (name.clone(), value.clone()));
                            }
                        } else {
                            continue;
                        }
                    }
                    if let Some((role, provider)) = classify_txt(&rel, value) {
                        push(ExistingRecord {
                            kind: "TXT".into(),
                            name: name.clone(),
                            value: value.clone(),
                            priority: None,
                            role,
                            provider,
                        });
                    }
                }
            }
            Answer::Cname(Some(target)) => {
                if let Some((role, provider)) = classify_cname(&rel, target) {
                    push(ExistingRecord {
                        kind: "CNAME".into(),
                        name: name.clone(),
                        value: target.clone(),
                        priority: None,
                        role,
                        provider,
                    });
                }
            }
            Answer::Cname(None) => {}
        }
    }
    survey.dmarc = match (dmarc_at_domain, dmarc_at_zone) {
        (Some((name, record)), _) => Some(dmarc_policy(
            &name,
            &record,
            false,
            domain,
            ours.return_path,
        )),
        (None, Some((name, record))) => {
            Some(dmarc_policy(&name, &record, true, domain, ours.return_path))
        }
        (None, None) => None,
    };
    if !survey.foreign_mx.is_empty() {
        survey.suggested_subdomain = suggest(dns, domain, ours.return_path).await;
    }
    survey
}

/// The first label of [`ROUTING_LABELS`] under `domain` without MX, TXT or CNAME records.
pub async fn suggest(dns: Arc<dyn Dns>, domain: &str, return_path: &str) -> Option<String> {
    let labels: Vec<&str> = ROUTING_LABELS
        .iter()
        .copied()
        .filter(|l| *l != return_path)
        .collect();
    let mut probes = Vec::new();
    for label in &labels {
        let name = format!("{label}.{domain}");
        probes.push((Kind::Mx, name.clone()));
        probes.push((Kind::Txt, name.clone()));
        probes.push((Kind::Cname, name));
    }
    let answers = run(dns, probes).await;
    labels
        .into_iter()
        .find(|label| {
            let name = format!("{label}.{domain}");
            answers
                .iter()
                .filter(|(_, n, _)| *n == name)
                .all(|(_, _, a)| match a {
                    Ok(Answer::Mx(v)) => v.is_empty(),
                    Ok(Answer::Txt(v)) => v.is_empty(),
                    Ok(Answer::Cname(v)) => v.is_none(),
                    Err(_) => false,
                })
        })
        .map(str::to_owned)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn providers_are_recognized() {
        assert_eq!(
            mx_provider("contoso-example.mail.protection.outlook.com."),
            Some(Provider::Microsoft365)
        );
        assert_eq!(
            mx_provider("ASPMX.L.GOOGLE.COM"),
            Some(Provider::GoogleWorkspace)
        );
        assert_eq!(
            mx_provider("alt1.aspmx.l.google.com"),
            Some(Provider::GoogleWorkspace)
        );
        assert_eq!(
            mx_provider("route2.mx.cloudflare.net"),
            Some(Provider::Cloudflare)
        );
        assert_eq!(mx_provider("mx.example.net"), None);
        assert_eq!(
            spf_provider("v=spf1 include:spf.protection.outlook.com -all"),
            Some(Provider::Microsoft365)
        );
        assert_eq!(
            spf_provider("v=spf1 ip4:192.0.2.1 include:_spf.google.com ~all"),
            Some(Provider::GoogleWorkspace)
        );
        assert_eq!(
            spf_provider("v=spf1 include:_spf.mx.cloudflare.net ~all"),
            Some(Provider::Cloudflare)
        );
        assert_eq!(
            spf_provider("v=spf1 include:amazonses.com ~all"),
            Some(Provider::AmazonSes)
        );
        assert_eq!(spf_provider("v=spf1 a mx -all"), None);
        assert_eq!(
            classify_txt("", "MS=ms12345678"),
            Some((Role::Verification, Some(Provider::Microsoft365)))
        );
        assert_eq!(
            classify_txt("", "google-site-verification=abc"),
            Some((Role::Verification, Some(Provider::GoogleWorkspace)))
        );
        assert_eq!(
            classify_txt("google._domainkey", "v=DKIM1; k=rsa; p=AB"),
            Some((Role::Dkim, Some(Provider::GoogleWorkspace)))
        );
        assert_eq!(
            classify_txt("cf-bounce", "v=spf1 include:_spf.mx.cloudflare.net ~all"),
            Some((Role::SendingSubdomain, Some(Provider::Cloudflare)))
        );
        assert_eq!(classify_txt("", "some-other-token=1"), None);
        assert_eq!(
            classify_cname(
                "selector1._domainkey",
                "selector1-contoso-example._domainkey.contoso.onmicrosoft.com"
            ),
            Some((Role::Dkim, Some(Provider::Microsoft365)))
        );
        assert_eq!(
            classify_cname(
                "enterpriseenrollment",
                "enterpriseenrollment-s.manage.microsoft.com"
            ),
            Some((Role::DeviceManagement, Some(Provider::Microsoft365)))
        );
        assert_eq!(
            classify_cname("s1._domainkey", "s1.domainkey.u123.wl.sendgrid.net"),
            Some((Role::Dkim, Some(Provider::SendGrid)))
        );
    }

    #[test]
    fn dmarc_alignment_is_reported() {
        let reject = dmarc_policy(
            "_dmarc.contoso.example",
            "v=DMARC1; p=reject;",
            false,
            "contoso.example",
            "opngw-bounce",
        );
        assert_eq!(reject.policy, "reject");
        assert_eq!((reject.adkim.as_str(), reject.aspf.as_str()), ("r", "r"));
        assert!(reject.dkim_aligned && reject.spf_aligned && reject.passes);
        assert!(reject.detail.contains("through DKIM"), "{}", reject.detail);

        let strict = dmarc_policy(
            "_dmarc.contoso.example",
            "v=DMARC1; p=quarantine; sp=reject; aspf=s",
            true,
            "mail.contoso.example",
            "opngw-bounce",
        );
        assert_eq!(strict.policy, "reject");
        assert!(strict.inherited && strict.dkim_aligned && !strict.spf_aligned && strict.passes);
    }
}
