//! The DNS plan of a sending domain and its verification (ADR-0108): a DKIM record under a new
//! selector, SPF (and optionally MX) on a dedicated return-path subdomain, and DMARC only where
//! the domain has none (neither at the domain nor, for a subdomain, inherited from its zone).
//! Nothing at the apex is required or changed: an existing SPF, MX, DKIM or DMARC record of the
//! domain's mail provider stays as it is ([`super::survey`] lists them as kept).
//!
//! **Only opngw's own records may ever change.** The plan holds nothing but names opngw owns: a
//! DKIM selector it generated, its return-path subdomain, routing MX records and a DMARC record
//! where none exists. Automatic DNS (a later step) creates exactly these and may update or delete
//! a record only through the provider id it tracked when it created it
//! ([`PlannedRecord::managed_id`], [`changeable`]); records found by the survey are never inputs
//! of a change.

use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::domains::TxtLookup;

/// What a record is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum Purpose {
    /// The DKIM public key (`<selector>._domainkey.<domain>`).
    Dkim,
    /// SPF of the return-path subdomain (the envelope sender of every message).
    ReturnPathSpf,
    /// MX of the return-path subdomain, where bounces go (only when the operator runs one).
    ReturnPathMx,
    /// A DMARC policy, if the domain has none.
    Dmarc,
    /// MX at the domain for email routing (ADR-0111): the edges' mail hosts.
    RoutingMx,
    /// MX at the return-path subdomain for bounces to SRS addresses (ADR-0111).
    RoutingBounceMx,
}

/// The result of checking one record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum RecordStatus {
    /// Not checked yet.
    Unchecked,
    /// Found as planned.
    Ok,
    /// Nothing at the name.
    Missing,
    /// Something else at the name (e.g. another DKIM key).
    Mismatch,
    /// A record that must not be duplicated exists with other content (e.g. a second SPF
    /// record); needs a manual decision, opngw never replaces it.
    Conflict,
    /// The domain has its own record (DMARC); it is kept.
    Exists,
    /// The lookup failed.
    Error,
    /// Not checked by opngw (MX).
    Skipped,
}

/// One record of the plan, ready to copy into a DNS provider.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct PlannedRecord {
    pub purpose: Purpose,
    /// `TXT` or `MX`.
    #[serde(rename = "type")]
    pub kind: String,
    /// Fully qualified name, without a trailing dot.
    pub name: String,
    /// The content (TXT value without quotes, or the MX host).
    pub value: String,
    /// MX priority.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub priority: Option<u16>,
    /// Whether sending waits for it.
    pub required: bool,
    pub status: RecordStatus,
    /// What was found or what to do, for people.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    /// The DNS provider's id of this record once automatic DNS created it. Automatic DNS updates
    /// or deletes a record only through this id: never a record it did not create.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub managed_id: Option<String>,
}

/// Whether automatic DNS may update or delete `record`: only when opngw created it and tracked
/// its id. Everything else in the zone, including a record at the same name, is left alone.
#[must_use]
pub fn changeable(record: &PlannedRecord) -> bool {
    record.managed_id.is_some()
}

/// The operator's part of the plan (`[email]`).
#[derive(Debug, Clone, Copy)]
pub struct Settings<'a> {
    /// Label of the return-path subdomain, e.g. `opngw-bounce`.
    pub return_path: &'a str,
    /// SPF mechanisms that authorize the relay, e.g. `include:spf.relay.example`.
    pub spf: &'a str,
    /// Host that receives bounces for the return-path subdomain, if any.
    pub bounce_mx: Option<&'a str>,
}

/// The return-path (envelope sender) domain of `domain`.
#[must_use]
pub fn return_path(settings: &Settings<'_>, domain: &str) -> String {
    format!("{}.{domain}", settings.return_path)
}

/// The DNS plan of `domain` with the DKIM key `public` under `selector`, unchecked. A DMARC record
/// is proposed only with `propose_dmarc` (the domain has no policy of its own or inherited).
#[must_use]
pub fn plan(
    settings: &Settings<'_>,
    domain: &str,
    selector: &str,
    public: &str,
    propose_dmarc: bool,
) -> Vec<PlannedRecord> {
    let record = |purpose, kind: &str, name: String, value: String, required| PlannedRecord {
        purpose,
        kind: kind.to_owned(),
        name,
        value,
        priority: None,
        required,
        status: RecordStatus::Unchecked,
        detail: None,
        managed_id: None,
    };
    let bounce = return_path(settings, domain);
    let mut records = vec![
        record(
            Purpose::Dkim,
            "TXT",
            format!("{selector}._domainkey.{domain}"),
            super::dkim::record(public),
            true,
        ),
        record(
            Purpose::ReturnPathSpf,
            "TXT",
            bounce.clone(),
            format!("v=spf1 {} -all", settings.spf),
            true,
        ),
    ];
    if let Some(mx) = settings.bounce_mx {
        records.push(PlannedRecord {
            priority: Some(10),
            ..record(Purpose::ReturnPathMx, "MX", bounce, mx.to_owned(), false)
        });
    }
    if propose_dmarc {
        records.push(record(
            Purpose::Dmarc,
            "TXT",
            format!("_dmarc.{domain}"),
            "v=DMARC1; p=none".to_owned(),
            false,
        ));
    }
    records
}

/// Tag values of a `tag=value; …` record, lowercased names, whitespace removed from values.
pub(crate) fn tags(text: &str) -> Vec<(String, String)> {
    text.split(';')
        .filter_map(|t| t.split_once('='))
        .map(|(k, v)| {
            (
                k.trim().to_ascii_lowercase(),
                v.chars().filter(|c| !c.is_whitespace()).collect(),
            )
        })
        .collect()
}

fn tag<'a>(tags: &'a [(String, String)], name: &str) -> Option<&'a str> {
    tags.iter()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.as_str())
}

/// Checks every record of `records` against DNS and sets its status and detail.
pub async fn check(lookup: &dyn TxtLookup, records: &mut [PlannedRecord]) {
    for record in records.iter_mut() {
        let (status, detail) = match record.purpose {
            Purpose::ReturnPathMx => (
                RecordStatus::Skipped,
                Some("not checked; needed once bounces are processed".to_owned()),
            ),
            Purpose::RoutingMx | Purpose::RoutingBounceMx => (
                RecordStatus::Skipped,
                Some("checked by the routing check".to_owned()),
            ),
            purpose => match lookup.txt(&record.name).await {
                Err(error) => (RecordStatus::Error, Some(error)),
                Ok(found) => match purpose {
                    Purpose::Dkim => dkim(&record.value, &found),
                    Purpose::ReturnPathSpf => spf(&record.value, &found),
                    _ => dmarc(&found),
                },
            },
        };
        record.status = status;
        record.detail = detail;
    }
}

/// Whether sending may be enabled: every required record is there.
#[must_use]
pub fn verified(records: &[PlannedRecord]) -> bool {
    records
        .iter()
        .filter(|r| r.required)
        .all(|r| r.status == RecordStatus::Ok)
}

fn dkim(planned: &str, found: &[String]) -> (RecordStatus, Option<String>) {
    let want = tags(planned);
    let key = tag(&want, "p");
    if found.is_empty() {
        return (RecordStatus::Missing, None);
    }
    if found.iter().any(|f| tag(&tags(f), "p") == key) {
        (RecordStatus::Ok, None)
    } else {
        (
            RecordStatus::Mismatch,
            Some("the record at this name holds another key".to_owned()),
        )
    }
}

fn spf(planned: &str, found: &[String]) -> (RecordStatus, Option<String>) {
    let spf: Vec<&String> = found
        .iter()
        .filter(|f| {
            f.split_whitespace()
                .next()
                .is_some_and(|v| v.eq_ignore_ascii_case("v=spf1"))
        })
        .collect();
    let normalize = |s: &str| s.split_whitespace().collect::<Vec<_>>().join(" ");
    match spf.as_slice() {
        [] => (RecordStatus::Missing, None),
        [one] if normalize(one).eq_ignore_ascii_case(&normalize(planned)) => {
            (RecordStatus::Ok, None)
        }
        [_] => (
            RecordStatus::Conflict,
            Some(
                "another SPF record exists at this name; opngw does not add a second one — \
                 replace it with the planned value if nothing else sends from this subdomain"
                    .to_owned(),
            ),
        ),
        _ => (
            RecordStatus::Conflict,
            Some("several SPF records exist at this name (SPF permerror)".to_owned()),
        ),
    }
}

fn dmarc(found: &[String]) -> (RecordStatus, Option<String>) {
    let Some(policy) = found.iter().find(|f| {
        f.trim()
            .get(..8)
            .is_some_and(|v| v.eq_ignore_ascii_case("v=DMARC1"))
    }) else {
        return (
            RecordStatus::Missing,
            Some(
                "recommended: without DMARC, large mailbox providers may reject bulk mail"
                    .to_owned(),
            ),
        );
    };
    let tags = tags(policy);
    let detail = if tag(&tags, "aspf").is_some_and(|v| v.eq_ignore_ascii_case("s")) {
        "the domain's DMARC policy is kept; SPF alignment is strict there, so DKIM (always \
         aligned) carries DMARC"
    } else {
        "the domain's DMARC policy is kept; DKIM and the return path align with it"
    };
    (RecordStatus::Exists, Some(detail.to_owned()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domains::StaticDns;

    const SETTINGS: Settings<'static> = Settings {
        return_path: "opngw-bounce",
        spf: "include:spf.relay.example",
        bounce_mx: Some("bounce.relay.example"),
    };

    #[test]
    fn the_plan_leaves_the_apex_alone() {
        let records = plan(&SETTINGS, "example.com", "opngw1", "KEY", true);
        let names: Vec<(&str, &str, &str)> = records
            .iter()
            .map(|r| (r.kind.as_str(), r.name.as_str(), r.value.as_str()))
            .collect();
        assert_eq!(
            names,
            [
                (
                    "TXT",
                    "opngw1._domainkey.example.com",
                    "v=DKIM1; k=rsa; p=KEY"
                ),
                (
                    "TXT",
                    "opngw-bounce.example.com",
                    "v=spf1 include:spf.relay.example -all"
                ),
                ("MX", "opngw-bounce.example.com", "bounce.relay.example"),
                ("TXT", "_dmarc.example.com", "v=DMARC1; p=none"),
            ]
        );
        assert!(records.iter().all(|r| r.name != "example.com"));
        assert!(
            records.iter().all(|r| !changeable(r)),
            "nothing is tracked yet"
        );
        // A domain with a DMARC policy gets none proposed.
        let records = plan(&SETTINGS, "example.com", "opngw1", "KEY", false);
        assert!(records.iter().all(|r| r.purpose != Purpose::Dmarc));
    }

    #[tokio::test]
    async fn verification_needs_dkim_and_the_return_path() {
        let dns = StaticDns::default();
        let mut records = plan(&SETTINGS, "example.com", "opngw1", "KEY", true);
        check(&dns, &mut records).await;
        assert!(!verified(&records));
        assert_eq!(records[0].status, RecordStatus::Missing);
        assert_eq!(records[2].status, RecordStatus::Skipped);
        assert_eq!(records[3].status, RecordStatus::Missing);

        // Split TXT strings arrive joined; whitespace inside values does not matter.
        dns.set("opngw1._domainkey.example.com", &["v=DKIM1; k=rsa; p=K EY"]);
        dns.set(
            "opngw-bounce.example.com",
            &["v=spf1 include:spf.relay.example ~all"],
        );
        check(&dns, &mut records).await;
        assert_eq!(records[0].status, RecordStatus::Ok);
        assert_eq!(records[1].status, RecordStatus::Conflict);
        // `v=spf10` is not an SPF record.
        dns.set("opngw-bounce.example.com", &["v=spf10 something"]);
        check(&dns, &mut records).await;
        assert_eq!(records[1].status, RecordStatus::Missing);
        assert!(!verified(&records));

        dns.set(
            "opngw-bounce.example.com",
            &["v=spf1  include:spf.relay.example -all", "other"],
        );
        dns.set("_dmarc.example.com", &["v=DMARC1; p=reject; aspf=s"]);
        check(&dns, &mut records).await;
        assert!(verified(&records));
        assert_eq!(records[3].status, RecordStatus::Exists);
        assert!(records[3].detail.as_deref().unwrap().contains("strict"));

        dns.set(
            "opngw1._domainkey.example.com",
            &["v=DKIM1; k=rsa; p=OTHER"],
        );
        dns.set(
            "opngw-bounce.example.com",
            &["v=spf1 include:spf.relay.example -all", "v=spf1 -all"],
        );
        check(&dns, &mut records).await;
        assert_eq!(records[0].status, RecordStatus::Mismatch);
        assert_eq!(records[1].status, RecordStatus::Conflict);
        assert!(!verified(&records));
    }
}
