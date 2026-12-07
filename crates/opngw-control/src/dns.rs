//! DNS providers for ACME DNS-01 (ADR-0018): create and remove the `_acme-challenge` TXT records.
//!
//! Providers belong to a tenant; their credentials are sealed with the vault and only opened by
//! the ACME client while an order runs, or for managed records (route records, ADR-0065;
//! automatic email DNS, ADR-0108 §13). Four kinds exist:
//!
//! - `cloudflare` – Cloudflare API with an API token (permission "Zone → DNS → Edit"); the zone is
//!   found by walking up the name.
//! - `webhook` – a service of the operator's choice: `POST {url}/present` and `POST {url}/cleanup`
//!   with `{"fqdn": "_acme-challenge.example.com.", "value": "…"}` (the body of lego's `httpreq`
//!   provider) and an optional bearer token. Tenants choose the URL, so it must start with one of
//!   the prefixes the operator allows in `[acme] dns_webhooks`; otherwise the control plane could
//!   be used to send requests into internal networks.
//! - `technitium` – a Technitium DNS Server (ADR-0116) with an API token of a user that may edit
//!   the zones; usually inside the LAN, so its base URL must start with one of the prefixes the
//!   operator allows in `[dns.technitium] allowed_urls`, like webhooks.
//! - `hetzner` – Hetzner DNS through the Hetzner Cloud API (ADR-0165) with an API token of a
//!   Hetzner Console project (read and write); the zone is found by walking up the name.
//!
//! Every kind is an adapter of the provider-neutral [`RecordProvider`] trait in its own module:
//! `dns/cloudflare.rs`, `dns/technitium.rs`, `dns/hetzner.rs` and `dns/webhook.rs`. Cloudflare,
//! Technitium and Hetzner manage records (`zone_for_name`, `records_at`, `ensure_managed_record`, `mutate_managed_record`);
//! webhooks only present and clean up DNS-01 challenges and refuse the record methods.
//! [`Provider`] is the stored form callers use; [`Provider::records`] picks the adapter and its
//! methods delegate to it. The shared rules – markers, ownership, record values and the preview
//! logic – stay in this module and its `ownership` and `rdata` children.
//!
//! A new provider implements [`RecordProvider`] in a new module, adds a [`Provider`] variant and
//! its arm in [`Provider::records`] and [`Provider::new`], and joins [`KINDS`], [`validate`] and,
//! if it manages records, [`manages_records`].

mod cloudflare;
mod hetzner;
pub mod ownership;
pub mod rdata;
mod technitium;
mod webhook;

use std::time::Duration;

use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Bytes;
use hyper::{Method, Request, StatusCode, header};
use hyper_rustls::{HttpsConnector, HttpsConnectorBuilder};
use hyper_util::client::legacy::Client as HyperClient;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Minimal external DNS record data used for deployment planning and managed-record recovery.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExternalRecord {
    pub id: Option<String>,
    pub kind: String,
    pub content: String,
    pub comment: Option<String>,
    /// MX preference when the provider returns it apart from the exchange (`content`).
    pub priority: Option<u16>,
}

/// Safe result of comparing one desired record with the provider's current records.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PreviewAction {
    Create,
    Exists,
    Conflict,
}

/// Read-only decision for one record declared by a deployment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeploymentDnsAction {
    Create,
    Unchanged,
    Update,
    Delete,
    Unmanaged,
    Pending,
    Conflict,
}

impl DeploymentDnsAction {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Create => "create",
            Self::Unchanged => "unchanged",
            Self::Update => "update",
            Self::Delete => "delete",
            Self::Unmanaged => "unmanaged",
            Self::Pending => "pending",
            Self::Conflict => "conflict",
        }
    }
}

/// Plans removal only for a record that is still owned by opngw and matches the previous
/// revision's value. A declaration without an owned provider record is never deleted.
#[must_use]
pub fn deployment_dns_removal_action(
    kind: &str,
    previous_content: &str,
    records: &[ExternalRecord],
    owned: Option<PlanOwnership<'_>>,
) -> DeploymentDnsAction {
    let Some(owned) = owned else {
        return DeploymentDnsAction::Unmanaged;
    };
    if owned.kind != kind || !record_value_matches(kind, previous_content, owned.content) {
        return DeploymentDnsAction::Conflict;
    }
    if owned.state == "pending" || owned.pending_action.is_some() {
        return DeploymentDnsAction::Pending;
    }
    if owned.state != "active" {
        return DeploymentDnsAction::Conflict;
    }
    let Some(record_id) = owned.remote_record_id else {
        return DeploymentDnsAction::Conflict;
    };
    let Some(remote) = records
        .iter()
        .find(|record| record.id.as_deref() == Some(record_id))
    else {
        return DeploymentDnsAction::Conflict;
    };
    if remote.kind != kind
        || remote.comment.as_deref() != Some(&format!("opngw-managed:{}", owned.id))
        || !record_value_matches(kind, owned.content, &comparable(remote))
    {
        return DeploymentDnsAction::Conflict;
    }
    DeploymentDnsAction::Delete
}

/// Stored ownership fields needed for a read-only comparison.
#[derive(Debug, Clone, Copy)]
pub struct PlanOwnership<'a> {
    pub id: uuid::Uuid,
    pub kind: &'a str,
    pub content: &'a str,
    pub state: &'a str,
    pub pending_action: Option<&'a str>,
    pub remote_record_id: Option<&'a str>,
}

/// Drift and synchronization classification for one opngw-owned DNS record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ManagedDnsDriftStatus {
    /// Active owned record matches live provider state and the latest deployed declaration.
    InSync,
    /// Creation or mutation intent is currently in flight.
    Pending,
    /// Active owned record matches live provider state, but the latest deployment declares a
    /// different value.
    OutOfDate,
    /// Active owned record matches live provider state, but is no longer declared in the latest
    /// deployment.
    Orphaned,
    /// The live provider record carries opngw's marker, but its value was modified externally.
    DriftedValue,
    /// The live provider record's marker or type no longer matches opngw ownership.
    DriftedMarker,
    /// The resolved provider zone ID no longer matches opngw's stored zone ID.
    DriftedZone,
    /// The stored provider record ID is missing from the live zone (externally deleted).
    MissingRemote,
    /// An incompatible external record coexists at this name or the stored record is malformed.
    Conflict,
}

impl ManagedDnsDriftStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InSync => "in_sync",
            Self::Pending => "pending",
            Self::OutOfDate => "out_of_date",
            Self::Orphaned => "orphaned",
            Self::DriftedValue => "drifted_value",
            Self::DriftedMarker => "drifted_marker",
            Self::DriftedZone => "drifted_zone",
            Self::MissingRemote => "missing_remote",
            Self::Conflict => "conflict",
        }
    }

    /// True when the live provider state diverged externally from opngw's ownership ledger.
    #[must_use]
    pub const fn is_external_drift(self) -> bool {
        matches!(
            self,
            Self::DriftedValue
                | Self::DriftedMarker
                | Self::DriftedZone
                | Self::MissingRemote
                | Self::Conflict
        )
    }
}

/// Classifies one opngw-owned record against live provider records, the resolved zone ID, and the
/// latest deployed declaration value (if still declared).
#[must_use]
pub fn classify_managed_drift(
    owned: PlanOwnership<'_>,
    stored_zone_id: Option<&str>,
    live_zone_id: Option<&str>,
    records: &[ExternalRecord],
    deployed_content: Option<&str>,
) -> ManagedDnsDriftStatus {
    if owned.state == "pending" || owned.pending_action.is_some() {
        return ManagedDnsDriftStatus::Pending;
    }
    if owned.state != "active" {
        return ManagedDnsDriftStatus::Conflict;
    }
    let Some(record_id) = owned.remote_record_id else {
        return ManagedDnsDriftStatus::Conflict;
    };
    if stored_zone_id.is_none() || live_zone_id.is_some_and(|zone| Some(zone) != stored_zone_id) {
        return ManagedDnsDriftStatus::DriftedZone;
    }
    let Some(remote) = records
        .iter()
        .find(|record| record.id.as_deref() == Some(record_id))
    else {
        return ManagedDnsDriftStatus::MissingRemote;
    };
    let expected_marker = format!("opngw-managed:{}", owned.id);
    if remote.comment.as_deref() != Some(expected_marker.as_str()) || remote.kind != owned.kind {
        return ManagedDnsDriftStatus::DriftedMarker;
    }
    if !record_value_matches(owned.kind, owned.content, &comparable(remote)) {
        return ManagedDnsDriftStatus::DriftedValue;
    }
    let Some(desired) = deployed_content else {
        return ManagedDnsDriftStatus::Orphaned;
    };
    let others: Vec<_> = records
        .iter()
        .filter(|record| record.id.as_deref() != Some(record_id))
        .cloned()
        .collect();
    if preview_action_in(owned.kind, desired, &others, rdata::is_set_kind(owned.kind))
        != PreviewAction::Create
    {
        return ManagedDnsDriftStatus::Conflict;
    }
    if record_value_matches(owned.kind, desired, owned.content) {
        ManagedDnsDriftStatus::InSync
    } else {
        ManagedDnsDriftStatus::OutOfDate
    }
}

/// Plans one declared record without adopting any unowned provider record.
#[must_use]
pub fn deployment_dns_action(
    kind: &str,
    desired: &str,
    records: &[ExternalRecord],
    owned: Option<PlanOwnership<'_>>,
) -> DeploymentDnsAction {
    let Some(owned) = owned else {
        return if preview_action(kind, desired, records) == PreviewAction::Create {
            DeploymentDnsAction::Create
        } else {
            DeploymentDnsAction::Conflict
        };
    };
    if owned.kind != kind {
        return DeploymentDnsAction::Conflict;
    }
    if owned.pending_action.is_some() || owned.state == "pending" {
        return DeploymentDnsAction::Pending;
    }
    if owned.state != "active" {
        return DeploymentDnsAction::Conflict;
    }
    let Some(record_id) = owned.remote_record_id else {
        return DeploymentDnsAction::Conflict;
    };
    let Some(remote) = records
        .iter()
        .find(|record| record.id.as_deref() == Some(record_id))
    else {
        return DeploymentDnsAction::Conflict;
    };
    if remote.comment.as_deref() != Some(&format!("opngw-managed:{}", owned.id))
        || remote.kind != kind
        || !record_value_matches(kind, owned.content, &comparable(remote))
    {
        return DeploymentDnsAction::Conflict;
    }
    let others: Vec<_> = records
        .iter()
        .filter(|record| record.id.as_deref() != Some(record_id))
        .cloned()
        .collect();
    if preview_action(kind, desired, &others) != PreviewAction::Create {
        return DeploymentDnsAction::Conflict;
    }
    if record_value_matches(kind, desired, owned.content) {
        DeploymentDnsAction::Unchanged
    } else {
        DeploymentDnsAction::Update
    }
}

fn record_value_matches(kind: &str, expected: &str, actual: &str) -> bool {
    preview_action(
        kind,
        expected,
        &[ExternalRecord {
            id: None,
            kind: kind.into(),
            content: actual.into(),
            comment: None,
            priority: None,
        }],
    ) == PreviewAction::Exists
}

impl PreviewAction {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Create => "create",
            Self::Exists => "exists",
            Self::Conflict => "conflict",
        }
    }
}

/// Never suggests overwriting an existing record, including mail records.
#[must_use]
pub fn preview_action(kind: &str, content: &str, records: &[ExternalRecord]) -> PreviewAction {
    preview_action_in(kind, content, records, false)
}

/// The comparable form of a provider record: canonical (ADR-0115), with the MX preference in front
/// of the exchange when the provider returned it apart.
#[must_use]
pub fn comparable(record: &ExternalRecord) -> String {
    match (record.kind.as_str(), record.priority) {
        ("MX", Some(priority)) if !record.content.trim().contains(char::is_whitespace) => {
            format!(
                "{priority} {}",
                record
                    .content
                    .trim()
                    .trim_end_matches('.')
                    .to_ascii_lowercase()
            )
        }
        (kind, _) => rdata::canonical_or_raw(kind, &record.content),
    }
}

fn split_mx(content: &str) -> (Option<&str>, String) {
    let content = content.trim();
    let (preference, exchange) = match content.split_once(char::is_whitespace) {
        Some((preference, exchange)) => (Some(preference), exchange.trim()),
        None => (None, content),
    };
    (
        preference,
        exchange.trim_end_matches('.').to_ascii_lowercase(),
    )
}

/// Whether `record` holds the value `content` of `kind`.
fn content_matches(kind: &str, content: &str, record: &ExternalRecord) -> bool {
    match kind {
        "AAAA" => match (
            record.content.parse::<std::net::Ipv6Addr>(),
            content.parse::<std::net::Ipv6Addr>(),
        ) {
            (Ok(actual), Ok(desired)) => actual == desired,
            _ => false,
        },
        "CNAME" => record
            .content
            .trim_end_matches('.')
            .eq_ignore_ascii_case(content.trim_end_matches('.')),
        // The email code passes the exchange alone; managed records the canonical form.
        "MX" => {
            let (want_pref, want) = split_mx(content);
            let actual = comparable(record);
            let (have_pref, have) = split_mx(&actual);
            want == have && (want_pref.is_none() || have_pref.is_none() || want_pref == have_pref)
        }
        "SRV" | "CAA" | "NS" => {
            rdata::canonical_or_raw(kind, content).eq_ignore_ascii_case(&comparable(record))
        }
        _ => record.content.eq_ignore_ascii_case(content),
    }
}

/// [`preview_action`]; with `sets`, values of the record-set types (TXT, MX, SRV, CAA, NS, ADR-0115)
/// may sit next to other values of their type, except a second TXT policy record (`v=spf1`, …).
#[must_use]
pub fn preview_action_in(
    kind: &str,
    content: &str,
    records: &[ExternalRecord],
    sets: bool,
) -> PreviewAction {
    let same = records
        .iter()
        .any(|record| record.kind == kind && content_matches(kind, content, record));
    if kind == "CNAME" {
        return if records.is_empty() {
            PreviewAction::Create
        } else if same
            && records
                .iter()
                .all(|record| record.kind == "CNAME" && content_matches(kind, content, record))
        {
            PreviewAction::Exists
        } else {
            PreviewAction::Conflict
        };
    }
    let blocking_type =
        |record: &ExternalRecord| record.kind == "CNAME" || (record.kind == "NS" && kind != "NS");
    if (sets && rdata::is_set_kind(kind)) || matches!(kind, "SRV" | "CAA" | "NS") {
        let policy = (kind == "TXT")
            .then(|| rdata::txt_policy_tag(content))
            .flatten();
        let clash = records.iter().any(|record| {
            blocking_type(record)
                || (record.kind == kind
                    && policy.is_some()
                    && rdata::txt_policy_tag(&record.content) == policy
                    && !content_matches(kind, content, record))
        });
        return if clash {
            PreviewAction::Conflict
        } else if same {
            PreviewAction::Exists
        } else {
            PreviewAction::Create
        };
    }
    if records.iter().any(|record| {
        record.kind == kind && !content_matches(kind, content, record) || blocking_type(record)
    }) {
        PreviewAction::Conflict
    } else if same {
        PreviewAction::Exists
    } else {
        PreviewAction::Create
    }
}

/// A TXT record's content as one string: Cloudflare may return it quoted and split into
/// character-strings (`"v=DKIM1; …" "…"`).
#[must_use]
pub fn txt_content(content: &str) -> String {
    let trimmed = content.trim();
    if !trimmed.starts_with('"') {
        return trimmed.to_owned();
    }
    let mut out = String::new();
    let mut inside = false;
    let mut escaped = false;
    for c in trimmed.chars() {
        match (inside, escaped, c) {
            (true, true, _) => {
                out.push(c);
                escaped = false;
            }
            (true, false, '\\') => escaped = true,
            (_, false, '"') => inside = !inside,
            (true, false, _) => out.push(c),
            _ => {}
        }
    }
    out
}

/// Kinds a tenant can configure.
pub const KINDS: [&str; 4] = ["cloudflare", "hetzner", "technitium", "webhook"];

/// Whether providers of `kind` can list, create, update and delete records (not only DNS-01).
#[must_use]
pub fn manages_records(kind: &str) -> bool {
    matches!(kind, "cloudflare" | "hetzner" | "technitium")
}
/// Default wait between creating the records and asking the CA to validate.
pub const DEFAULT_PROPAGATION: u64 = 30;
/// Upper bound of the propagation wait.
pub const MAX_PROPAGATION: u64 = 600;
/// Default Cloudflare API base.
pub const CLOUDFLARE_API: &str = "https://api.cloudflare.com/client/v4";
/// Hetzner Cloud API base (ADR-0165); tests build [`Provider::Hetzner`] with a local mock instead.
pub const HETZNER_API: &str = "https://api.hetzner.cloud/v1";

const TIMEOUT: Duration = Duration::from_secs(30);
const MAX_RESPONSE: usize = 256 * 1024;

fn valid_provider_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
}

/// An ownership or value mismatch must be surfaced as a conflict, not retried as a network error.
#[derive(Debug, Clone, Copy)]
pub enum ManagedMutationError {
    Conflict,
    Unavailable,
}

/// Non-secret settings of a provider (stored as JSON).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    /// Base URL (`webhook` and `technitium`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// Seconds to wait for the records to reach all authoritative name servers.
    pub propagation_seconds: u64,
}

/// Checks the settings of a new provider.
///
/// # Errors
///
/// Returns a message for the API if the kind is unknown, the URL is missing or not allowed, or
/// the propagation wait is out of range.
pub fn validate(
    kind: &str,
    settings: &Settings,
    allowed_webhooks: &[String],
    allowed_technitium: &[String],
) -> Result<(), String> {
    if settings.propagation_seconds > MAX_PROPAGATION {
        return Err(format!(
            "propagation_seconds must be at most {MAX_PROPAGATION}"
        ));
    }
    match (kind, &settings.url) {
        ("cloudflare", None) => Ok(()),
        ("cloudflare", Some(_)) => Err("cloudflare providers take no URL".into()),
        ("hetzner", None) => Ok(()),
        ("hetzner", Some(_)) => Err("hetzner providers take no URL".into()),
        ("webhook", Some(url)) => url_allowed(url, allowed_webhooks, WEBHOOK_ALLOWLIST),
        ("webhook", None) => Err("webhook providers need a URL".into()),
        ("technitium", Some(url)) => url_allowed(url, allowed_technitium, TECHNITIUM_ALLOWLIST),
        ("technitium", None) => Err("Technitium providers need the server's URL".into()),
        _ => Err(format!("kind must be one of {}", KINDS.join(", "))),
    }
}

/// Where the operator allows the URLs of one provider kind.
#[derive(Clone, Copy)]
struct Allowlist {
    what: &'static str,
    setting: &'static str,
}

const WEBHOOK_ALLOWLIST: Allowlist = Allowlist {
    what: "webhook",
    setting: "[acme] dns_webhooks",
};

const TECHNITIUM_ALLOWLIST: Allowlist = Allowlist {
    what: "Technitium",
    setting: "[dns.technitium] allowed_urls",
};

/// A provider URL must start with an allowed prefix (each ends with `/`, see
/// [`normalize_prefix`]).
fn url_allowed(url: &str, allowed: &[String], list: Allowlist) -> Result<(), String> {
    let Allowlist { what, setting } = list;
    let parsed = url::Url::parse(url).map_err(|_| format!("invalid {what} URL"))?;
    if !matches!(parsed.scheme(), "https" | "http")
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return Err(format!(
            "the {what} URL must be http(s) without credentials, query or fragment"
        ));
    }
    let with_slash = format!("{}/", parsed.as_str().trim_end_matches('/'));
    if allowed.iter().any(|prefix| with_slash.starts_with(prefix)) {
        Ok(())
    } else if allowed.is_empty() {
        Err(format!(
            "{what} DNS providers are disabled ({setting} in control.toml)"
        ))
    } else {
        Err(format!(
            "the {what} URL is not in the list allowed by the operator ({setting})"
        ))
    }
}

/// Normalizes an allowed webhook prefix: parsed, with a trailing `/` so that
/// `https://dns.example` does not also allow `https://dns.example.evil`.
#[must_use]
pub fn normalize_prefix(prefix: &str) -> Option<String> {
    let parsed = url::Url::parse(prefix).ok()?;
    Some(format!("{}/", parsed.as_str().trim_end_matches('/')))
}

/// A provider ready to use.
#[derive(Debug, Clone)]
pub enum Provider {
    /// Cloudflare API.
    Cloudflare {
        /// API base.
        api: String,
        /// API token.
        token: String,
    },
    /// Operator-approved webhook.
    Webhook {
        /// Base URL.
        url: String,
        /// Bearer token (may be empty).
        token: String,
    },
    /// Operator-approved Technitium DNS Server.
    Technitium {
        /// Base URL of the web service (without `/api`).
        url: String,
        /// API token.
        token: String,
    },
    /// Hetzner DNS through the Hetzner Cloud API (ADR-0165).
    Hetzner {
        /// API base without trailing `/` ([`HETZNER_API`]).
        api: String,
        /// API token of a Hetzner Console project (read and write).
        token: String,
    },
}

/// The record contract of a DNS provider adapter (ADR-0065, ADR-0115, ADR-0116): one public name
/// resolves to a zone, the records at a name are read in opngw's comparable form, a managed
/// record is created once per operation ID and later updated or deleted only by its stable ID
/// after re-checking its marker, plus the DNS-01 challenge of ADR-0018.
///
/// Every adapter lives in its own module under `dns/` and borrows the shared [`Client`];
/// [`Provider::records`] picks the adapter for a stored provider. A new provider implements this
/// trait; kinds that only answer DNS-01 refuse the record methods like the webhook adapter.
#[async_trait::async_trait]
pub trait RecordProvider: Send + Sync {
    /// Resolves the provider zone currently responsible for one public name.
    async fn zone_for_name(&self, name: &str) -> Result<String, String>;

    /// Reads records at exactly one DNS name.
    async fn records_at(&self, name: &str) -> Result<Vec<ExternalRecord>, String>;

    /// Creates a previously absent record marked with `opngw-managed:<operation_id>`, or recovers
    /// the marked record a crashed attempt created; returns `(zone id, record id)`. With `sets`,
    /// the value may join other values of its type at the name. `priority` is the MX preference
    /// when `content` is the exchange alone.
    async fn ensure_managed_record(
        &self,
        name: &str,
        kind: &str,
        content: &str,
        priority: Option<u16>,
        operation_id: uuid::Uuid,
        sets: bool,
    ) -> Result<(String, String), String>;

    /// Updates (`desired`) or deletes (`None`) the record `record_id` in `zone_id` after
    /// re-checking its zone, marker, type and old value.
    #[allow(clippy::too_many_arguments)]
    async fn mutate_managed_record(
        &self,
        name: &str,
        kind: &str,
        old_content: &str,
        desired: Option<&str>,
        operation_id: uuid::Uuid,
        zone_id: &str,
        record_id: &str,
        sets: bool,
    ) -> Result<(), ManagedMutationError>;

    /// Creates the DNS-01 TXT record `fqdn` (absolute, with trailing dot) = `value`; returns a
    /// reference for [`RecordProvider::cleanup`].
    async fn present(&self, fqdn: &str, value: &str) -> Result<String, String>;

    /// Removes a record created by [`RecordProvider::present`].
    async fn cleanup(&self, fqdn: &str, value: &str, record: &str) -> Result<(), String>;
}

impl Provider {
    /// The adapter implementing the record contract for this provider.
    #[must_use]
    pub fn records<'a>(&'a self, client: &'a Client) -> Box<dyn RecordProvider + 'a> {
        match self {
            Self::Cloudflare { api, token } => Box::new(cloudflare::Api::new(client, api, token)),
            Self::Webhook { url, token } => Box::new(webhook::Api::new(client, url, token)),
            Self::Technitium { url, token } => Box::new(technitium::Api::new(client, url, token)),
            Self::Hetzner { api, token } => Box::new(hetzner::Api::new(client, api, token)),
        }
    }

    /// Resolves the provider zone currently responsible for one public name.
    ///
    /// # Errors
    ///
    /// Returns a message if the provider cannot resolve zones or the request fails.
    pub async fn zone_for_name(&self, client: &Client, name: &str) -> Result<String, String> {
        self.records(client).zone_for_name(name).await
    }

    /// Reads records at exactly one DNS name. Webhooks remain ACME-only until they implement
    /// an authenticated inventory contract.
    ///
    /// # Errors
    ///
    /// Returns a message if the provider cannot list records or the request fails.
    pub async fn records_at(
        &self,
        client: &Client,
        name: &str,
    ) -> Result<Vec<ExternalRecord>, String> {
        self.records(client).records_at(name).await
    }

    /// Creates only a previously absent record, marked with a durable opngw operation ID. A
    /// retry after a crash recovers the exact marked provider record instead of creating a copy.
    ///
    /// # Errors
    ///
    /// Returns a message if the provider is unsupported, the name is taken or the request fails.
    pub async fn ensure_managed_record(
        &self,
        client: &Client,
        name: &str,
        kind: &str,
        content: &str,
        operation_id: uuid::Uuid,
    ) -> Result<(String, String), String> {
        self.ensure_managed_record_with_priority(client, name, kind, content, None, operation_id)
            .await
    }

    /// [`Provider::ensure_managed_record`] with the priority of an MX record (ADR-0108 §13).
    ///
    /// # Errors
    ///
    /// Returns a message if the provider is unsupported, the name is taken or the request fails.
    pub async fn ensure_managed_record_with_priority(
        &self,
        client: &Client,
        name: &str,
        kind: &str,
        content: &str,
        priority: Option<u16>,
        operation_id: uuid::Uuid,
    ) -> Result<(String, String), String> {
        self.ensure_inner(
            client,
            name,
            kind,
            content,
            priority,
            operation_id,
            rdata::is_set_kind(kind),
        )
        .await
    }

    /// Creates one value of any managed type (ADR-0115) in its canonical form; values of the
    /// record-set types may join other values of their type at the name.
    ///
    /// # Errors
    ///
    /// Returns a message if the provider is unsupported, the name is taken or the request fails.
    pub async fn ensure_record(
        &self,
        client: &Client,
        name: &str,
        value: &rdata::Value,
        operation_id: uuid::Uuid,
    ) -> Result<(String, String), String> {
        self.ensure_inner(
            client,
            name,
            value.kind(),
            &value.canonical(),
            None,
            operation_id,
            true,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn ensure_inner(
        &self,
        client: &Client,
        name: &str,
        kind: &str,
        content: &str,
        priority: Option<u16>,
        operation_id: uuid::Uuid,
        sets: bool,
    ) -> Result<(String, String), String> {
        self.records(client)
            .ensure_managed_record(name, kind, content, priority, operation_id, sets)
            .await
    }

    /// Updates or deletes one recorded provider ID only after checking its marker and old value.
    /// Re-reading on retry recognizes a completed PATCH or DELETE after a lost response.
    ///
    /// # Errors
    ///
    /// Returns [`ManagedMutationError::Conflict`] if the record changed outside opngw and
    /// [`ManagedMutationError::Unavailable`] if the provider cannot be reached or is unsupported.
    #[allow(clippy::too_many_arguments)]
    pub async fn mutate_managed_record(
        &self,
        client: &Client,
        name: &str,
        kind: &str,
        old_content: &str,
        desired: Option<&str>,
        operation_id: uuid::Uuid,
        zone_id: &str,
        record_id: &str,
    ) -> Result<(), ManagedMutationError> {
        // Managed records (ADR-0115) store canonical values; the record-set types may sit next to
        // other values of their type. A/AAAA/CNAME keep the single-value rule.
        let sets = rdata::is_set_kind(kind);
        self.mutate_inner(
            client,
            name,
            kind,
            old_content,
            desired,
            operation_id,
            (zone_id, record_id),
            sets,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn mutate_inner(
        &self,
        client: &Client,
        name: &str,
        kind: &str,
        old_content: &str,
        desired: Option<&str>,
        operation_id: uuid::Uuid,
        (zone_id, record_id): (&str, &str),
        sets: bool,
    ) -> Result<(), ManagedMutationError> {
        self.records(client)
            .mutate_managed_record(
                name,
                kind,
                old_content,
                desired,
                operation_id,
                zone_id,
                record_id,
                sets,
            )
            .await
    }

    /// Builds a provider from its stored kind, settings and opened secret. A Technitium URL is
    /// checked against the operator's allowlist again, so removing a prefix from
    /// `[dns.technitium] allowed_urls` stops providers that were created before.
    ///
    /// # Errors
    ///
    /// Returns an error for unknown kinds, a webhook or Technitium server without URL, or a
    /// Technitium URL the operator no longer allows.
    pub fn new(
        kind: &str,
        settings: &Settings,
        secret: String,
        cloudflare_api: &str,
        allowed_technitium: &[String],
    ) -> Result<Self, String> {
        match kind {
            "cloudflare" => Ok(Self::Cloudflare {
                api: cloudflare_api.trim_end_matches('/').to_owned(),
                token: secret,
            }),
            "hetzner" => Ok(Self::Hetzner {
                api: HETZNER_API.to_owned(),
                token: secret,
            }),
            "webhook" => Ok(Self::Webhook {
                url: settings
                    .url
                    .clone()
                    .ok_or("webhook provider without URL")?
                    .trim_end_matches('/')
                    .to_owned(),
                token: secret,
            }),
            "technitium" => {
                let url = settings
                    .url
                    .as_deref()
                    .ok_or("Technitium provider without URL")?;
                url_allowed(url, allowed_technitium, TECHNITIUM_ALLOWLIST)?;
                Ok(Self::Technitium {
                    url: url.trim_end_matches('/').to_owned(),
                    token: secret,
                })
            }
            other => Err(format!("unknown DNS provider kind {other}")),
        }
    }

    /// Creates the TXT record `fqdn` (absolute, with trailing dot) = `value`; returns a reference
    /// for [`Provider::cleanup`].
    ///
    /// # Errors
    ///
    /// Returns the provider's error.
    pub async fn present(
        &self,
        client: &Client,
        fqdn: &str,
        value: &str,
    ) -> Result<String, String> {
        self.records(client).present(fqdn, value).await
    }

    /// Removes a record created by [`Provider::present`].
    ///
    /// # Errors
    ///
    /// Returns the provider's error.
    pub async fn cleanup(
        &self,
        client: &Client,
        fqdn: &str,
        value: &str,
        record: &str,
    ) -> Result<(), String> {
        self.records(client).cleanup(fqdn, value, record).await
    }
}

/// HTTP(S) client for the providers' APIs.
#[derive(Debug, Clone)]
pub struct Client {
    http: HyperClient<HttpsConnector<HttpConnector>, Full<Bytes>>,
}

impl Default for Client {
    fn default() -> Self {
        let connector = HttpsConnectorBuilder::new()
            .with_webpki_roots()
            .https_or_http()
            .enable_http1()
            .build();
        Self {
            http: HyperClient::builder(TokioExecutor::new()).build(connector),
        }
    }
}

impl Client {
    /// POSTs a form (`application/x-www-form-urlencoded`) without an `Authorization` header and
    /// returns the JSON answer of a 2xx response. The token of APIs like Technitium's travels in
    /// the body, so it never appears in URLs or access logs.
    async fn post_form(&self, url: &str, form: &[(&str, &str)]) -> Result<Value, String> {
        let body = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs(form)
            .finish();
        let request = Request::builder()
            .method(Method::POST)
            .uri(url)
            .header(header::ACCEPT, "application/json")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Full::from(body))
            .map_err(|e| e.to_string())?;
        self.send(url, request).await
    }

    async fn call(
        &self,
        method: Method,
        url: &str,
        token: &str,
        body: Option<&Value>,
    ) -> Result<Value, String> {
        let request = json_request(method, url, token, body)?;
        self.send(url, request).await
    }

    /// Sends a JSON request and hands back the answer whatever its status, for adapters that retry
    /// rate limits and server errors themselves (Hetzner, ADR-0165). Only transport failures are
    /// errors; they name the URL, never the token or the request body.
    async fn exchange(
        &self,
        method: Method,
        url: &str,
        token: &str,
        body: Option<&Value>,
    ) -> Result<Answer, String> {
        let request = json_request(method, url, token, body)?;
        let response = tokio::time::timeout(TIMEOUT, self.http.request(request))
            .await
            .map_err(|_| format!("{url}: timeout"))?
            .map_err(|e| format!("{url}: {e}"))?;
        let status = response.status();
        let retry_after = response
            .headers()
            .get(header::RETRY_AFTER)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.trim().parse::<u64>().ok());
        let bytes = Limited::new(response.into_body(), MAX_RESPONSE)
            .collect()
            .await
            .map_err(|e| e.to_string())?
            .to_bytes();
        Ok(Answer {
            status,
            retry_after,
            body: serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        })
    }

    async fn send(&self, url: &str, request: Request<Full<Bytes>>) -> Result<Value, String> {
        let response = tokio::time::timeout(TIMEOUT, self.http.request(request))
            .await
            .map_err(|_| format!("{url}: timeout"))?
            .map_err(|e| format!("{url}: {e}"))?;
        let status = response.status();
        let bytes = Limited::new(response.into_body(), MAX_RESPONSE)
            .collect()
            .await
            .map_err(|e| e.to_string())?
            .to_bytes();
        if !status.is_success() {
            let text = String::from_utf8_lossy(&bytes[..bytes.len().min(200)]).into_owned();
            return Err(format!("DNS provider answered HTTP {status}: {text}"));
        }
        Ok(serde_json::from_slice(&bytes).unwrap_or(Value::Null))
    }
}

/// A JSON request with an optional bearer token.
fn json_request(
    method: Method,
    url: &str,
    token: &str,
    body: Option<&Value>,
) -> Result<Request<Full<Bytes>>, String> {
    let mut request = Request::builder()
        .method(method)
        .uri(url)
        .header(header::ACCEPT, "application/json");
    if !token.is_empty() {
        request = request.header(header::AUTHORIZATION, format!("Bearer {token}"));
    }
    match body {
        Some(b) => request
            .header(header::CONTENT_TYPE, "application/json")
            .body(Full::from(b.to_string())),
        None => request.body(Full::default()),
    }
    .map_err(|e| e.to_string())
}

/// One answer of [`Client::exchange`].
struct Answer {
    status: StatusCode,
    /// Seconds of a numeric `Retry-After` header.
    retry_after: Option<u64>,
    /// The JSON body, or `null`.
    body: Value,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn deployment_preview_preserves_unowned_and_mail_records() {
        let record = |kind: &str, content: &str| ExternalRecord {
            id: None,
            kind: kind.into(),
            content: content.into(),
            comment: None,
            priority: None,
        };
        assert_eq!(
            preview_action("A", "192.0.2.10", &[]),
            PreviewAction::Create
        );
        assert_eq!(
            preview_action("A", "192.0.2.10", &[record("MX", "10 mail.example.com")]),
            PreviewAction::Create
        );
        assert_eq!(
            preview_action("A", "192.0.2.10", &[record("A", "192.0.2.10")]),
            PreviewAction::Exists
        );
        assert_eq!(
            preview_action("A", "192.0.2.10", &[record("A", "192.0.2.11")]),
            PreviewAction::Conflict
        );
        assert_eq!(
            preview_action(
                "CNAME",
                "target.example.com",
                &[record("TXT", "v=spf1 -all")]
            ),
            PreviewAction::Conflict
        );
        assert_eq!(
            preview_action(
                "CNAME",
                "target.example.com",
                &[record("CNAME", "target.example.com.")]
            ),
            PreviewAction::Exists
        );
        assert_eq!(
            preview_action(
                "AAAA",
                "2001:db8::1",
                &[record("AAAA", "2001:0db8:0:0:0:0:0:1")]
            ),
            PreviewAction::Exists
        );
    }

    #[test]
    fn deployment_plan_requires_matching_ownership_before_update() {
        let id = uuid::Uuid::now_v7();
        let marker = format!("opngw-managed:{id}");
        let mut remote = ExternalRecord {
            id: Some("record-1".into()),
            kind: "A".into(),
            content: "192.0.2.10".into(),
            comment: Some(marker),
            priority: None,
        };
        let ownership = || PlanOwnership {
            id,
            kind: "A",
            content: "192.0.2.10",
            state: "active",
            pending_action: None,
            remote_record_id: Some("record-1"),
        };
        assert_eq!(
            deployment_dns_action("A", "192.0.2.11", &[], None),
            DeploymentDnsAction::Create
        );
        assert_eq!(
            deployment_dns_action("A", "192.0.2.10", &[remote.clone()], None),
            DeploymentDnsAction::Conflict
        );
        assert_eq!(
            deployment_dns_action("A", "192.0.2.10", &[remote.clone()], Some(ownership())),
            DeploymentDnsAction::Unchanged
        );
        assert_eq!(
            deployment_dns_action("A", "192.0.2.11", &[remote.clone()], Some(ownership())),
            DeploymentDnsAction::Update
        );
        remote.content = "192.0.2.12".into();
        assert_eq!(
            deployment_dns_action("A", "192.0.2.11", &[remote.clone()], Some(ownership())),
            DeploymentDnsAction::Conflict
        );
        remote.content = "192.0.2.10".into();
        remote.comment = None;
        assert_eq!(
            deployment_dns_action("A", "192.0.2.11", &[remote], Some(ownership())),
            DeploymentDnsAction::Conflict
        );
        assert_eq!(
            deployment_dns_action(
                "A",
                "192.0.2.11",
                &[],
                Some(PlanOwnership {
                    id,
                    kind: "A",
                    content: "192.0.2.10",
                    state: "pending",
                    pending_action: None,
                    remote_record_id: None,
                })
            ),
            DeploymentDnsAction::Pending
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn deployment_dns_removal_plans_only_still_owned_records() {
        let id = uuid::Uuid::now_v7();
        let marker = format!("opngw-managed:{id}");
        let mx = ExternalRecord {
            id: Some("mx-1".into()),
            kind: "MX".into(),
            content: "10 mail.example.com".into(),
            comment: None,
            priority: None,
        };
        let owned_remote = ExternalRecord {
            id: Some("record-1".into()),
            kind: "A".into(),
            content: "192.0.2.10".into(),
            comment: Some(marker.clone()),
            priority: None,
        };
        let ownership = || PlanOwnership {
            id,
            kind: "A",
            content: "192.0.2.10",
            state: "active",
            pending_action: None,
            remote_record_id: Some("record-1"),
        };

        // Unowned declarations are never deletion candidates.
        assert_eq!(
            deployment_dns_removal_action(
                "A",
                "192.0.2.10",
                std::slice::from_ref(&owned_remote),
                None
            ),
            DeploymentDnsAction::Unmanaged
        );
        // Active owned record matching ID, marker, kind and value is a delete candidate, even when
        // mail records coexist at the same host.
        assert_eq!(
            deployment_dns_removal_action(
                "A",
                "192.0.2.10",
                &[mx.clone(), owned_remote.clone()],
                Some(ownership())
            ),
            DeploymentDnsAction::Delete
        );
        // External drift in content, missing marker, wrong record ID, or missing remote record
        // produces a conflict instead of proposing deletion.
        let mut drifted = owned_remote.clone();
        drifted.content = "192.0.2.99".into();
        assert_eq!(
            deployment_dns_removal_action("A", "192.0.2.10", &[drifted], Some(ownership())),
            DeploymentDnsAction::Conflict
        );
        let mut unmarked = owned_remote.clone();
        unmarked.comment = None;
        assert_eq!(
            deployment_dns_removal_action("A", "192.0.2.10", &[unmarked], Some(ownership())),
            DeploymentDnsAction::Conflict
        );
        let mut wrong_id = owned_remote.clone();
        wrong_id.id = Some("other-record".into());
        assert_eq!(
            deployment_dns_removal_action("A", "192.0.2.10", &[wrong_id], Some(ownership())),
            DeploymentDnsAction::Conflict
        );
        assert_eq!(
            deployment_dns_removal_action("A", "192.0.2.10", &[mx], Some(ownership())),
            DeploymentDnsAction::Conflict
        );
        // Stored ownership differing from the previous revision's declaration is a conflict.
        assert_eq!(
            deployment_dns_removal_action(
                "A",
                "192.0.2.11",
                std::slice::from_ref(&owned_remote),
                Some(ownership())
            ),
            DeploymentDnsAction::Conflict
        );
        // Pending creation or pending mutation stays pending.
        assert_eq!(
            deployment_dns_removal_action(
                "A",
                "192.0.2.10",
                std::slice::from_ref(&owned_remote),
                Some(PlanOwnership {
                    state: "pending",
                    ..ownership()
                })
            ),
            DeploymentDnsAction::Pending
        );
        assert_eq!(
            deployment_dns_removal_action(
                "A",
                "192.0.2.10",
                &[owned_remote],
                Some(PlanOwnership {
                    pending_action: Some("update"),
                    ..ownership()
                })
            ),
            DeploymentDnsAction::Pending
        );
        // Normalized IPv6 and CNAME values match cleanly.
        let cname_remote = ExternalRecord {
            id: Some("cname-1".into()),
            kind: "CNAME".into(),
            content: "EDGE.EXAMPLE.COM.".into(),
            comment: Some(marker),
            priority: None,
        };
        assert_eq!(
            deployment_dns_removal_action(
                "CNAME",
                "edge.example.com",
                &[cname_remote],
                Some(PlanOwnership {
                    id,
                    kind: "CNAME",
                    content: "edge.example.com",
                    state: "active",
                    pending_action: None,
                    remote_record_id: Some("cname-1"),
                })
            ),
            DeploymentDnsAction::Delete
        );
    }

    #[tokio::test]
    async fn cloudflare_removal_preview_is_read_only_and_verifies_ownership() {
        use axum::extract::Query;
        use axum::routing::get;
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        };

        let id = uuid::Uuid::now_v7();
        let marker = format!("opngw-managed:{id}");
        let writes = Arc::new(AtomicUsize::new(0));
        let writes_fallback = Arc::clone(&writes);
        let app = axum::Router::new()
            .route(
                "/zones",
                get(|Query(query): Query<std::collections::HashMap<String, String>>| async move {
                    let result = if query["name"] == "example.com" {
                        json!([{"id":"zone-1"}])
                    } else {
                        json!([])
                    };
                    axum::Json(json!({"result": result}))
                }),
            )
            .route(
                "/zones/zone-1/dns_records",
                get({
                    let marker = marker.clone();
                    move |Query(query): Query<std::collections::HashMap<String, String>>| {
                        let marker = marker.clone();
                        async move {
                            assert_eq!(query["name.exact"], "old.example.com");
                            axum::Json(json!({"result": [
                                {"id":"rec-1","name":"old.example.com","type":"A","content":"192.0.2.10","comment":marker},
                                {"id":"mx-1","name":"old.example.com","type":"MX","content":"10 mail.example.com"}
                            ]}))
                        }
                    }
                }),
            )
            .fallback(move || {
                let writes = Arc::clone(&writes_fallback);
                async move {
                    writes.fetch_add(1, Ordering::SeqCst);
                    axum::http::StatusCode::METHOD_NOT_ALLOWED
                }
            });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let api = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let provider = Provider::Cloudflare {
            api,
            token: "test-token".into(),
        };
        let records = provider
            .records_at(&Client::default(), "old.example.com")
            .await
            .unwrap();
        let action = deployment_dns_removal_action(
            "A",
            "192.0.2.10",
            &records,
            Some(PlanOwnership {
                id,
                kind: "A",
                content: "192.0.2.10",
                state: "active",
                pending_action: None,
                remote_record_id: Some("rec-1"),
            }),
        );
        assert_eq!(action, DeploymentDnsAction::Delete);
        assert_eq!(writes.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn cloudflare_preview_reads_only_the_exact_name() {
        use axum::extract::Query;
        use axum::routing::get;

        let app = axum::Router::new()
            .route(
                "/zones",
                get(|Query(query): Query<std::collections::HashMap<String, String>>| async move {
                    let result = if query["name"] == "example.com" {
                        json!([{"id":"zone-1"}])
                    } else {
                        json!([])
                    };
                    axum::Json(json!({"result": result}))
                }),
            )
            .route(
                "/zones/zone-1/dns_records",
                get(|Query(query): Query<std::collections::HashMap<String, String>>| async move {
                    assert_eq!(query["name.exact"], "www.example.com");
                    axum::Json(json!({"result": [
                        {"name":"www.example.com","type":"MX","content":"10 exchange.example.com"},
                        {"name":"www.example.com","type":"A","content":"192.0.2.10"}
                    ]}))
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let api = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let provider = Provider::Cloudflare {
            api,
            token: "test-token".into(),
        };
        let records = provider
            .records_at(&Client::default(), "www.example.com")
            .await
            .unwrap();
        assert_eq!(records.len(), 2);
        assert_eq!(
            preview_action("A", "192.0.2.10", &records),
            PreviewAction::Exists
        );
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn managed_cloudflare_create_recovers_by_marker_without_duplicate() {
        use axum::extract::{Query, State};
        use axum::routing::get;
        use std::sync::Arc;
        use tokio::sync::Mutex;

        let records = Arc::new(Mutex::new(Vec::<Value>::new()));
        let app = axum::Router::new()
            .route(
                "/zones",
                get(|| async { axum::Json(json!({"result": [{"id": "zone-1"}]})) }),
            )
            .route(
                "/zones/zone-1/dns_records",
                get(
                    |State(records): State<Arc<Mutex<Vec<Value>>>>,
                     Query(query): Query<std::collections::HashMap<String, String>>| async move {
                        assert_eq!(query["name.exact"], "www.example.com");
                        axum::Json(json!({"result": *records.lock().await}))
                    },
                )
                .post(
                    |State(records): State<Arc<Mutex<Vec<Value>>>>,
                     axum::Json(mut body): axum::Json<Value>| async move {
                        body["id"] = json!("record-1");
                        records.lock().await.push(body.clone());
                        axum::Json(json!({"result": body}))
                    },
                ),
            )
            .route(
                "/zones/zone-1/dns_records/record-1",
                axum::routing::patch(
                    |State(records): State<Arc<Mutex<Vec<Value>>>>,
                     axum::Json(body): axum::Json<Value>| async move {
                        assert_eq!(body["name"], "www.example.com");
                        assert_eq!(body["type"], "A");
                        let mut records = records.lock().await;
                        records[0]["content"] = body["content"].clone();
                        axum::Json(json!({"result": records[0]}))
                    },
                )
                .delete(|State(records): State<Arc<Mutex<Vec<Value>>>>| async move {
                    records.lock().await.clear();
                    axum::Json(json!({"result": {"id": "record-1"}}))
                }),
            )
            .with_state(records.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let api = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let provider = Provider::Cloudflare {
            api,
            token: "test-token".into(),
        };
        let operation = uuid::Uuid::now_v7();
        let client = Client::default();
        let first = provider
            .ensure_managed_record(&client, "www.example.com", "A", "192.0.2.10", operation)
            .await
            .unwrap();
        let retry = provider
            .ensure_managed_record(&client, "www.example.com", "A", "192.0.2.10", operation)
            .await
            .unwrap();
        assert_eq!(first, ("zone-1".into(), "record-1".into()));
        assert_eq!(retry, first);
        assert_eq!(records.lock().await.len(), 1);
        provider
            .mutate_managed_record(
                &client,
                "www.example.com",
                "A",
                "192.0.2.10",
                Some("192.0.2.11"),
                operation,
                &first.0,
                &first.1,
            )
            .await
            .unwrap();
        provider
            .mutate_managed_record(
                &client,
                "www.example.com",
                "A",
                "192.0.2.10",
                Some("192.0.2.11"),
                operation,
                &first.0,
                &first.1,
            )
            .await
            .unwrap();
        assert_eq!(records.lock().await[0]["content"], "192.0.2.11");
        records.lock().await[0]["content"] = json!("192.0.2.12");
        assert!(matches!(
            provider
                .mutate_managed_record(
                    &client,
                    "www.example.com",
                    "A",
                    "192.0.2.11",
                    None,
                    operation,
                    &first.0,
                    &first.1,
                )
                .await,
            Err(ManagedMutationError::Conflict)
        ));
        records.lock().await[0]["content"] = json!("192.0.2.11");
        records.lock().await[0]["comment"] = json!("edited externally");
        assert!(matches!(
            provider
                .mutate_managed_record(
                    &client,
                    "www.example.com",
                    "A",
                    "192.0.2.11",
                    None,
                    operation,
                    &first.0,
                    &first.1
                )
                .await,
            Err(ManagedMutationError::Conflict)
        ));
        assert_eq!(records.lock().await.len(), 1);
        records.lock().await[0]["comment"] = json!(format!("opngw-managed:{operation}"));
        provider
            .mutate_managed_record(
                &client,
                "www.example.com",
                "A",
                "192.0.2.11",
                None,
                operation,
                &first.0,
                &first.1,
            )
            .await
            .unwrap();
        provider
            .mutate_managed_record(
                &client,
                "www.example.com",
                "A",
                "192.0.2.11",
                None,
                operation,
                &first.0,
                &first.1,
            )
            .await
            .unwrap();
        assert!(records.lock().await.is_empty());
    }

    #[test]
    fn webhooks_need_an_allowed_prefix() {
        let allowed = vec![normalize_prefix("https://dns-hook.example/acme").unwrap()];
        let settings = |url: &str| Settings {
            url: Some(url.into()),
            propagation_seconds: 0,
        };
        assert!(
            validate(
                "webhook",
                &settings("https://dns-hook.example/acme"),
                &allowed,
                &[]
            )
            .is_ok()
        );
        assert!(
            validate(
                "webhook",
                &settings("https://dns-hook.example/acme/t1"),
                &allowed,
                &[]
            )
            .is_ok()
        );
        for bad in [
            "https://dns-hook.example/acmeX",
            "https://dns-hook.example.evil/acme",
            "https://user:pw@dns-hook.example/acme",
            "https://dns-hook.example/acme?x=1",
            "http://169.254.169.254/",
            "file:///etc/passwd",
        ] {
            assert!(
                validate("webhook", &settings(bad), &allowed, &[]).is_err(),
                "{bad}"
            );
        }
        assert!(
            validate(
                "webhook",
                &settings("https://dns-hook.example/acme"),
                &[],
                &[]
            )
            .is_err()
        );
        let cf = Settings {
            url: None,
            propagation_seconds: 30,
        };
        assert!(validate("cloudflare", &cf, &[], &[]).is_ok());
        assert!(validate("route53", &cf, &[], &[]).is_err());
        let slow = Settings {
            url: None,
            propagation_seconds: MAX_PROPAGATION + 1,
        };
        assert!(validate("cloudflare", &slow, &[], &[]).is_err());
    }

    /// Cloudflare: zone lookup walks up the name, the record is created and deleted by id.
    #[tokio::test]
    async fn cloudflare_creates_and_deletes_the_record() {
        use std::sync::{Arc, Mutex};

        use axum::extract::{Path, Query, State};
        use axum::http::HeaderMap;
        use axum::routing::{delete, get, post};

        type Log = Arc<Mutex<Vec<String>>>;
        let log: Log = Arc::default();
        let authorized = |h: &HeaderMap| {
            h.get("authorization").and_then(|v| v.to_str().ok()) == Some("Bearer cf-token")
        };
        let app = axum::Router::new()
            .route(
                "/zones",
                get(
                    move |State(log): State<Log>,
                          headers: HeaderMap,
                          Query(q): Query<std::collections::HashMap<String, String>>| async move {
                        assert!(authorized(&headers));
                        log.lock().unwrap().push(format!("zone? {}", q["name"]));
                        let result = if q["name"] == "example.com" {
                            json!([{ "id": "z1", "name": "example.com" }])
                        } else {
                            json!([])
                        };
                        axum::Json(json!({ "success": true, "result": result }))
                    },
                ),
            )
            .route(
                "/zones/{zone}/dns_records",
                post(
                    |State(log): State<Log>,
                     Path(zone): Path<String>,
                     axum::Json(body): axum::Json<Value>| async move {
                        log.lock().unwrap().push(format!(
                            "create {zone} {} {} {}",
                            body["type"], body["name"], body["content"]
                        ));
                        axum::Json(json!({ "success": true, "result": { "id": "r1" } }))
                    },
                ),
            )
            .route(
                "/zones/{zone}/dns_records/{id}",
                delete(
                    |State(log): State<Log>, Path((zone, id)): Path<(String, String)>| async move {
                        log.lock().unwrap().push(format!("delete {zone} {id}"));
                        axum::Json(json!({ "success": true }))
                    },
                ),
            )
            .with_state(Arc::clone(&log));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let api = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        let settings = Settings {
            url: None,
            propagation_seconds: 0,
        };
        let provider =
            Provider::new("cloudflare", &settings, "cf-token".into(), &api, &[]).unwrap();
        let client = Client::default();
        let fqdn = "_acme-challenge.api.example.com.";
        let record = provider.present(&client, fqdn, "v4lue").await.unwrap();
        assert_eq!(record, "z1/r1");
        provider
            .cleanup(&client, fqdn, "v4lue", &record)
            .await
            .unwrap();
        assert_eq!(
            *log.lock().unwrap(),
            [
                "zone? _acme-challenge.api.example.com",
                "zone? api.example.com",
                "zone? example.com",
                r#"create z1 "TXT" "_acme-challenge.api.example.com" "v4lue""#,
                "delete z1 r1",
            ]
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn classify_managed_drift_detects_every_external_and_deployment_state() {
        let id = uuid::Uuid::now_v7();
        let marker = format!("opngw-managed:{id}");
        let active = || PlanOwnership {
            id,
            kind: "A",
            content: "192.0.2.10",
            state: "active",
            pending_action: None,
            remote_record_id: Some("rec-1"),
        };
        let matching = ExternalRecord {
            id: Some("rec-1".into()),
            kind: "A".into(),
            content: "192.0.2.10".into(),
            comment: Some(marker.clone()),
            priority: None,
        };
        let mx = ExternalRecord {
            id: Some("rec-mx".into()),
            kind: "MX".into(),
            content: "10 mail.example.com".into(),
            comment: None,
            priority: None,
        };

        assert_eq!(
            classify_managed_drift(
                active(),
                Some("z1"),
                Some("z1"),
                &[matching.clone(), mx.clone()],
                Some("192.0.2.10"),
            ),
            ManagedDnsDriftStatus::InSync
        );
        assert_eq!(
            classify_managed_drift(
                active(),
                Some("z1"),
                Some("z1"),
                &[matching.clone(), mx.clone()],
                Some("192.0.2.20"),
            ),
            ManagedDnsDriftStatus::OutOfDate
        );
        assert_eq!(
            classify_managed_drift(
                active(),
                Some("z1"),
                Some("z1"),
                std::slice::from_ref(&matching),
                None,
            ),
            ManagedDnsDriftStatus::Orphaned
        );
        assert_eq!(
            classify_managed_drift(
                PlanOwnership {
                    pending_action: Some("update"),
                    ..active()
                },
                Some("z1"),
                None,
                &[],
                Some("192.0.2.20"),
            ),
            ManagedDnsDriftStatus::Pending
        );
        assert_eq!(
            classify_managed_drift(
                active(),
                Some("z1"),
                Some("z2"),
                std::slice::from_ref(&matching),
                Some("192.0.2.10"),
            ),
            ManagedDnsDriftStatus::DriftedZone
        );
        assert_eq!(
            classify_managed_drift(active(), Some("z1"), Some("z1"), &[mx], Some("192.0.2.10")),
            ManagedDnsDriftStatus::MissingRemote
        );
        assert_eq!(
            classify_managed_drift(
                active(),
                Some("z1"),
                Some("z1"),
                &[ExternalRecord {
                    comment: None,
                    ..matching.clone()
                }],
                Some("192.0.2.10"),
            ),
            ManagedDnsDriftStatus::DriftedMarker
        );
        assert_eq!(
            classify_managed_drift(
                active(),
                Some("z1"),
                Some("z1"),
                &[ExternalRecord {
                    content: "198.51.100.99".into(),
                    ..matching.clone()
                }],
                Some("192.0.2.10"),
            ),
            ManagedDnsDriftStatus::DriftedValue
        );
        assert_eq!(
            classify_managed_drift(
                active(),
                Some("z1"),
                Some("z1"),
                &[
                    matching,
                    ExternalRecord {
                        id: Some("ext-dup".into()),
                        kind: "A".into(),
                        content: "198.51.100.5".into(),
                        comment: None,
                        priority: None,
                    }
                ],
                Some("192.0.2.10"),
            ),
            ManagedDnsDriftStatus::Conflict
        );
        assert!(ManagedDnsDriftStatus::DriftedValue.is_external_drift());
        assert!(ManagedDnsDriftStatus::MissingRemote.is_external_drift());
        assert!(!ManagedDnsDriftStatus::OutOfDate.is_external_drift());
        assert!(!ManagedDnsDriftStatus::Orphaned.is_external_drift());
        assert!(!ManagedDnsDriftStatus::InSync.is_external_drift());
    }
}
