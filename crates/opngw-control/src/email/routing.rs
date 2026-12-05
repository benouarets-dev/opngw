//! Email routing (M26, ADR-0111): the control plane's half of inbound mail. Edges ask about every
//! recipient (`RCPT TO`) and hand over every message (end of `DATA`) through the `Mail` service;
//! this module matches the routing rules, forwards through the relay with SRS, calls an
//! application's `email()` handler through the invocation contract (ADR-0087), sends replies
//! through the send queue (ADR-0108) and writes the activity log. It stores no message.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use opngw_proto::mail::{
    AuthResults, DeliverResponse, InboundMessage, RecipientOutcome, RecipientRequest, Verdict,
};
use ring::digest::{SHA256, digest};
use ring::hmac;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::OnceCell;
use uuid::Uuid;

use super::plan::{PlannedRecord, Purpose, RecordStatus};
use super::{Email, Outgoing};
use crate::api::AppState;
use crate::audit::AuditEntry;
use crate::clock;
use crate::domains::{StaticDns, SystemDns, TxtLookup};
use crate::invoke::Answer;
use crate::store::{
    Destination, EmailMessage, EmailRoutingStore, Enqueued, MessageStatus, RoutingDomain,
    RoutingEvent, RoutingRule, RuleAction, RuleMatch,
};

/// Path of an `email()` call (ADR-0111 §6).
pub const EMAIL_PATH: &str = "/.opngw/v1/email";
/// How long an `email()` handler may take once its instance is ready.
pub const HANDLER_TIMEOUT: Duration = Duration::from_mins(1);
/// Days the activity log is kept.
pub const ACTIVITY_DAYS: i64 = 30;
/// Days an SRS address stays valid for bounces.
pub const SRS_DAYS: u32 = 21;
/// Hours a destination's verification link works.
pub const CONFIRM_HOURS: i64 = 24;
/// Local part of the verification mail's sender.
pub const VERIFY_SENDER: &str = "opngw-verify";
/// Longest reason of `setReject`.
const MAX_REASON: usize = 256;
/// Base32 (RFC 4648) without padding.
const BASE32: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/// `[email.routing]`: inbound mail through the edges (ADR-0111).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoutingConfig {
    /// Public mail host names of the edges (`[smtp] hostname`), in order of preference; the MX
    /// records of every routing domain point at them.
    pub mx: Vec<String>,
}

impl RoutingConfig {
    /// Checks the settings.
    ///
    /// # Errors
    ///
    /// Returns what is wrong.
    pub fn check(&self) -> Result<(), &'static str> {
        if self.mx.is_empty() || self.mx.len() > 4 {
            return Err("email.routing.mx lists 1–4 mail host names");
        }
        if self
            .mx
            .iter()
            .any(|host| crate::domains::normalize(host).as_deref() != Some(host.as_str()))
        {
            return Err("email.routing.mx lists host names in lower case, e.g. mx1.example.com");
        }
        Ok(())
    }
}

/// MX lookups for the routing check.
#[async_trait]
pub trait MxLookup: Send + Sync + std::fmt::Debug {
    /// The MX records of `name` as `(priority, host)`, hosts lower case without a trailing dot.
    ///
    /// # Errors
    ///
    /// Returns why the lookup failed (no record is an empty list).
    async fn mx(&self, name: &str) -> Result<Vec<(u16, String)>, String>;
}

#[async_trait]
impl MxLookup for SystemDns {
    async fn mx(&self, name: &str) -> Result<Vec<(u16, String)>, String> {
        use hickory_resolver::proto::rr::RData;
        let resolver = hickory_resolver::TokioResolver::builder_tokio()
            .and_then(hickory_resolver::ResolverBuilder::build)
            .map_err(|e| e.to_string())?;
        match resolver.mx_lookup(format!("{name}.")).await {
            Ok(found) => Ok(found
                .answers()
                .iter()
                .filter_map(|record| match &record.data {
                    RData::MX(mx) => Some((
                        mx.preference,
                        mx.exchange
                            .to_ascii()
                            .trim_end_matches('.')
                            .to_ascii_lowercase(),
                    )),
                    _ => None,
                })
                .collect()),
            Err(e) if e.is_no_records_found() => Ok(Vec::new()),
            Err(e) => Err(e.to_string()),
        }
    }
}

/// Tests keep MX records in the TXT table under `mx:<name>` as `"<priority> <host>"`.
#[async_trait]
impl MxLookup for StaticDns {
    async fn mx(&self, name: &str) -> Result<Vec<(u16, String)>, String> {
        Ok(self
            .txt(&format!("mx:{name}"))
            .await?
            .iter()
            .filter_map(|v| {
                let (priority, host) = v.split_once(' ')?;
                Some((priority.parse().ok()?, host.to_ascii_lowercase()))
            })
            .collect())
    }
}

/// The component a `worker` rule calls.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    pub application_id: Uuid,
    pub environment: String,
    pub component: String,
}

/// A boxed future, for the object-safe [`Invoker`].
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Calls `email()` handlers; [`Routing`] uses the runner's invocations (ADR-0087) unless a
/// stand-in is set (tests).
pub trait Invoker: Send + Sync + std::fmt::Debug {
    fn invoke(&self, target: &Target, body: Vec<u8>) -> BoxFuture<'_, Answer>;
}

/// The routing part of the email service.
pub struct Routing {
    pub config: RoutingConfig,
    pub store: Arc<dyn EmailRoutingStore>,
    pub mx: Arc<dyn MxLookup>,
    invoker: Option<Arc<dyn Invoker>>,
    srs: OnceCell<Vec<u8>>,
}

impl std::fmt::Debug for Routing {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Routing")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl Routing {
    #[must_use]
    pub fn new(
        config: RoutingConfig,
        store: Arc<dyn EmailRoutingStore>,
        mx: Arc<dyn MxLookup>,
    ) -> Self {
        Self {
            config,
            store,
            mx,
            invoker: None,
            srs: OnceCell::new(),
        }
    }

    /// Calls `email()` handlers through `invoker` instead of the runners.
    #[must_use]
    pub fn with_invoker(mut self, invoker: Arc<dyn Invoker>) -> Self {
        self.invoker = Some(invoker);
        self
    }

    /// The installation's SRS key: stored sealed, created on first use.
    async fn srs_key(&self, email: &Email) -> Result<&[u8], String> {
        self.srs
            .get_or_try_init(|| async {
                let id = Uuid::now_v7();
                let mut fresh = [0u8; 32];
                ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut fresh)
                    .map_err(|_| "no randomness".to_owned())?;
                let sealed = email
                    .vault()
                    .seal(&format!("email-srs:{id}"), &fresh)
                    .map_err(|e| e.to_string())?;
                let (id, sealed) = self
                    .store
                    .srs_key(id, &sealed)
                    .await
                    .map_err(|e| e.to_string())?;
                email
                    .vault()
                    .open(&format!("email-srs:{id}"), &sealed)
                    .map_err(|e| e.to_string())
            })
            .await
            .map(Vec::as_slice)
    }
}

// ------------------------------------------------------------------------------- DNS plan

/// The routing records of a domain: MX at `address` (where mail arrives: the sending domain itself
/// or a subdomain of it) for every host of `[email.routing] mx` and, when the operator runs no
/// bounce host, the same at the return-path subdomain of the sending domain `sending` (SRS
/// bounces).
#[must_use]
pub fn plan(
    config: &RoutingConfig,
    email: &Email,
    address: &str,
    sending: &str,
) -> Vec<PlannedRecord> {
    let settings = email.settings();
    let mut records = Vec::new();
    let mut add = |purpose, name: &str, required| {
        for (i, host) in config.mx.iter().enumerate() {
            records.push(PlannedRecord {
                purpose,
                kind: "MX".to_owned(),
                name: name.to_owned(),
                value: host.clone(),
                priority: Some(u16::try_from((i + 1) * 10).unwrap_or(u16::MAX)),
                required,
                status: RecordStatus::Unchecked,
                detail: None,
                managed_id: None,
            });
        }
    };
    add(Purpose::RoutingMx, address, false);
    if settings.bounce_mx.is_none() {
        add(
            Purpose::RoutingBounceMx,
            &super::plan::return_path(&settings, sending),
            false,
        );
    }
    records
}

/// The MX hosts at `name` that are not the edges' (`[email.routing] mx`): another provider
/// receives mail there.
///
/// # Errors
///
/// Returns why the lookup failed.
pub async fn foreign_mx(
    lookup: &dyn MxLookup,
    config: &RoutingConfig,
    name: &str,
) -> Result<Vec<String>, String> {
    Ok(lookup
        .mx(name)
        .await?
        .into_iter()
        .map(|(_, host)| host)
        .filter(|host| !config.mx.contains(host))
        .collect())
}

/// Looks up the MX records of the plan: `ok` when every planned host is there, `conflict` when
/// other hosts are there as well, `missing` without them.
pub async fn check(lookup: &dyn MxLookup, records: &mut [PlannedRecord]) {
    let mut answers: HashMap<String, Result<Vec<(u16, String)>, String>> = HashMap::new();
    for record in records.iter() {
        if !answers.contains_key(&record.name) {
            answers.insert(record.name.clone(), lookup.mx(&record.name).await);
        }
    }
    for record in records.iter_mut() {
        match answers.get(&record.name) {
            Some(Err(error)) => {
                record.status = RecordStatus::Error;
                record.detail = Some(error.clone());
            }
            Some(Ok(found)) => {
                let hosts: Vec<&str> = found.iter().map(|(_, h)| h.as_str()).collect();
                record.status = if hosts.contains(&record.value.as_str()) {
                    RecordStatus::Ok
                } else {
                    RecordStatus::Missing
                };
                record.detail = None;
            }
            None => {}
        }
    }
    // Hosts that are not ours split the domain's mail.
    let names: Vec<String> = records.iter().map(|r| r.name.clone()).collect();
    for name in names {
        let ours: Vec<String> = records
            .iter()
            .filter(|r| r.name == name)
            .map(|r| r.value.clone())
            .collect();
        if let Some(Ok(found)) = answers.get(&name) {
            let foreign: Vec<&str> = found
                .iter()
                .map(|(_, h)| h.as_str())
                .filter(|h| !ours.iter().any(|o| o == h))
                .collect();
            if !foreign.is_empty() {
                for record in records.iter_mut().filter(|r| r.name == name) {
                    record.status = RecordStatus::Conflict;
                    record.detail = Some(format!(
                        "other mail hosts at this name receive part of the mail: {}",
                        foreign.join(", ")
                    ));
                }
            }
        }
    }
}

/// Whether mail can arrive: every MX record at the apex is there and nothing else.
#[must_use]
pub fn mx_ok(records: &[PlannedRecord]) -> bool {
    records
        .iter()
        .filter(|r| r.purpose == Purpose::RoutingMx)
        .all(|r| r.status == RecordStatus::Ok)
}

// ----------------------------------------------------------------------------------- SRS

fn base32(bytes: &[u8], len: usize) -> String {
    let mut out = String::with_capacity(len);
    let mut buffer: u64 = 0;
    let mut bits = 0;
    for &byte in bytes {
        buffer = (buffer << 8) | u64::from(byte);
        bits += 8;
        while bits >= 5 && out.len() < len {
            bits -= 5;
            out.push(char::from(
                BASE32[usize::try_from((buffer >> bits) & 31).unwrap_or(0)],
            ));
        }
        if out.len() >= len {
            break;
        }
    }
    out
}

fn srs_hash(key: &[u8], tt: &str, domain: &str, local: &str) -> String {
    let key = hmac::Key::new(hmac::HMAC_SHA256, key);
    let tag = hmac::sign(
        &key,
        format!("{tt}{domain}{local}")
            .to_ascii_lowercase()
            .as_bytes(),
    );
    base32(tag.as_ref(), 4)
}

fn day_stamp(day: u32) -> String {
    let value = day % 1024;
    let high = usize::try_from(value >> 5).unwrap_or(0);
    let low = usize::try_from(value & 31).unwrap_or(0);
    format!("{}{}", char::from(BASE32[high]), char::from(BASE32[low]))
}

fn parse_day(stamp: &str) -> Option<u32> {
    let bytes = stamp.as_bytes();
    if bytes.len() != 2 {
        return None;
    }
    let digit = |b: u8| {
        BASE32
            .iter()
            .position(|&c| c == b.to_ascii_uppercase())
            .and_then(|p| u32::try_from(p).ok())
    };
    Some(digit(bytes[0])? * 32 + digit(bytes[1])?)
}

/// Today as days since 1970.
#[must_use]
pub fn today() -> u32 {
    u32::try_from(clock::now().unix_timestamp() / 86_400).unwrap_or(0)
}

/// The SRS0 address of `sender` at `bounce_domain` (`None` for the null sender).
#[must_use]
pub fn srs_encode(key: &[u8], sender: &str, bounce_domain: &str, day: u32) -> Option<String> {
    let (local, domain) = sender.rsplit_once('@')?;
    let tt = day_stamp(day);
    let hash = srs_hash(key, &tt, domain, local);
    Some(format!("SRS0={hash}={tt}={domain}={local}@{bounce_domain}"))
}

/// The original address of an SRS0 local part, if its hash matches and it is at most
/// [`SRS_DAYS`] old.
#[must_use]
pub fn srs_decode(key: &[u8], local: &str, day: u32) -> Option<String> {
    let rest = local
        .get(..5)
        .filter(|p| p.eq_ignore_ascii_case("SRS0="))
        .map(|_| &local[5..])?;
    let mut parts = rest.splitn(4, '=');
    let (hash, tt, domain, original) = (parts.next()?, parts.next()?, parts.next()?, parts.next()?);
    if domain.is_empty() || original.is_empty() {
        return None;
    }
    let stamp = parse_day(tt)?;
    let age = (day % 1024 + 1024 - stamp) % 1024;
    if age > SRS_DAYS {
        return None;
    }
    let expected = srs_hash(key, tt, domain, original);
    let given = hash.to_ascii_uppercase();
    // Without an early exit, like a constant-time comparison.
    let same = expected.len() == given.len()
        && expected
            .bytes()
            .zip(given.bytes())
            .fold(0u8, |acc, (a, b)| acc | (a ^ b))
            == 0;
    same.then(|| format!("{original}@{domain}"))
}

// ------------------------------------------------------------------------------ matching

/// A local part allowed in a rule: 1–64 characters without whitespace or specials.
#[must_use]
pub fn valid_local_part(local: &str) -> bool {
    !local.is_empty()
        && local.len() <= 64
        && local.is_ascii()
        && !local.contains(|c: char| {
            c.is_ascii_whitespace()
                || c.is_ascii_control()
                || matches!(
                    c,
                    '@' | '"' | '<' | '>' | '(' | ')' | ',' | ';' | ':' | '\\'
                )
        })
}

/// The rule for `local` (lowercase): its address rule, with subaddressing the rule of the part
/// before `+`, then the catch-all.
#[must_use]
pub fn find_rule<'a>(
    rules: &'a [RoutingRule],
    local: &str,
    subaddressing: bool,
) -> Option<&'a RoutingRule> {
    let address = |wanted: &str| {
        rules
            .iter()
            .find(|r| r.enabled && r.matcher == RuleMatch::Address(wanted.to_owned()))
    };
    address(local)
        .or_else(|| {
            subaddressing
                .then(|| local.split_once('+'))
                .flatten()
                .filter(|(base, _)| !base.is_empty())
                .and_then(|(base, _)| address(base))
        })
        .or_else(|| {
            rules
                .iter()
                .find(|r| r.enabled && r.matcher == RuleMatch::CatchAll)
        })
}

/// What a recipient resolves to.
enum Resolution {
    /// Not a routing domain of this installation (relaying is not offered).
    Unknown,
    /// A routing domain without a rule for the address.
    NoRule(RoutingDomain),
    Rule(RoutingDomain, RoutingRule),
    /// A bounce to a valid SRS address: the original sender.
    Bounce(RoutingDomain, String),
    /// Anything else at the return-path subdomain.
    BadBounce(RoutingDomain),
    /// A report (bounce, complaint) about a sent message at its return path (ADR-0108 §12).
    SendingBounce(Box<crate::store::EmailMessage>),
}

fn verdict(code: u32, enhanced: &str, message: impl Into<String>) -> Verdict {
    Verdict {
        code,
        enhanced: enhanced.to_owned(),
        message: message.into(),
    }
}

fn accepted() -> Verdict {
    verdict(250, "2.1.5", "OK")
}

async fn resolve(email: &Email, routing: &Routing, recipient: &str) -> Result<Resolution, String> {
    let Some((local, domain)) = recipient.rsplit_once('@') else {
        return Ok(Resolution::Unknown);
    };
    let domain = domain.trim_end_matches('.').to_ascii_lowercase();
    let local = local.to_ascii_lowercase();
    let store = &routing.store;
    // `bounce-<message id>@<return path>.<domain>`: the envelope sender of a sent message.
    if let Some(base) = domain.strip_prefix(&format!("{}.", email.config.return_path))
        && let Some(id) = super::events::bounce_message(&local)
    {
        let found = email
            .store
            .email_message_by_id(id)
            .await
            .map_err(|e| e.to_string())?
            .filter(|m| m.from_domain == base);
        return Ok(found.map_or(Resolution::Unknown, |m| {
            Resolution::SendingBounce(Box::new(m))
        }));
    }
    if let Some(routed) = store
        .routing_domain_by_name(&domain)
        .await
        .map_err(|e| e.to_string())?
        .filter(|d| d.enabled)
    {
        let rules = store
            .domain_rules(routed.domain_id)
            .await
            .map_err(|e| e.to_string())?;
        return Ok(
            match find_rule(&rules, &local, routed.subaddressing).cloned() {
                Some(rule) => Resolution::Rule(routed, rule),
                None => Resolution::NoRule(routed),
            },
        );
    }
    let prefix = format!("{}.", email.config.return_path);
    if let Some(base) = domain.strip_prefix(&prefix)
        && let Some(routed) = store
            .routing_domain_by_sending(base)
            .await
            .map_err(|e| e.to_string())?
            .filter(|d| d.enabled)
    {
        let key = routing.srs_key(email).await?;
        return Ok(match srs_decode(key, &local, today()) {
            Some(original) => Resolution::Bounce(routed, original),
            None => Resolution::BadBounce(routed),
        });
    }
    Ok(Resolution::Unknown)
}

fn services(state: &AppState) -> Result<(&Email, &Routing), Verdict> {
    let email = state.email.as_deref();
    match email.and_then(|e| e.routing.as_ref().map(|r| (e, r))) {
        Some(found) => Ok(found),
        None => Err(verdict(
            451,
            "4.3.2",
            "Email routing is not available, try again later",
        )),
    }
}

fn event(
    domain: &RoutingDomain,
    message_id: &str,
    mail_from: &str,
    recipient: &str,
    outcome: &str,
) -> RoutingEvent {
    RoutingEvent {
        id: Uuid::now_v7(),
        tenant_id: domain.tenant_id,
        domain: domain.domain.clone(),
        message_id: message_id.to_owned(),
        mail_from: mail_from.to_owned(),
        recipient: recipient.to_owned(),
        rule_id: None,
        action: None,
        outcome: outcome.to_owned(),
        detail: None,
        spf: None,
        dkim: None,
        dmarc: None,
        size: 0,
        tls: false,
        created_at: clock::now(),
    }
}

/// The answer to `RCPT TO`.
pub async fn recipient(state: &AppState, request: RecipientRequest) -> Verdict {
    let (email, routing) = match services(state) {
        Ok(found) => found,
        Err(answer) => return answer,
    };
    let recipient = request.recipient.to_ascii_lowercase();
    let resolution = match resolve(email, routing, &recipient).await {
        Ok(resolution) => resolution,
        Err(error) => {
            tracing::error!(%error, "email routing cannot resolve a recipient");
            return verdict(451, "4.3.0", "Temporary failure, try again later");
        }
    };
    let (answer, log) = match resolution {
        Resolution::Unknown => (verdict(550, "5.7.1", "Relaying denied"), None),
        Resolution::NoRule(domain) | Resolution::BadBounce(domain) => {
            let mut e = event(&domain, "", &request.mail_from, &recipient, "rejected");
            e.detail = Some("no rule for the address".to_owned());
            (verdict(550, "5.1.1", "No such user here"), Some(e))
        }
        Resolution::Bounce(..) | Resolution::SendingBounce(_) => (accepted(), None),
        Resolution::Rule(domain, rule) => match &rule.action {
            RuleAction::Forward(list) => {
                match verified_destinations(routing, rule.tenant_id, list).await {
                    Ok(found) if found.is_empty() => {
                        let mut e = event(&domain, "", &request.mail_from, &recipient, "failed");
                        e.rule_id = Some(rule.id);
                        e.action = Some("forward".to_owned());
                        e.detail = Some("no verified destination".to_owned());
                        (
                            verdict(
                                451,
                                "4.7.1",
                                "Destination not verified yet, try again later",
                            ),
                            Some(e),
                        )
                    }
                    Ok(_) => (accepted(), None),
                    Err(error) => {
                        tracing::error!(%error, "destinations not readable");
                        (
                            verdict(451, "4.3.0", "Temporary failure, try again later"),
                            None,
                        )
                    }
                }
            }
            RuleAction::Drop | RuleAction::Worker { .. } => (accepted(), None),
        },
    };
    if let Some(log) = log
        && let Err(error) = routing.store.record_routing_events(&[log]).await
    {
        tracing::error!(%error, "email routing activity not recorded");
    }
    answer
}

async fn verified_destinations(
    routing: &Routing,
    tenant: Uuid,
    list: &[String],
) -> Result<Vec<String>, String> {
    let mut found = Vec::new();
    for address in list {
        if let Some(d) = routing
            .store
            .destination_by_address(tenant, address)
            .await
            .map_err(|e| e.to_string())?
            && d.verified_at.is_some()
        {
            found.push(d.address);
        }
    }
    Ok(found)
}

/// One recipient's answer and its log entry.
struct Handled {
    verdict: Verdict,
    outcome: &'static str,
    detail: Option<String>,
}

impl Handled {
    fn new(verdict: Verdict, outcome: &'static str, detail: Option<String>) -> Self {
        Self {
            verdict,
            outcome,
            detail,
        }
    }
}

/// What the relay's answer means for the sender.
fn relayed(result: Result<(), crate::mail::SendError>, outcome: &'static str) -> Handled {
    match result {
        Ok(()) => Handled::new(verdict(250, "2.0.0", "OK"), outcome, None),
        Err(error) if error.permanent => Handled::new(
            verdict(
                550,
                "5.0.0",
                format!("Delivery failed: {}", one_line(&error.message)),
            ),
            "failed",
            Some(crate::invoke::cut(&error.message, 512)),
        ),
        Err(error) => Handled::new(
            verdict(451, "4.4.1", "Delivery deferred, try again later"),
            "failed",
            Some(crate::invoke::cut(&error.message, 512)),
        ),
    }
}

fn one_line(text: &str) -> String {
    crate::invoke::cut(&text.replace(['\r', '\n'], " "), 200)
}

/// Routes a received message.
#[allow(clippy::too_many_lines)]
pub async fn deliver(state: &AppState, message: InboundMessage) -> DeliverResponse {
    let (email, routing) = match services(state) {
        Ok(found) => found,
        Err(answer) => {
            return DeliverResponse {
                recipients: message
                    .recipients
                    .iter()
                    .map(|r| RecipientOutcome {
                        recipient: r.clone(),
                        verdict: Some(answer.clone()),
                    })
                    .collect(),
            };
        }
    };
    let auth = message.auth.clone().unwrap_or_default();
    let size = i64::try_from(message.raw.len()).unwrap_or(i64::MAX);
    let mut outcomes = Vec::new();
    let mut events = Vec::new();
    let mut seen: Vec<String> = Vec::new();
    for recipient in &message.recipients {
        let recipient = recipient.to_ascii_lowercase();
        if seen.contains(&recipient) {
            continue;
        }
        seen.push(recipient.clone());
        let resolution = match resolve(email, routing, &recipient).await {
            Ok(resolution) => resolution,
            Err(error) => {
                tracing::error!(%error, "email routing cannot resolve a recipient");
                outcomes.push(RecipientOutcome {
                    recipient,
                    verdict: Some(verdict(451, "4.3.0", "Temporary failure, try again later")),
                });
                continue;
            }
        };
        let (domain, rule, handled) = match resolution {
            Resolution::SendingBounce(sent) => {
                let verdict = match super::events::record_report(email, &sent, &message.raw).await {
                    Ok(()) => verdict(250, "2.0.0", "OK"),
                    Err(error) => {
                        tracing::error!(%error, "email report not recorded");
                        verdict(451, "4.3.0", "Temporary failure, try again later")
                    }
                };
                outcomes.push(RecipientOutcome {
                    recipient,
                    verdict: Some(verdict),
                });
                continue;
            }
            Resolution::Unknown => {
                outcomes.push(RecipientOutcome {
                    recipient,
                    verdict: Some(verdict(550, "5.7.1", "Relaying denied")),
                });
                continue;
            }
            Resolution::NoRule(domain) | Resolution::BadBounce(domain) => (
                domain,
                None,
                Handled::new(
                    verdict(550, "5.1.1", "No such user here"),
                    "rejected",
                    Some("no rule for the address".to_owned()),
                ),
            ),
            Resolution::Bounce(domain, original) => {
                let result = email
                    .relay("", std::slice::from_ref(&original), &message.raw)
                    .await;
                (domain, None, relayed(result, "bounced"))
            }
            Resolution::Rule(domain, rule) => {
                let handled = if auth.dmarc == "fail" && auth.dmarc_policy == "reject" {
                    Handled::new(
                        verdict(
                            550,
                            "5.7.1",
                            format!(
                                "Rejected by the DMARC policy of {}",
                                one_line(&auth.from_domain)
                            ),
                        ),
                        "rejected",
                        Some(format!("dmarc=fail p=reject ({})", auth.from_domain)),
                    )
                } else {
                    apply(state, email, routing, &message, &domain, &rule, &recipient).await
                };
                (domain, Some(rule), handled)
            }
        };
        let mut e = event(
            &domain,
            &message.id,
            &message.mail_from,
            &recipient,
            handled.outcome,
        );
        if let Some(rule) = &rule {
            e.rule_id = Some(rule.id);
            e.action = Some(rule.action.name().to_owned());
        }
        e.detail = handled.detail.or_else(|| {
            (auth.dmarc == "fail" && auth.dmarc_policy == "quarantine")
                .then(|| "dmarc=fail p=quarantine".to_owned())
        });
        e.spf = Some(auth.spf.clone()).filter(|s| !s.is_empty());
        e.dkim = Some(auth.dkim.clone()).filter(|s| !s.is_empty());
        e.dmarc = Some(auth.dmarc.clone()).filter(|s| !s.is_empty());
        e.size = size;
        e.tls = message.tls;
        events.push(e);
        outcomes.push(RecipientOutcome {
            recipient,
            verdict: Some(handled.verdict),
        });
    }
    if let Err(error) = routing.store.record_routing_events(&events).await {
        tracing::error!(%error, "email routing activity not recorded");
    }
    DeliverResponse {
        recipients: outcomes,
    }
}

/// Carries out a rule's action for one recipient.
async fn apply(
    state: &AppState,
    email: &Email,
    routing: &Routing,
    message: &InboundMessage,
    domain: &RoutingDomain,
    rule: &RoutingRule,
    recipient: &str,
) -> Handled {
    match &rule.action {
        RuleAction::Drop => Handled::new(verdict(250, "2.0.0", "OK"), "dropped", None),
        RuleAction::Forward(list) => {
            match verified_destinations(routing, rule.tenant_id, list).await {
                Ok(found) if found.is_empty() => Handled::new(
                    verdict(
                        451,
                        "4.7.1",
                        "Destination not verified yet, try again later",
                    ),
                    "failed",
                    Some("no verified destination".to_owned()),
                ),
                Ok(found) => {
                    let result = forward(
                        email,
                        routing,
                        domain,
                        &message.mail_from,
                        &found,
                        &message.raw,
                    )
                    .await;
                    relayed(result, "forwarded")
                }
                Err(error) => Handled::new(
                    verdict(451, "4.3.0", "Temporary failure, try again later"),
                    "failed",
                    Some(error),
                ),
            }
        }
        RuleAction::Worker {
            application_id,
            environment,
            component,
        } => {
            let target = Target {
                application_id: *application_id,
                environment: environment.clone(),
                component: component.clone(),
            };
            handle(
                state, email, routing, message, domain, rule, &target, recipient,
            )
            .await
        }
    }
}

/// Sends `raw` to `destinations` through the relay with the SRS address of `mail_from`.
async fn forward(
    email: &Email,
    routing: &Routing,
    domain: &RoutingDomain,
    mail_from: &str,
    destinations: &[String],
    raw: &[u8],
) -> Result<(), crate::mail::SendError> {
    let sender = if mail_from.is_empty() {
        String::new()
    } else {
        let key = routing
            .srs_key(email)
            .await
            .map_err(|message| crate::mail::SendError {
                message,
                permanent: false,
            })?;
        let bounce = super::plan::return_path(&email.settings(), domain.sending_domain());
        srs_encode(key, mail_from, &bounce, today()).unwrap_or_default()
    };
    email.relay(&sender, destinations, raw).await
}

// ------------------------------------------------------------------------- email() handlers

/// The JSON an `email()` handler receives (ADR-0111 §6).
fn handler_body(
    message: &InboundMessage,
    domain: &str,
    recipient: &str,
    auth: &AuthResults,
    with_bodies: bool,
) -> Value {
    let parsed = mail_parser::MessageParser::default().parse(&message.raw);
    let (headers_part, _) = split_headers(&message.raw);
    let headers: Vec<Value> = header_fields(headers_part)
        .into_iter()
        .map(|(name, value)| json!([name, value]))
        .collect();
    let mut body = json!({
        "version": 1,
        "id": message.id,
        "from": message.mail_from,
        "to": recipient,
        "domain": domain,
        "received_at": clock::format(clock::now()),
        "headers": headers,
        "subject": parsed.as_ref().and_then(|p| p.subject()),
        "message_id": parsed.as_ref().and_then(|p| p.message_id()).map(|id| format!("<{id}>")),
        "raw": STANDARD.encode(&message.raw),
        "raw_size": message.raw.len(),
        "truncated": !with_bodies,
        "auth": {
            "spf": auth.spf,
            "dkim": auth.dkim,
            "dmarc": auth.dmarc,
            "dmarc_policy": auth.dmarc_policy,
        },
    });
    if let Some(parsed) = &parsed {
        body["attachments"] = parsed
            .attachments()
            .map(|a| {
                json!({
                    "filename": a.attachment_name(),
                    "content_type": a.content_type().map(|c| match c.subtype() {
                        Some(sub) => format!("{}/{sub}", c.ctype()),
                        None => c.ctype().to_owned(),
                    }),
                    "size": a.decoded().len(),
                })
            })
            .collect();
        if with_bodies {
            body["text"] = json!(parsed.body_text(0));
            body["html"] = json!(parsed.body_html(0));
        }
    }
    body
}

/// The header section of `raw` and the rest.
fn split_headers(raw: &[u8]) -> (&[u8], &[u8]) {
    let mut at = 0;
    while at < raw.len() {
        let end = raw[at..]
            .iter()
            .position(|&b| b == b'\n')
            .map_or(raw.len(), |p| at + p + 1);
        let line = &raw[at..end];
        if line == b"\r\n" || line == b"\n" {
            return (&raw[..at], &raw[at..]);
        }
        at = end;
    }
    (raw, &[])
}

/// `(name, unfolded value)` of every header field.
fn header_fields(headers: &[u8]) -> Vec<(String, String)> {
    let text = String::from_utf8_lossy(headers);
    let mut out: Vec<(String, String)> = Vec::new();
    for line in text.split('\n') {
        let line = line.trim_end_matches('\r');
        if line.is_empty() {
            continue;
        }
        if line.starts_with([' ', '\t']) {
            if let Some((_, value)) = out.last_mut() {
                value.push(' ');
                value.push_str(line.trim());
            }
            continue;
        }
        if let Some((name, value)) = line.split_once(':') {
            out.push((name.trim().to_owned(), value.trim().to_owned()));
        }
    }
    out
}

/// What a handler answered.
#[derive(Debug, Default, Deserialize)]
struct HandlerAnswer {
    #[serde(default)]
    reject: Option<String>,
    #[serde(default)]
    forward: Vec<ForwardCall>,
    #[serde(default)]
    reply: Vec<ReplyCall>,
}

#[derive(Debug, Deserialize)]
struct ForwardCall {
    to: String,
    #[serde(default)]
    headers: HashMap<String, String>,
}

#[derive(Debug, Deserialize)]
struct ReplyCall {
    #[serde(default)]
    raw: Option<String>,
    #[serde(default)]
    subject: Option<String>,
    #[serde(default)]
    text: Option<String>,
    #[serde(default)]
    html: Option<String>,
    #[serde(default)]
    headers: HashMap<String, String>,
}

/// The real invocation: the live deployment's component through its runner.
async fn invoke(state: &AppState, target: &Target, body: Vec<u8>) -> Result<Answer, Handled> {
    let deployment = state
        .hosting
        .live_app_deployment(target.application_id, &target.environment)
        .await
        .map_err(|e| {
            Handled::new(
                verdict(451, "4.3.0", "Temporary failure, try again later"),
                "failed",
                Some(e.to_string()),
            )
        })?
        .ok_or_else(|| {
            Handled::new(
                verdict(
                    451,
                    "4.3.2",
                    "The application is not deployed, try again later",
                ),
                "failed",
                Some(format!("{} has no live deployment", target.environment)),
            )
        })?;
    let handles = opngw_core::manifest::parse(&deployment.manifest)
        .ok()
        .and_then(|m| {
            m.components
                .iter()
                .find(|c| c.name == target.component)
                .map(|c| c.email)
        })
        .unwrap_or(false);
    if !handles {
        return Err(Handled::new(
            verdict(550, "5.3.5", "The application does not handle mail"),
            "failed",
            Some(format!(
                "component {} does not declare email: true",
                target.component
            )),
        ));
    }
    Ok(crate::invoke::call(
        state,
        &deployment,
        &target.component,
        (EMAIL_PATH, body),
        HANDLER_TIMEOUT,
    )
    .await)
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
async fn handle(
    state: &AppState,
    email: &Email,
    routing: &Routing,
    message: &InboundMessage,
    domain: &RoutingDomain,
    rule: &RoutingRule,
    target: &Target,
    recipient: &str,
) -> Handled {
    let auth = message.auth.clone().unwrap_or_default();
    let mut body = handler_body(message, &domain.domain, recipient, &auth, true).to_string();
    if body.len() > crate::invoke::MAX_BODY {
        body = handler_body(message, &domain.domain, recipient, &auth, false).to_string();
    }
    if body.len() > crate::invoke::MAX_BODY {
        return Handled::new(
            verdict(552, "5.3.4", "Message too large for the application"),
            "rejected",
            Some(format!(
                "{} bytes do not fit the invocation limit of {} bytes",
                message.raw.len(),
                crate::invoke::MAX_BODY
            )),
        );
    }
    let answer = match &routing.invoker {
        Some(invoker) => invoker.invoke(target, body.into_bytes()).await,
        None => match invoke(state, target, body.into_bytes()).await {
            Ok(answer) => answer,
            Err(handled) => return handled,
        },
    };
    // A component that declares `email: true` but exports no `email()` handler answers 501: that
    // is a configuration error, so the sender gets a permanent failure instead of retrying for days.
    if answer.error.is_none() && answer.status == Some(501) {
        return Handled::new(
            verdict(550, "5.3.5", "The application does not handle mail"),
            "failed",
            answer.problem(),
        );
    }
    if !answer.ok() {
        return Handled::new(
            verdict(451, "4.3.0", "The application failed, try again later"),
            "failed",
            answer.problem(),
        );
    }
    let calls: HandlerAnswer = if answer.body.iter().all(u8::is_ascii_whitespace) {
        HandlerAnswer::default()
    } else {
        match serde_json::from_slice(&answer.body) {
            Ok(calls) => calls,
            Err(error) => {
                return Handled::new(
                    verdict(451, "4.3.0", "The application failed, try again later"),
                    "failed",
                    Some(format!("the handler's answer is not valid: {error}")),
                );
            }
        }
    };
    if let Some(reason) = calls.reject {
        let reason: String = reason
            .chars()
            .filter(|c| c.is_ascii_graphic() || *c == ' ')
            .take(MAX_REASON)
            .collect();
        let reason = if reason.trim().is_empty() {
            "Rejected by the recipient".to_owned()
        } else {
            reason
        };
        return Handled::new(
            verdict(550, "5.7.1", reason.clone()),
            "rejected",
            Some(format!("rejected by the application: {reason}")),
        );
    }
    let mut notes: Vec<String> = Vec::new();
    // Forwards first: a temporary failure makes the sender deliver again.
    let mut targets = Vec::new();
    for call in &calls.forward {
        let to = call.to.trim().to_ascii_lowercase();
        match verified_destinations(routing, rule.tenant_id, std::slice::from_ref(&to)).await {
            Ok(found) if !found.is_empty() => targets.push((to, &call.headers)),
            Ok(_) => notes.push(format!(
                "forward to {to} refused: not a verified destination"
            )),
            Err(error) => notes.push(format!("forward to {to} not checked: {error}")),
        }
    }
    for (to, headers) in targets {
        let mut extra = String::new();
        for (name, value) in headers {
            if super::allowed_header(name)
                && name.to_ascii_lowercase().starts_with("x-")
                && !value.contains(['\r', '\n'])
            {
                let _ = write!(extra, "{name}: {value}\r\n");
            } else {
                notes.push(format!("header {name} not added"));
            }
        }
        let mut raw = extra.into_bytes();
        raw.extend_from_slice(&message.raw);
        let result = forward(
            email,
            routing,
            domain,
            &message.mail_from,
            std::slice::from_ref(&to),
            &raw,
        )
        .await;
        match result {
            Ok(()) => notes.push(format!("forwarded to {to}")),
            Err(error) if error.permanent => {
                notes.push(format!(
                    "forward to {to} failed: {}",
                    one_line(&error.message)
                ));
            }
            Err(error) => {
                return Handled::new(
                    verdict(451, "4.4.1", "Delivery deferred, try again later"),
                    "failed",
                    Some(format!(
                        "forward to {to} deferred: {}",
                        one_line(&error.message)
                    )),
                );
            }
        }
    }
    if let Some(reply) = calls.reply.first() {
        match send_reply(state, email, message, &auth, recipient, reply).await {
            Ok(id) => notes.push(format!("reply queued as {id}")),
            Err(why) => notes.push(format!("reply not sent: {why}")),
        }
        if calls.reply.len() > 1 {
            notes.push("only one reply is sent".to_owned());
        }
    }
    Handled::new(
        verdict(250, "2.0.0", "OK"),
        "handled",
        (!notes.is_empty()).then(|| crate::invoke::cut(&notes.join("; "), 1024)),
    )
}

/// Queues an application's reply to the envelope sender through the send queue.
#[allow(clippy::too_many_lines)]
async fn send_reply(
    state: &AppState,
    email: &Email,
    message: &InboundMessage,
    auth: &AuthResults,
    recipient: &str,
    reply: &ReplyCall,
) -> Result<Uuid, String> {
    if message.mail_from.is_empty() {
        return Err("the message has no sender (a bounce)".into());
    }
    if auth.dmarc == "fail" {
        return Err("the sender's domain failed DMARC".into());
    }
    let (headers_part, _) = split_headers(&message.raw);
    let fields = header_fields(headers_part);
    let field = |name: &str| {
        fields
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.clone())
    };
    if field("Auto-Submitted").is_some_and(|v| !v.trim().eq_ignore_ascii_case("no")) {
        return Err("the message was sent automatically".into());
    }
    let original_id = field("Message-ID");
    let (_, domain) = recipient.rsplit_once('@').ok_or("bad recipient")?;
    let routed = email
        .routing
        .as_ref()
        .ok_or("routing is not configured")?
        .store
        .routing_domain_by_name(domain)
        .await
        .map_err(|e| e.to_string())?
        .ok_or("the domain does not route mail")?;
    let id = Uuid::now_v7();
    let content = if let Some(raw) = &reply.raw {
        let raw = STANDARD
            .decode(raw.trim())
            .map_err(|_| "reply.raw is not base64".to_owned())?;
        check_raw_reply(&raw, recipient)?;
        let mut with_threading = Vec::new();
        if let Some(original) = &original_id {
            let (head, _) = split_headers(&raw);
            let present = header_fields(head);
            if !present
                .iter()
                .any(|(n, _)| n.eq_ignore_ascii_case("In-Reply-To"))
            {
                with_threading.extend_from_slice(format!("In-Reply-To: {original}\r\n").as_bytes());
            }
            if !present
                .iter()
                .any(|(n, _)| n.eq_ignore_ascii_case("References"))
            {
                with_threading.extend_from_slice(format!("References: {original}\r\n").as_bytes());
            }
        }
        with_threading.extend_from_slice(&raw);
        with_threading
    } else {
        let subject = reply.subject.clone().unwrap_or_else(|| {
            let original = field("Subject").unwrap_or_default();
            if original.to_ascii_lowercase().starts_with("re:") {
                original
            } else {
                format!("Re: {original}")
            }
        });
        let mut headers: Vec<(String, String)> = reply
            .headers
            .iter()
            .filter(|(n, _)| {
                let lower = n.to_ascii_lowercase();
                lower != "in-reply-to" && lower != "references"
            })
            .map(|(n, v)| (n.clone(), v.clone()))
            .collect();
        if let Some(original) = &original_id {
            headers.push(("In-Reply-To".into(), original.clone()));
            headers.push(("References".into(), original.clone()));
        }
        let outgoing = Outgoing {
            attachments: Vec::new(),
            from: recipient.parse().map_err(|_| "bad recipient".to_owned())?,
            to: vec![
                message
                    .mail_from
                    .parse()
                    .map_err(|_| "the sender's address cannot be used".to_owned())?,
            ],
            cc: Vec::new(),
            bcc: Vec::new(),
            reply_to: None,
            subject: subject.chars().take(998).collect(),
            text: reply.text.clone(),
            html: reply.html.clone(),
            headers,
        };
        super::compose(&outgoing, id)?
    };
    queue(
        state,
        email,
        routed.tenant_id,
        // Signed with the sending domain's key (`d=` the zone's domain, aligned under relaxed
        // DKIM alignment when the address is on a routing subdomain).
        (id, recipient, routed.sending_domain()),
        &[message.mail_from.to_ascii_lowercase()],
        &content,
    )
    .await
}

/// A raw reply has the original recipient as its only From and no other recipients than the
/// envelope's.
fn check_raw_reply(raw: &[u8], recipient: &str) -> Result<(), String> {
    let (head, _) = split_headers(raw);
    let fields = header_fields(head);
    let from: Vec<&String> = fields
        .iter()
        .filter(|(n, _)| n.eq_ignore_ascii_case("From"))
        .map(|(_, v)| v)
        .collect();
    let [from] = from.as_slice() else {
        return Err("reply.raw needs exactly one From header".into());
    };
    let address = from
        .rsplit_once('<')
        .map_or(from.as_str(), |(_, rest)| rest.trim_end_matches('>'))
        .trim()
        .to_ascii_lowercase();
    if address != recipient {
        return Err(format!("reply.raw must be From {recipient}"));
    }
    if fields
        .iter()
        .any(|(n, _)| n.eq_ignore_ascii_case("Bcc") || n.eq_ignore_ascii_case("Cc"))
    {
        return Err("reply.raw must not have Cc or Bcc".into());
    }
    if raw.len() > super::MAX_MESSAGE_BYTES {
        return Err("reply.raw is too large".into());
    }
    Ok(())
}

/// Queues `content` from `from` at `domain` to `recipients` like the send API: the tenant's rate
/// and queue limits, sealed content, an `email.send` audit entry without contents.
async fn queue(
    state: &AppState,
    email: &Email,
    tenant: Uuid,
    (id, from, domain): (Uuid, &str, &str),
    recipients: &[String],
    content: &[u8],
) -> Result<Uuid, String> {
    match email.store.email_domain(tenant, domain).await {
        Ok(Some(d)) if d.verified => {}
        Ok(_) => return Err(format!("{domain} is not a verified sending domain")),
        Err(e) => return Err(e.to_string()),
    }
    if content.len() > email.config.max_message_bytes {
        return Err("the message is larger than max_message_bytes".into());
    }
    if email.take(tenant).is_err() {
        return Err("the tenant's send rate is exhausted".into());
    }
    let org = match state.store.tenant(tenant).await {
        Ok(Some(t)) => t.organization_id,
        Ok(None) => {
            email.give_back(tenant);
            return Err("unknown tenant".into());
        }
        Err(e) => {
            email.give_back(tenant);
            return Err(e.to_string());
        }
    };
    let now = clock::now();
    let size = i64::try_from(content.len()).unwrap_or(i64::MAX);
    let message = EmailMessage {
        id,
        tenant_id: tenant,
        key_id: None,
        idempotency_key: None,
        request_hash: digest(&SHA256, content).as_ref().to_vec(),
        from_address: from.to_owned(),
        from_domain: domain.to_owned(),
        recipients: recipients.to_vec(),
        size,
        status: MessageStatus::Queued,
        attempts: 0,
        last_error: None,
        next_attempt_at: now,
        created_at: now,
        updated_at: now,
        sent_at: None,
        source: "routing".into(),
        application_id: None,
        environment: None,
        binding: None,
    };
    let sealed = email.seal_content(id, content)?;
    let entry = AuditEntry::new(None, "email.send", format!("email-message:{id}"))
        .org(org)
        .tenant(tenant)
        .after(json!({
            "from": from,
            "recipients": recipients.len(),
            "size": size,
            "routing": true,
        }));
    let result = email
        .store
        .enqueue_email(
            &message,
            &sealed,
            i64::from(email.config.queue_limit),
            now - time::Duration::hours(super::IDEMPOTENCY_HOURS),
            entry,
        )
        .await;
    match result {
        Ok(Enqueued::New | Enqueued::Existing(_)) => {
            email.wake();
            Ok(id)
        }
        Err(e) => {
            email.give_back(tenant);
            Err(e.to_string())
        }
    }
}

// ------------------------------------------------------------------------------ destinations

/// A fresh verification token and its SHA-256.
#[must_use]
pub fn new_token() -> (String, Vec<u8>) {
    let mut bytes = [0u8; 32];
    let _ = ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut bytes);
    let token = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
    let hash = token_hash(&token);
    (token, hash)
}

/// The stored form of a verification token.
#[must_use]
pub fn token_hash(token: &str) -> Vec<u8> {
    digest(&SHA256, token.as_bytes()).as_ref().to_vec()
}

/// Sends the verification mail of `destination` through the send queue, From
/// `opngw-verify@<domain>` of the tenant's first verified routing domain.
///
/// # Errors
///
/// `Ok(None)` when the tenant has no verified routing domain; `Err` with why it was not queued.
pub async fn send_verification(
    state: &AppState,
    email: &Email,
    destination: &Destination,
    token: &str,
) -> Result<Option<Uuid>, String> {
    let routing = email.routing.as_ref().ok_or("routing is not configured")?;
    let (domains, _) = routing
        .store
        .routing_domains(destination.tenant_id, 0, 100)
        .await
        .map_err(|e| e.to_string())?;
    let mut sender = None;
    for d in domains {
        if let Ok(Some(found)) = email
            .store
            .email_domain(d.tenant_id, d.sending_domain())
            .await
            && found.verified
        {
            sender = Some(found.domain);
            break;
        }
    }
    let Some(domain) = sender else {
        return Ok(None);
    };
    let from = format!("{VERIFY_SENDER}@{domain}");
    let link = format!(
        "{}/email/confirm?token={token}",
        state.tenant_origin.trim_end_matches('/')
    );
    let id = Uuid::now_v7();
    let text = format!(
        "Someone asked to forward mail of {domain} to {address}.\r\n\r\n\
         To confirm that this address may receive it, open the link below and press \
         \"Confirm\" within {CONFIRM_HOURS} hours:\r\n\r\n{link}\r\n\r\n\
         If you did not expect this, ignore this mail: nothing is forwarded to you without \
         the confirmation.\r\n",
        address = destination.address,
    );
    let outgoing = Outgoing {
        attachments: Vec::new(),
        from: format!("opngw <{from}>")
            .parse()
            .map_err(|_| "bad sender".to_owned())?,
        to: vec![
            destination
                .address
                .parse()
                .map_err(|_| "bad destination".to_owned())?,
        ],
        cc: Vec::new(),
        bcc: Vec::new(),
        reply_to: None,
        subject: format!(
            "Confirm forwarding of {domain} mail to {}",
            destination.address
        ),
        text: Some(text),
        html: None,
        headers: vec![("X-Auto-Response-Suppress".into(), "All".into())],
    };
    let content = super::compose(&outgoing, id)?;
    queue(
        state,
        email,
        destination.tenant_id,
        (id, &from, &domain),
        std::slice::from_ref(&destination.address),
        &content,
    )
    .await
    .map(Some)
}

/// A destination's state for people.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DestinationState {
    Pending,
    Verified,
    Expired,
}

/// Where a destination is.
#[must_use]
pub fn destination_state(d: &Destination) -> DestinationState {
    if d.verified_at.is_some() {
        DestinationState::Verified
    } else if d.token_until.is_some_and(|until| until < clock::now()) {
        DestinationState::Expired
    } else {
        DestinationState::Pending
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(matcher: RuleMatch, enabled: bool) -> RoutingRule {
        RoutingRule {
            id: Uuid::now_v7(),
            tenant_id: Uuid::nil(),
            domain_id: Uuid::nil(),
            domain: "example.com".into(),
            matcher,
            name: String::new(),
            enabled,
            action: RuleAction::Drop,
            created_at: clock::now(),
            updated_at: clock::now(),
        }
    }

    #[test]
    fn rules_match_addresses_subaddresses_and_the_catch_all() {
        let rules = vec![
            rule(RuleMatch::Address("info".into()), true),
            rule(RuleMatch::Address("orders".into()), true),
            rule(RuleMatch::Address("orders+vip".into()), true),
            rule(RuleMatch::Address("off".into()), false),
            rule(RuleMatch::CatchAll, true),
        ];
        let id = |local: &str, sub: bool| find_rule(&rules, local, sub).map(|r| r.id);
        assert_eq!(id("info", true), Some(rules[0].id));
        assert_eq!(id("orders+42", true), Some(rules[1].id));
        assert_eq!(id("orders+vip", true), Some(rules[2].id), "exact first");
        assert_eq!(
            id("orders+42", false),
            Some(rules[4].id),
            "no subaddressing"
        );
        assert_eq!(id("+x", true), Some(rules[4].id));
        assert_eq!(
            id("off", true),
            Some(rules[4].id),
            "disabled rules do not match"
        );
        assert_eq!(id("nobody", true), Some(rules[4].id));
        assert_eq!(find_rule(&rules[..2], "nobody", true).map(|r| r.id), None);
    }

    #[test]
    fn srs_round_trips_and_expires() {
        let key = [7u8; 32];
        let day = 20_000;
        let address =
            srs_encode(&key, "Alice@Example.org", "opngw-bounce.example.com", day).unwrap();
        let (local, domain) = address.rsplit_once('@').unwrap();
        assert_eq!(domain, "opngw-bounce.example.com");
        assert!(local.starts_with("SRS0="), "{local}");
        assert_eq!(local.split('=').count(), 5);
        // Mail systems may lowercase the local part.
        assert_eq!(
            srs_decode(&key, &local.to_ascii_lowercase(), day + 3).as_deref(),
            Some("alice@example.org")
        );
        assert_eq!(
            srs_decode(&key, local, day + SRS_DAYS).as_deref(),
            Some("Alice@Example.org")
        );
        assert_eq!(srs_decode(&key, local, day + SRS_DAYS + 1), None, "too old");
        assert_eq!(srs_decode(&[8u8; 32], local, day), None, "other key");
        let forged = local.replacen("Example.org", "evil.example", 1);
        assert_ne!(forged, local);
        assert_eq!(srs_decode(&key, &forged, day), None, "forged domain");
        assert_eq!(srs_decode(&key, "alice", day), None);
        assert_eq!(srs_encode(&key, "", "b.example.com", day), None);
        // Across the wrap of the day counter.
        let wrap = srs_encode(&key, "a@b.example", "x.example.com", 1023).unwrap();
        let local = wrap.split('@').next().unwrap();
        assert!(srs_decode(&key, local, 1024 + 2).is_some());
    }

    #[test]
    fn local_parts_and_headers() {
        assert!(valid_local_part("info"));
        assert!(valid_local_part("orders+vip"));
        assert!(!valid_local_part(""));
        assert!(!valid_local_part("a b"));
        assert!(!valid_local_part("a@b"));
        assert!(!valid_local_part(&"x".repeat(65)));
        let fields =
            header_fields(b"Subject: a\r\n folded\r\nFrom: A <a@example.org>\r\nX-Empty:\r\n");
        assert_eq!(
            fields,
            vec![
                ("Subject".into(), "a folded".into()),
                ("From".into(), "A <a@example.org>".into()),
                ("X-Empty".into(), String::new()),
            ]
        );
        assert!(
            check_raw_reply(
                b"From: Orders <orders@example.com>\r\nTo: a@example.org\r\n\r\nx",
                "orders@example.com"
            )
            .is_ok()
        );
        assert!(check_raw_reply(b"From: x@example.com\r\n\r\nx", "orders@example.com").is_err());
        assert!(
            check_raw_reply(
                b"From: orders@example.com\r\nBcc: z@example.net\r\n\r\nx",
                "orders@example.com"
            )
            .is_err()
        );
    }
}
