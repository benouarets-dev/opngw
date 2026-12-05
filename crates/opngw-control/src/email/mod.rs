//! Email sending (M22, ADR-0108): tenants verify sending domains, applications send through the
//! HTTPS send API, the control plane signs each message with the domain's DKIM key and hands it to
//! the configured upstream relay, retrying temporary failures with backoff.
//!
//! The queue lives in the control plane's database (`email_messages`): a message survives a
//! restart, its content is sealed with the vault while it waits and removed once it is sent or has
//! failed; what remains is the delivery log, purged after [`LOG_DAYS`].

pub mod autodns;
pub mod dkim;
pub mod events;
pub mod mta;
pub mod notice;
pub mod plan;
pub mod raw;
pub mod routing;
pub mod service;
pub mod submission;
pub mod survey;
pub mod unsubscribe;

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use lettre::message::header::ContentType;
use lettre::message::header::{HeaderName, HeaderValue};
use lettre::message::{Attachment, Mailbox, MultiPart, SinglePart};
use opngw_pki::vault::Vault;
use serde::Deserialize;
use tokio::sync::{Notify, OnceCell, watch};
use uuid::Uuid;

use crate::clock;
use crate::mail::{RawTransport, RelayConfig};
use crate::store::{ClaimedMessage, EmailAttempt, EmailStore};

/// Largest message the send API takes, Cloudflare's 25 MiB (`max_message_bytes` may only lower
/// it; ADR-0117 §5).
pub const MAX_MESSAGE_BYTES: usize = 25 * 1024 * 1024;
/// Recipients per message, Cloudflare's 50 (`max_recipients` may only lower it).
pub const MAX_RECIPIENTS: usize = 50;
/// Days the delivery log keeps sent and failed messages.
pub const LOG_DAYS: i64 = 30;
/// Hours an idempotency key stays bound to its message.
pub const IDEMPOTENCY_HOURS: i64 = 24;
/// Pauses before the second, third … attempt; after the last one a message fails.
const BACKOFF: [Duration; 7] = [
    Duration::from_mins(1),
    Duration::from_mins(5),
    Duration::from_mins(15),
    Duration::from_hours(1),
    Duration::from_hours(3),
    Duration::from_hours(6),
    Duration::from_hours(12),
];
/// Messages handed to the relay at the same time (direct delivery: 16, ADR-0123 §4).
const PARALLEL: i64 = 4;
const PARALLEL_DIRECT: i64 = 16;
/// The first pause of direct delivery's retries, doubled each time up to the longest.
const DIRECT_FIRST: Duration = Duration::from_mins(1);
const DIRECT_LONGEST: Duration = Duration::from_hours(4);
/// How long a claimed message is reserved for its attempt.
const LEASE: Duration = Duration::from_secs(120);
/// Pause between passes when nothing wakes the worker.
const IDLE: Duration = Duration::from_secs(5);

fn default_return_path() -> String {
    "opngw-bounce".into()
}
const fn default_rate() -> u32 {
    60
}
const fn default_queue() -> u32 {
    1_000
}
const fn default_size() -> usize {
    MAX_MESSAGE_BYTES
}
const fn default_true() -> bool {
    true
}
const fn default_recipients() -> usize {
    50
}

/// `[email]`: email sending for applications (ADR-0108); needs `[pki]` (DKIM keys are sealed).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EmailConfig {
    /// How messages leave: opngw's own MTA (default) or the relay (ADR-0123).
    #[serde(default)]
    pub delivery: Option<mta::DeliveryConfig>,
    /// The upstream SMTP relay of `mode = "relay"`.
    #[serde(default)]
    pub relay: Option<RelayConfig>,
    /// SPF mechanisms that authorize the sending servers, placed in the return-path record as
    /// `v=spf1 <spf> -all`, e.g. `include:spf.relay.example` or `ip4:203.0.113.0/24`; in direct
    /// mode the source addresses by default.
    #[serde(default)]
    pub spf: String,
    /// Label of the return-path subdomain of each sending domain (default `opngw-bounce`).
    #[serde(default = "default_return_path")]
    pub return_path: String,
    /// Host that receives bounces for the return-path subdomains; adds an optional MX record to
    /// each DNS plan. Bounce processing itself is not part of this version.
    pub bounce_mx: Option<String>,
    /// `EHLO` name towards the relay and the MX hosts (default: the host of `public_origin`); in
    /// direct mode the PTR name of every source address.
    pub helo: Option<String>,
    /// Messages each tenant may send per minute (default 60; short bursts up to that many).
    #[serde(default = "default_rate")]
    pub rate_per_minute: u32,
    /// Messages each tenant may have waiting (default 1000).
    #[serde(default = "default_queue")]
    pub queue_limit: u32,
    /// Largest message in bytes after encoding (default and at most 25 MiB).
    #[serde(default = "default_size")]
    pub max_message_bytes: usize,
    /// Recipients (To, Cc and Bcc together) per message (default and at most 50).
    #[serde(default = "default_recipients")]
    pub max_recipients: usize,
    /// Inbound mail through the edges (ADR-0111).
    #[serde(default)]
    pub routing: Option<routing::RoutingConfig>,
    /// SMTP submission for applications (ADR-0108 §10).
    #[serde(default)]
    pub submission: Option<submission::SubmissionConfig>,
    /// A hard bounce also mails a notice to the sender address, as Cloudflare does (default on;
    /// ADR-0117 §8).
    #[serde(default = "default_true")]
    pub bounce_notices: bool,
}

impl EmailConfig {
    /// Checks the settings.
    ///
    /// # Errors
    ///
    /// Returns what is wrong.
    pub fn check(&self) -> Result<(), &'static str> {
        if let Some(relay) = &self.relay {
            relay.check()?;
        }
        match self.mode() {
            mta::Mode::Relay if self.relay.is_none() => {
                return Err("email.delivery.mode \"relay\" needs [email.relay]");
            }
            _ => {}
        }
        if let Some(delivery) = &self.delivery {
            delivery.check()?;
        }
        if self.spf_mechanisms().trim().is_empty() {
            return Err(
                "email.spf lists the SPF mechanisms of the sending servers (e.g. \
                 ip4:198.51.100.7 or include:spf.relay.example); in direct mode the default \
                 comes from email.delivery.source_addresses",
            );
        }
        let spf = self.spf_mechanisms();
        let spf = spf.trim();
        if spf.is_empty()
            || spf.contains(['"', ';'])
            || spf
                .split_whitespace()
                .any(|m| m.starts_with("v=") || m.ends_with("all"))
        {
            return Err(
                "email.spf lists the relay's SPF mechanisms (e.g. include:spf.relay.example), \
                 without v=spf1 and without an all mechanism",
            );
        }
        if crate::domains::normalize(&format!("{}.example.com", self.return_path)).is_none()
            || self.return_path.contains('.')
        {
            return Err("email.return_path is a single DNS label");
        }
        if self.rate_per_minute == 0 || self.queue_limit == 0 {
            return Err("email.rate_per_minute and email.queue_limit are positive");
        }
        if !(1024..=MAX_MESSAGE_BYTES).contains(&self.max_message_bytes) {
            return Err("email.max_message_bytes is between 1 KiB and 25 MiB");
        }
        if !(1..=MAX_RECIPIENTS).contains(&self.max_recipients) {
            return Err("email.max_recipients is between 1 and 50");
        }
        if let Some(routing) = &self.routing {
            routing.check()?;
        }
        if let Some(submission) = &self.submission {
            submission.check()?;
        }
        Ok(())
    }

    /// How messages leave (ADR-0123 §1): the configured mode; without `[email.delivery]`, an
    /// `[email.relay]` keeps the relay; otherwise opngw's own MTA.
    #[must_use]
    pub fn mode(&self) -> mta::Mode {
        match (&self.delivery, &self.relay) {
            (
                Some(mta::DeliveryConfig {
                    mode: Some(mode), ..
                }),
                _,
            ) => *mode,
            (None, Some(_)) => mta::Mode::Relay,
            _ => mta::Mode::Direct,
        }
    }

    /// The direct delivery settings (defaults without `[email.delivery]`).
    #[must_use]
    pub fn delivery_settings(&self) -> mta::DeliveryConfig {
        self.delivery.clone().unwrap_or_default()
    }

    /// The SPF mechanisms of the return path: `spf`, or in direct mode the source addresses.
    #[must_use]
    pub fn spf_mechanisms(&self) -> String {
        if !self.spf.trim().is_empty() || self.mode() == mta::Mode::Relay {
            return self.spf.clone();
        }
        self.delivery_settings().spf()
    }
}

/// A token bucket per tenant.
#[derive(Debug, Clone, Copy)]
struct Bucket {
    tokens: f64,
    at: Instant,
}

/// The email service of a control plane.
pub struct Email {
    /// The settings.
    pub config: EmailConfig,
    /// Domains, keys and the queue.
    pub store: Arc<dyn EmailStore>,
    /// DNS lookups for verification and the survey of a zone's existing mail records.
    pub dns: Arc<dyn survey::Dns>,
    vault: Arc<Vault>,
    transport: Arc<dyn RawTransport>,
    wake: Notify,
    buckets: Mutex<HashMap<Uuid, Bucket>>,
    /// Email routing (ADR-0111), with `[email.routing]`.
    pub routing: Option<routing::Routing>,
    /// Delivers events to webhooks (ADR-0108 §12).
    webhooks: events::WebhookPost,
    /// `public_origin` of the API (unsubscribe links).
    origin: String,
    /// The HMAC key of unsubscribe links, loaded once.
    unsubscribe_key: OnceCell<Vec<u8>>,
    /// Automatic DNS through this record API instead of the tenant's provider (tests).
    record_api: Option<Arc<dyn autodns::RecordApi>>,
    /// The own MTA of direct delivery (ADR-0123), for its counters.
    mta: Option<mta::Mta>,
}

impl std::fmt::Debug for Email {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Email")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl Email {
    /// The service; [`run`] delivers what it queues.
    #[must_use]
    pub fn new(
        mut config: EmailConfig,
        store: Arc<dyn EmailStore>,
        vault: Arc<Vault>,
        dns: Arc<dyn survey::Dns>,
        transport: Arc<dyn RawTransport>,
    ) -> Self {
        config.spf = config.spf_mechanisms();
        Self {
            config,
            store,
            dns,
            webhooks: events::WebhookPost {
                sender: crate::export::Sender::default(),
                vault: Arc::clone(&vault),
            },
            vault,
            transport,
            wake: Notify::new(),
            buckets: Mutex::new(HashMap::new()),
            routing: None,
            origin: "http://localhost".into(),
            unsubscribe_key: OnceCell::new(),
            record_api: None,
            mta: None,
        }
    }

    /// Delivers through opngw's own MTA (direct mode, ADR-0123).
    #[must_use]
    pub fn with_mta(mut self, mta: mta::Mta) -> Self {
        self.transport = Arc::new(mta.clone());
        self.mta = Some(mta);
        self
    }

    /// The own MTA, in direct mode.
    #[must_use]
    pub fn mta(&self) -> Option<&mta::Mta> {
        self.mta.as_ref()
    }

    /// Whether messages go out through the own MTA.
    #[must_use]
    pub fn direct(&self) -> bool {
        self.config.mode() == mta::Mode::Direct
    }

    /// Automatic DNS through `api` instead of the tenants' DNS providers (tests).
    #[must_use]
    pub fn with_record_api(mut self, api: Arc<dyn autodns::RecordApi>) -> Self {
        self.record_api = Some(api);
        self
    }

    /// The record API override, if any.
    #[must_use]
    pub fn record_api(&self) -> Option<Arc<dyn autodns::RecordApi>> {
        self.record_api.clone()
    }

    /// The API's public origin, for unsubscribe links.
    #[must_use]
    pub fn with_origin(mut self, origin: &str) -> Self {
        origin.trim_end_matches('/').clone_into(&mut self.origin);
        self
    }

    /// The installation's key of unsubscribe links: stored sealed, created on first use.
    async fn unsubscribe_key(&self) -> Result<&[u8], String> {
        self.unsubscribe_key
            .get_or_try_init(|| async {
                let id = Uuid::now_v7();
                let mut fresh = [0u8; 32];
                ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut fresh)
                    .map_err(|_| "no randomness".to_owned())?;
                let context = |id: Uuid| format!("email-key:unsubscribe:{id}");
                let sealed = self
                    .vault
                    .seal(&context(id), &fresh)
                    .map_err(|e| e.to_string())?;
                let (id, sealed) = self
                    .store
                    .email_installation_key("unsubscribe", id, &sealed)
                    .await
                    .map_err(|e| e.to_string())?;
                self.vault
                    .open(&context(id), &sealed)
                    .map_err(|e| e.to_string())
            })
            .await
            .map(Vec::as_slice)
    }

    /// The one-click unsubscribe URL of `address` for a message (RFC 8058).
    ///
    /// # Errors
    ///
    /// Returns the vault's or the store's error.
    pub async fn unsubscribe_url(
        &self,
        tenant: Uuid,
        message: Uuid,
        address: &str,
    ) -> Result<String, String> {
        let key = self.unsubscribe_key().await?;
        let token = unsubscribe::token(
            key,
            &unsubscribe::Unsubscribe {
                tenant,
                message,
                address: address.to_ascii_lowercase(),
            },
        );
        Ok(format!(
            "{}/api/v1/email/unsubscribe?token={token}",
            self.origin
        ))
    }

    /// What an unsubscribe token stands for, if it is valid.
    ///
    /// # Errors
    ///
    /// Returns the vault's or the store's error.
    pub async fn open_unsubscribe(
        &self,
        token: &str,
    ) -> Result<Option<unsubscribe::Unsubscribe>, String> {
        let key = self.unsubscribe_key().await?;
        Ok(unsubscribe::open(key, token))
    }

    /// Receives mail for routing domains (ADR-0111).
    #[must_use]
    pub fn with_routing(mut self, routing: routing::Routing) -> Self {
        self.routing = Some(routing);
        self
    }

    /// The vault that seals keys and contents.
    pub(crate) fn vault(&self) -> &Vault {
        &self.vault
    }

    /// Hands `message` to the relay at once, with the envelope sender `from` (empty for the null
    /// sender): forwarded and bounced mail of email routing, which is never queued.
    ///
    /// # Errors
    ///
    /// Returns the relay's answer.
    pub async fn relay(
        &self,
        from: &str,
        to: &[String],
        message: &[u8],
    ) -> Result<(), crate::mail::SendError> {
        self.transport.send_raw(from, to, message).await
    }

    /// The operator's part of every DNS plan.
    #[must_use]
    pub fn settings(&self) -> plan::Settings<'_> {
        plan::Settings {
            return_path: &self.config.return_path,
            spf: self.config.spf.trim(),
            bounce_mx: self.config.bounce_mx.as_deref(),
        }
    }

    /// The names opngw plans itself, which a survey leaves out.
    #[must_use]
    pub fn ours(&self) -> survey::Ours<'_> {
        survey::Ours {
            return_path: &self.config.return_path,
            mx: self
                .routing
                .as_ref()
                .map_or(&[], |r| r.config.mx.as_slice()),
        }
    }

    /// Looks at the mail records `zone` already has around `domain` (ADR-0108 §1).
    pub async fn survey(&self, zone: &str, domain: &str) -> survey::Survey {
        survey::survey(Arc::clone(&self.dns), zone, domain, self.ours()).await
    }

    /// Seals a domain's DKIM private key.
    ///
    /// # Errors
    ///
    /// Returns the vault's error.
    pub fn seal_key(&self, domain: Uuid, pkcs8: &[u8]) -> Result<Vec<u8>, String> {
        self.vault
            .seal(&format!("email-dkim:{domain}"), pkcs8)
            .map_err(|e| e.to_string())
    }

    /// Queues a bounce notice to the sender of `message` (ADR-0117 §8) unless notices are off;
    /// failures are logged.
    pub async fn queue_bounce_notice(
        &self,
        message: &crate::store::EmailMessage,
        bounced: &[(String, String)],
    ) {
        if !self.config.bounce_notices {
            return;
        }
        let notices = notice::Notices {
            vault: &self.vault,
            queue_limit: self.config.queue_limit,
        };
        match notice::queue(&*self.store, notices, message, bounced).await {
            Ok(true) => self.wake(),
            Ok(false) => {}
            Err(error) => {
                tracing::error!(%error, message = %message.id, "bounce notice not queued");
            }
        }
    }

    /// Seals a message's content while it waits.
    ///
    /// # Errors
    ///
    /// Returns the vault's error.
    pub fn seal_content(&self, message: Uuid, content: &[u8]) -> Result<Vec<u8>, String> {
        self.vault
            .seal(&format!("email-message:{message}"), content)
            .map_err(|e| e.to_string())
    }

    /// Seals a webhook's signing secret.
    ///
    /// # Errors
    ///
    /// Returns the vault's error.
    pub fn seal_webhook_secret(&self, webhook: Uuid, secret: &[u8]) -> Result<Vec<u8>, String> {
        self.vault
            .seal(&format!("email-webhook:{webhook}"), secret)
            .map_err(|e| e.to_string())
    }

    /// Takes one message from the tenant's rate; `Err` with the time until the next one.
    ///
    /// # Errors
    ///
    /// Returns how long to wait when the tenant sends faster than `rate_per_minute`.
    pub fn take(&self, tenant: Uuid) -> Result<(), Duration> {
        let rate = f64::from(self.config.rate_per_minute);
        let now = Instant::now();
        let mut buckets = self
            .buckets
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if buckets.len() > 10_000 {
            // Full buckets are the same as none.
            buckets.retain(|_, b| now.duration_since(b.at).as_secs_f64() < 60.0);
        }
        let bucket = buckets.entry(tenant).or_insert(Bucket {
            tokens: rate,
            at: now,
        });
        let refill = now.duration_since(bucket.at).as_secs_f64() * rate / 60.0;
        bucket.tokens = (bucket.tokens + refill).min(rate);
        bucket.at = now;
        if bucket.tokens >= 1.0 {
            bucket.tokens -= 1.0;
            Ok(())
        } else {
            Err(Duration::from_secs_f64((1.0 - bucket.tokens) * 60.0 / rate))
        }
    }

    /// Gives back a message taken with [`Email::take`] that was not queued.
    pub fn give_back(&self, tenant: Uuid) {
        let rate = f64::from(self.config.rate_per_minute);
        if let Some(bucket) = self
            .buckets
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get_mut(&tenant)
        {
            bucket.tokens = (bucket.tokens + 1.0).min(rate);
        }
    }

    /// Wakes the worker after a message was queued.
    pub fn wake(&self) {
        self.wake.notify_one();
    }

    /// One pass: attempts every due message (up to a batch); how many were attempted.
    pub async fn deliver_due(&self) -> usize {
        self.deliver_due_at(clock::now()).await
    }

    /// One pass as of `now` (tests look ahead to retries and the maximum age).
    pub async fn deliver_due_at(&self, now: time::OffsetDateTime) -> usize {
        let parallel = if self.direct() {
            PARALLEL_DIRECT
        } else {
            PARALLEL
        };
        let claimed = match self
            .store
            .claim_email_messages(now, now + LEASE, parallel * 4)
            .await
        {
            Ok(claimed) => claimed,
            Err(error) => {
                tracing::error!(%error, "email queue not readable");
                return 0;
            }
        };
        let count = claimed.len();
        let mut chunks = claimed.into_iter().peekable();
        while chunks.peek().is_some() {
            let batch: Vec<ClaimedMessage> = chunks
                .by_ref()
                .take(usize::try_from(parallel).unwrap_or(4))
                .collect();
            let mut set = tokio::task::JoinSet::new();
            for claimed in batch {
                let attempt = self.attempt(&claimed, now);
                set.spawn(async move { (claimed.message, attempt.await) });
            }
            while let Some(done) = set.join_next().await {
                let Ok((message, attempt)) = done else {
                    continue;
                };
                if let Err(error) = self
                    .store
                    .finish_email_attempt(&message, &attempt, clock::now())
                    .await
                {
                    tracing::error!(%error, message = %message.id, "email attempt not recorded");
                }
            }
        }
        count
    }

    /// Signs and sends one message; what to record. The future owns what it needs.
    #[allow(clippy::too_many_lines)] // the checks before an attempt, then relay or direct
    fn attempt(
        &self,
        claimed: &ClaimedMessage,
        now: time::OffsetDateTime,
    ) -> impl std::future::Future<Output = EmailAttempt> + Send + 'static {
        let store = Arc::clone(&self.store);
        let vault = Arc::clone(&self.vault);
        let transport = Arc::clone(&self.transport);
        let return_path = self.config.return_path.clone();
        let message = claimed.message.clone();
        let sealed = claimed.sealed_content.clone();
        // Direct delivery retries until the message is this old (ADR-0123 §5).
        let max_age = self.direct().then(|| {
            Duration::from_hours(u64::from(self.config.delivery_settings().max_age_hours))
        });
        let notices = self
            .config
            .bounce_notices
            .then_some(self.config.queue_limit);
        async move {
            let failed = |error: String| EmailAttempt::Failed { error };
            let retry = |message: &crate::store::EmailMessage, error: String| {
                retry(message, error, max_age, now)
            };
            let domain = match store
                .email_domain(message.tenant_id, &message.from_domain)
                .await
            {
                Ok(Some(domain)) if domain.verified => domain,
                Ok(_) => return failed("the sending domain is no longer verified".into()),
                Err(error) => {
                    return retry(&message, format!("store: {error}"));
                }
            };
            // Recipients suppressed since the message was queued are dropped (ADR-0108 §11).
            let suppressed = match store
                .suppressed_addresses(message.tenant_id, &message.from_domain, &message.recipients)
                .await
            {
                Ok(found) => found,
                Err(error) => return retry(&message, format!("store: {error}")),
            };
            let mut recipients = message.recipients.clone();
            if !suppressed.is_empty() {
                recipients.retain(|r| !suppressed.contains(r));
                let events: Vec<_> = suppressed
                    .iter()
                    .map(|r| {
                        crate::store::new_email_event(
                            &message,
                            "suppressed",
                            Some(r.clone()),
                            Some("on the suppression list".into()),
                        )
                    })
                    .collect();
                if let Err(error) = store.record_email_events(&events).await {
                    return retry(&message, format!("store: {error}"));
                }
                if recipients.is_empty() {
                    return failed("every recipient is on the suppression list".into());
                }
                if let Err(error) = store.set_email_recipients(message.id, &recipients).await {
                    return retry(&message, format!("store: {error}"));
                }
            }
            let content = vault.open(&format!("email-message:{}", message.id), &sealed);
            let key = vault.open(&format!("email-dkim:{}", domain.id), &domain.sealed_key);
            let (Ok(content), Ok(key)) = (content, key) else {
                return failed("the vault cannot open the message or the DKIM key".into());
            };
            let dkim_signer = dkim::Signer {
                domain: &domain.domain,
                selector: &domain.selector,
                private_pkcs8: &key,
            };
            let signed = match dkim::sign(&dkim_signer, &content, clock::now().unix_timestamp()) {
                Ok(signed) => signed,
                Err(error) => return failed(format!("DKIM signing failed: {error}")),
            };
            let bounce = format!(
                "{}{}@{return_path}.{}",
                events::BOUNCE_PREFIX,
                message.id.simple(),
                domain.domain
            );
            if max_age.is_none() {
                return match transport.send_raw(&bounce, &recipients, &signed).await {
                    Ok(()) => {
                        tracing::info!(message = %message.id, "email sent to the relay");
                        EmailAttempt::Sent
                    }
                    Err(error) if error.permanent => {
                        tracing::warn!(message = %message.id, "email rejected by the relay");
                        failed(error.message)
                    }
                    Err(error) => retry(&message, error.message),
                };
            }
            let delivery = Delivery {
                bounce: &bounce,
                signed: &signed,
                max_age,
                now,
                notices: notices.map(|queue_limit| notice::Notices {
                    vault: &vault,
                    queue_limit,
                }),
            };
            direct_attempt(&*store, &*transport, &message, recipients, &delivery).await
        }
    }
}

/// Direct delivery of one attempt (ADR-0123 §5, §6): only recipients without a final outcome,
/// `delivered` and `bounced` events per recipient, suppressions for bounces, and the message's
/// status from what is left.
/// What one direct attempt sends.
struct Delivery<'a> {
    /// The envelope sender.
    bounce: &'a str,
    /// The DKIM-signed message.
    signed: &'a [u8],
    max_age: Option<Duration>,
    now: time::OffsetDateTime,
    /// Bounce notices to the sender (ADR-0117 §8), unless turned off.
    notices: Option<notice::Notices<'a>>,
}

#[allow(clippy::too_many_lines)] // one attempt from the results to the status, as in ADR-0123 §5
async fn direct_attempt(
    store: &dyn EmailStore,
    transport: &dyn RawTransport,
    message: &crate::store::EmailMessage,
    recipients: Vec<String>,
    delivery: &Delivery<'_>,
) -> EmailAttempt {
    let Delivery {
        bounce,
        signed,
        max_age,
        now,
        notices,
    } = *delivery;
    let finished = if message.attempts > 0 {
        match store.finished_email_recipients(message.id).await {
            Ok(finished) => finished,
            Err(error) => return retry(message, format!("store: {error}"), max_age, now),
        }
    } else {
        Vec::new()
    };
    let mut delivered_before = finished.iter().any(|(_, kind)| kind == "delivered");
    let pending: Vec<String> = recipients
        .into_iter()
        .filter(|r| !finished.iter().any(|(done, _)| done == r))
        .collect();
    let mut events = Vec::new();
    let mut suppressions = Vec::new();
    let mut waiting: Vec<(String, String)> = Vec::new();
    if !pending.is_empty() {
        for result in transport
            .deliver(Some(message.tenant_id), bounce, &pending, signed)
            .await
        {
            match result.result {
                Ok(reply) => {
                    delivered_before = true;
                    events.push(crate::store::new_email_event(
                        message,
                        "delivered",
                        Some(result.recipient),
                        Some(reply),
                    ));
                }
                Err(error) if error.permanent => {
                    let status =
                        events::status_of(&error.message).unwrap_or_else(|| "5.0.0".into());
                    suppressions.extend(events::suppression_for(
                        message,
                        &result.recipient,
                        &status,
                        Some(error.message.clone()),
                    ));
                    events.push(crate::store::new_email_event(
                        message,
                        "bounced",
                        Some(result.recipient),
                        Some(error.message),
                    ));
                }
                Err(error) => waiting.push((result.recipient, error.message)),
            }
        }
    }
    let summary = |list: &[(String, String)]| {
        list.iter()
            .map(|(r, e)| format!("{r}: {e}"))
            .collect::<Vec<_>>()
            .join("; ")
    };
    let mut attempt = if waiting.is_empty() {
        None
    } else if let deferred @ EmailAttempt::Deferred { .. } =
        retry(message, summary(&waiting), max_age, now)
    {
        Some(deferred)
    } else {
        // Out of time: the recipients still waiting bounce for good (ADR-0123 §6).
        for (recipient, error) in &waiting {
            let detail = format!("gave up after {} attempts: {error}", message.attempts + 1);
            suppressions.push(events::suppression(
                message,
                recipient,
                "hard_bounce",
                None,
                Some(detail.clone()),
            ));
            events.push(crate::store::new_email_event(
                message,
                "bounced",
                Some(recipient.clone()),
                Some(detail),
            ));
        }
        None
    };
    for suppression in &suppressions {
        if let Err(error) = store.add_suppression(suppression, None).await {
            tracing::error!(%error, message = %message.id, "suppression not recorded");
        }
    }
    if let Err(error) = store.record_email_events(&events).await {
        tracing::error!(%error, message = %message.id, "delivery events not recorded");
    }
    if let Some(notices) = notices {
        match notice::queue(store, notices, message, &notice::bounced(&events)).await {
            Ok(_) => {}
            Err(error) => {
                tracing::error!(%error, message = %message.id, "bounce notice not queued");
            }
        }
    }
    tracing::info!(
        message = %message.id,
        delivered = events.iter().filter(|e| e.kind == "delivered").count(),
        bounced = events.iter().filter(|e| e.kind == "bounced").count(),
        waiting = waiting.len(),
        "email delivered directly"
    );
    attempt.take().unwrap_or_else(|| {
        if delivered_before {
            EmailAttempt::Sent
        } else {
            let first = events
                .iter()
                .find(|e| e.kind == "bounced")
                .and_then(|e| e.detail.clone())
                .unwrap_or_else(|| "no recipient left".into());
            EmailAttempt::Failed {
                error: format!("every recipient bounced: {first}"),
            }
        }
    })
}

/// A temporary failure: another attempt after the next pause, or failed when none is left. The
/// relay keeps ADR-0108's schedule; direct delivery (`max_age`) doubles its pause from 1 min up
/// to 4 h until the message is `max_age` old (ADR-0123 §5).
fn retry(
    message: &crate::store::EmailMessage,
    error: String,
    max_age: Option<Duration>,
    now: time::OffsetDateTime,
) -> EmailAttempt {
    let pause = match max_age {
        None => usize::try_from(message.attempts)
            .ok()
            .and_then(|n| BACKOFF.get(n))
            .copied(),
        Some(max_age) => {
            let exponent = u32::try_from(message.attempts.clamp(0, 16)).unwrap_or(16);
            let pause = DIRECT_FIRST
                .saturating_mul(2u32.saturating_pow(exponent))
                .min(DIRECT_LONGEST);
            let deadline = message.created_at + max_age;
            (now + pause <= deadline).then_some(pause)
        }
    };
    match pause {
        Some(pause) => EmailAttempt::Deferred {
            error,
            next_at: now + pause,
        },
        None => EmailAttempt::Failed {
            error: format!("gave up after {} attempts: {error}", message.attempts + 1),
        },
    }
}

/// Delivers queued messages until `stop`, and purges the old delivery log once an hour.
pub async fn run(email: Arc<Email>, mut stop: watch::Receiver<bool>) {
    let mut purged = Instant::now().checked_sub(Duration::from_secs(3600));
    loop {
        while email.deliver_due().await > 0 {}
        while email.deliver_webhooks().await > 0 {}
        email.transport.tidy().await;
        if purged.is_none_or(|at| at.elapsed() >= Duration::from_secs(3600)) {
            match email
                .store
                .purge_email_messages(clock::now() - time::Duration::days(LOG_DAYS))
                .await
            {
                Ok(0) => {}
                Ok(count) => tracing::info!(count, "old email delivery log purged"),
                Err(error) => tracing::error!(%error, "email delivery log not purged"),
            }
            if let Some(routing) = &email.routing {
                let before = clock::now() - time::Duration::days(routing::ACTIVITY_DAYS);
                match routing.store.purge_routing_events(before).await {
                    Ok(0) => {}
                    Ok(count) => tracing::info!(count, "old email routing activity purged"),
                    Err(error) => tracing::error!(%error, "email routing activity not purged"),
                }
            }
            purged = Some(Instant::now());
        }
        tokio::select! {
            _ = stop.changed() => return,
            () = email.wake.notified() => {}
            () = tokio::time::sleep(IDLE) => {}
        }
    }
}

/// A message to compose.
#[derive(Debug, Clone)]
pub struct Outgoing {
    pub from: Mailbox,
    pub to: Vec<Mailbox>,
    pub cc: Vec<Mailbox>,
    pub bcc: Vec<Mailbox>,
    pub reply_to: Option<Mailbox>,
    pub subject: String,
    pub text: Option<String>,
    pub html: Option<String>,
    /// Extra headers: `X-…`, `List-Unsubscribe`, `List-Unsubscribe-Post`, `In-Reply-To`,
    /// `References`.
    pub headers: Vec<(String, String)>,
    /// Files, attached or inline (ADR-0108 §9).
    pub attachments: Vec<OutgoingAttachment>,
}

/// A file of a message.
#[derive(Debug, Clone)]
pub struct OutgoingAttachment {
    pub filename: String,
    pub content: Vec<u8>,
    /// `type/subtype` (default `application/octet-stream`).
    pub content_type: String,
    /// Shown in the body (`inline`, with `content_id`) instead of attached.
    pub inline: bool,
    pub content_id: Option<String>,
}

/// Attachments per message (Cloudflare's 32).
pub const MAX_ATTACHMENTS: usize = 32;

/// Custom headers besides `X-…` that a message may set (Cloudflare's allowlist, ADR-0117 §5).
const ALLOWED_HEADERS: [&str; 26] = [
    "in-reply-to",
    "references",
    "thread-index",
    "thread-topic",
    "list-unsubscribe",
    "list-unsubscribe-post",
    "list-id",
    "list-archive",
    "list-help",
    "list-owner",
    "list-post",
    "list-subscribe",
    "precedence",
    "auto-submitted",
    "content-language",
    "keywords",
    "comments",
    "importance",
    "priority",
    "sensitivity",
    "organization",
    "require-recipient-valid-since",
    "expires",
    "reply-by",
    "archived-at",
    "otp-token",
];
/// Headers that have a field of their own in the send API.
const API_FIELD_HEADERS: [&str; 6] = ["from", "to", "cc", "bcc", "subject", "reply-to"];
/// Allowlisted (non-`X-`) headers per message.
const MAX_LISTED_HEADERS: usize = 20;
/// Bytes of a header name and of a value, and of all custom headers together.
const MAX_HEADER_NAME: usize = 100;
const MAX_HEADER_VALUE: usize = 2048;
const MAX_HEADERS_BYTES: usize = 16 * 1024;

/// Whether an application may set a header of this name: `X-…` (not `X-Opngw-…`) or one of
/// Cloudflare's allowlist.
#[must_use]
pub fn allowed_header(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    x_header(name) || ALLOWED_HEADERS.contains(&lower.as_str())
}

/// `X-[A-Za-z0-9_-]+`, not opngw's own.
fn x_header(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.starts_with("x-")
        && lower.len() > 2
        && !lower.starts_with("x-opngw")
        && lower[2..]
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Why custom headers are refused: the cause (ADR-0117 §3: `header_not_allowed`,
/// `header_use_api_field`, `header_value_invalid`, `header_value_too_long`,
/// `header_name_invalid`, `headers_too_large`, `headers_too_many`) and the reason.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeaderRefusal {
    pub code: &'static str,
    pub message: String,
}

fn refuse(code: &'static str, message: impl Into<String>) -> HeaderRefusal {
    HeaderRefusal {
        code,
        message: message.into(),
    }
}

/// Checks the custom headers of a message against Cloudflare's rules (ADR-0117 §5): the
/// allowlist and `X-…` names, the fields of their own, the platform's headers, value formats
/// and the size limits. A refused header refuses the whole message.
///
/// # Errors
///
/// Returns the first refusal.
pub fn check_headers(headers: &[(String, String)]) -> Result<(), HeaderRefusal> {
    let mut total = 0;
    let mut listed = 0;
    let unsubscribe = headers
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case("list-unsubscribe"))
        .map(|(_, v)| v.as_str());
    for (name, value) in headers {
        let lower = name.to_ascii_lowercase();
        if name.is_empty()
            || name.len() > MAX_HEADER_NAME
            || !name.bytes().all(|b| b.is_ascii_graphic() && b != b':')
        {
            return Err(refuse(
                "header_name_invalid",
                format!("header name {name:?} is invalid (at most {MAX_HEADER_NAME} bytes)"),
            ));
        }
        if API_FIELD_HEADERS.contains(&lower.as_str()) {
            return Err(refuse(
                "header_use_api_field",
                format!("set {name} with its own field, not in headers"),
            ));
        }
        if lower.starts_with("x-") {
            if !x_header(name) {
                return Err(if lower.starts_with("x-opngw") {
                    refuse(
                        "header_not_allowed",
                        format!("{name} is set by the platform"),
                    )
                } else {
                    refuse(
                        "header_name_invalid",
                        format!("{name}: X- headers are X-[A-Za-z0-9_-]+"),
                    )
                });
            }
        } else if ALLOWED_HEADERS.contains(&lower.as_str()) {
            listed += 1;
        } else {
            return Err(refuse(
                "header_not_allowed",
                format!("{name} is not an allowed header (X-… or the allowlist)"),
            ));
        }
        if value.len() > MAX_HEADER_VALUE {
            return Err(refuse(
                "header_value_too_long",
                format!("{name}: a value has at most {MAX_HEADER_VALUE} bytes"),
            ));
        }
        if value.trim().is_empty() || value.contains(['\r', '\n', '\0']) {
            return Err(refuse(
                "header_value_invalid",
                format!("{name}: a value is not empty and has no line breaks"),
            ));
        }
        check_value(&lower, name, value, unsubscribe)?;
        total += name.len() + value.len() + 4;
    }
    if listed > MAX_LISTED_HEADERS {
        return Err(refuse(
            "headers_too_many",
            format!("at most {MAX_LISTED_HEADERS} headers besides X-…"),
        ));
    }
    if total > MAX_HEADERS_BYTES {
        return Err(refuse(
            "headers_too_large",
            "custom headers have at most 16 KB together",
        ));
    }
    Ok(())
}

/// The value rules of single headers.
fn check_value(
    lower: &str,
    name: &str,
    value: &str,
    unsubscribe: Option<&str>,
) -> Result<(), HeaderRefusal> {
    let one_of = |allowed: &[&str]| {
        if allowed.contains(&value.trim().to_ascii_lowercase().as_str()) {
            Ok(())
        } else {
            Err(refuse(
                "header_value_invalid",
                format!("{name} is one of {}", allowed.join(", ")),
            ))
        }
    };
    match lower {
        "list-unsubscribe" => {
            let uris: Vec<&str> = value
                .split(',')
                .map(str::trim)
                .filter(|u| !u.is_empty())
                .collect();
            let valid = !uris.is_empty()
                && uris.iter().all(|u| {
                    u.starts_with('<')
                        && u.ends_with('>')
                        && (u[1..].to_ascii_lowercase().starts_with("https://")
                            || u[1..].to_ascii_lowercase().starts_with("mailto:"))
                });
            if valid {
                Ok(())
            } else {
                Err(refuse(
                    "header_value_invalid",
                    "List-Unsubscribe has <https://…> and/or <mailto:…> URIs",
                ))
            }
        }
        "list-unsubscribe-post" => {
            let https = unsubscribe.is_some_and(|u| u.to_ascii_lowercase().contains("<https://"));
            if value == "List-Unsubscribe=One-Click" && https {
                Ok(())
            } else {
                Err(refuse(
                    "header_value_invalid",
                    "List-Unsubscribe-Post is exactly List-Unsubscribe=One-Click and needs an \
                     HTTPS List-Unsubscribe",
                ))
            }
        }
        "precedence" => one_of(&["bulk", "list", "junk"]),
        "importance" => one_of(&["high", "normal", "low"]),
        "priority" => one_of(&["normal", "non-urgent", "urgent"]),
        "sensitivity" => one_of(&["personal", "private", "company-confidential"]),
        _ => Ok(()),
    }
}

enum Body {
    Multi(MultiPart),
    Single(SinglePart),
}

/// The MIME message (CRLF line ends, without `Bcc`), as it will be signed.
///
/// # Errors
///
/// Returns what is wrong with the message.
pub fn compose(message: &Outgoing, id: Uuid) -> Result<Vec<u8>, String> {
    let mut builder = lettre::Message::builder()
        .from(message.from.clone())
        .subject(&message.subject)
        .message_id(Some(format!(
            "<{}@{}>",
            id.simple(),
            message.from.email.domain()
        )));
    for to in &message.to {
        builder = builder.to(to.clone());
    }
    for cc in &message.cc {
        builder = builder.cc(cc.clone());
    }
    for bcc in &message.bcc {
        builder = builder.bcc(bcc.clone());
    }
    if let Some(reply_to) = &message.reply_to {
        builder = builder.reply_to(reply_to.clone());
    }
    for (name, value) in &message.headers {
        if !allowed_header(name) || value.contains(['\r', '\n']) {
            return Err(format!("header {name} is not allowed"));
        }
        let name = HeaderName::new_from_ascii(name.clone())
            .map_err(|_| format!("header name {name} is invalid"))?;
        builder = builder.raw_header(HeaderValue::new(name, value.clone()));
    }
    let body = match (&message.text, &message.html) {
        (Some(text), Some(html)) => Body::Multi(MultiPart::alternative_plain_html(
            text.clone(),
            html.clone(),
        )),
        (Some(text), None) => Body::Single(SinglePart::plain(text.clone())),
        (None, Some(html)) => Body::Single(SinglePart::html(html.clone())),
        (None, None) => return Err("a message needs text or html".into()),
    };
    let built = if message.attachments.is_empty() {
        match body {
            Body::Multi(part) => builder.multipart(part),
            Body::Single(part) => builder.singlepart(part),
        }
    } else {
        let mut mixed = match body {
            Body::Multi(part) => MultiPart::mixed().multipart(part),
            Body::Single(part) => MultiPart::mixed().singlepart(part),
        };
        for a in &message.attachments {
            let content_type = ContentType::parse(&a.content_type)
                .map_err(|_| format!("attachment {}: invalid content_type", a.filename))?;
            let attachment = match (&a.content_id, a.inline) {
                (Some(id), true) => {
                    Attachment::new_inline_with_name(id.clone(), a.filename.clone())
                }
                _ => Attachment::new(a.filename.clone()),
            };
            mixed = mixed.singlepart(attachment.body(a.content.clone(), content_type));
        }
        builder.multipart(mixed)
    }
    .map_err(|e| e.to_string())?;
    Ok(built.formatted())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config() -> EmailConfig {
        toml::from_str(
            r#"
            spf = "include:spf.relay.example"
            [relay]
            host = "127.0.0.1"
            port = 1025
            security = "none"
            "#,
        )
        .unwrap()
    }

    #[test]
    fn settings_are_checked() {
        let good = config();
        assert_eq!(good.check(), Ok(()));
        assert_eq!(good.return_path, "opngw-bounce");
        for spf in ["v=spf1 include:x", "include:x -all", "include:x; a", ""] {
            let mut bad = good.clone();
            bad.spf = spf.into();
            assert!(bad.check().is_err(), "{spf}");
        }
        let mut bad = good.clone();
        bad.return_path = "a.b".into();
        assert!(bad.check().is_err());
        let mut bad = good.clone();
        bad.max_message_bytes = MAX_MESSAGE_BYTES + 1;
        assert!(bad.check().is_err());
        let mut bad = good;
        if let Some(relay) = bad.relay.as_mut() {
            relay.host = "relay.example.com".into();
        }
        assert!(bad.check().is_err(), "plain text to a remote relay");
    }

    #[tokio::test]
    async fn the_rate_refills_over_time() {
        let mut settings = config();
        settings.rate_per_minute = 2;
        let email = Email::new(
            settings,
            Arc::new(
                crate::store::SqliteStore::open("sqlite::memory:")
                    .await
                    .unwrap(),
            ),
            Arc::new(Vault::from_key(&[1; 32]).unwrap()),
            Arc::new(crate::domains::StaticDns::default()),
            Arc::new(crate::mail::RawRecorder::default()),
        );
        let tenant = Uuid::now_v7();
        assert!(email.take(tenant).is_ok());
        assert!(email.take(tenant).is_ok());
        let wait = email.take(tenant).unwrap_err();
        assert!(wait <= Duration::from_secs(30) && wait > Duration::from_secs(25));
        email.give_back(tenant);
        assert!(email.take(tenant).is_ok());
        // Other tenants have their own rate.
        assert!(email.take(Uuid::now_v7()).is_ok());
    }

    #[test]
    fn composed_messages_have_no_bcc_and_only_allowed_headers() {
        let message = Outgoing {
            from: "Shop <shop@example.com>".parse().unwrap(),
            to: vec!["a@example.org".parse().unwrap()],
            cc: Vec::new(),
            bcc: vec!["hidden@example.org".parse().unwrap()],
            reply_to: None,
            subject: "Order\r\nBcc: x@example.com".into(),
            text: Some("Thanks".into()),
            html: Some("<p>Thanks</p>".into()),
            headers: vec![("X-Order".into(), "42".into())],
            attachments: Vec::new(),
        };
        let id = Uuid::now_v7();
        let text = String::from_utf8(compose(&message, id).unwrap()).unwrap();
        assert!(!text.contains("hidden@"), "{text}");
        assert!(!text.contains("\nBcc:"));
        assert!(text.contains("X-Order: 42\r\n"));
        assert!(text.contains(&format!("Message-ID: <{}@example.com>", id.simple())));
        for header in ["Received", "X-Opngw-Tenant", "From"] {
            let mut bad = message.clone();
            bad.headers = vec![(header.into(), "x".into())];
            assert!(compose(&bad, id).is_err(), "{header}");
        }
        let mut bad = message.clone();
        bad.headers = vec![("X-A".into(), "a\r\nBcc: b@example.com".into())];
        assert!(compose(&bad, id).is_err());
        let mut empty = message;
        empty.text = None;
        empty.html = None;
        assert!(compose(&empty, id).is_err());
    }
}
