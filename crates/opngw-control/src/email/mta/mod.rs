//! Direct delivery (ADR-0123): opngw's own outbound MTA behind the email worker. It resolves each
//! recipient domain's MX (null MX, implicit MX), speaks SMTP with opportunistic STARTTLS or the
//! verified TLS an MTA-STS policy demands, reuses connections per host, limits connections and
//! messages per destination and parallel deliveries per tenant, binds to the configured source
//! addresses and answers per recipient.

pub mod dns;
pub mod sts;

use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use lettre::Address;
use lettre::transport::smtp::client::{
    AsyncSmtpConnection, Certificate, TlsParameters, TlsVersion,
};
use lettre::transport::smtp::commands::{Data, Mail, Quit, Rcpt, Rset};
use lettre::transport::smtp::extension::{ClientId, Extension, MailBodyParameter, MailParameter};
use serde::{Deserialize, Serialize};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use utoipa::ToSchema;
use uuid::Uuid;

use crate::mail::{RawTransport, RecipientResult, SendError};
use dns::{Mx, Resolve};

/// How the email worker hands messages over.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    /// opngw's own MTA (ADR-0123).
    Direct,
    /// The upstream relay `[email.relay]` (ADR-0108).
    Relay,
}

/// TLS towards MX hosts without an MTA-STS policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TlsMode {
    /// STARTTLS when offered, any certificate; plain text otherwise (RFC 7435).
    #[default]
    Opportunistic,
    /// STARTTLS or no delivery (any certificate).
    Required,
}

const fn default_port() -> u16 {
    25
}
const fn yes() -> bool {
    true
}
const fn default_connections() -> usize {
    4
}
const fn default_domain_rate() -> u32 {
    120
}
const fn default_per_connection() -> u32 {
    100
}
const fn default_tenant_parallel() -> usize {
    4
}
const fn default_max_age() -> u32 {
    120
}

/// `[email.delivery]`: how mail leaves the installation (ADR-0123).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeliveryConfig {
    /// `direct` (default) or `relay`; without `[email.delivery]`, an `[email.relay]` keeps
    /// `relay`.
    #[serde(default)]
    pub mode: Option<Mode>,
    /// Local addresses outgoing connections bind to (egress IPs); a tenant always gets the same
    /// one of a family. Their PTR names must be `[email] helo` in production.
    #[serde(default)]
    pub source_addresses: Vec<IpAddr>,
    /// Port of the MX hosts (25; another port only in a lab).
    #[serde(default = "default_port")]
    pub port: u16,
    /// `opportunistic` (default) or `required`.
    #[serde(default)]
    pub tls: TlsMode,
    /// Honour MTA-STS policies (RFC 8461; default true).
    #[serde(default = "yes")]
    pub mta_sts: bool,
    /// Extra trusted CA certificates (PEM) for MTA-STS: verified TLS and the policy fetch (labs).
    #[serde(default)]
    pub ca: Option<PathBuf>,
    /// Name servers (`ip` or `ip:port`) instead of the system's resolver.
    #[serde(default)]
    pub nameservers: Vec<String>,
    /// Connections at once per recipient domain (default 4).
    #[serde(default = "default_connections")]
    pub connections_per_domain: usize,
    /// Messages per minute per recipient domain (default 120).
    #[serde(default = "default_domain_rate")]
    pub messages_per_minute_per_domain: u32,
    /// Messages over one connection before it is closed (default 100).
    #[serde(default = "default_per_connection")]
    pub messages_per_connection: u32,
    /// Messages of one tenant delivered at once (default 4).
    #[serde(default = "default_tenant_parallel")]
    pub tenant_parallel: usize,
    /// Hours a message is retried before it bounces (default 120, 5 days).
    #[serde(default = "default_max_age")]
    pub max_age_hours: u32,
}

impl Default for DeliveryConfig {
    fn default() -> Self {
        Self {
            mode: None,
            source_addresses: Vec::new(),
            port: default_port(),
            tls: TlsMode::default(),
            mta_sts: true,
            ca: None,
            nameservers: Vec::new(),
            connections_per_domain: default_connections(),
            messages_per_minute_per_domain: default_domain_rate(),
            messages_per_connection: default_per_connection(),
            tenant_parallel: default_tenant_parallel(),
            max_age_hours: default_max_age(),
        }
    }
}

impl DeliveryConfig {
    /// Checks the settings.
    ///
    /// # Errors
    ///
    /// Returns what is wrong.
    pub fn check(&self) -> Result<(), &'static str> {
        if self.port == 0 {
            return Err("email.delivery.port is a port");
        }
        if !(1..=64).contains(&self.connections_per_domain)
            || !(1..=64).contains(&self.tenant_parallel)
            || self.messages_per_minute_per_domain == 0
            || self.messages_per_connection == 0
        {
            return Err(
                "email.delivery: connections_per_domain and tenant_parallel are 1 to 64, the \
                 message limits positive",
            );
        }
        if !(1..=720).contains(&self.max_age_hours) {
            return Err("email.delivery.max_age_hours is between 1 and 720");
        }
        if dns::nameservers(&self.nameservers).is_err() {
            return Err("email.delivery.nameservers are IP addresses, optionally with :port");
        }
        if self
            .source_addresses
            .iter()
            .any(|a| a.is_unspecified() || a.is_multicast())
        {
            return Err("email.delivery.source_addresses are unicast addresses");
        }
        Ok(())
    }

    /// SPF mechanisms of the source addresses (`ip4:… ip6:…`), empty without any.
    #[must_use]
    pub fn spf(&self) -> String {
        self.source_addresses
            .iter()
            .map(|a| match a {
                IpAddr::V4(v4) => format!("ip4:{v4}"),
                IpAddr::V6(v6) => format!("ip6:{v6}"),
            })
            .collect::<Vec<_>>()
            .join(" ")
    }
}

/// Longest wait for a destination's connection slot or rate before a recipient is deferred.
const LOCAL_WAIT: Duration = Duration::from_secs(30);
/// Time to open a connection and greet.
const CONNECT: Duration = Duration::from_secs(30);
/// Time a whole transaction may take.
const TRANSACTION: Duration = Duration::from_mins(5);
/// How long an idle connection is kept.
const IDLE: Duration = Duration::from_secs(30);
/// MX hosts and addresses per host tried in one attempt.
const MAX_HOSTS: usize = 5;
const MAX_ADDRESSES: usize = 2;

/// Counters since the start (ADR-0123 §8).
#[derive(Debug, Default)]
struct Counters {
    attempts: AtomicU64,
    delivered: AtomicU64,
    deferred: AtomicU64,
    bounced: AtomicU64,
    connections: AtomicU64,
    reused: AtomicU64,
    tls: AtomicU64,
    plain: AtomicU64,
    sts_enforced: AtomicU64,
    sts_failures: AtomicU64,
}

fn bump(counter: &AtomicU64) {
    counter.fetch_add(1, Ordering::Relaxed);
}

/// An open SMTP connection to one MX address.
struct Session {
    host: String,
    ip: IpAddr,
    source: Option<IpAddr>,
    connection: AsyncSmtpConnection,
    used: u32,
    tls: bool,
    verified: bool,
    since: Instant,
}

/// A recipient domain: its connection slots, rate and idle connections.
struct Destination {
    slots: Arc<Semaphore>,
    tokens: Mutex<(f64, Instant)>,
    idle: Mutex<Vec<Session>>,
    last_error: Mutex<Option<String>>,
    used: Mutex<Instant>,
}

impl Destination {
    fn new(config: &DeliveryConfig) -> Self {
        Self {
            slots: Arc::new(Semaphore::new(config.connections_per_domain)),
            tokens: Mutex::new((
                f64::from(config.messages_per_minute_per_domain),
                Instant::now(),
            )),
            idle: Mutex::new(Vec::new()),
            last_error: Mutex::new(None),
            used: Mutex::new(Instant::now()),
        }
    }

    /// Takes one message from the rate; `Err` with the wait until the next one.
    fn take(&self, per_minute: u32) -> Result<(), Duration> {
        let rate = f64::from(per_minute);
        let now = Instant::now();
        let mut tokens = lock(&self.tokens);
        let refill = now.duration_since(tokens.1).as_secs_f64() * rate / 60.0;
        tokens.0 = (tokens.0 + refill).min(rate);
        tokens.1 = now;
        if tokens.0 >= 1.0 {
            tokens.0 -= 1.0;
            Ok(())
        } else {
            Err(Duration::from_secs_f64((1.0 - tokens.0) * 60.0 / rate))
        }
    }

    fn take_idle(
        &self,
        host: &str,
        ip: IpAddr,
        source: Option<IpAddr>,
        verified: bool,
    ) -> Option<Session> {
        let mut idle = lock(&self.idle);
        let at = idle.iter().position(|s| {
            s.host == host
                && s.ip == ip
                && s.source == source
                && (s.verified || !verified)
                && s.since.elapsed() < IDLE
        })?;
        Some(idle.swap_remove(at))
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn temporary(message: String) -> SendError {
    SendError {
        message,
        permanent: false,
    }
}

fn permanent(message: String) -> SendError {
    SendError {
        message,
        permanent: true,
    }
}

/// The server's answer in an error: `550 5.1.1 user unknown`.
fn reply_error(error: &lettre::transport::smtp::Error) -> Option<SendError> {
    let code = error.status()?;
    let text = std::error::Error::source(error).map_or_else(String::new, ToString::to_string);
    Some(SendError {
        message: format!("{code} {text}").trim_end().to_owned(),
        permanent: error.is_permanent(),
    })
}

fn all(recipients: &[String], error: &SendError) -> Vec<RecipientResult> {
    recipients
        .iter()
        .map(|r| RecipientResult {
            recipient: r.clone(),
            result: Err(error.clone()),
        })
        .collect()
}

/// A destination's state for the platform view.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct DestinationView {
    /// Recipient domain.
    pub domain: String,
    /// Connections in use.
    pub busy: usize,
    /// Open idle connections.
    pub idle: usize,
    /// The last failure towards it.
    pub last_error: Option<String>,
}

/// The MTA's counters since the start (ADR-0123 §8).
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct MtaStats {
    /// Messages handed to the MTA (one per attempt).
    pub attempts: u64,
    /// Recipients accepted by their servers.
    pub delivered: u64,
    /// Recipients that failed temporarily.
    pub deferred: u64,
    /// Recipients rejected permanently.
    pub bounced: u64,
    /// Connections opened and reused.
    pub connections: u64,
    pub reused: u64,
    /// Sessions with and without TLS.
    pub tls_sessions: u64,
    pub plaintext_sessions: u64,
    /// Deliveries under an enforced MTA-STS policy, and domains it held back.
    pub mta_sts_enforced: u64,
    pub mta_sts_failures: u64,
    /// MTA-STS policies in the cache.
    pub mta_sts_policies: usize,
    /// Source addresses and the EHLO name.
    #[schema(value_type = Vec<String>)]
    pub source_addresses: Vec<IpAddr>,
    pub helo: String,
    /// Recipient domains with open connections or a recent failure.
    pub destinations: Vec<DestinationView>,
}

struct Inner {
    config: DeliveryConfig,
    hello: ClientId,
    helo: String,
    dns: Arc<dyn Resolve>,
    sts: sts::Cache,
    extra_ca: Option<Vec<u8>>,
    destinations: Mutex<HashMap<String, Arc<Destination>>>,
    tenants: Mutex<HashMap<Uuid, Arc<Semaphore>>>,
    counters: Counters,
}

/// opngw's outbound MTA.
#[derive(Clone)]
pub struct Mta(Arc<Inner>);

impl std::fmt::Debug for Mta {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Mta")
            .field("helo", &self.0.helo)
            .finish_non_exhaustive()
    }
}

impl Mta {
    /// The MTA of `config`, greeting with `helo`, looking up through `dns` and fetching MTA-STS
    /// policies through `fetch`.
    ///
    /// # Errors
    ///
    /// Returns what is wrong with the CA file.
    pub fn new(
        config: DeliveryConfig,
        helo: &str,
        dns: Arc<dyn Resolve>,
        fetch: Arc<dyn sts::Fetch>,
    ) -> Result<Self, String> {
        let extra_ca = config
            .ca
            .as_ref()
            .map(|path| std::fs::read(path).map_err(|e| format!("{}: {e}", path.display())))
            .transpose()?;
        if let Some(pem) = &extra_ca {
            Certificate::from_pem(pem).map_err(|e| format!("email.delivery.ca: {e}"))?;
        }
        Ok(Self(Arc::new(Inner {
            config,
            hello: ClientId::Domain(helo.to_owned()),
            helo: helo.to_owned(),
            dns,
            sts: sts::Cache::new(fetch),
            extra_ca,
            destinations: Mutex::new(HashMap::new()),
            tenants: Mutex::new(HashMap::new()),
            counters: Counters::default(),
        })))
    }

    /// The MTA with the system's (or the configured) resolver and HTTPS policy fetches.
    ///
    /// # Errors
    ///
    /// Returns what is wrong with the settings.
    pub fn from_config(config: DeliveryConfig, helo: &str) -> Result<Self, String> {
        let servers = dns::nameservers(&config.nameservers)?;
        let ca = config
            .ca
            .as_ref()
            .map(|path| std::fs::read(path).map_err(|e| format!("{}: {e}", path.display())))
            .transpose()?;
        let fetch = sts::Https::new(ca.as_deref())?;
        Self::new(
            config,
            helo,
            Arc::new(dns::Hickory::new(&servers)?),
            Arc::new(fetch),
        )
    }

    /// The counters and destinations.
    #[must_use]
    pub fn stats(&self) -> MtaStats {
        let c = &self.0.counters;
        let get = |a: &AtomicU64| a.load(Ordering::Relaxed);
        let mut destinations: Vec<DestinationView> = lock(&self.0.destinations)
            .iter()
            .map(|(domain, d)| DestinationView {
                domain: domain.clone(),
                busy: self.0.config.connections_per_domain - d.slots.available_permits(),
                idle: lock(&d.idle).len(),
                last_error: lock(&d.last_error).clone(),
            })
            .collect();
        destinations.sort_by(|a, b| a.domain.cmp(&b.domain));
        MtaStats {
            attempts: get(&c.attempts),
            delivered: get(&c.delivered),
            deferred: get(&c.deferred),
            bounced: get(&c.bounced),
            connections: get(&c.connections),
            reused: get(&c.reused),
            tls_sessions: get(&c.tls),
            plaintext_sessions: get(&c.plain),
            mta_sts_enforced: get(&c.sts_enforced),
            mta_sts_failures: get(&c.sts_failures),
            mta_sts_policies: self.0.sts.len(),
            source_addresses: self.0.config.source_addresses.clone(),
            helo: self.0.helo.clone(),
            destinations,
        }
    }

    /// Closes idle connections past their time and forgets quiet destinations.
    pub async fn close_idle(&self) {
        let mut closing = Vec::new();
        {
            let mut destinations = lock(&self.0.destinations);
            for d in destinations.values() {
                let mut idle = lock(&d.idle);
                let (old, keep): (Vec<Session>, Vec<Session>) =
                    idle.drain(..).partition(|s| s.since.elapsed() >= IDLE);
                *idle = keep;
                closing.extend(old);
            }
            let full = self.0.config.connections_per_domain;
            destinations.retain(|_, d| {
                lock(&d.used).elapsed() < Duration::from_hours(1)
                    || d.slots.available_permits() < full
                    || !lock(&d.idle).is_empty()
            });
        }
        for mut session in closing {
            let _ = tokio::time::timeout(Duration::from_secs(5), session.connection.command(Quit))
                .await;
        }
    }

    fn destination(&self, domain: &str) -> Arc<Destination> {
        let destination = Arc::clone(
            lock(&self.0.destinations)
                .entry(domain.to_owned())
                .or_insert_with(|| Arc::new(Destination::new(&self.0.config))),
        );
        *lock(&destination.used) = Instant::now();
        destination
    }

    async fn tenant_slot(&self, tenant: Uuid) -> Option<OwnedSemaphorePermit> {
        let slots = Arc::clone(
            lock(&self.0.tenants)
                .entry(tenant)
                .or_insert_with(|| Arc::new(Semaphore::new(self.0.config.tenant_parallel))),
        );
        slots.acquire_owned().await.ok()
    }

    /// The source address for a connection of `tenant` to `ip`: `Err` when no source address
    /// of that family is configured (the address cannot be reached).
    fn source(&self, tenant: Option<Uuid>, ip: IpAddr) -> Result<Option<IpAddr>, ()> {
        let sources = &self.0.config.source_addresses;
        if sources.is_empty() {
            return Ok(None);
        }
        let family: Vec<IpAddr> = sources
            .iter()
            .copied()
            .filter(|s| s.is_ipv4() == ip.is_ipv4())
            .collect();
        if family.is_empty() {
            return Err(());
        }
        let index = tenant.map_or(0, |t| {
            usize::try_from(t.as_u128() % family.len() as u128).unwrap_or(0)
        });
        Ok(Some(family[index]))
    }

    fn tls_parameters(&self, host: &str, verified: bool) -> Result<TlsParameters, String> {
        let mut tls =
            TlsParameters::builder(host.to_owned()).set_min_tls_version(TlsVersion::Tlsv12);
        if let Some(pem) = &self.0.extra_ca {
            tls = tls.add_root_certificate(Certificate::from_pem(pem).map_err(|e| e.to_string())?);
        }
        if !verified {
            tls = tls
                .dangerous_accept_invalid_certs(true)
                .dangerous_accept_invalid_hostnames(true);
        }
        tls.build_rustls().map_err(|e| e.to_string())
    }

    async fn connect(
        &self,
        ip: IpAddr,
        source: Option<IpAddr>,
    ) -> Result<AsyncSmtpConnection, String> {
        let port = self.0.config.port;
        match tokio::time::timeout(
            CONNECT,
            AsyncSmtpConnection::connect_tokio1(
                (ip, port),
                Some(CONNECT),
                &self.0.hello,
                None,
                source,
            ),
        )
        .await
        {
            Ok(Ok(connection)) => {
                bump(&self.0.counters.connections);
                Ok(connection)
            }
            Ok(Err(e)) => Err(e.to_string()),
            Err(_) => Err(format!("no greeting within {} s", CONNECT.as_secs())),
        }
    }

    /// An open session with `host` at `ip`: an idle one after `RSET`, or a new one with the TLS
    /// that `verified` (an enforced MTA-STS policy) or the TLS mode asks for.
    async fn session(
        &self,
        destination: &Destination,
        tenant: Option<Uuid>,
        host: &str,
        ip: IpAddr,
        verified: bool,
    ) -> Result<Session, String> {
        let source = self
            .source(tenant, ip)
            .map_err(|()| format!("no source address for {ip}"))?;
        while let Some(mut session) = destination.take_idle(host, ip, source, verified) {
            if matches!(
                tokio::time::timeout(Duration::from_secs(10), session.connection.command(Rset))
                    .await,
                Ok(Ok(_))
            ) {
                bump(&self.0.counters.reused);
                return Ok(session);
            }
            session.connection.abort().await;
        }
        let mut connection = self.connect(ip, source).await?;
        let required = verified || self.0.config.tls == TlsMode::Required;
        let mut tls = false;
        if connection.can_starttls() {
            let parameters = self.tls_parameters(host, verified)?;
            match connection.starttls(parameters, &self.0.hello).await {
                Ok(()) => tls = true,
                Err(e) if required => {
                    connection.abort().await;
                    return Err(format!("TLS with {host} failed: {e}"));
                }
                Err(e) => {
                    // RFC 7435: once more without TLS.
                    tracing::info!(%host, %ip, error = %e, "STARTTLS failed, delivering in plain text");
                    connection.abort().await;
                    connection = self.connect(ip, source).await?;
                }
            }
        } else if required {
            let _ = connection.command(Quit).await;
            return Err(format!("{host} does not offer STARTTLS"));
        }
        bump(if tls {
            &self.0.counters.tls
        } else {
            &self.0.counters.plain
        });
        Ok(Session {
            host: host.to_owned(),
            ip,
            source,
            connection,
            used: 0,
            tls,
            verified: tls && verified,
            since: Instant::now(),
        })
    }

    /// One transaction: per recipient results, or `Err` when the connection broke before the
    /// server answered for everybody.
    async fn transaction(
        session: &mut Session,
        from: &str,
        recipients: &[String],
        message: &[u8],
    ) -> Result<Vec<RecipientResult>, String> {
        let connection = &mut session.connection;
        let info = connection.server_info().clone();
        let mut parameters = Vec::new();
        let ascii = from.is_ascii() && recipients.iter().all(|r| r.is_ascii());
        if !ascii {
            if !info.supports_feature(Extension::SmtpUtfEight) {
                return Ok(all(
                    recipients,
                    &permanent(
                        "553 5.6.7 the server does not take international addresses (SMTPUTF8)"
                            .into(),
                    ),
                ));
            }
            parameters.push(MailParameter::SmtpUtfEight);
        }
        if !message.is_ascii() && info.supports_feature(Extension::EightBitMime) {
            parameters.push(MailParameter::Body(MailBodyParameter::EightBitMime));
        }
        // An empty sender is the null sender (bounces of email routing).
        let sender = if from.is_empty() {
            None
        } else {
            match from.parse::<Address>() {
                Ok(address) => Some(address),
                Err(e) => {
                    return Ok(all(
                        recipients,
                        &permanent(format!("553 5.1.7 sender: {e}")),
                    ));
                }
            }
        };
        match connection.command(Mail::new(sender, parameters)).await {
            Ok(_) => {}
            Err(e) => match reply_error(&e) {
                Some(error) => {
                    let _ = connection.command(Rset).await;
                    return Ok(all(recipients, &error));
                }
                None => return Err(e.to_string()),
            },
        }
        let mut results = Vec::new();
        let mut accepted = Vec::new();
        for recipient in recipients {
            let Ok(address) = recipient.parse::<Address>() else {
                results.push(RecipientResult {
                    recipient: recipient.clone(),
                    result: Err(permanent("553 5.1.3 not an address".into())),
                });
                continue;
            };
            match connection.command(Rcpt::new(address, Vec::new())).await {
                Ok(_) => accepted.push(recipient.clone()),
                Err(e) => match reply_error(&e) {
                    Some(error) => results.push(RecipientResult {
                        recipient: recipient.clone(),
                        result: Err(error),
                    }),
                    None => return Err(e.to_string()),
                },
            }
        }
        if accepted.is_empty() {
            let _ = connection.command(Rset).await;
            return Ok(results);
        }
        let answer = match connection.command(Data).await {
            Ok(_) => connection.message(message).await,
            Err(e) => Err(e),
        };
        match answer {
            Ok(reply) => {
                let text = format!(
                    "{} {} ({})",
                    reply.code(),
                    reply.message().collect::<Vec<_>>().join(" "),
                    session.host
                );
                results.extend(accepted.into_iter().map(|recipient| RecipientResult {
                    recipient,
                    result: Ok(text.clone()),
                }));
            }
            Err(e) => match reply_error(&e) {
                Some(error) => results.extend(all(&accepted, &error)),
                None => return Err(e.to_string()),
            },
        }
        session.used += 1;
        Ok(results)
    }

    /// Delivers to the recipients of one domain.
    #[allow(clippy::too_many_lines)] // limits, route, policy and hosts in the order of ADR-0123
    async fn deliver_domain(
        &self,
        tenant: Option<Uuid>,
        from: &str,
        domain: &str,
        recipients: &[String],
        message: &[u8],
    ) -> Vec<RecipientResult> {
        let destination = self.destination(domain);
        let failed = |error: SendError| {
            *lock(&destination.last_error) = Some(error.message.clone());
            all(recipients, &error)
        };
        let Ok(Ok(_slot)) =
            tokio::time::timeout(LOCAL_WAIT, Arc::clone(&destination.slots).acquire_owned()).await
        else {
            return all(
                recipients,
                &temporary(format!("451 4.4.5 local connection limit for {domain}")),
            );
        };
        let per_minute = self.0.config.messages_per_minute_per_domain;
        if let Err(wait) = destination.take(per_minute) {
            if wait > LOCAL_WAIT {
                return all(
                    recipients,
                    &temporary(format!("451 4.4.5 local rate limit for {domain}")),
                );
            }
            tokio::time::sleep(wait).await;
            let _ = destination.take(per_minute);
        }
        let hosts = match self.0.dns.mx(domain).await {
            Ok(Mx::Hosts(hosts)) => hosts.into_iter().map(|(_, host)| host).collect(),
            Ok(Mx::Implicit) => vec![domain.to_owned()],
            Ok(Mx::Null) => {
                return failed(permanent(format!(
                    "556 5.1.10 {domain} accepts no mail (null MX)"
                )));
            }
            Ok(Mx::NoDomain) => {
                return failed(permanent(format!("550 5.1.2 {domain} does not exist")));
            }
            Err(e) => {
                return failed(temporary(format!(
                    "451 4.4.3 the MX lookup of {domain} failed: {e}"
                )));
            }
        };
        let policy = if self.0.config.mta_sts {
            self.0.sts.policy(&*self.0.dns, domain).await
        } else {
            None
        };
        let enforce = policy
            .as_ref()
            .is_some_and(|p| p.mode == sts::Mode::Enforce);
        let mut hosts: Vec<String> = match &policy {
            Some(policy) if enforce => hosts.into_iter().filter(|h| policy.allows(h)).collect(),
            Some(policy) if policy.mode == sts::Mode::Testing => {
                for host in hosts.iter().filter(|h| !policy.allows(h)) {
                    tracing::warn!(%domain, %host, "MX host outside the MTA-STS policy (testing)");
                }
                hosts
            }
            _ => hosts,
        };
        if enforce {
            bump(&self.0.counters.sts_enforced);
            if hosts.is_empty() {
                bump(&self.0.counters.sts_failures);
                return failed(temporary(format!(
                    "451 4.7.5 no MX host of {domain} matches its MTA-STS policy"
                )));
            }
        }
        hosts.truncate(MAX_HOSTS);
        let mut last_error = String::from("no address");
        for host in &hosts {
            let addresses = match self.0.dns.addresses(host).await {
                Ok(addresses) => addresses,
                Err(e) => {
                    last_error = format!("{host}: {e}");
                    continue;
                }
            };
            let addresses: Vec<IpAddr> = addresses
                .into_iter()
                .filter(|ip| self.source(tenant, *ip).is_ok())
                .take(MAX_ADDRESSES)
                .collect();
            if addresses.is_empty() {
                last_error = format!("{host} has no reachable address");
            }
            for ip in addresses {
                let mut session = match self.session(&destination, tenant, host, ip, enforce).await
                {
                    Ok(session) => session,
                    Err(e) => {
                        tracing::info!(%domain, %host, %ip, error = %e, "MX not usable");
                        last_error = format!("{host} [{ip}]: {e}");
                        continue;
                    }
                };
                let transaction = tokio::time::timeout(
                    TRANSACTION,
                    Self::transaction(&mut session, from, recipients, message),
                )
                .await
                .unwrap_or_else(|_| Err("the transaction timed out".into()));
                match transaction {
                    Ok(results) => {
                        tracing::info!(
                            %domain, host = %session.host, %ip, tls = session.tls,
                            verified = session.verified,
                            accepted = results.iter().filter(|r| r.result.is_ok()).count(),
                            rejected = results.iter().filter(|r| r.result.is_err()).count(),
                            "email delivered to MX"
                        );
                        let errors: Vec<&SendError> = results
                            .iter()
                            .filter_map(|r| r.result.as_ref().err())
                            .collect();
                        *lock(&destination.last_error) = errors.first().map(|e| e.message.clone());
                        if session.used < self.0.config.messages_per_connection {
                            session.since = Instant::now();
                            lock(&destination.idle).push(session);
                        } else {
                            let _ = session.connection.command(Quit).await;
                        }
                        return results;
                    }
                    Err(e) => {
                        session.connection.abort().await;
                        last_error = format!("{host} [{ip}]: {e}");
                    }
                }
            }
        }
        if enforce {
            bump(&self.0.counters.sts_failures);
        }
        failed(temporary(format!(
            "451 4.4.1 no MX host of {domain} took the message: {last_error}"
        )))
    }

    /// Delivers `message` to every recipient: grouped by domain, domains in parallel.
    pub async fn deliver_all(
        &self,
        tenant: Option<Uuid>,
        from: &str,
        to: &[String],
        message: &[u8],
    ) -> Vec<RecipientResult> {
        bump(&self.0.counters.attempts);
        let _tenant = match tenant {
            Some(t) => self.tenant_slot(t).await,
            None => None,
        };
        let mut results = Vec::new();
        let mut domains: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for recipient in to {
            match recipient.rsplit_once('@') {
                Some((local, domain)) if !local.is_empty() && !domain.is_empty() => domains
                    .entry(domain.trim_end_matches('.').to_ascii_lowercase())
                    .or_default()
                    .push(recipient.clone()),
                _ => results.push(RecipientResult {
                    recipient: recipient.clone(),
                    result: Err(permanent("553 5.1.3 not an address".into())),
                }),
            }
        }
        let message: Arc<[u8]> = Arc::from(message);
        let mut set = tokio::task::JoinSet::new();
        for (domain, list) in domains {
            let mta = self.clone();
            let from = from.to_owned();
            let message = Arc::clone(&message);
            set.spawn(async move {
                mta.deliver_domain(tenant, &from, &domain, &list, &message)
                    .await
            });
        }
        while let Some(done) = set.join_next().await {
            match done {
                Ok(list) => results.extend(list),
                Err(e) => tracing::error!(error = %e, "a delivery task failed"),
            }
        }
        // Recipients whose task failed are temporary failures.
        for recipient in to {
            if !results.iter().any(|r| &r.recipient == recipient) {
                results.push(RecipientResult {
                    recipient: recipient.clone(),
                    result: Err(temporary("451 4.3.0 local error".into())),
                });
            }
        }
        let c = &self.0.counters;
        for r in &results {
            match &r.result {
                Ok(_) => bump(&c.delivered),
                Err(e) if e.permanent => bump(&c.bounced),
                Err(_) => bump(&c.deferred),
            }
        }
        // In the order of `to`.
        results.sort_by_key(|r| to.iter().position(|t| *t == r.recipient));
        results
    }
}

#[async_trait]
impl RawTransport for Mta {
    async fn send_raw(&self, from: &str, to: &[String], message: &[u8]) -> Result<(), SendError> {
        let results = self.deliver_all(None, from, to, message).await;
        // Temporary failures first: the caller may try again.
        let mut errors: Vec<SendError> =
            results.into_iter().filter_map(|r| r.result.err()).collect();
        errors.sort_by_key(|e| e.permanent);
        errors.into_iter().next().map_or(Ok(()), Err)
    }

    async fn deliver(
        &self,
        tenant: Option<Uuid>,
        from: &str,
        to: &[String],
        message: &[u8],
    ) -> Vec<RecipientResult> {
        self.deliver_all(tenant, from, to, message).await
    }

    async fn tidy(&self) {
        self.close_idle().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_and_sources() {
        let config: DeliveryConfig = toml::from_str(
            r#"
            source_addresses = ["192.0.2.10", "192.0.2.11", "2001:db8::10"]
            nameservers = ["10.0.0.2"]
            "#,
        )
        .unwrap();
        config.check().unwrap();
        assert_eq!(
            config.spf(),
            "ip4:192.0.2.10 ip4:192.0.2.11 ip6:2001:db8::10"
        );
        let mta = Mta::new(
            config,
            "mta.example.com",
            Arc::new(dns::StaticResolve::default()),
            Arc::new(sts::StaticFetch::default()),
        )
        .unwrap();
        let tenant = Uuid::now_v7();
        let v4 = mta
            .source(Some(tenant), "198.51.100.1".parse().unwrap())
            .unwrap();
        assert_eq!(
            v4,
            mta.source(Some(tenant), "198.51.100.2".parse().unwrap())
                .unwrap(),
            "a tenant keeps its address"
        );
        assert_eq!(
            mta.source(None, "2001:db8:1::1".parse().unwrap()),
            Ok(Some("2001:db8::10".parse().unwrap()))
        );
        let only_v4 = Mta::new(
            toml::from_str(r#"source_addresses = ["192.0.2.10"]"#).unwrap(),
            "mta.example.com",
            Arc::new(dns::StaticResolve::default()),
            Arc::new(sts::StaticFetch::default()),
        )
        .unwrap();
        assert_eq!(
            only_v4.source(None, "2001:db8:1::1".parse().unwrap()),
            Err(())
        );
        let bad: DeliveryConfig = toml::from_str("max_age_hours = 0").unwrap();
        assert!(bad.check().is_err());
    }
}
