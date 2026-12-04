//! SPF, DKIM and DMARC of received messages (ADR-0111), with Stalwart's `mail-auth`: SPF of the
//! envelope sender (or the `HELO` name for the null sender), every DKIM signature and DMARC of the
//! `From` domain. DNS answers are cached in memory until their TTL ends. The edge only reports the
//! results; the control plane decides (a DMARC failure under `p=reject` is rejected there).

use std::borrow::Borrow;
use std::collections::HashMap;
use std::hash::Hash;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use mail_auth::dkim::DomainKey;
use mail_auth::dmarc::verify::DmarcParameters;
use mail_auth::dmarc::{DmarcRecord, Policy};
use mail_auth::dns::TxtRecordParser;
use mail_auth::spf::SpfRecord;
use mail_auth::spf::verify::SpfParameters;
use mail_auth::{
    AuthenticatedMessage, AuthenticationResults, DkimResult, DmarcResult, DnsCache,
    MessageAuthenticator, Mx, Negative, RecordSet, ResolverCache, SpfResult, TxtRecord,
};
use opngw_proto::mail::AuthResults;

/// Entries per DNS cache before it is emptied.
const CACHE_ENTRIES: usize = 10_000;
/// How long a fixed entry lives (tests).
const FIXED: Duration = Duration::from_hours(24 * 365);

/// A bounded in-memory cache that honours each answer's expiry. `missing` answers every name it
/// does not hold (offline checks: the name does not exist).
pub struct Store<K, V> {
    entries: Mutex<HashMap<K, (V, Instant)>>,
    missing: Option<V>,
}

impl<K, V> Default for Store<K, V> {
    fn default() -> Self {
        Self {
            entries: Mutex::new(HashMap::new()),
            missing: None,
        }
    }
}

impl<K, V> Store<K, V> {
    fn answering(missing: V) -> Self {
        Self {
            entries: Mutex::new(HashMap::new()),
            missing: Some(missing),
        }
    }
}

impl<K: Hash + Eq, V: Clone> ResolverCache<K, V> for Store<K, V> {
    fn get<Q>(&self, name: &Q) -> Option<V>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        let map = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        map.get(name)
            .filter(|(_, until)| *until > Instant::now())
            .map(|(value, _)| value.clone())
            .or_else(|| self.missing.clone())
    }

    fn remove<Q>(&self, name: &Q) -> Option<V>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        self.entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(name)
            .map(|(value, _)| value)
    }

    fn insert(&self, key: K, value: V, valid_until: Instant) {
        let mut map = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        if map.len() >= CACHE_ENTRIES {
            map.clear();
        }
        map.insert(key, (value, valid_until));
    }
}

type Answer<T> = Result<RecordSet<T>, Negative>;

/// The DNS caches of the checks.
#[derive(Debug, Default)]
pub struct Caches {
    txt: Store<Box<str>, TxtRecord>,
    mx: Store<Box<str>, Answer<Mx>>,
    ipv4: Store<Box<str>, Answer<Ipv4Addr>>,
    ipv6: Store<Box<str>, Answer<Ipv6Addr>>,
    ptr: Store<IpAddr, Answer<Box<str>>>,
}

impl<K, V> std::fmt::Debug for Store<K, V> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Store")
    }
}

impl Caches {
    /// Caches that answer every name they do not hold with `NXDOMAIN`.
    fn offline() -> Self {
        use mail_auth::hickory_resolver::proto::op::ResponseCode;
        let negative = Negative {
            code: ResponseCode::NXDomain,
        };
        Self {
            txt: Store::answering(TxtRecord::Error(mail_auth::Error::Dns(
                mail_auth::DnsError::RecordNotFound(ResponseCode::NXDomain),
            ))),
            mx: Store::answering(Err(negative)),
            ipv4: Store::answering(Err(negative)),
            ipv6: Store::answering(Err(negative)),
            ptr: Store::answering(Err(negative)),
        }
    }
}

impl DnsCache for Caches {
    type Txt = Store<Box<str>, TxtRecord>;
    type Mx = Store<Box<str>, Answer<Mx>>;
    type Ipv4 = Store<Box<str>, Answer<Ipv4Addr>>;
    type Ipv6 = Store<Box<str>, Answer<Ipv6Addr>>;
    type Ptr = Store<IpAddr, Answer<Box<str>>>;

    fn txt(&self) -> Option<&Self::Txt> {
        Some(&self.txt)
    }
    fn mx(&self) -> Option<&Self::Mx> {
        Some(&self.mx)
    }
    fn ipv4(&self) -> Option<&Self::Ipv4> {
        Some(&self.ipv4)
    }
    fn ipv6(&self) -> Option<&Self::Ipv6> {
        Some(&self.ipv6)
    }
    fn ptr(&self) -> Option<&Self::Ptr> {
        Some(&self.ptr)
    }
}

/// What the checks found, and the `Authentication-Results` header for them.
#[derive(Debug, Clone)]
pub struct Checked {
    pub results: AuthResults,
    /// `Authentication-Results: …\r\n`.
    pub header: String,
}

/// SPF, DKIM and DMARC checks with a resolver and its caches.
pub struct Checker {
    authenticator: MessageAuthenticator,
    caches: Caches,
    hostname: String,
}

impl std::fmt::Debug for Checker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Checker")
            .field("hostname", &self.hostname)
            .finish_non_exhaustive()
    }
}

impl Checker {
    /// Checks with the operating system's resolver; `hostname` is the authserv-id.
    ///
    /// # Errors
    ///
    /// Returns why the resolver configuration cannot be read.
    pub fn system(hostname: &str) -> Result<Self, String> {
        Ok(Self {
            authenticator: MessageAuthenticator::new_system_conf().map_err(|e| e.to_string())?,
            caches: Caches::default(),
            hostname: hostname.to_owned(),
        })
    }

    /// Checks without a name server: only the answers added with [`Checker::add_txt`] exist,
    /// every other name does not (`NXDOMAIN`; fixed fixtures in tests).
    ///
    /// # Errors
    ///
    /// Returns why the resolver cannot be built.
    pub fn offline(hostname: &str) -> Result<Self, String> {
        use mail_auth::hickory_resolver::config::{ResolverConfig, ResolverOpts};
        let mut options = ResolverOpts::default();
        options.timeout = Duration::from_millis(10);
        options.attempts = 0;
        Ok(Self {
            authenticator: MessageAuthenticator::new(
                ResolverConfig::from_parts(None, Vec::new(), Vec::new()),
                options,
            )
            .map_err(|e| e.to_string())?,
            caches: Caches::offline(),
            hostname: hostname.to_owned(),
        })
    }

    /// Adds a fixed TXT answer: a DMARC record at `_dmarc.…`, a DKIM key at `….__domainkey.…`,
    /// an SPF record anywhere else.
    ///
    /// # Errors
    ///
    /// Returns why the record does not parse.
    pub fn add_txt(&self, name: &str, record: &str) -> Result<(), String> {
        let key: Box<str> = format!("{}.", name.trim_end_matches('.').to_ascii_lowercase()).into();
        let bytes = record.as_bytes();
        let parsed: TxtRecord = if key.starts_with("_dmarc.") {
            DmarcRecord::parse(bytes).map_err(|e| e.to_string())?.into()
        } else if key.contains("._domainkey.") {
            DomainKey::parse(bytes).map_err(|e| e.to_string())?.into()
        } else {
            SpfRecord::parse(bytes).map_err(|e| e.to_string())?.into()
        };
        self.caches.txt.insert(key, parsed, Instant::now() + FIXED);
        Ok(())
    }

    /// Checks a message received from `ip` after `helo`, with the envelope sender `mail_from`
    /// (empty for the null sender).
    pub async fn check(&self, ip: IpAddr, helo: &str, mail_from: &str, raw: &[u8]) -> Checked {
        let spf_params = SpfParameters::mail_from(ip, helo, &self.hostname, mail_from);
        let spf = self
            .authenticator
            .verify_spf(mail_auth::Parameters::new(spf_params).with_cache(&self.caches))
            .await;
        let spf_params = SpfParameters::mail_from(ip, helo, &self.hostname, mail_from);
        let mail_from_domain = mail_from
            .rsplit_once('@')
            .map_or(helo, |(_, domain)| domain)
            .to_ascii_lowercase();
        let mut results = AuthResults {
            spf: spf_word(spf.result()).to_owned(),
            dkim: "none".to_owned(),
            dmarc: "none".to_owned(),
            ..AuthResults::default()
        };
        let mut header = AuthenticationResults::new(&self.hostname);
        if let Some(message) = AuthenticatedMessage::parse(raw) {
            let dkim = self
                .authenticator
                .verify_dkim(mail_auth::Parameters::new(&message).with_cache(&self.caches))
                .await;
            results.dkim = dkim_word(&dkim).to_owned();
            results.dkim_domains = dkim
                .iter()
                .filter(|o| o.result() == &DkimResult::Pass)
                .filter_map(|o| o.signature().map(|s| s.d.to_ascii_lowercase()))
                .collect();
            let from = message.first_from_address().to_ascii_lowercase();
            results.from_domain = from.rsplit_once('@').map_or_default(|(_, d)| d.to_owned());
            let dmarc = self
                .authenticator
                .verify_dmarc(
                    mail_auth::Parameters::new(DmarcParameters::new(
                        &message,
                        &dkim,
                        &mail_from_domain,
                        &spf,
                    ))
                    .with_cache(&self.caches),
                )
                .await;
            dmarc_word(&dmarc.result()).clone_into(&mut results.dmarc);
            match dmarc.policy() {
                Policy::None => "none",
                Policy::Quarantine => "quarantine",
                Policy::Reject => "reject",
                Policy::Unspecified => "",
            }
            .clone_into(&mut results.dmarc_policy);
            header = header
                .with_dkim_results(&dkim, message.first_from_address())
                .with_spf_result(&spf, &spf_params)
                .with_dmarc_result(&dmarc);
        } else {
            header = header.with_spf_result(&spf, &spf_params);
        }
        let text = header.to_string();
        let header = if text.len() > self.hostname.len() {
            format!("Authentication-Results: {text}\r\n")
        } else {
            format!("Authentication-Results: {text}; none\r\n")
        };
        Checked { results, header }
    }
}

fn spf_word(result: SpfResult) -> &'static str {
    match result {
        SpfResult::Pass => "pass",
        SpfResult::Fail => "fail",
        SpfResult::SoftFail => "softfail",
        SpfResult::Neutral => "neutral",
        SpfResult::TempError => "temperror",
        SpfResult::PermError => "permerror",
        SpfResult::None => "none",
    }
}

/// `pass` when one signature passed, else the result of the first one.
fn dkim_word(outputs: &[mail_auth::DkimOutput<'_>]) -> &'static str {
    if outputs.iter().any(|o| o.result() == &DkimResult::Pass) {
        return "pass";
    }
    match outputs.first().map(mail_auth::DkimOutput::result) {
        None | Some(DkimResult::None) => "none",
        Some(DkimResult::Pass) => "pass",
        Some(DkimResult::Neutral(_)) => "neutral",
        Some(DkimResult::Fail(_)) => "fail",
        Some(DkimResult::PermError(_)) => "permerror",
        Some(DkimResult::TempError(_)) => "temperror",
    }
}

fn dmarc_word(result: &DmarcResult) -> &'static str {
    match result {
        DmarcResult::Pass => "pass",
        DmarcResult::Fail(_) => "fail",
        DmarcResult::TempError(_) => "temperror",
        DmarcResult::PermError(_) => "permerror",
        DmarcResult::None => "none",
    }
}
