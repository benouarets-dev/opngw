//! The lookups of direct delivery (ADR-0123 §2): MX with its null and implicit forms, A/AAAA and
//! the TXT record of MTA-STS, through the system's resolver or configured name servers.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Mutex;

use async_trait::async_trait;

/// What the MX records of a domain say.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Mx {
    /// Hosts by preference (lowest first), lower case without the trailing dot.
    Hosts(Vec<(u16, String)>),
    /// A null MX (RFC 7505): the domain accepts no mail.
    Null,
    /// The domain exists without MX records: the domain itself is the implicit MX.
    Implicit,
    /// The domain does not exist (NXDOMAIN).
    NoDomain,
}

/// DNS for the MTA.
#[async_trait]
pub trait Resolve: Send + Sync + std::fmt::Debug {
    /// The MX records of `domain`.
    ///
    /// # Errors
    ///
    /// Returns why the lookup failed (a temporary failure).
    async fn mx(&self, domain: &str) -> Result<Mx, String>;
    /// The IPv4 and IPv6 addresses of `host` (none is an empty list).
    ///
    /// # Errors
    ///
    /// Returns why the lookup failed.
    async fn addresses(&self, host: &str) -> Result<Vec<IpAddr>, String>;
    /// The TXT strings of `name` (none is an empty list).
    ///
    /// # Errors
    ///
    /// Returns why the lookup failed.
    async fn txt(&self, name: &str) -> Result<Vec<String>, String>;
}

/// Hosts of MX answers: the null MX alone means no mail; a `.` next to real hosts is ignored.
#[must_use]
pub fn mx_of(mut records: Vec<(u16, String)>) -> Mx {
    if records.is_empty() {
        return Mx::Implicit;
    }
    if records.len() == 1 && records[0].1.is_empty() {
        return Mx::Null;
    }
    records.retain(|(_, host)| !host.is_empty());
    if records.is_empty() {
        return Mx::Null;
    }
    // A stable sort keeps the DNS order of equal preferences.
    records.sort_by_key(|(preference, _)| *preference);
    Mx::Hosts(records)
}

/// Name servers of `[email.delivery] nameservers`: `ip` or `ip:port` (port 53 by default).
///
/// # Errors
///
/// Returns the entry that is not an address.
pub fn nameservers(list: &[String]) -> Result<Vec<SocketAddr>, String> {
    list.iter()
        .map(|entry| {
            entry
                .parse::<SocketAddr>()
                .or_else(|_| entry.parse::<IpAddr>().map(|ip| SocketAddr::new(ip, 53)))
                .map_err(|_| format!("email.delivery.nameservers: {entry:?} is not an address"))
        })
        .collect()
}

/// hickory, with the system's configuration or the given name servers.
#[derive(Debug)]
pub struct Hickory(hickory_resolver::TokioResolver);

impl Hickory {
    /// A resolver; without `servers`, the operating system's configuration.
    ///
    /// # Errors
    ///
    /// Returns why the resolver cannot be built.
    pub fn new(servers: &[SocketAddr]) -> Result<Self, String> {
        use hickory_resolver::config::{ConnectionConfig, NameServerConfig, ResolverConfig};
        use hickory_resolver::net::runtime::TokioRuntimeProvider;
        let resolver = if servers.is_empty() {
            hickory_resolver::TokioResolver::builder_tokio()
                .and_then(hickory_resolver::ResolverBuilder::build)
        } else {
            let servers = servers
                .iter()
                .map(|server| {
                    let mut udp = ConnectionConfig::udp();
                    udp.port = server.port();
                    let mut tcp = ConnectionConfig::tcp();
                    tcp.port = server.port();
                    let mut config = NameServerConfig::udp_and_tcp(server.ip());
                    config.connections = vec![udp, tcp];
                    config
                })
                .collect();
            hickory_resolver::TokioResolver::builder_with_config(
                ResolverConfig::from_name_servers(servers),
                TokioRuntimeProvider::default(),
            )
            .build()
        };
        resolver.map(Self).map_err(|e| e.to_string())
    }
}

#[async_trait]
impl Resolve for Hickory {
    async fn mx(&self, domain: &str) -> Result<Mx, String> {
        use hickory_resolver::proto::rr::RData;
        match self.0.mx_lookup(format!("{domain}.")).await {
            Ok(found) => Ok(mx_of(
                found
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
                    .collect(),
            )),
            Err(e) if e.is_nx_domain() => Ok(Mx::NoDomain),
            Err(e) if e.is_no_records_found() => Ok(Mx::Implicit),
            Err(e) => Err(e.to_string()),
        }
    }

    async fn addresses(&self, host: &str) -> Result<Vec<IpAddr>, String> {
        match self.0.lookup_ip(format!("{host}.")).await {
            Ok(found) => Ok(found.iter().collect()),
            Err(e) if e.is_no_records_found() => Ok(Vec::new()),
            Err(e) => Err(e.to_string()),
        }
    }

    async fn txt(&self, name: &str) -> Result<Vec<String>, String> {
        use hickory_resolver::proto::rr::RData;
        match self.0.txt_lookup(format!("{name}.")).await {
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

/// Fixed answers (tests): `mx` per domain, addresses per host, TXT per name; a domain without
/// MX entry and without addresses does not exist.
#[derive(Debug, Default)]
pub struct StaticResolve {
    mx: Mutex<HashMap<String, Mx>>,
    addresses: Mutex<HashMap<String, Vec<IpAddr>>>,
    txt: Mutex<HashMap<String, Vec<String>>>,
}

impl StaticResolve {
    /// Sets what the MX lookup of `domain` answers.
    pub fn set_mx(&self, domain: &str, mx: Mx) {
        lock(&self.mx).insert(domain.to_owned(), mx);
    }

    /// Sets the addresses of `host`.
    pub fn set_addresses(&self, host: &str, addresses: &[IpAddr]) {
        lock(&self.addresses).insert(host.to_owned(), addresses.to_vec());
    }

    /// Sets the TXT strings of `name`.
    pub fn set_txt(&self, name: &str, values: &[&str]) {
        lock(&self.txt).insert(
            name.to_owned(),
            values.iter().map(|v| (*v).to_owned()).collect(),
        );
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

#[async_trait]
impl Resolve for StaticResolve {
    async fn mx(&self, domain: &str) -> Result<Mx, String> {
        if let Some(mx) = lock(&self.mx).get(domain) {
            return Ok(mx.clone());
        }
        Ok(if lock(&self.addresses).contains_key(domain) {
            Mx::Implicit
        } else {
            Mx::NoDomain
        })
    }

    async fn addresses(&self, host: &str) -> Result<Vec<IpAddr>, String> {
        Ok(lock(&self.addresses).get(host).cloned().unwrap_or_default())
    }

    async fn txt(&self, name: &str) -> Result<Vec<String>, String> {
        Ok(lock(&self.txt).get(name).cloned().unwrap_or_default())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn null_and_implicit_mx() {
        assert_eq!(mx_of(Vec::new()), Mx::Implicit);
        assert_eq!(mx_of(vec![(0, String::new())]), Mx::Null);
        assert_eq!(
            mx_of(vec![
                (20, "b.example".into()),
                (10, "a.example".into()),
                (0, String::new()),
                (20, "c.example".into()),
            ]),
            Mx::Hosts(vec![
                (10, "a.example".into()),
                (20, "b.example".into()),
                (20, "c.example".into()),
            ])
        );
        assert_eq!(
            nameservers(&["10.0.0.2".into(), "[::1]:5353".into()]).unwrap(),
            vec![
                "10.0.0.2:53".parse().unwrap(),
                "[::1]:5353".parse().unwrap()
            ]
        );
        assert!(nameservers(&["dns.example".into()]).is_err());
    }
}
