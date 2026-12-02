//! Concurrent connections per client (`limits.max_connections_per_ip`): one address cannot take
//! all connection slots of a node. IPv6 clients count per /64 network, because a single host
//! usually controls a whole /64.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, PoisonError};

/// Open connections per client.
#[derive(Debug)]
pub struct PerClient {
    max: usize,
    open: Mutex<HashMap<IpAddr, usize>>,
}

/// Held while a connection is open; frees the slot on drop.
#[derive(Debug)]
pub struct Slot {
    owner: Arc<PerClient>,
    key: IpAddr,
}

/// The counting key of an address: IPv4 (also IPv4-mapped IPv6) as is, IPv6 as its /64.
#[must_use]
pub fn client_key(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or_else(
            || IpAddr::V6((u128::from(v6) & !u128::from(u64::MAX)).into()),
            IpAddr::V4,
        ),
        IpAddr::V4(_) => ip,
    }
}

/// Pseudonymized client address for logs (PLAN §8.2): the IPv4 /24 or IPv6 /48 network, e.g.
/// `203.0.113.0/24`; IPv4-mapped IPv6 addresses count as IPv4.
#[must_use]
pub fn pseudonym(ip: IpAddr) -> String {
    match ip {
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return pseudonym(IpAddr::V4(v4));
            }
            let network = u128::from(v6) & !(u128::MAX >> 48);
            format!("{}/48", std::net::Ipv6Addr::from(network))
        }
        IpAddr::V4(v4) => {
            let [a, b, c, _] = v4.octets();
            format!("{a}.{b}.{c}.0/24")
        }
    }
}

impl PerClient {
    /// At most `max` connections per client; 0 turns the limit off.
    #[must_use]
    pub fn new(max: usize) -> Arc<Self> {
        Arc::new(Self {
            max,
            open: Mutex::new(HashMap::new()),
        })
    }

    /// A slot for a new connection from `ip`, or `None` when the client is at its limit.
    #[must_use]
    pub fn acquire(self: &Arc<Self>, ip: IpAddr) -> Option<Slot> {
        let key = client_key(ip);
        if self.max > 0 {
            let mut open = self.open.lock().unwrap_or_else(PoisonError::into_inner);
            let count = open.entry(key).or_default();
            if *count >= self.max {
                return None;
            }
            *count += 1;
        }
        Some(Slot {
            owner: Arc::clone(self),
            key,
        })
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        if self.owner.max == 0 {
            return;
        }
        let mut open = self
            .owner
            .open
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(count) = open.get_mut(&self.key) {
            *count -= 1;
            if *count == 0 {
                open.remove(&self.key);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_addresses_are_pseudonymized() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        assert_eq!(pseudonym(ip("203.0.113.77")), "203.0.113.0/24");
        assert_eq!(pseudonym(ip("2001:db8:1234:5678::1")), "2001:db8:1234::/48");
        assert_eq!(pseudonym(ip("::ffff:198.51.100.9")), "198.51.100.0/24");
    }

    #[test]
    fn limits_per_address_and_ipv6_network() {
        let limit = PerClient::new(2);
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let a = limit.acquire(ip("203.0.113.1")).unwrap();
        let b = limit.acquire(ip("::ffff:203.0.113.1")).unwrap();
        assert!(limit.acquire(ip("203.0.113.1")).is_none());
        assert!(limit.acquire(ip("203.0.113.2")).is_some());
        drop(a);
        assert!(limit.acquire(ip("203.0.113.1")).is_some());
        drop(b);
        assert!(limit.open.lock().unwrap().is_empty());

        let _x = limit.acquire(ip("2001:db8:1:2::1")).unwrap();
        let _y = limit.acquire(ip("2001:db8:1:2:ffff::9")).unwrap();
        assert!(limit.acquire(ip("2001:db8:1:2::7")).is_none(), "same /64");
        assert!(limit.acquire(ip("2001:db8:1:3::1")).is_some());

        let off = PerClient::new(0);
        let slots: Vec<_> = (0..100).map(|_| off.acquire(ip("192.0.2.1"))).collect();
        assert!(slots.iter().all(Option::is_some));
    }
}
