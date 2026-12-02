//! Verified crawlers (`bot.verified`, `bot.name`): a request whose user agent claims to be a search
//! engine crawler is checked with a reverse DNS lookup of the client address, the host name must
//! belong to the crawler's domains, and a forward lookup of that name must return the address
//! again (the method the search engines document). Results are cached per address, so only the
//! first request of a crawler address waits for DNS.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use opngw_waf::bot::{Crawler, host_matches};

/// How long a confirmed crawler address is trusted.
const VERIFIED_TTL: Duration = Duration::from_hours(6);
/// How long a failed check is remembered.
const REJECTED_TTL: Duration = Duration::from_mins(30);
/// Upper bound of both lookups together.
const LOOKUP_TIMEOUT: Duration = Duration::from_secs(2);
/// Cached addresses; the cache starts over when it is full.
const MAX_ENTRIES: usize = 50_000;

/// Client address and claimed crawler.
type CacheKey = (IpAddr, &'static str);

/// DNS lookups (blocking; run on the blocking pool).
#[derive(Debug, Clone, Copy)]
pub struct Resolver {
    /// Host name of an address.
    pub reverse: fn(IpAddr) -> Option<String>,
    /// Addresses of a host name.
    pub forward: fn(&str) -> Vec<IpAddr>,
}

impl Resolver {
    /// The system resolver (`getnameinfo`/`getaddrinfo`).
    #[must_use]
    pub fn system() -> Self {
        Self {
            reverse: |ip| dns_lookup::lookup_addr(&ip).ok(),
            forward: |host| {
                dns_lookup::lookup_host(host).map_or_else(|_| Vec::new(), Iterator::collect)
            },
        }
    }
}

/// Checks crawler claims and caches the answers.
#[derive(Debug)]
pub struct Crawlers {
    resolver: Resolver,
    /// Per address and claimed crawler: confirmed or not, and when.
    cache: Mutex<HashMap<CacheKey, (bool, Instant)>>,
}

impl Default for Crawlers {
    fn default() -> Self {
        Self::new(Resolver::system())
    }
}

impl Crawlers {
    /// With the given resolver.
    #[must_use]
    pub fn new(resolver: Resolver) -> Self {
        Self {
            resolver,
            cache: Mutex::new(HashMap::new()),
        }
    }

    /// The crawler name if `ip` belongs to `crawler`, `None` otherwise (also on DNS errors).
    pub async fn verify(&self, ip: IpAddr, crawler: Crawler) -> Option<&'static str> {
        let key = (ip, crawler.name);
        if let Some((verified, at)) = self.cached(key) {
            let ttl = if verified { VERIFIED_TTL } else { REJECTED_TTL };
            if at.elapsed() < ttl {
                return verified.then_some(crawler.name);
            }
        }
        let resolver = self.resolver;
        let check = tokio::task::spawn_blocking(move || {
            let host = (resolver.reverse)(ip)?;
            (host_matches(&crawler, &host) && (resolver.forward)(&host).contains(&ip))
                .then_some(crawler.name)
        });
        let name = tokio::time::timeout(LOOKUP_TIMEOUT, check)
            .await
            .ok()
            .and_then(Result::ok)
            .flatten();
        let mut cache = self.cache.lock().unwrap_or_else(PoisonError::into_inner);
        if cache.len() >= MAX_ENTRIES {
            cache.clear();
        }
        cache.insert(key, (name.is_some(), Instant::now()));
        name
    }

    fn cached(&self, key: CacheKey) -> Option<(bool, Instant)> {
        self.cache
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&key)
            .copied()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    static LOOKUPS: AtomicUsize = AtomicUsize::new(0);

    fn fake() -> Resolver {
        Resolver {
            reverse: |ip| {
                LOOKUPS.fetch_add(1, Ordering::SeqCst);
                match ip.to_string().as_str() {
                    "66.249.66.1" => Some("crawl-66-249-66-1.googlebot.com".into()),
                    // Claims a Google name but the forward lookup does not confirm it.
                    "203.0.113.5" => Some("crawl-1.googlebot.com".into()),
                    _ => Some("host.example.net".into()),
                }
            },
            forward: |host| match host {
                "crawl-66-249-66-1.googlebot.com" => vec!["66.249.66.1".parse().unwrap()],
                "crawl-1.googlebot.com" => vec!["66.249.66.2".parse().unwrap()],
                _ => Vec::new(),
            },
        }
    }

    #[tokio::test]
    async fn verifies_with_reverse_and_forward_lookup_and_caches() {
        let crawlers = Crawlers::new(fake());
        let google = opngw_waf::bot::crawler("Googlebot/2.1").unwrap();
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        assert_eq!(
            crawlers.verify(ip("66.249.66.1"), google).await,
            Some("googlebot")
        );
        assert_eq!(crawlers.verify(ip("203.0.113.5"), google).await, None);
        assert_eq!(crawlers.verify(ip("198.51.100.7"), google).await, None);
        let before = LOOKUPS.load(Ordering::SeqCst);
        assert_eq!(
            crawlers.verify(ip("66.249.66.1"), google).await,
            Some("googlebot")
        );
        assert_eq!(crawlers.verify(ip("198.51.100.7"), google).await, None);
        assert_eq!(
            LOOKUPS.load(Ordering::SeqCst),
            before,
            "answered from the cache"
        );
        // A verified Google address claiming to be Bing is not Bing, and stays Google.
        let bing = opngw_waf::bot::crawler("bingbot/2.0").unwrap();
        assert_eq!(crawlers.verify(ip("66.249.66.1"), bing).await, None);
        assert_eq!(
            crawlers.verify(ip("66.249.66.1"), google).await,
            Some("googlebot")
        );
    }
}
