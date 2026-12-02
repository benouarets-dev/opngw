//! Bot score from request and TLS signals (PLAN §5.7). The score runs from 1 (certainly automated)
//! to 99 (certainly a browser driven by a person), like the common convention, so rules read
//! `bot.score < 30`. Everything here is a local heuristic: no third-party calls, no state.
//!
//! Signals:
//! - the user agent: missing, a known automation library or headless browser, a crawler;
//! - consistency of a browser user agent with the headers every current browser sends
//!   (`accept`, `accept-language`, `sec-fetch-*`, Chromium's `sec-ch-ua`);
//! - consistency with the TLS `ClientHello`: Chromium always offers GREASE values, every current
//!   browser offers HTTP/2 via ALPN.
//!
//! Crawlers of search engines are recognized by their user agent ([`crawler`]); whether the claim
//! is true is decided by the gateway with a reverse DNS check (see `bot.verified`).

use http::HeaderMap;

use crate::tls::ClientHello;

/// Score and the reasons that lowered it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Score {
    /// 1 (automated) to 99 (person).
    pub score: u8,
    /// Short names of the signals that lowered the score.
    pub reasons: Vec<&'static str>,
}

/// A crawler that can be verified by reverse DNS.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Crawler {
    /// Name used in `bot.name`, e.g. `googlebot`.
    pub name: &'static str,
    /// Host name suffixes its addresses resolve to.
    pub domains: &'static [&'static str],
}

/// User agent tokens of crawlers that publish reverse DNS names (lower case).
const CRAWLERS: &[(&str, Crawler)] = &[
    ("googlebot", GOOGLE),
    ("google-inspectiontool", GOOGLE),
    ("storebot-google", GOOGLE),
    ("adsbot-google", GOOGLE),
    ("mediapartners-google", GOOGLE),
    ("googleother", GOOGLE),
    ("bingbot", BING),
    ("bingpreview", BING),
    ("adidxbot", BING),
    ("msnbot", BING),
    (
        "applebot",
        Crawler {
            name: "applebot",
            domains: &["applebot.apple.com"],
        },
    ),
    (
        "yandex",
        Crawler {
            name: "yandexbot",
            domains: &["yandex.ru", "yandex.net", "yandex.com"],
        },
    ),
    (
        "baiduspider",
        Crawler {
            name: "baiduspider",
            domains: &["baidu.com", "baidu.jp"],
        },
    ),
    (
        "amazonbot",
        Crawler {
            name: "amazonbot",
            domains: &["crawl.amazonbot.amazon"],
        },
    ),
    (
        "petalbot",
        Crawler {
            name: "petalbot",
            domains: &["petalsearch.com", "aspiegel.com"],
        },
    ),
    (
        "seznambot",
        Crawler {
            name: "seznambot",
            domains: &["seznam.cz"],
        },
    ),
];

const GOOGLE: Crawler = Crawler {
    name: "googlebot",
    domains: &["googlebot.com", "google.com"],
};
const BING: Crawler = Crawler {
    name: "bingbot",
    domains: &["search.msn.com"],
};

/// Libraries, tools and headless browsers (lower case substrings of the user agent).
const AUTOMATION: &[&str] = &[
    "curl/",
    "wget/",
    "python-requests",
    "python-urllib",
    "python-httpx",
    "aiohttp",
    "go-http-client",
    "java/",
    "okhttp",
    "apache-httpclient",
    "libwww-perl",
    "scrapy",
    "axios/",
    "node-fetch",
    "undici",
    "postmanruntime",
    "insomnia",
    "httpie",
    "headlesschrome",
    "phantomjs",
    "selenium",
    "puppeteer",
    "playwright",
    "nmap",
    "sqlmap",
    "nikto",
    "masscan",
    "zgrab",
];

/// The crawler a user agent claims to be (not verified).
#[must_use]
pub fn crawler(user_agent: &str) -> Option<Crawler> {
    let ua = user_agent.to_ascii_lowercase();
    CRAWLERS
        .iter()
        .find(|(token, _)| ua.contains(token))
        .map(|(_, crawler)| *crawler)
}

/// Whether `host` (from a reverse lookup) belongs to the crawler.
#[must_use]
pub fn host_matches(crawler: &Crawler, host: &str) -> bool {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    crawler.domains.iter().any(|domain| {
        host.strip_suffix(domain)
            .is_some_and(|rest| rest.is_empty() || rest.ends_with('.'))
    })
}

/// Per-client behavioral signals observed over a recent sliding window (M12).
///
/// Computed by the gateway from bounded, privacy-minimized per-client counters; `opngw-waf`
/// remains stateless and pure.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Behavior {
    /// Total requests seen from this client in the recent window.
    pub recent_requests: u32,
    /// `4xx` responses returned to this client in the recent window.
    pub recent_4xx: u32,
    /// Distinct request paths seen from this client in the recent window.
    pub distinct_paths: u32,
    /// Distinct TLS JA4 fingerprints seen from this client in the recent window.
    pub distinct_ja4: u32,
    /// Distinct `User-Agent` values seen from this client in the recent window.
    pub distinct_user_agents: u32,
    /// Request inter-arrival intervals show robotic regularity (low jitter across a burst).
    pub uniform_cadence: bool,
    /// High-frequency repeat requests without sending any cookies.
    pub cookieless_burst: bool,
}

/// Scores a request from headers and TLS fingerprint alone.
#[must_use]
pub fn score(headers: &HeaderMap, hello: Option<&ClientHello>) -> Score {
    score_with_behavior(headers, hello, None)
}

/// Scores a request from request headers, TLS `ClientHello`, and optional behavioral signals (M12).
#[must_use]
pub fn score_with_behavior(
    headers: &HeaderMap,
    hello: Option<&ClientHello>,
    behavior: Option<&Behavior>,
) -> Score {
    let mut base = static_score(headers, hello);
    let Some(behavior) = behavior else {
        return base;
    };
    if base.score <= 2 {
        return base;
    }
    let mut current = i32::from(base.score);
    let mut lower_by = |amount: i32, reason: &'static str| {
        current -= amount;
        base.reasons.push(reason);
    };
    if behavior.recent_requests >= 60 {
        lower_by(25, "high_request_rate");
    } else if behavior.recent_requests >= 30 {
        lower_by(15, "elevated_request_rate");
    }
    if behavior.recent_requests >= 10
        && u64::from(behavior.recent_4xx) * 100 / u64::from(behavior.recent_requests) >= 50
    {
        lower_by(25, "high_error_ratio");
    }
    if behavior.distinct_paths >= 25 && behavior.recent_4xx >= 5 {
        lower_by(20, "path_enumeration");
    }
    if behavior.distinct_ja4 >= 2 {
        lower_by(20, "ja4_rotation");
    }
    if behavior.distinct_user_agents >= 3 {
        lower_by(20, "ua_rotation");
    }
    if behavior.uniform_cadence {
        lower_by(20, "uniform_cadence");
    }
    if behavior.cookieless_burst {
        lower_by(15, "cookieless_burst");
    }
    base.score = u8::try_from(current.clamp(1, 99)).unwrap_or(1);
    base
}

fn static_score(headers: &HeaderMap, hello: Option<&ClientHello>) -> Score {
    let ua = headers
        .get(http::header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    let lower = ua.to_ascii_lowercase();
    let mut reasons = Vec::new();
    if ua.trim().is_empty() {
        return Score {
            score: 1,
            reasons: vec!["no_user_agent"],
        };
    }
    if AUTOMATION.iter().any(|t| lower.contains(t)) {
        return Score {
            score: 2,
            reasons: vec!["automation_user_agent"],
        };
    }
    if crawler(ua).is_some()
        || ["bot", "crawler", "spider"]
            .iter()
            .any(|t| lower.contains(t))
    {
        return Score {
            score: 1,
            reasons: vec!["crawler"],
        };
    }
    let browser = lower.starts_with("mozilla/5.0")
        && ["chrome/", "firefox/", "safari/", "edg/"]
            .iter()
            .any(|t| lower.contains(t));
    if !browser {
        return Score {
            score: 30,
            reasons: vec!["non_browser_client"],
        };
    }

    let mut score: i32 = 95;
    let mut lower_by = |amount: i32, reason: &'static str| {
        score -= amount;
        reasons.push(reason);
    };
    let has = |name: &str| headers.contains_key(name);
    if !has("accept") {
        lower_by(20, "missing_accept");
    }
    if !has("accept-language") {
        lower_by(30, "missing_accept_language");
    }
    if !has("sec-fetch-mode") {
        lower_by(20, "missing_sec_fetch");
    }
    let chromium = lower.contains("chrome/") || lower.contains("edg/");
    if chromium && !has("sec-ch-ua") {
        lower_by(20, "missing_client_hints");
    }
    if let Some(hello) = hello {
        if chromium && !hello.grease {
            lower_by(45, "tls_not_chromium");
        }
        if hello.alpn != "h2" {
            lower_by(25, "tls_without_h2");
        }
    }
    Score {
        score: u8::try_from(score.clamp(1, 99)).unwrap_or(1),
        reasons,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CHROME: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

    fn headers(pairs: &[(&'static str, &str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (name, value) in pairs {
            h.insert(*name, value.parse().unwrap());
        }
        h
    }

    fn browser_headers() -> HeaderMap {
        headers(&[
            ("user-agent", CHROME),
            ("accept", "text/html"),
            ("accept-language", "de-DE,de;q=0.9"),
            ("sec-fetch-mode", "navigate"),
            ("sec-ch-ua", "\"Chromium\";v=\"131\""),
        ])
    }

    fn hello(grease: bool, alpn: &str) -> ClientHello {
        ClientHello {
            ja4: "t13d1516h2_8daaf6152771_e5627efa2ab1".into(),
            grease,
            alpn: alpn.into(),
        }
    }

    #[test]
    fn browsers_score_high_tools_low() {
        let real = score(&browser_headers(), Some(&hello(true, "h2")));
        assert_eq!(real.score, 95, "{:?}", real.reasons);

        assert_eq!(score(&headers(&[]), None).score, 1);
        assert_eq!(
            score(&headers(&[("user-agent", "curl/8.7.1")]), None).score,
            2
        );
        assert_eq!(
            score(&headers(&[("user-agent", "python-requests/2.32")]), None).reasons,
            ["automation_user_agent"]
        );
        let headless = CHROME.replace("Chrome/", "HeadlessChrome/");
        assert_eq!(score(&headers(&[("user-agent", &headless)]), None).score, 2);
        assert_eq!(
            score(&headers(&[("user-agent", "MyApp/1.2 (iOS)")]), None).score,
            30
        );
        let google = "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)";
        assert_eq!(score(&headers(&[("user-agent", google)]), None).score, 1);
    }

    #[test]
    fn inconsistent_browsers_lose_points() {
        // A script that copied a browser user agent but not the rest.
        let fake = score(
            &headers(&[("user-agent", CHROME)]),
            Some(&hello(false, "http/1.1")),
        );
        assert_eq!(fake.score, 1);
        assert_eq!(
            fake.reasons,
            [
                "missing_accept",
                "missing_accept_language",
                "missing_sec_fetch",
                "missing_client_hints",
                "tls_not_chromium",
                "tls_without_h2"
            ]
        );
        let mut h = browser_headers();
        h.remove("accept-language");
        assert_eq!(score(&h, Some(&hello(true, "h2"))).score, 65);
    }

    #[test]
    fn behavioral_signals_lower_score_of_spoofed_browsers() {
        let normal = Behavior {
            recent_requests: 5,
            recent_4xx: 0,
            distinct_paths: 4,
            distinct_ja4: 1,
            distinct_user_agents: 1,
            uniform_cadence: false,
            cookieless_burst: false,
        };
        let clean =
            score_with_behavior(&browser_headers(), Some(&hello(true, "h2")), Some(&normal));
        assert_eq!(clean.score, 95);
        assert_eq!(clean.reasons, [] as [&str; 0]);

        let abusive = Behavior {
            recent_requests: 65,
            recent_4xx: 40,
            distinct_paths: 30,
            distinct_ja4: 2,
            distinct_user_agents: 4,
            uniform_cadence: true,
            cookieless_burst: true,
        };
        let flagged =
            score_with_behavior(&browser_headers(), Some(&hello(true, "h2")), Some(&abusive));
        assert_eq!(flagged.score, 1);
        assert!(flagged.reasons.contains(&"high_request_rate"));
        assert!(flagged.reasons.contains(&"high_error_ratio"));
        assert!(flagged.reasons.contains(&"path_enumeration"));
        assert!(flagged.reasons.contains(&"ja4_rotation"));
        assert!(flagged.reasons.contains(&"ua_rotation"));
        assert!(flagged.reasons.contains(&"uniform_cadence"));
        assert!(flagged.reasons.contains(&"cookieless_burst"));
    }

    #[test]
    fn crawlers_and_their_domains() {
        let ua = "Mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)";
        let bing = crawler(ua).unwrap();
        assert_eq!(bing.name, "bingbot");
        assert!(host_matches(&bing, "msnbot-40-77-167-1.search.msn.com."));
        assert!(!host_matches(&bing, "search.msn.com.evil.example"));
        assert!(!host_matches(&bing, "notsearch.msn.com"));
        let google = crawler("Googlebot/2.1").unwrap();
        assert!(host_matches(&google, "crawl-66-249-66-1.googlebot.com"));
        assert!(crawler(CHROME).is_none());
    }
}
