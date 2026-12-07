//! Turnstile-like challenges (ADR-0160): widgets with a site key and a secret, a proof-of-work
//! challenge solved in the widget's iframe, single-use tokens signed with the widget's key and
//! Cloudflare's `siteverify`. No cookie, no fingerprint, no third party.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ring::digest::{SHA256, digest};
use ring::hmac;
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};

/// `[hosting.challenges]`: the host the widget script, its iframe and `siteverify` answer on.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChallengesConfig {
    /// Host of the challenges (e.g. `challenges.example.com`), served by the gateways as a
    /// platform route to `upstream`. Without it the paths answer below the console origin's
    /// `/api/v1/turnstile/v0/`.
    #[serde(default)]
    pub host: Option<String>,
    /// `host:port` of the control plane's management API as the gateways reach it, required
    /// with `host`.
    #[serde(default)]
    pub upstream: Vec<String>,
    /// Where the control plane serves the challenges host for the gateways (plain HTTP inside
    /// the installation, only the host's paths), for gateways in another container.
    #[serde(default)]
    pub listen: Option<std::net::SocketAddr>,
}

impl ChallengesConfig {
    /// Checks the host and its upstream.
    ///
    /// # Errors
    ///
    /// The reason the configuration is invalid.
    pub fn validate(&self) -> Result<(), String> {
        if let Some(host) = &self.host {
            if host.is_empty()
                || host.contains('/')
                || host.contains(':')
                || host.to_ascii_lowercase() != *host
            {
                return Err(format!(
                    "[hosting.challenges] host {host:?} is not a lowercase host"
                ));
            }
            if self.upstream.is_empty() {
                return Err("[hosting.challenges] host needs upstream (the management API)".into());
            }
        } else if self.listen.is_some() {
            return Err("[hosting.challenges] listen needs host".into());
        }
        Ok(())
    }

    /// Base of the widget script and `siteverify`, without a trailing slash.
    #[must_use]
    pub fn base(&self, tenant_origin: &str) -> String {
        match &self.host {
            Some(host) => format!("https://{host}/turnstile/v0"),
            None => format!(
                "{}/api/v1/turnstile/v0",
                tenant_origin.trim_end_matches('/')
            ),
        }
    }
}

/// The widget modes (Cloudflare's).
pub const MODES: [&str; 3] = ["managed", "non-interactive", "invisible"];
/// Leading zero bits of the proof of work unless the widget sets another (about 65 000 hashes).
pub const DEFAULT_DIFFICULTY: u32 = 16;
/// The range a widget's `difficulty` may take.
pub const DIFFICULTY_RANGE: std::ops::RangeInclusive<u32> = 12..=22;
/// Seconds a challenge may be solved in.
pub const CHALLENGE_TTL: i64 = 300;
/// Seconds a token may be verified in (Cloudflare's).
pub const TOKEN_TTL: i64 = 300;
/// Seconds a secret stays valid after a rotation without `invalidate_immediately` (Cloudflare's).
pub const ROTATED_SECRET_TTL: i64 = 2 * 3600;
/// Longest token (Cloudflare's).
pub const MAX_TOKEN: usize = 2048;
/// Longest action (Cloudflare's).
pub const MAX_ACTION: usize = 32;
/// Longest cData (Cloudflare's).
pub const MAX_CDATA: usize = 255;
/// Most domains of a widget (Cloudflare's).
pub const MAX_DOMAINS: usize = 10;
/// Most widgets of a tenant.
pub const MAX_WIDGETS: i64 = 1000;
/// The token Cloudflare's test site keys issue.
pub const DUMMY_TOKEN: &str = "XXXX.DUMMY.TOKEN.XXXX";

/// Cloudflare's test site keys: they need no widget and never count as one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TestSite {
    /// `1x00000000000000000000AA`: always passes.
    Pass,
    /// `2x00000000000000000000AB`: always fails.
    Fail,
    /// `3x00000000000000000000FF`: passes after a click.
    Interactive,
}

/// The test site key's behaviour, if `sitekey` is one.
#[must_use]
pub fn test_site(sitekey: &str) -> Option<TestSite> {
    match sitekey {
        "1x00000000000000000000AA" | "1x00000000000000000000BB" => Some(TestSite::Pass),
        "2x00000000000000000000AB" | "2x00000000000000000000BB" => Some(TestSite::Fail),
        "3x00000000000000000000FF" => Some(TestSite::Interactive),
        _ => None,
    }
}

/// Cloudflare's test secrets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TestSecret {
    /// `1x0000000000000000000000000000000AA`: every token passes.
    Pass,
    /// `2x0000000000000000000000000000000AA`: every token fails.
    Fail,
    /// `3x0000000000000000000000000000000AA`: every token was already spent.
    Spent,
}

/// The test secret's behaviour, if `secret` is one.
#[must_use]
pub fn test_secret(secret: &str) -> Option<TestSecret> {
    match secret {
        "1x0000000000000000000000000000000AA" => Some(TestSecret::Pass),
        "2x0000000000000000000000000000000AA" => Some(TestSecret::Fail),
        "3x0000000000000000000000000000000AA" => Some(TestSecret::Spent),
        _ => None,
    }
}

fn random_bytes<const N: usize>() -> [u8; N] {
    let mut buf = [0u8; N];
    // The system random source does not fail on supported platforms.
    let _ = SystemRandom::new().fill(&mut buf);
    buf
}

fn base62(n: usize) -> String {
    const ALPHABET: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
    let mut out = String::with_capacity(n);
    while out.len() < n {
        for b in random_bytes::<32>() {
            // 248 = 4 × 62: rejection keeps the characters uniform.
            if b < 248 && out.len() < n {
                out.push(ALPHABET[usize::from(b % 62)] as char);
            }
        }
    }
    out
}

/// A new site key (`0x4AAAAAAA` and 14 characters, like Cloudflare's).
#[must_use]
pub fn new_sitekey() -> String {
    format!("0x4AAAAAAA{}", base62(14))
}

/// A new secret (`0x4AAAAAAA` and 25 characters).
#[must_use]
pub fn new_secret() -> String {
    format!("0x4AAAAAAA{}", base62(25))
}

/// A new key that signs a widget's challenges and tokens.
#[must_use]
pub fn new_token_key() -> [u8; 32] {
    random_bytes()
}

/// SHA-256 of a secret in hex, as the store looks it up.
#[must_use]
pub fn secret_hash(secret: &str) -> String {
    hex(digest(&SHA256, secret.as_bytes()).as_ref())
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

/// Whether `host` may embed a widget with these domains: an empty list allows every host, a
/// domain also allows its subdomains.
#[must_use]
pub fn domain_allowed(domains: &[String], host: &str) -> bool {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    domains.is_empty()
        || domains.iter().any(|d| {
            let d = d.trim_end_matches('.').to_ascii_lowercase();
            host == d || host.ends_with(&format!(".{d}"))
        })
}

/// Checks a domain of a widget: a lowercase host name without scheme, port or path.
///
/// # Errors
///
/// The reason the domain is refused.
pub fn check_domain(domain: &str) -> Result<(), String> {
    let ok = !domain.is_empty()
        && domain.len() <= 253
        && domain.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        });
    if ok {
        Ok(())
    } else {
        Err(format!("{domain:?} is not a lowercase host name"))
    }
}

/// Whether an action is valid (Cloudflare's: up to 32 of `[A-Za-z0-9_-]`).
#[must_use]
pub fn valid_action(action: &str) -> bool {
    action.len() <= MAX_ACTION
        && action
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// Whether cData is valid (Cloudflare's: up to 255 of `[A-Za-z0-9_-]`).
#[must_use]
pub fn valid_cdata(cdata: &str) -> bool {
    cdata.len() <= MAX_CDATA
        && cdata
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// What a challenge or a token says.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Claims {
    /// Site key.
    pub k: String,
    /// Host name of the page.
    pub h: String,
    /// Action.
    #[serde(default)]
    pub a: String,
    /// cData.
    #[serde(default)]
    pub c: String,
    /// Issued (Unix seconds).
    pub t: i64,
    /// Random id: the seed of a challenge, the ephemeral id of a token.
    pub i: String,
    /// Leading zero bits (challenges only).
    #[serde(default, skip_serializing_if = "is_zero")]
    pub d: u32,
}

#[allow(clippy::trivially_copy_pass_by_ref)] // serde's signature
const fn is_zero(n: &u32) -> bool {
    *n == 0
}

const CHALLENGE: &str = "challenge";
const TOKEN: &str = "token";

fn mac(key: &[u8], kind: &str, payload: &str) -> hmac::Tag {
    let key = hmac::Key::new(hmac::HMAC_SHA256, key);
    hmac::sign(&key, format!("{kind}.{payload}").as_bytes())
}

fn sign(key: &[u8], kind: &str, claims: &Claims) -> String {
    let payload = URL_SAFE_NO_PAD.encode(serde_json::to_vec(claims).unwrap_or_default());
    let tag = mac(key, kind, &payload);
    format!("{payload}.{}", URL_SAFE_NO_PAD.encode(tag.as_ref()))
}

fn open(key: &[u8], kind: &str, text: &str) -> Option<Claims> {
    if text.len() > MAX_TOKEN {
        return None;
    }
    let (payload, tag) = text.split_once('.')?;
    let tag = URL_SAFE_NO_PAD.decode(tag).ok()?;
    let verify = hmac::Key::new(hmac::HMAC_SHA256, key);
    hmac::verify(&verify, format!("{kind}.{payload}").as_bytes(), &tag).ok()?;
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).ok()?).ok()
}

/// The claims of a token without checking its signature, to find its widget.
#[must_use]
pub fn peek(text: &str) -> Option<Claims> {
    if text.len() > MAX_TOKEN {
        return None;
    }
    let (payload, _) = text.split_once('.')?;
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).ok()?).ok()
}

/// A new challenge for a page of `host`.
#[must_use]
pub fn issue_challenge(key: &[u8], claims: Claims) -> String {
    let claims = Claims {
        i: URL_SAFE_NO_PAD.encode(random_bytes::<18>()),
        ..claims
    };
    sign(key, CHALLENGE, &claims)
}

/// A challenge's claims if it is genuine and not expired.
#[must_use]
pub fn open_challenge(key: &[u8], challenge: &str, now: i64) -> Option<Claims> {
    let claims = open(key, CHALLENGE, challenge)?;
    (claims.d > 0 && now >= claims.t && now - claims.t <= CHALLENGE_TTL).then_some(claims)
}

fn leading_zero_bits(hash: &[u8]) -> u32 {
    let mut zeros = 0;
    for byte in hash {
        if *byte == 0 {
            zeros += 8;
        } else {
            return zeros + byte.leading_zeros();
        }
    }
    zeros
}

/// Whether `nonce` (decimal digits) solves the challenge: `SHA-256(seed + nonce)` has `d` leading
/// zero bits, as the gateways' challenge (ADR-0021 addendum).
#[must_use]
pub fn solves(claims: &Claims, nonce: &str) -> bool {
    !nonce.is_empty()
        && nonce.len() <= 20
        && nonce.bytes().all(|b| b.is_ascii_digit())
        && leading_zero_bits(digest(&SHA256, format!("{}{nonce}", claims.i).as_bytes()).as_ref())
            >= claims.d
}

/// Finds a nonce like the iframe does (tests).
#[cfg(test)]
#[must_use]
#[allow(clippy::maybe_infinite_iter)] // a nonce exists for every difficulty in range
pub fn work(claims: &Claims) -> String {
    (0u64..)
        .map(|n| n.to_string())
        .find(|n| solves(claims, n))
        .unwrap_or_default()
}

/// The token for a solved challenge, with a new random id.
#[must_use]
pub fn issue_token(key: &[u8], challenge: &Claims, now: i64) -> String {
    let claims = Claims {
        t: now,
        i: URL_SAFE_NO_PAD.encode(random_bytes::<18>()),
        d: 0,
        ..challenge.clone()
    };
    sign(key, TOKEN, &claims)
}

/// Why a token is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenError {
    /// Malformed, forged or another widget's: `invalid-input-response`.
    Invalid,
    /// Older than [`TOKEN_TTL`]: `timeout-or-duplicate`.
    Expired,
}

/// A token's claims if it is genuine, of `sitekey` and not expired.
///
/// # Errors
///
/// Why the token is refused.
pub fn open_token(key: &[u8], sitekey: &str, token: &str, now: i64) -> Result<Claims, TokenError> {
    let claims = open(key, TOKEN, token).ok_or(TokenError::Invalid)?;
    if claims.k != sitekey || claims.d != 0 {
        return Err(TokenError::Invalid);
    }
    if now < claims.t - 60 || now - claims.t > TOKEN_TTL {
        return Err(TokenError::Expired);
    }
    Ok(claims)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn claims() -> Claims {
        Claims {
            k: "0x4AAAAAAAabc".into(),
            h: "shop.example.com".into(),
            a: "login".into(),
            c: "s-1".into(),
            t: 1_000,
            i: String::new(),
            d: 12,
        }
    }

    #[test]
    fn a_solved_challenge_gives_a_token_of_its_widget_for_300_seconds() {
        let key = new_token_key();
        let challenge = issue_challenge(&key, claims());
        let opened = open_challenge(&key, &challenge, 1_100).unwrap();
        assert_eq!(opened.h, "shop.example.com");
        assert!(open_challenge(&key, &challenge, 1_000 + CHALLENGE_TTL + 1).is_none());
        assert!(open_challenge(&new_token_key(), &challenge, 1_100).is_none());
        // A challenge is not a token and the other way round.
        assert_eq!(
            open_token(&key, "0x4AAAAAAAabc", &challenge, 1_100),
            Err(TokenError::Invalid)
        );

        let nonce = work(&opened);
        assert!(solves(&opened, &nonce));
        assert!(!solves(&opened, "x1"));
        assert!(!solves(&opened, ""));

        let token = issue_token(&key, &opened, 1_100);
        assert!(token.len() <= MAX_TOKEN);
        assert!(open_challenge(&key, &token, 1_100).is_none());
        let t = open_token(&key, "0x4AAAAAAAabc", &token, 1_400).unwrap();
        assert_eq!((t.a.as_str(), t.c.as_str(), t.t), ("login", "s-1", 1_100));
        assert_ne!(t.i, opened.i);
        assert_eq!(peek(&token).unwrap(), t);
        assert_eq!(
            open_token(&key, "0x4AAAAAAAabc", &token, 1_401),
            Err(TokenError::Expired)
        );
        assert_eq!(
            open_token(&key, "0x4AAAAAAAother", &token, 1_200),
            Err(TokenError::Invalid)
        );
        let mut forged = token.clone();
        forged.insert(3, 'A');
        assert_eq!(
            open_token(&key, "0x4AAAAAAAabc", &forged, 1_200),
            Err(TokenError::Invalid)
        );
    }

    #[test]
    fn keys_domains_and_inputs() {
        let site = new_sitekey();
        assert_eq!(site.len(), 24);
        assert!(site.starts_with("0x4AAAAAAA"));
        assert_eq!(new_secret().len(), 35);
        assert_ne!(new_secret(), new_secret());
        assert_eq!(secret_hash("a").len(), 64);

        let domains = vec!["example.com".to_owned()];
        assert!(domain_allowed(&domains, "example.com"));
        assert!(domain_allowed(&domains, "shop.Example.com"));
        assert!(!domain_allowed(&domains, "badexample.com"));
        assert!(!domain_allowed(&domains, "example.com.evil.net"));
        assert!(domain_allowed(&[], "anything.net"));
        assert!(check_domain("shop.example.com").is_ok());
        assert!(check_domain("https://example.com").is_err());
        assert!(check_domain("Example.com").is_err());

        assert!(valid_action("login_form-2"));
        assert!(!valid_action("a b"));
        assert!(!valid_action(&"a".repeat(33)));
        assert!(valid_cdata(&"c".repeat(255)));
        assert!(!valid_cdata(&"c".repeat(256)));

        assert_eq!(test_site("1x00000000000000000000AA"), Some(TestSite::Pass));
        assert_eq!(test_site("2x00000000000000000000AB"), Some(TestSite::Fail));
        assert_eq!(
            test_site("3x00000000000000000000FF"),
            Some(TestSite::Interactive)
        );
        assert_eq!(test_site(&site), None);
        assert_eq!(
            test_secret("3x0000000000000000000000000000000AA"),
            Some(TestSecret::Spent)
        );
    }

    #[test]
    fn the_host_or_the_console_origin_is_the_base() {
        let mut config = ChallengesConfig::default();
        assert_eq!(
            config.base("https://console.example.com/"),
            "https://console.example.com/api/v1/turnstile/v0"
        );
        assert!(config.validate().is_ok());
        config.host = Some("challenges.example.com".into());
        assert!(config.validate().is_err());
        config.upstream = vec!["127.0.0.1:8443".into()];
        assert!(config.validate().is_ok());
        assert_eq!(
            config.base("https://console.example.com"),
            "https://challenges.example.com/turnstile/v0"
        );
        config.host = Some("Challenges.example.com".into());
        assert!(config.validate().is_err());
    }
}
