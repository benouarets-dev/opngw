//! The `challenge` rule action (ADR-0021 addendum): instead of the target, a browser gets a small
//! page that solves a proof of work (SHA-256 with leading zero bits) and posts the answer to
//! [`CHALLENGE_PATH`]. A correct answer sets a clearance cookie; while it is valid, challenge rules
//! let the client through. No third-party service, no tracking, no image puzzles (GDPR).
//!
//! Challenge and clearance are compact JWS signed with the node's identity key; every node of the
//! cluster verifies them with the identity keys from the snapshot, so a clearance earned on one
//! node is valid on all. Both are bound to the host and the client's network (IPv4 /24, IPv6 /64)
//! and expire (5 and 30 minutes).

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Mutex, PoisonError};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use opngw_core::auth::IdentityKey;
use opngw_identity::jwt::{JwkSet, decode, select_key, verify_signature};
use ring::digest::{SHA256, digest};
use ring::rand::{SecureRandom, SystemRandom};
use serde_json::{Value, json};

use crate::auth::identity::{IdentitySigner, jwks};

/// Where the page posts its answer.
pub const CHALLENGE_PATH: &str = "/.well-known/opngw/challenge";
/// Cookie with the clearance.
pub const COOKIE: &str = "opngw_clearance";
/// Leading zero bits of the proof of work (about 65 000 hashes, well under a second).
pub const DIFFICULTY: u32 = 16;
/// Elevated difficulty used during active L7 `DDoS` surges (M12).
pub const ELEVATED_DIFFICULTY: u32 = 18;
/// Minimum human reading dwell time in seconds before the accessible fallback can be submitted.
pub const ACCESSIBLE_MIN_WAIT_SECS: u64 = 2;
/// Lifetime of a challenge in seconds.
const CHALLENGE_TTL: u64 = 300;
/// Lifetime of a clearance in seconds.
pub const CLEARANCE_TTL: u64 = 1800;
const CHALLENGE_AUD: &str = "opngw:challenge";
const CLEARANCE_AUD: &str = "opngw:clearance";
/// Maximum redeemed accessible challenge seeds remembered to prevent replay.
const MAX_USED_SEEDS: usize = 16_384;

/// The client's network as a short hash (clearances survive address changes inside it).
#[must_use]
pub fn network(ip: IpAddr) -> String {
    let prefix = match crate::connlimit::client_key(ip) {
        IpAddr::V4(v4) => {
            let [a, b, c, _] = v4.octets();
            format!("{a}.{b}.{c}.0/24")
        }
        IpAddr::V6(v6) => format!("{v6}/64"),
    };
    URL_SAFE_NO_PAD.encode(&digest(&SHA256, prefix.as_bytes()).as_ref()[..12])
}

fn random(bytes: usize) -> String {
    let mut buf = vec![0; bytes];
    // The system random source does not fail on supported platforms; zeros would only weaken
    // the challenge, not the signature.
    let _ = SystemRandom::new().fill(&mut buf);
    URL_SAFE_NO_PAD.encode(buf)
}

fn token(aud: &str, host: &str, ip: IpAddr, now: u64, ttl: u64) -> Value {
    json!({
        "iss": opngw_identity::ISSUER,
        "aud": aud,
        "host": host,
        "net": network(ip),
        "iat": now,
        "exp": now + ttl,
    })
}

/// Verifies a token of this module: signature by any known node, audience, host, network, expiry.
fn verify(
    token: &str,
    keys: &[IdentityKey],
    aud: &str,
    host: &str,
    ip: IpAddr,
    now: u64,
) -> Option<Value> {
    let set: JwkSet = serde_json::from_value(jwks(keys)).ok()?;
    let token = decode(token.trim()).ok()?;
    if token.alg != "EdDSA" {
        return None;
    }
    verify_signature(&token, select_key(&set, token.kid.as_deref())?).ok()?;
    let c = token.claims();
    let valid = c["iss"].as_str() == Some(opngw_identity::ISSUER)
        && c["aud"].as_str() == Some(aud)
        && c["host"].as_str() == Some(host)
        && c["net"].as_str() == Some(network(ip).as_str())
        && c["exp"].as_u64().is_some_and(|exp| now <= exp);
    valid.then(|| c.clone())
}

/// Bounded set of redeemed accessible challenge seeds (prevents replay of a single solved fallback).
#[derive(Debug, Default)]
pub struct UsedChallenges {
    seeds: Mutex<HashMap<String, u64>>,
}

impl UsedChallenges {
    /// Marks `seed` as redeemed until `exp`. Returns `false` if it was already redeemed.
    #[must_use]
    pub fn claim(&self, seed: &str, exp: u64, now: u64) -> bool {
        let mut map = self.seeds.lock().unwrap_or_else(PoisonError::into_inner);
        if map.len() >= MAX_USED_SEEDS {
            map.retain(|_, &mut until| until > now);
            if map.len() >= MAX_USED_SEEDS
                && let Some(oldest) = map
                    .iter()
                    .min_by_key(|(_, until)| **until)
                    .map(|(k, _)| k.clone())
            {
                map.remove(&oldest);
            }
        }
        if map.get(seed).is_some_and(|&until| until > now) {
            return false;
        }
        map.insert(seed.to_owned(), exp);
        true
    }
}

/// A new challenge for the client with the default proof-of-work difficulty.
#[must_use]
pub fn issue(signer: &IdentitySigner, host: &str, ip: IpAddr, now: u64) -> String {
    issue_with_difficulty(signer, host, ip, now, DIFFICULTY)
}

/// A new challenge for the client with an explicit leading-zero-bits difficulty (e.g. elevated
/// during an active L7 `DDoS` surge).
#[must_use]
pub fn issue_with_difficulty(
    signer: &IdentitySigner,
    host: &str,
    ip: IpAddr,
    now: u64,
    bits: u32,
) -> String {
    let mut claims = token(CHALLENGE_AUD, host, ip, now, CHALLENGE_TTL);
    claims["seed"] = random(16).into();
    claims["bits"] = bits.clamp(8, 24).into();
    signer.sign(&claims)
}

/// Derives the deterministic accessible fallback operands `(a, b)` from a challenge seed.
fn accessible_operands(seed: &str) -> (u8, u8) {
    let hash = digest(&SHA256, format!("{seed}:accessible").as_bytes());
    let bytes = hash.as_ref();
    let a = (bytes[0] % 9) + 2;
    let b = (bytes[1] % 9) + 2;
    (a, b)
}

/// Returns the accessible arithmetic prompt `(a, b)` for a signed challenge token.
#[must_use]
pub fn accessible_prompt(challenge: &str) -> Option<(u8, u8)> {
    let claims = decode(challenge.trim()).ok()?.claims().clone();
    let seed = claims["seed"].as_str()?;
    Some(accessible_operands(seed))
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

/// Solves a challenge like the page does (for tests of dependent crates).
#[cfg(any(test, feature = "test-util"))]
#[doc(hidden)]
#[must_use]
pub fn work(challenge: &str) -> Option<String> {
    let claims = decode(challenge).ok()?.claims().clone();
    let seed = claims["seed"].as_str()?.to_owned();
    let bits = u32::try_from(claims["bits"].as_u64()?).ok()?;
    (0u64..1 << 28)
        .find(|n| {
            leading_zero_bits(digest(&SHA256, format!("{seed}{n}").as_bytes()).as_ref()) >= bits
        })
        .map(|n| n.to_string())
}

/// Checks a proof-of-work answer; on success returns a clearance token for the cookie.
#[must_use]
pub fn solve(
    signer: &IdentitySigner,
    keys: &[IdentityKey],
    challenge: &str,
    nonce: &str,
    (host, ip, now): (&str, IpAddr, u64),
) -> Option<String> {
    let claims = verify(challenge, keys, CHALLENGE_AUD, host, ip, now)?;
    let seed = claims["seed"].as_str()?;
    let bits = u32::try_from(claims["bits"].as_u64()?).ok()?;
    if nonce.is_empty() || nonce.len() > 20 || !nonce.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let hash = digest(&SHA256, format!("{seed}{nonce}").as_bytes());
    (leading_zero_bits(hash.as_ref()) >= bits)
        .then(|| signer.sign(&token(CLEARANCE_AUD, host, ip, now, CLEARANCE_TTL)))
}

/// Checks an accessible no-JavaScript fallback answer; on success returns `(clearance, seed, exp)`.
///
/// Enforces signature, host/network binding, expiry, empty honeypot, minimum human dwell time
/// ([`ACCESSIBLE_MIN_WAIT_SECS`]), and the exact sum derived from the signed seed.
#[must_use]
pub fn solve_accessible(
    signer: &IdentitySigner,
    keys: &[IdentityKey],
    challenge: &str,
    answer: &str,
    honeypot: &str,
    (host, ip, now): (&str, IpAddr, u64),
) -> Option<(String, String, u64)> {
    if !honeypot.is_empty() {
        return None;
    }
    let claims = verify(challenge, keys, CHALLENGE_AUD, host, ip, now)?;
    let seed = claims["seed"].as_str()?;
    let iat = claims["iat"].as_u64()?;
    let exp = claims["exp"].as_u64()?;
    if now < iat.saturating_add(ACCESSIBLE_MIN_WAIT_SECS) {
        return None;
    }
    let parsed: u8 = answer.trim().parse().ok()?;
    let (a, b) = accessible_operands(seed);
    if parsed != a.saturating_add(b) {
        return None;
    }
    let clearance = signer.sign(&token(CLEARANCE_AUD, host, ip, now, CLEARANCE_TTL));
    Some((clearance, seed.to_owned(), exp))
}

/// Whether the `Cookie` header carries a valid clearance for this host and client.
#[must_use]
pub fn cleared(cookies: &str, keys: &[IdentityKey], host: &str, ip: IpAddr, now: u64) -> bool {
    cookies
        .split(';')
        .filter_map(|pair| pair.trim().split_once('='))
        .filter(|(name, _)| *name == COOKIE)
        .any(|(_, value)| verify(value, keys, CLEARANCE_AUD, host, ip, now).is_some())
}

/// `Set-Cookie` value for a clearance.
#[must_use]
pub fn cookie(clearance: &str) -> String {
    format!("{COOKIE}={clearance}; Path=/; Max-Age={CLEARANCE_TTL}; HttpOnly; Secure; SameSite=Lax")
}

/// Where to return after the challenge: a local path only (no open redirect).
#[must_use]
pub fn return_path(to: &str) -> &str {
    let local = to.starts_with('/')
        && !to.starts_with("//")
        && !to.starts_with("/\\")
        && to.len() <= 2048
        && !to.bytes().any(|b| b.is_ascii_control());
    if local { to } else { "/" }
}

fn escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

/// The challenge page (proof of work with accessible no-JavaScript fallback) and the nonce for its
/// `Content-Security-Policy`.
#[must_use]
pub fn page(challenge: &str, return_to: &str) -> (String, String) {
    let nonce = random(16);
    let (a, b) = accessible_prompt(challenge).unwrap_or((3, 4));
    let challenge = escape(challenge);
    let to = escape(return_to);
    let path = CHALLENGE_PATH;
    let html = format!(
        r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex">
<title>Checking your browser</title>
<style nonce="{nonce}">
body{{margin:0;min-height:100vh;display:grid;place-items:center;font:16px/1.5 system-ui,sans-serif;background:#fafafa;color:#1a1a1a}}
main{{max-width:30rem;padding:2rem;text-align:center}}
details{{margin-top:1.5rem;text-align:left;border:1px solid #d4d4d8;border-radius:.5rem;padding:1rem}}
summary{{cursor:pointer;font-weight:600}}
label{{display:block;margin-top:.75rem;margin-bottom:.35rem}}
input[type=text]{{width:100%;box-sizing:border-box;padding:.5rem .75rem;font:inherit;border:1px solid #a1a1aa;border-radius:.375rem}}
button{{margin-top:.75rem;padding:.5rem 1rem;font:inherit;font-weight:600;border-radius:.375rem;border:1px solid #18181b;background:#18181b;color:#fff;cursor:pointer}}
.hint{{font-size:.875rem;color:#52525b;margin-top:.5rem}}
.hp{{position:absolute;left:-9999px;width:1px;height:1px;overflow:hidden}}
@media (prefers-color-scheme:dark){{body{{background:#111;color:#eee}}details{{border-color:#3f3f46}}input[type=text]{{background:#18181b;color:#eee;border-color:#52525b}}button{{background:#eee;color:#111;border-color:#eee}}.hint{{color:#a1a1aa}}}}
</style>
</head>
<body>
<main id="challenge-main" aria-busy="true">
<h1>Checking your browser</h1>
<p id="status" role="status" aria-live="polite">This takes a moment and happens only once.</p>
<noscript><p role="alert">JavaScript is disabled. Complete the accessible verification below to continue. No personal data is sent.</p></noscript>
<form id="answer" method="post" action="{path}">
<input type="hidden" name="challenge" value="{challenge}">
<input type="hidden" name="nonce" value="">
<input type="hidden" name="to" value="{to}">
</form>
<details id="accessible-fallback" open>
<summary>Accessible verification (without JavaScript)</summary>
<form id="accessible-form" method="post" action="{path}">
<input type="hidden" name="mode" value="accessible">
<input type="hidden" name="challenge" value="{challenge}">
<input type="hidden" name="to" value="{to}">
<div class="hp" aria-hidden="true"><label for="website">Website</label><input id="website" name="website" type="text" tabindex="-1" autocomplete="off"></div>
<label for="accessible-answer">To verify you are a person, what is <strong>{a} + {b}</strong>?</label>
<input id="accessible-answer" name="answer" type="text" inputmode="numeric" autocomplete="off" required aria-describedby="accessible-hint">
<p id="accessible-hint" class="hint">Enter the number and press Continue. No third-party CAPTCHA or tracking is used.</p>
<button type="submit">Continue</button>
</form>
</details>
</main>
<script nonce="{nonce}">
(async () => {{
  const main = document.getElementById("challenge-main");
  const fallback = document.getElementById("accessible-fallback");
  if (fallback) fallback.open = false;
  if (!window.crypto || !window.crypto.subtle) throw new Error("no-subtle");
  const form = document.getElementById("answer");
  const claims = JSON.parse(atob(form.challenge.value.split(".")[1].replace(/-/g, "+").replace(/_/g, "/")));
  const encoder = new TextEncoder();
  const zeros = (hash) => {{
    let n = 0;
    for (const byte of hash) {{
      if (byte === 0) {{ n += 8; continue; }}
      return n + Math.clz32(byte) - 24;
    }}
    return n;
  }};
  for (let nonce = 0; ; nonce++) {{
    const hash = new Uint8Array(await crypto.subtle.digest("SHA-256", encoder.encode(claims.seed + nonce)));
    if (zeros(hash) >= claims.bits) {{
      form.nonce.value = String(nonce);
      form.submit();
      return;
    }}
  }}
}})().catch(() => {{
  const main = document.getElementById("challenge-main");
  if (main) main.setAttribute("aria-busy", "false");
  const status = document.getElementById("status");
  if (status) status.textContent = "Automatic browser check is unavailable. Please complete the accessible verification below.";
  const fallback = document.getElementById("accessible-fallback");
  if (fallback) fallback.open = true;
  const input = document.getElementById("accessible-answer");
  if (input) input.focus();
}});
</script>
</body>
</html>
"#
    );
    (html, nonce)
}

/// `Content-Security-Policy` of the page.
#[must_use]
pub fn policy(nonce: &str) -> String {
    format!(
        "default-src 'none'; script-src 'nonce-{nonce}'; style-src 'nonce-{nonce}'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn signer() -> IdentitySigner {
        IdentitySigner::ephemeral().unwrap()
    }

    /// The first nonce that solves (`true`) or fails (`false`) the challenge.
    fn work(challenge: &str, solves: bool) -> String {
        let claims = decode(challenge).unwrap().claims().clone();
        let seed = claims["seed"].as_str().unwrap();
        (0u64..1 << 32)
            .find(|n| {
                let hash = digest(&SHA256, format!("{seed}{n}").as_bytes());
                (leading_zero_bits(hash.as_ref()) >= DIFFICULTY) == solves
            })
            .unwrap()
            .to_string()
    }

    #[test]
    fn solved_challenges_grant_a_clearance_for_host_and_network() {
        let (a, b) = (signer(), signer());
        let keys = [a.public_key().clone(), b.public_key().clone()];
        let ip: IpAddr = "203.0.113.9".parse().unwrap();
        let now = 1_700_000_000;
        let challenge = issue(&a, "shop.example", ip, now);
        let nonce = work(&challenge, true);

        // Solved on node B, cookie checked on node A; same /24 counts.
        let clearance = solve(
            &b,
            &keys,
            &challenge,
            &nonce,
            ("shop.example", ip, now + 10),
        )
        .unwrap();
        let cookies = format!("theme=dark; {COOKIE}={clearance}");
        let neighbour: IpAddr = "203.0.113.77".parse().unwrap();
        assert!(cleared(
            &cookies,
            &keys,
            "shop.example",
            neighbour,
            now + 20
        ));
        assert!(!cleared(&cookies, &keys, "other.example", ip, now + 20));
        assert!(!cleared(
            &cookies,
            &keys,
            "shop.example",
            "198.51.100.1".parse().unwrap(),
            now
        ));
        assert!(!cleared(
            &cookies,
            &keys,
            "shop.example",
            ip,
            now + 10 + CLEARANCE_TTL + 1
        ));
        assert!(
            !cleared(&cookies, &keys[..1], "shop.example", ip, now),
            "unknown signer"
        );

        // Wrong work, expired challenge, other host, a clearance used as challenge.
        let wrong = work(&challenge, false);
        let ok = |n: &str, at: u64, host: &str| {
            solve(&a, &keys, &challenge, n, (host, ip, at)).is_some()
        };
        assert!(!ok(&wrong, now, "shop.example"));
        assert!(!ok(&nonce, now + CHALLENGE_TTL + 1, "shop.example"));
        assert!(!ok(&nonce, now, "other.example"));
        assert!(!ok("12a", now, "shop.example"));
        assert!(solve(&a, &keys, &clearance, &nonce, ("shop.example", ip, now)).is_none());
    }

    #[test]
    fn page_escapes_and_redirects_stay_local() {
        assert_eq!(return_path("/cart?x=1"), "/cart?x=1");
        assert_eq!(return_path("//evil.example/"), "/");
        assert_eq!(return_path("/\\evil.example"), "/");
        assert_eq!(return_path("https://evil.example"), "/");
        let (html, nonce) = page("a.b.c", "/x?\"><script>");
        assert!(html.contains("/x?&quot;&gt;&lt;script&gt;"));
        assert!(html.contains(&format!("nonce=\"{nonce}\"")));
        assert!(policy(&nonce).contains(&format!("'nonce-{nonce}'")));
        assert_eq!(leading_zero_bits(&[0, 0b0001_0000, 0xff]), 11);
    }

    #[test]
    fn accessible_fallback_enforces_dwell_time_honeypot_and_single_use() {
        let signer = signer();
        let keys = [signer.public_key().clone()];
        let ip: IpAddr = "203.0.113.42".parse().unwrap();
        let now = 1_700_000_000;
        let challenge = issue(&signer, "portal.example", ip, now);
        let (a, b) = accessible_prompt(&challenge).unwrap();
        let expected = (a + b).to_string();

        // Page embeds the accessible prompt and ARIA landmarks without external CAPTCHAs.
        let (html, _) = page(&challenge, "/checkout");
        assert!(html.contains(&format!("<strong>{a} + {b}</strong>")));
        assert!(html.contains(r#"aria-live="polite""#));
        assert!(html.contains(r#"name="mode" value="accessible""#));

        // Too fast (< ACCESSIBLE_MIN_WAIT_SECS) is rejected.
        assert!(
            solve_accessible(
                &signer,
                &keys,
                &challenge,
                &expected,
                "",
                ("portal.example", ip, now + 1),
            )
            .is_none()
        );
        // Filled honeypot is rejected.
        assert!(
            solve_accessible(
                &signer,
                &keys,
                &challenge,
                &expected,
                "https://spam.example",
                ("portal.example", ip, now + 5),
            )
            .is_none()
        );
        // Wrong answer is rejected.
        assert!(
            solve_accessible(
                &signer,
                &keys,
                &challenge,
                &(a + b + 1).to_string(),
                "",
                ("portal.example", ip, now + 5),
            )
            .is_none()
        );
        // Valid answer after dwell time grants a real clearance cookie.
        let (clearance, seed, exp) = solve_accessible(
            &signer,
            &keys,
            &challenge,
            &expected,
            "",
            ("portal.example", ip, now + ACCESSIBLE_MIN_WAIT_SECS),
        )
        .unwrap();
        assert!(cleared(
            &format!("{COOKIE}={clearance}"),
            &keys,
            "portal.example",
            ip,
            now + 10,
        ));
        // Single-use replay guard prevents reusing the same seed.
        let used = UsedChallenges::default();
        assert!(used.claim(&seed, exp, now + 2));
        assert!(!used.claim(&seed, exp, now + 3));
    }
}
