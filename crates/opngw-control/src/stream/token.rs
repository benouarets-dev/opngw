//! Signed playback tokens (ADR-0131 §6): RS256 JWTs like Cloudflare Stream's. Keys are RSA 2048
//! (generated with the `rsa` crate as DKIM keys are, signed and verified with ring). A token
//! carries `sub` (the video), `kid`, `exp`, optional `nbf`, `downloadable` and up to five
//! `accessRules`.

use std::net::IpAddr;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use ring::rand::SystemRandom;
use ring::signature::{
    RSA_PKCS1_2048_8192_SHA256, RSA_PKCS1_SHA256, RsaKeyPair, RsaPublicKeyComponents,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

/// Longest lifetime of a token (Cloudflare's 24 hours).
pub const MAX_SECONDS: i64 = 24 * 3600;
/// Lifetime of a token without `exp`.
pub const DEFAULT_SECONDS: i64 = 3600;
/// Most access rules of a token.
pub const MAX_RULES: usize = 5;

/// A new key: the PKCS#8 private key, the public modulus and exponent (base64url) and the
/// answers Cloudflare gives once (`pem` and `jwk`, both base64).
pub struct NewKey {
    pub pkcs8: Vec<u8>,
    pub n: String,
    pub e: String,
    pub pem: String,
    pub jwk: String,
}

impl std::fmt::Debug for NewKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NewKey")
            .field("n", &self.n)
            .finish_non_exhaustive()
    }
}

/// Generates a key with the id `kid`. Takes a moment; call it outside the async executor.
///
/// # Errors
///
/// The key could not be generated or encoded.
pub fn generate(kid: &str) -> Result<NewKey, String> {
    let key = crate::email::dkim::generate()?;
    let pkcs8 = key.private_pkcs8.as_bytes().to_vec();
    let parts = rsa_parts(&pkcs8).ok_or("the generated key cannot be read")?;
    let b64 = |bytes: &[u8]| URL_SAFE_NO_PAD.encode(strip_zeros(bytes));
    let jwk = json!({
        "kty": "RSA", "kid": kid, "alg": "RS256", "use": "sig",
        "n": b64(parts[0]), "e": b64(parts[1]), "d": b64(parts[2]),
        "p": b64(parts[3]), "q": b64(parts[4]), "dp": b64(parts[5]),
        "dq": b64(parts[6]), "qi": b64(parts[7]),
    });
    let pem = format!(
        "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
        STANDARD
            .encode(&pkcs8)
            .as_bytes()
            .chunks(64)
            .map(|c| String::from_utf8_lossy(c).into_owned())
            .collect::<Vec<_>>()
            .join("\n")
    );
    Ok(NewKey {
        n: b64(parts[0]),
        e: b64(parts[1]),
        pem: STANDARD.encode(pem),
        jwk: STANDARD.encode(jwk.to_string()),
        pkcs8,
    })
}

fn strip_zeros(bytes: &[u8]) -> &[u8] {
    let start = bytes
        .iter()
        .position(|b| *b != 0)
        .unwrap_or(bytes.len().saturating_sub(1));
    &bytes[start..]
}

/// One DER element: tag, content and what follows.
fn tlv(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = input.split_first()?;
    let (&first, rest) = rest.split_first()?;
    let (len, rest) = if first < 0x80 {
        (usize::from(first), rest)
    } else {
        let count = usize::from(first & 0x7f);
        if count == 0 || count > 4 || rest.len() < count {
            return None;
        }
        let len = rest[..count]
            .iter()
            .fold(0usize, |acc, b| (acc << 8) | usize::from(*b));
        (len, &rest[count..])
    };
    (rest.len() >= len).then(|| (tag, &rest[..len], &rest[len..]))
}

/// The integers of an RSA private key (n, e, d, p, q, dp, dq, qi) from PKCS#8 or PKCS#1 DER.
fn rsa_parts(der: &[u8]) -> Option<Vec<&[u8]>> {
    let (tag, body, _) = tlv(der)?;
    if tag != 0x30 {
        return None;
    }
    let (_, _, rest) = tlv(body)?; // version
    let (tag, inner, after) = tlv(rest)?;
    let pkcs1 = if tag == 0x30 && inner.first() == Some(&0x06) {
        // PKCS#8: AlgorithmIdentifier, then the PKCS#1 key in an OCTET STRING.
        let (tag, octets, _) = tlv(after)?;
        if tag != 0x04 {
            return None;
        }
        octets
    } else {
        der
    };
    let (_, body, _) = tlv(pkcs1)?;
    let (_, _, mut rest) = tlv(body)?; // version
    let mut parts = Vec::with_capacity(8);
    for _ in 0..8 {
        let (tag, value, next) = tlv(rest)?;
        if tag != 0x02 {
            return None;
        }
        parts.push(value);
        rest = next;
    }
    Some(parts)
}

/// A private key for signing from Cloudflare's `pem` (base64 of a PEM, or the PEM itself; PKCS#8
/// or PKCS#1).
///
/// # Errors
///
/// The key cannot be read.
pub fn key_from_pem(pem: &str) -> Result<RsaKeyPair, String> {
    let text = if pem.contains("-----BEGIN") {
        pem.to_owned()
    } else {
        STANDARD
            .decode(pem.trim())
            .ok()
            .and_then(|b| String::from_utf8(b).ok())
            .ok_or("pem must be a base64-encoded PEM private key")?
    };
    let pkcs1 = text.contains("RSA PRIVATE KEY");
    let body: String = text
        .lines()
        .filter(|l| !l.starts_with("-----"))
        .map(str::trim)
        .collect();
    let der = STANDARD
        .decode(body)
        .map_err(|_| "pem must be a PEM private key")?;
    if pkcs1 {
        RsaKeyPair::from_der(&der).map_err(|e| format!("the key is not an RSA key: {e}"))
    } else {
        RsaKeyPair::from_pkcs8(&der).map_err(|e| format!("the key is not an RSA key: {e}"))
    }
}

/// An access rule (Cloudflare's).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccessRule {
    #[serde(rename = "type")]
    pub kind: String,
    pub action: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub country: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ip: Vec<String>,
}

impl AccessRule {
    fn validate(&self) -> Result<(), String> {
        if !matches!(self.action.as_str(), "allow" | "block") {
            return Err("accessRules: action must be allow or block".into());
        }
        match self.kind.as_str() {
            "any" => Ok(()),
            "ip.src" => {
                if self.ip.is_empty() || self.ip.iter().any(|c| cidr(c).is_none()) {
                    return Err("accessRules: ip.src needs ip with addresses or CIDRs".into());
                }
                Ok(())
            }
            "ip.geoip.country" => {
                if self.country.is_empty()
                    || self
                        .country
                        .iter()
                        .any(|c| c.len() != 2 || !c.bytes().all(|b| b.is_ascii_alphabetic()))
                {
                    return Err("accessRules: ip.geoip.country needs two-letter countries".into());
                }
                Ok(())
            }
            other => Err(format!("accessRules: unknown type {other:?}")),
        }
    }

    fn matches(&self, ip: Option<IpAddr>, country: Option<&str>) -> bool {
        match self.kind.as_str() {
            "any" => true,
            "ip.src" => ip.is_some_and(|ip| {
                self.ip
                    .iter()
                    .filter_map(|c| cidr(c))
                    .any(|(net, bits)| in_network(ip, net, bits))
            }),
            "ip.geoip.country" => country.is_some_and(|country| {
                self.country.iter().any(|c| c.eq_ignore_ascii_case(country))
            }),
            _ => false,
        }
    }
}

fn cidr(text: &str) -> Option<(IpAddr, u8)> {
    let (addr, bits) = text
        .split_once('/')
        .map_or((text, None), |(a, b)| (a, Some(b)));
    let addr: IpAddr = addr.parse().ok()?;
    let max = if addr.is_ipv4() { 32 } else { 128 };
    let bits = bits.map_or(Some(max), |b| b.parse::<u8>().ok())?;
    (bits <= max).then_some((addr, bits))
}

fn in_network(ip: IpAddr, net: IpAddr, bits: u8) -> bool {
    match (ip, net) {
        (IpAddr::V4(a), IpAddr::V4(b)) => {
            let mask = if bits == 0 {
                0
            } else {
                u32::MAX << (32 - u32::from(bits))
            };
            u32::from(a) & mask == u32::from(b) & mask
        }
        (IpAddr::V6(a), IpAddr::V6(b)) => {
            let mask = if bits == 0 {
                0
            } else {
                u128::MAX << (128 - u32::from(bits))
            };
            u128::from(a) & mask == u128::from(b) & mask
        }
        (IpAddr::V6(a), IpAddr::V4(_)) => a
            .to_ipv4_mapped()
            .is_some_and(|a| in_network(IpAddr::V4(a), net, bits)),
        _ => false,
    }
}

/// What a token may carry besides the video and key.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Claims {
    pub sub: String,
    pub kid: String,
    pub exp: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nbf: Option<i64>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub downloadable: bool,
    #[serde(default, rename = "accessRules", skip_serializing_if = "Vec::is_empty")]
    pub access_rules: Vec<AccessRule>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flags: Option<Value>,
}

impl Claims {
    /// Checks the limits (at most 24 hours ahead, at most five valid rules).
    ///
    /// # Errors
    ///
    /// Returns what is wrong.
    pub fn validate(&self, now: i64) -> Result<(), String> {
        if self.exp <= now || self.exp > now + MAX_SECONDS + 60 {
            return Err("exp must be in the future and at most 24 hours ahead".into());
        }
        if self.nbf.is_some_and(|nbf| nbf >= self.exp) {
            return Err("nbf must be before exp".into());
        }
        if self.access_rules.len() > MAX_RULES {
            return Err(format!("accessRules has at most {MAX_RULES} rules"));
        }
        self.access_rules.iter().try_for_each(AccessRule::validate)
    }

    /// Whether the rules let `ip` from `country` in: the first rule that matches decides;
    /// without a match the token is accepted.
    #[must_use]
    pub fn allows(&self, ip: Option<IpAddr>, country: Option<&str>) -> bool {
        self.access_rules
            .iter()
            .find(|r| r.matches(ip, country))
            .is_none_or(|r| r.action == "allow")
    }
}

/// Signs `claims` with `key` (RS256, `kid` in the header).
///
/// # Errors
///
/// The signature failed.
pub fn sign(key: &RsaKeyPair, claims: &Claims) -> Result<String, String> {
    let header = URL_SAFE_NO_PAD.encode(json!({ "alg": "RS256", "kid": claims.kid }).to_string());
    let payload = URL_SAFE_NO_PAD.encode(serde_json::to_vec(claims).map_err(|e| e.to_string())?);
    let input = format!("{header}.{payload}");
    let mut signature = vec![0; key.public().modulus_len()];
    key.sign(
        &RSA_PKCS1_SHA256,
        &SystemRandom::new(),
        input.as_bytes(),
        &mut signature,
    )
    .map_err(|_| "signing failed".to_owned())?;
    Ok(format!("{input}.{}", URL_SAFE_NO_PAD.encode(signature)))
}

/// The key id of a token (unverified), to look the key up.
#[must_use]
pub fn kid_of(token: &str) -> Option<String> {
    let header = token.split('.').next()?;
    let header: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(header).ok()?).ok()?;
    if header.get("alg").and_then(Value::as_str) != Some("RS256") {
        return None;
    }
    header.get("kid").and_then(Value::as_str).map(str::to_owned)
}

/// Verifies a token with the public key (`n`, `e` base64url) and returns its claims if the
/// signature is valid and `now` is within `nbf`–`exp`.
#[must_use]
pub fn verify(token: &str, n: &str, e: &str, now: i64) -> Option<Claims> {
    let (input, signature) = token.rsplit_once('.')?;
    let (_, payload) = input.split_once('.')?;
    let n = URL_SAFE_NO_PAD.decode(n).ok()?;
    let e = URL_SAFE_NO_PAD.decode(e).ok()?;
    let signature = URL_SAFE_NO_PAD.decode(signature).ok()?;
    RsaPublicKeyComponents { n: &n, e: &e }
        .verify(&RSA_PKCS1_2048_8192_SHA256, input.as_bytes(), &signature)
        .ok()?;
    let claims: Claims = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).ok()?).ok()?;
    (claims.exp > now && claims.nbf.is_none_or(|nbf| nbf <= now)).then_some(claims)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens_are_signed_verified_and_limited() {
        let key = generate("0123456789abcdef0123456789abcdef").unwrap();
        let pair = RsaKeyPair::from_pkcs8(&key.pkcs8).unwrap();
        let now = 1_800_000_000;
        let claims = Claims {
            sub: "a".repeat(32),
            kid: "0123456789abcdef0123456789abcdef".into(),
            exp: now + 60,
            nbf: Some(now - 60),
            downloadable: true,
            access_rules: vec![
                AccessRule {
                    kind: "ip.src".into(),
                    action: "allow".into(),
                    country: vec![],
                    ip: vec!["10.0.0.0/8".into()],
                },
                AccessRule {
                    kind: "any".into(),
                    action: "block".into(),
                    country: vec![],
                    ip: vec![],
                },
            ],
            flags: None,
        };
        claims.validate(now).unwrap();
        let token = sign(&pair, &claims).unwrap();
        assert_eq!(kid_of(&token).as_deref(), Some(claims.kid.as_str()));
        let back = verify(&token, &key.n, &key.e, now).unwrap();
        assert_eq!(back, claims);
        assert!(back.allows(Some("10.1.2.3".parse().unwrap()), None));
        assert!(!back.allows(Some("192.0.2.1".parse().unwrap()), None));
        assert!(verify(&token, &key.n, &key.e, now + 61).is_none());
        assert!(verify(&token, &key.n, &key.e, now - 120).is_none());
        let mut forged = token.clone();
        forged.replace_range(forged.len() - 4.., "AAAA");
        assert!(verify(&forged, &key.n, &key.e, now).is_none());
        // The key given back once signs as well (Cloudflare's base64 PEM).
        let again = key_from_pem(&key.pem).unwrap();
        let token = sign(&again, &claims).unwrap();
        assert!(verify(&token, &key.n, &key.e, now).is_some());
        let jwk: Value = serde_json::from_slice(&STANDARD.decode(&key.jwk).unwrap()).unwrap();
        assert_eq!(jwk["n"], key.n);
        assert_eq!(jwk["kty"], "RSA");
        // Limits.
        assert!(
            Claims {
                exp: now + MAX_SECONDS + 3600,
                ..claims.clone()
            }
            .validate(now)
            .is_err()
        );
        assert!(
            Claims {
                access_rules: vec![claims.access_rules[1].clone(); 6],
                ..claims.clone()
            }
            .validate(now)
            .is_err()
        );
    }

    #[test]
    fn countries_match_case_insensitively() {
        let claims = Claims {
            access_rules: vec![AccessRule {
                kind: "ip.geoip.country".into(),
                action: "block".into(),
                country: vec!["DE".into()],
                ip: vec![],
            }],
            ..Claims::default()
        };
        assert!(!claims.allows(None, Some("de")));
        assert!(claims.allows(None, Some("US")));
        assert!(claims.allows(None, None));
    }
}
