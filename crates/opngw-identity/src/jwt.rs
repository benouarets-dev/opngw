//! Validation of OAuth 2.0 access tokens in JWT format (RFC 7519, RFC 9068) with `ring`.
//!
//! Only RS256, ES256 and EdDSA are supported; `alg: none` and HMAC algorithms are always rejected,
//! because a gateway must never accept tokens it could not verify against a published key.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ring::signature::{
    ECDSA_P256_SHA256_FIXED, ED25519, RSA_PKCS1_2048_8192_SHA256, RsaPublicKeyComponents,
    UnparsedPublicKey,
};
use serde::Deserialize;
use serde_json::Value;

/// Clock skew tolerated for `exp` and `nbf`.
pub const LEEWAY_SECS: u64 = 60;

/// Why a token was rejected (logged and counted, never returned to the client in detail).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TokenError {
    /// Not three base64url parts or invalid JSON.
    #[error("malformed token")]
    Malformed,
    /// Algorithm not allowed for the directory.
    #[error("algorithm not allowed")]
    Algorithm,
    /// No matching key in the JWKS.
    #[error("unknown key")]
    UnknownKey,
    /// Signature does not verify.
    #[error("invalid signature")]
    Signature,
    /// `iss` does not match.
    #[error("wrong issuer")]
    Issuer,
    /// `aud` does not contain an accepted audience.
    #[error("wrong audience")]
    Audience,
    /// Expired, not yet valid or missing `exp`.
    #[error("token expired or not yet valid")]
    Lifetime,
    /// The JWKS could not be loaded.
    #[error("key set unavailable")]
    KeysUnavailable,
}

/// A JSON Web Key (public parts only).
#[derive(Debug, Clone, Deserialize)]
pub struct Jwk {
    /// Key type: `RSA`, `EC`, `OKP`.
    pub kty: String,
    /// Key id.
    pub kid: Option<String>,
    /// Intended use (`sig`).
    #[serde(rename = "use")]
    pub use_: Option<String>,
    /// RSA modulus.
    pub n: Option<String>,
    /// RSA exponent.
    pub e: Option<String>,
    /// Curve (`P-256`, `Ed25519`).
    pub crv: Option<String>,
    /// EC/OKP x coordinate or public key.
    pub x: Option<String>,
    /// EC y coordinate.
    pub y: Option<String>,
}

/// A JSON Web Key Set.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct JwkSet {
    /// Keys.
    pub keys: Vec<Jwk>,
}

/// Header and claims of a token, before signature verification.
#[derive(Debug)]
pub struct Unverified<'a> {
    /// `alg` header parameter.
    pub alg: String,
    /// `kid` header parameter.
    pub kid: Option<String>,
    signing_input: &'a str,
    signature: Vec<u8>,
    claims: Value,
}

/// Splits and decodes a compact JWS.
///
/// # Errors
///
/// Returns [`TokenError::Malformed`] if the token is not a compact JWS with JSON header and claims.
pub fn decode(token: &str) -> Result<Unverified<'_>, TokenError> {
    let mut parts = token.split('.');
    let (Some(h), Some(c), Some(s), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(TokenError::Malformed);
    };
    let b64 = |part: &str| {
        URL_SAFE_NO_PAD
            .decode(part)
            .map_err(|_| TokenError::Malformed)
    };
    let header: Value = serde_json::from_slice(&b64(h)?).map_err(|_| TokenError::Malformed)?;
    let claims: Value = serde_json::from_slice(&b64(c)?).map_err(|_| TokenError::Malformed)?;
    if !claims.is_object() {
        return Err(TokenError::Malformed);
    }
    Ok(Unverified {
        alg: header["alg"]
            .as_str()
            .ok_or(TokenError::Malformed)?
            .to_owned(),
        kid: header["kid"].as_str().map(str::to_owned),
        signing_input: &token[..h.len() + 1 + c.len()],
        signature: b64(s)?,
        claims,
    })
}

/// Picks the key for a token: by `kid`, or the only signature key if the token has no `kid`.
#[must_use]
pub fn select_key<'k>(keys: &'k JwkSet, kid: Option<&str>) -> Option<&'k Jwk> {
    let usable = keys
        .keys
        .iter()
        .filter(|k| k.use_.as_deref().is_none_or(|u| u == "sig"));
    if let Some(kid) = kid {
        return usable.into_iter().find(|k| k.kid.as_deref() == Some(kid));
    }
    let candidates: Vec<&Jwk> = usable.collect();
    (candidates.len() == 1).then(|| candidates[0])
}

fn decode_b64(value: Option<&String>) -> Result<Vec<u8>, TokenError> {
    value
        .and_then(|v| URL_SAFE_NO_PAD.decode(v).ok())
        .ok_or(TokenError::UnknownKey)
}

/// Verifies the signature of `token` with `key`.
///
/// # Errors
///
/// Returns an error if the key type does not fit the algorithm or the signature is invalid.
pub fn verify_signature(token: &Unverified<'_>, key: &Jwk) -> Result<(), TokenError> {
    let message = token.signing_input.as_bytes();
    let result = match (token.alg.as_str(), key.kty.as_str(), key.crv.as_deref()) {
        ("RS256", "RSA", _) => {
            let components = RsaPublicKeyComponents {
                n: decode_b64(key.n.as_ref())?,
                e: decode_b64(key.e.as_ref())?,
            };
            components.verify(&RSA_PKCS1_2048_8192_SHA256, message, &token.signature)
        }
        ("ES256", "EC", Some("P-256")) => {
            let mut point = vec![0x04];
            point.extend(decode_b64(key.x.as_ref())?);
            point.extend(decode_b64(key.y.as_ref())?);
            UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, point)
                .verify(message, &token.signature)
        }
        ("EdDSA", "OKP", Some("Ed25519")) => {
            UnparsedPublicKey::new(&ED25519, decode_b64(key.x.as_ref())?)
                .verify(message, &token.signature)
        }
        _ => return Err(TokenError::UnknownKey),
    };
    result.map_err(|_| TokenError::Signature)
}

impl Unverified<'_> {
    /// Claims (not trustworthy before [`verify_signature`] succeeded).
    #[must_use]
    pub const fn claims(&self) -> &Value {
        &self.claims
    }
}

/// Validated claims that matter to the gateway.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Claims {
    /// `sub`.
    pub subject: Option<String>,
    /// `client_id` or `azp`.
    pub client_id: Option<String>,
    /// Scopes from `scope` (space separated) or `scp` (string or array).
    pub scopes: Vec<String>,
    /// `permissions` (array).
    pub permissions: Vec<String>,
    /// `org_id`.
    pub organization: Option<String>,
}

/// The strings of an array.
pub(crate) fn strings(value: &Value) -> Vec<String> {
    value.as_array().map_or_else(Vec::new, |list| {
        list.iter()
            .filter_map(Value::as_str)
            .map(str::to_owned)
            .collect()
    })
}

/// Checks issuer, audience and lifetime and extracts subject, client and scopes.
///
/// # Errors
///
/// Returns the first failing check.
pub fn validate_claims(
    token: &Unverified<'_>,
    issuer: &str,
    audiences: &[String],
    now: u64,
) -> Result<Claims, TokenError> {
    let c = &token.claims;
    if c["iss"].as_str() != Some(issuer) {
        return Err(TokenError::Issuer);
    }
    let aud_ok = match &c["aud"] {
        Value::String(a) => audiences.contains(a),
        Value::Array(list) => list
            .iter()
            .filter_map(Value::as_str)
            .any(|a| audiences.iter().any(|x| x == a)),
        _ => false,
    };
    if !aud_ok {
        return Err(TokenError::Audience);
    }
    let exp = c["exp"].as_u64().ok_or(TokenError::Lifetime)?;
    if now > exp + LEEWAY_SECS || c["nbf"].as_u64().is_some_and(|nbf| nbf > now + LEEWAY_SECS) {
        return Err(TokenError::Lifetime);
    }
    let scopes = match (&c["scope"], &c["scp"]) {
        (Value::String(s), _) | (_, Value::String(s)) => {
            s.split_whitespace().map(str::to_owned).collect()
        }
        (_, Value::Array(_)) => strings(&c["scp"]),
        _ => Vec::new(),
    };
    let text = |name: &str| c[name].as_str().map(str::to_owned);
    Ok(Claims {
        subject: text("sub"),
        client_id: text("client_id").or_else(|| text("azp")),
        permissions: strings(&c["permissions"]),
        organization: text("org_id"),
        scopes,
    })
}

/// Key and token helpers for tests (feature `test-util`).
#[cfg(any(test, feature = "test-util"))]
#[allow(
    missing_docs,
    clippy::unwrap_used,
    clippy::must_use_candidate,
    clippy::missing_panics_doc
)]
pub mod test_util {
    use base64::Engine;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use ring::rand::SystemRandom;
    use ring::signature::{Ed25519KeyPair, KeyPair};
    use serde_json::Value;

    use super::Jwk;

    pub fn b64(bytes: &[u8]) -> String {
        URL_SAFE_NO_PAD.encode(bytes)
    }

    /// Ed25519 key pair and its JWK for tests.
    pub fn ed25519(kid: &str) -> (Ed25519KeyPair, Jwk) {
        let doc = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        let key = Ed25519KeyPair::from_pkcs8(doc.as_ref()).unwrap();
        let jwk = Jwk {
            kty: "OKP".into(),
            kid: Some(kid.into()),
            use_: Some("sig".into()),
            n: None,
            e: None,
            crv: Some("Ed25519".into()),
            x: Some(b64(key.public_key().as_ref())),
            y: None,
        };
        (key, jwk)
    }

    pub fn sign_ed25519(key: &Ed25519KeyPair, kid: &str, claims: &Value) -> String {
        let header = b64(serde_json::json!({ "alg": "EdDSA", "kid": kid })
            .to_string()
            .as_bytes());
        let body = b64(claims.to_string().as_bytes());
        let input = format!("{header}.{body}");
        format!("{input}.{}", b64(key.sign(input.as_bytes()).as_ref()))
    }
}

#[cfg(test)]
mod tests {
    use ring::rand::SystemRandom;
    use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
    use serde_json::Value;

    use super::test_util::{b64, ed25519, sign_ed25519};
    use super::{Jwk, JwkSet, TokenError, decode, select_key, validate_claims, verify_signature};

    fn claims(now: u64) -> Value {
        serde_json::json!({
            "iss": "https://idp.example/", "aud": ["api://users", "other"], "sub": "u1",
            "azp": "cli", "exp": now + 300, "scope": "users.read users.write"
        })
    }

    const NOW: u64 = 1_800_000_000;

    #[test]
    fn eddsa_roundtrip_and_claims() {
        let (key, jwk) = ed25519("k1");
        let token = sign_ed25519(&key, "k1", &claims(NOW));
        let t = decode(&token).unwrap();
        let set = JwkSet { keys: vec![jwk] };
        verify_signature(&t, select_key(&set, t.kid.as_deref()).unwrap()).unwrap();
        let c = validate_claims(&t, "https://idp.example/", &["api://users".into()], NOW).unwrap();
        assert_eq!(c.subject.as_deref(), Some("u1"));
        assert_eq!(c.client_id.as_deref(), Some("cli"));
        assert_eq!(c.scopes, ["users.read", "users.write"]);
    }

    #[test]
    fn es256_roundtrip() {
        let rng = SystemRandom::new();
        let doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
        let key =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, doc.as_ref(), &rng).unwrap();
        let public = key.public_key().as_ref();
        let jwk = Jwk {
            kty: "EC".into(),
            kid: Some("e1".into()),
            use_: None,
            n: None,
            e: None,
            crv: Some("P-256".into()),
            x: Some(b64(&public[1..33])),
            y: Some(b64(&public[33..65])),
        };
        let header = b64(br#"{"alg":"ES256","kid":"e1"}"#);
        let input = format!("{header}.{}", b64(claims(NOW).to_string().as_bytes()));
        let token = format!(
            "{input}.{}",
            b64(key.sign(&rng, input.as_bytes()).unwrap().as_ref())
        );
        let t = decode(&token).unwrap();
        verify_signature(&t, &jwk).unwrap();
    }

    #[test]
    fn rejects_tampering_wrong_claims_and_alg_none() {
        let (key, jwk) = ed25519("k1");
        let token = sign_ed25519(&key, "k1", &claims(NOW));
        let mut forged = token.clone();
        forged.replace_range(forged.len() - 4.., "AAAA");
        assert_eq!(
            verify_signature(&decode(&forged).unwrap(), &jwk),
            Err(TokenError::Signature)
        );

        let t = decode(&token).unwrap();
        assert_eq!(
            validate_claims(&t, "https://evil/", &["api://users".into()], NOW).unwrap_err(),
            TokenError::Issuer
        );
        assert_eq!(
            validate_claims(&t, "https://idp.example/", &["api://x".into()], NOW).unwrap_err(),
            TokenError::Audience
        );
        assert_eq!(
            validate_claims(
                &t,
                "https://idp.example/",
                &["api://users".into()],
                NOW + 400
            )
            .unwrap_err(),
            TokenError::Lifetime
        );

        let none = format!(
            "{}.{}.",
            b64(br#"{"alg":"none"}"#),
            b64(claims(NOW).to_string().as_bytes())
        );
        let t = decode(&none).unwrap();
        assert_eq!(verify_signature(&t, &jwk), Err(TokenError::UnknownKey));
        assert!(matches!(decode("a.b"), Err(TokenError::Malformed)));
    }

    #[test]
    fn key_selection() {
        let (_, a) = ed25519("a");
        let (_, b) = ed25519("b");
        let set = JwkSet { keys: vec![a, b] };
        assert_eq!(
            select_key(&set, Some("b")).unwrap().kid.as_deref(),
            Some("b")
        );
        assert!(select_key(&set, None).is_none(), "ambiguous without kid");
        assert!(select_key(&set, Some("c")).is_none());
    }
}
