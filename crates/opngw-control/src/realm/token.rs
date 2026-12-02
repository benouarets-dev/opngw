//! Tokens of realms: ES256 keys, ID tokens and access tokens (JWT, RFC 9068).

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ring::rand::SystemRandom;
use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
use serde_json::{Value, json};

/// Lifetime of access tokens and ID tokens in seconds.
pub const ACCESS_TTL: i64 = 600;

/// A signing key.
pub struct SigningKey {
    /// Key id.
    pub kid: String,
    pair: EcdsaKeyPair,
}

impl std::fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SigningKey")
            .field("kid", &self.kid)
            .finish_non_exhaustive()
    }
}

/// A public key of a realm.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicKey {
    /// Key id.
    pub kid: String,
    /// X coordinate, base64url.
    pub x: String,
    /// Y coordinate, base64url.
    pub y: String,
}

impl PublicKey {
    /// The key as JWK.
    #[must_use]
    pub fn jwk(&self) -> Value {
        json!({ "kty": "EC", "crv": "P-256", "kid": self.kid, "x": self.x, "y": self.y,
            "alg": "ES256", "use": "sig" })
    }
}

/// A new key: PKCS#8 and public part.
///
/// # Errors
///
/// Returns an error if the system has no randomness.
pub fn generate() -> Result<(Vec<u8>, PublicKey), String> {
    let rng = SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
        .map_err(|_| "cannot generate a key".to_owned())?;
    let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &rng)
        .map_err(|e| e.to_string())?;
    // Uncompressed point: 0x04, X, Y.
    let point = pair.public_key().as_ref();
    let (x, y) = point
        .get(1..33)
        .zip(point.get(33..65))
        .ok_or("unexpected key")?;
    let kid = URL_SAFE_NO_PAD.encode(
        ring::digest::digest(&ring::digest::SHA256, point)
            .as_ref()
            .get(..12)
            .unwrap_or_default(),
    );
    let public = PublicKey {
        kid,
        x: URL_SAFE_NO_PAD.encode(x),
        y: URL_SAFE_NO_PAD.encode(y),
    };
    Ok((pkcs8.as_ref().to_vec(), public))
}

impl SigningKey {
    /// Loads a key.
    ///
    /// # Errors
    ///
    /// Returns an error if the bytes are not a P-256 key.
    pub fn from_pkcs8(kid: String, pkcs8: &[u8]) -> Result<Self, String> {
        let pair = EcdsaKeyPair::from_pkcs8(
            &ECDSA_P256_SHA256_FIXED_SIGNING,
            pkcs8,
            &SystemRandom::new(),
        )
        .map_err(|e| e.to_string())?;
        Ok(Self { kid, pair })
    }

    /// Signs claims as JWT of type `typ`.
    ///
    /// # Errors
    ///
    /// Returns an error if signing fails.
    pub fn sign(&self, typ: &str, claims: &Value) -> Result<String, String> {
        let header = json!({ "alg": "ES256", "typ": typ, "kid": self.kid });
        let message = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(header.to_string()),
            URL_SAFE_NO_PAD.encode(claims.to_string())
        );
        let signature = self
            .pair
            .sign(&SystemRandom::new(), message.as_bytes())
            .map_err(|e| e.to_string())?;
        Ok(format!("{message}.{}", URL_SAFE_NO_PAD.encode(signature)))
    }
}

/// `at_hash` of an ID token for an access token (left half of SHA-256).
#[must_use]
pub fn at_hash(access_token: &str) -> String {
    let digest = ring::digest::digest(&ring::digest::SHA256, access_token.as_bytes());
    URL_SAFE_NO_PAD.encode(digest.as_ref().get(..16).unwrap_or_default())
}

#[cfg(test)]
mod tests {
    use super::*;
    use opngw_identity::jwt;

    #[test]
    fn tokens_verify_with_the_published_key() {
        let (pkcs8, public) = generate().unwrap();
        let key = SigningKey::from_pkcs8(public.kid.clone(), &pkcs8).unwrap();
        let token = key
            .sign(
                "at+jwt",
                &json!({ "iss": "https://id", "aud": "api", "exp": 2000, "sub": "u" }),
            )
            .unwrap();
        let decoded = jwt::decode(&token).unwrap();
        assert_eq!(decoded.alg, "ES256");
        let keys: jwt::JwkSet = serde_json::from_value(json!({ "keys": [public.jwk()] })).unwrap();
        let jwk = jwt::select_key(&keys, decoded.kid.as_deref()).unwrap();
        jwt::verify_signature(&decoded, jwk).unwrap();
        let claims =
            jwt::validate_claims(&decoded, "https://id", &["api".to_owned()], 1000).unwrap();
        assert_eq!(claims.subject.as_deref(), Some("u"));
    }
}
