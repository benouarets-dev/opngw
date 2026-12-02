//! Signed identity header `X-Opngw-Identity` (PLAN §5.5): a short-lived JWS (EdDSA) that tells the
//! target who called it. Each gateway signs with its own Ed25519 key; the private key never leaves
//! the node, the public keys of all gateways are distributed as JWKS (ADR-0011).

use std::path::Path;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use opngw_core::auth::IdentityKey;
use ring::digest::{SHA256, digest};
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair};
use serde_json::{Value, json};

/// Lifetime of an identity token in seconds.
pub const TTL_SECS: u64 = 60;
/// Issuer of identity tokens.
pub const ISSUER: &str = "opngw";

/// Signing key of this gateway.
pub struct IdentitySigner {
    key: Ed25519KeyPair,
    public: IdentityKey,
}

impl std::fmt::Debug for IdentitySigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IdentitySigner")
            .field("kid", &self.public.kid)
            .finish_non_exhaustive()
    }
}

impl IdentitySigner {
    fn from_pkcs8(pkcs8: &[u8]) -> Result<Self, String> {
        let key = Ed25519KeyPair::from_pkcs8(pkcs8).map_err(|e| format!("identity key: {e}"))?;
        let public_key = key.public_key().as_ref();
        let kid =
            digest(&SHA256, public_key).as_ref()[..8]
                .iter()
                .fold(String::new(), |mut s, b| {
                    use std::fmt::Write;
                    let _ = write!(s, "{b:02x}");
                    s
                });
        let public = IdentityKey {
            kid,
            x: URL_SAFE_NO_PAD.encode(public_key),
        };
        Ok(Self { key, public })
    }

    /// Loads the PKCS#8 key or creates it (mode 0600) on first start.
    ///
    /// # Errors
    ///
    /// Returns an error if the file cannot be read, written or parsed.
    pub fn load_or_create(path: &Path) -> Result<Self, String> {
        if path.exists() {
            let pkcs8 = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
            return Self::from_pkcs8(&pkcs8);
        }
        let doc = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new())
            .map_err(|_| "cannot generate identity key".to_owned())?;
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        }
        write_private(path, doc.as_ref())?;
        Self::from_pkcs8(doc.as_ref())
    }

    /// Creates a key that lives only in memory (static mode without a key file).
    ///
    /// # Errors
    ///
    /// Returns an error if the random number generator fails.
    pub fn ephemeral() -> Result<Self, String> {
        let doc = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new())
            .map_err(|_| "cannot generate identity key".to_owned())?;
        Self::from_pkcs8(doc.as_ref())
    }

    /// Public key of this gateway.
    #[must_use]
    pub fn public_key(&self) -> &IdentityKey {
        &self.public
    }

    /// Signs claims as compact JWS (`alg: EdDSA`, `typ: opngw-identity+jwt`).
    #[must_use]
    pub fn sign(&self, claims: &Value) -> String {
        let header = json!({ "alg": "EdDSA", "typ": "opngw-identity+jwt", "kid": self.public.kid });
        let input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(header.to_string()),
            URL_SAFE_NO_PAD.encode(claims.to_string())
        );
        let signature = self.key.sign(input.as_bytes());
        format!("{input}.{}", URL_SAFE_NO_PAD.encode(signature.as_ref()))
    }
}

/// JWKS document (`/.well-known/opngw/jwks.json`) for a set of identity keys.
#[must_use]
pub fn jwks(keys: &[IdentityKey]) -> Value {
    json!({
        "keys": keys.iter().map(|k| json!({
            "kty": "OKP", "crv": "Ed25519", "use": "sig", "alg": "EdDSA", "kid": k.kid, "x": k.x,
        })).collect::<Vec<_>>()
    })
}

#[cfg(unix)]
fn write_private(path: &Path, bytes: &[u8]) -> Result<(), String> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    file.write_all(bytes)
        .map_err(|e| format!("{}: {e}", path.display()))
}

#[cfg(not(unix))]
fn write_private(path: &Path, bytes: &[u8]) -> Result<(), String> {
    std::fs::write(path, bytes).map_err(|e| format!("{}: {e}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::jwt::{JwkSet, decode, verify_signature};

    #[test]
    fn signed_tokens_verify_against_the_published_jwks() {
        let signer = IdentitySigner::ephemeral().unwrap();
        let token = signer.sign(&json!({ "iss": ISSUER, "sub": "k1" }));
        let set: JwkSet =
            serde_json::from_value(jwks(std::slice::from_ref(signer.public_key()))).unwrap();
        let t = decode(&token).unwrap();
        assert_eq!(t.kid.as_deref(), Some(signer.public_key().kid.as_str()));
        verify_signature(&t, &set.keys[0]).unwrap();
    }

    #[test]
    fn key_file_is_created_once() {
        let dir = std::env::temp_dir().join(format!("opngw-identity-{}", uuid::Uuid::now_v7()));
        let path = dir.join("identity.pk8");
        let a = IdentitySigner::load_or_create(&path).unwrap();
        let b = IdentitySigner::load_or_create(&path).unwrap();
        assert_eq!(a.public_key(), b.public_key());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
    }
}
