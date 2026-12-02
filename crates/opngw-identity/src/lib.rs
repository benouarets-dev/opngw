//! JWS verification for opngw (PLAN §5.4, §5.5, ADR-0011).
//!
//! - [`jwt`]: decoding and signature verification of compact JWS (RS256, ES256, EdDSA), used by the
//!   gateway for OAuth access tokens.
//! - [`verify`]: the **reference verifier** for targets: checks an `X-Opngw-Identity` header against
//!   the JWKS published by every gateway at `/.well-known/opngw/jwks.json`.
//!
//! ```no_run
//! use opngw_identity::{jwt::JwkSet, verify};
//! # fn handler(header: &str, jwks_json: &str, pool_id: &str) -> Result<(), Box<dyn std::error::Error>> {
//! // Fetch and cache the JWKS from any gateway (refresh every few minutes and on unknown `kid`).
//! let jwks: JwkSet = serde_json::from_str(jwks_json)?;
//! let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.as_secs();
//! let identity = verify(header, &jwks, pool_id, now)?;
//! if !identity.scopes.iter().any(|s| s == "users:read") {
//!     // 403
//! }
//! # Ok(())
//! # }
//! ```

pub mod jwt;

use self::jwt::{JwkSet, decode, select_key, verify_signature};

/// Issuer of identity tokens.
pub const ISSUER: &str = "opngw";
/// Media type in the JWS header of identity tokens.
pub const TOKEN_TYPE: &str = "opngw-identity+jwt";
/// Clock skew tolerated between gateway and target.
pub const LEEWAY_SECS: u64 = 5;

/// Why an identity header was rejected.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum VerifyError {
    /// Not a valid compact JWS or not an identity token.
    #[error("malformed identity token")]
    Malformed,
    /// No gateway key with this `kid` in the JWKS (refresh the JWKS once, then reject).
    #[error("unknown signing key")]
    UnknownKey,
    /// Signature, issuer or audience do not match.
    #[error("invalid identity token")]
    Invalid,
    /// Expired or issued in the future.
    #[error("identity token expired")]
    Expired,
}

/// The caller as authenticated by the gateway.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Identity {
    /// `key:<id>` for API keys, `sub` (or client id) for OAuth tokens.
    pub subject: String,
    /// Tenant of the route.
    pub tenant: Option<String>,
    /// `api_key` or `oauth`.
    pub auth_method: String,
    /// API key id.
    pub key_id: Option<String>,
    /// OAuth client id.
    pub client_id: Option<String>,
    /// Issuer of the OAuth token; `subject` is unique per issuer only.
    pub issuer: Option<String>,
    /// Organization of the directory the token is for.
    pub organization: Option<String>,
    /// Permissions of the person.
    pub permissions: Vec<String>,
    /// Granted scopes.
    pub scopes: Vec<String>,
    /// Request id (same as `X-Request-Id`).
    pub request_id: Option<String>,
    /// Token id (`jti`), usable for replay detection.
    pub token_id: Option<String>,
}

/// Verifies an `X-Opngw-Identity` header.
///
/// `audience` is the id of the target pool the target belongs to (shown in the console); tokens for
/// other pools are rejected, so a token captured at one target cannot be replayed at another.
///
/// # Errors
///
/// Returns why the token is not acceptable.
pub fn verify(
    token: &str,
    jwks: &JwkSet,
    audience: &str,
    now: u64,
) -> Result<Identity, VerifyError> {
    let token = decode(token.trim()).map_err(|_| VerifyError::Malformed)?;
    if token.alg != "EdDSA" {
        return Err(VerifyError::Malformed);
    }
    let key = select_key(jwks, token.kid.as_deref()).ok_or(VerifyError::UnknownKey)?;
    verify_signature(&token, key).map_err(|_| VerifyError::Invalid)?;
    let c = token.claims();
    if c["iss"].as_str() != Some(ISSUER) || c["aud"].as_str() != Some(audience) {
        return Err(VerifyError::Invalid);
    }
    let (Some(iat), Some(exp)) = (c["iat"].as_u64(), c["exp"].as_u64()) else {
        return Err(VerifyError::Malformed);
    };
    if now > exp + LEEWAY_SECS || iat > now + LEEWAY_SECS {
        return Err(VerifyError::Expired);
    }
    let text = |name: &str| c[name].as_str().map(str::to_owned);
    Ok(Identity {
        subject: text("sub").ok_or(VerifyError::Malformed)?,
        tenant: text("tenant"),
        auth_method: text("auth_method").ok_or(VerifyError::Malformed)?,
        key_id: text("key_id"),
        client_id: text("client_id"),
        issuer: text("issuer"),
        organization: text("organization"),
        permissions: jwt::strings(&c["permissions"]),
        scopes: jwt::strings(&c["scopes"]),
        request_id: text("request_id"),
        token_id: text("jti"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use jwt::test_util::{ed25519, sign_ed25519};
    use serde_json::json;

    const NOW: u64 = 1_800_000_000;

    fn token(aud: &str, iat: u64) -> (String, JwkSet) {
        let (key, jwk) = ed25519("gw1");
        let claims = json!({
            "iss": "opngw", "aud": aud, "sub": "key:abc", "tenant": "t1", "auth_method": "api_key",
            "key_id": "abc", "scopes": ["users:read"], "iat": iat, "exp": iat + 60, "jti": "j1",
            "request_id": "r1"
        });
        (
            sign_ed25519(&key, "gw1", &claims),
            JwkSet { keys: vec![jwk] },
        )
    }

    #[test]
    fn accepts_valid_tokens() {
        let (t, jwks) = token("pool-1", NOW);
        let id = verify(&t, &jwks, "pool-1", NOW + 10).unwrap();
        assert_eq!(id.subject, "key:abc");
        assert_eq!(id.scopes, ["users:read"]);
        assert_eq!(id.request_id.as_deref(), Some("r1"));
    }

    #[test]
    fn rejects_other_audiences_expired_and_unknown_keys() {
        let (t, jwks) = token("pool-1", NOW);
        assert_eq!(verify(&t, &jwks, "pool-2", NOW), Err(VerifyError::Invalid));
        assert_eq!(
            verify(&t, &jwks, "pool-1", NOW + 120),
            Err(VerifyError::Expired)
        );
        let (_, other) = token("pool-1", NOW);
        assert_eq!(verify(&t, &other, "pool-1", NOW), Err(VerifyError::Invalid));
        assert_eq!(
            verify(&t, &JwkSet::default(), "pool-1", NOW),
            Err(VerifyError::UnknownKey)
        );
        assert_eq!(
            verify("garbage", &jwks, "pool-1", NOW),
            Err(VerifyError::Malformed)
        );
    }
}
