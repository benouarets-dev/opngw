//! Authentication building blocks: random tokens, passkey ceremonies, session cookies.
//!
//! Sessions are issued by the control plane (ADR-0009); the console only relays the cookie.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ring::digest::{SHA256, digest};
use ring::rand::{SecureRandom, SystemRandom};
use uuid::Uuid;
use webauthn_rs::prelude::{PasskeyAuthentication, PasskeyRegistration};

/// Name of the session cookie. `__Host-` binds it to the exact origin, `Secure` and `Path=/`.
pub const SESSION_COOKIE: &str = "__Host-opngw_session";

/// Lifetime of a pending WebAuthn ceremony.
const CEREMONY_TTL: Duration = Duration::from_secs(300);
/// Upper bound of pending ceremonies (unauthenticated endpoints must not grow memory without limit).
const MAX_CEREMONIES: usize = 10_000;

/// A random secret (session, invitation or setup token) and the hash that is stored.
#[derive(Debug)]
pub struct Token {
    /// Value handed to the client exactly once.
    pub secret: String,
    /// SHA-256 of the secret.
    pub hash: Vec<u8>,
}

impl Token {
    /// Generates 256 bits of randomness.
    ///
    /// # Panics
    ///
    /// Panics if the operating system's random number generator fails.
    #[must_use]
    pub fn generate() -> Self {
        let mut bytes = [0u8; 32];
        #[allow(clippy::expect_used)] // no secure fallback exists; the process must not continue
        SystemRandom::new()
            .fill(&mut bytes)
            .expect("system random number generator failed");
        let secret = URL_SAFE_NO_PAD.encode(bytes);
        let hash = hash_token(&secret);
        Self { secret, hash }
    }
}

/// SHA-256 of a token (tokens carry 256 bits of entropy, so a fast hash is sufficient).
#[must_use]
pub fn hash_token(secret: &str) -> Vec<u8> {
    digest(&SHA256, secret.as_bytes()).as_ref().to_vec()
}

/// Compares two secrets via their SHA-256 hashes: a timing difference can only reveal a prefix of
/// a hash, which does not help to guess the secret.
#[must_use]
pub fn secrets_equal(a: &str, b: &str) -> bool {
    hash_token(a) == hash_token(b)
}

/// 32 symbols without look-alikes (no I, O, 0, 1): 5 bits per character, 16 characters = 80 bits.
const RECOVERY_ALPHABET: &[u8; 32] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

/// A one-time recovery code (80 bit).
#[must_use]
pub fn recovery_code() -> String {
    // Token bytes are uniformly random; 256 is a multiple of 32, so `% 32` has no bias.
    let bytes = Token::generate().hash;
    let chars: Vec<char> = bytes[..16]
        .iter()
        .map(|b| char::from(RECOVERY_ALPHABET[usize::from(*b) % 32]))
        .collect();
    chars
        .chunks(4)
        .map(|c| c.iter().collect::<String>())
        .collect::<Vec<_>>()
        .join("-")
}

/// Server-side state of a pending WebAuthn ceremony (never sent to the client).
#[derive(Debug)]
pub enum Ceremony {
    /// Initial setup: first user, organization and tenant.
    Setup {
        /// Registration state.
        state: PasskeyRegistration,
        /// New user id (WebAuthn user handle).
        user_id: Uuid,
        /// E-mail.
        email: String,
        /// Display name.
        display_name: String,
        /// Organization name.
        organization_name: String,
    },
    /// Sign-in of an existing user.
    Login {
        /// Authentication state.
        state: PasskeyAuthentication,
        /// User signing in.
        user_id: Uuid,
        /// "Stay signed in".
        persistent: bool,
    },
    /// Additional passkey for a signed-in user.
    AddPasskey {
        /// Registration state.
        state: PasskeyRegistration,
        /// User.
        user_id: Uuid,
        /// Label.
        name: String,
    },
    /// New user accepting an invitation.
    Invitation {
        /// Registration state.
        state: PasskeyRegistration,
        /// New user id.
        user_id: Uuid,
        /// Hash of the invitation token.
        token_hash: Vec<u8>,
        /// Display name.
        display_name: String,
    },
}

/// Pending ceremonies, keyed by a random id handed to the client. Single instance only;
/// with several control plane instances (M6) this moves into the database.
#[derive(Debug, Default)]
pub struct Ceremonies {
    pending: Mutex<HashMap<Uuid, (Instant, Ceremony)>>,
}

impl Ceremonies {
    /// Stores a ceremony; returns `None` if too many are pending.
    pub fn insert(&self, ceremony: Ceremony) -> Option<Uuid> {
        let mut pending = self
            .pending
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let now = Instant::now();
        pending.retain(|_, (created, _)| now.duration_since(*created) < CEREMONY_TTL);
        if pending.len() >= MAX_CEREMONIES {
            return None;
        }
        let id = Uuid::new_v4();
        pending.insert(id, (now, ceremony));
        Some(id)
    }

    /// Removes and returns a ceremony (single use) if it has not expired.
    pub fn take(&self, id: Uuid) -> Option<Ceremony> {
        let mut pending = self
            .pending
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        pending
            .remove(&id)
            .filter(|(created, _)| created.elapsed() < CEREMONY_TTL)
            .map(|(_, c)| c)
    }
}

/// Builds the `Set-Cookie` value for a new session.
#[must_use]
pub fn session_cookie(secret: &str, max_age_seconds: i64) -> String {
    format!(
        "{SESSION_COOKIE}={secret}; Path=/; Max-Age={max_age_seconds}; HttpOnly; Secure; SameSite=Strict"
    )
}

/// `Set-Cookie` value that deletes the session cookie.
#[must_use]
pub fn clear_session_cookie() -> String {
    format!("{SESSION_COOKIE}=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Strict")
}

/// Extracts the session token from a `Cookie` header value.
#[must_use]
pub fn session_from_cookie_header(header: &str) -> Option<&str> {
    header
        .split(';')
        .filter_map(|pair| pair.trim().split_once('='))
        .find(|(name, _)| *name == SESSION_COOKIE)
        .map(|(_, value)| value)
        .filter(|v| !v.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens_are_random_and_hashed() {
        let (a, b) = (Token::generate(), Token::generate());
        assert_ne!(a.secret, b.secret);
        assert_eq!(a.secret.len(), 43);
        assert_eq!(hash_token(&a.secret), a.hash);
        assert!(secrets_equal(&a.secret, &a.secret.clone()));
        assert!(!secrets_equal(&a.secret, &b.secret));
    }

    #[test]
    fn cookie_parsing() {
        let header = format!("theme=dark; {SESSION_COOKIE}=abc123; other=x");
        assert_eq!(session_from_cookie_header(&header), Some("abc123"));
        assert_eq!(session_from_cookie_header("theme=dark"), None);
        assert_eq!(
            session_from_cookie_header(&format!("{SESSION_COOKIE}=")),
            None
        );
        assert!(session_cookie("abc", 60).contains("HttpOnly; Secure; SameSite=Strict"));
    }
}
