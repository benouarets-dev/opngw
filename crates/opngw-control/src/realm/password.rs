//! Passwords of people in realms: Argon2id (OWASP parameters), a small policy, and bounded work.

use std::sync::LazyLock;

use argon2::password_hash::phc::PasswordHash;
use argon2::{Algorithm, Argon2, Params, PasswordHasher, PasswordVerifier, Version};
use tokio::sync::Semaphore;

/// Shortest password. Longer is better than complicated (NIST SP 800-63B).
pub const MIN_LENGTH: usize = 12;
/// Longest password (bounds the work of hashing).
pub const MAX_LENGTH: usize = 256;
/// Wrong passwords in a row before password sign-in pauses.
pub const MAX_FAILURES: i64 = 10;

/// Hashes are memory-hard (19 MiB); more than this at once would exhaust memory under attack.
static SLOTS: LazyLock<Semaphore> = LazyLock::new(|| {
    Semaphore::new(
        std::thread::available_parallelism()
            .map_or(4, std::num::NonZero::get)
            .clamp(2, 16),
    )
});

fn argon2() -> Argon2<'static> {
    let params = Params::new(19 * 1024, 2, 1, None).unwrap_or_default();
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
}

/// Checks a new password.
///
/// # Errors
///
/// Returns why it is not acceptable.
pub fn check(password: &str, email: &str) -> Result<(), &'static str> {
    let length = password.chars().count();
    if length < MIN_LENGTH {
        return Err("too_short");
    }
    if password.len() > MAX_LENGTH {
        return Err("too_long");
    }
    let lower = password.to_lowercase();
    let distinct = lower
        .chars()
        .collect::<std::collections::HashSet<_>>()
        .len();
    let local = email.split('@').next().unwrap_or_default().to_lowercase();
    let guessable = distinct < 5
        || (local.len() >= 4 && lower.contains(&local))
        || [
            "password",
            "passwort",
            "qwertz",
            "qwerty",
            "12345678",
            "letmein",
            "welcome",
            "willkommen",
        ]
        .iter()
        .any(|common| lower.contains(common) && length < MIN_LENGTH + 8);
    if guessable {
        return Err("too_common");
    }
    Ok(())
}

/// Hashes a password.
///
/// # Errors
///
/// Returns an error if hashing fails.
pub async fn hash(password: String) -> Result<String, String> {
    let _slot = SLOTS.acquire().await.map_err(|e| e.to_string())?;
    tokio::task::spawn_blocking(move || {
        argon2()
            .hash_password(password.as_bytes())
            .map(|h| h.to_string())
            .map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| e.to_string())?
}

/// A hash nobody knows the password of: unknown accounts take as long as known ones.
static DUMMY: LazyLock<String> = LazyLock::new(|| {
    argon2()
        .hash_password(crate::sso::oidc::random().as_bytes())
        .map_or_else(|_| String::new(), |h| h.to_string())
});

/// Verifies a password; `None` (no account, no password) costs the same and is never right.
pub async fn verify(password: String, stored: Option<String>) -> bool {
    let Ok(_slot) = SLOTS.acquire().await else {
        return false;
    };
    tokio::task::spawn_blocking(move || {
        let known = stored.is_some();
        let stored = stored.unwrap_or_else(|| DUMMY.clone());
        let right = password.len() <= MAX_LENGTH
            && PasswordHash::new(&stored)
                .is_ok_and(|h| argon2().verify_password(password.as_bytes(), &h).is_ok());
        known && right
    })
    .await
    .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn passwords_are_hashed_and_verified() {
        let hashed = hash("correct horse battery".into()).await.unwrap();
        assert!(
            hashed.starts_with("$argon2id$v=19$m=19456,t=2,p=1$"),
            "{hashed}"
        );
        assert!(verify("correct horse battery".into(), Some(hashed.clone())).await);
        assert!(!verify("correct horse battery!".into(), Some(hashed.clone())).await);
        assert!(!verify("x".repeat(300), Some(hashed)).await);
        assert!(!verify("anything".into(), None).await);
        assert!(!verify(String::new(), Some(String::new())).await);
    }

    #[test]
    fn weak_passwords_are_refused() {
        assert_eq!(check("short", "ada@example.com"), Err("too_short"));
        assert_eq!(check(&"a".repeat(300), "ada@example.com"), Err("too_long"));
        assert_eq!(
            check("aaaaaaaaaaaaaa", "ada@example.com"),
            Err("too_common")
        );
        assert_eq!(
            check("lovelace-2026!", "lovelace@example.com"),
            Err("too_common")
        );
        assert_eq!(check("Password12345", "ada@example.com"), Err("too_common"));
        assert_eq!(check("correct horse battery", "ada@example.com"), Ok(()));
        assert_eq!(check("ärgerlich-süß-öde", "ada@example.com"), Ok(()));
    }
}
