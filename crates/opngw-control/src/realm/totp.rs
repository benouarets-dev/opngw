//! Time-based one-time passwords (RFC 6238: SHA-1, 6 digits, 30 seconds – what every app knows).

use ring::hmac;

/// Bytes of a secret (RFC 4226 §4 recommends 160 bit).
pub const SECRET_LEN: usize = 20;
const STEP_SECONDS: i64 = 30;
/// Steps before and after the current one that are accepted.
const WINDOW: i64 = 1;

/// A new secret.
///
/// # Errors
///
/// Fails if the system has no randomness.
pub fn generate() -> Result<[u8; SECRET_LEN], ring::error::Unspecified> {
    let mut secret = [0; SECRET_LEN];
    ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut secret)?;
    Ok(secret)
}

/// Base32 (RFC 4648) without padding, as authenticator apps expect it.
#[must_use]
pub fn base32(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut out = String::with_capacity(bytes.len().div_ceil(5) * 8);
    for chunk in bytes.chunks(5) {
        let mut block = [0; 5];
        block[..chunk.len()].copy_from_slice(chunk);
        let bits = block.iter().fold(0_u64, |acc, b| acc << 8 | u64::from(*b));
        for i in 0..(chunk.len() * 8).div_ceil(5) {
            let index = (bits >> (35 - 5 * i)) & 31;
            out.push(char::from(ALPHABET[usize::try_from(index).unwrap_or(0)]));
        }
    }
    out
}

/// The code of a time step.
#[must_use]
pub fn code(secret: &[u8], step: i64) -> String {
    let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, secret);
    let tag = hmac::sign(&key, &step.to_be_bytes());
    let tag = tag.as_ref();
    let offset = usize::from(tag[tag.len() - 1] & 15);
    let word = tag[offset..offset + 4]
        .iter()
        .fold(0_u32, |acc, b| acc << 8 | u32::from(*b));
    format!("{:06}", (word & 0x7fff_ffff) % 1_000_000)
}

/// Comparison in constant time.
fn same(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0, |diff, (x, y)| diff | (x ^ y)) == 0
}

/// The step `input` is the code of, if it is later than `last_step`.
#[must_use]
pub fn verify(secret: &[u8], input: &str, now: i64, last_step: i64) -> Option<i64> {
    let digits: String = input.chars().filter(|c| !c.is_whitespace()).collect();
    let current = now.div_euclid(STEP_SECONDS);
    (current - WINDOW..=current + WINDOW)
        .filter(|step| *step > last_step)
        .find(|step| same(code(secret, *step).as_bytes(), digits.as_bytes()))
}

/// Address for the QR code of an authenticator app.
#[must_use]
pub fn uri(issuer: &str, account: &str, secret: &[u8]) -> String {
    let encode = |s: &str| {
        s.bytes()
            .map(|b| {
                if b.is_ascii_alphanumeric() || b"-._~@".contains(&b) {
                    char::from(b).to_string()
                } else {
                    format!("%{b:02X}")
                }
            })
            .collect::<String>()
    };
    // The colon separates issuer and account.
    let issuer = encode(&issuer.replace(':', " "));
    format!(
        "otpauth://totp/{issuer}:{}?secret={}&issuer={issuer}",
        encode(account),
        base32(secret)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 6238 appendix B (SHA-1), last six digits.
    #[test]
    fn test_vectors() {
        let secret = b"12345678901234567890";
        for (time, expected) in [
            (59, "287082"),
            (1_111_111_109, "081804"),
            (1_111_111_111, "050471"),
            (1_234_567_890, "005924"),
            (2_000_000_000, "279037"),
            (20_000_000_000, "353130"),
        ] {
            assert_eq!(code(secret, time / 30), expected);
            assert_eq!(verify(secret, expected, time, 0), Some(time / 30));
        }
    }

    #[test]
    fn a_code_works_once_and_only_around_its_time() {
        let secret = b"12345678901234567890";
        assert_eq!(verify(secret, "287 082", 59, 0), Some(1));
        assert_eq!(verify(secret, "287082", 59, 1), None);
        assert_eq!(verify(secret, "287082", 89, 0), Some(1));
        assert_eq!(verify(secret, "287082", 120, 0), None);
        for bad in ["", "287083", "28708", "2870820", "abcdef"] {
            assert_eq!(verify(secret, bad, 59, 0), None, "{bad}");
        }
    }

    #[test]
    fn secrets_for_authenticator_apps() {
        for (plain, encoded) in [
            ("", ""),
            ("f", "MY"),
            ("fo", "MZXQ"),
            ("foo", "MZXW6"),
            ("foob", "MZXW6YQ"),
            ("fooba", "MZXW6YTB"),
            ("foobar", "MZXW6YTBOI"),
        ] {
            assert_eq!(base32(plain.as_bytes()), encoded);
        }
        assert_eq!(
            uri("Manduo: ID", "ada@example.com", b"foobar"),
            "otpauth://totp/Manduo%20%20ID:ada@example.com?secret=MZXW6YTBOI&issuer=Manduo%20%20ID"
        );
    }
}
