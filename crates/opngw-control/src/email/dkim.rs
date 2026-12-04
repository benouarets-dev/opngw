//! DKIM keys and signatures (RFC 6376; ADR-0108): RSA 2048 keys, `rsa-sha256`, relaxed header and
//! body canonicalization. Keys are generated with the `rsa` crate (generation only); signing uses
//! ring, whose RSA implementation is constant-time.

use std::convert::Infallible;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use ring::digest::{SHA256, digest};
use ring::rand::{SecureRandom, SystemRandom};
use ring::signature::{RSA_PKCS1_SHA256, RsaKeyPair};
use rsa::pkcs1::EncodeRsaPublicKey;
use rsa::pkcs8::{DecodePublicKey, EncodePrivateKey, EncodePublicKey};

/// Bits of a new key: what every receiver verifies (1024 is too weak, 4096 does not fit a single
/// TXT string at many DNS providers).
pub const KEY_BITS: usize = 2048;

/// Headers a signature covers, if the message has them. `from` and `subject` are listed twice
/// ("over-signing"), so a second `From` or `Subject` added on the way breaks the signature.
const SIGNED: &[&str] = &[
    "from",
    "from",
    "sender",
    "reply-to",
    "to",
    "cc",
    "subject",
    "subject",
    "date",
    "message-id",
    "mime-version",
    "content-type",
    "content-transfer-encoding",
    "list-unsubscribe",
    "list-unsubscribe-post",
];

/// A new key pair: the PKCS#8 private key (to be sealed) and the public key for the DNS record.
pub struct NewKey {
    /// PKCS#8 DER of the private key.
    pub private_pkcs8: rsa::pkcs8::SecretDocument,
    /// Base64 of the `SubjectPublicKeyInfo` DER: the `p=` value of the DKIM record.
    pub public: String,
}

impl std::fmt::Debug for NewKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NewKey")
            .field("public", &self.public)
            .finish_non_exhaustive()
    }
}

/// The operating system's random source for the `rsa` crate.
struct SysRng(SystemRandom);

impl rsa::rand_core::TryRng for SysRng {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        let mut bytes = [0; 4];
        self.try_fill_bytes(&mut bytes)?;
        Ok(u32::from_le_bytes(bytes))
    }

    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        let mut bytes = [0; 8];
        self.try_fill_bytes(&mut bytes)?;
        Ok(u64::from_le_bytes(bytes))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
        // No secure fallback exists; the process must not continue (as `auth::Token::generate`).
        assert!(
            self.0.fill(dst).is_ok(),
            "system random number generator failed"
        );
        Ok(())
    }
}

impl rsa::rand_core::TryCryptoRng for SysRng {}

/// Generates a key pair. Takes a moment (a second or more without optimizations); call it
/// outside the async executor.
///
/// # Errors
///
/// Returns why the key could not be generated or encoded.
pub fn generate() -> Result<NewKey, String> {
    let mut rng = SysRng(SystemRandom::new());
    let key = rsa::RsaPrivateKey::new(&mut rng, KEY_BITS).map_err(|e| e.to_string())?;
    let private = key.to_pkcs8_der().map_err(|e| e.to_string())?;
    let public = key
        .to_public_key()
        .to_public_key_der()
        .map_err(|e| e.to_string())?;
    // Checks now that ring accepts the key it will sign with.
    RsaKeyPair::from_pkcs8(private.as_bytes()).map_err(|e| e.to_string())?;
    // The document wipes its bytes when dropped.
    Ok(NewKey {
        private_pkcs8: private,
        public: STANDARD.encode(public.as_bytes()),
    })
}

/// The TXT value of the DKIM record for a public key.
#[must_use]
pub fn record(public: &str) -> String {
    format!("v=DKIM1; k=rsa; p={public}")
}

/// Who signs: the domain (`d=`), the selector (`s=`) and the private key.
pub struct Signer<'a> {
    pub domain: &'a str,
    pub selector: &'a str,
    pub private_pkcs8: &'a [u8],
}

impl std::fmt::Debug for Signer<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Signer")
            .field("domain", &self.domain)
            .field("selector", &self.selector)
            .finish_non_exhaustive()
    }
}

/// Signs a message (CRLF line ends, headers and body as sent) and returns it with a
/// `DKIM-Signature` header in front.
///
/// # Errors
///
/// Returns why the message could not be signed (malformed message or key).
pub fn sign(signer: &Signer<'_>, message: &[u8], timestamp: i64) -> Result<Vec<u8>, String> {
    let key = RsaKeyPair::from_pkcs8(signer.private_pkcs8).map_err(|e| e.to_string())?;
    let (headers, body) = split(message);
    let fields = header_fields(headers);
    let body_hash = STANDARD.encode(digest(&SHA256, &relaxed_body(body)).as_ref());
    let mut names = Vec::new();
    let mut input = Vec::new();
    let mut used = vec![false; fields.len()];
    for name in SIGNED {
        // The last unused instance of the header, counting from the bottom (RFC 6376 §5.4.2).
        let found = fields
            .iter()
            .enumerate()
            .rev()
            .find(|(i, (field, _))| !used[*i] && field.eq_ignore_ascii_case(name));
        if let Some((i, (field, value))) = found {
            used[i] = true;
            input.extend_from_slice(relaxed_header(field, value).as_bytes());
        }
        // Over-signing: a name without an unused instance signs its absence.
        if found.is_some() || names.contains(name) {
            names.push(*name);
        }
    }
    let unsigned = format!(
        "v=1; a=rsa-sha256; c=relaxed/relaxed; d={}; s={};\r\n\tt={timestamp}; h={};\r\n\tbh={body_hash};\r\n\tb=",
        signer.domain,
        signer.selector,
        names.join(":"),
    );
    let own = relaxed_header("DKIM-Signature", &unsigned);
    input.extend_from_slice(own.trim_end_matches("\r\n").as_bytes());
    let mut signature = vec![0; key.public().modulus_len()];
    key.sign(
        &RSA_PKCS1_SHA256,
        &SystemRandom::new(),
        &input,
        &mut signature,
    )
    .map_err(|e| e.to_string())?;
    let mut out = format!(
        "DKIM-Signature: {unsigned}{}\r\n",
        STANDARD.encode(&signature)
    )
    .into_bytes();
    out.extend_from_slice(message);
    Ok(out)
}

/// Header block (with its final CRLF) and body.
fn split(message: &[u8]) -> (&[u8], &[u8]) {
    message
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map_or((message, &[][..]), |at| {
            (&message[..at + 2], &message[at + 4..])
        })
}

/// Header fields as name and raw value (with folding), in order.
fn header_fields(headers: &[u8]) -> Vec<(String, String)> {
    let text = String::from_utf8_lossy(headers);
    let mut fields: Vec<(String, String)> = Vec::new();
    for line in text.split("\r\n").filter(|l| !l.is_empty()) {
        if line.starts_with([' ', '\t']) {
            if let Some((_, value)) = fields.last_mut() {
                value.push_str("\r\n");
                value.push_str(line);
            }
        } else if let Some((name, value)) = line.split_once(':') {
            fields.push((name.to_owned(), value.to_owned()));
        }
    }
    fields
}

/// Relaxed header canonicalization (RFC 6376 §3.4.2), with the final CRLF.
fn relaxed_header(name: &str, value: &str) -> String {
    let unfolded = value.replace("\r\n", "");
    let mut out = String::with_capacity(name.len() + unfolded.len() + 3);
    out.push_str(&name.trim().to_ascii_lowercase());
    out.push(':');
    out.push_str(&collapse(&unfolded));
    out.push_str("\r\n");
    out
}

/// Runs of spaces and tabs become one space; leading and trailing ones go.
fn collapse(text: &str) -> String {
    text.split([' ', '\t'])
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>()
        .join(" ")
}

/// Relaxed body canonicalization (RFC 6376 §3.4.4).
fn relaxed_body(body: &[u8]) -> Vec<u8> {
    let mut lines: Vec<Vec<u8>> = Vec::new();
    let mut rest = body;
    while !rest.is_empty() {
        let (line, next) = rest
            .windows(2)
            .position(|w| w == b"\r\n")
            .map_or((rest, &[][..]), |at| (&rest[..at], &rest[at + 2..]));
        let mut out = Vec::with_capacity(line.len());
        let mut space = false;
        for &byte in line {
            if byte == b' ' || byte == b'\t' {
                space = true;
            } else {
                if space {
                    out.push(b' ');
                    space = false;
                }
                out.push(byte);
            }
        }
        lines.push(out);
        rest = next;
    }
    while lines.last().is_some_and(Vec::is_empty) {
        lines.pop();
    }
    let mut out = Vec::with_capacity(body.len());
    for line in lines {
        out.extend_from_slice(&line);
        out.extend_from_slice(b"\r\n");
    }
    out
}

/// Verifies a signature made by [`sign`] (the first `DKIM-Signature`, `rsa-sha256`,
/// relaxed/relaxed, `b=` last) against a `p=` value: for tests and diagnostics, not a general
/// DKIM verifier. Tags are parsed from the header and the hash input is rebuilt from `h=`.
///
/// # Errors
///
/// Returns what does not match.
pub fn verify(message: &[u8], public: &str) -> Result<(), String> {
    let (headers, body) = split(message);
    let fields = header_fields(headers);
    let (_, dkim) = fields
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case("dkim-signature"))
        .ok_or("no signature")?;
    let missing = |tag: &str| format!("no {tag}= tag");
    let tags: std::collections::HashMap<String, String> = dkim
        .replace("\r\n", "")
        .split(';')
        .filter_map(|t| t.split_once('='))
        .map(|(k, v)| {
            (
                k.trim().to_owned(),
                v.chars().filter(|c| !c.is_whitespace()).collect(),
            )
        })
        .collect();
    let bh = STANDARD.encode(digest(&SHA256, &relaxed_body(body)).as_ref());
    if tags.get("bh").ok_or_else(|| missing("bh"))? != &bh {
        return Err("body hash".into());
    }
    let mut input = Vec::new();
    let mut used = vec![false; fields.len()];
    for name in tags.get("h").ok_or_else(|| missing("h"))?.split(':') {
        if let Some((i, (f, v))) = fields
            .iter()
            .enumerate()
            .rev()
            .find(|(i, (f, _))| !used[*i] && f.eq_ignore_ascii_case(name))
        {
            used[i] = true;
            input.extend_from_slice(relaxed_header(f, v).as_bytes());
        }
    }
    // `b=` is the last tag (after a fold); its value is removed.
    let at = dkim.rfind("\tb=").ok_or("no b=")?;
    let stripped = &dkim[..at + 3];
    let own = relaxed_header("DKIM-Signature", stripped);
    input.extend_from_slice(own.trim_end_matches("\r\n").as_bytes());
    let spki = STANDARD.decode(public).map_err(|e| e.to_string())?;
    let pkcs1 = rsa::RsaPublicKey::from_public_key_der(&spki)
        .map_err(|e| e.to_string())?
        .to_pkcs1_der()
        .map_err(|e| e.to_string())?;
    let signature = STANDARD
        .decode(tags.get("b").ok_or_else(|| missing("b"))?)
        .map_err(|e| e.to_string())?;
    ring::signature::UnparsedPublicKey::new(
        &ring::signature::RSA_PKCS1_2048_8192_SHA256,
        pkcs1.as_bytes(),
    )
    .verify(&input, &signature)
    .map_err(|_| "signature".to_owned())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// One key for all tests of the crate (generation is slow without optimizations).
    pub(crate) fn key() -> &'static NewKey {
        static KEY: std::sync::OnceLock<NewKey> = std::sync::OnceLock::new();
        KEY.get_or_init(|| generate().unwrap())
    }

    /// The example of RFC 6376 §3.4.5.
    #[test]
    fn relaxed_canonicalization_matches_the_rfc_example() {
        let message = b"A: X\r\nB : Y\t\r\n\tZ  \r\n\r\n C \r\nD \t E\r\n\r\n\r\n";
        let (headers, body) = split(message);
        let fields = header_fields(headers);
        let canonical: String = fields.iter().map(|(n, v)| relaxed_header(n, v)).collect();
        assert_eq!(canonical, "a:X\r\nb:Y Z\r\n");
        assert_eq!(relaxed_body(body), b" C\r\nD E\r\n");
        assert_eq!(relaxed_body(b""), b"");
        assert_eq!(relaxed_body(b"\r\n\r\n"), b"");
    }

    #[test]
    fn signatures_verify_and_break_on_changes() {
        let key = key();
        let message = b"From: Mara <mara@example.com>\r\nTo: a@example.org\r\n\
            Subject: Hello   there\r\nDate: Thu, 03 Dec 2026 10:00:00 +0000\r\n\
            Message-ID: <1@example.com>\r\nMIME-Version: 1.0\r\n\
            Content-Type: text/plain; charset=utf-8\r\n\r\nHello\r\n\r\n";
        let key_signer = Signer {
            domain: "example.com",
            selector: "opngw1",
            private_pkcs8: key.private_pkcs8.as_bytes(),
        };
        let signed = sign(&key_signer, message, 1_796_000_000).unwrap();
        let text = String::from_utf8(signed.clone()).unwrap();
        assert!(text.starts_with(
            "DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=example.com; s=opngw1;"
        ));
        assert!(
            text.contains(
                "h=from:from:to:subject:subject:date:message-id:mime-version:content-type;"
            )
        );
        assert!(text.lines().all(|l| l.len() <= 998));
        verify(&signed, &key.public).unwrap();
        // Whitespace changes survive relaxed canonicalization …
        let relaxed = text.replace("Subject: Hello   there", "Subject:  Hello there ");
        verify(relaxed.as_bytes(), &key.public).unwrap();
        // … a different subject, body or an added From do not.
        let subject = text.replace("Hello   there", "Hello here");
        assert!(verify(subject.as_bytes(), &key.public).is_err());
        let body = text.replace("\r\n\r\nHello", "\r\n\r\nHallo");
        assert_eq!(
            verify(body.as_bytes(), &key.public),
            Err("body hash".into())
        );
        let from = text.replace("To: a@", "From: x@evil.example\r\nTo: a@");
        assert!(verify(from.as_bytes(), &key.public).is_err());
        assert!(record(&key.public).starts_with("v=DKIM1; k=rsa; p=MIIBIjAN"));
    }
}
