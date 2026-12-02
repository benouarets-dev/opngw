//! Leaked-credential checks against local password hash lists (PLAN §5.8, M11).
//!
//! Pure, offline lookup with zero third-party calls per request. Supports both SHA-1 (40 hex
//! characters, with optional `:count` suffix matching the Have I Been Pwned Pwned Passwords
//! download format) and SHA-256 (64 hex characters, optional `:count` suffix). Digests are stored
//! in sorted fixed-size arrays for compact memory use and `O(log n)` binary search.

use std::io::BufRead;

use ring::digest;

/// Default form/JSON field names inspected for passwords when none are explicitly configured.
pub const DEFAULT_PASSWORD_FIELDS: [&str; 5] = [
    "password",
    "passwd",
    "pass",
    "current_password",
    "new_password",
];

/// Upper bound of entries parsed from hash lists into memory per reload.
pub const MAX_HASH_ENTRIES: usize = 10_000_000;

/// Maximum JSON nesting depth when locating password fields.
const MAX_JSON_DEPTH: usize = 8;

/// Maximum password candidates extracted from a single request body.
const MAX_CANDIDATES: usize = 32;

/// Error returned while parsing a local hash list.
#[derive(Debug, thiserror::Error)]
pub enum ParseError {
    /// I/O error reading the stream.
    #[error("read error: {0}")]
    Io(#[from] std::io::Error),
    /// A non-empty, non-comment line was neither 40-char SHA-1 nor 64-char SHA-256 hex.
    #[error("line {line}: expected 40-hex SHA-1 or 64-hex SHA-256 digest (optional :count)")]
    InvalidLine {
        /// 1-based line number.
        line: usize,
    },
    /// More than [`MAX_HASH_ENTRIES`] digests were supplied.
    #[error("hash list exceeds maximum of {MAX_HASH_ENTRIES} entries")]
    TooManyEntries,
}

/// Compact sorted index of leaked password digests (SHA-1 and/or SHA-256).
#[derive(Debug, Clone, Default)]
pub struct HashList {
    sha1: Vec<[u8; 20]>,
    sha256: Vec<[u8; 32]>,
}

impl HashList {
    /// Parses one or more line-delimited hash lists into a sorted deduplicated index.
    ///
    /// Blank lines and lines starting with `#` are ignored. Each entry may carry an optional
    /// `:count` suffix (HIBP Pwned Passwords format).
    ///
    /// # Errors
    ///
    /// Returns [`ParseError`] if reading fails, a line is malformed, or the entry cap is exceeded.
    pub fn parse<R: BufRead>(&mut self, reader: R) -> Result<(), ParseError> {
        for (idx, line) in reader.lines().enumerate() {
            let line = line?;
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let hex = trimmed.split(':').next().unwrap_or_default().trim();
            if self.len() >= MAX_HASH_ENTRIES {
                return Err(ParseError::TooManyEntries);
            }
            match hex.len() {
                40 => {
                    let digest =
                        decode_hex::<20>(hex).ok_or(ParseError::InvalidLine { line: idx + 1 })?;
                    self.sha1.push(digest);
                }
                64 => {
                    let digest =
                        decode_hex::<32>(hex).ok_or(ParseError::InvalidLine { line: idx + 1 })?;
                    self.sha256.push(digest);
                }
                _ => return Err(ParseError::InvalidLine { line: idx + 1 }),
            }
        }
        Ok(())
    }

    /// Sorts and deduplicates both digest tables after loading all input files.
    pub fn finish(&mut self) {
        self.sha1.sort_unstable();
        self.sha1.dedup();
        self.sha256.sort_unstable();
        self.sha256.dedup();
    }

    /// Total number of digests loaded (SHA-1 + SHA-256).
    #[must_use]
    pub fn len(&self) -> usize {
        self.sha1.len() + self.sha256.len()
    }

    /// Whether no digests are loaded.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.sha1.is_empty() && self.sha256.is_empty()
    }

    /// Returns `true` if `password`'s SHA-1 or SHA-256 digest is in the local list.
    #[must_use]
    pub fn contains(&self, password: &str) -> bool {
        if password.is_empty() {
            return false;
        }
        if !self.sha1.is_empty() {
            let sum = digest::digest(&digest::SHA1_FOR_LEGACY_USE_ONLY, password.as_bytes());
            if let Ok(arr) = <[u8; 20]>::try_from(sum.as_ref())
                && self.sha1.binary_search(&arr).is_ok()
            {
                return true;
            }
        }
        if !self.sha256.is_empty() {
            let sum = digest::digest(&digest::SHA256, password.as_bytes());
            if let Ok(arr) = <[u8; 32]>::try_from(sum.as_ref())
                && self.sha256.binary_search(&arr).is_ok()
            {
                return true;
            }
        }
        false
    }
}

/// Checks a form-urlencoded or JSON sign-in body against `hashes` for any configured `fields`
/// (or [`DEFAULT_PASSWORD_FIELDS`] when `fields` is empty).
///
/// Returns the location of the first leaked field (e.g. `"body:password"`), never the password
/// value itself.
#[must_use]
pub fn check_body(
    hashes: &HashList,
    body: &crate::managed::Body<'_>,
    fields: &[String],
) -> Option<String> {
    if hashes.is_empty() {
        return None;
    }
    match body {
        crate::managed::Body::Form(form) => {
            for (name, value) in form_pairs(form).take(MAX_CANDIDATES * 4) {
                if field_matches(&name, fields) && hashes.contains(&value) {
                    return Some(format!("body:{name}"));
                }
            }
            None
        }
        crate::managed::Body::Json(bytes) => {
            let value: serde_json::Value = serde_json::from_slice(bytes).ok()?;
            let mut checked = 0;
            check_json_value(hashes, &value, fields, 0, &mut checked)
        }
    }
}

/// Checks an HTTP `Basic` authorization password (after base64 decoding `user:password`) against
/// `hashes`. Returns `"header:authorization"` on a match, never the credential.
#[must_use]
pub fn check_basic_password(hashes: &HashList, decoded_credentials: &str) -> Option<&'static str> {
    let (_, password) = decoded_credentials.split_once(':')?;
    hashes.contains(password).then_some("header:authorization")
}

fn check_json_value(
    hashes: &HashList,
    value: &serde_json::Value,
    fields: &[String],
    depth: usize,
    checked: &mut usize,
) -> Option<String> {
    if depth > MAX_JSON_DEPTH || *checked >= MAX_CANDIDATES {
        return None;
    }
    match value {
        serde_json::Value::Object(map) => {
            for (key, val) in map {
                if *checked >= MAX_CANDIDATES {
                    break;
                }
                if field_matches(key, fields)
                    && let Some(secret) = val.as_str()
                {
                    *checked += 1;
                    if hashes.contains(secret) {
                        return Some(format!("body:{key}"));
                    }
                } else if let Some(hit) = check_json_value(hashes, val, fields, depth + 1, checked)
                {
                    return Some(hit);
                }
            }
            None
        }
        serde_json::Value::Array(items) => {
            for item in items.iter().take(MAX_CANDIDATES) {
                if let Some(hit) = check_json_value(hashes, item, fields, depth + 1, checked) {
                    return Some(hit);
                }
            }
            None
        }
        _ => None,
    }
}

fn field_matches(name: &str, configured: &[String]) -> bool {
    if configured.is_empty() {
        DEFAULT_PASSWORD_FIELDS
            .iter()
            .any(|f| f.eq_ignore_ascii_case(name))
    } else {
        configured.iter().any(|f| f.eq_ignore_ascii_case(name))
    }
}

fn form_pairs(form: &str) -> impl Iterator<Item = (String, String)> + '_ {
    form.split('&').filter(|p| !p.is_empty()).map(|pair| {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        (percent_decode_form(k), percent_decode_form(v))
    })
}

fn percent_decode_form(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                if let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2])) {
                    out.push((hi << 4) | lo);
                    i += 3;
                } else {
                    out.push(b'%');
                    i += 1;
                }
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn decode_hex<const N: usize>(hex: &str) -> Option<[u8; N]> {
    let bytes = hex.as_bytes();
    if bytes.len() != N * 2 {
        return None;
    }
    let mut out = [0u8; N];
    for (i, slot) in out.iter_mut().enumerate() {
        let hi = hex_nibble(bytes[i * 2])?;
        let lo = hex_nibble(bytes[i * 2 + 1])?;
        *slot = (hi << 4) | lo;
    }
    Some(out)
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_hibp_sha1_and_sha256_lists_and_matches_passwords() {
        // SHA-1("password") = 5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8
        // SHA-256("hunter2") = f52fbd32b2b3b86ff88ef6c490628285f482af15ddcb29541f94bcf526a3f6c7
        let list = "\
# HIBP export sample
5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8:3861493

f52fbd32b2b3b86ff88ef6c490628285f482af15ddcb29541f94bcf526a3f6c7:12
";
        let mut hashes = HashList::default();
        hashes.parse(list.as_bytes()).unwrap();
        hashes.finish();

        assert_eq!(hashes.len(), 2);
        assert!(hashes.contains("password"));
        assert!(hashes.contains("hunter2"));
        assert!(!hashes.contains("correct-horse-battery-staple-99"));
        assert!(!hashes.contains(""));
    }

    #[test]
    fn rejects_malformed_hash_lines() {
        let mut hashes = HashList::default();
        assert!(hashes.parse("not-a-hex-digest\n".as_bytes()).is_err());
        assert!(
            hashes
                .parse("ZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZ\n".as_bytes())
                .is_err()
        );
    }

    #[test]
    fn checks_json_form_and_basic_credentials_without_leaking_values() {
        let list = "5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8:100\n";
        let mut hashes = HashList::default();
        hashes.parse(list.as_bytes()).unwrap();
        hashes.finish();

        let form = crate::managed::Body::Form("user=alice&password=password");
        assert_eq!(
            check_body(&hashes, &form, &[]),
            Some("body:password".to_owned())
        );

        let nested_json = br#"{"user":"alice","credentials":{"secret":"password"}}"#;
        let json = crate::managed::Body::Json(nested_json);
        assert_eq!(check_body(&hashes, &json, &[]), None);
        assert_eq!(
            check_body(&hashes, &json, &["secret".into()]),
            Some("body:secret".to_owned())
        );

        assert_eq!(
            check_basic_password(&hashes, "alice:password"),
            Some("header:authorization")
        );
        assert_eq!(check_basic_password(&hashes, "alice:unique-pw"), None);
    }
}
