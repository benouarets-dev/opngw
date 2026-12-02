//! Response inspection: sensitive data detection and masking (PLAN §5.8, M11).
//!
//! Pure, bounded, linear-time inspection of textual upstream response bodies for accidentally
//! leaked secrets, payment identifiers, and backend stack traces. Never returns matched values in
//! structured findings (only category + byte span) so callers cannot accidentally log secrets.

use std::sync::LazyLock;

use regex::Regex;

/// Built-in sensitive data detector identifiers.
pub const DETECTORS: [&str; 6] = [
    "credit_card",
    "iban",
    "private_key",
    "credential",
    "jwt",
    "stack_trace",
];

/// Default replacement token used when masking matched spans.
pub const DEFAULT_MASK: &str = "[REDACTED]";

/// Default maximum response body size inspected by [`inspect`] (256 KiB).
pub const DEFAULT_MAX_BYTES: usize = 256 * 1024;

/// Maximum response body size allowed for inspection (1 MiB).
pub const MAX_INSPECT_BYTES: usize = 1024 * 1024;

/// Active detector categories (bitmask; all enabled by default).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Detectors(u8);

impl Default for Detectors {
    fn default() -> Self {
        Self::ALL
    }
}

impl Detectors {
    /// Payment card numbers (Luhn + IIN verified).
    pub const CREDIT_CARD: Self = Self(1 << 0);
    /// International Bank Account Numbers (country length + ISO 13616 MOD-97-10 verified).
    pub const IBAN: Self = Self(1 << 1);
    /// PEM-encoded private keys.
    pub const PRIVATE_KEY: Self = Self(1 << 2);
    /// Well-known API keys, cloud tokens, and database connection URI passwords.
    pub const CREDENTIAL: Self = Self(1 << 3);
    /// Compact JWT / JWS tokens (`eyJ...`).
    pub const JWT: Self = Self(1 << 4);
    /// Backend stack traces, panics, and raw SQL engine errors.
    pub const STACK_TRACE: Self = Self(1 << 5);
    /// Every built-in detector enabled.
    pub const ALL: Self = Self(0b0011_1111);

    /// All detectors except those named in `disabled` (unknown names are ignored).
    #[must_use]
    pub fn without<S: AsRef<str>>(disabled: &[S]) -> Self {
        let mut mask = Self::ALL.0;
        for name in disabled {
            mask &= !Self::bit(name.as_ref());
        }
        Self(mask)
    }

    /// Whether `detector` is enabled.
    #[must_use]
    pub const fn contains(self, detector: Self) -> bool {
        (self.0 & detector.0) == detector.0
    }

    /// Whether no detector is enabled.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    fn bit(name: &str) -> u8 {
        match name {
            "credit_card" => Self::CREDIT_CARD.0,
            "iban" => Self::IBAN.0,
            "private_key" => Self::PRIVATE_KEY.0,
            "credential" => Self::CREDENTIAL.0,
            "jwt" => Self::JWT.0,
            "stack_trace" => Self::STACK_TRACE.0,
            _ => 0,
        }
    }
}

/// One detected sensitive span in the inspected response body.
///
/// Intentionally omits the matched slice so callers never log sensitive data by mistake.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    /// Detector name (one of [`DETECTORS`]), e.g. `"credit_card"`.
    pub detector: &'static str,
    /// Rule identifier for security events and exceptions (`"response.<detector>"`).
    pub rule: &'static str,
    /// Byte start offset in the inspected UTF-8 text.
    pub start: usize,
    /// Byte end offset (exclusive) in the inspected UTF-8 text.
    pub end: usize,
}

/// Result of inspecting (and optionally masking) a response body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Inspection {
    /// Non-overlapping findings in ascending byte order.
    pub findings: Vec<Finding>,
}

impl Inspection {
    /// Distinct detector rule names that matched, in first-seen order.
    #[must_use]
    pub fn unique_rules(&self) -> Vec<&'static str> {
        let mut out = Vec::new();
        for f in &self.findings {
            if !out.contains(&f.rule) {
                out.push(f.rule);
            }
        }
        out
    }
}

struct Patterns {
    credit_card: Regex,
    iban: Regex,
    private_key_header: Regex,
    private_key_footer: Regex,
    tokens: Regex,
    db_uri_password: Regex,
    jwt: Regex,
    stack_trace: Regex,
}

#[allow(clippy::expect_used)]
static PATTERNS: LazyLock<Patterns> = LazyLock::new(|| {
    Patterns {
    credit_card: Regex::new(r"\b[23456](?:[0-9][ -]?){11,17}[0-9]\b")
        .expect("static credit card regex"),
    iban: Regex::new(r"\b[A-Z]{2}[0-9]{2}(?:[ -]?[A-Z0-9]){11,30}\b").expect("static iban regex"),
    private_key_header: Regex::new(
        r"-----BEGIN (?:(?:RSA|EC|DSA|OPENSSH|ENCRYPTED|PGP) )?PRIVATE KEY-----",
    )
    .expect("static private key header regex"),
    private_key_footer: Regex::new(
        r"-----END (?:(?:RSA|EC|DSA|OPENSSH|ENCRYPTED|PGP) )?PRIVATE KEY-----",
    )
    .expect("static private key footer regex"),
    tokens: Regex::new(
        r"\b(?:opngw_(?:live|test)_[A-Za-z0-9_-]{8,128}|(?:AKIA|ASIA)[0-9A-Z]{16}|(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|(?:sk|rk)_live_[A-Za-z0-9]{16,}|xox[baprs]-[A-Za-z0-9-]{16,}|sk-(?:ant|proj)-[A-Za-z0-9_-]{20,})\b",
    )
    .expect("static token regex"),
    db_uri_password: Regex::new(
        r#"(?:postgres|postgresql|mysql|mongodb(?:\+srv)?|redis|rediss|amqp|amqps)://[^:@\s"'<>]{1,64}:([^@\s"'<>]{4,128})@"#,
    )
    .expect("static db uri regex"),
    jwt: Regex::new(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{16,}\b")
        .expect("static jwt regex"),
    stack_trace: Regex::new(
        r#"(?:thread '[^'\r\n]{1,120}' panicked at [^\r\n]{1,240}|stack backtrace:\r?\n[ \t]+0:[^\r\n]{0,240}|Traceback \(most recent call last\):\r?\n[ \t]+File "[^"\r\n]+", line \d+[^\r\n]*|(?:[A-Za-z0-9_$.]*(?:Exception|Error))(?:: [^\r\n]{0,240})?(?:\r?\n[ \t]+at [^\r\n]{1,240}\([^\r\n)]+:\d+(?::\d+)?\))+|goroutine \d+ \[[^\r\n\]]+\]:\r?\n[^\r\n]+\([^\r\n]*\)\r?\n[ \t]+[^\r\n]+:\d+|Fatal error: [^\r\n]{1,240} in [^\r\n]{1,240} on line \d+|SQLSTATE\[[0-9A-Z]{5}\][^\r\n"<]{0,160}|You have an error in your SQL syntax[^\r\n"<]{0,160}|ORA-\d{5}: [^\r\n"<]{1,160})"#,
    )
    .expect("static stack trace regex"),
}
});

/// Inspects a textual response body for sensitive data using the enabled `detectors`.
///
/// Input longer than [`MAX_INSPECT_BYTES`] is ignored (returns no findings); callers should
/// enforce their configured size bound before buffering.
#[must_use]
pub fn inspect(text: &str, detectors: Detectors) -> Inspection {
    if text.is_empty() || text.len() > MAX_INSPECT_BYTES || detectors.is_empty() {
        return Inspection {
            findings: Vec::new(),
        };
    }
    let mut raw = Vec::new();
    if detectors.contains(Detectors::PRIVATE_KEY) {
        scan_private_keys(text, &mut raw);
    }
    if detectors.contains(Detectors::CREDENTIAL) {
        scan_credentials(text, &mut raw);
    }
    if detectors.contains(Detectors::JWT) {
        for m in PATTERNS.jwt.find_iter(text) {
            raw.push(Finding {
                detector: "jwt",
                rule: "response.jwt",
                start: m.start(),
                end: m.end(),
            });
        }
    }
    if detectors.contains(Detectors::CREDIT_CARD) {
        scan_credit_cards(text, &mut raw);
    }
    if detectors.contains(Detectors::IBAN) {
        scan_ibans(text, &mut raw);
    }
    if detectors.contains(Detectors::STACK_TRACE) {
        for m in PATTERNS.stack_trace.find_iter(text) {
            raw.push(Finding {
                detector: "stack_trace",
                rule: "response.stack_trace",
                start: m.start(),
                end: m.end(),
            });
        }
    }
    Inspection {
        findings: deduplicate_spans(raw),
    }
}

/// Replaces every finding span in `text` with `replacement` (or [`DEFAULT_MASK`] if empty).
///
/// Assumes `findings` are sorted and non-overlapping (as returned by [`inspect`] or after
/// filtering its `findings` slice).
#[must_use]
pub fn mask(text: &str, findings: &[Finding], replacement: &str) -> String {
    if findings.is_empty() {
        return text.to_owned();
    }
    let token = if replacement.is_empty() {
        DEFAULT_MASK
    } else {
        replacement
    };
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0;
    for f in findings {
        if f.start < cursor || f.end > text.len() || f.start > f.end {
            continue;
        }
        out.push_str(&text[cursor..f.start]);
        out.push_str(token);
        cursor = f.end;
    }
    out.push_str(&text[cursor..]);
    out
}

fn scan_private_keys(text: &str, out: &mut Vec<Finding>) {
    const MAX_PEM_BLOCK: usize = 16_384;
    let mut offset = 0;
    while let Some(header) = PATTERNS.private_key_header.find_at(text, offset) {
        let search_start = header.end();
        let search_limit =
            text.floor_char_boundary(search_start.saturating_add(MAX_PEM_BLOCK).min(text.len()));
        let end = PATTERNS
            .private_key_footer
            .find(&text[search_start..search_limit])
            .map_or(header.end(), |footer| search_start + footer.end());
        out.push(Finding {
            detector: "private_key",
            rule: "response.private_key",
            start: header.start(),
            end,
        });
        offset = end;
    }
}

fn scan_credentials(text: &str, out: &mut Vec<Finding>) {
    for m in PATTERNS.tokens.find_iter(text) {
        out.push(Finding {
            detector: "credential",
            rule: "response.credential",
            start: m.start(),
            end: m.end(),
        });
    }
    for cap in PATTERNS.db_uri_password.captures_iter(text) {
        if let Some(pw) = cap.get(1) {
            out.push(Finding {
                detector: "credential",
                rule: "response.credential",
                start: pw.start(),
                end: pw.end(),
            });
        }
    }
}

fn scan_credit_cards(text: &str, out: &mut Vec<Finding>) {
    let bytes = text.as_bytes();
    for m in PATTERNS.credit_card.find_iter(text) {
        // Avoid slicing into hyphenated tokens like UUIDs or long serial numbers.
        let prev = m.start().checked_sub(1).and_then(|i| bytes.get(i)).copied();
        let next = bytes.get(m.end()).copied();
        if prev.is_some_and(|b| b == b'-' || b.is_ascii_alphanumeric())
            || next.is_some_and(|b| b == b'-' || b.is_ascii_alphanumeric())
        {
            continue;
        }
        let raw = m.as_str();
        // Reject mixed space + hyphen separators (reduces accidental numeric matches).
        if raw.contains(' ') && raw.contains('-') {
            continue;
        }
        let digits: Vec<u8> = raw
            .bytes()
            .filter(u8::is_ascii_digit)
            .map(|b| b - b'0')
            .collect();
        if is_valid_card_iin(&digits) && luhn_valid(&digits) {
            out.push(Finding {
                detector: "credit_card",
                rule: "response.credit_card",
                start: m.start(),
                end: m.end(),
            });
        }
    }
}

fn is_valid_card_iin(digits: &[u8]) -> bool {
    let len = digits.len();
    if !(13..=19).contains(&len) {
        return false;
    }
    let d0 = digits[0];
    let prefix2 = u16::from(d0) * 10 + u16::from(digits[1]);
    let prefix4 = prefix2 * 100 + u16::from(digits[2]) * 10 + u16::from(digits[3]);
    match d0 {
        4 => matches!(len, 13 | 16 | 19),
        5 => (51..=55).contains(&prefix2) && len == 16,
        2 => (2221..=2720).contains(&prefix4) && len == 16,
        3 => {
            ((prefix2 == 34 || prefix2 == 37) && len == 15)
                || ((3528..=3589).contains(&prefix4) && (16..=19).contains(&len))
                || ((matches!(prefix2, 36 | 38 | 39) || (300..=305).contains(&(prefix4 / 10)))
                    && (14..=19).contains(&len))
        }
        6 => {
            (prefix4 == 6011 || prefix2 == 65 || (644..=649).contains(&(prefix4 / 10)))
                && matches!(len, 16 | 19)
        }
        _ => false,
    }
}

fn luhn_valid(digits: &[u8]) -> bool {
    let mut sum: u32 = 0;
    let mut double = false;
    for &d in digits.iter().rev() {
        let mut v = u32::from(d);
        if double {
            v *= 2;
            if v > 9 {
                v -= 9;
            }
        }
        sum += v;
        double = !double;
    }
    sum.is_multiple_of(10)
}

fn scan_ibans(text: &str, out: &mut Vec<Finding>) {
    for m in PATTERNS.iban.find_iter(text) {
        let compact: String = m
            .as_str()
            .chars()
            .filter(char::is_ascii_alphanumeric)
            .collect();
        if compact.len() < 15
            || !compact
                .bytes()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
        {
            continue;
        }
        if iban_country_len(&compact[..2]) == Some(compact.len()) && iban_mod97(&compact) == 1 {
            out.push(Finding {
                detector: "iban",
                rule: "response.iban",
                start: m.start(),
                end: m.end(),
            });
        }
    }
}

fn iban_country_len(country: &str) -> Option<usize> {
    match country {
        "NO" => Some(15),
        "BE" => Some(16),
        "DK" | "FI" | "NL" => Some(18),
        "SI" => Some(19),
        "AT" | "EE" | "LT" | "LU" => Some(20),
        "CH" | "HR" | "LI" | "LV" => Some(21),
        "BG" | "DE" | "GB" | "IE" => Some(22),
        "AE" | "IL" => Some(23),
        "CZ" | "ES" | "RO" | "SA" | "SE" | "SK" => Some(24),
        "PT" => Some(25),
        "IS" | "TR" => Some(26),
        "FR" | "GR" | "IT" | "MC" | "SM" => Some(27),
        "CY" | "HU" | "PL" => Some(28),
        "BR" => Some(29),
        "MT" => Some(31),
        _ => None,
    }
}

fn iban_mod97(compact: &str) -> u32 {
    let bytes = compact.as_bytes();
    let rearranged = bytes[4..].iter().chain(&bytes[..4]);
    let mut rem: u32 = 0;
    for &b in rearranged {
        if b.is_ascii_digit() {
            rem = (rem * 10 + u32::from(b - b'0')) % 97;
        } else {
            let val = u32::from(b - b'A') + 10;
            rem = (rem * 100 + val) % 97;
        }
    }
    rem
}

/// Keeps findings in ascending byte order and drops spans nested inside or overlapping an earlier
/// longer span so [`mask`] can perform a single linear pass.
fn deduplicate_spans(mut raw: Vec<Finding>) -> Vec<Finding> {
    raw.sort_by(|a, b| a.start.cmp(&b.start).then_with(|| b.end.cmp(&a.end)));
    let mut out: Vec<Finding> = Vec::with_capacity(raw.len());
    for f in raw {
        if let Some(prev) = out.last()
            && f.start < prev.end
        {
            continue;
        }
        out.push(f);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_and_masks_luhn_credit_cards_without_false_positives() {
        let visa = ["4532", "0151", "1283", "0366"].join("-");
        let invalid = ["4532", "0151", "1283", "0367"].join("-");
        let body = format!(
            r#"{{"card":"{visa}","order_id":"{invalid}","uuid":"550e8400-e29b-41d4-a716-446655440000"}}"#
        );
        let res = inspect(&body, Detectors::ALL);
        assert_eq!(res.findings.len(), 1);
        assert_eq!(res.findings[0].rule, "response.credit_card");
        let masked = mask(&body, &res.findings, "");
        assert!(!masked.contains(&visa));
        assert!(masked.contains(r#""card":"[REDACTED]""#));
        assert!(masked.contains(&invalid));
        assert!(serde_json::from_str::<serde_json::Value>(&masked).is_ok());
    }

    #[test]
    fn detects_and_masks_valid_ibans_only() {
        let valid_de = "DE89 3704 0044 0532 0130 00";
        let bad_checksum = "DE88 3704 0044 0532 0130 00";
        let body = format!("payout {valid_de} ref {bad_checksum}");
        let res = inspect(&body, Detectors::ALL);
        assert_eq!(res.findings.len(), 1);
        assert_eq!(res.findings[0].rule, "response.iban");
        let masked = mask(&body, &res.findings, "***");
        assert_eq!(masked, format!("payout *** ref {bad_checksum}"));
    }

    #[test]
    fn detects_credentials_jwts_private_keys_and_stack_traces() {
        let api_key = ["opngw", "live", "abc12345_secret9876"].join("_");
        let aws_key = ["AKIA", "IOSFODNN7EXAMPLE"].concat();
        let db_url = format!("postgres://app:{}@db.internal:5432/prod", "s3cr3tP4ss!");
        let jwt = [
            "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
            "eyJzdWIiOiIxMjM0NTY3ODkwIn0",
            "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
        ]
        .join(".");
        let pem = [
            // Truncated test fixture, not a key.
            "-----BEGIN PRIVATE KEY-----", // gitleaks:allow
            "MIIBVQIBADANBgkqhkiG9w0BAQEFAASCAT8wggE7AgEAAkEA",
            "-----END PRIVATE KEY-----",
        ]
        .join("\n");
        let trace = "thread 'worker' panicked at src/db.rs:42:9";

        let body = format!("key={api_key} aws={aws_key} db={db_url} jwt={jwt}\n{pem}\n{trace}");
        let res = inspect(&body, Detectors::ALL);
        let rules = res.unique_rules();
        assert!(rules.contains(&"response.credential"), "{rules:?}");
        assert!(rules.contains(&"response.jwt"), "{rules:?}");
        assert!(rules.contains(&"response.private_key"), "{rules:?}");
        assert!(rules.contains(&"response.stack_trace"), "{rules:?}");

        let masked = mask(&body, &res.findings, "");
        assert!(!masked.contains(&api_key));
        assert!(!masked.contains(&aws_key));
        assert!(!masked.contains("s3cr3tP4ss!"));
        assert!(masked.contains("postgres://app:[REDACTED]@db.internal:5432/prod"));
        assert!(!masked.contains(&jwt));
        assert!(!masked.contains("MIIBVQIBADAN"));
        assert!(!masked.contains("panicked at"));
    }

    #[test]
    fn respects_disabled_detectors() {
        let jwt = [
            "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
            "eyJzdWIiOiIxMjM0NTY3ODkwIn0",
            "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
        ]
        .join(".");
        let det = Detectors::without(&["jwt"]);
        let res = inspect(&jwt, det);
        assert_eq!(res.findings, []);
    }
}
