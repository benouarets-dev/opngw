//! Stateless parts of the spam heuristics (PLAN §5.6): honeypot fields and a fingerprint of a body
//! for "identical payloads in quick succession". Counting over time happens in the gateway.

use std::hash::{DefaultHasher, Hash, Hasher};

use crate::managed::Body;
use crate::managed::normalize::url_decode;

/// The first honeypot field with a value: a field hidden from people that only bots fill in.
/// Form fields and top-level JSON members are looked at.
#[must_use]
pub fn honeypot<'a>(body: &Body<'_>, fields: &'a [String]) -> Option<&'a str> {
    if fields.is_empty() {
        return None;
    }
    let filled = |name: &str| {
        fields
            .iter()
            .find(|f| f.as_str() == name)
            .map(String::as_str)
    };
    match body {
        Body::Form(form) => form.split('&').find_map(|pair| {
            let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
            let value = url_decode(value, true);
            (!value.trim().is_empty())
                .then(|| filled(&url_decode(name, true)))
                .flatten()
        }),
        Body::Json(bytes) => {
            let value: serde_json::Value = serde_json::from_slice(bytes).ok()?;
            value.as_object()?.iter().find_map(|(name, value)| {
                let empty = match value {
                    serde_json::Value::Null => true,
                    serde_json::Value::String(s) => s.trim().is_empty(),
                    serde_json::Value::Bool(b) => !b,
                    _ => false,
                };
                (!empty).then(|| filled(name)).flatten()
            })
        }
    }
}

/// Fingerprint of a body that ignores case and whitespace (resubmissions with small layout changes
/// count as identical).
#[must_use]
pub fn fingerprint(body: &[u8]) -> u64 {
    let mut hasher = DefaultHasher::new();
    for byte in body.iter().filter(|b| !b.is_ascii_whitespace()) {
        byte.to_ascii_lowercase().hash(&mut hasher);
    }
    hasher.finish()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_filled_honeypots() {
        let fields = vec!["website".to_owned(), "hp_email".to_owned()];
        assert_eq!(
            honeypot(
                &Body::Form("name=Ada&website=http%3A%2F%2Fspam.example"),
                &fields
            ),
            Some("website")
        );
        assert_eq!(honeypot(&Body::Form("name=Ada&website="), &fields), None);
        assert_eq!(honeypot(&Body::Form("name=Ada&website=+"), &fields), None);
        assert_eq!(
            honeypot(
                &Body::Json(br#"{"name":"Ada","hp_email":"a@b.c"}"#),
                &fields
            ),
            Some("hp_email")
        );
        assert_eq!(honeypot(&Body::Json(br#"{"hp_email":""}"#), &fields), None);
        assert_eq!(honeypot(&Body::Json(b"not json"), &fields), None);
        assert_eq!(honeypot(&Body::Form("website=x"), &[]), None);
    }

    #[test]
    fn fingerprints_ignore_case_and_whitespace() {
        assert_eq!(
            fingerprint(b"Buy  CHEAP\nnow"),
            fingerprint(b"buy cheap now")
        );
        assert_ne!(
            fingerprint(b"buy cheap now"),
            fingerprint(b"buy cheap later")
        );
    }
}
