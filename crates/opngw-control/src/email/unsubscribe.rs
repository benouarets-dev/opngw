//! One-click unsubscribe links (RFC 8058, ADR-0108 §11): the token carries the tenant, the
//! message and the address with an HMAC-SHA-256 tag under an installation key, so it needs no
//! row and stays valid after the message left the delivery log.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ring::hmac;
use uuid::Uuid;

/// Bytes of the tag kept in a token.
const TAG: usize = 16;

/// What a token stands for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unsubscribe {
    pub tenant: Uuid,
    pub message: Uuid,
    /// Lowercase.
    pub address: String,
}

fn tag(key: &[u8], payload: &[u8]) -> Vec<u8> {
    let key = hmac::Key::new(hmac::HMAC_SHA256, key);
    let mut signed = b"opngw-unsubscribe:".to_vec();
    signed.extend_from_slice(payload);
    hmac::sign(&key, &signed).as_ref()[..TAG].to_vec()
}

/// The token of `what` under `key`.
#[must_use]
pub fn token(key: &[u8], what: &Unsubscribe) -> String {
    let mut payload = Vec::with_capacity(32 + what.address.len() + TAG);
    payload.extend_from_slice(what.tenant.as_bytes());
    payload.extend_from_slice(what.message.as_bytes());
    payload.extend_from_slice(what.address.to_ascii_lowercase().as_bytes());
    let tag = tag(key, &payload);
    payload.extend_from_slice(&tag);
    URL_SAFE_NO_PAD.encode(payload)
}

/// What a token stands for, if its tag is valid under `key`.
#[must_use]
pub fn open(key: &[u8], token: &str) -> Option<Unsubscribe> {
    if token.len() > 1024 {
        return None;
    }
    let bytes = URL_SAFE_NO_PAD.decode(token).ok()?;
    if bytes.len() < 32 + 3 + TAG {
        return None;
    }
    let (payload, given) = bytes.split_at(bytes.len() - TAG);
    let expected = tag(key, payload);
    // Constant time: every byte is compared.
    if expected.len() != given.len()
        || expected
            .iter()
            .zip(given)
            .fold(0u8, |acc, (a, b)| acc | (a ^ b))
            != 0
    {
        return None;
    }
    let tenant = Uuid::from_slice(&payload[..16]).ok()?;
    let message = Uuid::from_slice(&payload[16..32]).ok()?;
    let address = String::from_utf8(payload[32..].to_vec()).ok()?;
    address.contains('@').then_some(Unsubscribe {
        tenant,
        message,
        address,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens_round_trip_and_resist_changes() {
        let key = [7u8; 32];
        let what = Unsubscribe {
            tenant: Uuid::now_v7(),
            message: Uuid::now_v7(),
            address: "a@example.org".into(),
        };
        let t = token(&key, &what);
        assert_eq!(open(&key, &t), Some(what.clone()));
        assert_eq!(open(&[8u8; 32], &t), None, "other key");
        let mut bytes = URL_SAFE_NO_PAD.decode(&t).unwrap();
        bytes[40] ^= 1;
        assert_eq!(open(&key, &URL_SAFE_NO_PAD.encode(bytes)), None, "changed");
        assert_eq!(open(&key, "short"), None);
        assert_eq!(open(&key, "!!!"), None);
    }
}
