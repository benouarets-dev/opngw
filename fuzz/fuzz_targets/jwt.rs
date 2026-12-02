//! Access tokens come straight from clients: decoding and claim checks must never panic, and a
//! token is never accepted without a matching key.
#![no_main]

use libfuzzer_sys::fuzz_target;
use opngw_proxy::auth::jwt::{JwkSet, decode, select_key, validate_claims, verify_signature};

fuzz_target!(|token: &str| {
    if let Ok(t) = decode(token) {
        let _ = validate_claims(&t, "https://idp/", &["api://x".to_owned()], 1_800_000_000);
        let empty = JwkSet::default();
        assert!(select_key(&empty, t.kid.as_deref()).is_none());
    }
    let _ = verify_signature;
});
