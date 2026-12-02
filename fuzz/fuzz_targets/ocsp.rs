//! OCSP requests arrive unauthenticated from the network; the DER parser must never panic and
//! must stay within its limits.
#![no_main]

use libfuzzer_sys::fuzz_target;
use opngw_pki::ocsp;

fuzz_target!(|data: &[u8]| {
    if let Ok(request) = ocsp::parse_request(data) {
        assert!(!request.ids.is_empty() && request.ids.len() <= ocsp::MAX_IDS);
        for id in &request.ids {
            assert!(id.serial.len() >= 32 && id.serial.len() <= 40);
        }
    }
});
