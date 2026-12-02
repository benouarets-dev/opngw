//! The application manifest parser reads untrusted repository content and must reject any input
//! without panicking.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = opngw_core::manifest::parse(text);
    }
});
