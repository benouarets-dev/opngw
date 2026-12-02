//! The configuration loader must reject any input without panicking.
#![no_main]

use libfuzzer_sys::fuzz_target;
use opngw_core::config::GatewayConfig;

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = GatewayConfig::from_toml(text);
    }
});
