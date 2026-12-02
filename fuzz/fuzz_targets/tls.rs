//! The `ClientHello` parser reads the first bytes of every connection before the handshake: it
//! must never panic or read past the input, whatever arrives.
#![no_main]

use libfuzzer_sys::fuzz_target;
use opngw_waf::tls::{Peek, peek};

fuzz_target!(|data: &[u8]| {
    // As a bare handshake message wrapped in one record, and as raw bytes.
    let mut record = vec![0x16, 0x03, 0x01];
    record.extend_from_slice(
        &u16::try_from(data.len().min(0xffff))
            .unwrap_or(0)
            .to_be_bytes(),
    );
    record.extend_from_slice(&data[..data.len().min(0xffff)]);
    for input in [data, record.as_slice()] {
        if let Peek::NeedMore(n) = peek(input) {
            assert!(n > input.len());
        }
    }
});
