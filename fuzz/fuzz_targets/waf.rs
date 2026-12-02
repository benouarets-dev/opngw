//! The managed ruleset parses untrusted request parts (decoding, SQL tokenizing, JSON): it must
//! never panic, whatever the input.
#![no_main]

use libfuzzer_sys::fuzz_target;
use opngw_waf::managed::{Body, Categories, Target, inspect};

fuzz_target!(|data: &[u8]| {
    let text = String::from_utf8_lossy(data);
    // Split on character boundaries (the harness, not the code under test, would panic otherwise).
    let at = |s: &str, mut i: usize| {
        while !s.is_char_boundary(i) {
            i -= 1;
        }
        i
    };
    let (path, rest) = text.split_at(at(&text, text.len() / 3));
    let (query, body) = rest.split_at(at(rest, rest.len() / 2));
    let mut headers = http::HeaderMap::new();
    if let Ok(value) = http::HeaderValue::from_str(query) {
        headers.insert("cookie", value.clone());
        headers.insert("user-agent", value);
    }
    for body in [
        Some(Body::Form(body)),
        Some(Body::Json(body.as_bytes())),
        None,
    ] {
        let target = Target {
            path,
            query,
            headers: &headers,
            body,
        };
        let _ = inspect(&target, Categories::all());
    }
});
