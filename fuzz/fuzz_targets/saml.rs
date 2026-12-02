#![no_main]
//! XML, canonicalization and SAML responses: never panics, and canonical text is a fixed point that
//! reads back as the same element.

use libfuzzer_sys::fuzz_target;
use opngw_saml::c14n::canonicalize;
use opngw_saml::xml::{Comments, parse};
use opngw_saml::{Expected, metadata, verify_document};

fuzz_target!(|text: &str| {
    let _ = metadata::read(text);
    if let Ok(element) = parse(text, Comments::Reject) {
        let canonical = canonicalize(&element, &[], &[], None);
        let again = parse(&canonical, Comments::Reject).expect("canonical text is accepted");
        assert_eq!(canonicalize(&again, &[], &[], None), canonical);
        assert_eq!(again.local, element.local);
        assert_eq!(again.namespace, element.namespace);
    }
    let expected = Expected {
        issuer: "https://idp",
        audience: "https://sp",
        acs_url: "https://sp/acs",
        request_id: "_1",
        certificates: &[],
        now: 0,
    };
    // Nothing is signed by a configured key.
    assert!(verify_document(text, &expected).is_err());
});
