//! Checks against independent implementations: canonicalization as libxml2 does it, and responses
//! signed by signxml (`vectors/generate.py`); then attacks on those responses.

// Test helpers abort on setup errors; that is the desired behavior in tests.
#![allow(clippy::unwrap_used)]

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use opngw_saml::c14n::canonicalize;
use opngw_saml::dsig::Certificate;
use opngw_saml::xml::{Comments, parse};
use opngw_saml::{Assertion, Expected, SamlError, verify_document, verify_response};
use serde_json::Value;

/// 2026-11-24T12:01:00Z
const NOW: i64 = 1_795_521_660;

fn responses() -> Value {
    serde_json::from_str(include_str!("vectors/responses.json")).unwrap()
}

fn certificate(vectors: &Value, name: &str) -> Certificate {
    let der = STANDARD
        .decode(vectors["certificates"][name].as_str().unwrap())
        .unwrap();
    Certificate::from_der(&der).unwrap()
}

fn expected(certificates: &[Certificate]) -> Expected<'_> {
    Expected {
        issuer: "https://idp.example/metadata",
        audience: "https://console.example/saml/1",
        acs_url: "https://console.example/auth/sso/acs",
        request_id: "_req1",
        certificates,
        now: NOW,
    }
}

/// A vector as XML, with the certificate it is checked with.
fn document(vectors: &Value, name: &str) -> (String, Vec<Certificate>) {
    let case = vectors["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"].as_str().unwrap().starts_with(name))
        .unwrap();
    let xml = STANDARD.decode(case["response"].as_str().unwrap()).unwrap();
    let certificate = certificate(vectors, case["certificate"].as_str().unwrap());
    (String::from_utf8(xml).unwrap(), vec![certificate])
}

#[test]
fn canonicalization_matches_libxml2() {
    let vectors: Value = serde_json::from_str(include_str!("vectors/c14n.json")).unwrap();
    let vectors = vectors.as_array().unwrap();
    assert!(vectors.len() >= 400);
    for v in vectors {
        let xml = v["xml"].as_str().unwrap();
        let inclusive: Vec<String> = v["inclusive"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| p.as_str().unwrap().to_owned())
            .collect();
        let element = parse(xml, Comments::Reject).unwrap();
        let canonical = canonicalize(&element, &[], &inclusive, None);
        assert_eq!(canonical, v["canonical"].as_str().unwrap(), "{xml}");
        // Canonical text is stable, and what is read back is the same.
        let again = parse(&canonical, Comments::Reject).unwrap();
        assert_eq!(canonicalize(&again, &[], &inclusive, None), canonical);
    }
}

#[test]
fn responses_of_other_implementations_verify() {
    let vectors = responses();
    for case in vectors["cases"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let certificates = [certificate(&vectors, case["certificate"].as_str().unwrap())];
        let result = verify_response(case["response"].as_str().unwrap(), &expected(&certificates));
        match case["error"].as_str() {
            Some(error) => assert_eq!(format!("{:?}", result.unwrap_err()), error, "{name}"),
            None => check(&result.unwrap_or_else(|e| panic!("{name}: {e}"))),
        }
    }
}

fn check(assertion: &Assertion) {
    assert_eq!(assertion.subject, "subject-1");
    assert_eq!(assertion.values("email").unwrap(), ["Ada@corp.example"]);
    assert_eq!(assertion.values("groups").unwrap(), ["gw-editors", "A & B"]);
    assert_eq!(assertion.values("displayName").unwrap(), ["Ada Lövelace"]);
    assert_eq!(assertion.values("nothing"), None);
}

#[test]
fn any_changed_byte_is_noticed() {
    let vectors = responses();
    for name in ["entra", "adfs", "keycloak", "okta"] {
        let (xml, certificates) = document(&vectors, name);
        let (start, end) = if name == "adfs" {
            (xml.find("<samlp:Response").unwrap(), xml.len())
        } else {
            (
                xml.find("Assertion ").unwrap() - 6,
                xml.find("Assertion>").unwrap(),
            )
        };
        let original = verify_document(&xml, &expected(&certificates)).unwrap();
        let mut accepted = Vec::new();
        for at in start..end {
            if !xml.is_char_boundary(at) || !xml.is_char_boundary(at + 1) {
                continue;
            }
            let replacement = ["x", "&#x41;", " "][at % 3];
            let mut changed = xml.clone();
            changed.replace_range(at..=at, replacement);
            if let Ok(assertion) = verify_document(&changed, &expected(&certificates)) {
                // White space inside tags is not content, KeyInfo is not used.
                if assertion != original {
                    accepted.push((at, replacement));
                }
            }
        }
        assert_eq!(accepted, [], "{name}");
    }
}

/// The part of `xml` from `<{tag}` to `</{tag}>`.
fn part<'a>(xml: &'a str, tag: &str) -> &'a str {
    let start = xml.find(&format!("<{tag}")).unwrap();
    let end = xml.rfind(&format!("</{tag}>")).unwrap() + tag.len() + 3;
    &xml[start..end]
}

#[test]
fn signature_wrapping_is_rejected() {
    let vectors = responses();
    let (xml, certificates) = document(&vectors, "entra");
    let verify = |xml: &str| verify_document(xml, &expected(&certificates));
    check(&verify(&xml).unwrap());
    let signed = part(&xml, "Assertion").to_owned();
    let signature = part(&xml, "ds:Signature").to_owned();
    let evil = |id: &str| {
        signed
            .replace(&signature, "")
            .replace("_as1", id)
            .replace("subject-1", "admin")
    };
    let single = Err(SamlError::Invalid("exactly one assertion is expected"));
    // The classic variants: the forged assertion next to, around or inside the signed one.
    for wrapped in [
        xml.replace(&signed, &format!("{}{signed}", evil("_evil"))),
        xml.replace(&signed, &format!("{signed}{}", evil("_evil"))),
        xml.replace(
            &signed,
            &evil("_evil").replace("</Assertion>", &format!("{signed}</Assertion>")),
        ),
        xml.replace(
            &signed,
            &format!(
                "{}<samlp:Extensions>{signed}</samlp:Extensions>",
                evil("_evil")
            ),
        ),
        xml.replace(
            &signed,
            &evil("_evil").replace(
                "<Subject>",
                &format!(
                    "{}<Subject>",
                    signature.replace(
                        "</ds:Signature>",
                        &format!("<ds:Object>{signed}</ds:Object></ds:Signature>")
                    )
                ),
            ),
        ),
    ] {
        assert_eq!(verify(&wrapped), single);
    }
    // The same id twice.
    assert!(matches!(
        verify(&xml.replace(&signed, &format!("{}{signed}", evil("_as1")))),
        Err(SamlError::DuplicateId)
    ));
    // The signature moved to a forged assertion.
    let moved = evil("_as1").replace("<Subject>", &format!("{signature}<Subject>"));
    assert_eq!(
        verify(&xml.replace(&signed, &moved)),
        Err(SamlError::Digest)
    );
    let moved = evil("_evil").replace("<Subject>", &format!("{signature}<Subject>"));
    assert_eq!(
        verify(&xml.replace(&signed, &moved)),
        Err(SamlError::Reference)
    );
    // The assertion outside of the response's children, the signature elsewhere, two signatures.
    let nested = xml.replace(
        &signed,
        &format!("<samlp:Extensions>{signed}</samlp:Extensions>"),
    );
    assert_eq!(verify(&nested), single);
    let elsewhere = xml
        .replace(&signature, "")
        .replace("<samlp:Status>", &format!("{signature}<samlp:Status>"));
    assert_eq!(verify(&elsewhere), Err(SamlError::Reference));
    let twice = xml.replace(&signature, &format!("{signature}{signature}"));
    assert_eq!(verify(&twice), Err(SamlError::SignatureForm));
    assert_eq!(
        verify(&xml.replace(&signature, "")),
        Err(SamlError::Unsigned)
    );

    // Both signed: removing one or breaking one does not help.
    let (both, certificates) = document(&vectors, "keycloak");
    let verify = |xml: &str| verify_document(xml, &expected(&certificates));
    check(&verify(&both).unwrap());
    let changed = both.replace("subject-1", "admin");
    assert_eq!(verify(&changed), Err(SamlError::Digest));
    // A comment in the subject (CVE-2017-11427 and relatives).
    assert!(matches!(
        verify(&both.replace("subject-1", "subject<!-- -->-1")),
        Err(SamlError::Xml(_))
    ));
}

#[test]
fn the_accepted_profile_is_narrow() {
    let vectors = responses();
    let (xml, certificates) = document(&vectors, "adfs");
    let verify = |xml: &str| verify_document(xml, &expected(&certificates));
    check(&verify(&xml).unwrap());
    let replaced = |from: &str, to: &str| {
        assert!(xml.contains(from), "{from}");
        verify(&xml.replace(from, to)).unwrap_err()
    };
    assert_eq!(
        replaced(
            "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256",
            "http://www.w3.org/2000/09/xmldsig#rsa-sha1"
        ),
        SamlError::Algorithm
    );
    assert_eq!(
        replaced(
            "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256",
            "http://www.w3.org/2000/09/xmldsig#hmac-sha1"
        ),
        SamlError::Algorithm
    );
    assert_eq!(
        replaced(
            "http://www.w3.org/2001/04/xmlenc#sha256",
            "http://www.w3.org/2000/09/xmldsig#sha1"
        ),
        SamlError::Algorithm
    );
    assert_eq!(
        replaced("URI=\"#_resp1\"", "URI=\"\""),
        SamlError::Reference
    );
    assert_eq!(
        replaced(
            "http://www.w3.org/2000/09/xmldsig#enveloped-signature",
            "http://www.w3.org/TR/1999/REC-xslt-19991116"
        ),
        SamlError::Algorithm
    );
    assert!(matches!(
        verify(&xml.replace("<?xml version='1.0' encoding='UTF-8'?>", "<!DOCTYPE x []>")),
        Err(SamlError::Xml(_))
    ));
    assert_eq!(
        verify(&xml.replace("status:Success", "status:Responder")),
        Err(SamlError::Status("Responder".into()))
    );
    assert_eq!(
        verify(&xml.replace("saml:AttributeStatement", "saml:EncryptedAttribute")),
        Err(SamlError::Encrypted)
    );
    assert_eq!(
        verify_response("%%%", &expected(&certificates)),
        Err(SamlError::Encoding)
    );
}

#[test]
fn responses_fit_to_request_service_and_time() {
    let vectors = responses();
    for name in ["entra", "adfs"] {
        let (xml, certificates) = document(&vectors, name);
        let base = expected(&certificates);
        let reject = |expected: Expected<'_>| match verify_document(&xml, &expected) {
            Err(SamlError::Invalid(reason)) => reason,
            other => panic!("{other:?}"),
        };
        assert_eq!(
            reject(Expected {
                request_id: "_req2",
                ..base
            }),
            "the response does not answer this request"
        );
        assert_eq!(
            reject(Expected {
                acs_url: "https://other.example/acs",
                ..base
            }),
            "the response is meant for another address"
        );
        assert_eq!(
            reject(Expected {
                audience: "https://other.example",
                ..base
            }),
            "the assertion is meant for another service"
        );
        assert_eq!(
            reject(Expected {
                issuer: "https://other.example",
                ..base
            }),
            "the response is from another issuer"
        );
        // Confirmation ends at 12:05, conditions start at 11:55; one minute of tolerance.
        assert_eq!(
            reject(Expected {
                now: NOW + 4 * 60 + 60,
                ..base
            }),
            "the subject is not confirmed for this request, address and time"
        );
        assert_eq!(
            reject(Expected {
                now: NOW - 8 * 60,
                ..base
            }),
            "the assertion is not valid now"
        );
        assert!(
            verify_document(
                &xml,
                &Expected {
                    now: NOW + 4 * 60 + 59,
                    ..base
                }
            )
            .is_ok()
        );
    }
}

#[test]
fn requests_and_metadata() {
    use opngw_saml::{authn_request, metadata, redirect_parameter};
    let at = time::OffsetDateTime::from_unix_timestamp(NOW).unwrap();
    let request = authn_request(
        "_1",
        at,
        "https://idp.example/sso?a=1&b=2",
        "https://sp",
        "https://sp/acs",
    );
    let parsed = parse(&request, Comments::Reject).unwrap();
    assert_eq!(
        parsed.attribute("IssueInstant"),
        Some("2026-11-24T12:01:00Z")
    );
    assert_eq!(
        parsed.attribute("Destination"),
        Some("https://idp.example/sso?a=1&b=2")
    );
    // One stored DEFLATE block.
    let deflated = STANDARD.decode(redirect_parameter(&request)).unwrap();
    assert_eq!(deflated[0], 1);
    assert_eq!(&deflated[5..], request.as_bytes());

    let vectors = responses();
    let certificate = vectors["certificates"]["rsa"].as_str().unwrap();
    let idp = |body: &str| {
        format!(
            "<?xml version=\"1.0\"?><!-- c --><EntityDescriptor xmlns=\"urn:oasis:names:tc:SAML:2.0:metadata\" \
             entityID=\"https://idp.example/metadata\">{body}</EntityDescriptor>"
        )
    };
    let descriptor = format!(
        "<IDPSSODescriptor><KeyDescriptor use=\"signing\"><KeyInfo xmlns=\"http://www.w3.org/2000/09/xmldsig#\">\
         <X509Data><X509Certificate>\n{certificate}\n</X509Certificate></X509Data></KeyInfo></KeyDescriptor>\
         <SingleSignOnService Binding=\"urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST\" Location=\"https://idp.example/post\"/>\
         <SingleSignOnService Binding=\"urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect\" Location=\"https://idp.example/sso\"/>\
         </IDPSSODescriptor>"
    );
    let read = metadata::read(&idp(&descriptor)).unwrap();
    assert_eq!(read.entity_id, "https://idp.example/metadata");
    assert_eq!(read.sso_url, "https://idp.example/sso");
    assert_eq!(read.certificates, [certificate]);
    assert!(metadata::read(&idp("")).is_err());
    assert!(metadata::read(&idp(&format!("{descriptor}{descriptor}"))).is_err());
    assert!(metadata::read(&idp(&descriptor.replace("signing", "encryption"))).is_err());
    let own = parse(
        &metadata::write("https://sp?a&b", "https://sp/acs"),
        Comments::Reject,
    )
    .unwrap();
    assert_eq!(own.attribute("entityID"), Some("https://sp?a&b"));
}
