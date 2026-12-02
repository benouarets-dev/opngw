//! SAML 2.0 service provider for web browser single sign-on (ADR-0047, D18): authentication requests
//! (HTTP redirect), responses (HTTP POST) and metadata. No I/O. The verifier accepts one strict
//! profile and takes every value from the bytes that were signed, so a document that was rearranged
//! around a valid signature (signature wrapping) cannot smuggle anything in.

pub mod c14n;
pub mod dsig;
pub mod metadata;
pub mod xml;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::dsig::{Certificate, DS};
use crate::xml::{Comments, Declaration, Element, XmlError};

/// Namespace of assertions.
pub const SAML: &str = "urn:oasis:names:tc:SAML:2.0:assertion";
/// Namespace of the protocol.
pub const SAMLP: &str = "urn:oasis:names:tc:SAML:2.0:protocol";
const SUCCESS: &str = "urn:oasis:names:tc:SAML:2.0:status:Success";
const BEARER: &str = "urn:oasis:names:tc:SAML:2.0:cm:bearer";
const TRANSIENT: &str = "urn:oasis:names:tc:SAML:2.0:nameid-format:transient";
/// Name identifiers that are e-mail addresses.
pub const EMAIL_FORMAT: &str = "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress";
/// Difference between clocks that is tolerated.
const SKEW_SECONDS: i64 = 60;
/// Most values of all attributes.
const MAX_VALUES: usize = 2_000;

/// Why a response is not accepted.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SamlError {
    /// Not base64 or not UTF-8.
    #[error("the message is not readable")]
    Encoding,
    /// XML that is not accepted.
    #[error("XML: {0}")]
    Xml(#[from] XmlError),
    /// A certificate that cannot be used.
    #[error("not an RSA, P-256 or P-384 certificate")]
    Certificate,
    /// An id given twice.
    #[error("an ID is used twice")]
    DuplicateId,
    /// Nothing is signed.
    #[error("neither the response nor the assertion is signed")]
    Unsigned,
    /// A signature outside the accepted profile.
    #[error("the signature has an unexpected form")]
    SignatureForm,
    /// An algorithm that is not accepted (SHA-1, other canonicalizations, other keys).
    #[error("the signature uses an algorithm that is not accepted")]
    Algorithm,
    /// The signature refers to something else.
    #[error("the signature does not refer to its parent")]
    Reference,
    /// The content was changed.
    #[error("the digest does not match")]
    Digest,
    /// Not signed by a configured key.
    #[error("the signature does not match a configured certificate")]
    Signature,
    /// Encrypted assertions.
    #[error("encrypted assertions are not supported; turn encryption off at the identity provider")]
    Encrypted,
    /// The identity provider reported a failure.
    #[error("the identity provider answered {0}")]
    Status(String),
    /// Anything else that does not fit.
    #[error("{0}")]
    Invalid(&'static str),
}

/// What a response has to fit to.
#[derive(Debug, Clone, Copy)]
pub struct Expected<'a> {
    /// Entity id of the identity provider.
    pub issuer: &'a str,
    /// Own entity id.
    pub audience: &'a str,
    /// Own assertion consumer service URL.
    pub acs_url: &'a str,
    /// Id of the authentication request.
    pub request_id: &'a str,
    /// Configured signing certificates of the identity provider.
    pub certificates: &'a [Certificate],
    /// Now (Unix time).
    pub now: i64,
}

/// A verified assertion.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Assertion {
    /// `NameID`.
    pub subject: String,
    /// Format of the `NameID`, empty if not given.
    pub subject_format: String,
    /// Attributes in order: name and values.
    pub attributes: Vec<(String, Vec<String>)>,
}

impl Assertion {
    /// Values of an attribute (all of its occurrences); `None` if there is none.
    #[must_use]
    pub fn values(&self, name: &str) -> Option<Vec<&str>> {
        let mut found = self.attributes.iter().filter(|(n, _)| n == name).peekable();
        found.peek()?;
        Some(
            found
                .flat_map(|(_, values)| values.iter().map(String::as_str))
                .collect(),
        )
    }
}

fn invalid<T>(reason: &'static str) -> Result<T, SamlError> {
    Err(SamlError::Invalid(reason))
}

/// Verifies a `SAMLResponse` parameter.
///
/// # Errors
///
/// Returns the first failing check.
pub fn verify_response(encoded: &str, expected: &Expected<'_>) -> Result<Assertion, SamlError> {
    let compact: String = encoded
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    if compact.len() > xml::MAX_BYTES / 3 * 4 + 4 {
        return Err(SamlError::Encoding);
    }
    let bytes = STANDARD.decode(compact).map_err(|_| SamlError::Encoding)?;
    let text = String::from_utf8(bytes).map_err(|_| SamlError::Encoding)?;
    verify_document(&text, expected)
}

/// Verifies a decoded response.
///
/// # Errors
///
/// Returns the first failing check.
pub fn verify_document(text: &str, expected: &Expected<'_>) -> Result<Assertion, SamlError> {
    let document = xml::parse(text, Comments::Reject)?;
    if !document.is(SAMLP, "Response") {
        return invalid("not a response");
    }
    check_ids(&document)?;
    check_single_assertion(&document)?;
    check_status(&document)?;
    let signed_response = has_signature(&document);

    // From here on only signed bytes are read again.
    let (response, scope) = if signed_response {
        let signed = dsig::verify_enveloped(&document, &[], expected.certificates)?;
        (xml::parse(&signed, Comments::Reject)?, Vec::new())
    } else {
        (document, Vec::<Declaration>::new())
    };
    check_response(&response, expected)?;
    let assertion = response
        .only(SAML, "Assertion")
        .ok_or(SamlError::Invalid("exactly one assertion is expected"))?;
    if has_signature(assertion) {
        let mut scope = scope;
        scope.extend(response.declarations.iter().cloned());
        let signed = dsig::verify_enveloped(assertion, &scope, expected.certificates)?;
        return read_assertion(&xml::parse(&signed, Comments::Reject)?, expected);
    }
    if !signed_response {
        return Err(SamlError::Unsigned);
    }
    read_assertion(assertion, expected)
}

fn has_signature(element: &Element) -> bool {
    element.elements().any(|e| e.is(DS, "Signature"))
}

/// Ids are unique, so a reference cannot mean two elements.
fn check_ids(document: &Element) -> Result<(), SamlError> {
    let mut seen = std::collections::HashSet::new();
    let mut twice = false;
    document.walk(&mut |e| {
        for a in &e.attributes {
            if a.local.eq_ignore_ascii_case("id") && !seen.insert(a.value.as_str()) {
                twice = true;
            }
        }
    });
    if twice {
        Err(SamlError::DuplicateId)
    } else {
        Ok(())
    }
}

/// One assertion in the whole document, and it is a child of the response.
fn check_single_assertion(document: &Element) -> Result<(), SamlError> {
    let (mut assertions, mut encrypted) = (0, 0);
    document.walk(&mut |e| {
        if e.local == "Assertion" {
            assertions += 1;
        }
        if e.local.starts_with("Encrypted") {
            encrypted += 1;
        }
    });
    if encrypted > 0 {
        return Err(SamlError::Encrypted);
    }
    // A failure has no assertion; its status is reported first.
    if assertions > 1 || (assertions == 1 && document.only(SAML, "Assertion").is_none()) {
        return invalid("exactly one assertion is expected");
    }
    Ok(())
}

fn check_status(response: &Element) -> Result<(), SamlError> {
    let code = response
        .only(SAMLP, "Status")
        .and_then(|s| s.only(SAMLP, "StatusCode"))
        .ok_or(SamlError::Invalid("no status"))?;
    let value = code.attribute("Value").unwrap_or_default();
    if value == SUCCESS {
        return Ok(());
    }
    let detail = code
        .only(SAMLP, "StatusCode")
        .and_then(|c| c.attribute("Value"))
        .unwrap_or(value);
    let short: String = detail
        .rsplit(':')
        .next()
        .unwrap_or_default()
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .take(64)
        .collect();
    Err(SamlError::Status(short))
}

fn check_response(response: &Element, expected: &Expected<'_>) -> Result<(), SamlError> {
    if !response.is(SAMLP, "Response") || response.attribute("Version") != Some("2.0") {
        return invalid("not a SAML 2.0 response");
    }
    check_status(response)?;
    if response.attribute("InResponseTo") != Some(expected.request_id) {
        return invalid("the response does not answer this request");
    }
    if response
        .attribute("Destination")
        .is_some_and(|d| d != expected.acs_url)
    {
        return invalid("the response is meant for another address");
    }
    let mut issuers = response.all(SAML, "Issuer");
    if issuers.any(|i| i.text().as_deref() != Some(expected.issuer)) {
        return invalid("the response is from another issuer");
    }
    Ok(())
}

fn instant(element: &Element, name: &str) -> Result<Option<i64>, SamlError> {
    element
        .attribute(name)
        .map(|t| {
            OffsetDateTime::parse(t, &Rfc3339)
                .map(OffsetDateTime::unix_timestamp)
                .map_err(|_| SamlError::Invalid("a time is not readable"))
        })
        .transpose()
}

/// Whether now is within `NotBefore` and `NotOnOrAfter` (with tolerance).
fn in_time(element: &Element, now: i64) -> Result<bool, SamlError> {
    let after_start = instant(element, "NotBefore")?.is_none_or(|t| now + SKEW_SECONDS >= t);
    let before_end = instant(element, "NotOnOrAfter")?.is_none_or(|t| now - SKEW_SECONDS < t);
    Ok(after_start && before_end)
}

fn read_assertion(assertion: &Element, expected: &Expected<'_>) -> Result<Assertion, SamlError> {
    if !assertion.is(SAML, "Assertion") || assertion.attribute("Version") != Some("2.0") {
        return invalid("not a SAML 2.0 assertion");
    }
    let issuer = assertion.only(SAML, "Issuer").and_then(Element::text);
    if issuer.as_deref() != Some(expected.issuer) {
        return invalid("the assertion is from another issuer");
    }
    let subject = assertion
        .only(SAML, "Subject")
        .ok_or(SamlError::Invalid("exactly one subject is expected"))?;
    let name_id = subject
        .only(SAML, "NameID")
        .ok_or(SamlError::Invalid("exactly one NameID is expected"))?;
    let format = name_id.attribute("Format").unwrap_or_default();
    if format == TRANSIENT {
        return invalid("transient name identifiers cannot be linked to an account");
    }
    let name = name_id
        .text()
        .filter(|n| !n.is_empty() && n.len() <= 512)
        .ok_or(SamlError::Invalid("the NameID is empty or too long"))?;
    check_confirmation(subject, expected)?;
    check_conditions(assertion, expected)?;
    if assertion.all(SAML, "AuthnStatement").next().is_none() {
        return invalid("no authentication statement");
    }

    let mut attributes = Vec::new();
    let mut count = 0;
    for statement in assertion.all(SAML, "AttributeStatement") {
        for attribute in statement.all(SAML, "Attribute") {
            let Some(name) = attribute.attribute("Name") else {
                return invalid("an attribute has no name");
            };
            let mut values = Vec::new();
            for value in attribute.all(SAML, "AttributeValue") {
                count += 1;
                if count > MAX_VALUES {
                    return invalid("too many attribute values");
                }
                // Values with elements inside (rare, e.g. eduPersonTargetedID) are not used.
                if let Some(text) = value.text() {
                    values.push(text);
                }
            }
            attributes.push((name.to_owned(), values));
        }
    }
    Ok(Assertion {
        subject: name,
        subject_format: format.to_owned(),
        attributes,
    })
}

/// A bearer confirmation for this request and address that is still valid.
fn check_confirmation(subject: &Element, expected: &Expected<'_>) -> Result<(), SamlError> {
    for confirmation in subject.all(SAML, "SubjectConfirmation") {
        if confirmation.attribute("Method") != Some(BEARER) {
            continue;
        }
        let Some(data) = confirmation.only(SAML, "SubjectConfirmationData") else {
            continue;
        };
        // The end is required, a start is not allowed (profiles §4.1.4.2).
        if data.attribute("NotOnOrAfter").is_some()
            && data.attribute("NotBefore").is_none()
            && in_time(data, expected.now)?
            && data.attribute("Recipient") == Some(expected.acs_url)
            && data.attribute("InResponseTo") == Some(expected.request_id)
        {
            return Ok(());
        }
    }
    invalid("the subject is not confirmed for this request, address and time")
}

fn check_conditions(assertion: &Element, expected: &Expected<'_>) -> Result<(), SamlError> {
    let conditions = assertion
        .only(SAML, "Conditions")
        .ok_or(SamlError::Invalid("exactly one Conditions is expected"))?;
    if !in_time(conditions, expected.now)? {
        return invalid("the assertion is not valid now");
    }
    let mut restricted = false;
    for condition in conditions.elements() {
        match (condition.namespace.as_str(), condition.local.as_str()) {
            (SAML, "AudienceRestriction") => {
                restricted = true;
                let meant = condition
                    .all(SAML, "Audience")
                    .any(|a| a.text().as_deref() == Some(expected.audience));
                if !meant {
                    return invalid("the assertion is meant for another service");
                }
            }
            // Every request is answered once; no proxying.
            (SAML, "OneTimeUse" | "ProxyRestriction") => {}
            _ => return invalid("an unknown condition"),
        }
    }
    if restricted {
        Ok(())
    } else {
        invalid("the assertion names no audience")
    }
}

/// Escapes text for XML.
pub(crate) fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            c => out.push(c),
        }
    }
    out
}

/// An authentication request.
#[must_use]
pub fn authn_request(
    id: &str,
    issued_at: OffsetDateTime,
    destination: &str,
    issuer: &str,
    acs_url: &str,
) -> String {
    let instant = issued_at
        .replace_nanosecond(0)
        .unwrap_or(issued_at)
        .format(&Rfc3339)
        .unwrap_or_default();
    format!(
        "<samlp:AuthnRequest xmlns:samlp=\"{SAMLP}\" xmlns:saml=\"{SAML}\" ID=\"{}\" Version=\"2.0\" \
         IssueInstant=\"{instant}\" Destination=\"{}\" AssertionConsumerServiceURL=\"{}\" \
         ProtocolBinding=\"urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST\">\
         <saml:Issuer>{}</saml:Issuer>\
         <samlp:NameIDPolicy AllowCreate=\"true\"/></samlp:AuthnRequest>",
        escape(id),
        escape(destination),
        escape(acs_url),
        escape(issuer),
    )
}

/// The `SAMLRequest` parameter of the redirect binding: DEFLATE and base64. Stored blocks are valid
/// DEFLATE, so no compressor is needed for a message of this size.
#[must_use]
pub fn redirect_parameter(message: &str) -> String {
    let mut deflated = Vec::with_capacity(message.len() + 16);
    let mut blocks = message.as_bytes().chunks(usize::from(u16::MAX)).peekable();
    while let Some(block) = blocks.next() {
        let len = u16::try_from(block.len()).unwrap_or(u16::MAX);
        deflated.push(u8::from(blocks.peek().is_none()));
        deflated.extend_from_slice(&len.to_le_bytes());
        deflated.extend_from_slice(&(!len).to_le_bytes());
        deflated.extend_from_slice(block);
    }
    STANDARD.encode(deflated)
}
