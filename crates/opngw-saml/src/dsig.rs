//! Enveloped XML signatures, one profile only (D18): one reference to the parent element, the
//! transforms `enveloped-signature` and exclusive canonicalization, SHA-2, RSA (PKCS #1 v1.5) or
//! ECDSA, and keys from the configuration. `KeyInfo` is never used.

use std::fmt::Write as _;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use ring::digest;
use ring::signature::{self, UnparsedPublicKey, VerificationAlgorithm};
use x509_parser::prelude::{FromDer, X509Certificate};

use crate::SamlError;
use crate::c14n::{self, canonicalize};
use crate::xml::{Declaration, Element, Node};

/// Namespace of XML signatures.
pub const DS: &str = "http://www.w3.org/2000/09/xmldsig#";
const ENVELOPED: &str = "http://www.w3.org/2000/09/xmldsig#enveloped-signature";

/// A key that may sign, from a certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicKey {
    kind: KeyKind,
    bytes: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KeyKind {
    Rsa,
    P256,
    P384,
}

/// A signing certificate. Its validity is for people to see; the key is trusted because it is
/// configured, as with every SAML metadata exchange.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Certificate {
    /// Key.
    pub key: PublicKey,
    /// Subject.
    pub subject: String,
    /// SHA-256 of the DER form, hex.
    pub fingerprint: String,
    /// End of validity (Unix time).
    pub not_after: i64,
}

/// DER bytes of a certificate given as PEM or as bare base64 (metadata).
///
/// # Errors
///
/// Returns an error if the text is neither.
pub fn certificate_der(text: &str) -> Result<Vec<u8>, SamlError> {
    let body: String = text
        .lines()
        .filter(|l| !l.trim_start().starts_with("-----"))
        .flat_map(str::chars)
        .filter(|c| !c.is_whitespace())
        .collect();
    STANDARD
        .decode(body)
        .ok()
        .filter(|der| !der.is_empty() && der.len() <= 16 * 1024)
        .ok_or(SamlError::Certificate)
}

impl Certificate {
    /// Reads a certificate (DER).
    ///
    /// # Errors
    ///
    /// Returns an error for anything but an RSA, P-256 or P-384 certificate.
    pub fn from_der(der: &[u8]) -> Result<Self, SamlError> {
        let (rest, cert) = X509Certificate::from_der(der).map_err(|_| SamlError::Certificate)?;
        if !rest.is_empty() {
            return Err(SamlError::Certificate);
        }
        let spki = cert.public_key();
        let curve = spki
            .algorithm
            .parameters
            .as_ref()
            .and_then(|p| p.as_oid().ok())
            .map(|oid| oid.to_id_string());
        let kind = match (
            spki.algorithm.algorithm.to_id_string().as_str(),
            curve.as_deref(),
        ) {
            ("1.2.840.113549.1.1.1", _) => KeyKind::Rsa,
            ("1.2.840.10045.2.1", Some("1.2.840.10045.3.1.7")) => KeyKind::P256,
            ("1.2.840.10045.2.1", Some("1.3.132.0.34")) => KeyKind::P384,
            _ => return Err(SamlError::Certificate),
        };
        let mut fingerprint = String::with_capacity(64);
        for byte in digest::digest(&digest::SHA256, der).as_ref() {
            let _ = write!(fingerprint, "{byte:02x}");
        }
        Ok(Self {
            key: PublicKey {
                kind,
                bytes: spki.subject_public_key.data.to_vec(),
            },
            subject: cert.subject().to_string(),
            fingerprint,
            not_after: cert.validity().not_after.timestamp(),
        })
    }
}

/// Algorithm of a signature method for a kind of key.
fn algorithm(method: &str, kind: KeyKind) -> Option<&'static dyn VerificationAlgorithm> {
    const MORE: &str = "http://www.w3.org/2001/04/xmldsig-more#";
    let name = method.strip_prefix(MORE)?;
    Some(match (name, kind) {
        ("rsa-sha256", KeyKind::Rsa) => &signature::RSA_PKCS1_2048_8192_SHA256,
        ("rsa-sha384", KeyKind::Rsa) => &signature::RSA_PKCS1_2048_8192_SHA384,
        ("rsa-sha512", KeyKind::Rsa) => &signature::RSA_PKCS1_2048_8192_SHA512,
        ("ecdsa-sha256", KeyKind::P256) => &signature::ECDSA_P256_SHA256_FIXED,
        ("ecdsa-sha384", KeyKind::P384) => &signature::ECDSA_P384_SHA384_FIXED,
        _ => return None,
    })
}

fn digest_algorithm(method: &str) -> Option<&'static digest::Algorithm> {
    match method {
        "http://www.w3.org/2001/04/xmlenc#sha256" => Some(&digest::SHA256),
        "http://www.w3.org/2001/04/xmldsig-more#sha384" => Some(&digest::SHA384),
        "http://www.w3.org/2001/04/xmlenc#sha512" => Some(&digest::SHA512),
        _ => None,
    }
}

/// Text between elements may only be white space.
fn children<const N: usize>(element: &Element) -> Result<[&Element; N], SamlError> {
    let blank = element.children.iter().all(|n| match n {
        Node::Text(t) => t.chars().all(char::is_whitespace),
        Node::Element(_) => true,
    });
    let list: Vec<&Element> = element.elements().collect();
    match (blank, list.try_into()) {
        (true, Ok(list)) => Ok(list),
        _ => Err(SamlError::SignatureForm),
    }
}

/// The only attribute of an element.
fn sole_attribute<'a>(element: &'a Element, name: &str) -> Result<&'a str, SamlError> {
    match element.attributes.as_slice() {
        [a] if a.namespace.is_empty() && a.local == name => Ok(&a.value),
        _ => Err(SamlError::SignatureForm),
    }
}

fn expect<'a>(element: &'a Element, local: &str) -> Result<&'a Element, SamlError> {
    if element.is(DS, local) {
        Ok(element)
    } else {
        Err(SamlError::SignatureForm)
    }
}

fn decode(element: &Element) -> Result<Vec<u8>, SamlError> {
    let text: String = element
        .text()
        .ok_or(SamlError::SignatureForm)?
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    STANDARD.decode(text).map_err(|_| SamlError::SignatureForm)
}

/// Prefixes of an exclusive canonicalization, the only one accepted.
fn exclusive(method: &Element) -> Result<Vec<String>, SamlError> {
    if sole_attribute(method, "Algorithm")? != c14n::EXCLUSIVE {
        return Err(SamlError::Algorithm);
    }
    let parameters: Vec<&Element> = method.elements().collect();
    match parameters.as_slice() {
        [] => Ok(Vec::new()),
        [p] if p.is(c14n::EXCLUSIVE, "InclusiveNamespaces") => Ok(sole_attribute(p, "PrefixList")?
            .split_ascii_whitespace()
            .map(str::to_owned)
            .collect()),
        _ => Err(SamlError::SignatureForm),
    }
}

/// Checks the signature that is a child of `element` and returns what was signed: the canonical form
/// of the element without that signature. `inherited` are the namespace declarations around the
/// element, outermost first.
///
/// Callers must take everything they use from the returned text, not from the document.
///
/// # Errors
///
/// Returns why the signature is not accepted.
pub fn verify_enveloped(
    element: &Element,
    inherited: &[Declaration],
    keys: &[Certificate],
) -> Result<String, SamlError> {
    let signature = element
        .only(DS, "Signature")
        .ok_or(SamlError::SignatureForm)?;
    let id = element.attribute("ID").ok_or(SamlError::SignatureForm)?;
    let list: Vec<&Element> = signature.elements().collect();
    let (info, value) = match list.as_slice() {
        [info, value] => (*info, *value),
        [info, value, key_info] if key_info.is(DS, "KeyInfo") => (*info, *value),
        _ => return Err(SamlError::SignatureForm),
    };
    let (info, value) = (
        expect(info, "SignedInfo")?,
        expect(value, "SignatureValue")?,
    );
    let [c14n_method, signature_method, reference] = children::<3>(info)?;
    let info_prefixes = exclusive(expect(c14n_method, "CanonicalizationMethod")?)?;
    let method = sole_attribute(expect(signature_method, "SignatureMethod")?, "Algorithm")?;
    if signature_method.elements().next().is_some() {
        return Err(SamlError::SignatureForm);
    }

    let reference = expect(reference, "Reference")?;
    if reference.attribute("URI").and_then(|u| u.strip_prefix('#')) != Some(id) {
        return Err(SamlError::Reference);
    }
    let [transforms, digest_method, digest_value] = children::<3>(reference)?;
    let [enveloped, canonical] = children::<2>(expect(transforms, "Transforms")?)?;
    let (enveloped, canonical) = (
        expect(enveloped, "Transform")?,
        expect(canonical, "Transform")?,
    );
    if sole_attribute(enveloped, "Algorithm")? != ENVELOPED || enveloped.elements().next().is_some()
    {
        return Err(SamlError::Algorithm);
    }
    let prefixes = exclusive(canonical)?;
    let digest_name = sole_attribute(expect(digest_method, "DigestMethod")?, "Algorithm")?;
    let digest_algorithm = digest_algorithm(digest_name).ok_or(SamlError::Algorithm)?;
    let expected = decode(expect(digest_value, "DigestValue")?)?;

    let signed = canonicalize(element, inherited, &prefixes, Some(signature));
    if digest::digest(digest_algorithm, signed.as_bytes()).as_ref() != expected.as_slice() {
        return Err(SamlError::Digest);
    }

    let mut scope = inherited.to_vec();
    scope.extend(element.declarations.iter().cloned());
    scope.extend(signature.declarations.iter().cloned());
    let message = canonicalize(info, &scope, &info_prefixes, None);
    let value = decode(value)?;
    let mut usable = false;
    for certificate in keys {
        if let Some(algorithm) = algorithm(method, certificate.key.kind) {
            usable = true;
            let key = UnparsedPublicKey::new(algorithm, &certificate.key.bytes);
            if key.verify(message.as_bytes(), &value).is_ok() {
                return Ok(signed);
            }
        }
    }
    Err(if usable {
        SamlError::Signature
    } else {
        SamlError::Algorithm
    })
}
