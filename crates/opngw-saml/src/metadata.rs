//! Metadata: what an identity provider publishes about itself (pasted by an administrator) and what
//! identity providers import about opngw.

use crate::dsig::{Certificate, DS, certificate_der};
use crate::xml::{Comments, Element, parse};
use crate::{EMAIL_FORMAT, SamlError, escape};

const MD: &str = "urn:oasis:names:tc:SAML:2.0:metadata";
const REDIRECT: &str = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect";
const PROTOCOL: &str = "urn:oasis:names:tc:SAML:2.0:protocol";

/// An identity provider as its metadata describes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdpMetadata {
    /// Entity id.
    pub entity_id: String,
    /// Single sign-on address (redirect binding).
    pub sso_url: String,
    /// Signing certificates, base64 (DER).
    pub certificates: Vec<String>,
}

fn find<'a>(root: &'a Element, local: &'a str) -> Vec<&'a Element> {
    let mut found = Vec::new();
    root.walk(&mut |e| {
        if e.is(MD, local) {
            found.push(e);
        }
    });
    found
}

/// Reads the metadata of one identity provider. A signature on it is not checked: the administrator
/// vouches for what they paste.
///
/// # Errors
///
/// Returns what is missing.
pub fn read(text: &str) -> Result<IdpMetadata, SamlError> {
    let root = parse(text.trim_start_matches('\u{feff}'), Comments::Skip)?;
    let idps = find(&root, "IDPSSODescriptor");
    let [idp] = idps.as_slice() else {
        return Err(SamlError::Invalid(
            "the metadata must describe exactly one identity provider",
        ));
    };
    let entity_id = find(&root, "EntityDescriptor")
        .into_iter()
        .find(|e| e.elements().any(|c| std::ptr::eq(c, *idp)))
        .and_then(|e| e.attribute("entityID"))
        .ok_or(SamlError::Invalid("the metadata has no entityID"))?;
    let sso_url = idp
        .all(MD, "SingleSignOnService")
        .find(|s| s.attribute("Binding") == Some(REDIRECT))
        .and_then(|s| s.attribute("Location"))
        .ok_or(SamlError::Invalid(
            "the identity provider offers no redirect binding",
        ))?;
    let mut certificates = Vec::new();
    for key in idp.all(MD, "KeyDescriptor") {
        if key.attribute("use").is_some_and(|u| u != "signing") {
            continue;
        }
        key.walk(&mut |e| {
            if e.is(DS, "X509Certificate")
                && let Some(text) = e.text()
            {
                let compact: String = text.chars().filter(|c| !c.is_whitespace()).collect();
                if !certificates.contains(&compact) {
                    certificates.push(compact);
                }
            }
        });
    }
    if certificates.is_empty() {
        return Err(SamlError::Invalid(
            "the metadata has no signing certificate",
        ));
    }
    for certificate in &certificates {
        Certificate::from_der(&certificate_der(certificate)?)?;
    }
    Ok(IdpMetadata {
        entity_id: entity_id.to_owned(),
        sso_url: sso_url.to_owned(),
        certificates,
    })
}

/// Metadata of opngw as service provider.
#[must_use]
pub fn write(entity_id: &str, acs_url: &str) -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <md:EntityDescriptor xmlns:md=\"{MD}\" entityID=\"{}\">\
         <md:SPSSODescriptor AuthnRequestsSigned=\"false\" WantAssertionsSigned=\"true\" \
         protocolSupportEnumeration=\"{PROTOCOL}\">\
         <md:NameIDFormat>urn:oasis:names:tc:SAML:2.0:nameid-format:persistent</md:NameIDFormat>\
         <md:NameIDFormat>{EMAIL_FORMAT}</md:NameIDFormat>\
         <md:AssertionConsumerService Binding=\"urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST\" \
         Location=\"{}\" index=\"0\" isDefault=\"true\"/>\
         </md:SPSSODescriptor></md:EntityDescriptor>\n",
        escape(entity_id),
        escape(acs_url),
    )
}
