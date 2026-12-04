//! SAML 2.0 settings of an identity provider and what its assertions say about a person (ADR-0047).

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use opngw_saml::dsig::{Certificate, certificate_der};
use opngw_saml::{Assertion, EMAIL_FORMAT, Expected, SamlError};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use utoipa::ToSchema;

use super::oidc;

/// Most signing certificates (rotation needs two).
const MAX_CERTIFICATES: usize = 5;

/// SAML 2.0 settings. `entity_id`, `sso_url` and `certificates` can come from the metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SamlConfig {
    /// Entity id of the identity provider.
    #[serde(default)]
    pub entity_id: String,
    /// Single sign-on address (redirect binding).
    #[serde(default)]
    pub sso_url: String,
    /// Signing certificates (PEM or base64).
    #[serde(default)]
    pub certificates: Vec<String>,
    /// Attribute with the e-mail address; without it a `NameID` in e-mail format counts.
    #[serde(default = "default_email")]
    pub email_attribute: String,
    /// Attribute with the display name.
    #[serde(default = "default_name")]
    pub name_attribute: String,
    /// Attribute with the groups (group → role mapping).
    #[serde(default = "default_groups")]
    pub groups_attribute: String,
}

fn default_email() -> String {
    "email".into()
}

fn default_name() -> String {
    "displayName".into()
}

fn default_groups() -> String {
    "groups".into()
}

/// A configured certificate, for people.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct CertificateInfo {
    /// Subject.
    pub subject: String,
    /// SHA-256 fingerprint.
    pub fingerprint: String,
    /// End of validity.
    #[serde(with = "time::serde::rfc3339")]
    pub not_after: OffsetDateTime,
}

impl SamlConfig {
    /// Checks the settings.
    pub(super) fn validate(&self) -> Result<(), String> {
        if self.entity_id.trim().is_empty() || self.entity_id.len() > 1024 {
            return Err("entity_id is required".into());
        }
        oidc::check_url(&self.sso_url)?;
        if self.certificates.is_empty() || self.certificates.len() > MAX_CERTIFICATES {
            return Err(format!("1 to {MAX_CERTIFICATES} signing certificates"));
        }
        self.keys().map_err(|e| format!("certificates: {e}"))?;
        for name in [
            &self.email_attribute,
            &self.name_attribute,
            &self.groups_attribute,
        ] {
            if name.trim().is_empty() || name.len() > 256 {
                return Err("attribute names have 1 to 256 characters".into());
            }
        }
        Ok(())
    }

    /// Brings certificates into one form, so the same one is stored once.
    pub fn normalize(&mut self) {
        let mut seen = Vec::new();
        for certificate in &self.certificates {
            let der = certificate_der(certificate)
                .map_or_else(|_| certificate.clone(), |der| STANDARD.encode(der));
            if !seen.contains(&der) {
                seen.push(der);
            }
        }
        self.certificates = seen;
    }

    /// The signing certificates.
    ///
    /// # Errors
    ///
    /// Returns an error if one cannot be read.
    pub fn keys(&self) -> Result<Vec<Certificate>, SamlError> {
        self.certificates
            .iter()
            .map(|c| Certificate::from_der(&certificate_der(c)?))
            .collect()
    }

    /// The certificates for people.
    #[must_use]
    pub fn certificate_infos(&self) -> Vec<CertificateInfo> {
        self.keys()
            .unwrap_or_default()
            .into_iter()
            .map(|c| CertificateInfo {
                subject: c.subject,
                fingerprint: c.fingerprint,
                not_after: OffsetDateTime::from_unix_timestamp(c.not_after)
                    .unwrap_or(OffsetDateTime::UNIX_EPOCH),
            })
            .collect()
    }

    /// Verifies a response and reads the person.
    ///
    /// # Errors
    ///
    /// Returns the first failing check.
    pub fn identity(
        &self,
        response: &str,
        request_id: &str,
        audience: &str,
        acs_url: &str,
        now: i64,
    ) -> Result<oidc::Identity, SamlError> {
        let certificates = self.keys()?;
        let expected = Expected {
            issuer: &self.entity_id,
            audience,
            acs_url,
            request_id,
            certificates: &certificates,
            now,
        };
        Ok(self.person(&opngw_saml::verify_response(response, &expected)?))
    }

    fn person(&self, assertion: &Assertion) -> oidc::Identity {
        let first = |name: &str| {
            assertion
                .values(name)
                .and_then(|v| v.first().map(|v| (*v).to_owned()))
                .filter(|v| !v.is_empty())
        };
        let name_id = assertion.subject.to_lowercase();
        let email = first(&self.email_attribute)
            .or_else(|| (assertion.subject_format == EMAIL_FORMAT).then(|| name_id.clone()))
            .and_then(|e| crate::domain::normalize_email(&e));
        let mut emails: Vec<String> = email.iter().cloned().collect();
        // A user principal name as NameID links an existing account, but vouches for no address.
        if let Some(upn) = crate::domain::normalize_email(&name_id)
            && !emails.contains(&upn)
        {
            emails.push(upn);
        }
        oidc::Identity {
            subject: assertion.subject.clone(),
            emails,
            email,
            verified_email: false,
            name: first(&self.name_attribute)
                .map(|n| n.trim().chars().take(100).collect::<String>())
                .filter(|n| !n.is_empty()),
            groups: assertion
                .values(&self.groups_attribute)
                .map(|v| v.into_iter().map(str::to_owned).collect()),
            attributes: assertion
                .attributes
                .iter()
                .take(100)
                .map(|(name, values)| (name.clone(), values.iter().take(100).cloned().collect()))
                .collect(),
        }
    }
}
