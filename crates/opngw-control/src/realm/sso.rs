//! Enterprise SSO of directory organizations (ADR-0109): one SAML or OIDC connection per
//! organization, its verified domains, the mapping of groups and attributes, enforcement.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::sso::ProviderConfig;
use crate::sso::saml::CertificateInfo;

/// E-mail domains an organization can claim.
pub const MAX_DOMAINS: usize = 20;
/// Entries of a group mapping.
pub const MAX_GROUP_ROLES: usize = 100;
/// Mapped attributes.
pub const MAX_ATTRIBUTES: usize = 50;
/// Roles per mapping entry and default roles.
pub const MAX_ROLES: usize = 20;

/// How strictly an organization's people must use SSO.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum Enforcement {
    /// SSO is offered; passwords and passkeys still work (when the provider is down).
    #[default]
    Fallback,
    /// People of the verified domains sign in by SSO only.
    SsoOnly,
}

impl Enforcement {
    /// As stored.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Fallback => "fallback",
            Self::SsoOnly => "sso_only",
        }
    }

    /// From the stored text.
    #[must_use]
    pub fn parse(text: &str) -> Self {
        if text == "sso_only" {
            Self::SsoOnly
        } else {
            Self::Fallback
        }
    }
}

/// A group of the provider and the organization roles its members get.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct GroupRoles {
    /// Group as the provider sends it (name or object id).
    pub group: String,
    /// Names of organization roles.
    pub roles: Vec<String>,
}

/// The outcome of the last test sign-in.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct TestResult {
    /// When.
    #[serde(with = "time::serde::rfc3339")]
    pub at: OffsetDateTime,
    /// Whether the provider's answer was accepted.
    pub ok: bool,
    /// Subject the provider named.
    pub subject: Option<String>,
    /// Address the provider named.
    pub email: Option<String>,
    /// Groups the provider sent.
    pub groups: Option<Vec<String>>,
    /// Attributes the provider sent (names only, values are not kept).
    #[serde(default)]
    pub attributes: Vec<String>,
    /// Why it failed.
    pub error: Option<String>,
}

/// An SSO connection of an organization.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct Connection {
    /// Id.
    pub id: Uuid,
    /// Directory.
    pub realm_id: Uuid,
    /// Organization.
    pub org_id: Uuid,
    /// Name shown to people, e.g. "Contoso Entra ID".
    pub name: String,
    /// Protocol settings.
    pub config: ProviderConfig,
    /// Whether an OIDC client secret is stored (never returned).
    pub has_secret: bool,
    /// Whether discovery and sign-in use it.
    pub enabled: bool,
    /// Whether people of the verified domains must use it.
    pub enforcement: Enforcement,
    /// Whether unknown people of the verified domains get an account at their first sign-in.
    pub jit: bool,
    /// Organization roles every member gets.
    pub default_roles: Vec<String>,
    /// Group → roles, all matching entries count.
    pub group_roles: Vec<GroupRoles>,
    /// Directory attribute key → provider attribute or claim.
    pub attributes: BTreeMap<String, String>,
    /// Last test sign-in.
    pub last_test: Option<TestResult>,
    /// Last successful sign-in.
    #[serde(with = "time::serde::rfc3339::option")]
    pub last_sign_in_at: Option<OffsetDateTime>,
    /// Creation.
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    /// Last change.
    #[serde(with = "time::serde::rfc3339")]
    pub updated_at: OffsetDateTime,
}

impl Connection {
    /// Signing certificates of a SAML connection.
    #[must_use]
    pub fn certificates(&self) -> Vec<CertificateInfo> {
        match &self.config {
            ProviderConfig::Saml(config) => config.certificate_infos(),
            ProviderConfig::Oidc(_) => Vec::new(),
        }
    }

    /// The earliest end of validity of the signing certificates.
    #[must_use]
    pub fn certificates_expire_at(&self) -> Option<OffsetDateTime> {
        self.certificates().iter().map(|c| c.not_after).min()
    }

    /// Roles a person gets: the default roles and those of every mapped group they have. `None`
    /// if the groups decide nothing (no mapping, or the provider sent no groups).
    #[must_use]
    pub fn roles_for(&self, groups: Option<&[String]>) -> Option<Vec<String>> {
        let groups = groups.filter(|_| !self.group_roles.is_empty())?;
        let mut roles = self.default_roles.clone();
        for mapping in &self.group_roles {
            if groups.contains(&mapping.group) {
                roles.extend(mapping.roles.iter().cloned());
            }
        }
        roles.sort_unstable();
        roles.dedup();
        Some(roles)
    }
}

/// A domain claimed by an organization.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct Domain {
    /// Domain, lower case.
    pub domain: String,
    /// TXT record to create.
    pub record_name: String,
    /// Its value.
    pub record_value: String,
    /// When it was verified.
    #[serde(with = "time::serde::rfc3339::option")]
    pub verified_at: Option<OffsetDateTime>,
    /// Creation.
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
}

impl Domain {
    /// A domain with its verification record.
    #[must_use]
    pub fn new(
        domain: String,
        token: &str,
        verified_at: Option<OffsetDateTime>,
        created_at: OffsetDateTime,
    ) -> Self {
        Self {
            record_name: crate::domains::record_name(&domain),
            record_value: crate::domains::record_value(token),
            domain,
            verified_at,
            created_at,
        }
    }
}

/// An open setup link (the token is shown once).
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct SetupLink {
    /// Id.
    pub id: Uuid,
    /// Creation.
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    /// End of validity.
    #[serde(with = "time::serde::rfc3339")]
    pub expires_at: OffsetDateTime,
}

/// A SCIM token of an organization (the secret is shown once).
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct ScimToken {
    /// Id.
    pub id: Uuid,
    /// Name, e.g. "Okta".
    pub name: String,
    /// Creation.
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    /// End of validity.
    #[serde(with = "time::serde::rfc3339")]
    pub expires_at: OffsetDateTime,
    /// Last use.
    #[serde(with = "time::serde::rfc3339::option")]
    pub last_used_at: Option<OffsetDateTime>,
}

/// Checks and trims the role and attribute mapping.
///
/// # Errors
///
/// Returns a message for the first invalid entry.
pub fn check_mapping(
    default_roles: &mut Vec<String>,
    group_roles: &mut [GroupRoles],
    attributes: &BTreeMap<String, String>,
) -> Result<(), String> {
    let roles_ok = |roles: &mut Vec<String>| {
        for role in roles.iter_mut() {
            *role = role.trim().to_owned();
        }
        roles.sort_unstable();
        roles.dedup();
        roles.len() <= MAX_ROLES && roles.iter().all(|r| !r.is_empty() && r.len() <= 50)
    };
    if !roles_ok(default_roles) {
        return Err(format!("at most {MAX_ROLES} default roles"));
    }
    if group_roles.len() > MAX_GROUP_ROLES {
        return Err(format!("at most {MAX_GROUP_ROLES} groups"));
    }
    let mut seen = std::collections::HashSet::new();
    for mapping in group_roles.iter_mut() {
        mapping.group = mapping.group.trim().to_owned();
        if mapping.group.is_empty() || mapping.group.chars().count() > 256 {
            return Err("groups have 1 to 256 characters".into());
        }
        if !seen.insert(mapping.group.clone()) {
            return Err(format!("group {:?} is mapped twice", mapping.group));
        }
        if !roles_ok(&mut mapping.roles) || mapping.roles.is_empty() {
            return Err(format!("1 to {MAX_ROLES} roles per group"));
        }
    }
    if attributes.len() > MAX_ATTRIBUTES {
        return Err(format!("at most {MAX_ATTRIBUTES} attributes"));
    }
    if attributes
        .iter()
        .any(|(k, v)| k.is_empty() || k.len() > 64 || v.trim().is_empty() || v.len() > 256)
    {
        return Err("attribute keys have 1 to 64, provider names 1 to 256 characters".into());
    }
    Ok(())
}

/// The domain of an address, if it is one.
#[must_use]
pub fn domain_of(email: &str) -> Option<&str> {
    crate::domains::of_email(email).filter(|d| !d.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sso::OidcConfig;

    fn connection(group_roles: Vec<GroupRoles>) -> Connection {
        Connection {
            id: Uuid::nil(),
            realm_id: Uuid::nil(),
            org_id: Uuid::nil(),
            name: "IdP".into(),
            config: ProviderConfig::Oidc(OidcConfig {
                issuer: "https://idp.example".into(),
                client_id: "app".into(),
                scopes: vec![],
                groups_claim: "groups".into(),
            }),
            has_secret: false,
            enabled: true,
            enforcement: Enforcement::Fallback,
            jit: true,
            default_roles: vec!["member".into()],
            group_roles,
            attributes: BTreeMap::new(),
            last_test: None,
            last_sign_in_at: None,
            created_at: OffsetDateTime::UNIX_EPOCH,
            updated_at: OffsetDateTime::UNIX_EPOCH,
        }
    }

    #[test]
    fn all_mapped_groups_give_roles() {
        let mapping = |group: &str, roles: &[&str]| GroupRoles {
            group: group.into(),
            roles: roles.iter().map(|r| (*r).to_owned()).collect(),
        };
        let c = connection(vec![
            mapping("admins", &["admin"]),
            mapping("billing", &["billing", "member"]),
        ]);
        let groups = |g: &[&str]| g.iter().map(|g| (*g).to_owned()).collect::<Vec<_>>();
        assert_eq!(
            c.roles_for(Some(&groups(&["admins", "billing"]))),
            Some(vec!["admin".into(), "billing".into(), "member".into()])
        );
        assert_eq!(
            c.roles_for(Some(&groups(&["other"]))),
            Some(vec!["member".into()])
        );
        assert_eq!(c.roles_for(None), None);
        assert_eq!(connection(vec![]).roles_for(Some(&groups(&["x"]))), None);
    }

    #[test]
    fn mappings_are_checked() {
        let mut roles = vec![" admin ".to_owned(), "admin".to_owned()];
        let mut groups = vec![GroupRoles {
            group: " g ".into(),
            roles: vec!["a".into()],
        }];
        check_mapping(&mut roles, &mut groups, &BTreeMap::new()).unwrap();
        assert_eq!(roles, ["admin"]);
        assert_eq!(groups[0].group, "g");
        groups.push(GroupRoles {
            group: "g".into(),
            roles: vec!["a".into()],
        });
        assert!(check_mapping(&mut roles, &mut groups, &BTreeMap::new()).is_err());
        let mut empty = vec![GroupRoles {
            group: "h".into(),
            roles: vec![],
        }];
        assert!(check_mapping(&mut roles, &mut empty, &BTreeMap::new()).is_err());
        assert_eq!(Enforcement::parse("sso_only"), Enforcement::SsoOnly);
        assert_eq!(Enforcement::parse("x"), Enforcement::Fallback);
    }
}
