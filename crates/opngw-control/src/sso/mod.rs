//! Console single sign-on (PLAN §4.5): identity providers on platform and tenant level, bindings
//! that force accounts to use them, and the protocol clients (OIDC; SAML follows).

pub mod oidc;
pub mod saml;

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::domain::TenantRole;

/// Protocol settings of an identity provider (no secrets).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(tag = "protocol", rename_all = "snake_case")]
pub enum ProviderConfig {
    /// OpenID Connect (authorization code flow with PKCE).
    Oidc(OidcConfig),
    /// SAML 2.0 (redirect request, POST response, signed).
    Saml(saml::SamlConfig),
}

/// OpenID Connect settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct OidcConfig {
    /// Issuer URL, e.g. `https://login.microsoftonline.com/<tenant id>/v2.0` (single tenant, not
    /// `common`).
    pub issuer: String,
    /// Client (application) id.
    pub client_id: String,
    /// Requested scopes; `openid` is always included.
    #[serde(default = "default_scopes")]
    pub scopes: Vec<String>,
    /// Claim of the ID token that lists the person's groups (group → role mapping).
    #[serde(default = "default_groups_claim")]
    pub groups_claim: String,
}

fn default_groups_claim() -> String {
    "groups".into()
}

/// Most group mappings of an identity provider.
pub const MAX_GROUP_ROLES: usize = 100;

/// A group of the identity provider and the tenant role its members get (ADR-0045).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct GroupRole {
    /// Group as the identity provider names it (name or id).
    pub group: String,
    /// Tenant role of its members.
    pub role: TenantRole,
}

/// Checks and trims a mapping.
///
/// # Errors
///
/// Returns a message for too many, empty, long or repeated groups.
pub fn check_group_roles(roles: &mut [GroupRole]) -> Result<(), String> {
    if roles.len() > MAX_GROUP_ROLES {
        return Err(format!("at most {MAX_GROUP_ROLES} groups"));
    }
    let mut seen = std::collections::HashSet::new();
    for mapping in roles {
        let group = mapping.group.trim().to_owned();
        if group.is_empty() || group.chars().count() > 256 {
            return Err("groups have 1 to 256 characters".into());
        }
        if !seen.insert(group.clone()) {
            return Err(format!("group {group:?} is mapped twice"));
        }
        mapping.group = group;
    }
    Ok(())
}

/// What a mapping says about a person.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GroupDecision {
    /// No mapping: roles are managed by hand.
    Unmanaged,
    /// The first mapped group gives this role.
    Role(TenantRole),
    /// None of the person's groups is mapped.
    NoAccess,
    /// The identity provider did not say which groups the person has.
    Unknown,
}

/// Decides the role: the first mapping (in order) whose group the person has.
#[must_use]
pub fn decide(roles: &[GroupRole], groups: Option<&[String]>) -> GroupDecision {
    match (roles, groups) {
        ([], _) => GroupDecision::Unmanaged,
        (_, None) => GroupDecision::Unknown,
        (roles, Some(groups)) => roles
            .iter()
            .find(|r| groups.contains(&r.group))
            .map_or(GroupDecision::NoAccess, |r| GroupDecision::Role(r.role)),
    }
}

fn default_scopes() -> Vec<String> {
    vec!["openid".into(), "email".into(), "profile".into()]
}

impl ProviderConfig {
    /// Protocol name as stored.
    #[must_use]
    pub const fn protocol(&self) -> &'static str {
        match self {
            Self::Oidc(_) => "oidc",
            Self::Saml(_) => "saml",
        }
    }

    /// Who the identity provider is: people linked to another one are no longer the same.
    #[must_use]
    pub fn issuer(&self) -> (&'static str, &str) {
        match self {
            Self::Oidc(c) => ("oidc", &c.issuer),
            Self::Saml(c) => ("saml", &c.entity_id),
        }
    }

    /// Checks the settings.
    ///
    /// # Errors
    ///
    /// Returns a message for the first invalid field.
    pub fn validate(&self) -> Result<(), String> {
        match self {
            Self::Oidc(c) => {
                oidc::check_url(&c.issuer)?;
                if c.client_id.trim().is_empty() || c.client_id.len() > 256 {
                    return Err("client_id is required".into());
                }
                if c.scopes.len() > 20 || c.scopes.iter().any(|s| s.is_empty() || s.contains(' ')) {
                    return Err("invalid scopes".into());
                }
                if c.groups_claim.is_empty() || c.groups_claim.len() > 256 {
                    return Err("invalid groups_claim".into());
                }
                Ok(())
            }
            Self::Saml(c) => c.validate(),
        }
    }
}

/// An identity provider of the platform (`tenant_id == None`) or of a tenant.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct IdentityProvider {
    /// Id.
    pub id: Uuid,
    /// Tenant; `None` for the platform IdP.
    pub tenant_id: Option<Uuid>,
    /// Display name, e.g. "Entra ID".
    pub name: String,
    /// Protocol settings.
    pub config: ProviderConfig,
    /// Whether a client secret is stored (never returned).
    pub has_secret: bool,
    /// Bind new members (tenant) or new platform admins (platform) automatically.
    pub enforce_new: bool,
    /// Creation time.
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    /// Last change.
    #[serde(with = "time::serde::rfc3339")]
    pub updated_at: OffsetDateTime,
}

/// A started sign-in waiting for the IdP's answer.
#[derive(Debug, Clone)]
pub struct SsoRequest {
    /// Random `state`.
    pub state: String,
    /// Identity provider.
    pub idp_id: Uuid,
    /// Account that started the sign-in; `None` for a just-in-time sign-in (ADR-0043).
    pub user_id: Option<Uuid>,
    /// Address entered for a just-in-time sign-in.
    pub email: Option<String>,
    /// Random `nonce` for the ID token.
    pub nonce: String,
    /// PKCE code verifier.
    pub verifier: String,
    /// Expiry.
    pub expires_at: OffsetDateTime,
    /// "Stay signed in" when the sign-in completes.
    pub persistent: bool,
}

/// Result of binding accounts to an IdP.
#[derive(Debug, Clone, Default, Serialize, ToSchema)]
pub struct BindResult {
    /// Accounts bound now.
    pub bound: usize,
    /// Accounts already bound to another IdP (left unchanged).
    pub conflicts: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_first_mapped_group_decides() {
        let mapping = |group: &str, role| GroupRole {
            group: group.into(),
            role,
        };
        let mut roles = vec![
            mapping(" admins ", TenantRole::Admin),
            mapping("everyone", TenantRole::Viewer),
        ];
        check_group_roles(&mut roles).unwrap();
        let decide = |groups: &[&str]| {
            let groups: Vec<String> = groups.iter().map(|g| (*g).to_owned()).collect();
            decide(&roles, Some(&groups))
        };
        assert_eq!(
            decide(&["everyone", "admins"]),
            GroupDecision::Role(TenantRole::Admin)
        );
        assert_eq!(
            decide(&["everyone"]),
            GroupDecision::Role(TenantRole::Viewer)
        );
        // Names are compared exactly.
        assert_eq!(decide(&["Admins"]), GroupDecision::NoAccess);
        assert_eq!(decide(&[]), GroupDecision::NoAccess);
        assert_eq!(super::decide(&roles, None), GroupDecision::Unknown);
        assert_eq!(super::decide(&[], None), GroupDecision::Unmanaged);
        roles.push(mapping("everyone", TenantRole::Editor));
        assert!(check_group_roles(&mut roles).is_err());
        assert!(check_group_roles(&mut [mapping(" ", TenantRole::Viewer)]).is_err());
    }
}
