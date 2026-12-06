//! Organizations, roles and permissions of a realm (ADR-0050).

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use utoipa::ToSchema;
use uuid::Uuid;

/// Permissions a role has at most.
pub const MAX_PERMISSIONS: usize = 50;

/// Where a role is given.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum RoleKind {
    /// To people, everywhere (staff of the tenant); by administrators only.
    Directory,
    /// To members of an organization; also by members who manage it.
    Organization,
}

/// A role: a name for permissions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct Role {
    /// Id.
    pub id: Uuid,
    /// Realm.
    pub realm_id: Uuid,
    /// Name, as in tokens.
    pub name: String,
    /// What it is for.
    pub description: String,
    /// Where it is given.
    pub kind: RoleKind,
    /// Permissions, e.g. `invoices:read`.
    pub permissions: Vec<String>,
    /// Whether it lets members manage their organization (invite, remove, give roles).
    pub manage_members: bool,
    /// Creation.
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    /// The application resource whose manifest defines it; only deployments change it then.
    pub managed_by: Option<ManagedBy>,
}

/// The sign-in resource of an application whose manifest defines a role, group or profile field
/// of its directory (ADR-0076 addendum "directory schema").
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct ManagedBy {
    /// Application id.
    pub application: Uuid,
    /// Its `kind: oidc` resource.
    pub resource: String,
}

impl ManagedBy {
    /// From the two columns that store it; `None` unless both are set.
    pub(crate) fn from_columns(
        application: Option<String>,
        resource: Option<String>,
    ) -> Option<Self> {
        Some(Self {
            application: Uuid::parse_str(&application?).ok()?,
            resource: resource?,
        })
    }
}

/// A group of a directory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct Group {
    /// Stable name, used in tokens.
    pub name: String,
    /// The application resource whose manifest defines it.
    pub managed_by: Option<ManagedBy>,
}

/// Settings of a role.
#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct RoleInput {
    /// Name, as in tokens: lower-case letters, digits, `-`, `_`.
    pub name: String,
    /// What it is for.
    #[serde(default)]
    pub description: String,
    /// Where it is given; cannot be changed later.
    pub kind: RoleKind,
    /// Permissions.
    #[serde(default)]
    pub permissions: Vec<String>,
    /// Whether it lets members manage their organization.
    #[serde(default)]
    pub manage_members: bool,
}

impl RoleInput {
    /// Checks and normalizes the settings.
    ///
    /// # Errors
    ///
    /// Returns a message for the first invalid setting.
    pub fn check(&mut self) -> Result<(), String> {
        let name_ok = |c: u8| c.is_ascii_lowercase() || c.is_ascii_digit() || b"-_".contains(&c);
        self.name = self.name.trim().to_owned();
        if self.name.is_empty() || self.name.len() > 50 || !self.name.bytes().all(name_ok) {
            return Err("name has 1–50 lower-case letters, digits, - or _".into());
        }
        self.description = self.description.trim().to_owned();
        if self.description.chars().count() > 200 || self.description.chars().any(char::is_control)
        {
            return Err("description has at most 200 characters".into());
        }
        self.permissions = self
            .permissions
            .iter()
            .map(|p| p.trim().to_owned())
            .collect();
        self.permissions.sort_unstable();
        self.permissions.dedup();
        if self.permissions.len() > MAX_PERMISSIONS
            || !self
                .permissions
                .iter()
                .all(|p| p.len() <= 100 && opngw_core::auth::valid_scope(p))
        {
            return Err(format!(
                "at most {MAX_PERMISSIONS} permissions like invoices:read, without spaces"
            ));
        }
        if self.manage_members && self.kind != RoleKind::Organization {
            return Err("only roles of organizations manage members".into());
        }
        Ok(())
    }
}

/// An organization: a customer of the tenant, with its people.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct Organization {
    /// Id (`org_id` in tokens).
    pub id: Uuid,
    /// Realm.
    pub realm_id: Uuid,
    /// Name, unique in the realm.
    pub name: String,
    /// Members.
    pub members: i64,
    /// When it was disabled (no tokens for it).
    #[serde(with = "time::serde::rfc3339::option")]
    pub disabled_at: Option<OffsetDateTime>,
    /// Creation.
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
}

/// A member of an organization.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct OrgMember {
    /// Person.
    pub user_id: Uuid,
    /// Address.
    pub email: String,
    /// Name.
    pub display_name: String,
    /// Ids of the roles in the organization.
    pub roles: Vec<Uuid>,
    /// Since when.
    #[serde(with = "time::serde::rfc3339")]
    pub since: OffsetDateTime,
}

/// What a person may do: the roles everywhere and, for an organization, those in it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Standing {
    /// Names of the roles.
    pub roles: Vec<String>,
    /// Permissions of all roles.
    pub permissions: Vec<String>,
    /// Whether the person manages the organization.
    pub manages: bool,
}

impl Standing {
    /// From the roles of a person.
    #[must_use]
    pub fn of(roles: &[Role]) -> Self {
        let mut permissions: Vec<String> =
            roles.iter().flat_map(|r| r.permissions.clone()).collect();
        permissions.sort_unstable();
        permissions.dedup();
        Self {
            roles: roles.iter().map(|r| r.name.clone()).collect(),
            permissions,
            manages: roles.iter().any(|r| r.manage_members),
        }
    }
}

/// Whether tokens of an application are for an organization.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum OrganizationMode {
    /// Never.
    #[default]
    None,
    /// If the person belongs to one.
    Optional,
    /// Always; others cannot sign in.
    Required,
}

/// Which organization a token is for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Choice {
    /// None.
    Without,
    /// This one.
    With(Uuid),
    /// The person chooses.
    Ask,
    /// The person may not sign in to the application.
    Refused,
}

/// Decides for an application, the organization it asked for, and those of the person.
#[must_use]
pub fn choose(mode: OrganizationMode, wanted: Option<Uuid>, own: &[Uuid]) -> Choice {
    if wanted.is_some_and(|id| id.is_nil()) {
        return if mode == OrganizationMode::Required {
            Choice::Refused
        } else {
            Choice::Without
        };
    }
    match (mode, wanted, own) {
        (OrganizationMode::None, _, _) | (OrganizationMode::Optional, None, []) => Choice::Without,
        (_, Some(wanted), _) if own.contains(&wanted) => Choice::With(wanted),
        (_, Some(_), _) | (OrganizationMode::Required, None, []) => Choice::Refused,
        (_, None, [only]) => Choice::With(*only),
        (_, None, _) => Choice::Ask,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn organization_of_a_token() {
        use Choice::{Ask, Refused, With, Without};
        use OrganizationMode::{None as Never, Optional, Required};
        let (a, b, c) = (Uuid::from_u128(1), Uuid::from_u128(2), Uuid::from_u128(3));
        for (mode, wanted, own, expected) in [
            (Never, Some(a), vec![a, b], Without),
            (Optional, None, vec![], Without),
            (Optional, None, vec![a], With(a)),
            (Optional, None, vec![a, b], Ask),
            (Optional, Some(b), vec![a, b], With(b)),
            (Optional, Some(c), vec![a, b], Refused),
            (Optional, Some(c), vec![], Refused),
            (Required, None, vec![], Refused),
            (Required, None, vec![a], With(a)),
            (Required, None, vec![a, b], Ask),
        ] {
            assert_eq!(
                choose(mode, wanted, &own),
                expected,
                "{mode:?} {wanted:?} {own:?}"
            );
        }
    }

    #[test]
    fn roles_are_checked() {
        let role = |name: &str, permissions: &[&str], kind, manage_members| RoleInput {
            name: name.into(),
            description: String::new(),
            kind,
            permissions: permissions.iter().map(|p| (*p).to_owned()).collect(),
            manage_members,
        };
        let mut ok = role(
            " clerk ",
            &["invoices:write", "invoices:read", "invoices:read"],
            RoleKind::Organization,
            true,
        );
        assert_eq!(ok.check(), Ok(()));
        assert_eq!(ok.name, "clerk");
        assert_eq!(ok.permissions, ["invoices:read", "invoices:write"]);
        for mut bad in [
            role("", &[], RoleKind::Directory, false),
            role("Clerk", &[], RoleKind::Directory, false),
            role("clerk", &["a b"], RoleKind::Directory, false),
            role("clerk", &[""], RoleKind::Directory, false),
            role("clerk", &[], RoleKind::Directory, true),
        ] {
            assert!(bad.check().is_err(), "{bad:?}");
        }
    }
}

crate::store::db::text_enum!(RoleKind, OrganizationMode);
