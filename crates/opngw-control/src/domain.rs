//! Domain model: organizations, tenants, users, memberships and permissions (PLAN §4.1, §4.2).

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use utoipa::ToSchema;
use uuid::Uuid;

/// An organization owns tenants and configures SSO (M9).
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct Organization {
    /// UUIDv7.
    pub id: Uuid,
    /// Display name.
    pub name: String,
    /// URL-safe unique identifier.
    pub slug: String,
    /// Creation time (UTC).
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
}

/// A tenant is the unit of configuration isolation (APIs, routes, targets, keys).
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct Tenant {
    /// UUIDv7.
    pub id: Uuid,
    /// Owning organization.
    pub organization_id: Uuid,
    /// Display name.
    pub name: String,
    /// URL-safe identifier, unique within the organization.
    pub slug: String,
    /// Data region (ADR-0042): only gateways of this region serve the tenant and keep its logs.
    pub region: Option<String>,
    /// Creation time (UTC).
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
}

/// A console user.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct User {
    /// UUIDv7; also the WebAuthn user handle.
    pub id: Uuid,
    /// Unique e-mail address (lower case).
    pub email: String,
    /// Display name.
    pub display_name: String,
    /// The single owner of the installation (PLAN §4.5); never forced to SSO, can hand the role over.
    pub super_admin: bool,
    /// Platform administrator (always true for the super admin); holds every permission.
    pub platform_admin: bool,
    /// Identity provider the account must sign in with (`None` = passkeys).
    pub sso_idp_id: Option<Uuid>,
    /// Creation time (UTC).
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
}

/// Role within an organization.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum OrgRole {
    /// Full control, including other owners.
    Owner,
    /// Manages tenants and members.
    Admin,
    /// Read-only access to configuration and audit logs of all tenants.
    Compliance,
    /// Sees the organization; tenant access comes from tenant memberships.
    Member,
}

/// Role within a tenant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum TenantRole {
    /// Everything within the tenant, including members.
    Admin,
    /// Changes configuration.
    Editor,
    /// Deploys and rolls back, no secrets.
    Operator,
    /// Reads configuration.
    Viewer,
    /// Reads audit logs only.
    Auditor,
}

/// Fine-grained permission; roles are bundles of permissions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Permission {
    /// See the organization and its tenants.
    OrgRead,
    /// Rename the organization, create tenants.
    OrgManage,
    /// Invite, change and remove members.
    MembersManage,
    /// Read people, organizations and invitations of user directories.
    PeopleRead,
    /// Invite, change and delete people of user directories, their organizations and roles.
    PeopleManage,
    /// Read gateway configuration.
    ConfigRead,
    /// Change gateway configuration.
    ConfigWrite,
    /// Activate configuration on the nodes.
    ConfigDeploy,
    /// Read the audit log.
    AuditRead,
    /// Create organizations and manage cluster nodes (platform level).
    PlatformManage,
}

impl OrgRole {
    const fn grants(self, p: Permission) -> bool {
        use Permission as P;
        match self {
            Self::Owner | Self::Admin => !matches!(p, P::PlatformManage),
            Self::Compliance => matches!(p, P::OrgRead | P::ConfigRead | P::AuditRead),
            Self::Member => matches!(p, P::OrgRead),
        }
    }

    /// Org owners and admins act as tenant admins on every tenant of their organization.
    const fn implies_tenant_admin(self) -> bool {
        matches!(self, Self::Owner | Self::Admin)
    }
}

impl TenantRole {
    const fn grants(self, p: Permission) -> bool {
        use Permission as P;
        match self {
            Self::Admin => matches!(
                p,
                P::ConfigRead
                    | P::ConfigWrite
                    | P::ConfigDeploy
                    | P::MembersManage
                    | P::PeopleRead
                    | P::PeopleManage
                    | P::AuditRead
            ),
            Self::Editor => matches!(p, P::ConfigRead | P::ConfigWrite),
            Self::Operator => matches!(p, P::ConfigRead | P::ConfigDeploy),
            Self::Viewer => matches!(p, P::ConfigRead),
            Self::Auditor => matches!(p, P::AuditRead),
        }
    }
}

/// Organization membership of a user.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct OrgMembership {
    /// Organization.
    pub organization_id: Uuid,
    /// Role in the organization.
    pub role: OrgRole,
}

/// Tenant membership of a user.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct TenantMembership {
    /// Tenant.
    pub tenant_id: Uuid,
    /// Organization of the tenant.
    pub organization_id: Uuid,
    /// Role in the tenant.
    pub role: TenantRole,
}

/// Where a permission is checked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scope {
    /// Installation-wide.
    Platform,
    /// One organization.
    Org(Uuid),
    /// One tenant of an organization.
    Tenant {
        /// Organization of the tenant.
        org: Uuid,
        /// Tenant.
        tenant: Uuid,
    },
}

/// An authenticated user with all memberships.
#[derive(Debug, Clone)]
pub struct Actor {
    /// The user.
    pub user: User,
    /// The session belongs to the platform surface (ADR-0017); platform rights apply only there.
    pub platform: bool,
    /// Organization memberships.
    pub orgs: Vec<OrgMembership>,
    /// Tenant memberships.
    pub tenants: Vec<TenantMembership>,
    /// Restrictions of a request made with a management token; `None` for sessions.
    pub grant: Option<TokenGrant>,
}

/// What a management token may do (ADR-0034).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
pub enum TokenScope {
    /// Read the configuration, deployments and rollout.
    #[serde(rename = "config:read")]
    ConfigRead,
    /// Change the draft.
    #[serde(rename = "config:write")]
    ConfigWrite,
    /// Deploy and roll back.
    #[serde(rename = "config:deploy")]
    ConfigDeploy,
    /// Read the audit log.
    #[serde(rename = "audit:read")]
    AuditRead,
    /// Read people, organizations and invitations of user directories.
    #[serde(rename = "people:read")]
    PeopleRead,
    /// Invite, change and delete them, and give roles.
    #[serde(rename = "people:manage")]
    PeopleManage,
    /// Pull images of the token's organization from its registry (ADR-0077).
    #[serde(rename = "registry:pull")]
    RegistryPull,
    /// Push images to it (and pull them).
    #[serde(rename = "registry:push")]
    RegistryPush,
    /// Read Stream's videos, keys and webhook (ADR-0131 §4).
    #[serde(rename = "stream:read")]
    StreamRead,
    /// Upload, change and delete videos, keys, watermarks and the webhook.
    #[serde(rename = "stream:write")]
    StreamWrite,
    /// Send records to the tenant's pipeline streams (Cloudflare's "Pipelines Send", ADR-0159
    /// §2).
    #[serde(rename = "pipelines:send")]
    PipelinesSend,
}

impl TokenScope {
    /// The permission of the management API the scope stands for; `None` for the registry
    /// scopes, which only count at the registry's token endpoint.
    #[must_use]
    pub const fn permission(self) -> Option<Permission> {
        match self {
            Self::ConfigRead => Some(Permission::ConfigRead),
            Self::ConfigWrite => Some(Permission::ConfigWrite),
            Self::ConfigDeploy => Some(Permission::ConfigDeploy),
            Self::AuditRead => Some(Permission::AuditRead),
            Self::PeopleRead => Some(Permission::PeopleRead),
            Self::PeopleManage => Some(Permission::PeopleManage),
            // Only Stream's API and the pipelines' ingest endpoint count these (ADR-0131 §4,
            // ADR-0159 §2).
            Self::RegistryPull
            | Self::RegistryPush
            | Self::StreamRead
            | Self::StreamWrite
            | Self::PipelinesSend => None,
        }
    }
}

/// What a user may do in the registry of one organization (ADR-0077).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RegistryRights {
    /// Pull images.
    pub pull: bool,
    /// Push images.
    pub push: bool,
    /// Delete manifests.
    pub delete: bool,
}

/// The tenant and scopes a management token is limited to; the user's own rights still apply.
#[derive(Debug, Clone)]
pub struct TokenGrant {
    /// Token id.
    pub token: Uuid,
    /// Organization of the tenant.
    pub org: Uuid,
    /// The only tenant the token works for.
    pub tenant: Uuid,
    /// Granted scopes.
    pub scopes: Vec<TokenScope>,
    /// Limits of a deploy token exchanged for a GitHub Actions ID token (ADR-0113).
    pub github: Option<GithubGrant>,
    /// The only user directory an application's management token reaches (ADR-0138).
    pub directory: Option<Uuid>,
}

/// What a deploy token from GitHub Actions may deploy (ADR-0113).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GithubGrant {
    /// The only application it reaches.
    pub application: Uuid,
    /// Pull request tokens: the only preview they may open, update and remove.
    pub preview: Option<u64>,
    /// Push tokens: the environments they may deploy; empty: every one but previews.
    pub environments: Vec<String>,
}

impl TokenGrant {
    /// Whether the token covers `permission` in `scope`: its tenant only, and seeing the
    /// tenant's organization.
    #[must_use]
    pub fn allows(&self, permission: Permission, scope: Scope) -> bool {
        match scope {
            Scope::Platform => false,
            Scope::Org(org) => org == self.org && permission == Permission::OrgRead,
            Scope::Tenant { tenant, .. } => {
                tenant == self.tenant
                    && (permission == Permission::OrgRead
                        || (permission == Permission::PeopleRead
                            && self.scopes.contains(&TokenScope::PeopleManage))
                        || self
                            .scopes
                            .iter()
                            .any(|s| s.permission() == Some(permission)))
            }
        }
    }
}

impl Actor {
    /// Role of the actor in an organization.
    #[must_use]
    pub fn org_role(&self, org: Uuid) -> Option<OrgRole> {
        self.orgs
            .iter()
            .find(|m| m.organization_id == org)
            .map(|m| m.role)
    }

    /// Effective role in a tenant: explicit membership, or admin through the organization.
    #[must_use]
    pub fn tenant_role(&self, org: Uuid, tenant: Uuid) -> Option<TenantRole> {
        if self
            .org_role(org)
            .is_some_and(OrgRole::implies_tenant_admin)
        {
            return Some(TenantRole::Admin);
        }
        self.tenants
            .iter()
            .find(|m| m.tenant_id == tenant)
            .map(|m| m.role)
    }

    /// Whether the actor acts as platform admin: a platform admin signed in to the platform
    /// console. In the tenant console a platform admin is an ordinary member.
    #[must_use]
    pub const fn is_platform_admin(&self) -> bool {
        self.platform && self.user.platform_admin
    }

    /// Whether the actor holds `permission` in `scope`. Platform admins (on the platform surface)
    /// hold every permission.
    #[must_use]
    pub fn can(&self, permission: Permission, scope: Scope) -> bool {
        if self
            .grant
            .as_ref()
            .is_some_and(|g| !g.allows(permission, scope))
        {
            return false;
        }
        if self.is_platform_admin() {
            return true;
        }
        match scope {
            Scope::Platform => false,
            Scope::Org(org) => self.org_role(org).is_some_and(|r| r.grants(permission)),
            Scope::Tenant { org, tenant } => {
                self.org_role(org).is_some_and(|r| r.grants(permission))
                    || self
                        .tenant_role(org, tenant)
                        .is_some_and(|r| r.grants(permission))
            }
        }
    }

    /// Rights in the registry of an organization: everyone who sees it pulls; org owners and
    /// admins and tenant admins, editors and operators of any of its tenants push; org owners and
    /// admins delete. A management token adds its limits: its organization only, `registry:pull`
    /// for pulling, `registry:push` for pushing (and pulling) and deleting.
    #[must_use]
    pub fn registry_rights(&self, org: Uuid) -> RegistryRights {
        let role = self.org_role(org);
        let admin = role.is_some_and(OrgRole::implies_tenant_admin);
        let mut tenant_roles = self
            .tenants
            .iter()
            .filter(|m| m.organization_id == org)
            .map(|m| m.role);
        let mut rights = RegistryRights {
            pull: role.is_some() || self.tenants.iter().any(|m| m.organization_id == org),
            push: admin
                || tenant_roles.any(|r| {
                    matches!(
                        r,
                        TenantRole::Admin | TenantRole::Editor | TenantRole::Operator
                    )
                }),
            delete: admin,
        };
        if let Some(grant) = &self.grant {
            if grant.org != org {
                return RegistryRights::default();
            }
            let push = grant.scopes.contains(&TokenScope::RegistryPush);
            rights.pull &= push || grant.scopes.contains(&TokenScope::RegistryPull);
            rights.push &= push;
            rights.delete &= push;
        }
        rights
    }

    /// Whether the actor may see the organization at all (any membership in it).
    #[must_use]
    pub fn sees_org(&self, org: Uuid) -> bool {
        if self.grant.as_ref().is_some_and(|g| g.org != org) {
            return false;
        }
        self.is_platform_admin()
            || self.org_role(org).is_some()
            || self.tenants.iter().any(|m| m.organization_id == org)
    }
}

/// Checks a slug: 1–63 characters `a-z`, `0-9`, `-`, not starting or ending with `-`.
#[must_use]
pub fn is_valid_slug(slug: &str) -> bool {
    (1..=63).contains(&slug.len())
        && !slug.starts_with('-')
        && !slug.ends_with('-')
        && slug
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// Normalizes and minimally checks an e-mail address (full validation happens by delivery).
#[must_use]
pub fn normalize_email(email: &str) -> Option<String> {
    let email = email.trim().to_lowercase();
    let (local, domain) = email.split_once('@')?;
    let valid = !local.is_empty()
        && domain.contains('.')
        && !domain.starts_with('.')
        && !domain.ends_with('.')
        && email.len() <= 254
        && !email.contains(char::is_whitespace);
    valid.then_some(email)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn actor(orgs: Vec<OrgMembership>, tenants: Vec<TenantMembership>) -> Actor {
        Actor {
            grant: None,
            platform: false,
            user: User {
                id: Uuid::now_v7(),
                email: "a@example.com".into(),
                display_name: "A".into(),
                super_admin: false,
                platform_admin: false,
                sso_idp_id: None,
                created_at: OffsetDateTime::now_utc(),
            },
            orgs,
            tenants,
        }
    }

    #[test]
    fn org_admin_is_admin_of_all_tenants() {
        let (org, tenant) = (Uuid::now_v7(), Uuid::now_v7());
        let a = actor(
            vec![OrgMembership {
                organization_id: org,
                role: OrgRole::Admin,
            }],
            vec![],
        );
        let scope = Scope::Tenant { org, tenant };
        assert!(a.can(Permission::ConfigWrite, scope));
        assert!(a.can(Permission::MembersManage, Scope::Org(org)));
        assert!(!a.can(Permission::PlatformManage, Scope::Platform));
        assert!(!a.can(Permission::ConfigRead, Scope::Org(Uuid::now_v7())));
    }

    #[test]
    fn tenant_roles() {
        let (org, tenant, other) = (Uuid::now_v7(), Uuid::now_v7(), Uuid::now_v7());
        let member = |role| {
            actor(
                vec![OrgMembership {
                    organization_id: org,
                    role: OrgRole::Member,
                }],
                vec![TenantMembership {
                    tenant_id: tenant,
                    organization_id: org,
                    role,
                }],
            )
        };
        let scope = Scope::Tenant { org, tenant };
        let editor = member(TenantRole::Editor);
        assert!(editor.can(Permission::ConfigWrite, scope));
        assert!(!editor.can(Permission::ConfigDeploy, scope));
        assert!(!editor.can(Permission::ConfigRead, Scope::Tenant { org, tenant: other }));

        let operator = member(TenantRole::Operator);
        assert!(operator.can(Permission::ConfigDeploy, scope));
        assert!(!operator.can(Permission::ConfigWrite, scope));

        let auditor = member(TenantRole::Auditor);
        assert!(auditor.can(Permission::AuditRead, scope));
        assert!(!auditor.can(Permission::ConfigRead, scope));
    }

    #[test]
    fn compliance_reads_everything_in_org() {
        let (org, tenant) = (Uuid::now_v7(), Uuid::now_v7());
        let a = actor(
            vec![OrgMembership {
                organization_id: org,
                role: OrgRole::Compliance,
            }],
            vec![],
        );
        let scope = Scope::Tenant { org, tenant };
        assert!(a.can(Permission::AuditRead, scope));
        assert!(a.can(Permission::ConfigRead, scope));
        assert!(!a.can(Permission::ConfigWrite, scope));
    }

    #[test]
    fn registry_rights_follow_roles_and_token_scopes() {
        let (org, tenant, other) = (Uuid::now_v7(), Uuid::now_v7(), Uuid::now_v7());
        let with = |org_role: Option<OrgRole>, tenant_role: Option<TenantRole>| {
            actor(
                org_role
                    .map(|role| OrgMembership {
                        organization_id: org,
                        role,
                    })
                    .into_iter()
                    .collect(),
                tenant_role
                    .map(|role| TenantMembership {
                        tenant_id: tenant,
                        organization_id: org,
                        role,
                    })
                    .into_iter()
                    .collect(),
            )
        };
        let rights = |pull, push, delete| RegistryRights { pull, push, delete };
        for (org_role, tenant_role, expected) in [
            (Some(OrgRole::Owner), None, rights(true, true, true)),
            (Some(OrgRole::Admin), None, rights(true, true, true)),
            (Some(OrgRole::Compliance), None, rights(true, false, false)),
            (Some(OrgRole::Member), None, rights(true, false, false)),
            (None, Some(TenantRole::Viewer), rights(true, false, false)),
            (None, Some(TenantRole::Auditor), rights(true, false, false)),
            (None, Some(TenantRole::Editor), rights(true, true, false)),
            (
                Some(OrgRole::Member),
                Some(TenantRole::Operator),
                rights(true, true, false),
            ),
            (None, None, RegistryRights::default()),
        ] {
            let a = with(org_role, tenant_role);
            assert_eq!(
                a.registry_rights(org),
                expected,
                "{org_role:?} {tenant_role:?}"
            );
            assert_eq!(a.registry_rights(other), RegistryRights::default());
        }

        // A token limits the owner's rights to its organization and scopes.
        let mut owner = with(Some(OrgRole::Owner), None);
        let grant = |scopes: Vec<TokenScope>, org| TokenGrant {
            token: Uuid::now_v7(),
            org,
            tenant,
            scopes,
            github: None,
            directory: None,
        };
        owner.grant = Some(grant(vec![TokenScope::RegistryPull], org));
        assert_eq!(owner.registry_rights(org), rights(true, false, false));
        owner.grant = Some(grant(vec![TokenScope::RegistryPush], org));
        assert_eq!(owner.registry_rights(org), rights(true, true, true));
        owner.grant = Some(grant(vec![TokenScope::ConfigRead], org));
        assert_eq!(owner.registry_rights(org), RegistryRights::default());
        owner.grant = Some(grant(vec![TokenScope::RegistryPush], other));
        assert_eq!(owner.registry_rights(org), RegistryRights::default());
        let mut viewer = with(None, Some(TenantRole::Viewer));
        viewer.grant = Some(grant(vec![TokenScope::RegistryPush], org));
        assert_eq!(viewer.registry_rights(org), rights(true, false, false));
    }

    #[test]
    fn slugs_and_emails() {
        assert!(is_valid_slug("acme-prod1"));
        for bad in ["", "-a", "a-", "Acme", "a_b", &"a".repeat(64)] {
            assert!(!is_valid_slug(bad), "{bad}");
        }
        assert_eq!(
            normalize_email(" Ada@Example.COM ").as_deref(),
            Some("ada@example.com")
        );
        for bad in [
            "ada",
            "@example.com",
            "ada@example",
            "ada@.com",
            "a b@example.com",
        ] {
            assert_eq!(normalize_email(bad), None, "{bad}");
        }
    }
}

/// The console an API listener serves (ADR-0017).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum Surface {
    /// Public console for organizations and tenants.
    Tenant,
    /// Private console for platform administration (e.g. reachable only via a VPN).
    Platform,
}

impl Surface {
    /// Stored name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tenant => "tenant",
            Self::Platform => "platform",
        }
    }

    /// Parses a stored name.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "tenant" => Some(Self::Tenant),
            "platform" => Some(Self::Platform),
            _ => None,
        }
    }
}

crate::store::db::text_enum!(OrgRole, TenantRole);
