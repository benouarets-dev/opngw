//! Persistence of organizations, roles and permissions of realms (ADR-0050).

use crate::store::db::Tx;
use async_trait::async_trait;
use sqlx::FromRow;
use uuid::Uuid;

use super::sqlite::{append_audit, map_conflict, ts, uuid};
use super::{SqliteStore, StoreError, StoreResult};
use crate::audit::AuditEntry;
use crate::clock;
use crate::realm::org::{Group, ManagedBy, OrgMember, Organization, Role, RoleKind, Standing};

/// Persistence of organizations and roles.
#[async_trait]
pub trait RealmOrgStore: Send + Sync + std::fmt::Debug {
    /// Groups in the directory, by name.
    async fn realm_groups(&self, realm: Uuid) -> StoreResult<Vec<String>>;
    /// Groups in the directory with the application resource that manages each, by name.
    async fn realm_group_entries(&self, realm: Uuid) -> StoreResult<Vec<Group>>;
    /// Adds a group to the directory.
    async fn create_realm_group(
        &self,
        realm: Uuid,
        name: &str,
        audit: AuditEntry,
    ) -> StoreResult<()>;
    /// Deletes a group and its memberships.
    async fn delete_realm_group(
        &self,
        realm: Uuid,
        name: &str,
        audit: AuditEntry,
    ) -> StoreResult<()>;
    /// Names of the groups a person belongs to.
    async fn realm_user_groups(&self, realm: Uuid, user: Uuid) -> StoreResult<Vec<String>>;
    /// Replaces group membership using only groups from this directory.
    async fn set_realm_user_groups(
        &self,
        realm: Uuid,
        user: Uuid,
        names: &[String],
        audit: AuditEntry,
    ) -> StoreResult<()>;
    /// Roles of a realm, by name.
    async fn realm_roles(&self, realm: Uuid) -> StoreResult<Vec<Role>>;
    /// Creates or changes a role (not its kind).
    async fn save_realm_role(&self, role: &Role, audit: AuditEntry) -> StoreResult<()>;
    /// Deletes a role; nobody has it any more.
    async fn delete_realm_role(
        &self,
        realm: Uuid,
        role: Uuid,
        audit: AuditEntry,
    ) -> StoreResult<()>;

    /// Organizations whose name contains `query`, and how many there are.
    async fn realm_orgs(
        &self,
        realm: Uuid,
        query: &str,
        offset: i64,
        limit: i64,
    ) -> StoreResult<(Vec<Organization>, i64)>;
    /// An organization.
    async fn realm_org(&self, realm: Uuid, org: Uuid) -> StoreResult<Option<Organization>>;
    /// Creates or changes an organization.
    async fn save_realm_org(&self, org: &Organization, audit: AuditEntry) -> StoreResult<()>;
    /// Deletes an organization with its memberships (not the people).
    async fn delete_realm_org(&self, realm: Uuid, org: Uuid, audit: AuditEntry) -> StoreResult<()>;
    /// Enabled organizations of a person, by name.
    async fn realm_orgs_of(&self, user: Uuid) -> StoreResult<Vec<Organization>>;

    /// Members whose name or address contains `query`, and how many there are.
    async fn realm_org_members(
        &self,
        org: Uuid,
        query: &str,
        offset: i64,
        limit: i64,
    ) -> StoreResult<(Vec<OrgMember>, i64)>;
    /// A member.
    async fn realm_org_member(&self, org: Uuid, user: Uuid) -> StoreResult<Option<OrgMember>>;
    /// Adds a member or replaces the roles. `keep_manager`: `Rejected` if nobody would manage the
    /// organization any more.
    async fn save_realm_org_member(
        &self,
        org: Uuid,
        user: Uuid,
        roles: &[Uuid],
        keep_manager: bool,
        audit: Option<AuditEntry>,
    ) -> StoreResult<()>;
    /// Removes a member; tokens for the organization cannot be refreshed. `keep_manager` as above.
    async fn remove_realm_org_member(
        &self,
        org: Uuid,
        user: Uuid,
        keep_manager: bool,
        audit: Option<AuditEntry>,
    ) -> StoreResult<()>;

    /// Whether other members would be left without anybody who manages their organization.
    async fn realm_sole_manager(&self, user: Uuid) -> StoreResult<bool>;
    /// Ids of the roles a person has everywhere.
    async fn realm_user_roles(&self, user: Uuid) -> StoreResult<Vec<Uuid>>;
    /// Replaces them.
    async fn set_realm_user_roles(
        &self,
        user: Uuid,
        roles: &[Uuid],
        audit: AuditEntry,
    ) -> StoreResult<()>;
    /// What a person may do; with `org` also in that organization. `None` if the person is not a
    /// member of it or it is disabled.
    async fn realm_standing(&self, user: Uuid, org: Option<Uuid>) -> StoreResult<Option<Standing>>;
}

#[derive(FromRow)]
struct RoleRow {
    id: String,
    realm_id: String,
    name: String,
    description: String,
    kind: RoleKind,
    permissions: String,
    #[sqlx(try_from = "crate::store::db::Flag")]
    manage_members: bool,
    created_at: String,
    managed_application: Option<String>,
    managed_resource: Option<String>,
}

impl RoleRow {
    fn into_role(self) -> StoreResult<Role> {
        Ok(Role {
            id: uuid(&self.id)?,
            realm_id: uuid(&self.realm_id)?,
            name: self.name,
            description: self.description,
            kind: self.kind,
            permissions: serde_json::from_str(&self.permissions)
                .map_err(|e| StoreError::Corrupt(e.to_string()))?,
            manage_members: self.manage_members,
            created_at: ts(&self.created_at)?,
            managed_by: ManagedBy::from_columns(self.managed_application, self.managed_resource),
        })
    }
}

#[derive(FromRow)]
struct OrgRow {
    id: String,
    realm_id: String,
    name: String,
    members: i64,
    disabled_at: Option<String>,
    created_at: String,
}

impl OrgRow {
    fn into_org(self) -> StoreResult<Organization> {
        Ok(Organization {
            id: uuid(&self.id)?,
            realm_id: uuid(&self.realm_id)?,
            name: self.name,
            members: self.members,
            disabled_at: self.disabled_at.as_deref().map(ts).transpose()?,
            created_at: ts(&self.created_at)?,
        })
    }
}

macro_rules! org_select {
    ($rest:literal) => {
        concat!(
            "SELECT o.id, o.realm_id, o.name, (SELECT COUNT(*) FROM realm_org_members m ",
            "WHERE m.org_id = o.id) AS members, o.disabled_at, o.created_at FROM realm_orgs o ",
            $rest
        )
    };
}

#[derive(FromRow)]
struct MemberRow {
    user_id: String,
    email: String,
    display_name: String,
    /// Role ids, separated by spaces.
    roles: Option<String>,
    created_at: String,
}

impl MemberRow {
    fn into_member(self) -> StoreResult<OrgMember> {
        Ok(OrgMember {
            user_id: uuid(&self.user_id)?,
            email: self.email,
            display_name: self.display_name,
            roles: self
                .roles
                .unwrap_or_default()
                .split_ascii_whitespace()
                .map(uuid)
                .collect::<StoreResult<_>>()?,
            since: ts(&self.created_at)?,
        })
    }
}

macro_rules! member_select {
    ($rest:literal) => {
        concat!(
            "SELECT m.user_id, u.email, u.display_name, (SELECT group_concat(r.role_id, ' ') ",
            "FROM realm_org_roles r WHERE r.org_id = m.org_id AND r.user_id = m.user_id) AS roles, ",
            "m.created_at FROM realm_org_members m JOIN realm_users u ON u.id = m.user_id ",
            $rest
        )
    };
}

/// Why a person's change of a role does not apply: a manifest defines it (the API answers 409
/// `managed_by_manifest` before it gets here).
pub(crate) const MANAGED: &str = "an application's manifest manages it; change the manifest";

/// A `LIKE` pattern for "contains".
fn contains(query: &str) -> String {
    let escaped = query
        .trim()
        .replace('\\', "\\\\")
        .replace('%', "\\%")
        .replace('_', "\\_");
    format!("%{escaped}%")
}

/// `Rejected` if nobody manages the organization.
async fn managed(tx: &mut Tx, org: Uuid) -> StoreResult<()> {
    let managers: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM realm_org_roles g JOIN realm_roles r ON r.id = g.role_id \
         WHERE g.org_id = ? AND r.manage_members = 1",
    )
    .bind(org.to_string())
    .fetch_one(&mut **tx)
    .await?;
    if managers == 0 {
        return Err(StoreError::Rejected(
            "nobody would manage the organization any more",
        ));
    }
    Ok(())
}

async fn audited(tx: &mut Tx, audit: Option<AuditEntry>) -> StoreResult<()> {
    match audit {
        Some(entry) => append_audit(tx, entry).await,
        None => Ok(()),
    }
}

#[async_trait]
impl RealmOrgStore for SqliteStore {
    async fn realm_groups(&self, realm: Uuid) -> StoreResult<Vec<String>> {
        Ok(
            sqlx::query_scalar("SELECT name FROM realm_groups WHERE realm_id = ? ORDER BY name")
                .bind(realm.to_string())
                .fetch_all(&self.pool)
                .await?,
        )
    }

    async fn create_realm_group(
        &self,
        realm: Uuid,
        name: &str,
        audit: AuditEntry,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        let inserted = sqlx::query(
            "INSERT INTO realm_groups (realm_id, name) SELECT ?1, ?2 \
             WHERE (SELECT COUNT(*) FROM realm_groups WHERE realm_id = ?1) < 100",
        )
        .bind(realm.to_string())
        .bind(name)
        .execute(&mut *tx)
        .await
        .map_err(map_conflict)?
        .rows_affected();
        if inserted == 0 {
            return Err(StoreError::Rejected("at most 100 groups in a directory"));
        }
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn delete_realm_group(
        &self,
        realm: Uuid,
        name: &str,
        audit: AuditEntry,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        let removed = sqlx::query(
            "DELETE FROM realm_groups WHERE realm_id = ? AND name = ? AND managed_application IS NULL",
        )
            .bind(realm.to_string())
            .bind(name)
            .execute(&mut *tx)
            .await?
            .rows_affected();
        if removed == 0 {
            return Err(StoreError::NotFound);
        }
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn realm_group_entries(&self, realm: Uuid) -> StoreResult<Vec<Group>> {
        let rows: Vec<(String, Option<String>, Option<String>)> = sqlx::query_as(
            "SELECT name, managed_application, managed_resource FROM realm_groups \
             WHERE realm_id = ? ORDER BY name",
        )
        .bind(realm.to_string())
        .fetch_all(&self.pool)
        .await?;
        Ok(rows
            .into_iter()
            .map(|(name, application, resource)| Group {
                name,
                managed_by: ManagedBy::from_columns(application, resource),
            })
            .collect())
    }

    async fn realm_user_groups(&self, realm: Uuid, user: Uuid) -> StoreResult<Vec<String>> {
        Ok(sqlx::query_scalar(
            "SELECT name FROM realm_user_groups WHERE realm_id = ? AND user_id = ? ORDER BY name",
        )
        .bind(realm.to_string())
        .bind(user.to_string())
        .fetch_all(&self.pool)
        .await?)
    }

    async fn set_realm_user_groups(
        &self,
        realm: Uuid,
        user: Uuid,
        names: &[String],
        audit: AuditEntry,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        let realm = realm.to_string();
        let user = user.to_string();
        sqlx::query("DELETE FROM realm_user_groups WHERE realm_id = ? AND user_id = ?")
            .bind(&realm)
            .bind(&user)
            .execute(&mut *tx)
            .await?;
        for name in names {
            sqlx::query("INSERT INTO realm_user_groups (realm_id, user_id, name) VALUES (?, ?, ?)")
                .bind(&realm)
                .bind(&user)
                .bind(name)
                .execute(&mut *tx)
                .await
                .map_err(map_conflict)?;
        }
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn realm_roles(&self, realm: Uuid) -> StoreResult<Vec<Role>> {
        let rows: Vec<RoleRow> = sqlx::query_as(
            "SELECT id, realm_id, name, description, kind, permissions, manage_members, created_at, \
             managed_application, managed_resource FROM realm_roles WHERE realm_id = ? ORDER BY name",
        )
        .bind(realm.to_string())
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter().map(RoleRow::into_role).collect()
    }

    async fn save_realm_role(&self, role: &Role, audit: AuditEntry) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        let permissions = serde_json::to_string(&role.permissions)
            .map_err(|e| StoreError::Corrupt(e.to_string()))?;
        let saved = sqlx::query(
            "INSERT INTO realm_roles (id, realm_id, name, description, kind, permissions, manage_members, \
             created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) \
             ON CONFLICT (id) DO UPDATE SET name = excluded.name, description = excluded.description, \
             permissions = excluded.permissions, manage_members = excluded.manage_members, \
             updated_at = excluded.updated_at WHERE realm_roles.managed_application IS NULL",
        )
        .bind(role.id.to_string())
        .bind(role.realm_id.to_string())
        .bind(&role.name)
        .bind(&role.description)
        .bind(role.kind)
        .bind(permissions)
        .bind(role.manage_members)
        .bind(clock::format(role.created_at))
        .bind(clock::format(clock::now()))
        .execute(&mut *tx)
        .await
        .map_err(map_conflict)?;
        if saved.rows_affected() == 0 {
            return Err(StoreError::Rejected(MANAGED));
        }
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn delete_realm_role(
        &self,
        realm: Uuid,
        role: Uuid,
        audit: AuditEntry,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        let n = sqlx::query(
            "DELETE FROM realm_roles WHERE id = ? AND realm_id = ? AND managed_application IS NULL",
        )
        .bind(role.to_string())
        .bind(realm.to_string())
        .execute(&mut *tx)
        .await?
        .rows_affected();
        if n == 0 {
            return Err(StoreError::NotFound);
        }
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn realm_orgs(
        &self,
        realm: Uuid,
        query: &str,
        offset: i64,
        limit: i64,
    ) -> StoreResult<(Vec<Organization>, i64)> {
        let pattern = contains(query);
        let total: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM realm_orgs o WHERE o.realm_id = ? AND o.name LIKE ? ESCAPE '\\'",
        )
        .bind(realm.to_string())
        .bind(&pattern)
        .fetch_one(&self.pool)
        .await?;
        let rows: Vec<OrgRow> = sqlx::query_as(org_select!(
            "WHERE o.realm_id = ? AND o.name LIKE ? ESCAPE '\\' ORDER BY o.name, o.id LIMIT ? OFFSET ?"
        ))
        .bind(realm.to_string())
        .bind(&pattern)
        .bind(limit)
        .bind(offset)
        .fetch_all(&self.pool)
        .await?;
        let orgs = rows
            .into_iter()
            .map(OrgRow::into_org)
            .collect::<StoreResult<_>>()?;
        Ok((orgs, total))
    }

    async fn realm_org(&self, realm: Uuid, org: Uuid) -> StoreResult<Option<Organization>> {
        let row: Option<OrgRow> = sqlx::query_as(org_select!("WHERE o.id = ? AND o.realm_id = ?"))
            .bind(org.to_string())
            .bind(realm.to_string())
            .fetch_optional(&self.pool)
            .await?;
        row.map(OrgRow::into_org).transpose()
    }

    async fn save_realm_org(&self, org: &Organization, audit: AuditEntry) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        sqlx::query(
            "INSERT INTO realm_orgs (id, realm_id, name, disabled_at, created_at, updated_at) \
             VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT (id) DO UPDATE SET name = excluded.name, \
             disabled_at = excluded.disabled_at, updated_at = excluded.updated_at",
        )
        .bind(org.id.to_string())
        .bind(org.realm_id.to_string())
        .bind(&org.name)
        .bind(org.disabled_at.map(clock::format))
        .bind(clock::format(org.created_at))
        .bind(clock::format(clock::now()))
        .execute(&mut *tx)
        .await
        .map_err(map_conflict)?;
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn delete_realm_org(&self, realm: Uuid, org: Uuid, audit: AuditEntry) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        let n = sqlx::query("DELETE FROM realm_orgs WHERE id = ? AND realm_id = ?")
            .bind(org.to_string())
            .bind(realm.to_string())
            .execute(&mut *tx)
            .await?
            .rows_affected();
        if n == 0 {
            return Err(StoreError::NotFound);
        }
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn realm_orgs_of(&self, user: Uuid) -> StoreResult<Vec<Organization>> {
        let rows: Vec<OrgRow> = sqlx::query_as(org_select!(
            "JOIN realm_org_members x ON x.org_id = o.id WHERE x.user_id = ? \
             AND o.disabled_at IS NULL ORDER BY o.name, o.id"
        ))
        .bind(user.to_string())
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter().map(OrgRow::into_org).collect()
    }

    async fn realm_org_members(
        &self,
        org: Uuid,
        query: &str,
        offset: i64,
        limit: i64,
    ) -> StoreResult<(Vec<OrgMember>, i64)> {
        let pattern = contains(query);
        let total: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM realm_org_members m JOIN realm_users u ON u.id = m.user_id \
             WHERE m.org_id = ? AND (u.email LIKE ? ESCAPE '\\' OR u.display_name LIKE ? ESCAPE '\\')",
        )
        .bind(org.to_string())
        .bind(&pattern)
        .bind(&pattern)
        .fetch_one(&self.pool)
        .await?;
        let rows: Vec<MemberRow> = sqlx::query_as(member_select!(
            "WHERE m.org_id = ? AND (u.email LIKE ? ESCAPE '\\' OR u.display_name LIKE ? ESCAPE '\\') \
             ORDER BY u.email LIMIT ? OFFSET ?"
        ))
        .bind(org.to_string())
        .bind(&pattern)
        .bind(&pattern)
        .bind(limit)
        .bind(offset)
        .fetch_all(&self.pool)
        .await?;
        let members = rows
            .into_iter()
            .map(MemberRow::into_member)
            .collect::<StoreResult<_>>()?;
        Ok((members, total))
    }

    async fn realm_org_member(&self, org: Uuid, user: Uuid) -> StoreResult<Option<OrgMember>> {
        let row: Option<MemberRow> =
            sqlx::query_as(member_select!("WHERE m.org_id = ? AND m.user_id = ?"))
                .bind(org.to_string())
                .bind(user.to_string())
                .fetch_optional(&self.pool)
                .await?;
        row.map(MemberRow::into_member).transpose()
    }

    async fn save_realm_org_member(
        &self,
        org: Uuid,
        user: Uuid,
        roles: &[Uuid],
        keep_manager: bool,
        audit: Option<AuditEntry>,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        sqlx::query(
            "INSERT INTO realm_org_members (org_id, user_id, created_at) VALUES (?, ?, ?) \
             ON CONFLICT (org_id, user_id) DO NOTHING",
        )
        .bind(org.to_string())
        .bind(user.to_string())
        .bind(clock::format(clock::now()))
        .execute(&mut *tx)
        .await?;
        sqlx::query("DELETE FROM realm_org_roles WHERE org_id = ? AND user_id = ?")
            .bind(org.to_string())
            .bind(user.to_string())
            .execute(&mut *tx)
            .await?;
        for role in roles {
            // Only roles of the same realm that are for organizations.
            let n = sqlx::query(
                "INSERT INTO realm_org_roles (org_id, user_id, role_id) SELECT o.id, ?, r.id \
                 FROM realm_orgs o JOIN realm_roles r ON r.realm_id = o.realm_id \
                 AND r.kind = 'organization' WHERE o.id = ? AND r.id = ?",
            )
            .bind(user.to_string())
            .bind(org.to_string())
            .bind(role.to_string())
            .execute(&mut *tx)
            .await
            .map_err(map_conflict)?
            .rows_affected();
            if n == 0 {
                return Err(StoreError::NotFound);
            }
        }
        if keep_manager {
            managed(&mut tx, org).await?;
        }
        audited(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn remove_realm_org_member(
        &self,
        org: Uuid,
        user: Uuid,
        keep_manager: bool,
        audit: Option<AuditEntry>,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        let n = sqlx::query("DELETE FROM realm_org_members WHERE org_id = ? AND user_id = ?")
            .bind(org.to_string())
            .bind(user.to_string())
            .execute(&mut *tx)
            .await?
            .rows_affected();
        if n == 0 {
            return Err(StoreError::NotFound);
        }
        sqlx::query("DELETE FROM realm_grants WHERE org_id = ? AND user_id = ?")
            .bind(org.to_string())
            .bind(user.to_string())
            .execute(&mut *tx)
            .await?;
        if keep_manager {
            managed(&mut tx, org).await?;
        }
        audited(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn realm_sole_manager(&self, user: Uuid) -> StoreResult<bool> {
        Ok(sqlx::query_scalar::<_, crate::store::db::Flag>(
            "SELECT EXISTS (SELECT 1 FROM realm_org_roles g \
             JOIN realm_roles r ON r.id = g.role_id AND r.manage_members = 1 WHERE g.user_id = ?1 \
             AND EXISTS (SELECT 1 FROM realm_org_members m WHERE m.org_id = g.org_id AND m.user_id <> ?1) \
             AND NOT EXISTS (SELECT 1 FROM realm_org_roles h JOIN realm_roles q ON q.id = h.role_id \
             AND q.manage_members = 1 WHERE h.org_id = g.org_id AND h.user_id <> ?1))",
        )
        .bind(user.to_string())
        .fetch_one(&self.pool)
        .await?
        .0)
    }

    async fn realm_user_roles(&self, user: Uuid) -> StoreResult<Vec<Uuid>> {
        let ids: Vec<String> =
            sqlx::query_scalar("SELECT role_id FROM realm_user_roles WHERE user_id = ?")
                .bind(user.to_string())
                .fetch_all(&self.pool)
                .await?;
        ids.iter().map(|id| uuid(id)).collect()
    }

    async fn set_realm_user_roles(
        &self,
        user: Uuid,
        roles: &[Uuid],
        audit: AuditEntry,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        sqlx::query("DELETE FROM realm_user_roles WHERE user_id = ?")
            .bind(user.to_string())
            .execute(&mut *tx)
            .await?;
        for role in roles {
            let n = sqlx::query(
                "INSERT INTO realm_user_roles (user_id, role_id) SELECT u.id, r.id FROM realm_users u \
                 JOIN realm_roles r ON r.realm_id = u.realm_id AND r.kind = 'directory' \
                 WHERE u.id = ? AND r.id = ?",
            )
            .bind(user.to_string())
            .bind(role.to_string())
            .execute(&mut *tx)
            .await
            .map_err(map_conflict)?
            .rows_affected();
            if n == 0 {
                return Err(StoreError::NotFound);
            }
        }
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn realm_standing(&self, user: Uuid, org: Option<Uuid>) -> StoreResult<Option<Standing>> {
        if let Some(org) = org {
            let member: bool = sqlx::query_scalar::<_, crate::store::db::Flag>(
                "SELECT EXISTS (SELECT 1 FROM realm_org_members m JOIN realm_orgs o ON o.id = m.org_id \
                 WHERE m.org_id = ? AND m.user_id = ? AND o.disabled_at IS NULL)",
            )
            .bind(org.to_string())
            .bind(user.to_string())
            .fetch_one(&self.pool)
            .await?
            .0;
            if !member {
                return Ok(None);
            }
        }
        let rows: Vec<RoleRow> = sqlx::query_as(
            "SELECT r.id, r.realm_id, r.name, r.description, r.kind, r.permissions, r.manage_members, \
             r.created_at, r.managed_application, r.managed_resource FROM realm_roles r WHERE r.id IN \
             (SELECT role_id FROM realm_user_roles WHERE user_id = ? \
              UNION SELECT role_id FROM realm_org_roles WHERE user_id = ? AND org_id = ?) ORDER BY r.name",
        )
        .bind(user.to_string())
        .bind(user.to_string())
        .bind(org.map_or_else(String::new, |o| o.to_string()))
        .fetch_all(&self.pool)
        .await?;
        let roles = rows
            .into_iter()
            .map(RoleRow::into_role)
            .collect::<StoreResult<Vec<_>>>()?;
        Ok(Some(Standing::of(&roles)))
    }
}
