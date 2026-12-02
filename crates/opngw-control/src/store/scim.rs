//! SCIM tokens, people and groups of a tenant's identity provider (ADR-0046).

use async_trait::async_trait;
use sqlx::{FromRow, QueryBuilder, Sqlite, Transaction};
use time::OffsetDateTime;
use uuid::Uuid;

use super::sqlite::{
    append_audit, insert_user, map_conflict, opt_ts, ts, upsert_org_member, upsert_tenant_member,
    uuid,
};
use super::{SqliteStore, StoreError, StoreResult};
use crate::audit::AuditEntry;
use crate::clock;
use crate::domain::{OrgRole, TenantRole, User};
use crate::scim::{GroupAttributes, MemberChange, ScimGroup, ScimUser, UserAttributes};

/// A SCIM token (the secret is only shown once).
#[derive(Debug, Clone)]
pub struct ScimToken {
    /// Id.
    pub id: Uuid,
    /// Identity provider it provisions for.
    pub idp_id: Uuid,
    /// Label.
    pub name: String,
    /// Creation.
    pub created_at: OffsetDateTime,
    /// Expiry.
    pub expires_at: OffsetDateTime,
    /// Last use (recorded at most once a minute).
    pub last_used_at: Option<OffsetDateTime>,
}

/// The account of a provisioned person.
#[derive(Debug, Clone)]
pub enum ScimAccount {
    /// An account that is bound to the identity provider already.
    Existing(Uuid),
    /// A new account, bound to the identity provider.
    New {
        /// The account.
        user: User,
        /// Organization it becomes a member of.
        organization_id: Uuid,
        /// Tenant and role it gets right away.
        tenant: Option<(Uuid, TenantRole)>,
    },
}

/// Changes of the account that follow from a changed person.
#[derive(Debug, Clone, Default)]
pub struct AccountChange {
    /// Account.
    pub user: Uuid,
    /// New display name.
    pub display_name: Option<String>,
    /// New address.
    pub email: Option<String>,
}

/// What a list is filtered by.
#[derive(Debug, Clone)]
pub enum UserFilter {
    /// `id`.
    Id(Uuid),
    /// `userName` (lower case).
    UserName(String),
    /// `externalId`.
    ExternalId(String),
    /// Address (lower case).
    Email(String),
}

/// What a list of groups is filtered by.
#[derive(Debug, Clone)]
pub enum GroupFilter {
    /// `id`.
    Id(Uuid),
    /// `displayName`.
    DisplayName(String),
    /// `externalId`.
    ExternalId(String),
}

/// Persistence of SCIM.
#[async_trait]
pub trait ScimStore: Send + Sync + std::fmt::Debug {
    /// Tokens of an identity provider, newest first.
    async fn scim_tokens(&self, idp: Uuid) -> StoreResult<Vec<ScimToken>>;
    /// The token with this hash.
    async fn scim_token(&self, hash: &[u8]) -> StoreResult<Option<ScimToken>>;
    /// Creates a token.
    async fn create_scim_token(
        &self,
        token: &ScimToken,
        hash: &[u8],
        audit: AuditEntry,
    ) -> StoreResult<()>;
    /// Deletes a token of the identity provider.
    async fn delete_scim_token(&self, idp: Uuid, id: Uuid, audit: AuditEntry) -> StoreResult<()>;
    /// Records the use of a token.
    async fn touch_scim_token(&self, id: Uuid, at: OffsetDateTime) -> StoreResult<()>;

    /// People of an identity provider in order of creation, and how many match.
    async fn scim_users(
        &self,
        idp: Uuid,
        filter: Option<&UserFilter>,
        offset: i64,
        limit: i64,
    ) -> StoreResult<(Vec<ScimUser>, usize)>;
    /// A person.
    async fn scim_user(&self, idp: Uuid, id: Uuid) -> StoreResult<Option<ScimUser>>;
    /// The person behind an account.
    async fn scim_user_of(&self, idp: Uuid, account: Uuid) -> StoreResult<Option<ScimUser>>;
    /// Everything identity providers provisioned about an account.
    async fn scim_records(&self, account: Uuid) -> StoreResult<Vec<ScimUser>>;
    /// Creates a person, with the account if it is new.
    async fn create_scim_user(
        &self,
        idp: Uuid,
        id: Uuid,
        attributes: &UserAttributes,
        account: &ScimAccount,
        audit: AuditEntry,
    ) -> StoreResult<()>;
    /// Changes a person and their account.
    async fn update_scim_user(
        &self,
        idp: Uuid,
        id: Uuid,
        attributes: &UserAttributes,
        account: &AccountChange,
        audit: AuditEntry,
    ) -> StoreResult<()>;
    /// Deletes a person (the account stays).
    async fn delete_scim_user(&self, idp: Uuid, id: Uuid, audit: AuditEntry) -> StoreResult<()>;

    /// Groups of an identity provider by name, and how many match.
    async fn scim_groups(
        &self,
        idp: Uuid,
        filter: Option<&GroupFilter>,
        offset: i64,
        limit: i64,
    ) -> StoreResult<(Vec<ScimGroup>, usize)>;
    /// A group.
    async fn scim_group(&self, idp: Uuid, id: Uuid) -> StoreResult<Option<ScimGroup>>;
    /// Groups of a person: id, name, external id.
    async fn scim_groups_of(
        &self,
        member: Uuid,
    ) -> StoreResult<Vec<(Uuid, String, Option<String>)>>;
    /// Creates a group with its members.
    async fn create_scim_group(
        &self,
        idp: Uuid,
        id: Uuid,
        attributes: &GroupAttributes,
        members: &[Uuid],
        audit: AuditEntry,
    ) -> StoreResult<()>;
    /// Changes a group; returns everyone who was or is a member.
    async fn update_scim_group(
        &self,
        idp: Uuid,
        id: Uuid,
        attributes: &GroupAttributes,
        changes: &[MemberChange],
        audit: AuditEntry,
    ) -> StoreResult<Vec<Uuid>>;
    /// Deletes a group; returns who was a member.
    async fn delete_scim_group(
        &self,
        idp: Uuid,
        id: Uuid,
        audit: AuditEntry,
    ) -> StoreResult<Vec<Uuid>>;
}

#[derive(FromRow)]
struct TokenRow {
    id: String,
    idp_id: String,
    name: String,
    created_at: String,
    expires_at: String,
    last_used_at: Option<String>,
}

impl TokenRow {
    fn into_token(self) -> StoreResult<ScimToken> {
        Ok(ScimToken {
            id: uuid(&self.id)?,
            idp_id: uuid(&self.idp_id)?,
            name: self.name,
            created_at: ts(&self.created_at)?,
            expires_at: ts(&self.expires_at)?,
            last_used_at: opt_ts(self.last_used_at.as_deref())?,
        })
    }
}

#[derive(FromRow)]
struct UserRow {
    id: String,
    user_id: String,
    user_name: String,
    email: String,
    external_id: Option<String>,
    display_name: String,
    active: bool,
    created_at: String,
    updated_at: String,
}

impl UserRow {
    fn into_user(self) -> StoreResult<ScimUser> {
        Ok(ScimUser {
            id: uuid(&self.id)?,
            user_id: uuid(&self.user_id)?,
            attributes: UserAttributes {
                user_name: self.user_name,
                email: self.email,
                external_id: self.external_id,
                display_name: self.display_name,
                active: self.active,
            },
            created_at: ts(&self.created_at)?,
            updated_at: ts(&self.updated_at)?,
        })
    }
}

#[derive(FromRow)]
struct GroupRow {
    id: String,
    display_name: String,
    external_id: Option<String>,
    created_at: String,
    updated_at: String,
}

const USER_COLUMNS: &str = "SELECT id, user_id, user_name, email, external_id, display_name, active, created_at, updated_at ";
const GROUP_COLUMNS: &str = "SELECT id, display_name, external_id, created_at, updated_at ";

fn user_where(query: &mut QueryBuilder<Sqlite>, idp: Uuid, filter: Option<&UserFilter>) {
    query
        .push("FROM scim_users WHERE idp_id = ")
        .push_bind(idp.to_string());
    if let Some(filter) = filter {
        let (column, value) = match filter {
            UserFilter::Id(id) => (" AND id = ", id.to_string()),
            UserFilter::UserName(v) => (" AND user_name = ", v.clone()),
            UserFilter::ExternalId(v) => (" AND external_id = ", v.clone()),
            UserFilter::Email(v) => (" AND email = ", v.clone()),
        };
        query.push(column).push_bind(value);
    }
}

fn group_where(query: &mut QueryBuilder<Sqlite>, idp: Uuid, filter: Option<&GroupFilter>) {
    query
        .push("FROM scim_groups WHERE idp_id = ")
        .push_bind(idp.to_string());
    if let Some(filter) = filter {
        let (column, value) = match filter {
            GroupFilter::Id(id) => (" AND id = ", id.to_string()),
            GroupFilter::DisplayName(v) => (" AND display_name = ", v.clone()),
            GroupFilter::ExternalId(v) => (" AND external_id = ", v.clone()),
        };
        query.push(column).push_bind(value);
    }
}

fn total(count: i64) -> usize {
    usize::try_from(count).unwrap_or_default()
}

/// Member ids of a group.
async fn members(tx: &mut Transaction<'_, Sqlite>, group: &str) -> StoreResult<Vec<Uuid>> {
    let ids: Vec<String> = sqlx::query_scalar(
        "SELECT member_id FROM scim_group_members WHERE group_id = ? ORDER BY member_id",
    )
    .bind(group)
    .fetch_all(&mut **tx)
    .await?;
    ids.iter().map(|id| uuid(id)).collect()
}

/// Adds members; each must be a person of the same identity provider.
async fn add_members(
    tx: &mut Transaction<'_, Sqlite>,
    idp: &str,
    group: &str,
    ids: &[Uuid],
) -> StoreResult<()> {
    for id in ids {
        let known: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM scim_users WHERE id = ? AND idp_id = ?")
                .bind(id.to_string())
                .bind(idp)
                .fetch_one(&mut **tx)
                .await?;
        if known == 0 {
            return Err(StoreError::Rejected("a member is not a known user"));
        }
        sqlx::query("INSERT OR IGNORE INTO scim_group_members (group_id, member_id) VALUES (?, ?)")
            .bind(group)
            .bind(id.to_string())
            .execute(&mut **tx)
            .await?;
    }
    Ok(())
}

#[async_trait]
impl ScimStore for SqliteStore {
    async fn scim_tokens(&self, idp: Uuid) -> StoreResult<Vec<ScimToken>> {
        let rows: Vec<TokenRow> = sqlx::query_as(
            "SELECT id, idp_id, name, created_at, expires_at, last_used_at FROM scim_tokens \
             WHERE idp_id = ? ORDER BY created_at DESC, id DESC",
        )
        .bind(idp.to_string())
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter().map(TokenRow::into_token).collect()
    }

    async fn scim_token(&self, hash: &[u8]) -> StoreResult<Option<ScimToken>> {
        let row: Option<TokenRow> = sqlx::query_as(
            "SELECT id, idp_id, name, created_at, expires_at, last_used_at FROM scim_tokens \
             WHERE token_hash = ?",
        )
        .bind(hash)
        .fetch_optional(&self.pool)
        .await?;
        row.map(TokenRow::into_token).transpose()
    }

    async fn create_scim_token(
        &self,
        token: &ScimToken,
        hash: &[u8],
        audit: AuditEntry,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        sqlx::query(
            "INSERT INTO scim_tokens (id, idp_id, name, token_hash, created_at, expires_at) \
             VALUES (?, ?, ?, ?, ?, ?)",
        )
        .bind(token.id.to_string())
        .bind(token.idp_id.to_string())
        .bind(&token.name)
        .bind(hash)
        .bind(clock::format(token.created_at))
        .bind(clock::format(token.expires_at))
        .execute(&mut *tx)
        .await
        .map_err(map_conflict)?;
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn delete_scim_token(&self, idp: Uuid, id: Uuid, audit: AuditEntry) -> StoreResult<()> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let n = sqlx::query("DELETE FROM scim_tokens WHERE id = ? AND idp_id = ?")
            .bind(id.to_string())
            .bind(idp.to_string())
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

    async fn touch_scim_token(&self, id: Uuid, at: OffsetDateTime) -> StoreResult<()> {
        sqlx::query("UPDATE scim_tokens SET last_used_at = ? WHERE id = ?")
            .bind(clock::format(at))
            .bind(id.to_string())
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    async fn scim_users(
        &self,
        idp: Uuid,
        filter: Option<&UserFilter>,
        offset: i64,
        limit: i64,
    ) -> StoreResult<(Vec<ScimUser>, usize)> {
        let mut count = QueryBuilder::new("SELECT COUNT(*) ");
        user_where(&mut count, idp, filter);
        let count: i64 = count.build_query_scalar().fetch_one(&self.pool).await?;
        let mut query = QueryBuilder::new(USER_COLUMNS);
        user_where(&mut query, idp, filter);
        query
            .push(" ORDER BY id LIMIT ")
            .push_bind(limit)
            .push(" OFFSET ")
            .push_bind(offset);
        let rows: Vec<UserRow> = query.build_query_as().fetch_all(&self.pool).await?;
        let users = rows
            .into_iter()
            .map(UserRow::into_user)
            .collect::<StoreResult<_>>()?;
        Ok((users, total(count)))
    }

    async fn scim_user(&self, idp: Uuid, id: Uuid) -> StoreResult<Option<ScimUser>> {
        let (mut users, _) = self
            .scim_users(idp, Some(&UserFilter::Id(id)), 0, 1)
            .await?;
        Ok(users.pop())
    }

    async fn scim_user_of(&self, idp: Uuid, account: Uuid) -> StoreResult<Option<ScimUser>> {
        let mut query = QueryBuilder::new(USER_COLUMNS);
        user_where(&mut query, idp, None);
        query.push(" AND user_id = ").push_bind(account.to_string());
        let row: Option<UserRow> = query.build_query_as().fetch_optional(&self.pool).await?;
        row.map(UserRow::into_user).transpose()
    }

    async fn scim_records(&self, account: Uuid) -> StoreResult<Vec<ScimUser>> {
        let mut query = QueryBuilder::new(USER_COLUMNS);
        query
            .push("FROM scim_users WHERE user_id = ")
            .push_bind(account.to_string())
            .push(" ORDER BY id");
        let rows: Vec<UserRow> = query.build_query_as().fetch_all(&self.pool).await?;
        rows.into_iter().map(UserRow::into_user).collect()
    }

    async fn create_scim_user(
        &self,
        idp: Uuid,
        id: Uuid,
        attributes: &UserAttributes,
        account: &ScimAccount,
        audit: AuditEntry,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let user_id = match account {
            ScimAccount::Existing(user) => *user,
            ScimAccount::New {
                user,
                organization_id,
                tenant,
            } => {
                insert_user(&mut tx, user).await?;
                upsert_org_member(&mut tx, *organization_id, user.id, OrgRole::Member).await?;
                if let Some((tenant, role)) = tenant {
                    upsert_tenant_member(&mut tx, *tenant, user.id, *role).await?;
                }
                sqlx::query("UPDATE users SET sso_idp_id = ? WHERE id = ?")
                    .bind(idp.to_string())
                    .bind(user.id.to_string())
                    .execute(&mut *tx)
                    .await?;
                user.id
            }
        };
        let now = clock::format(clock::now());
        sqlx::query(
            "INSERT INTO scim_users (id, idp_id, user_id, user_name, email, external_id, \
             display_name, active, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(id.to_string())
        .bind(idp.to_string())
        .bind(user_id.to_string())
        .bind(&attributes.user_name)
        .bind(&attributes.email)
        .bind(&attributes.external_id)
        .bind(&attributes.display_name)
        .bind(attributes.active)
        .bind(&now)
        .bind(&now)
        .execute(&mut *tx)
        .await
        .map_err(map_conflict)?;
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn update_scim_user(
        &self,
        idp: Uuid,
        id: Uuid,
        attributes: &UserAttributes,
        account: &AccountChange,
        audit: AuditEntry,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let n = sqlx::query(
            "UPDATE scim_users SET user_name = ?, email = ?, external_id = ?, display_name = ?, \
             active = ?, updated_at = ? WHERE id = ? AND idp_id = ?",
        )
        .bind(&attributes.user_name)
        .bind(&attributes.email)
        .bind(&attributes.external_id)
        .bind(&attributes.display_name)
        .bind(attributes.active)
        .bind(clock::format(clock::now()))
        .bind(id.to_string())
        .bind(idp.to_string())
        .execute(&mut *tx)
        .await
        .map_err(map_conflict)?
        .rows_affected();
        if n == 0 {
            return Err(StoreError::NotFound);
        }
        if let Some(name) = &account.display_name {
            sqlx::query("UPDATE users SET display_name = ? WHERE id = ? AND sso_idp_id = ?")
                .bind(name)
                .bind(account.user.to_string())
                .bind(idp.to_string())
                .execute(&mut *tx)
                .await?;
        }
        if let Some(email) = &account.email {
            sqlx::query("UPDATE users SET email = ? WHERE id = ? AND sso_idp_id = ?")
                .bind(email)
                .bind(account.user.to_string())
                .bind(idp.to_string())
                .execute(&mut *tx)
                .await
                .map_err(map_conflict)?;
        }
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn delete_scim_user(&self, idp: Uuid, id: Uuid, audit: AuditEntry) -> StoreResult<()> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let n = sqlx::query("DELETE FROM scim_users WHERE id = ? AND idp_id = ?")
            .bind(id.to_string())
            .bind(idp.to_string())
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

    async fn scim_groups(
        &self,
        idp: Uuid,
        filter: Option<&GroupFilter>,
        offset: i64,
        limit: i64,
    ) -> StoreResult<(Vec<ScimGroup>, usize)> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let mut count = QueryBuilder::new("SELECT COUNT(*) ");
        group_where(&mut count, idp, filter);
        let count: i64 = count.build_query_scalar().fetch_one(&mut *tx).await?;
        let mut query = QueryBuilder::new(GROUP_COLUMNS);
        group_where(&mut query, idp, filter);
        query
            .push(" ORDER BY id LIMIT ")
            .push_bind(limit)
            .push(" OFFSET ")
            .push_bind(offset);
        let rows: Vec<GroupRow> = query.build_query_as().fetch_all(&mut *tx).await?;
        let mut groups = Vec::with_capacity(rows.len());
        for row in rows {
            groups.push(ScimGroup {
                id: uuid(&row.id)?,
                members: members(&mut tx, &row.id).await?,
                attributes: GroupAttributes {
                    display_name: row.display_name,
                    external_id: row.external_id,
                },
                created_at: ts(&row.created_at)?,
                updated_at: ts(&row.updated_at)?,
            });
        }
        Ok((groups, total(count)))
    }

    async fn scim_group(&self, idp: Uuid, id: Uuid) -> StoreResult<Option<ScimGroup>> {
        let (mut groups, _) = self
            .scim_groups(idp, Some(&GroupFilter::Id(id)), 0, 1)
            .await?;
        Ok(groups.pop())
    }

    async fn scim_groups_of(
        &self,
        member: Uuid,
    ) -> StoreResult<Vec<(Uuid, String, Option<String>)>> {
        let rows: Vec<(String, String, Option<String>)> = sqlx::query_as(
            "SELECT g.id, g.display_name, g.external_id FROM scim_groups g \
             JOIN scim_group_members m ON m.group_id = g.id WHERE m.member_id = ? ORDER BY g.id",
        )
        .bind(member.to_string())
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter()
            .map(|(id, name, external)| Ok((uuid(&id)?, name, external)))
            .collect()
    }

    async fn create_scim_group(
        &self,
        idp: Uuid,
        id: Uuid,
        attributes: &GroupAttributes,
        ids: &[Uuid],
        audit: AuditEntry,
    ) -> StoreResult<()> {
        let (idp, group) = (idp.to_string(), id.to_string());
        let now = clock::format(clock::now());
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        sqlx::query(
            "INSERT INTO scim_groups (id, idp_id, display_name, external_id, created_at, updated_at) \
             VALUES (?, ?, ?, ?, ?, ?)",
        )
        .bind(&group)
        .bind(&idp)
        .bind(&attributes.display_name)
        .bind(&attributes.external_id)
        .bind(&now)
        .bind(&now)
        .execute(&mut *tx)
        .await
        .map_err(map_conflict)?;
        add_members(&mut tx, &idp, &group, ids).await?;
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn update_scim_group(
        &self,
        idp: Uuid,
        id: Uuid,
        attributes: &GroupAttributes,
        changes: &[MemberChange],
        audit: AuditEntry,
    ) -> StoreResult<Vec<Uuid>> {
        let (idp, group) = (idp.to_string(), id.to_string());
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let n = sqlx::query(
            "UPDATE scim_groups SET display_name = ?, external_id = ?, updated_at = ? \
             WHERE id = ? AND idp_id = ?",
        )
        .bind(&attributes.display_name)
        .bind(&attributes.external_id)
        .bind(clock::format(clock::now()))
        .bind(&group)
        .bind(&idp)
        .execute(&mut *tx)
        .await
        .map_err(map_conflict)?
        .rows_affected();
        if n == 0 {
            return Err(StoreError::NotFound);
        }
        let mut affected = members(&mut tx, &group).await?;
        for change in changes {
            match change {
                MemberChange::Add(ids) => add_members(&mut tx, &idp, &group, ids).await?,
                MemberChange::Replace(ids) => {
                    sqlx::query("DELETE FROM scim_group_members WHERE group_id = ?")
                        .bind(&group)
                        .execute(&mut *tx)
                        .await?;
                    add_members(&mut tx, &idp, &group, ids).await?;
                }
                MemberChange::Remove(ids) => {
                    for id in ids {
                        sqlx::query(
                            "DELETE FROM scim_group_members WHERE group_id = ? AND member_id = ?",
                        )
                        .bind(&group)
                        .bind(id.to_string())
                        .execute(&mut *tx)
                        .await?;
                    }
                }
            }
        }
        affected.extend(members(&mut tx, &group).await?);
        affected.sort_unstable();
        affected.dedup();
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(affected)
    }

    async fn delete_scim_group(
        &self,
        idp: Uuid,
        id: Uuid,
        audit: AuditEntry,
    ) -> StoreResult<Vec<Uuid>> {
        let group = id.to_string();
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let affected = members(&mut tx, &group).await?;
        let n = sqlx::query("DELETE FROM scim_groups WHERE id = ? AND idp_id = ?")
            .bind(&group)
            .bind(idp.to_string())
            .execute(&mut *tx)
            .await?
            .rows_affected();
        if n == 0 {
            return Err(StoreError::NotFound);
        }
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(affected)
    }
}
