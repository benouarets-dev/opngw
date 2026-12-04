//! Persistence of enterprise SSO for directory organizations (ADR-0109): connections, domains,
//! linked subjects, pending sign-ins, setup links and SCIM provisioning.

use async_trait::async_trait;
use sqlx::{FromRow, Sqlite, Transaction};
use time::OffsetDateTime;
use uuid::Uuid;

use super::sqlite::{append_audit, map_conflict, opt_ts, opt_uuid, ts, uuid};
use super::{SqliteStore, StoreError, StoreResult};
use crate::audit::{AuditEntry, AuditRecord};
use crate::clock;
use crate::realm::sso::{Connection, Domain, Enforcement, ScimToken, SetupLink};
use crate::scim::GroupAttributes;

/// Open setup links per organization.
pub const MAX_SETUP_LINKS: i64 = 5;
/// SCIM tokens per organization.
pub const MAX_SCIM_TOKENS: i64 = 5;

/// A started SSO sign-in.
#[derive(Debug, Clone)]
pub struct SsoRequest {
    /// Connection.
    pub connection: Uuid,
    /// Pending authorization request of an application.
    pub request: Option<Uuid>,
    /// OIDC nonce, also the SAML request id.
    pub nonce: String,
    /// PKCE verifier.
    pub verifier: String,
    /// Test sign-in: no session, no account.
    pub test: bool,
    /// Identity verified by the SAML assertion consumer service (JSON).
    pub identity: Option<String>,
    /// Expiry.
    pub expires_at: OffsetDateTime,
}

/// How an SSO sign-in found its account.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SsoAccount {
    /// The subject was linked before.
    Existing(Uuid),
    /// An account with the address was linked now.
    Linked(Uuid),
    /// A new account was created (just in time).
    Created(Uuid),
}

impl SsoAccount {
    /// The person.
    #[must_use]
    pub const fn user(self) -> Uuid {
        match self {
            Self::Existing(id) | Self::Linked(id) | Self::Created(id) => id,
        }
    }
}

/// What an SSO sign-in asks the store to do.
#[derive(Debug)]
pub struct SsoSignIn<'a> {
    /// Directory.
    pub realm: Uuid,
    /// Organization.
    pub org: Uuid,
    /// Connection.
    pub connection: Uuid,
    /// Subject at the provider.
    pub subject: &'a str,
    /// Address in a verified domain of the organization, if the provider named one.
    pub email: Option<&'a str>,
    /// Name from the provider.
    pub name: Option<&'a str>,
    /// Create unknown people.
    pub jit: bool,
    /// Roles decided by groups (replaces the organization roles); `None` keeps them.
    pub roles: Option<&'a [Uuid]>,
    /// Roles of new members when the groups decide nothing.
    pub default_roles: &'a [Uuid],
}

/// A person provisioned by SCIM.
#[derive(Debug, Clone)]
pub struct ScimPerson {
    /// The person (also the SCIM id).
    pub user_id: Uuid,
    /// `userName`.
    pub user_name: String,
    /// `externalId`.
    pub external_id: Option<String>,
    /// `active`.
    pub active: bool,
    /// Address of the account.
    pub email: String,
    /// Name of the account.
    pub display_name: String,
    /// Creation.
    pub created_at: OffsetDateTime,
    /// Last change.
    pub updated_at: OffsetDateTime,
}

/// A provisioned group.
#[derive(Debug, Clone)]
pub struct ScimGroupRow {
    /// Id.
    pub id: Uuid,
    /// Attributes.
    pub attributes: GroupAttributes,
    /// Members (people).
    pub members: Vec<Uuid>,
    /// Creation.
    pub created_at: OffsetDateTime,
    /// Last change.
    pub updated_at: OffsetDateTime,
}

/// Lookups of SCIM lists (`attribute eq "value"`).
#[derive(Debug, Clone)]
pub enum ScimLookup {
    /// `id`.
    Id(Uuid),
    /// `userName` (lower case) or `displayName`.
    Name(String),
    /// `externalId`.
    ExternalId(String),
    /// `emails`.
    Email(String),
}

/// Persistence of enterprise SSO.
#[async_trait]
pub trait RealmSsoStore: Send + Sync + std::fmt::Debug {
    /// The connection of an organization with its sealed client secret.
    async fn sso_connection(&self, org: Uuid)
    -> StoreResult<Option<(Connection, Option<Vec<u8>>)>>;
    /// A connection by its id, in a directory.
    async fn sso_connection_by_id(
        &self,
        realm: Uuid,
        id: Uuid,
    ) -> StoreResult<Option<(Connection, Option<Vec<u8>>)>>;
    /// Connections of a directory (page), and how many there are.
    async fn sso_connections(
        &self,
        realm: Uuid,
        offset: i64,
        limit: i64,
    ) -> StoreResult<(Vec<Connection>, i64)>;
    /// Creates or replaces the connection of an organization. `secret`: `None` keeps the stored
    /// one. A new protocol or issuer unlinks all subjects.
    async fn save_sso_connection(
        &self,
        connection: &Connection,
        secret: Option<Option<Vec<u8>>>,
        audit: AuditEntry,
    ) -> StoreResult<()>;
    /// Deletes the connection; SSO sessions of linked people end.
    async fn delete_sso_connection(&self, org: Uuid, audit: AuditEntry) -> StoreResult<()>;
    /// Stores the outcome of a test sign-in.
    async fn set_sso_test(&self, connection: Uuid, result: &str) -> StoreResult<()>;

    /// Domains of an organization.
    async fn sso_domains(&self, org: Uuid) -> StoreResult<Vec<Domain>>;
    /// Claims a domain.
    async fn add_sso_domain(
        &self,
        realm: Uuid,
        org: Uuid,
        domain: &str,
        token: &str,
        audit: AuditEntry,
    ) -> StoreResult<()>;
    /// Token of a claimed domain.
    async fn sso_domain_token(&self, org: Uuid, domain: &str) -> StoreResult<Option<String>>;
    /// Marks a domain verified; `Conflict` if another organization of the directory has it.
    async fn verify_sso_domain(
        &self,
        org: Uuid,
        domain: &str,
        audit: AuditEntry,
    ) -> StoreResult<()>;
    /// Removes a domain.
    async fn delete_sso_domain(
        &self,
        org: Uuid,
        domain: &str,
        audit: AuditEntry,
    ) -> StoreResult<()>;
    /// The connection of the organization that verified this domain in the directory.
    async fn sso_by_domain(&self, realm: Uuid, domain: &str) -> StoreResult<Option<Connection>>;
    /// Whether an address belongs to a verified domain of the organization.
    async fn sso_owns(&self, org: Uuid, domain: &str) -> StoreResult<bool>;

    /// Stores a pending sign-in.
    async fn start_sso(
        &self,
        realm: Uuid,
        state_hash: &[u8],
        browser_hash: &[u8],
        request: &SsoRequest,
    ) -> StoreResult<()>;
    /// A pending sign-in by its state (SAML: before the identity is attached).
    async fn pending_sso(&self, realm: Uuid, state_hash: &[u8]) -> StoreResult<Option<SsoRequest>>;
    /// Attaches the verified identity once; `false` if the sign-in is gone or has one.
    async fn attach_sso_identity(
        &self,
        realm: Uuid,
        state_hash: &[u8],
        identity: &str,
    ) -> StoreResult<bool>;
    /// Takes a pending sign-in of this browser once.
    async fn take_sso(
        &self,
        realm: Uuid,
        state_hash: &[u8],
        browser_hash: &[u8],
    ) -> StoreResult<Option<SsoRequest>>;

    /// Finds, links or creates the account of an SSO sign-in and makes it a member; `None` if
    /// there is none and none may be created. Records the sign-in on the connection.
    async fn sso_account(
        &self,
        sign_in: &SsoSignIn<'_>,
        audit: AuditEntry,
    ) -> StoreResult<Option<SsoAccount>>;

    /// Open setup links of an organization.
    async fn setup_links(&self, org: Uuid) -> StoreResult<Vec<SetupLink>>;
    /// Creates a setup link.
    async fn create_setup_link(
        &self,
        realm: Uuid,
        org: Uuid,
        link: &SetupLink,
        token_hash: &[u8],
        created_by: Option<Uuid>,
        audit: AuditEntry,
    ) -> StoreResult<()>;
    /// Revokes a setup link.
    async fn delete_setup_link(&self, org: Uuid, id: Uuid, audit: AuditEntry) -> StoreResult<()>;
    /// The link of a token: id, directory, organization (if it has not expired).
    async fn setup_link(&self, token_hash: &[u8]) -> StoreResult<Option<(Uuid, Uuid, Uuid)>>;

    /// SCIM tokens of an organization.
    async fn realm_scim_tokens(&self, org: Uuid) -> StoreResult<Vec<ScimToken>>;
    /// Creates a SCIM token.
    async fn create_realm_scim_token(
        &self,
        realm: Uuid,
        org: Uuid,
        token: &ScimToken,
        hash: &[u8],
        audit: AuditEntry,
    ) -> StoreResult<()>;
    /// Revokes a SCIM token.
    async fn delete_realm_scim_token(
        &self,
        org: Uuid,
        id: Uuid,
        audit: AuditEntry,
    ) -> StoreResult<()>;
    /// The organization of a valid token (id, directory, organization); records its use.
    async fn realm_scim_caller(&self, hash: &[u8]) -> StoreResult<Option<(Uuid, Uuid, Uuid)>>;

    /// Provisioned people (page) and how many match.
    async fn scim_people(
        &self,
        org: Uuid,
        lookup: Option<&ScimLookup>,
        offset: i64,
        limit: i64,
    ) -> StoreResult<(Vec<ScimPerson>, usize)>;
    /// A provisioned person.
    async fn scim_person(&self, org: Uuid, user: Uuid) -> StoreResult<Option<ScimPerson>>;
    /// Provisions a person: links an account with the address or creates one, makes it a member
    /// with `roles`. `Conflict` if the person is provisioned already.
    async fn create_scim_person(
        &self,
        realm: Uuid,
        org: Uuid,
        person: &ScimPerson,
        roles: &[Uuid],
        audit: AuditEntry,
    ) -> StoreResult<Uuid>;
    /// Changes a person; deactivation disables the account, takes the roles and ends every
    /// session and token, activation enables it with `roles`.
    async fn update_scim_person(
        &self,
        org: Uuid,
        person: &ScimPerson,
        roles: &[Uuid],
        audit: AuditEntry,
    ) -> StoreResult<()>;
    /// Deprovisions a person: deactivated, no longer a member, the SCIM record forgotten.
    async fn delete_scim_person(&self, org: Uuid, user: Uuid, audit: AuditEntry)
    -> StoreResult<()>;

    /// Provisioned groups (page) and how many match.
    async fn scim_org_groups(
        &self,
        org: Uuid,
        lookup: Option<&ScimLookup>,
        offset: i64,
        limit: i64,
    ) -> StoreResult<(Vec<ScimGroupRow>, usize)>;
    /// A provisioned group.
    async fn scim_org_group(&self, org: Uuid, id: Uuid) -> StoreResult<Option<ScimGroupRow>>;
    /// Groups of a person: id, name, external id.
    async fn scim_groups_of_person(
        &self,
        org: Uuid,
        user: Uuid,
    ) -> StoreResult<Vec<(Uuid, String, Option<String>)>>;
    /// Creates or replaces a group with exactly these members (provisioned people only).
    async fn save_scim_group(
        &self,
        realm: Uuid,
        org: Uuid,
        group: &ScimGroupRow,
        audit: AuditEntry,
    ) -> StoreResult<()>;
    /// Deletes a group.
    async fn delete_scim_group(&self, org: Uuid, id: Uuid, audit: AuditEntry) -> StoreResult<()>;

    /// Audit records of an organization's SSO (newest first, before `before`).
    async fn sso_audit(
        &self,
        tenant: Uuid,
        org: Uuid,
        before: Option<i64>,
        limit: i64,
    ) -> StoreResult<Vec<AuditRecord>>;
}

/// Subject of audit records about an organization's SSO.
#[must_use]
pub fn audit_subject(org: Uuid) -> String {
    format!("realm_sso:{org}")
}

#[derive(FromRow)]
struct ConnectionRow {
    id: String,
    realm_id: String,
    org_id: String,
    name: String,
    config: String,
    client_secret: Option<Vec<u8>>,
    enabled: bool,
    enforcement: String,
    jit: bool,
    default_roles: String,
    group_roles: String,
    attributes: String,
    last_test: Option<String>,
    last_sign_in_at: Option<String>,
    created_at: String,
    updated_at: String,
}

const CONNECTION: &str = "SELECT id, realm_id, org_id, name, config, client_secret, enabled, \
     enforcement, jit, default_roles, group_roles, attributes, last_test, last_sign_in_at, \
     created_at, updated_at FROM realm_sso_connections";

fn parse<T: serde::de::DeserializeOwned>(text: &str) -> StoreResult<T> {
    serde_json::from_str(text).map_err(|e| StoreError::Corrupt(format!("SSO connection: {e}")))
}

fn text<T: serde::Serialize>(value: &T) -> StoreResult<String> {
    serde_json::to_string(value).map_err(|e| StoreError::Corrupt(e.to_string()))
}

impl ConnectionRow {
    fn read(self) -> StoreResult<(Connection, Option<Vec<u8>>)> {
        Ok((
            Connection {
                id: uuid(&self.id)?,
                realm_id: uuid(&self.realm_id)?,
                org_id: uuid(&self.org_id)?,
                name: self.name,
                config: parse(&self.config)?,
                has_secret: self.client_secret.is_some(),
                enabled: self.enabled,
                enforcement: Enforcement::parse(&self.enforcement),
                jit: self.jit,
                default_roles: parse(&self.default_roles)?,
                group_roles: parse(&self.group_roles)?,
                attributes: parse(&self.attributes)?,
                last_test: self.last_test.as_deref().map(parse).transpose()?,
                last_sign_in_at: opt_ts(self.last_sign_in_at.as_deref())?,
                created_at: ts(&self.created_at)?,
                updated_at: ts(&self.updated_at)?,
            },
            self.client_secret,
        ))
    }
}

#[derive(FromRow)]
struct RequestRow {
    connection_id: String,
    request_id: Option<String>,
    nonce: String,
    verifier: String,
    test: bool,
    identity: Option<String>,
    expires_at: String,
}

impl RequestRow {
    fn read(self) -> StoreResult<SsoRequest> {
        Ok(SsoRequest {
            connection: uuid(&self.connection_id)?,
            request: opt_uuid(self.request_id.as_deref())?,
            nonce: self.nonce,
            verifier: self.verifier,
            test: self.test,
            identity: self.identity,
            expires_at: ts(&self.expires_at)?,
        })
    }
}

#[derive(FromRow)]
struct PersonRow {
    user_id: String,
    user_name: String,
    external_id: Option<String>,
    active: bool,
    email: String,
    display_name: String,
    created_at: String,
    updated_at: String,
}

impl PersonRow {
    fn read(self) -> StoreResult<ScimPerson> {
        Ok(ScimPerson {
            user_id: uuid(&self.user_id)?,
            user_name: self.user_name,
            external_id: self.external_id,
            active: self.active,
            email: self.email,
            display_name: self.display_name,
            created_at: ts(&self.created_at)?,
            updated_at: ts(&self.updated_at)?,
        })
    }
}

const PERSON: &str = "SELECT s.user_id, s.user_name, s.external_id, s.active, u.email, \
     u.display_name, s.created_at, s.updated_at FROM realm_scim_users s \
     JOIN realm_users u ON u.id = s.user_id";

#[derive(FromRow)]
struct AuditRow {
    seq: i64,
    id: String,
    at: String,
    actor_user_id: Option<String>,
    organization_id: Option<String>,
    tenant_id: Option<String>,
    action: String,
    subject: String,
    before: Option<String>,
    after: Option<String>,
    prev_hash: Vec<u8>,
    hash: Vec<u8>,
}

/// Ends every session, code and refresh token of a person, and their Zero Trust sessions.
async fn end_everything(tx: &mut Transaction<'_, Sqlite>, user: &str) -> StoreResult<()> {
    super::realm::revoke_zero_trust(tx, user).await?;
    for sql in [
        "DELETE FROM realm_grants WHERE user_id = ?",
        "DELETE FROM realm_sessions WHERE user_id = ?",
    ] {
        sqlx::query(sql).bind(user).execute(&mut **tx).await?;
    }
    Ok(())
}

/// Replaces a member's organization roles (organization roles of the directory only).
async fn set_roles(
    tx: &mut Transaction<'_, Sqlite>,
    org: &str,
    user: &str,
    roles: &[Uuid],
) -> StoreResult<()> {
    sqlx::query("DELETE FROM realm_org_roles WHERE org_id = ? AND user_id = ?")
        .bind(org)
        .bind(user)
        .execute(&mut **tx)
        .await?;
    for role in roles {
        sqlx::query(
            "INSERT INTO realm_org_roles (org_id, user_id, role_id) SELECT o.id, ?, r.id \
             FROM realm_orgs o JOIN realm_roles r ON r.realm_id = o.realm_id \
             AND r.kind = 'organization' WHERE o.id = ? AND r.id = ? ON CONFLICT DO NOTHING",
        )
        .bind(user)
        .bind(org)
        .bind(role.to_string())
        .execute(&mut **tx)
        .await?;
    }
    Ok(())
}

/// Makes a person a member; `true` if they were not one.
async fn join(tx: &mut Transaction<'_, Sqlite>, org: &str, user: &str) -> StoreResult<bool> {
    Ok(sqlx::query(
        "INSERT INTO realm_org_members (org_id, user_id, created_at) VALUES (?, ?, ?) \
         ON CONFLICT (org_id, user_id) DO NOTHING",
    )
    .bind(org)
    .bind(user)
    .bind(clock::format(clock::now()))
    .execute(&mut **tx)
    .await?
    .rows_affected()
        > 0)
}

fn lookup_sql(lookup: Option<&ScimLookup>, groups: bool) -> (&'static str, String) {
    match (lookup, groups) {
        (None, _) => ("1 = 1 OR ? IS NULL", String::new()),
        (Some(ScimLookup::Id(id)), false) => ("s.user_id = ?", id.to_string()),
        (Some(ScimLookup::Id(id)), true) => ("g.id = ?", id.to_string()),
        (Some(ScimLookup::Name(name)), false) => ("s.user_name = ?", name.clone()),
        (Some(ScimLookup::Name(name)), true) => ("g.display_name = ?", name.clone()),
        (Some(ScimLookup::ExternalId(id)), false) => ("s.external_id = ?", id.clone()),
        (Some(ScimLookup::ExternalId(id)), true) => ("g.external_id = ?", id.clone()),
        (Some(ScimLookup::Email(email)), false) => ("u.email = ?", email.clone()),
        (Some(ScimLookup::Email(_)), true) => ("1 = 0 AND ? IS NULL", String::new()),
    }
}

#[async_trait]
impl RealmSsoStore for SqliteStore {
    async fn sso_connection(
        &self,
        org: Uuid,
    ) -> StoreResult<Option<(Connection, Option<Vec<u8>>)>> {
        let row: Option<ConnectionRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "{CONNECTION} WHERE org_id = ?"
        )))
        .bind(org.to_string())
        .fetch_optional(&self.pool)
        .await?;
        row.map(ConnectionRow::read).transpose()
    }

    async fn sso_connection_by_id(
        &self,
        realm: Uuid,
        id: Uuid,
    ) -> StoreResult<Option<(Connection, Option<Vec<u8>>)>> {
        let row: Option<ConnectionRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "{CONNECTION} WHERE realm_id = ? AND id = ?"
        )))
        .bind(realm.to_string())
        .bind(id.to_string())
        .fetch_optional(&self.pool)
        .await?;
        row.map(ConnectionRow::read).transpose()
    }

    async fn sso_connections(
        &self,
        realm: Uuid,
        offset: i64,
        limit: i64,
    ) -> StoreResult<(Vec<Connection>, i64)> {
        let rows: Vec<ConnectionRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "{CONNECTION} WHERE realm_id = ? ORDER BY name, id LIMIT ? OFFSET ?"
        )))
        .bind(realm.to_string())
        .bind(limit)
        .bind(offset)
        .fetch_all(&self.pool)
        .await?;
        let total: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM realm_sso_connections WHERE realm_id = ?")
                .bind(realm.to_string())
                .fetch_one(&self.pool)
                .await?;
        let connections = rows
            .into_iter()
            .map(|row| row.read().map(|(c, _)| c))
            .collect::<StoreResult<_>>()?;
        Ok((connections, total))
    }

    async fn save_sso_connection(
        &self,
        c: &Connection,
        secret: Option<Option<Vec<u8>>>,
        audit: AuditEntry,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let old: Option<String> =
            sqlx::query_scalar("SELECT config FROM realm_sso_connections WHERE org_id = ?")
                .bind(c.org_id.to_string())
                .fetch_optional(&mut *tx)
                .await?;
        if let Some(old) = old {
            let old: crate::sso::ProviderConfig = parse(&old)?;
            if old.issuer() != c.config.issuer() {
                sqlx::query("DELETE FROM realm_sso_identities WHERE connection_id = ?")
                    .bind(c.id.to_string())
                    .execute(&mut *tx)
                    .await?;
            }
        }
        let (keep, sealed) = match secret {
            None => (true, None),
            Some(sealed) => (false, sealed),
        };
        let now = clock::format(clock::now());
        sqlx::query(
            "INSERT INTO realm_sso_connections (id, realm_id, org_id, name, config, client_secret, \
             enabled, enforcement, jit, default_roles, group_roles, attributes, created_at, updated_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?13) \
             ON CONFLICT (org_id) DO UPDATE SET name = excluded.name, config = excluded.config, \
             client_secret = CASE WHEN ?14 THEN realm_sso_connections.client_secret \
             ELSE excluded.client_secret END, enabled = excluded.enabled, \
             enforcement = excluded.enforcement, jit = excluded.jit, \
             default_roles = excluded.default_roles, group_roles = excluded.group_roles, \
             attributes = excluded.attributes, updated_at = excluded.updated_at",
        )
        .bind(c.id.to_string())
        .bind(c.realm_id.to_string())
        .bind(c.org_id.to_string())
        .bind(&c.name)
        .bind(text(&c.config)?)
        .bind(sealed)
        .bind(c.enabled)
        .bind(c.enforcement.as_str())
        .bind(c.jit)
        .bind(text(&c.default_roles)?)
        .bind(text(&c.group_roles)?)
        .bind(text(&c.attributes)?)
        .bind(now)
        .bind(keep)
        .execute(&mut *tx)
        .await
        .map_err(map_conflict)?;
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn delete_sso_connection(&self, org: Uuid, audit: AuditEntry) -> StoreResult<()> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let users: Vec<String> = sqlx::query_scalar(
            "SELECT i.user_id FROM realm_sso_identities i JOIN realm_sso_connections c \
             ON c.id = i.connection_id WHERE c.org_id = ?",
        )
        .bind(org.to_string())
        .fetch_all(&mut *tx)
        .await?;
        let removed = sqlx::query("DELETE FROM realm_sso_connections WHERE org_id = ?")
            .bind(org.to_string())
            .execute(&mut *tx)
            .await?
            .rows_affected();
        if removed == 0 {
            return Err(StoreError::NotFound);
        }
        for user in users {
            for sql in [
                "DELETE FROM realm_grants WHERE user_id = ? AND method = 'sso'",
                "DELETE FROM realm_sessions WHERE user_id = ? AND method = 'sso'",
            ] {
                sqlx::query(sql).bind(&user).execute(&mut *tx).await?;
            }
        }
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn set_sso_test(&self, connection: Uuid, result: &str) -> StoreResult<()> {
        sqlx::query("UPDATE realm_sso_connections SET last_test = ? WHERE id = ?")
            .bind(result)
            .bind(connection.to_string())
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    async fn sso_domains(&self, org: Uuid) -> StoreResult<Vec<Domain>> {
        let rows: Vec<(String, String, Option<String>, String)> = sqlx::query_as(
            "SELECT domain, token, verified_at, created_at FROM realm_sso_domains \
             WHERE org_id = ? ORDER BY domain",
        )
        .bind(org.to_string())
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter()
            .map(|(domain, token, verified, created)| {
                Ok(Domain::new(
                    domain,
                    &token,
                    opt_ts(verified.as_deref())?,
                    ts(&created)?,
                ))
            })
            .collect()
    }

    async fn add_sso_domain(
        &self,
        realm: Uuid,
        org: Uuid,
        domain: &str,
        token: &str,
        audit: AuditEntry,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let added = sqlx::query(
            "INSERT INTO realm_sso_domains (realm_id, org_id, domain, token, created_at) \
             SELECT ?1, ?2, ?3, ?4, ?5 \
             WHERE (SELECT COUNT(*) FROM realm_sso_domains WHERE org_id = ?2) < ?6",
        )
        .bind(realm.to_string())
        .bind(org.to_string())
        .bind(domain)
        .bind(token)
        .bind(clock::format(clock::now()))
        .bind(i64::try_from(crate::realm::sso::MAX_DOMAINS).unwrap_or(20))
        .execute(&mut *tx)
        .await
        .map_err(map_conflict)?
        .rows_affected();
        if added == 0 {
            return Err(StoreError::Rejected("at most 20 domains per organization"));
        }
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn sso_domain_token(&self, org: Uuid, domain: &str) -> StoreResult<Option<String>> {
        Ok(sqlx::query_scalar(
            "SELECT token FROM realm_sso_domains WHERE org_id = ? AND domain = ?",
        )
        .bind(org.to_string())
        .bind(domain)
        .fetch_optional(&self.pool)
        .await?)
    }

    async fn verify_sso_domain(
        &self,
        org: Uuid,
        domain: &str,
        audit: AuditEntry,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let changed = sqlx::query(
            "UPDATE realm_sso_domains SET verified_at = ? WHERE org_id = ? AND domain = ? \
             AND verified_at IS NULL",
        )
        .bind(clock::format(clock::now()))
        .bind(org.to_string())
        .bind(domain)
        .execute(&mut *tx)
        .await
        .map_err(map_conflict)?
        .rows_affected();
        if changed == 0 {
            return Ok(());
        }
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn delete_sso_domain(
        &self,
        org: Uuid,
        domain: &str,
        audit: AuditEntry,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let removed = sqlx::query("DELETE FROM realm_sso_domains WHERE org_id = ? AND domain = ?")
            .bind(org.to_string())
            .bind(domain)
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

    async fn sso_by_domain(&self, realm: Uuid, domain: &str) -> StoreResult<Option<Connection>> {
        let row: Option<ConnectionRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "{CONNECTION} WHERE org_id = (SELECT org_id FROM realm_sso_domains \
             WHERE realm_id = ? AND domain = ? AND verified_at IS NOT NULL)"
        )))
        .bind(realm.to_string())
        .bind(domain)
        .fetch_optional(&self.pool)
        .await?;
        row.map(|r| r.read().map(|(c, _)| c)).transpose()
    }

    async fn sso_owns(&self, org: Uuid, domain: &str) -> StoreResult<bool> {
        Ok(sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM realm_sso_domains WHERE org_id = ? AND domain = ? \
             AND verified_at IS NOT NULL)",
        )
        .bind(org.to_string())
        .bind(domain)
        .fetch_one(&self.pool)
        .await?)
    }

    async fn start_sso(
        &self,
        realm: Uuid,
        state_hash: &[u8],
        browser_hash: &[u8],
        r: &SsoRequest,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        sqlx::query("DELETE FROM realm_sso_requests WHERE expires_at <= ?")
            .bind(clock::format(clock::now()))
            .execute(&mut *tx)
            .await?;
        sqlx::query(
            "INSERT INTO realm_sso_requests (state_hash, realm_id, connection_id, browser_hash, \
             request_id, nonce, verifier, test, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(state_hash)
        .bind(realm.to_string())
        .bind(r.connection.to_string())
        .bind(browser_hash)
        .bind(r.request.map(|id| id.to_string()))
        .bind(&r.nonce)
        .bind(&r.verifier)
        .bind(r.test)
        .bind(clock::format(r.expires_at))
        .execute(&mut *tx)
        .await
        .map_err(map_conflict)?;
        tx.commit().await?;
        Ok(())
    }

    async fn pending_sso(&self, realm: Uuid, state_hash: &[u8]) -> StoreResult<Option<SsoRequest>> {
        let row: Option<RequestRow> = sqlx::query_as(
            "SELECT connection_id, request_id, nonce, verifier, test, identity, expires_at \
             FROM realm_sso_requests WHERE realm_id = ? AND state_hash = ? AND expires_at > ? \
             AND identity IS NULL",
        )
        .bind(realm.to_string())
        .bind(state_hash)
        .bind(clock::format(clock::now()))
        .fetch_optional(&self.pool)
        .await?;
        row.map(RequestRow::read).transpose()
    }

    async fn attach_sso_identity(
        &self,
        realm: Uuid,
        state_hash: &[u8],
        identity: &str,
    ) -> StoreResult<bool> {
        Ok(sqlx::query(
            "UPDATE realm_sso_requests SET identity = ? WHERE realm_id = ? AND state_hash = ? \
             AND identity IS NULL AND expires_at > ?",
        )
        .bind(identity)
        .bind(realm.to_string())
        .bind(state_hash)
        .bind(clock::format(clock::now()))
        .execute(&self.pool)
        .await?
        .rows_affected()
            == 1)
    }

    async fn take_sso(
        &self,
        realm: Uuid,
        state_hash: &[u8],
        browser_hash: &[u8],
    ) -> StoreResult<Option<SsoRequest>> {
        let row: Option<RequestRow> = sqlx::query_as(
            "DELETE FROM realm_sso_requests WHERE realm_id = ? AND state_hash = ? \
             AND browser_hash = ? AND expires_at > ? \
             RETURNING connection_id, request_id, nonce, verifier, test, identity, expires_at",
        )
        .bind(realm.to_string())
        .bind(state_hash)
        .bind(browser_hash)
        .bind(clock::format(clock::now()))
        .fetch_optional(&self.pool)
        .await?;
        row.map(RequestRow::read).transpose()
    }

    async fn sso_account(
        &self,
        s: &SsoSignIn<'_>,
        audit: AuditEntry,
    ) -> StoreResult<Option<SsoAccount>> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let (realm, org, connection) = (
            s.realm.to_string(),
            s.org.to_string(),
            s.connection.to_string(),
        );
        let linked: Option<String> = sqlx::query_scalar(
            "SELECT user_id FROM realm_sso_identities WHERE connection_id = ? AND subject = ?",
        )
        .bind(&connection)
        .bind(s.subject)
        .fetch_optional(&mut *tx)
        .await?;
        let now = clock::format(clock::now());
        let account = if let Some(user) = linked {
            SsoAccount::Existing(uuid(&user)?)
        } else {
            let Some(email) = s.email else {
                return Ok(None);
            };
            let existing: Option<String> =
                sqlx::query_scalar("SELECT id FROM realm_users WHERE realm_id = ? AND email = ?")
                    .bind(&realm)
                    .bind(email)
                    .fetch_optional(&mut *tx)
                    .await?;
            let account = match existing {
                Some(user) => SsoAccount::Linked(uuid(&user)?),
                None if s.jit => {
                    let user = Uuid::now_v7();
                    sqlx::query(
                        "INSERT INTO realm_users (realm_id, id, email, email_verified, display_name, \
                         created_at, updated_at) VALUES (?, ?, ?, 1, ?, ?, ?)",
                    )
                    .bind(&realm)
                    .bind(user.to_string())
                    .bind(email)
                    .bind(s.name.unwrap_or(email))
                    .bind(&now)
                    .bind(&now)
                    .execute(&mut *tx)
                    .await
                    .map_err(map_conflict)?;
                    SsoAccount::Created(user)
                }
                None => return Ok(None),
            };
            // A person has one subject per connection: a new subject replaces the old link.
            sqlx::query("DELETE FROM realm_sso_identities WHERE connection_id = ? AND user_id = ?")
                .bind(&connection)
                .bind(account.user().to_string())
                .execute(&mut *tx)
                .await?;
            sqlx::query(
                "INSERT INTO realm_sso_identities (realm_id, connection_id, subject, user_id) \
                 VALUES (?, ?, ?, ?)",
            )
            .bind(&realm)
            .bind(&connection)
            .bind(s.subject)
            .bind(account.user().to_string())
            .execute(&mut *tx)
            .await
            .map_err(map_conflict)?;
            account
        };
        let user = account.user().to_string();
        let disabled: Option<Option<String>> =
            sqlx::query_scalar("SELECT disabled_at FROM realm_users WHERE id = ?")
                .bind(&user)
                .fetch_optional(&mut *tx)
                .await?;
        if !matches!(disabled, Some(None)) {
            return Ok(None);
        }
        if let Some(name) = s.name {
            sqlx::query(
                "UPDATE realm_users SET display_name = ?, email_verified = 1, updated_at = ? \
                 WHERE id = ? AND display_name <> ?",
            )
            .bind(name)
            .bind(&now)
            .bind(&user)
            .bind(name)
            .execute(&mut *tx)
            .await?;
        }
        let joined = join(&mut tx, &org, &user).await?;
        match s.roles {
            Some(roles) => set_roles(&mut tx, &org, &user, roles).await?,
            None if joined => set_roles(&mut tx, &org, &user, s.default_roles).await?,
            None => {}
        }
        sqlx::query("UPDATE realm_sso_connections SET last_sign_in_at = ? WHERE id = ?")
            .bind(&now)
            .bind(&connection)
            .execute(&mut *tx)
            .await?;
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(Some(account))
    }

    async fn setup_links(&self, org: Uuid) -> StoreResult<Vec<SetupLink>> {
        let rows: Vec<(String, String, String)> = sqlx::query_as(
            "SELECT id, created_at, expires_at FROM realm_sso_setup_links \
             WHERE org_id = ? AND expires_at > ? ORDER BY created_at DESC",
        )
        .bind(org.to_string())
        .bind(clock::format(clock::now()))
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter()
            .map(|(id, created, expires)| {
                Ok(SetupLink {
                    id: uuid(&id)?,
                    created_at: ts(&created)?,
                    expires_at: ts(&expires)?,
                })
            })
            .collect()
    }

    async fn create_setup_link(
        &self,
        realm: Uuid,
        org: Uuid,
        link: &SetupLink,
        token_hash: &[u8],
        created_by: Option<Uuid>,
        audit: AuditEntry,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let now = clock::format(clock::now());
        sqlx::query("DELETE FROM realm_sso_setup_links WHERE expires_at <= ?")
            .bind(&now)
            .execute(&mut *tx)
            .await?;
        let added = sqlx::query(
            "INSERT INTO realm_sso_setup_links (id, realm_id, org_id, token_hash, created_by, \
             created_at, expires_at) SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7 \
             WHERE (SELECT COUNT(*) FROM realm_sso_setup_links WHERE org_id = ?3) < ?8",
        )
        .bind(link.id.to_string())
        .bind(realm.to_string())
        .bind(org.to_string())
        .bind(token_hash)
        .bind(created_by.map(|u| u.to_string()))
        .bind(clock::format(link.created_at))
        .bind(clock::format(link.expires_at))
        .bind(MAX_SETUP_LINKS)
        .execute(&mut *tx)
        .await?
        .rows_affected();
        if added == 0 {
            return Err(StoreError::Rejected("at most 5 open setup links"));
        }
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn delete_setup_link(&self, org: Uuid, id: Uuid, audit: AuditEntry) -> StoreResult<()> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let removed = sqlx::query("DELETE FROM realm_sso_setup_links WHERE org_id = ? AND id = ?")
            .bind(org.to_string())
            .bind(id.to_string())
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

    async fn setup_link(&self, token_hash: &[u8]) -> StoreResult<Option<(Uuid, Uuid, Uuid)>> {
        let row: Option<(String, String, String)> = sqlx::query_as(
            "SELECT id, realm_id, org_id FROM realm_sso_setup_links \
             WHERE token_hash = ? AND expires_at > ?",
        )
        .bind(token_hash)
        .bind(clock::format(clock::now()))
        .fetch_optional(&self.pool)
        .await?;
        row.map(|(id, realm, org)| Ok((uuid(&id)?, uuid(&realm)?, uuid(&org)?)))
            .transpose()
    }

    async fn realm_scim_tokens(&self, org: Uuid) -> StoreResult<Vec<ScimToken>> {
        let rows: Vec<(String, String, String, String, Option<String>)> = sqlx::query_as(
            "SELECT id, name, created_at, expires_at, last_used_at FROM realm_scim_tokens \
             WHERE org_id = ? ORDER BY created_at DESC",
        )
        .bind(org.to_string())
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter()
            .map(|(id, name, created, expires, used)| {
                Ok(ScimToken {
                    id: uuid(&id)?,
                    name,
                    created_at: ts(&created)?,
                    expires_at: ts(&expires)?,
                    last_used_at: opt_ts(used.as_deref())?,
                })
            })
            .collect()
    }

    async fn create_realm_scim_token(
        &self,
        realm: Uuid,
        org: Uuid,
        token: &ScimToken,
        hash: &[u8],
        audit: AuditEntry,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let added = sqlx::query(
            "INSERT INTO realm_scim_tokens (id, realm_id, org_id, name, token_hash, created_at, \
             expires_at) SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7 \
             WHERE (SELECT COUNT(*) FROM realm_scim_tokens WHERE org_id = ?3) < ?8",
        )
        .bind(token.id.to_string())
        .bind(realm.to_string())
        .bind(org.to_string())
        .bind(&token.name)
        .bind(hash)
        .bind(clock::format(token.created_at))
        .bind(clock::format(token.expires_at))
        .bind(MAX_SCIM_TOKENS)
        .execute(&mut *tx)
        .await?
        .rows_affected();
        if added == 0 {
            return Err(StoreError::Rejected(
                "at most 5 SCIM tokens per organization",
            ));
        }
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn delete_realm_scim_token(
        &self,
        org: Uuid,
        id: Uuid,
        audit: AuditEntry,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let removed = sqlx::query("DELETE FROM realm_scim_tokens WHERE org_id = ? AND id = ?")
            .bind(org.to_string())
            .bind(id.to_string())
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

    async fn realm_scim_caller(&self, hash: &[u8]) -> StoreResult<Option<(Uuid, Uuid, Uuid)>> {
        let now = clock::format(clock::now());
        let row: Option<(String, String, String)> = sqlx::query_as(
            "UPDATE realm_scim_tokens SET last_used_at = ?1 WHERE token_hash = ?2 AND expires_at > ?1 \
             RETURNING id, realm_id, org_id",
        )
        .bind(&now)
        .bind(hash)
        .fetch_optional(&self.pool)
        .await?;
        row.map(|(id, realm, org)| Ok((uuid(&id)?, uuid(&realm)?, uuid(&org)?)))
            .transpose()
    }

    async fn scim_people(
        &self,
        org: Uuid,
        lookup: Option<&ScimLookup>,
        offset: i64,
        limit: i64,
    ) -> StoreResult<(Vec<ScimPerson>, usize)> {
        let (condition, value) = lookup_sql(lookup, false);
        let rows: Vec<PersonRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "{PERSON} WHERE s.org_id = ? AND ({condition}) ORDER BY s.created_at, s.user_id \
             LIMIT ? OFFSET ?"
        )))
        .bind(org.to_string())
        .bind(&value)
        .bind(limit)
        .bind(offset)
        .fetch_all(&self.pool)
        .await?;
        let total: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
            "SELECT COUNT(*) FROM realm_scim_users s JOIN realm_users u ON u.id = s.user_id \
             WHERE s.org_id = ? AND ({condition})"
        )))
        .bind(org.to_string())
        .bind(&value)
        .fetch_one(&self.pool)
        .await?;
        let people = rows
            .into_iter()
            .map(PersonRow::read)
            .collect::<StoreResult<_>>()?;
        Ok((people, usize::try_from(total).unwrap_or_default()))
    }

    async fn scim_person(&self, org: Uuid, user: Uuid) -> StoreResult<Option<ScimPerson>> {
        let row: Option<PersonRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "{PERSON} WHERE s.org_id = ? AND s.user_id = ?"
        )))
        .bind(org.to_string())
        .bind(user.to_string())
        .fetch_optional(&self.pool)
        .await?;
        row.map(PersonRow::read).transpose()
    }

    async fn create_scim_person(
        &self,
        realm: Uuid,
        org: Uuid,
        p: &ScimPerson,
        roles: &[Uuid],
        audit: AuditEntry,
    ) -> StoreResult<Uuid> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let (realm, org) = (realm.to_string(), org.to_string());
        let now = clock::format(clock::now());
        let existing: Option<String> =
            sqlx::query_scalar("SELECT id FROM realm_users WHERE realm_id = ? AND email = ?")
                .bind(&realm)
                .bind(&p.email)
                .fetch_optional(&mut *tx)
                .await?;
        let user = if let Some(user) = existing {
            sqlx::query("UPDATE realm_users SET display_name = ?, email_verified = 1, updated_at = ? WHERE id = ?")
                .bind(&p.display_name)
                .bind(&now)
                .bind(&user)
                .execute(&mut *tx)
                .await?;
            user
        } else {
            let user = Uuid::now_v7().to_string();
            sqlx::query(
                "INSERT INTO realm_users (realm_id, id, email, email_verified, display_name, \
                 created_at, updated_at) VALUES (?, ?, ?, 1, ?, ?, ?)",
            )
            .bind(&realm)
            .bind(&user)
            .bind(&p.email)
            .bind(&p.display_name)
            .bind(&now)
            .bind(&now)
            .execute(&mut *tx)
            .await
            .map_err(map_conflict)?;
            user
        };
        sqlx::query(
            "INSERT INTO realm_scim_users (realm_id, org_id, user_id, user_name, external_id, \
             active, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(&realm)
        .bind(&org)
        .bind(&user)
        .bind(&p.user_name)
        .bind(&p.external_id)
        .bind(p.active)
        .bind(&now)
        .bind(&now)
        .execute(&mut *tx)
        .await
        .map_err(map_conflict)?;
        join(&mut tx, &org, &user).await?;
        if p.active {
            sqlx::query("UPDATE realm_users SET disabled_at = NULL WHERE id = ?")
                .bind(&user)
                .execute(&mut *tx)
                .await?;
            set_roles(&mut tx, &org, &user, roles).await?;
        } else {
            deactivate(&mut tx, &org, &user, &now).await?;
        }
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        uuid(&user)
    }

    async fn update_scim_person(
        &self,
        org: Uuid,
        p: &ScimPerson,
        roles: &[Uuid],
        audit: AuditEntry,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let (org, user) = (org.to_string(), p.user_id.to_string());
        let now = clock::format(clock::now());
        let changed = sqlx::query(
            "UPDATE realm_scim_users SET user_name = ?, external_id = ?, active = ?, updated_at = ? \
             WHERE org_id = ? AND user_id = ?",
        )
        .bind(&p.user_name)
        .bind(&p.external_id)
        .bind(p.active)
        .bind(&now)
        .bind(&org)
        .bind(&user)
        .execute(&mut *tx)
        .await
        .map_err(map_conflict)?
        .rows_affected();
        if changed == 0 {
            return Err(StoreError::NotFound);
        }
        sqlx::query(
            "UPDATE realm_users SET email = ?, display_name = ?, updated_at = ? WHERE id = ?",
        )
        .bind(&p.email)
        .bind(&p.display_name)
        .bind(&now)
        .bind(&user)
        .execute(&mut *tx)
        .await
        .map_err(map_conflict)?;
        if p.active {
            sqlx::query("UPDATE realm_users SET disabled_at = NULL WHERE id = ?")
                .bind(&user)
                .execute(&mut *tx)
                .await?;
            join(&mut tx, &org, &user).await?;
            set_roles(&mut tx, &org, &user, roles).await?;
        } else {
            deactivate(&mut tx, &org, &user, &now).await?;
        }
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn delete_scim_person(
        &self,
        org: Uuid,
        user: Uuid,
        audit: AuditEntry,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let (org, user) = (org.to_string(), user.to_string());
        let removed = sqlx::query("DELETE FROM realm_scim_users WHERE org_id = ? AND user_id = ?")
            .bind(&org)
            .bind(&user)
            .execute(&mut *tx)
            .await?
            .rows_affected();
        if removed == 0 {
            return Err(StoreError::NotFound);
        }
        deactivate(&mut tx, &org, &user, &clock::format(clock::now())).await?;
        sqlx::query("DELETE FROM realm_org_members WHERE org_id = ? AND user_id = ?")
            .bind(&org)
            .bind(&user)
            .execute(&mut *tx)
            .await?;
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn scim_org_groups(
        &self,
        org: Uuid,
        lookup: Option<&ScimLookup>,
        offset: i64,
        limit: i64,
    ) -> StoreResult<(Vec<ScimGroupRow>, usize)> {
        let (condition, value) = lookup_sql(lookup, true);
        let ids: Vec<String> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
            "SELECT g.id FROM realm_scim_groups g WHERE g.org_id = ? AND ({condition}) \
             ORDER BY g.created_at, g.id LIMIT ? OFFSET ?"
        )))
        .bind(org.to_string())
        .bind(&value)
        .bind(limit)
        .bind(offset)
        .fetch_all(&self.pool)
        .await?;
        let total: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
            "SELECT COUNT(*) FROM realm_scim_groups g WHERE g.org_id = ? AND ({condition})"
        )))
        .bind(org.to_string())
        .bind(&value)
        .fetch_one(&self.pool)
        .await?;
        let mut groups = Vec::with_capacity(ids.len());
        for id in ids {
            if let Some(group) = self.scim_org_group(org, uuid(&id)?).await? {
                groups.push(group);
            }
        }
        Ok((groups, usize::try_from(total).unwrap_or_default()))
    }

    async fn scim_org_group(&self, org: Uuid, id: Uuid) -> StoreResult<Option<ScimGroupRow>> {
        let row: Option<(String, Option<String>, String, String)> = sqlx::query_as(
            "SELECT display_name, external_id, created_at, updated_at FROM realm_scim_groups \
             WHERE org_id = ? AND id = ?",
        )
        .bind(org.to_string())
        .bind(id.to_string())
        .fetch_optional(&self.pool)
        .await?;
        let Some((display_name, external_id, created, updated)) = row else {
            return Ok(None);
        };
        let members: Vec<String> = sqlx::query_scalar(
            "SELECT user_id FROM realm_scim_group_members WHERE group_id = ? ORDER BY user_id",
        )
        .bind(id.to_string())
        .fetch_all(&self.pool)
        .await?;
        Ok(Some(ScimGroupRow {
            id,
            attributes: GroupAttributes {
                display_name,
                external_id,
            },
            members: members
                .iter()
                .map(|m| uuid(m))
                .collect::<StoreResult<_>>()?,
            created_at: ts(&created)?,
            updated_at: ts(&updated)?,
        }))
    }

    async fn scim_groups_of_person(
        &self,
        org: Uuid,
        user: Uuid,
    ) -> StoreResult<Vec<(Uuid, String, Option<String>)>> {
        let rows: Vec<(String, String, Option<String>)> = sqlx::query_as(
            "SELECT g.id, g.display_name, g.external_id FROM realm_scim_groups g \
             JOIN realm_scim_group_members m ON m.group_id = g.id \
             WHERE g.org_id = ? AND m.user_id = ? ORDER BY g.display_name",
        )
        .bind(org.to_string())
        .bind(user.to_string())
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter()
            .map(|(id, name, external)| Ok((uuid(&id)?, name, external)))
            .collect()
    }

    async fn save_scim_group(
        &self,
        realm: Uuid,
        org: Uuid,
        g: &ScimGroupRow,
        audit: AuditEntry,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let (realm, org, id) = (realm.to_string(), org.to_string(), g.id.to_string());
        let now = clock::format(clock::now());
        sqlx::query(
            "INSERT INTO realm_scim_groups (id, realm_id, org_id, display_name, external_id, \
             created_at, updated_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6) \
             ON CONFLICT (id) DO UPDATE SET display_name = excluded.display_name, \
             external_id = excluded.external_id, updated_at = excluded.updated_at \
             WHERE realm_scim_groups.org_id = excluded.org_id",
        )
        .bind(&id)
        .bind(&realm)
        .bind(&org)
        .bind(&g.attributes.display_name)
        .bind(&g.attributes.external_id)
        .bind(&now)
        .execute(&mut *tx)
        .await
        .map_err(map_conflict)?;
        sqlx::query("DELETE FROM realm_scim_group_members WHERE group_id = ?")
            .bind(&id)
            .execute(&mut *tx)
            .await?;
        for member in &g.members {
            sqlx::query(
                "INSERT INTO realm_scim_group_members (realm_id, group_id, org_id, user_id) \
                 VALUES (?, ?, ?, ?) ON CONFLICT DO NOTHING",
            )
            .bind(&realm)
            .bind(&id)
            .bind(&org)
            .bind(member.to_string())
            .execute(&mut *tx)
            .await
            .map_err(map_conflict)?;
        }
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn delete_scim_group(&self, org: Uuid, id: Uuid, audit: AuditEntry) -> StoreResult<()> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let removed = sqlx::query("DELETE FROM realm_scim_groups WHERE org_id = ? AND id = ?")
            .bind(org.to_string())
            .bind(id.to_string())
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

    async fn sso_audit(
        &self,
        tenant: Uuid,
        org: Uuid,
        before: Option<i64>,
        limit: i64,
    ) -> StoreResult<Vec<AuditRecord>> {
        let rows: Vec<AuditRow> = sqlx::query_as(
            "SELECT seq, id, at, actor_user_id, organization_id, tenant_id, action, subject, \
             before, after, prev_hash, hash FROM audit_log WHERE tenant_id = ? AND subject = ? \
             AND seq < ? ORDER BY seq DESC LIMIT ?",
        )
        .bind(tenant.to_string())
        .bind(audit_subject(org))
        .bind(before.unwrap_or(i64::MAX))
        .bind(limit)
        .fetch_all(&self.pool)
        .await?;
        let json = |t: Option<&str>| t.and_then(|t| serde_json::from_str(t).ok());
        rows.into_iter()
            .map(|r| {
                Ok(AuditRecord {
                    seq: r.seq,
                    id: uuid(&r.id)?,
                    at: ts(&r.at)?,
                    actor_user_id: opt_uuid(r.actor_user_id.as_deref())?,
                    organization_id: opt_uuid(r.organization_id.as_deref())?,
                    tenant_id: opt_uuid(r.tenant_id.as_deref())?,
                    action: r.action,
                    subject: r.subject,
                    before: json(r.before.as_deref()),
                    after: json(r.after.as_deref()),
                    prev_hash: crate::audit::hex(&r.prev_hash),
                    hash: crate::audit::hex(&r.hash),
                })
            })
            .collect()
    }
}

/// Disables an account, takes its roles in the organization and ends everything it holds.
async fn deactivate(
    tx: &mut Transaction<'_, Sqlite>,
    org: &str,
    user: &str,
    now: &str,
) -> StoreResult<()> {
    sqlx::query("UPDATE realm_users SET disabled_at = COALESCE(disabled_at, ?) WHERE id = ?")
        .bind(now)
        .bind(user)
        .execute(&mut **tx)
        .await?;
    sqlx::query("DELETE FROM realm_org_roles WHERE org_id = ? AND user_id = ?")
        .bind(org)
        .bind(user)
        .execute(&mut **tx)
        .await?;
    end_everything(tx, user).await
}
