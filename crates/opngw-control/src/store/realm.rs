//! User directories of tenants (ADR-0048).

use crate::store::db::Tx;
use async_trait::async_trait;
use sqlx::{FromRow, QueryBuilder};
use time::OffsetDateTime;
use uuid::Uuid;

use super::sqlite::{append_audit, map_conflict, opt_ts, opt_uuid, ts, uuid};
use super::{SqliteStore, StoreError, StoreResult};
use crate::audit::AuditEntry;
use crate::clock;
use crate::domains::{record_name, record_value};
use crate::realm::brand::Branding;
use crate::realm::org::OrganizationMode;
use crate::realm::token::PublicKey;
use crate::realm::{Client, ClientKind, Method, Realm, RealmUser, origin};

/// A signing key of a realm.
#[derive(Debug, Clone)]
pub struct RealmKey {
    /// Public part.
    pub public: PublicKey,
    /// Sealed PKCS#8.
    pub sealed: Vec<u8>,
    /// Creation.
    pub created_at: OffsetDateTime,
    /// When another key took over.
    pub retired_at: Option<OffsetDateTime>,
}

/// A session on the sign-in domain.
#[derive(Debug, Clone)]
pub struct RealmSession {
    /// Id (`sid`).
    pub id: Uuid,
    /// SHA-256 of the cookie.
    pub token_hash: Vec<u8>,
    /// Person.
    pub user_id: Uuid,
    /// How they signed in.
    pub method: Method,
    /// When they signed in.
    pub auth_time: OffsetDateTime,
    /// Start.
    pub created_at: OffsetDateTime,
    /// Last use.
    pub last_seen_at: OffsetDateTime,
    /// End.
    pub expires_at: OffsetDateTime,
}

/// A pending authorization request.
#[derive(Debug, Clone)]
pub struct AuthRequest {
    /// Id.
    pub id: Uuid,
    /// SHA-256 of the cookie that binds it to the browser.
    pub browser_hash: Vec<u8>,
    /// Application.
    pub client_id: Uuid,
    /// Where the code goes.
    pub redirect_uri: String,
    /// Granted scopes.
    pub scope: String,
    /// `state` of the application.
    pub state: Option<String>,
    /// `nonce` of the application.
    pub nonce: Option<String>,
    /// PKCE challenge (S256).
    pub code_challenge: String,
    /// Address to fill in.
    pub login_hint: Option<String>,
    /// Sign-ins before this are not enough.
    pub min_auth_time: Option<OffsetDateTime>,
    /// Organization the application asked for. The nil UUID represents `organization=none`.
    pub organization: Option<Uuid>,
    /// End.
    pub expires_at: OffsetDateTime,
}

/// An authorization code or refresh token.
#[derive(Debug, Clone)]
pub struct Grant {
    /// SHA-256 of the secret.
    pub token_hash: Vec<u8>,
    /// Whether it is an authorization code.
    pub code: bool,
    /// Everything from one sign-in.
    pub family: Uuid,
    /// Application.
    pub client_id: Uuid,
    /// Person.
    pub user_id: Uuid,
    /// Session it came from.
    pub session_id: Uuid,
    /// How the person signed in.
    pub method: Method,
    /// When.
    pub auth_time: OffsetDateTime,
    /// Granted scopes.
    pub scope: String,
    /// Organization the tokens are for.
    pub org_id: Option<Uuid>,
    /// Redirect URI of the request (codes).
    pub redirect_uri: Option<String>,
    /// `nonce` (codes).
    pub nonce: Option<String>,
    /// PKCE challenge (codes).
    pub code_challenge: Option<String>,
    /// End.
    pub expires_at: OffsetDateTime,
    /// End of the whole family.
    pub family_expires_at: OffsetDateTime,
}

/// Kind of a one-time link.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LinkKind {
    /// Invitation.
    Invite,
    /// Confirmation of a self-registered address.
    SignUp,
    /// Password reset.
    Reset,
    /// Confirmation of an address.
    Email,
}

/// A one-time link.
#[derive(Debug, Clone)]
pub struct RealmLink {
    /// SHA-256 of the secret.
    pub token_hash: Vec<u8>,
    /// Realm.
    pub realm_id: Uuid,
    /// Kind.
    pub kind: LinkKind,
    /// Address it was made for.
    pub email: String,
    /// Account (reset, confirmation).
    pub user_id: Option<Uuid>,
    /// Application to return to.
    pub client_id: Option<Uuid>,
    /// Browser-bound authorization request that started sign-up.
    pub request_id: Option<Uuid>,
    /// Organization the person becomes a member of.
    pub org_id: Option<Uuid>,
    /// Roles in it.
    pub roles: Vec<Uuid>,
    /// Who made it.
    pub created_by: Option<String>,
    /// Creation.
    pub created_at: OffsetDateTime,
    /// End.
    pub expires_at: OffsetDateTime,
}

/// A passkey of a person.
#[derive(Debug, Clone)]
pub struct RealmPasskey {
    /// Id.
    pub id: Uuid,
    /// Person.
    pub user_id: Uuid,
    /// Label.
    pub name: String,
    /// Credential id, base64url.
    pub credential_id: String,
    /// The credential (JSON of webauthn-rs).
    pub credential: String,
    /// Registration.
    pub created_at: OffsetDateTime,
    /// Last sign-in with it.
    pub last_used_at: Option<OffsetDateTime>,
}

/// A picture of the sign-in pages.
#[derive(Debug, Clone)]
pub struct Asset {
    /// Media type.
    pub content_type: String,
    /// SHA-256, hex (part of its address).
    pub sha256: String,
    /// Content.
    pub bytes: Vec<u8>,
}

/// The second factor of a person.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct RealmTotp {
    /// Sealed secret.
    pub secret: Vec<u8>,
    /// Whether a code was entered once.
    #[sqlx(try_from = "crate::store::db::Flag")]
    pub confirmed: bool,
    /// Last step a code was used of.
    pub last_step: i64,
}

/// Persistence of realms.
#[async_trait]
pub trait RealmStore: Send + Sync + std::fmt::Debug {
    /// Realms of a tenant by name.
    async fn realms(&self, tenant: Uuid) -> StoreResult<Vec<Realm>>;
    /// A realm.
    async fn realm(&self, id: Uuid) -> StoreResult<Option<Realm>>;
    /// User directories of every tenant whose domain is proven.
    async fn verified_realms(&self) -> StoreResult<Vec<Realm>>;
    /// The realm with this verified domain.
    async fn realm_by_domain(&self, domain: &str) -> StoreResult<Option<Realm>>;
    /// Creates a realm with its first key.
    async fn create_realm(
        &self,
        realm: &Realm,
        domain_token: &str,
        key: &RealmKey,
        audit: AuditEntry,
    ) -> StoreResult<()>;
    /// Updates the directory, retaining its MFA policy if omitted, and returns the resulting policy.
    async fn update_realm(
        &self,
        realm: &Realm,
        require_mfa: Option<bool>,
        audit: AuditEntry,
    ) -> StoreResult<bool>;
    /// Marks the domain proven; `Conflict` if another realm has it.
    async fn verify_realm_domain(&self, id: Uuid, audit: AuditEntry) -> StoreResult<()>;
    /// Deletes a realm with everything in it.
    async fn delete_realm(&self, id: Uuid, audit: AuditEntry) -> StoreResult<()>;
    /// Keys, newest first.
    async fn realm_keys(&self, realm: Uuid) -> StoreResult<Vec<RealmKey>>;
    /// Replaces the signing key; keys retired before `purge` are deleted.
    async fn rotate_realm_key(
        &self,
        realm: Uuid,
        key: &RealmKey,
        purge: OffsetDateTime,
        audit: AuditEntry,
    ) -> StoreResult<()>;

    /// Applications by name.
    async fn realm_clients(&self, realm: Uuid) -> StoreResult<Vec<Client>>;
    /// An application.
    async fn realm_client(&self, realm: Uuid, id: Uuid) -> StoreResult<Option<Client>>;
    /// Creates or changes an application (the secret is kept).
    async fn save_realm_client(&self, client: &Client, audit: AuditEntry) -> StoreResult<()>;
    /// SHA-256 of an application's secret.
    async fn realm_client_secret(&self, id: Uuid) -> StoreResult<Option<Vec<u8>>>;
    /// Replaces an application's secret.
    async fn set_realm_client_secret(
        &self,
        realm: Uuid,
        id: Uuid,
        hash: &[u8],
        audit: AuditEntry,
    ) -> StoreResult<()>;
    /// Deletes an application.
    async fn delete_realm_client(
        &self,
        realm: Uuid,
        id: Uuid,
        audit: AuditEntry,
    ) -> StoreResult<()>;

    /// People whose address or name contains `query`, by address, and how many there are.
    async fn realm_users(
        &self,
        realm: Uuid,
        query: &str,
        offset: i64,
        limit: i64,
    ) -> StoreResult<(Vec<RealmUser>, i64)>;
    /// A person.
    async fn realm_user(&self, realm: Uuid, id: Uuid) -> StoreResult<Option<RealmUser>>;
    /// The person with this address.
    async fn realm_user_by_email(&self, realm: Uuid, email: &str)
    -> StoreResult<Option<RealmUser>>;
    /// Creates a person; `audit` is `None` for what people do themselves.
    async fn create_realm_user(
        &self,
        user: &RealmUser,
        audit: Option<AuditEntry>,
    ) -> StoreResult<()>;
    /// Changes name, address and whether it is confirmed.
    async fn update_realm_user(
        &self,
        user: &RealmUser,
        audit: Option<AuditEntry>,
    ) -> StoreResult<()>;
    /// Disables (ends sessions and grants) or enables an account.
    async fn set_realm_user_disabled(
        &self,
        realm: Uuid,
        id: Uuid,
        disabled: bool,
        audit: AuditEntry,
    ) -> StoreResult<()>;
    /// Deletes an account with everything of it.
    async fn delete_realm_user(&self, realm: Uuid, id: Uuid, audit: AuditEntry) -> StoreResult<()>;

    /// Hash of the password.
    async fn realm_password(&self, user: Uuid) -> StoreResult<Option<String>>;
    /// Sets or removes the password; other sessions and all grants end.
    async fn set_realm_password(
        &self,
        user: Uuid,
        hash: Option<&str>,
        keep_session: Option<Uuid>,
    ) -> StoreResult<()>;
    /// Counts a wrong password; from `max` on password sign-in pauses until `locked_until`.
    async fn realm_password_failed(
        &self,
        user: Uuid,
        max: i64,
        locked_until: OffsetDateTime,
    ) -> StoreResult<()>;
    /// Passkeys.
    async fn realm_passkeys(&self, user: Uuid) -> StoreResult<Vec<RealmPasskey>>;
    /// Adds a passkey.
    async fn add_realm_passkey(&self, passkey: &RealmPasskey) -> StoreResult<()>;
    /// Stores the changed credential after a sign-in.
    async fn update_realm_passkey(
        &self,
        id: Uuid,
        credential: &str,
        at: OffsetDateTime,
    ) -> StoreResult<()>;
    /// Removes a passkey.
    async fn delete_realm_passkey(&self, user: Uuid, id: Uuid) -> StoreResult<()>;
    /// Replaces the recovery codes.
    async fn set_realm_recovery_codes(&self, user: Uuid, hashes: &[Vec<u8>]) -> StoreResult<()>;
    /// The second factor.
    async fn realm_totp(&self, user: Uuid) -> StoreResult<Option<RealmTotp>>;
    /// Starts setting up the second factor (replaces an unconfirmed one); `Conflict` if there is one.
    async fn set_realm_totp(&self, user: Uuid, secret: &[u8]) -> StoreResult<()>;
    /// Uses the code of a step (and confirms the second factor); `false` if it was used already.
    async fn use_realm_totp(&self, user: Uuid, step: i64) -> StoreResult<bool>;
    /// Removes the second factor.
    async fn delete_realm_totp(&self, user: Uuid, audit: Option<AuditEntry>) -> StoreResult<()>;
    /// Uses a recovery code; `false` if it is not one.
    async fn use_realm_recovery_code(&self, user: Uuid, hash: &[u8]) -> StoreResult<bool>;
    /// Recovery codes left.
    async fn realm_recovery_codes(&self, user: Uuid) -> StoreResult<i64>;

    /// Starts a session and records the sign-in. `replaces` is an earlier session of the same person
    /// in this browser: what came from it continues with the new one.
    async fn create_realm_session(
        &self,
        session: &RealmSession,
        replaces: Option<Uuid>,
        provider: Option<Uuid>,
    ) -> StoreResult<()>;
    /// The session with this token in a realm, with its person, if both are valid.
    async fn realm_session(
        &self,
        realm: Uuid,
        token_hash: &[u8],
        now: OffsetDateTime,
    ) -> StoreResult<Option<(RealmSession, RealmUser)>>;
    /// Sessions of a person.
    async fn realm_sessions(&self, user: Uuid) -> StoreResult<Vec<RealmSession>>;
    /// Records the use of a session.
    async fn touch_realm_session(&self, id: Uuid, at: OffsetDateTime) -> StoreResult<()>;
    /// Ends a session and the grants that came from it.
    async fn end_realm_session(&self, user: Uuid, id: Uuid) -> StoreResult<()>;
    /// Ends all sessions and grants of a person, and their Zero Trust sessions (ADR-0112).
    async fn end_realm_sessions(&self, user: Uuid, audit: Option<AuditEntry>) -> StoreResult<()>;
    /// Whether an access token of a person issued at `iat` (Unix seconds) for session `sid` is
    /// still good (ADR-0170 §2): the person exists and is not disabled, no revocation of the
    /// person came at or after `iat`, and the session or a refresh family that came from it
    /// lives.
    async fn realm_token_active(
        &self,
        (realm, user): (Uuid, Uuid),
        (sid, iat): (&str, i64),
        now: OffsetDateTime,
    ) -> StoreResult<bool>;

    /// Stores a pending authorization request.
    async fn create_realm_request(&self, request: &AuthRequest) -> StoreResult<()>;
    /// A pending request that has not expired.
    async fn realm_request(
        &self,
        id: Uuid,
        now: OffsetDateTime,
    ) -> StoreResult<Option<AuthRequest>>;
    /// Removes a request; `false` if it was gone.
    async fn take_realm_request(&self, id: Uuid) -> StoreResult<bool>;

    /// Stores a code or refresh token.
    async fn create_realm_grant(&self, grant: &Grant) -> StoreResult<()>;
    /// Uses a code or refresh token: the grant and whether it was used before.
    async fn use_realm_grant(
        &self,
        token_hash: &[u8],
        now: OffsetDateTime,
    ) -> StoreResult<Option<(Grant, Option<OffsetDateTime>)>>;
    /// Revokes everything of a family.
    async fn revoke_realm_family(&self, family: Uuid) -> StoreResult<()>;
    /// Deletes what has expired (requests, grants, sessions, links).
    async fn purge_realms(&self, now: OffsetDateTime) -> StoreResult<u64>;

    /// Stores a one-time link; earlier ones of the same kind, address and organization end.
    async fn create_realm_link(
        &self,
        link: &RealmLink,
        audit: Option<AuditEntry>,
    ) -> StoreResult<()>;
    /// A link that has not expired.
    async fn realm_link(
        &self,
        realm: Uuid,
        token_hash: &[u8],
        now: OffsetDateTime,
    ) -> StoreResult<Option<RealmLink>>;
    /// Stores a one-time link unless one of the kind was created for the address since then; `false`
    /// in that case.
    async fn create_realm_link_unless_since(
        &self,
        link: &RealmLink,
        since: OffsetDateTime,
    ) -> StoreResult<bool>;
    /// Uses a link; `false` if it was gone.
    async fn take_realm_link(&self, token_hash: &[u8]) -> StoreResult<bool>;
    /// Open links of a kind.
    async fn realm_links(
        &self,
        realm: Uuid,
        kind: LinkKind,
        now: OffsetDateTime,
    ) -> StoreResult<Vec<RealmLink>>;
    /// Withdraws the links of a kind for an address (into an organization, or none).
    async fn delete_realm_links(
        &self,
        realm: Uuid,
        kind: LinkKind,
        email: &str,
        org: Option<Uuid>,
        audit: Option<AuditEntry>,
    ) -> StoreResult<()>;

    /// Sets or removes a picture.
    async fn set_realm_asset(
        &self,
        realm: Uuid,
        owner: Uuid,
        kind: &str,
        asset: Option<&Asset>,
        audit: AuditEntry,
    ) -> StoreResult<()>;
    /// A picture.
    async fn realm_asset(&self, realm: Uuid, owner: Uuid, kind: &str)
    -> StoreResult<Option<Asset>>;
    /// Kinds and hashes of an owner's pictures.
    async fn realm_assets(&self, realm: Uuid, owner: Uuid) -> StoreResult<Vec<(String, String)>>;
}

// ----------------------------------------------------------------------------- rows

fn json<T: serde::de::DeserializeOwned>(text: &str) -> StoreResult<T> {
    serde_json::from_str(text).map_err(|e| StoreError::Corrupt(format!("realm: {e}")))
}

fn to_json<T: serde::Serialize>(value: &T) -> StoreResult<String> {
    serde_json::to_string(value).map_err(|e| StoreError::Corrupt(format!("realm: {e}")))
}

#[derive(FromRow)]
struct RealmRow {
    id: String,
    tenant_id: String,
    name: String,
    domain: String,
    domain_token: String,
    domain_verified_at: Option<String>,
    audience: String,
    #[sqlx(try_from = "crate::store::db::Flag")]
    sign_up: bool,
    #[sqlx(try_from = "crate::store::db::Flag")]
    passwords: bool,
    #[sqlx(try_from = "crate::store::db::Flag")]
    require_mfa: bool,
    branding: String,
    created_at: String,
    updated_at: String,
}

impl RealmRow {
    fn into_realm(self) -> StoreResult<Realm> {
        Ok(Realm {
            id: uuid(&self.id)?,
            tenant_id: uuid(&self.tenant_id)?,
            name: self.name,
            issuer: origin(&self.domain),
            record_name: record_name(&self.domain),
            record_value: record_value(&self.domain_token),
            domain: self.domain,
            domain_verified_at: opt_ts(self.domain_verified_at.as_deref())?,
            audience: self.audience,
            sign_up: self.sign_up,
            passwords: self.passwords,
            require_mfa: self.require_mfa,
            branding: json(&self.branding)?,
            created_at: ts(&self.created_at)?,
            updated_at: ts(&self.updated_at)?,
        })
    }
}

macro_rules! realm_select {
    ($where:literal) => {
        concat!(
            "SELECT id, tenant_id, name, domain, domain_token, domain_verified_at, audience, ",
            "sign_up, passwords, require_mfa, branding, created_at, updated_at FROM realms ",
            $where
        )
    };
}

#[derive(FromRow)]
struct ClientRow {
    id: String,
    realm_id: String,
    name: String,
    kind: ClientKind,
    #[sqlx(try_from = "crate::store::db::Flag")]
    has_secret: bool,
    redirect_uris: String,
    logout_uris: String,
    scopes: String,
    home_url: Option<String>,
    organizations: OrganizationMode,
    branding: String,
    created_at: String,
    updated_at: String,
}

impl ClientRow {
    fn into_client(self) -> StoreResult<Client> {
        Ok(Client {
            id: uuid(&self.id)?,
            realm_id: uuid(&self.realm_id)?,
            name: self.name,
            kind: self.kind,
            has_secret: self.has_secret,
            redirect_uris: json(&self.redirect_uris)?,
            logout_uris: json(&self.logout_uris)?,
            scopes: json(&self.scopes)?,
            home_url: self.home_url,
            organizations: self.organizations,
            branding: json::<Branding>(&self.branding)?,
            created_at: ts(&self.created_at)?,
            updated_at: ts(&self.updated_at)?,
        })
    }
}

macro_rules! client_select {
    ($where:literal) => {
        concat!(
            "SELECT id, realm_id, name, kind, secret_hash IS NOT NULL AS has_secret, ",
            "redirect_uris, logout_uris, scopes, home_url, organizations, branding, created_at, updated_at ",
            "FROM realm_clients ",
            $where
        )
    };
}

#[derive(FromRow)]
struct UserRow {
    id: String,
    realm_id: String,
    email: String,
    #[sqlx(try_from = "crate::store::db::Flag")]
    email_verified: bool,
    display_name: String,
    #[sqlx(try_from = "crate::store::db::Flag")]
    has_password: bool,
    passkeys: i64,
    #[sqlx(try_from = "crate::store::db::Flag")]
    totp: bool,
    locked_until: Option<String>,
    disabled_at: Option<String>,
    last_sign_in_at: Option<String>,
    created_at: String,
}

impl UserRow {
    fn into_user(self) -> StoreResult<RealmUser> {
        Ok(RealmUser {
            id: uuid(&self.id)?,
            realm_id: uuid(&self.realm_id)?,
            email: self.email,
            email_verified: self.email_verified,
            display_name: self.display_name,
            has_password: self.has_password,
            passkeys: self.passkeys,
            totp: self.totp,
            locked_until: opt_ts(self.locked_until.as_deref())?,
            disabled_at: opt_ts(self.disabled_at.as_deref())?,
            last_sign_in_at: opt_ts(self.last_sign_in_at.as_deref())?,
            created_at: ts(&self.created_at)?,
        })
    }
}

const USER_COLUMNS: &str = "SELECT u.id, u.realm_id, u.email, u.email_verified, u.display_name, \
     u.password_hash IS NOT NULL AS has_password, \
     (SELECT COUNT(*) FROM realm_passkeys p WHERE p.user_id = u.id) AS passkeys, \
     EXISTS (SELECT 1 FROM realm_totp t WHERE t.user_id = u.id AND t.confirmed_at IS NOT NULL) AS totp, \
     u.locked_until, \
     u.disabled_at, u.last_sign_in_at, u.created_at FROM realm_users u WHERE u.realm_id = ";

#[derive(FromRow)]
struct SessionRow {
    id: String,
    token_hash: Vec<u8>,
    user_id: String,
    method: Method,
    auth_time: String,
    created_at: String,
    last_seen_at: String,
    expires_at: String,
}

impl SessionRow {
    fn into_session(self) -> StoreResult<RealmSession> {
        Ok(RealmSession {
            id: uuid(&self.id)?,
            token_hash: self.token_hash,
            user_id: uuid(&self.user_id)?,
            method: self.method,
            auth_time: ts(&self.auth_time)?,
            created_at: ts(&self.created_at)?,
            last_seen_at: ts(&self.last_seen_at)?,
            expires_at: ts(&self.expires_at)?,
        })
    }
}

#[derive(FromRow)]
struct RequestRow {
    id: String,
    browser_hash: Vec<u8>,
    client_id: String,
    redirect_uri: String,
    scope: String,
    state: Option<String>,
    nonce: Option<String>,
    code_challenge: String,
    login_hint: Option<String>,
    min_auth_time: Option<String>,
    organization: Option<String>,
    expires_at: String,
}

#[derive(FromRow)]
struct GrantRow {
    token_hash: Vec<u8>,
    kind: String,
    family: String,
    client_id: String,
    user_id: String,
    session_id: String,
    method: Method,
    auth_time: String,
    scope: String,
    org_id: Option<String>,
    redirect_uri: Option<String>,
    nonce: Option<String>,
    code_challenge: Option<String>,
    expires_at: String,
    family_expires_at: String,
    used_at: Option<String>,
}

impl GrantRow {
    fn into_grant(self) -> StoreResult<(Grant, Option<OffsetDateTime>)> {
        Ok((
            Grant {
                token_hash: self.token_hash,
                code: self.kind == "code",
                family: uuid(&self.family)?,
                client_id: uuid(&self.client_id)?,
                user_id: uuid(&self.user_id)?,
                session_id: uuid(&self.session_id)?,
                method: self.method,
                auth_time: ts(&self.auth_time)?,
                scope: self.scope,
                org_id: opt_uuid(self.org_id.as_deref())?,
                redirect_uri: self.redirect_uri,
                nonce: self.nonce,
                code_challenge: self.code_challenge,
                expires_at: ts(&self.expires_at)?,
                family_expires_at: ts(&self.family_expires_at)?,
            },
            opt_ts(self.used_at.as_deref())?,
        ))
    }
}

#[derive(FromRow)]
struct LinkRow {
    token_hash: Vec<u8>,
    realm_id: String,
    kind: LinkKind,
    email: String,
    user_id: Option<String>,
    client_id: Option<String>,
    request_id: Option<String>,
    org_id: Option<String>,
    roles: String,
    created_by: Option<String>,
    created_at: String,
    expires_at: String,
}

impl LinkRow {
    fn into_link(self) -> StoreResult<RealmLink> {
        Ok(RealmLink {
            token_hash: self.token_hash,
            realm_id: uuid(&self.realm_id)?,
            kind: self.kind,
            email: self.email,
            user_id: opt_uuid(self.user_id.as_deref())?,
            client_id: opt_uuid(self.client_id.as_deref())?,
            request_id: opt_uuid(self.request_id.as_deref())?,
            org_id: opt_uuid(self.org_id.as_deref())?,
            roles: json(&self.roles)?,
            created_by: self.created_by,
            created_at: ts(&self.created_at)?,
            expires_at: ts(&self.expires_at)?,
        })
    }
}

#[derive(FromRow)]
struct PasskeyRow {
    id: String,
    user_id: String,
    name: String,
    credential_id: String,
    credential: String,
    created_at: String,
    last_used_at: Option<String>,
}

// ----------------------------------------------------------------------------- helpers

async fn insert_key(tx: &mut Tx, realm: Uuid, key: &RealmKey) -> StoreResult<()> {
    sqlx::query(
        "INSERT INTO realm_keys (kid, realm_id, x, y, sealed_private, created_at) VALUES (?, ?, ?, ?, ?, ?)",
    )
    .bind(&key.public.kid)
    .bind(realm.to_string())
    .bind(&key.public.x)
    .bind(&key.public.y)
    .bind(&key.sealed)
    .bind(clock::format(key.created_at))
    .execute(&mut **tx)
    .await
    .map_err(map_conflict)?;
    Ok(())
}

/// Ends a person's Zero Trust sessions at the gateways with the next published version
/// (ADR-0112); callers republish.
pub(super) async fn revoke_zero_trust(tx: &mut Tx, user: &str) -> StoreResult<()> {
    sqlx::query(
        "INSERT INTO realm_revocations (realm_id, user_id, revoked_at) \
         SELECT realm_id, id, ? FROM realm_users WHERE id = ? \
         ON CONFLICT (realm_id, user_id) DO UPDATE SET revoked_at = excluded.revoked_at",
    )
    .bind(clock::now().unix_timestamp())
    .bind(user)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// Ends sessions and grants of a person, except one session and what came from it.
async fn end_sessions(tx: &mut Tx, user: Uuid, keep: Option<Uuid>) -> StoreResult<()> {
    let keep = keep.map_or_else(String::new, |k| k.to_string());
    for sql in [
        "DELETE FROM realm_sessions WHERE user_id = ? AND id <> ?",
        "DELETE FROM realm_grants WHERE user_id = ? AND session_id <> ?",
    ] {
        sqlx::query(sql)
            .bind(user.to_string())
            .bind(&keep)
            .execute(&mut **tx)
            .await?;
    }
    Ok(())
}

async fn insert_link(tx: &mut Tx, link: &RealmLink) -> StoreResult<()> {
    sqlx::query(
        "INSERT INTO realm_links (token_hash, realm_id, kind, email, user_id, client_id, request_id, org_id, roles, created_by, \
         created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, (SELECT id FROM realm_requests WHERE id = ?), ?, ?, ?, ?, ?)",
    )
    .bind(&link.token_hash)
    .bind(link.realm_id.to_string())
    .bind(link.kind)
    .bind(&link.email)
    .bind(link.user_id.map(|u| u.to_string()))
    .bind(link.client_id.map(|c| c.to_string()))
    .bind(link.request_id.map(|r| r.to_string()))
    .bind(link.org_id.map(|o| o.to_string()))
    .bind(to_json(&link.roles)?)
    .bind(&link.created_by)
    .bind(clock::format(link.created_at))
    .bind(clock::format(link.expires_at))
    .execute(&mut **tx)
    .await
    .map_err(map_conflict)?;
    Ok(())
}

async fn audit_opt(tx: &mut Tx, audit: Option<AuditEntry>) -> StoreResult<()> {
    match audit {
        Some(entry) => append_audit(tx, entry).await,
        None => Ok(()),
    }
}

/// `NotFound` if nothing was changed.
fn found(rows: u64) -> StoreResult<()> {
    if rows == 0 {
        Err(StoreError::NotFound)
    } else {
        Ok(())
    }
}

#[async_trait]
impl RealmStore for SqliteStore {
    async fn realms(&self, tenant: Uuid) -> StoreResult<Vec<Realm>> {
        let rows: Vec<RealmRow> =
            sqlx::query_as(realm_select!("WHERE tenant_id = ? ORDER BY name"))
                .bind(tenant.to_string())
                .fetch_all(&self.pool)
                .await?;
        rows.into_iter().map(RealmRow::into_realm).collect()
    }

    async fn verified_realms(&self) -> StoreResult<Vec<Realm>> {
        let rows: Vec<RealmRow> = sqlx::query_as(realm_select!(
            "WHERE domain_verified_at IS NOT NULL ORDER BY id"
        ))
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter().map(RealmRow::into_realm).collect()
    }

    async fn realm(&self, id: Uuid) -> StoreResult<Option<Realm>> {
        let row: Option<RealmRow> = sqlx::query_as(realm_select!("WHERE id = ?"))
            .bind(id.to_string())
            .fetch_optional(&self.pool)
            .await?;
        row.map(RealmRow::into_realm).transpose()
    }

    async fn realm_by_domain(&self, domain: &str) -> StoreResult<Option<Realm>> {
        let row: Option<RealmRow> = sqlx::query_as(realm_select!(
            "WHERE domain = ? AND domain_verified_at IS NOT NULL"
        ))
        .bind(domain)
        .fetch_optional(&self.pool)
        .await?;
        row.map(RealmRow::into_realm).transpose()
    }

    async fn create_realm(
        &self,
        realm: &Realm,
        domain_token: &str,
        key: &RealmKey,
        audit: AuditEntry,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        sqlx::query(
            "INSERT INTO realms (id, tenant_id, name, domain, domain_token, domain_verified_at, audience, \
             sign_up, passwords, require_mfa, branding, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(realm.id.to_string())
        .bind(realm.tenant_id.to_string())
        .bind(&realm.name)
        .bind(&realm.domain)
        .bind(domain_token)
        .bind(realm.domain_verified_at.map(clock::format))
        .bind(&realm.audience)
        .bind(realm.sign_up)
        .bind(realm.passwords)
        .bind(realm.require_mfa)
        .bind(to_json(&realm.branding)?)
        .bind(clock::format(realm.created_at))
        .bind(clock::format(realm.updated_at))
        .execute(&mut *tx)
        .await
        .map_err(map_conflict)?;
        insert_key(&mut tx, realm.id, key).await?;
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn update_realm(
        &self,
        realm: &Realm,
        require_mfa: Option<bool>,
        audit: AuditEntry,
    ) -> StoreResult<bool> {
        let mut tx = self.pool.begin_write().await?;
        let current: bool = sqlx::query_scalar::<_, crate::store::db::Flag>(
            "UPDATE realms SET name = ?, audience = ?, sign_up = ?, passwords = ?, \
             require_mfa = COALESCE(?, require_mfa), branding = ?, updated_at = ? WHERE id = ? \
             RETURNING require_mfa",
        )
        .bind(&realm.name)
        .bind(&realm.audience)
        .bind(realm.sign_up)
        .bind(realm.passwords)
        .bind(require_mfa)
        .bind(to_json(&realm.branding)?)
        .bind(clock::format(clock::now()))
        .bind(realm.id.to_string())
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_conflict)?
        .ok_or(StoreError::NotFound)?
        .0;
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(current)
    }

    async fn verify_realm_domain(&self, id: Uuid, audit: AuditEntry) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        let n = sqlx::query(
            "UPDATE realms SET domain_verified_at = ? WHERE id = ? AND domain_verified_at IS NULL",
        )
        .bind(clock::format(clock::now()))
        .bind(id.to_string())
        .execute(&mut *tx)
        .await
        .map_err(map_conflict)?
        .rows_affected();
        found(n)?;
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn delete_realm(&self, id: Uuid, audit: AuditEntry) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        let n = sqlx::query("DELETE FROM realms WHERE id = ?")
            .bind(id.to_string())
            .execute(&mut *tx)
            .await?
            .rows_affected();
        found(n)?;
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn realm_keys(&self, realm: Uuid) -> StoreResult<Vec<RealmKey>> {
        let rows: Vec<(String, String, String, Vec<u8>, String, Option<String>)> = sqlx::query_as(
            "SELECT kid, x, y, sealed_private, created_at, retired_at FROM realm_keys \
             WHERE realm_id = ? ORDER BY retired_at IS NOT NULL, created_at DESC",
        )
        .bind(realm.to_string())
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter()
            .map(|(kid, x, y, sealed, created, retired)| {
                Ok(RealmKey {
                    public: PublicKey { kid, x, y },
                    sealed,
                    created_at: ts(&created)?,
                    retired_at: opt_ts(retired.as_deref())?,
                })
            })
            .collect()
    }

    async fn rotate_realm_key(
        &self,
        realm: Uuid,
        key: &RealmKey,
        purge: OffsetDateTime,
        audit: AuditEntry,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        sqlx::query("DELETE FROM realm_keys WHERE realm_id = ? AND retired_at < ?")
            .bind(realm.to_string())
            .bind(clock::format(purge))
            .execute(&mut *tx)
            .await?;
        sqlx::query(
            "UPDATE realm_keys SET retired_at = ? WHERE realm_id = ? AND retired_at IS NULL",
        )
        .bind(clock::format(clock::now()))
        .bind(realm.to_string())
        .execute(&mut *tx)
        .await?;
        insert_key(&mut tx, realm, key).await?;
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn realm_clients(&self, realm: Uuid) -> StoreResult<Vec<Client>> {
        let rows: Vec<ClientRow> =
            sqlx::query_as(client_select!("WHERE realm_id = ? ORDER BY name"))
                .bind(realm.to_string())
                .fetch_all(&self.pool)
                .await?;
        rows.into_iter().map(ClientRow::into_client).collect()
    }

    async fn realm_client(&self, realm: Uuid, id: Uuid) -> StoreResult<Option<Client>> {
        let row: Option<ClientRow> =
            sqlx::query_as(client_select!("WHERE realm_id = ? AND id = ?"))
                .bind(realm.to_string())
                .bind(id.to_string())
                .fetch_optional(&self.pool)
                .await?;
        row.map(ClientRow::into_client).transpose()
    }

    async fn save_realm_client(&self, client: &Client, audit: AuditEntry) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        sqlx::query(
            "INSERT INTO realm_clients (id, realm_id, name, kind, redirect_uris, logout_uris, scopes, home_url, \
             organizations, branding, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) \
             ON CONFLICT (id) DO UPDATE SET name = excluded.name, redirect_uris = excluded.redirect_uris, \
             logout_uris = excluded.logout_uris, scopes = excluded.scopes, home_url = excluded.home_url, \
             organizations = excluded.organizations, \
             branding = excluded.branding, updated_at = excluded.updated_at",
        )
        .bind(client.id.to_string())
        .bind(client.realm_id.to_string())
        .bind(&client.name)
        .bind(client.kind)
        .bind(to_json(&client.redirect_uris)?)
        .bind(to_json(&client.logout_uris)?)
        .bind(to_json(&client.scopes)?)
        .bind(&client.home_url)
        .bind(client.organizations)
        .bind(to_json(&client.branding)?)
        .bind(clock::format(client.created_at))
        .bind(clock::format(clock::now()))
        .execute(&mut *tx)
        .await
        .map_err(map_conflict)?;
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn realm_client_secret(&self, id: Uuid) -> StoreResult<Option<Vec<u8>>> {
        let hash: Option<Option<Vec<u8>>> =
            sqlx::query_scalar("SELECT secret_hash FROM realm_clients WHERE id = ?")
                .bind(id.to_string())
                .fetch_optional(&self.pool)
                .await?;
        Ok(hash.flatten())
    }

    async fn set_realm_client_secret(
        &self,
        realm: Uuid,
        id: Uuid,
        hash: &[u8],
        audit: AuditEntry,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        let n =
            sqlx::query("UPDATE realm_clients SET secret_hash = ? WHERE id = ? AND realm_id = ?")
                .bind(hash)
                .bind(id.to_string())
                .bind(realm.to_string())
                .execute(&mut *tx)
                .await?
                .rows_affected();
        found(n)?;
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn delete_realm_client(
        &self,
        realm: Uuid,
        id: Uuid,
        audit: AuditEntry,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        let n = sqlx::query("DELETE FROM realm_clients WHERE id = ? AND realm_id = ?")
            .bind(id.to_string())
            .bind(realm.to_string())
            .execute(&mut *tx)
            .await?
            .rows_affected();
        found(n)?;
        sqlx::query("DELETE FROM realm_assets WHERE realm_id = ? AND owner = ?")
            .bind(realm.to_string())
            .bind(id.to_string())
            .execute(&mut *tx)
            .await?;
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn realm_users(
        &self,
        realm: Uuid,
        query: &str,
        offset: i64,
        limit: i64,
    ) -> StoreResult<(Vec<RealmUser>, i64)> {
        let mut pattern = String::from("%");
        for c in query.trim().chars() {
            if matches!(c, '%' | '_' | '\\') {
                pattern.push('\\');
            }
            pattern.push(c);
        }
        pattern.push('%');
        let total: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM realm_users WHERE realm_id = ? AND (email LIKE ? ESCAPE '\\' \
             OR display_name LIKE ? ESCAPE '\\')",
        )
        .bind(realm.to_string())
        .bind(&pattern)
        .bind(&pattern)
        .fetch_one(&self.pool)
        .await?;
        let mut select = QueryBuilder::new(USER_COLUMNS);
        select
            .push_bind(realm.to_string())
            .push(" AND (u.email LIKE ")
            .push_bind(&pattern)
            .push(" ESCAPE '\\' OR u.display_name LIKE ")
            .push_bind(&pattern)
            .push(" ESCAPE '\\') ORDER BY u.email LIMIT ")
            .push_bind(limit)
            .push(" OFFSET ")
            .push_bind(offset);
        let rows: Vec<UserRow> = select.build_query_as().fetch_all(&self.pool).await?;
        let users = rows
            .into_iter()
            .map(UserRow::into_user)
            .collect::<StoreResult<_>>()?;
        Ok((users, total))
    }

    async fn realm_user(&self, realm: Uuid, id: Uuid) -> StoreResult<Option<RealmUser>> {
        let mut select = QueryBuilder::new(USER_COLUMNS);
        select
            .push_bind(realm.to_string())
            .push(" AND u.id = ")
            .push_bind(id.to_string());
        let row: Option<UserRow> = select.build_query_as().fetch_optional(&self.pool).await?;
        row.map(UserRow::into_user).transpose()
    }

    async fn realm_user_by_email(
        &self,
        realm: Uuid,
        email: &str,
    ) -> StoreResult<Option<RealmUser>> {
        let mut select = QueryBuilder::new(USER_COLUMNS);
        select
            .push_bind(realm.to_string())
            .push(" AND u.email = ")
            .push_bind(email);
        let row: Option<UserRow> = select.build_query_as().fetch_optional(&self.pool).await?;
        row.map(UserRow::into_user).transpose()
    }

    async fn create_realm_user(
        &self,
        user: &RealmUser,
        audit: Option<AuditEntry>,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        sqlx::query(
            "INSERT INTO realm_users (id, realm_id, email, email_verified, display_name, created_at, updated_at) \
             VALUES (?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(user.id.to_string())
        .bind(user.realm_id.to_string())
        .bind(&user.email)
        .bind(user.email_verified)
        .bind(&user.display_name)
        .bind(clock::format(user.created_at))
        .bind(clock::format(user.created_at))
        .execute(&mut *tx)
        .await
        .map_err(map_conflict)?;
        audit_opt(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn update_realm_user(
        &self,
        user: &RealmUser,
        audit: Option<AuditEntry>,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        let n = sqlx::query(
            "UPDATE realm_users SET email = ?, email_verified = ?, display_name = ?, updated_at = ? \
             WHERE id = ? AND realm_id = ?",
        )
        .bind(&user.email)
        .bind(user.email_verified)
        .bind(&user.display_name)
        .bind(clock::format(clock::now()))
        .bind(user.id.to_string())
        .bind(user.realm_id.to_string())
        .execute(&mut *tx)
        .await
        .map_err(map_conflict)?
        .rows_affected();
        found(n)?;
        audit_opt(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn set_realm_user_disabled(
        &self,
        realm: Uuid,
        id: Uuid,
        disabled: bool,
        audit: AuditEntry,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        let n = sqlx::query(
            "UPDATE realm_users SET disabled_at = ?, failed_attempts = 0, locked_until = NULL, \
             updated_at = ? WHERE id = ? AND realm_id = ?",
        )
        .bind(disabled.then(|| clock::format(clock::now())))
        .bind(clock::format(clock::now()))
        .bind(id.to_string())
        .bind(realm.to_string())
        .execute(&mut *tx)
        .await?
        .rows_affected();
        found(n)?;
        if disabled {
            end_sessions(&mut tx, id, None).await?;
            revoke_zero_trust(&mut tx, &id.to_string()).await?;
        }
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn delete_realm_user(&self, realm: Uuid, id: Uuid, audit: AuditEntry) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        revoke_zero_trust(&mut tx, &id.to_string()).await?;
        let n = sqlx::query("DELETE FROM realm_users WHERE id = ? AND realm_id = ?")
            .bind(id.to_string())
            .bind(realm.to_string())
            .execute(&mut *tx)
            .await?
            .rows_affected();
        found(n)?;
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn realm_password(&self, user: Uuid) -> StoreResult<Option<String>> {
        let hash: Option<Option<String>> =
            sqlx::query_scalar("SELECT password_hash FROM realm_users WHERE id = ?")
                .bind(user.to_string())
                .fetch_optional(&self.pool)
                .await?;
        Ok(hash.flatten())
    }

    async fn set_realm_password(
        &self,
        user: Uuid,
        hash: Option<&str>,
        keep_session: Option<Uuid>,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        let n = sqlx::query(
            "UPDATE realm_users SET password_hash = ?, failed_attempts = 0, locked_until = NULL, \
             updated_at = ? WHERE id = ?",
        )
        .bind(hash)
        .bind(clock::format(clock::now()))
        .bind(user.to_string())
        .execute(&mut *tx)
        .await?
        .rows_affected();
        found(n)?;
        end_sessions(&mut tx, user, keep_session).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn realm_password_failed(
        &self,
        user: Uuid,
        max: i64,
        locked_until: OffsetDateTime,
    ) -> StoreResult<()> {
        sqlx::query(
            "UPDATE realm_users SET failed_attempts = failed_attempts + 1, \
             locked_until = CASE WHEN failed_attempts + 1 >= ? THEN ? ELSE locked_until END WHERE id = ?",
        )
        .bind(max)
        .bind(clock::format(locked_until))
        .bind(user.to_string())
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn realm_passkeys(&self, user: Uuid) -> StoreResult<Vec<RealmPasskey>> {
        let rows: Vec<PasskeyRow> = sqlx::query_as(
            "SELECT id, user_id, name, credential_id, credential, created_at, last_used_at \
             FROM realm_passkeys WHERE user_id = ? ORDER BY created_at, id",
        )
        .bind(user.to_string())
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter()
            .map(|r| {
                Ok(RealmPasskey {
                    id: uuid(&r.id)?,
                    user_id: uuid(&r.user_id)?,
                    name: r.name,
                    credential_id: r.credential_id,
                    credential: r.credential,
                    created_at: ts(&r.created_at)?,
                    last_used_at: opt_ts(r.last_used_at.as_deref())?,
                })
            })
            .collect()
    }

    async fn add_realm_passkey(&self, p: &RealmPasskey) -> StoreResult<()> {
        sqlx::query(
            "INSERT INTO realm_passkeys (id, user_id, name, credential_id, credential, created_at) \
             VALUES (?, ?, ?, ?, ?, ?)",
        )
        .bind(p.id.to_string())
        .bind(p.user_id.to_string())
        .bind(&p.name)
        .bind(&p.credential_id)
        .bind(&p.credential)
        .bind(clock::format(p.created_at))
        .execute(&self.pool)
        .await
        .map_err(map_conflict)?;
        Ok(())
    }

    async fn update_realm_passkey(
        &self,
        id: Uuid,
        credential: &str,
        at: OffsetDateTime,
    ) -> StoreResult<()> {
        sqlx::query("UPDATE realm_passkeys SET credential = ?, last_used_at = ? WHERE id = ?")
            .bind(credential)
            .bind(clock::format(at))
            .bind(id.to_string())
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    async fn delete_realm_passkey(&self, user: Uuid, id: Uuid) -> StoreResult<()> {
        let n = sqlx::query("DELETE FROM realm_passkeys WHERE id = ? AND user_id = ?")
            .bind(id.to_string())
            .bind(user.to_string())
            .execute(&self.pool)
            .await?
            .rows_affected();
        found(n)
    }

    async fn realm_totp(&self, user: Uuid) -> StoreResult<Option<RealmTotp>> {
        Ok(sqlx::query_as(
            "SELECT secret, confirmed_at IS NOT NULL AS confirmed, last_step FROM realm_totp \
             WHERE user_id = ?",
        )
        .bind(user.to_string())
        .fetch_optional(&self.pool)
        .await?)
    }

    async fn set_realm_totp(&self, user: Uuid, secret: &[u8]) -> StoreResult<()> {
        let n = sqlx::query(
            "INSERT INTO realm_totp (user_id, secret, created_at) VALUES (?, ?, ?) \
             ON CONFLICT (user_id) DO UPDATE SET secret = excluded.secret, last_step = 0, \
             created_at = excluded.created_at WHERE realm_totp.confirmed_at IS NULL",
        )
        .bind(user.to_string())
        .bind(secret)
        .bind(clock::format(clock::now()))
        .execute(&self.pool)
        .await?
        .rows_affected();
        if n == 0 {
            return Err(StoreError::Conflict);
        }
        Ok(())
    }

    async fn use_realm_totp(&self, user: Uuid, step: i64) -> StoreResult<bool> {
        let n = sqlx::query(
            "UPDATE realm_totp SET last_step = ?, confirmed_at = COALESCE(confirmed_at, ?) \
             WHERE user_id = ? AND last_step < ?",
        )
        .bind(step)
        .bind(clock::format(clock::now()))
        .bind(user.to_string())
        .bind(step)
        .execute(&self.pool)
        .await?
        .rows_affected();
        Ok(n > 0)
    }

    async fn delete_realm_totp(&self, user: Uuid, audit: Option<AuditEntry>) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        sqlx::query("DELETE FROM realm_totp WHERE user_id = ?")
            .bind(user.to_string())
            .execute(&mut *tx)
            .await?;
        audit_opt(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn set_realm_recovery_codes(&self, user: Uuid, hashes: &[Vec<u8>]) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        sqlx::query("DELETE FROM realm_recovery_codes WHERE user_id = ?")
            .bind(user.to_string())
            .execute(&mut *tx)
            .await?;
        for hash in hashes {
            sqlx::query("INSERT INTO realm_recovery_codes (user_id, code_hash) VALUES (?, ?)")
                .bind(user.to_string())
                .bind(hash)
                .execute(&mut *tx)
                .await
                .map_err(map_conflict)?;
        }
        tx.commit().await?;
        Ok(())
    }

    async fn use_realm_recovery_code(&self, user: Uuid, hash: &[u8]) -> StoreResult<bool> {
        let n = sqlx::query("DELETE FROM realm_recovery_codes WHERE user_id = ? AND code_hash = ?")
            .bind(user.to_string())
            .bind(hash)
            .execute(&self.pool)
            .await?
            .rows_affected();
        Ok(n > 0)
    }

    async fn realm_recovery_codes(&self, user: Uuid) -> StoreResult<i64> {
        Ok(
            sqlx::query_scalar("SELECT COUNT(*) FROM realm_recovery_codes WHERE user_id = ?")
                .bind(user.to_string())
                .fetch_one(&self.pool)
                .await?,
        )
    }

    async fn create_realm_session(
        &self,
        s: &RealmSession,
        replaces: Option<Uuid>,
        provider: Option<Uuid>,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        let saved = sqlx::query(
            "INSERT INTO realm_sessions (id, token_hash, user_id, method, auth_time, created_at, last_seen_at, \
             expires_at) SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8 \
             WHERE ?9 IS NULL OR EXISTS (SELECT 1 FROM realm_federated_identities WHERE user_id = ?3 AND provider_id = ?9)",
        )
        .bind(s.id.to_string())
        .bind(&s.token_hash)
        .bind(s.user_id.to_string())
        .bind(s.method)
        .bind(clock::format(s.auth_time))
        .bind(clock::format(s.created_at))
        .bind(clock::format(s.last_seen_at))
        .bind(clock::format(s.expires_at))
        .bind(provider.map(|id| id.to_string()))
        .execute(&mut *tx)
        .await
        .map_err(map_conflict)?;
        if saved.rows_affected() == 0 {
            return Err(StoreError::NotFound);
        }
        sqlx::query(
            "UPDATE realm_users SET last_sign_in_at = ?, failed_attempts = 0, locked_until = NULL WHERE id = ?",
        )
        .bind(clock::format(s.auth_time))
        .bind(s.user_id.to_string())
        .execute(&mut *tx)
        .await?;
        if let Some(old) = replaces {
            sqlx::query(
                "UPDATE realm_grants SET session_id = ? WHERE session_id = ? AND user_id = ?",
            )
            .bind(s.id.to_string())
            .bind(old.to_string())
            .bind(s.user_id.to_string())
            .execute(&mut *tx)
            .await?;
            sqlx::query("DELETE FROM realm_sessions WHERE id = ? AND user_id = ?")
                .bind(old.to_string())
                .bind(s.user_id.to_string())
                .execute(&mut *tx)
                .await?;
        }
        tx.commit().await?;
        Ok(())
    }

    async fn realm_token_active(
        &self,
        (realm, user): (Uuid, Uuid),
        (sid, iat): (&str, i64),
        now: OffsetDateTime,
    ) -> StoreResult<bool> {
        let (realm, user, now) = (realm.to_string(), user.to_string(), clock::format(now));
        let active: i64 = sqlx::query_scalar(
            "SELECT CASE WHEN EXISTS (SELECT 1 FROM realm_users u WHERE u.id = ? \
               AND u.realm_id = ? AND u.disabled_at IS NULL) \
             AND NOT EXISTS (SELECT 1 FROM realm_revocations r WHERE r.realm_id = ? \
               AND r.user_id = ? AND r.revoked_at >= ?) \
             AND (EXISTS (SELECT 1 FROM realm_sessions s WHERE s.id = ? AND s.user_id = ? \
               AND s.expires_at > ?) \
             OR EXISTS (SELECT 1 FROM realm_grants g WHERE g.session_id = ? AND g.user_id = ? \
               AND g.kind = 'refresh' AND g.family_expires_at > ?)) THEN 1 ELSE 0 END",
        )
        .bind(&user)
        .bind(&realm)
        .bind(&realm)
        .bind(&user)
        .bind(iat)
        .bind(sid)
        .bind(&user)
        .bind(&now)
        .bind(sid)
        .bind(&user)
        .bind(&now)
        .fetch_one(&self.pool)
        .await?;
        Ok(active == 1)
    }

    async fn realm_session(
        &self,
        realm: Uuid,
        token_hash: &[u8],
        now: OffsetDateTime,
    ) -> StoreResult<Option<(RealmSession, RealmUser)>> {
        let row: Option<SessionRow> = sqlx::query_as(
            "SELECT id, token_hash, user_id, method, auth_time, created_at, last_seen_at, expires_at \
             FROM realm_sessions WHERE token_hash = ? AND expires_at > ?",
        )
        .bind(token_hash)
        .bind(clock::format(now))
        .fetch_optional(&self.pool)
        .await?;
        let Some(session) = row.map(SessionRow::into_session).transpose()? else {
            return Ok(None);
        };
        let user = self.realm_user(realm, session.user_id).await?;
        Ok(user
            .filter(|u| u.disabled_at.is_none())
            .map(|u| (session, u)))
    }

    async fn realm_sessions(&self, user: Uuid) -> StoreResult<Vec<RealmSession>> {
        let rows: Vec<SessionRow> = sqlx::query_as(
            "SELECT id, token_hash, user_id, method, auth_time, created_at, last_seen_at, expires_at \
             FROM realm_sessions WHERE user_id = ? ORDER BY last_seen_at DESC",
        )
        .bind(user.to_string())
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter().map(SessionRow::into_session).collect()
    }

    async fn touch_realm_session(&self, id: Uuid, at: OffsetDateTime) -> StoreResult<()> {
        sqlx::query("UPDATE realm_sessions SET last_seen_at = ? WHERE id = ?")
            .bind(clock::format(at))
            .bind(id.to_string())
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    async fn end_realm_session(&self, user: Uuid, id: Uuid) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        for sql in [
            "DELETE FROM realm_sessions WHERE user_id = ? AND id = ?",
            "DELETE FROM realm_grants WHERE user_id = ? AND session_id = ?",
        ] {
            sqlx::query(sql)
                .bind(user.to_string())
                .bind(id.to_string())
                .execute(&mut *tx)
                .await?;
        }
        tx.commit().await?;
        Ok(())
    }

    async fn end_realm_sessions(&self, user: Uuid, audit: Option<AuditEntry>) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        end_sessions(&mut tx, user, None).await?;
        revoke_zero_trust(&mut tx, &user.to_string()).await?;
        audit_opt(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn create_realm_request(&self, r: &AuthRequest) -> StoreResult<()> {
        sqlx::query(
            "INSERT INTO realm_requests (id, browser_hash, client_id, redirect_uri, scope, state, nonce, \
             code_challenge, login_hint, min_auth_time, organization, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(r.id.to_string())
        .bind(&r.browser_hash)
        .bind(r.client_id.to_string())
        .bind(&r.redirect_uri)
        .bind(&r.scope)
        .bind(&r.state)
        .bind(&r.nonce)
        .bind(&r.code_challenge)
        .bind(&r.login_hint)
        .bind(r.min_auth_time.map(clock::format))
        .bind(r.organization.map(|o| o.to_string()))
        .bind(clock::format(r.expires_at))
        .execute(&self.pool)
        .await
        .map_err(map_conflict)?;
        Ok(())
    }

    async fn realm_request(
        &self,
        id: Uuid,
        now: OffsetDateTime,
    ) -> StoreResult<Option<AuthRequest>> {
        let row: Option<RequestRow> = sqlx::query_as(
            "SELECT id, browser_hash, client_id, redirect_uri, scope, state, nonce, code_challenge, \
             login_hint, min_auth_time, organization, expires_at FROM realm_requests WHERE id = ? AND expires_at > ?",
        )
        .bind(id.to_string())
        .bind(clock::format(now))
        .fetch_optional(&self.pool)
        .await?;
        row.map(|r| {
            Ok(AuthRequest {
                id: uuid(&r.id)?,
                browser_hash: r.browser_hash,
                client_id: uuid(&r.client_id)?,
                redirect_uri: r.redirect_uri,
                scope: r.scope,
                state: r.state,
                nonce: r.nonce,
                code_challenge: r.code_challenge,
                login_hint: r.login_hint,
                min_auth_time: opt_ts(r.min_auth_time.as_deref())?,
                organization: opt_uuid(r.organization.as_deref())?,
                expires_at: ts(&r.expires_at)?,
            })
        })
        .transpose()
    }

    async fn take_realm_request(&self, id: Uuid) -> StoreResult<bool> {
        let n = sqlx::query("DELETE FROM realm_requests WHERE id = ?")
            .bind(id.to_string())
            .execute(&self.pool)
            .await?
            .rows_affected();
        Ok(n > 0)
    }

    async fn create_realm_grant(&self, g: &Grant) -> StoreResult<()> {
        sqlx::query(
            "INSERT INTO realm_grants (token_hash, kind, family, client_id, user_id, session_id, method, \
             auth_time, scope, org_id, redirect_uri, nonce, code_challenge, created_at, expires_at, family_expires_at) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(&g.token_hash)
        .bind(if g.code { "code" } else { "refresh" })
        .bind(g.family.to_string())
        .bind(g.client_id.to_string())
        .bind(g.user_id.to_string())
        .bind(g.session_id.to_string())
        .bind(g.method)
        .bind(clock::format(g.auth_time))
        .bind(&g.scope)
        .bind(g.org_id.map(|o| o.to_string()))
        .bind(&g.redirect_uri)
        .bind(&g.nonce)
        .bind(&g.code_challenge)
        .bind(clock::format(clock::now()))
        .bind(clock::format(g.expires_at))
        .bind(clock::format(g.family_expires_at))
        .execute(&self.pool)
        .await
        .map_err(map_conflict)?;
        Ok(())
    }

    async fn use_realm_grant(
        &self,
        token_hash: &[u8],
        now: OffsetDateTime,
    ) -> StoreResult<Option<(Grant, Option<OffsetDateTime>)>> {
        let mut tx = self.pool.begin_write().await?;
        let row: Option<GrantRow> = sqlx::query_as(
            "SELECT token_hash, kind, family, client_id, user_id, session_id, method, auth_time, scope, org_id, \
             redirect_uri, nonce, code_challenge, expires_at, family_expires_at, used_at \
             FROM realm_grants WHERE token_hash = ?",
        )
        .bind(token_hash)
        .fetch_optional(&mut *tx)
        .await?;
        sqlx::query("UPDATE realm_grants SET used_at = ? WHERE token_hash = ? AND used_at IS NULL")
            .bind(clock::format(now))
            .bind(token_hash)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        row.map(GrantRow::into_grant).transpose()
    }

    async fn revoke_realm_family(&self, family: Uuid) -> StoreResult<()> {
        sqlx::query("DELETE FROM realm_grants WHERE family = ?")
            .bind(family.to_string())
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    async fn purge_realms(&self, now: OffsetDateTime) -> StoreResult<u64> {
        let unix = now.unix_timestamp();
        let now = clock::format(now);
        let mut purged = 0;
        for sql in [
            "DELETE FROM realm_requests WHERE expires_at < ?",
            "DELETE FROM realm_sessions WHERE expires_at < ?",
            "DELETE FROM realm_links WHERE expires_at < ?",
            "DELETE FROM realm_federation_requests WHERE expires_at < ?",
            // Used tokens are kept until the family ends: using one again reveals a theft.
            "DELETE FROM realm_grants WHERE family_expires_at < ?",
        ] {
            purged += sqlx::query(sql)
                .bind(&now)
                .execute(&self.pool)
                .await?
                .rows_affected();
        }
        // Revocations are distributed for a day; older sessions have expired (ADR-0112).
        purged += sqlx::query("DELETE FROM realm_revocations WHERE revoked_at < ?")
            .bind(unix - crate::realm::zero_trust::REVOCATION_SECONDS)
            .execute(&self.pool)
            .await?
            .rows_affected();
        Ok(purged)
    }

    async fn create_realm_link(
        &self,
        link: &RealmLink,
        audit: Option<AuditEntry>,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        sqlx::query(
            "DELETE FROM realm_links WHERE realm_id = ? AND kind = ? AND email = ? AND org_id IS NOT DISTINCT FROM ?",
        )
        .bind(link.realm_id.to_string())
        .bind(link.kind)
        .bind(&link.email)
        .bind(link.org_id.map(|o| o.to_string()))
        .execute(&mut *tx)
        .await?;
        insert_link(&mut tx, link).await?;
        audit_opt(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn realm_link(
        &self,
        realm: Uuid,
        token_hash: &[u8],
        now: OffsetDateTime,
    ) -> StoreResult<Option<RealmLink>> {
        let row: Option<LinkRow> = sqlx::query_as(
            "SELECT token_hash, realm_id, kind, email, user_id, client_id, request_id, org_id, roles, created_by, created_at, expires_at \
             FROM realm_links WHERE realm_id = ? AND token_hash = ? AND expires_at > ?",
        )
        .bind(realm.to_string())
        .bind(token_hash)
        .bind(clock::format(now))
        .fetch_optional(&self.pool)
        .await?;
        row.map(LinkRow::into_link).transpose()
    }

    async fn create_realm_link_unless_since(
        &self,
        link: &RealmLink,
        since: OffsetDateTime,
    ) -> StoreResult<bool> {
        let mut tx = self.pool.begin_write().await?;
        // Writes first, so that concurrent requests for an address wait for each other.
        sqlx::query(
            "DELETE FROM realm_links WHERE realm_id = ? AND kind = ? AND email = ? AND created_at <= ?",
        )
        .bind(link.realm_id.to_string())
        .bind(link.kind)
        .bind(&link.email)
        .bind(clock::format(since))
        .execute(&mut *tx)
        .await?;
        let recent: bool = sqlx::query_scalar::<_, crate::store::db::Flag>(
            "SELECT EXISTS (SELECT 1 FROM realm_links WHERE realm_id = ? AND kind = ? AND email = ?)",
        )
        .bind(link.realm_id.to_string())
        .bind(link.kind)
        .bind(&link.email)
        .fetch_one(&mut *tx)
        .await?
        .0;
        if !recent {
            insert_link(&mut tx, link).await?;
        }
        tx.commit().await?;
        Ok(!recent)
    }

    async fn take_realm_link(&self, token_hash: &[u8]) -> StoreResult<bool> {
        let n = sqlx::query("DELETE FROM realm_links WHERE token_hash = ?")
            .bind(token_hash)
            .execute(&self.pool)
            .await?
            .rows_affected();
        Ok(n > 0)
    }

    async fn realm_links(
        &self,
        realm: Uuid,
        kind: LinkKind,
        now: OffsetDateTime,
    ) -> StoreResult<Vec<RealmLink>> {
        let rows: Vec<LinkRow> = sqlx::query_as(
            "SELECT token_hash, realm_id, kind, email, user_id, client_id, request_id, org_id, roles, created_by, created_at, expires_at \
             FROM realm_links WHERE realm_id = ? AND kind = ? AND expires_at > ? ORDER BY created_at DESC",
        )
        .bind(realm.to_string())
        .bind(kind)
        .bind(clock::format(now))
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter().map(LinkRow::into_link).collect()
    }

    async fn delete_realm_links(
        &self,
        realm: Uuid,
        kind: LinkKind,
        email: &str,
        org: Option<Uuid>,
        audit: Option<AuditEntry>,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        sqlx::query(
            "DELETE FROM realm_links WHERE realm_id = ? AND kind = ? AND email = ? AND org_id IS NOT DISTINCT FROM ?",
        )
        .bind(realm.to_string())
        .bind(kind)
        .bind(email)
        .bind(org.map(|o| o.to_string()))
        .execute(&mut *tx)
        .await?;
        audit_opt(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn set_realm_asset(
        &self,
        realm: Uuid,
        owner: Uuid,
        kind: &str,
        asset: Option<&Asset>,
        audit: AuditEntry,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        sqlx::query("DELETE FROM realm_assets WHERE realm_id = ? AND owner = ? AND kind = ?")
            .bind(realm.to_string())
            .bind(owner.to_string())
            .bind(kind)
            .execute(&mut *tx)
            .await?;
        if let Some(asset) = asset {
            sqlx::query(
                "INSERT INTO realm_assets (realm_id, owner, kind, content_type, sha256, bytes) \
                 VALUES (?, ?, ?, ?, ?, ?)",
            )
            .bind(realm.to_string())
            .bind(owner.to_string())
            .bind(kind)
            .bind(&asset.content_type)
            .bind(&asset.sha256)
            .bind(&asset.bytes)
            .execute(&mut *tx)
            .await
            .map_err(map_conflict)?;
        }
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn realm_asset(
        &self,
        realm: Uuid,
        owner: Uuid,
        kind: &str,
    ) -> StoreResult<Option<Asset>> {
        let row: Option<(String, String, Vec<u8>)> = sqlx::query_as(
            "SELECT content_type, sha256, bytes FROM realm_assets WHERE realm_id = ? AND owner = ? AND kind = ?",
        )
        .bind(realm.to_string())
        .bind(owner.to_string())
        .bind(kind)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.map(|(content_type, sha256, bytes)| Asset {
            content_type,
            sha256,
            bytes,
        }))
    }

    async fn realm_assets(&self, realm: Uuid, owner: Uuid) -> StoreResult<Vec<(String, String)>> {
        Ok(sqlx::query_as(
            "SELECT kind, sha256 FROM realm_assets WHERE realm_id = ? AND owner = ? ORDER BY kind",
        )
        .bind(realm.to_string())
        .bind(owner.to_string())
        .fetch_all(&self.pool)
        .await?)
    }
}

crate::store::db::text_enum!(LinkKind);
