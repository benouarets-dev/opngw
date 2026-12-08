//! Repository layer (ADR-0003): business logic talks to [`Store`] only, never to SQL.
//!
//! Every mutating method takes the [`AuditEntry`] describing it and writes both in one transaction.

mod acme;
mod acme_server;
pub mod analytics_engine;
mod api_versions;
mod app_requests;
mod applications;
mod apps;
mod billing;
mod bindings;
mod branches;
mod browser;
mod change_webhooks;
mod changes;
mod config;
mod container_registries;
mod databases;
pub mod db;
mod deletions;
mod directory_schema;
mod dns_bindings;
mod domains;
mod email;
mod email_routing;
mod email_service;
mod export;
mod firewall;
mod github;
mod github_oidc;
mod hosting;
mod infrastructure;
mod instances;
mod internal_dns;
mod leases;
mod management_grants;
mod mfa;
pub mod migrate;
mod nodes;
mod object_backups;
mod object_hosts;
mod org_delete;
pub mod pipelines;
mod pki;
mod platform_acme;
mod platform_logins;
mod postgres_instances;
mod postgres_jobs;
mod postgres_upgrades;
mod privacy;
mod provisioning;
mod query_logs;
mod queues;
mod realm;
mod realm_attributes;
mod realm_federation;
mod realm_org;
mod realm_sso;
mod realtime;
mod realtime_kit;
mod registry;
mod reserved;
mod retention;
mod retired;
mod runners;
mod scale;
mod scim;
mod secrets;
mod sqlite;
mod sso;
mod storage;
mod storage_replication;
pub mod stream;
mod triggers;
pub mod turnstile;
mod workflows;

pub use analytics_engine::{AnalyticsDataset, DatasetWriter};
pub use api_versions::{ApiVersion, ApiVersionStore, UNVERSIONED, version_of as api_version_of};
pub use app_requests::{
    AppRequestBucket, AppRequestCount, AppRequestStore, HOUR_DAYS as APP_REQUEST_HOUR_DAYS,
    MINUTE_DAYS as APP_REQUEST_MINUTE_DAYS,
};
pub use applications::{Application, ApplicationStore};
pub use apps::{
    AppClient, AppLogin, AppLoginStore, AppNotification, AppPairing, MAX_APP_LOGINS,
    PairingOutcome, PairingScan, PushRegistration, PushTarget,
};
pub use billing::{
    AccountRow as BillingAccountRow, BillingAccount, BillingPlan, BillingSettings, BillingStore,
    DailyUsage, DunningState, Invoice, InvoiceLine, InvoiceStatus, TenantUsageCount, UsageTotals,
    total as usage_total,
};
pub use bindings::{
    BINDING_KINDS, BindingRoute, BindingStore, BoundEnvironment, EnvironmentBinding,
    RunnerEnvironment,
};
pub use branches::{BranchStore, DatabaseBranch, status as branch_status};
pub use change_webhooks::{
    WEBHOOK_HISTORY as CHANGE_WEBHOOK_HISTORY, WebhookDelivery as ChangeWebhookDelivery,
    WebhookState, WebhookStore,
};
pub use changes::{
    ChangeStore, ChangeStreamState, RealtimeChangeKey, RealtimeTailState,
    StreamKey as ChangeStreamKey,
};
pub use databases::{
    AppDatabase, DatabaseNode, DatabaseState, DatabaseStore, DatabaseToken, HostedDatabase,
};
pub use directory_schema::DirectorySchemaStore;
pub use dns_bindings::{DeploymentDnsStatus, DnsBinding, DnsBindingStore, DnsRecordStatus};
pub use domains::JitMember;
pub use email::{
    Attempt as EmailAttempt, ClaimedMessage, EmailDomain, EmailKey, EmailMessage, EmailStore,
    Enqueued, MessageFilter, MessageStatus,
};
pub use email_routing::{
    Destination, EmailRoutingStore, EventFilter, OutcomeCount, RoutingDomain, RoutingEvent,
    RoutingRule, RuleAction, RuleMatch,
};
pub use email_service::{
    EVENT_TYPES as EMAIL_EVENT_TYPES, EmailEvent, EmailServiceStore, EmailWebhook, EventCount,
    EventQuery, MAX_WEBHOOKS as MAX_EMAIL_WEBHOOKS, PutSuppression, SUPPRESSION_REASONS,
    Suppression, SuppressionFilter, SuppressionPatch, SuppressionScope, WebhookDelivery,
    new_event as new_email_event,
};
pub use github_oidc::{
    Exchange as GithubExchange, ExchangeRefusal as GithubExchangeRefusal, GithubDeployToken,
    GithubTrust, GithubTrustStore, MAX_TRUSTS as MAX_GITHUB_TRUSTS,
};
pub use internal_dns::{InternalDnsStore, ZoneNode};
pub use management_grants::{GrantFilter, GrantRequest, ManagementGrant, ManagementGrantStore};
pub use mfa::{LiveActivity, LiveTarget, MfaAnswer, MfaChallenge, MfaStore, SessionMfa};
pub use object_backups::{
    ObjectBackup, ObjectBackupDue, ObjectBackupOutcome, ObjectBackupStore, ObjectRestore,
    ObjectRestoreState, ObjectStorage, ObjectTransfer,
};
pub use object_hosts::{ObjectHost, ObjectHostStore};
pub use postgres_instances::{PostgresInstance, PostgresInstanceStore};
pub use postgres_jobs::{EXPORT_DAYS as POSTGRES_EXPORT_DAYS, PostgresJob, PostgresJobStore};
pub use postgres_upgrades::{PostgresUpgrade, PostgresUpgradeStore};
pub use privacy::CredentialErasure;
pub use query_logs::{QueryLogStore, QuerySample};
pub use queues::{QUEUE_HISTORY, QueueDelivery, QueueStore};
pub use realm::{
    Asset, AuthRequest, Grant, LinkKind, RealmKey, RealmLink, RealmPasskey, RealmSession,
    RealmStore, RealmTotp,
};
pub use realm_attributes::RealmAttributeStore;
pub use realm_federation::{FederationRequest, RealmFederationStore};
pub use realm_org::RealmOrgStore;
pub use realm_sso::{
    RealmSsoStore, ScimGroupRow, ScimLookup, ScimPerson, SsoAccount, SsoRequest, SsoSignIn,
    audit_subject as sso_audit_subject,
};
pub use realtime::{RealtimeApp, RealtimeUsageCount, RealtimeUsageDay, TurnKey};
pub use realtime_kit::{DEFAULT_PRESETS, Meeting, Participant, Preset};
pub use registry::{RegistryLogin, RegistryStore};
pub use reserved::{ClaimedHost, ReservedDomainStore};
pub use retired::{RETIRED_DAYS, RetiredVolume, RetiredVolumeStore};
pub use runners::{
    ContainerState, DiskChange, FileSystemSpace, Heap, IsolateRestart, Restart, RunnerDisk,
    RunnerMemory, RunnerRuntime, RunnerStore, VolumeUsage,
};
pub use scale::{EnvironmentScale, ScaleConfig, ScaleState, ScaleStore};
pub use scim::{AccountChange, GroupFilter, ScimAccount, ScimStore, ScimToken, UserFilter};
pub use secrets::SecretStore;
pub use storage::{
    AppBucket, BucketDomain, BucketPublic, MAX_BUCKET_DOMAINS, PublicBucketRouting, StorageBucket,
    StorageKey, StorageState, StorageStore, StoredBucketPolicy,
};
pub use storage_replication::{
    BucketReplication, BucketReportRow, StoragePeerRow, StorageReport, StoredPlacement,
    StoredReplica,
};
pub use transfer::{
    EXCLUDED as TRANSFER_EXCLUDED, Row as TransferRow, TABLES as TRANSFER_TABLES, TableSpec,
    Tables as TransferTables, TransferStore, blob as transfer_blob,
    blob_bytes as transfer_blob_bytes,
};
pub use triggers::{CronFire, CronOutcome, CronRun, TriggerStore};
#[cfg(test)]
pub(crate) use workflows::test_store as workflow_test_store;
pub use workflows::{
    HISTORY_DAYS as WORKFLOW_HISTORY_DAYS, HISTORY_ENTRIES as WORKFLOW_HISTORY_ENTRIES,
    HistoryEntry as WorkflowHistoryEntry, InstanceUpdate, MAX_STEPS as WORKFLOW_MAX_STEPS,
    Restart as WorkflowRestart, Retry as WorkflowRetry, WorkflowInstance, WorkflowStep,
    WorkflowStore,
};
mod traffic;
mod transfer;
mod updates;

use async_trait::async_trait;
use time::OffsetDateTime;
use uuid::Uuid;

pub use acme::{
    AcmeStore, Challenge, DnsProviderRecord, GatewayChallenge, ManagedDnsRecord, PublicCert,
};
pub use acme_server::{AcmeServerStore, EabKey, Identifier, ServerAccount, ServerOrder};
pub use config::{ConfigStore, SnapshotBuilder};
pub use deletions::DeletionSchedule;
pub use container_registries::{ContainerRegistry, ContainerRegistryStore};
pub use github::{GitHubApp, GitHubInstallation, GitHubStore, InstallationOwner};
pub use hosting::{
    AppBuild, AppDeployment, AppPreview, AppSecret, AppSource, BuildSpec, DeploymentFilter,
    DeploymentStatus, HostingStore,
};
pub use infrastructure::InfrastructureStore;
pub use instances::{ClusterStore, ClusterView, ControlInstance, RolloutCandidate};
pub use pki::{PkiStore, StoredCa, StoredCert};
pub use platform_acme::{PlatformAccount, PlatformAcmeStore, PlatformAuthorization, PlatformOrder};
pub use platform_logins::PlatformLogin;
pub use provisioning::{JobState, NodePool, ProvisioningJob, ProvisioningStore};
pub use sqlite::{SqlStore, SqliteStore, postgres_url};
pub use sso::{BindTarget, SsoStore};
pub use updates::UpdateStore;

use crate::audit::{AuditEntry, AuditRecord};
use crate::domain::{
    OrgMembership, OrgRole, Organization, Tenant, TenantMembership, TenantRole, User,
};

/// Storage errors.
#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    /// A unique constraint was violated (e.g. slug or e-mail already taken).
    #[error("already exists")]
    Conflict,
    /// The referenced object does not exist.
    #[error("not found")]
    NotFound,
    /// A business rule prevents the change (e.g. removing the last owner).
    #[error("{0}")]
    Rejected(&'static str),
    /// The data is invalid; the message explains why (e.g. a route conflict on deployment).
    #[error("{0}")]
    Invalid(String),
    /// Database failure.
    #[error("database error: {0}")]
    Database(#[from] sqlx::Error),
    /// Stored data could not be decoded.
    #[error("corrupt data: {0}")]
    Corrupt(String),
}

/// Result alias for store operations.
pub type StoreResult<T> = Result<T, StoreError>;

/// A registered passkey (public key material only).
#[derive(Debug, Clone)]
pub struct StoredPasskey {
    /// Id of the record.
    pub id: Uuid,
    /// Owner.
    pub user_id: Uuid,
    /// User-chosen label.
    pub name: String,
    /// Credential id (base64url), unique across all users.
    pub credential_id: String,
    /// `webauthn_rs::prelude::Passkey` as JSON.
    pub credential: String,
    /// Registration time.
    pub created_at: OffsetDateTime,
    /// Last successful sign-in.
    pub last_used_at: Option<OffsetDateTime>,
}

/// A session; only the token hash is stored.
#[derive(Debug, Clone)]
pub struct Session {
    /// SHA-256 of the token.
    pub token_hash: Vec<u8>,
    /// Owner.
    pub user_id: Uuid,
    /// Absolute expiry.
    pub expires_at: OffsetDateTime,
    /// Last activity (idle timeout).
    pub last_seen_at: OffsetDateTime,
    /// Start of the session.
    pub created_at: OffsetDateTime,
    /// "Stay signed in": long lifetimes, cookie survives browser restarts.
    pub persistent: bool,
    /// Console the session was created in.
    pub surface: crate::domain::Surface,
    /// MFA state (ADR-0163 §5); `None` is a complete session.
    pub mfa: Option<SessionMfa>,
}

/// A management API token (ADR-0034); only the hash of the secret is stored.
#[derive(Debug, Clone)]
pub struct ManagementToken {
    /// Id.
    pub id: Uuid,
    /// SHA-256 of the token.
    pub token_hash: Vec<u8>,
    /// Owner; the token acts with the owner's rights.
    pub user_id: Uuid,
    /// The only tenant the token works for.
    pub tenant_id: Uuid,
    /// Label.
    pub name: String,
    /// Granted scopes.
    pub scopes: Vec<crate::domain::TokenScope>,
    /// Creation time.
    pub created_at: OffsetDateTime,
    /// Expiry.
    pub expires_at: OffsetDateTime,
    /// Last request made with it.
    pub last_used_at: Option<OffsetDateTime>,
}

/// A pending or accepted invitation.
#[derive(Debug, Clone)]
pub struct Invitation {
    /// SHA-256 of the invitation token.
    pub token_hash: Vec<u8>,
    /// Invited e-mail address.
    pub email: String,
    /// Organization to join.
    pub organization_id: Uuid,
    /// Role in the organization.
    pub org_role: OrgRole,
    /// Optional tenant to join.
    pub tenant_id: Option<Uuid>,
    /// Role in that tenant.
    pub tenant_role: Option<TenantRole>,
    /// Inviting user.
    pub invited_by: Uuid,
    /// Creation time.
    pub created_at: OffsetDateTime,
    /// Expiry.
    pub expires_at: OffsetDateTime,
    /// Acceptance time.
    pub accepted_at: Option<OffsetDateTime>,
}

/// Everything created by the initial setup.
#[derive(Debug)]
pub struct Bootstrap {
    /// First user (super admin).
    pub user: User,
    /// Its first passkey.
    pub passkey: StoredPasskey,
    /// First organization (user is owner).
    pub organization: Organization,
    /// First tenant.
    pub tenant: Tenant,
}

/// Filter for audit queries.
#[derive(Debug, Clone, Copy)]
pub enum AuditScope {
    /// All records of an organization (including its tenants).
    Org(Uuid),
    /// Records of one tenant.
    Tenant(Uuid),
}

/// Persistence of the control plane.
#[async_trait]
pub trait Store:
    ReservedDomainStore
    + GithubTrustStore
    + ManagementGrantStore
    + DirectorySchemaStore
    + ClusterStore
    + Send
    + Sync
    + std::fmt::Debug
{
    /// Number of users; zero means the installation still needs setup.
    async fn user_count(&self) -> StoreResult<i64>;
    /// Creates first user, organization, tenant and passkey atomically, and deletes the setup
    /// token.
    async fn bootstrap(&self, data: &Bootstrap) -> StoreResult<()>;
    /// SHA-256 of the pending setup token and when it was created; `None` before the first start
    /// and once the setup is done.
    async fn setup_token(&self) -> StoreResult<Option<(Vec<u8>, OffsetDateTime)>>;
    /// Replaces the pending setup token by the hash of a new one; refused once a user exists.
    async fn replace_setup_token(&self, hash: &[u8]) -> StoreResult<()>;

    /// Finds a user by (normalized) e-mail.
    async fn user_by_email(&self, email: &str) -> StoreResult<Option<User>>;
    /// Platform administrators (super admin first).
    async fn platform_admins(&self) -> StoreResult<Vec<User>>;
    /// Grants or revokes platform administration; the super admin cannot lose it.
    async fn set_platform_admin(
        &self,
        user: Uuid,
        admin: bool,
        audit: AuditEntry,
    ) -> StoreResult<()>;
    /// Hands the super admin role from `from` to `to` (who must have a passkey); `from` stays a
    /// platform admin.
    async fn transfer_super_admin(
        &self,
        from: Uuid,
        to: Uuid,
        audit: AuditEntry,
    ) -> StoreResult<()>;
    /// Loads a user with all memberships.
    async fn user_with_memberships(
        &self,
        id: Uuid,
    ) -> StoreResult<Option<(User, Vec<OrgMembership>, Vec<TenantMembership>)>>;

    /// Passkeys of a user.
    async fn passkeys(&self, user: Uuid) -> StoreResult<Vec<StoredPasskey>>;
    /// Adds a passkey.
    async fn add_passkey(&self, passkey: &StoredPasskey, audit: AuditEntry) -> StoreResult<()>;
    /// Deletes a passkey; the last passkey of a user cannot be deleted.
    async fn delete_passkey(&self, user: Uuid, id: Uuid, audit: AuditEntry) -> StoreResult<()>;
    /// Stores the updated credential (sign counter, backup state) after a sign-in.
    async fn update_passkey(
        &self,
        id: Uuid,
        credential: &str,
        used_at: OffsetDateTime,
    ) -> StoreResult<()>;

    /// Creates a session (recorded in the audit log as sign-in history).
    async fn create_session(&self, session: &Session, audit: AuditEntry) -> StoreResult<()>;
    /// Loads a session by token hash.
    async fn session(&self, token_hash: &[u8]) -> StoreResult<Option<Session>>;
    /// Updates the last activity of a session.
    async fn touch_session(&self, token_hash: &[u8], at: OffsetDateTime) -> StoreResult<()>;
    /// Deletes one session.
    async fn delete_session(&self, token_hash: &[u8]) -> StoreResult<()>;
    /// Active sessions of a user, newest first.
    async fn user_sessions(&self, user: Uuid) -> StoreResult<Vec<Session>>;
    /// Ends one session of a user.
    async fn delete_user_session(
        &self,
        user: Uuid,
        token_hash: &[u8],
        audit: AuditEntry,
    ) -> StoreResult<()>;
    /// Stores a management token.
    async fn create_management_token(
        &self,
        token: &ManagementToken,
        audit: AuditEntry,
    ) -> StoreResult<()>;
    /// Loads a management token by the hash of its secret.
    async fn management_token(&self, token_hash: &[u8]) -> StoreResult<Option<ManagementToken>>;
    /// Management tokens of a user, newest first (expired ones included).
    async fn management_tokens(&self, user: Uuid) -> StoreResult<Vec<ManagementToken>>;
    /// Records the use of a management token.
    async fn touch_management_token(&self, id: Uuid, at: OffsetDateTime) -> StoreResult<()>;
    /// Revokes a management token of a user.
    async fn delete_management_token(
        &self,
        user: Uuid,
        id: Uuid,
        audit: AuditEntry,
    ) -> StoreResult<()>;
    /// Deletes all sessions of a user ("sign out everywhere").
    async fn delete_user_sessions(&self, user: Uuid, audit: AuditEntry) -> StoreResult<u64>;

    /// Replaces all recovery codes of a user (the old ones stop working).
    async fn replace_recovery_codes(
        &self,
        user: Uuid,
        hashes: &[Vec<u8>],
        audit: AuditEntry,
    ) -> StoreResult<()>;
    /// Number of unused recovery codes.
    async fn recovery_codes_left(&self, user: Uuid) -> StoreResult<i64>;
    /// Marks a recovery code as used; `false` if it does not exist or was used before.
    async fn use_recovery_code(
        &self,
        user: Uuid,
        hash: &[u8],
        audit: AuditEntry,
    ) -> StoreResult<bool>;

    /// All organizations (super admins).
    async fn organizations(&self) -> StoreResult<Vec<Organization>>;
    /// One organization.
    async fn organization(&self, id: Uuid) -> StoreResult<Option<Organization>>;
    /// Creates an organization with its first owner.
    async fn create_organization(
        &self,
        org: &Organization,
        owner: Uuid,
        audit: AuditEntry,
    ) -> StoreResult<()>;
    /// Renames an organization.
    async fn rename_organization(&self, id: Uuid, name: &str, audit: AuditEntry)
    -> StoreResult<()>;
    /// Resources that keep an organization from being deleted (ADR-0164): every kind with its
    /// count, zero included.
    async fn organization_resources(&self, id: Uuid) -> StoreResult<Vec<(&'static str, i64)>>;
    /// Deletes an organization with its tenants, members, invitations and tokens (ADR-0164);
    /// with `require_empty`, remaining resources refuse it. Audit records stay.
    async fn delete_organization(
        &self,
        id: Uuid,
        require_empty: bool,
        audit: AuditEntry,
    ) -> StoreResult<()>;

    /// Scheduled and running deletions of tenants and organizations (ADR-0164 addendum).
    async fn deletion_schedules(&self) -> StoreResult<Vec<DeletionSchedule>>;
    /// One deletion.
    async fn deletion_schedule(&self, id: Uuid) -> StoreResult<Option<DeletionSchedule>>;
    /// The deletion that covers a tenant (its own or its organization's), or with `tenant` =
    /// `None` the organization's own.
    async fn deletion_of(
        &self,
        org: Uuid,
        tenant: Option<Uuid>,
    ) -> StoreResult<Option<DeletionSchedule>>;
    /// Schedules a deletion; `Conflict` when one covers it already.
    async fn schedule_deletion(
        &self,
        schedule: &DeletionSchedule,
        audit: AuditEntry,
    ) -> StoreResult<()>;
    /// Cancels a deletion that has not started (`Rejected` once it runs).
    async fn cancel_deletion(&self, id: Uuid, audit: AuditEntry) -> StoreResult<()>;
    /// Claims a due deletion (or one whose lease ran out) for `owner` until `until`.
    async fn claim_deletion(
        &self,
        id: Uuid,
        owner: &str,
        now: time::OffsetDateTime,
        until: time::OffsetDateTime,
    ) -> StoreResult<bool>;
    /// Extends the lease of a running deletion held by `owner`.
    async fn renew_deletion(
        &self,
        id: Uuid,
        owner: &str,
        until: time::OffsetDateTime,
    ) -> StoreResult<bool>;
    /// Claims the reminder of a deletion; false when it was sent.
    async fn claim_deletion_reminder(
        &self,
        id: Uuid,
        now: time::OffsetDateTime,
    ) -> StoreResult<bool>;
    /// Deletes one tenant with everything that belongs to it (ADR-0164 addendum).
    async fn delete_tenant(&self, tenant: Uuid, audit: AuditEntry) -> StoreResult<()>;

    /// Stores a platform login of the command line tool (ADR-0089 addendum).
    async fn create_platform_login(
        &self,
        login: &PlatformLogin,
        audit: AuditEntry,
    ) -> StoreResult<()>;
    /// A platform login by the hash of its token.
    async fn platform_login(&self, token_hash: &[u8]) -> StoreResult<Option<PlatformLogin>>;
    /// The platform logins of a person, newest first (expired ones included).
    async fn platform_logins(&self, user: Uuid) -> StoreResult<Vec<PlatformLogin>>;
    /// Records a use and the new end.
    async fn touch_platform_login(
        &self,
        id: Uuid,
        at: time::OffsetDateTime,
        expires_at: time::OffsetDateTime,
    ) -> StoreResult<()>;
    /// Ends one platform login of a person; `NotFound` when it is not theirs.
    async fn delete_platform_login(
        &self,
        user: Uuid,
        id: Uuid,
        audit: AuditEntry,
    ) -> StoreResult<()>;
    /// Ends every platform login of a person (they lost the platform admin role), each recorded as
    /// `platform_login.revoke` by `actor`.
    async fn delete_platform_logins(&self, user: Uuid, actor: Option<Uuid>) -> StoreResult<u64>;

    /// Tenants of an organization.
    async fn tenants(&self, org: Uuid) -> StoreResult<Vec<Tenant>>;
    /// One tenant.
    async fn tenant(&self, id: Uuid) -> StoreResult<Option<Tenant>>;
    /// Creates a tenant.
    async fn create_tenant(&self, tenant: &Tenant, audit: AuditEntry) -> StoreResult<()>;

    /// Members of an organization with their roles.
    async fn org_members(&self, org: Uuid) -> StoreResult<Vec<(User, OrgRole)>>;
    /// Adds a member or changes the role; the last owner cannot be demoted.
    async fn set_org_member(
        &self,
        org: Uuid,
        user: Uuid,
        role: OrgRole,
        audit: AuditEntry,
    ) -> StoreResult<()>;
    /// Removes a member and all its tenant memberships in the organization; never the last owner.
    async fn remove_org_member(&self, org: Uuid, user: Uuid, audit: AuditEntry) -> StoreResult<()>;

    /// Explicit members of a tenant with their roles.
    async fn tenant_members(&self, tenant: Uuid) -> StoreResult<Vec<(User, TenantRole)>>;
    /// Adds a tenant member or changes the role (user must be an org member).
    async fn set_tenant_member(
        &self,
        tenant: Uuid,
        user: Uuid,
        role: TenantRole,
        audit: AuditEntry,
    ) -> StoreResult<()>;
    /// Removes a tenant member.
    async fn remove_tenant_member(
        &self,
        tenant: Uuid,
        user: Uuid,
        audit: AuditEntry,
    ) -> StoreResult<()>;

    /// Stores a new invitation.
    async fn create_invitation(
        &self,
        invitation: &Invitation,
        audit: AuditEntry,
    ) -> StoreResult<()>;
    /// Loads an invitation by token hash.
    async fn invitation(&self, token_hash: &[u8]) -> StoreResult<Option<Invitation>>;
    /// Pending invitations of an organization.
    async fn invitations(&self, org: Uuid) -> StoreResult<Vec<Invitation>>;
    /// Accepts an invitation: creates the user (with passkey) if `new_user` is given, adds the
    /// memberships and marks the invitation accepted – atomically.
    async fn accept_invitation(
        &self,
        token_hash: &[u8],
        user: Uuid,
        new_user: Option<(&User, &StoredPasskey)>,
        audit: AuditEntry,
    ) -> StoreResult<()>;

    /// Audit records after `after_seq`, oldest first, or the newest ones first with
    /// `filter.newest`; optionally only one action.
    async fn audit_records(
        &self,
        scope: AuditScope,
        after_seq: i64,
        limit: i64,
        filter: &AuditFilter,
    ) -> StoreResult<Vec<AuditRecord>>;
    /// Verifies the whole hash chain; returns the first broken sequence number.
    async fn verify_audit_chain(&self) -> StoreResult<Option<i64>>;
    /// Records an action that changes no stored object (e.g. promoting a rollout).
    async fn record_audit(&self, audit: AuditEntry) -> StoreResult<()>;
    /// Records of the whole log (`None`) or of a scope as stored, for export, oldest first.
    async fn audit_export(
        &self,
        scope: Option<AuditScope>,
    ) -> StoreResult<Vec<opngw_core::audit::ExportRecord>>;
    /// Domains of an organization (ADR-0043).
    async fn org_domains(&self, org: Uuid) -> StoreResult<Vec<crate::domains::OrgDomain>>;
    /// The organization that verified a domain.
    async fn verified_domain(&self, domain: &str)
    -> StoreResult<Option<crate::domains::OrgDomain>>;
    /// Adds an unverified domain; `Conflict` if the organization has it already.
    async fn add_org_domain(
        &self,
        org: Uuid,
        domain: &str,
        token: &str,
        audit: AuditEntry,
    ) -> StoreResult<()>;
    /// The verification token of a domain.
    async fn domain_token(&self, org: Uuid, domain: &str) -> StoreResult<String>;
    /// Marks a domain verified; `Conflict` if another organization verified it.
    async fn verify_org_domain(
        &self,
        org: Uuid,
        domain: &str,
        audit: AuditEntry,
    ) -> StoreResult<()>;
    /// Sets or clears the home tenant and role of a verified domain.
    async fn set_domain_home(
        &self,
        org: Uuid,
        domain: &str,
        home: Option<(Uuid, TenantRole)>,
        audit: AuditEntry,
    ) -> StoreResult<()>;
    /// Removes a domain.
    async fn delete_org_domain(
        &self,
        org: Uuid,
        domain: &str,
        audit: AuditEntry,
    ) -> StoreResult<()>;
    /// Creates a just-in-time member: account, memberships, IdP binding and subject link.
    async fn create_jit_member(&self, member: &JitMember, audit: AuditEntry) -> StoreResult<()>;
    /// Pins a tenant to a data region (once; ADR-0042). `Conflict` if it already has one.
    async fn set_tenant_region(
        &self,
        tenant: Uuid,
        region: &str,
        audit: AuditEntry,
    ) -> StoreResult<()>;
    /// Regions with at least one approved gateway.
    async fn gateway_regions(&self) -> StoreResult<Vec<String>>;
    /// Audit records an account made or is the subject of (data export, GDPR Art. 15).
    async fn audit_about_user(
        &self,
        user: Uuid,
    ) -> StoreResult<Vec<opngw_core::audit::ExportRecord>>;
    /// Erases an account (GDPR Art. 17); the audit records keep its id.
    async fn erase_user(&self, user: Uuid, audit: AuditEntry) -> StoreResult<()>;
    /// Erases the traffic records, usage and quota counters of one credential of a tenant.
    async fn erase_credential(
        &self,
        tenant: Uuid,
        credential: &str,
        audit: AuditEntry,
    ) -> StoreResult<CredentialErasure>;
    /// Sequence number and hash of the newest audit record.
    async fn audit_head(&self) -> StoreResult<Option<(i64, Vec<u8>)>>;
    /// Stores a signed checkpoint.
    async fn add_audit_checkpoint(&self, checkpoint: &AuditCheckpoint) -> StoreResult<()>;
    /// All checkpoints, oldest first.
    async fn audit_checkpoints(&self) -> StoreResult<Vec<AuditCheckpoint>>;
}

/// Narrows an audit record listing.
#[derive(Debug, Clone, Default)]
pub struct AuditFilter {
    /// Only records with this action, e.g. `retention.delete`.
    pub action: Option<String>,
    /// Newest records first (`after_seq` is ignored).
    pub newest: bool,
    /// Only records before this sequence number (next page of the newest records).
    pub before: Option<i64>,
}

/// A signed audit checkpoint (ADR-0037).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditCheckpoint {
    /// Sequence number of the newest record covered.
    pub seq: i64,
    /// Its hash.
    pub hash: Vec<u8>,
    /// Time of the checkpoint.
    pub at: OffsetDateTime,
    /// Ed25519 signature over `opngw_core::audit::checkpoint_message`.
    pub signature: Vec<u8>,
    /// Public key (base64) of the signing key.
    pub public_key: String,
}
