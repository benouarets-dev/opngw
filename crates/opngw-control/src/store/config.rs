//! Persistence of the gateway configuration ([`ConfigStore`]) – SQLite implementation.

use crate::store::db::Tx;
use async_trait::async_trait;
use opngw_core::config::{CrsConfig, HealthCheckConfig, UpstreamProtocol};
use sqlx::FromRow;
use uuid::Uuid;

use super::nodes::{NodeRow, node_columns};
use super::sqlite::{append_audit, map_conflict, opt_ts, ts, uuid};
use super::{SqliteStore, StoreError, StoreResult};
use crate::audit::AuditEntry;
use crate::clock;
use crate::gateway::{
    Api, ApiKey, Deployment, Directory, DnsDeclaration, DnsRecord, DnsZone, DnssecInfo, Draft,
    EventFilter, Introspection, Node, Pool, PortalSettings, Retention, RetentionRun, Route, Rule,
    RuleList, SecurityEvent, SetupKey, SignedSnapshot, SnapshotDnsZone, SnapshotInput,
    TenantRouting, TrafficEntry, TrafficFilter, UsageCount, VersionUsageCount, WafSettings,
};
use opngw_core::auth::IdentityKey;

use time::OffsetDateTime;

/// Builds and signs the global snapshot for a version from the deployed configuration of every
/// tenant; an error rejects the deployment.
pub type SnapshotBuilder =
    dyn Fn(u64, &SnapshotInput) -> Result<SignedSnapshot, String> + Send + Sync;

/// Gateway configuration, deployments, signed versions and nodes; includes the request metrics
/// of hosted applications ([`super::AppRequestStore`]).
#[async_trait]
pub trait ConfigStore: super::AppRequestStore + Send + Sync + std::fmt::Debug {
    /// Pools of a tenant.
    async fn pools(&self, tenant: Uuid) -> StoreResult<Vec<Pool>>;
    /// Creates (`create = true`) or replaces a pool of the tenant.
    async fn save_pool(&self, pool: &Pool, create: bool, audit: AuditEntry) -> StoreResult<()>;
    /// Deletes a pool; rejected while routes use it.
    async fn delete_pool(&self, tenant: Uuid, id: Uuid, audit: AuditEntry) -> StoreResult<()>;

    /// APIs of a tenant.
    async fn apis(&self, tenant: Uuid) -> StoreResult<Vec<Api>>;
    /// Creates an API.
    async fn create_api(&self, api: &Api, audit: AuditEntry) -> StoreResult<()>;
    /// Sets or removes the OpenAPI document of an API (draft).
    async fn set_api_schema(
        &self,
        tenant: Uuid,
        id: Uuid,
        schema: Option<&crate::gateway::ApiSchema>,
        audit: AuditEntry,
    ) -> StoreResult<()>;
    /// Replaces the versions of an API.
    async fn set_api_versions(
        &self,
        tenant: Uuid,
        id: Uuid,
        versions: &[crate::gateway::ApiVersion],
        audit: AuditEntry,
    ) -> StoreResult<()>;
    /// Deletes an API with its routes.
    async fn delete_api(&self, tenant: Uuid, id: Uuid, audit: AuditEntry) -> StoreResult<()>;
    /// Stores an imported API (new, or document and versions replaced) with its new routes (one
    /// transaction).
    async fn import_api(
        &self,
        api: &Api,
        create: bool,
        routes: &[Route],
        audit: AuditEntry,
    ) -> StoreResult<()>;

    /// Routes of a tenant.
    async fn routes(&self, tenant: Uuid) -> StoreResult<Vec<Route>>;
    /// Creates or replaces a route; API and pool must belong to the same tenant.
    async fn save_route(&self, route: &Route, create: bool, audit: AuditEntry) -> StoreResult<()>;
    /// Sets or clears a route's draft anomaly policy.
    async fn set_route_crs(
        &self,
        tenant: Uuid,
        id: Uuid,
        crs: Option<&CrsConfig>,
        audit: AuditEntry,
    ) -> StoreResult<()>;
    /// Deletes a route.
    async fn delete_route(&self, tenant: Uuid, id: Uuid, audit: AuditEntry) -> StoreResult<()>;

    /// Firewall rules of a tenant (draft), in order.
    async fn rules(&self, tenant: Uuid) -> StoreResult<Vec<Rule>>;
    /// Creates or replaces a rule.
    async fn save_rule(&self, rule: &Rule, create: bool, audit: AuditEntry) -> StoreResult<()>;
    /// Deletes a rule.
    async fn delete_rule(&self, tenant: Uuid, id: Uuid, audit: AuditEntry) -> StoreResult<()>;
    /// Named lists of a tenant (draft).
    async fn rule_lists(&self, tenant: Uuid) -> StoreResult<Vec<RuleList>>;
    /// Creates or replaces a list; the name must be unique in the tenant.
    async fn save_rule_list(
        &self,
        list: &RuleList,
        create: bool,
        audit: AuditEntry,
    ) -> StoreResult<()>;
    /// Deletes a list.
    async fn delete_rule_list(&self, tenant: Uuid, id: Uuid, audit: AuditEntry) -> StoreResult<()>;
    /// Stores security events reported by a node; returns how many were stored.
    async fn add_security_events(&self, node: Uuid, events: &[SecurityEvent])
    -> StoreResult<usize>;
    /// Stores traffic records of a tenant reported by a node (unknown tenants are skipped) and
    /// removes expired ones; returns how many were stored.
    async fn add_traffic(
        &self,
        node: Uuid,
        entries: &[(String, TrafficEntry)],
    ) -> StoreResult<usize>;
    /// Log export destinations of a tenant.
    async fn log_exports(&self, tenant: Uuid) -> StoreResult<Vec<crate::export::LogExport>>;
    /// Enabled log export destinations of all tenants.
    async fn enabled_log_exports(&self) -> StoreResult<Vec<crate::export::LogExport>>;
    /// Stores a destination; it starts after the newest records.
    async fn create_log_export(
        &self,
        export: &crate::export::LogExport,
        audit: AuditEntry,
    ) -> StoreResult<crate::export::LogExport>;
    /// Changes name, streams and the enabled flag of a destination.
    async fn update_log_export(
        &self,
        export: &crate::export::LogExport,
        audit: AuditEntry,
    ) -> StoreResult<()>;
    /// Deletes a destination.
    async fn delete_log_export(&self, tenant: Uuid, id: Uuid, audit: AuditEntry)
    -> StoreResult<()>;
    /// Stores the progress of an export run.
    async fn record_log_export(
        &self,
        id: Uuid,
        cursors: &crate::export::Cursors,
        error: Option<&str>,
    ) -> StoreResult<()>;
    /// Traffic log entries of a tenant after an id, oldest first.
    async fn traffic_after(
        &self,
        tenant: Uuid,
        after: i64,
        limit: i64,
    ) -> StoreResult<Vec<TrafficEntry>>;
    /// Security events of a tenant after an id, oldest first.
    async fn security_events_after(
        &self,
        tenant: Uuid,
        after: i64,
        limit: i64,
    ) -> StoreResult<Vec<SecurityEvent>>;
    /// Retention periods of a tenant (defaults if never set).
    async fn retention(&self, tenant: Uuid) -> StoreResult<Retention>;
    /// Stores the retention periods of a tenant.
    async fn set_retention(
        &self,
        tenant: Uuid,
        retention: &Retention,
        audit: AuditEntry,
    ) -> StoreResult<()>;
    /// Browser limits of a tenant (defaults if never set, ADR-0130 §4).
    async fn browser_limits(&self, tenant: Uuid) -> StoreResult<crate::browser::BrowserLimits>;
    /// Stores the browser limits of a tenant.
    async fn set_browser_limits(
        &self,
        tenant: Uuid,
        limits: &crate::browser::BrowserLimits,
        audit: AuditEntry,
    ) -> StoreResult<()>;
    /// Private networks an environment's browsers may reach (ADR-0130 addendum E1).
    async fn browser_egress(
        &self,
        application: Uuid,
        environment: &str,
    ) -> StoreResult<Vec<String>>;
    /// Stores an environment's private browser networks (empty: none).
    async fn set_browser_egress(
        &self,
        application: Uuid,
        environment: &str,
        networks: &[String],
        audit: AuditEntry,
    ) -> StoreResult<()>;
    /// Deletes expired data of every tenant, recording each deletion in the audit log.
    async fn apply_retention(&self, now: OffsetDateTime) -> StoreResult<Vec<RetentionRun>>;
    /// Newest traffic log entries of a tenant.
    async fn traffic(&self, tenant: Uuid, filter: &TrafficFilter)
    -> StoreResult<Vec<TrafficEntry>>;
    /// Adds quota usage reported by a node; returns the totals of the same entries.
    async fn add_quota_usage(&self, entries: &[UsageCount]) -> StoreResult<Vec<UsageCount>>;
    /// Adds requests per API version reported by a node (entries of unknown APIs are skipped).
    async fn add_version_usage(&self, entries: &[VersionUsageCount]) -> StoreResult<()>;
    /// Requests per version, caller and day of an API from day `since` (`2026-11-01`) on.
    async fn version_usage(
        &self,
        tenant: Uuid,
        api: Uuid,
        since: &str,
    ) -> StoreResult<Vec<VersionUsageCount>>;
    /// Adds requests and bytes per tenant and day reported by a node (ADR-0110; unknown tenants
    /// are skipped).
    async fn add_tenant_usage(
        &self,
        entries: &[super::billing::TenantUsageCount],
    ) -> StoreResult<()>;
    /// The installation's TURN master (id and sealed value), if created (ADR-0154).
    async fn turn_master(&self) -> StoreResult<Option<(String, Vec<u8>)>>;
    /// Stores the TURN master unless one exists; answers the one in effect.
    async fn ensure_turn_master(
        &self,
        secret_id: &str,
        sealed: &[u8],
    ) -> StoreResult<(String, Vec<u8>)>;
    /// The tenant's TURN keys, newest first, and their number.
    async fn turn_keys(
        &self,
        tenant: Uuid,
        offset: i64,
        limit: i64,
    ) -> StoreResult<(Vec<super::realtime::TurnKey>, i64)>;
    /// A TURN key by id (of any tenant).
    async fn turn_key(&self, id: Uuid) -> StoreResult<Option<super::realtime::TurnKey>>;
    /// The TURN key of an environment's `realtime` binding.
    async fn environment_turn_key(
        &self,
        application: Uuid,
        environment: &str,
    ) -> StoreResult<Option<super::realtime::TurnKey>>;
    /// Stores a new TURN key.
    async fn create_turn_key(
        &self,
        key: &super::realtime::TurnKey,
        audit: Option<AuditEntry>,
    ) -> StoreResult<()>;
    /// Renames a TURN key.
    async fn rename_turn_key(
        &self,
        tenant: Uuid,
        id: Uuid,
        name: &str,
        audit: AuditEntry,
    ) -> StoreResult<()>;
    /// Deletes a TURN key.
    async fn delete_turn_key(&self, tenant: Uuid, id: Uuid, audit: AuditEntry) -> StoreResult<()>;
    /// Revokes a TURN credential until it expires.
    async fn revoke_turn_credential(
        &self,
        key: Uuid,
        username: &str,
        expires: i64,
    ) -> StoreResult<()>;
    /// Adds realtime use reported by nodes (unknown tenants are skipped).
    async fn add_realtime_usage(
        &self,
        entries: &[super::realtime::RealtimeUsageCount],
    ) -> StoreResult<()>;
    /// The tenant's realtime apps (ADR-0155), newest first, and their number.
    async fn realtime_apps(
        &self,
        tenant: Uuid,
        offset: i64,
        limit: i64,
    ) -> StoreResult<(Vec<super::realtime::RealtimeApp>, i64)>;
    /// A realtime app by id (of any tenant).
    async fn realtime_app(&self, id: Uuid) -> StoreResult<Option<super::realtime::RealtimeApp>>;
    /// The realtime app of an environment's `realtime` binding.
    async fn environment_realtime_app(
        &self,
        application: Uuid,
        environment: &str,
    ) -> StoreResult<Option<super::realtime::RealtimeApp>>;
    /// Stores a new realtime app.
    async fn create_realtime_app(
        &self,
        app: &super::realtime::RealtimeApp,
        audit: AuditEntry,
    ) -> StoreResult<()>;
    /// Renames a realtime app.
    async fn rename_realtime_app(
        &self,
        tenant: Uuid,
        id: Uuid,
        name: &str,
        audit: AuditEntry,
    ) -> StoreResult<()>;
    /// Deletes a realtime app.
    async fn delete_realtime_app(
        &self,
        tenant: Uuid,
        id: Uuid,
        audit: AuditEntry,
    ) -> StoreResult<()>;
    /// Creates an app's default presets unless it has presets (ADR-0156).
    async fn ensure_kit_presets(&self, app: Uuid, tenant: Uuid) -> StoreResult<()>;
    /// An app's meetings, newest first, and their number.
    async fn kit_meetings(
        &self,
        app: Uuid,
        offset: i64,
        limit: i64,
    ) -> StoreResult<(Vec<super::realtime_kit::Meeting>, i64)>;
    /// A meeting by id.
    async fn kit_meeting(&self, id: &str) -> StoreResult<Option<super::realtime_kit::Meeting>>;
    /// Stores a new or changed meeting.
    async fn put_kit_meeting(
        &self,
        meeting: &super::realtime_kit::Meeting,
        audit: AuditEntry,
    ) -> StoreResult<()>;
    /// An app's presets by name.
    async fn kit_presets(&self, app: Uuid) -> StoreResult<Vec<super::realtime_kit::Preset>>;
    /// Stores a new or changed preset.
    async fn put_kit_preset(
        &self,
        preset: &super::realtime_kit::Preset,
        audit: AuditEntry,
    ) -> StoreResult<()>;
    /// Deletes a preset; `false` if there was none.
    async fn delete_kit_preset(&self, app: Uuid, id: &str, audit: AuditEntry) -> StoreResult<bool>;
    /// A meeting's participants and their number.
    async fn kit_participants(
        &self,
        meeting: &str,
        offset: i64,
        limit: i64,
    ) -> StoreResult<(Vec<super::realtime_kit::Participant>, i64)>;
    /// A participant by id.
    async fn kit_participant(
        &self,
        id: &str,
    ) -> StoreResult<Option<super::realtime_kit::Participant>>;
    /// Stores a new participant.
    async fn add_kit_participant(
        &self,
        participant: &super::realtime_kit::Participant,
    ) -> StoreResult<()>;
    /// Ends a participant's tokens: answers the new token version.
    async fn bump_kit_token(&self, id: &str) -> StoreResult<Option<i64>>;
    /// Deletes a participant; `false` if there was none.
    async fn delete_kit_participant(&self, id: &str) -> StoreResult<bool>;
    /// A tenant's realtime use from day `since` on.
    async fn realtime_usage(
        &self,
        tenant: Uuid,
        since: &str,
    ) -> StoreResult<Vec<super::realtime::RealtimeUsageDay>>;
    /// All metered requests (versioned and unversioned) of a tenant from day `since` on.
    async fn tenant_version_usage(
        &self,
        tenant: Uuid,
        since: &str,
    ) -> StoreResult<Vec<VersionUsageCount>>;
    /// Current quota usage counters of a tenant.
    async fn tenant_quota_usage(&self, tenant: Uuid) -> StoreResult<Vec<UsageCount>>;
    /// Self-hosted developer portal settings of a tenant (returns disabled defaults when unset).
    async fn portal(&self, tenant: Uuid) -> StoreResult<Option<PortalSettings>>;
    /// Saves self-hosted developer portal settings of a tenant.
    async fn save_portal(&self, portal: &PortalSettings, audit: AuditEntry) -> StoreResult<()>;
    /// Authoritative DNS zones (with records) of a tenant (M14).
    async fn dns_zones(&self, tenant: Uuid) -> StoreResult<Vec<DnsZone>>;
    /// A single authoritative DNS zone (with records) of a tenant (M14).
    async fn dns_zone(&self, tenant: Uuid, id: Uuid) -> StoreResult<Option<DnsZone>>;
    /// Creates an authoritative DNS zone with optional sealed `DNSSEC` private key (M14).
    async fn create_dns_zone(
        &self,
        zone: &DnsZone,
        sealed_dnssec_key: Option<&[u8]>,
        audit: AuditEntry,
    ) -> StoreResult<()>;
    /// Deletes an authoritative DNS zone and all its records (M14).
    async fn delete_dns_zone(&self, tenant: Uuid, id: Uuid, audit: AuditEntry) -> StoreResult<()>;
    /// Creates or replaces a DNS record set and increments the owning zone's SOA serial (M14).
    async fn save_dns_record(
        &self,
        tenant: Uuid,
        record: &DnsRecord,
        create: bool,
        audit: AuditEntry,
    ) -> StoreResult<()>;
    /// Deletes a DNS record set and increments the owning zone's SOA serial (M14).
    async fn delete_dns_record(
        &self,
        tenant: Uuid,
        zone_id: Uuid,
        record_id: Uuid,
        audit: AuditEntry,
    ) -> StoreResult<()>;
    /// Newest security events of a tenant.
    async fn security_events(
        &self,
        tenant: Uuid,
        filter: &EventFilter,
    ) -> StoreResult<Vec<SecurityEvent>>;
    /// Managed ruleset settings of a tenant (draft).
    async fn waf_settings(&self, tenant: Uuid) -> StoreResult<Option<WafSettings>>;
    /// Replaces the managed ruleset settings (draft).
    async fn save_waf_settings(
        &self,
        tenant: Uuid,
        waf: &WafSettings,
        audit: AuditEntry,
    ) -> StoreResult<()>;

    /// Deploys `routing` as the next revision of the tenant and stores the new signed global version.
    /// `draft` is the editable configuration that produced `routing` (for discarding changes).
    async fn deploy(
        &self,
        tenant: Uuid,
        actor: Uuid,
        routing: &TenantRouting,
        draft: Option<&Draft>,
        build: &SnapshotBuilder,
        audit: AuditEntry,
    ) -> StoreResult<(Deployment, SignedSnapshot)>;
    /// The tenant's current draft.
    async fn draft(&self, tenant: Uuid) -> StoreResult<Draft>;
    /// Editable public DNS declarations of this tenant.
    async fn dns_declarations(&self, tenant: Uuid) -> StoreResult<Vec<DnsDeclaration>>;
    /// Immutable DNS declarations captured with a deployment revision.
    async fn deployment_dns_declarations(
        &self,
        tenant: Uuid,
        revision: i64,
    ) -> StoreResult<Vec<DnsDeclaration>>;
    /// Replaces the tenant's DNS declarations as one audited draft change.
    async fn save_dns_declarations(
        &self,
        tenant: Uuid,
        declarations: &[DnsDeclaration],
        audit: AuditEntry,
    ) -> StoreResult<()>;
    /// Newest revision with its stored draft (`None` inside for revisions deployed before drafts
    /// were stored).
    async fn deployed_draft(&self, tenant: Uuid) -> StoreResult<Option<(i64, Option<Draft>)>>;
    /// Stored draft of one revision.
    async fn deployment_draft(&self, tenant: Uuid, revision: i64) -> StoreResult<Option<Draft>>;
    /// Replaces APIs, pools and routes of the tenant with `draft` (one transaction).
    async fn replace_draft(
        &self,
        tenant: Uuid,
        draft: &Draft,
        audit: AuditEntry,
    ) -> StoreResult<()>;
    /// Deployments of a tenant, newest first.
    async fn deployments(&self, tenant: Uuid) -> StoreResult<Vec<Deployment>>;
    /// Configuration of one deployed revision.
    async fn deployment_config(
        &self,
        tenant: Uuid,
        revision: i64,
    ) -> StoreResult<Option<TenantRouting>>;
    /// The newest signed version.
    async fn latest_snapshot(&self) -> StoreResult<Option<SignedSnapshot>>;

    /// All nodes.
    async fn nodes(&self) -> StoreResult<Vec<Node>>;
    /// Registers a node with the hash of its token.
    async fn create_node(
        &self,
        node: &Node,
        token_hash: &[u8],
        audit: AuditEntry,
    ) -> StoreResult<()>;
    /// Removes a node (its token stops working immediately).
    async fn delete_node(&self, id: Uuid, audit: AuditEntry) -> StoreResult<()>;
    /// A node by id.
    async fn node(&self, id: Uuid) -> StoreResult<Option<Node>>;
    /// Resolves a node token.
    async fn node_by_token(&self, token_hash: &[u8]) -> StoreResult<Option<Node>>;
    /// Records contact and software version.
    async fn node_seen(&self, id: Uuid, software_version: &str) -> StoreResult<()>;
    /// Records contact on an open stream (liveness, see [`crate::node_status::Heartbeat`]).
    async fn node_alive(&self, id: Uuid) -> StoreResult<()>;
    /// Records the state version delivered on the watch stream of a node that has no report
    /// call (database and storage nodes): their `reported_version`, activated.
    async fn node_synced(&self, id: Uuid, version: u64) -> StoreResult<()>;
    /// Records an ACK (`ok`) or NACK of a version.
    async fn node_report(
        &self,
        id: Uuid,
        version: i64,
        sha256: &[u8],
        ok: bool,
        error: Option<&str>,
    ) -> StoreResult<()>;
    /// The configuration version every gateway seen since `since` activated (ADR-0086 addendum
    /// 2026-12-07): `Ok(None)` while one of them rejected its last version, `Some(0)` when no
    /// gateway was seen.
    async fn gateways_activated(&self, since: OffsetDateTime) -> StoreResult<Option<i64>>;
    /// The JSON bytes of a stored configuration version.
    async fn config_snapshot(&self, version: i64) -> StoreResult<Option<Vec<u8>>>;
    /// Stores the identity keys a node reported; returns `true` if they changed.
    async fn set_node_identity_keys(&self, id: Uuid, keys: &[IdentityKey]) -> StoreResult<bool>;
    /// Stores the edge listener address a gateway reported; returns `true` if it changed.
    async fn set_node_endpoint(&self, id: Uuid, address: Option<&str>) -> StoreResult<bool>;
    /// Setup keys, newest first.
    async fn setup_keys(&self) -> StoreResult<Vec<SetupKey>>;
    /// Stores a setup key with the hash of its secret.
    async fn create_setup_key(
        &self,
        key: &SetupKey,
        secret_hash: &[u8],
        audit: AuditEntry,
    ) -> StoreResult<()>;
    /// Whether a setup key with this secret exists (declared keys are created once).
    async fn setup_key_exists(&self, secret_hash: &[u8]) -> StoreResult<bool>;
    /// Revokes a setup key; nodes that already joined stay.
    async fn revoke_setup_key(&self, id: Uuid, audit: AuditEntry) -> StoreResult<()>;
    /// Registers a node with a setup key and counts the use; `None` if the key is unknown,
    /// expired, used up or revoked. `name` is made unique.
    async fn join_node(
        &self,
        secret_hash: &[u8],
        name: &str,
        token_hash: &[u8],
    ) -> StoreResult<Option<Node>>;
    /// Approves a node that waits for approval.
    async fn approve_node(&self, id: Uuid, audit: AuditEntry) -> StoreResult<()>;
    /// Asks a node to rotate its token and certificates on its next check.
    async fn request_rotation(&self, id: Uuid, audit: AuditEntry) -> StoreResult<()>;
    /// Hands out a rotated token: the current one stays valid until the new one is first used.
    /// Clears a rotation request.
    async fn rotate_node_token(&self, id: Uuid, next_hash: &[u8]) -> StoreResult<()>;

    /// Publishes a new global version without a new tenant revision (API keys, directories or
    /// identity keys changed).
    async fn publish(
        &self,
        build: &SnapshotBuilder,
        audit: Option<AuditEntry>,
    ) -> StoreResult<SignedSnapshot>;

    /// API keys of a tenant.
    async fn api_keys(&self, tenant: Uuid) -> StoreResult<Vec<ApiKey>>;
    /// Stores a new API key.
    async fn create_api_key(&self, key: &ApiKey, audit: AuditEntry) -> StoreResult<()>;
    /// Sets the expiry of an API key (rotation overlap).
    async fn expire_api_key(
        &self,
        tenant: Uuid,
        id: &str,
        at: OffsetDateTime,
        audit: AuditEntry,
    ) -> StoreResult<()>;
    /// Revokes (deletes) an API key.
    async fn delete_api_key(&self, tenant: Uuid, id: &str, audit: AuditEntry) -> StoreResult<()>;

    /// Directories of a tenant.
    async fn directories(&self, tenant: Uuid) -> StoreResult<Vec<Directory>>;
    /// Creates or replaces a directory. `sealed_secret` replaces the introspection secret; `None`
    /// keeps the stored one (removed together with the introspection settings).
    async fn save_directory(
        &self,
        directory: &Directory,
        sealed_secret: Option<&[u8]>,
        create: bool,
        audit: AuditEntry,
    ) -> StoreResult<()>;
    /// Sealed introspection secret by its id.
    async fn introspection_secret(&self, secret_id: &str) -> StoreResult<Option<Vec<u8>>>;
    /// Deletes a directory; rejected while draft or deployed routes use it.
    async fn delete_directory(&self, tenant: Uuid, id: Uuid, audit: AuditEntry) -> StoreResult<()>;
}

/// Loads everything a snapshot is built from, inside the publishing transaction.
/// Inserts an API (conflict on a duplicate name).
async fn insert_api(tx: &mut Tx, api: &Api) -> StoreResult<()> {
    sqlx::query(
        "INSERT INTO apis (id, tenant_id, name, schema, created_at, versions) \
         VALUES (?, ?, ?, ?, ?, ?)",
    )
    .bind(api.id.to_string())
    .bind(api.tenant_id.to_string())
    .bind(&api.name)
    .bind(api.schema.as_ref().map(json).transpose()?)
    .bind(clock::format(api.created_at))
    .bind(json(&api.versions)?)
    .execute(&mut **tx)
    .await
    .map_err(map_conflict)?;
    Ok(())
}

/// Inserts a route (conflict on a duplicate host, prefix and version).
async fn insert_route(tx: &mut Tx, route: &Route) -> StoreResult<()> {
    let at = clock::format(route.updated_at);
    sqlx::query(
        "INSERT INTO routes (id, tenant_id, api_id, host, prefix, pool_id, strip_prefix, access, rate_limits, \
         quotas, max_body_bytes, created_at, updated_at, version, timeout_ms, retries, rewrite, cors, \
         websockets, crs, waiting_room, cache, wasm_plugins) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(route.id.to_string())
    .bind(route.tenant_id.to_string())
    .bind(route.api_id.to_string())
    .bind(route.host.clone().unwrap_or_default())
    .bind(&route.prefix)
    .bind(route.pool_id.to_string())
    .bind(route.strip_prefix)
    .bind(json(&route.access)?)
    .bind(json(&route.rate_limits)?)
    .bind(json(&route.quotas)?)
    .bind(body_limit(route.max_body_bytes))
    .bind(&at)
    .bind(&at)
    .bind(route.version.as_deref().unwrap_or_default())
    .bind(millis(route.timeout_ms))
    .bind(route.retries.as_ref().map(json).transpose()?)
    .bind(route.rewrite.as_ref().map(json).transpose()?)
    .bind(route.cors.as_ref().map(json).transpose()?)
    .bind(route.websockets)
    .bind(route.crs.as_ref().map(json).transpose()?)
    .bind(route.waiting_room.as_ref().map(json).transpose()?)
    .bind(route.cache.as_ref().map(json).transpose()?)
    .bind(json(&route.wasm_plugins)?)
    .execute(&mut **tx)
    .await
    .map_err(map_conflict)?;
    Ok(())
}

/// API and pool of a route must belong to its tenant (foreign keys only check existence).
async fn check_owned(tx: &mut Tx, route: &Route) -> StoreResult<()> {
    let owned: i64 = sqlx::query_scalar(
        "SELECT (SELECT COUNT(*) FROM apis WHERE id = ? AND tenant_id = ?) + \
                (SELECT COUNT(*) FROM target_pools WHERE id = ? AND tenant_id = ?)",
    )
    .bind(route.api_id.to_string())
    .bind(route.tenant_id.to_string())
    .bind(route.pool_id.to_string())
    .bind(route.tenant_id.to_string())
    .fetch_one(&mut **tx)
    .await?;
    if owned == 2 {
        Ok(())
    } else {
        Err(StoreError::Rejected(
            "api and pool must belong to the tenant",
        ))
    }
}

impl SqliteStore {
    /// What the next snapshot is built from, read now (the start-up comparison with the stored
    /// snapshot, ADR-0155 addendum 2026-12-06).
    ///
    /// # Errors
    ///
    /// Returns the database error.
    pub async fn current_snapshot_input(&self) -> StoreResult<SnapshotInput> {
        let mut tx = self.pool.begin().await?;
        let input = snapshot_input(&mut tx).await?;
        tx.commit().await?;
        Ok(input)
    }
}

#[allow(clippy::too_many_lines)]
async fn snapshot_input(tx: &mut Tx) -> StoreResult<SnapshotInput> {
    let corrupt = |what: &str, e: serde_json::Error| StoreError::Corrupt(format!("{what}: {e}"));
    // Tenants of suspended organizations are left out; their deployments stay (ADR-0110).
    let latest: Vec<String> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT d.config FROM tenant_deployments d JOIN \
         (SELECT tenant_id, MAX(revision) AS revision FROM tenant_deployments GROUP BY tenant_id) m \
         ON d.tenant_id = m.tenant_id AND d.revision = m.revision \
         WHERE d.tenant_id NOT IN ({}) ORDER BY d.tenant_id",
        super::billing::SUSPENDED_TENANTS
    )))
    .fetch_all(&mut **tx)
    .await?;
    let tenants = latest
        .iter()
        .map(|c| serde_json::from_str(c).map_err(|e| corrupt("deployment", e)))
        .collect::<StoreResult<Vec<TenantRouting>>>()?;

    let now = clock::format(clock::now());
    let keys: Vec<ApiKeyRow> = sqlx::query_as(
        "SELECT id, tenant_id, name, sha256, scopes, created_at, created_by, expires_at FROM api_keys \
         WHERE expires_at IS NULL OR expires_at > ? ORDER BY id",
    )
    .bind(&now)
    .fetch_all(&mut **tx)
    .await?;
    let api_keys = keys
        .into_iter()
        .map(|r| r.into_key().map(|k| k.to_config()))
        .collect::<StoreResult<Vec<_>>>()?;

    let dirs: Vec<DirectoryRow> = sqlx::query_as(
        "SELECT id, tenant_id, name, issuer, jwks_uri, audiences, algorithms, updated_at, introspection_endpoint, \
             introspection_client_id, introspection_secret_id FROM directories ORDER BY id",
    )
    .fetch_all(&mut **tx)
    .await?;
    let directories = dirs
        .into_iter()
        .map(|r| r.into_directory().map(|d| d.to_config()))
        .collect::<StoreResult<Vec<_>>>()?;

    let node_keys: Vec<String> =
        sqlx::query_scalar("SELECT identity_keys FROM nodes ORDER BY name")
            .fetch_all(&mut **tx)
            .await?;
    let mut identity_keys = Vec::new();
    for keys in node_keys {
        let keys: Vec<IdentityKey> =
            serde_json::from_str(&keys).map_err(|e| corrupt("identity keys", e))?;
        identity_keys.extend(keys);
    }
    let root: Option<Vec<u8>> =
        sqlx::query_scalar("SELECT cert_der FROM certificate_authorities WHERE id = 'root'")
            .fetch_optional(&mut **tx)
            .await?;
    let upstream_trust = root
        .map(|der| opngw_pki::export::pem(&der.into()))
        .into_iter()
        .collect();
    let (listener_certificates, acme_challenges, acme_tls_alpn) = acme_snapshot(tx).await?;
    let node_trust = node_trust(tx).await?;
    let client_trust = client_trust(tx).await?;
    let tenant_regions: Vec<(String, String)> =
        sqlx::query_as("SELECT id, region FROM tenants WHERE region IS NOT NULL")
            .fetch_all(&mut **tx)
            .await?;
    let defaults = crate::gateway::Retention::default();
    let regional: Vec<(String, Option<i64>, Option<i64>)> = sqlx::query_as(
        "SELECT t.id, r.traffic_days, r.security_event_days FROM tenants t \
         LEFT JOIN tenant_retention r ON r.tenant_id = t.id WHERE t.region IS NOT NULL ORDER BY t.id",
    )
    .fetch_all(&mut **tx)
    .await?;
    let days = |value: Option<i64>, default: u16| {
        value.and_then(|d| u16::try_from(d).ok()).unwrap_or(default)
    };
    let regional_retention = regional
        .into_iter()
        .map(
            |(tenant, traffic, events)| opngw_core::snapshot::RegionalRetention {
                tenant,
                traffic_days: days(traffic, defaults.traffic_days),
                security_event_days: days(events, defaults.security_event_days),
            },
        )
        .collect();
    let realms = realm_routing(tx).await?;
    let unverified_realms = unverified_realms(tx).await?;
    let dns_zones = load_snapshot_dns_zones(tx).await?;
    let applications: Vec<String> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT routing FROM application_routing WHERE tenant_id NOT IN ({}) \
         ORDER BY application_id, environment",
        super::billing::SUSPENDED_TENANTS
    )))
    .fetch_all(&mut **tx)
    .await?;
    let applications = applications
        .iter()
        .map(|text| {
            serde_json::from_str(text)
                .map_err(|e| StoreError::Corrupt(format!("application routing: {e}")))
        })
        .collect::<StoreResult<_>>()?;
    let bindings = super::bindings::routes(tx).await?;
    let public_buckets = super::storage::public_routing(tx).await?;
    let bucket_cors = super::storage::s3_cors(tx).await?;
    let turn = super::realtime::snapshot(tx).await?;
    Ok(SnapshotInput {
        turn,
        applications,
        bindings,
        public_buckets,
        bucket_cors,
        realms,
        unverified_realms,
        regional_retention,
        tenant_regions: tenant_regions.into_iter().collect(),
        tenants,
        api_keys,
        directories,
        identity_keys,
        upstream_trust,
        listener_certificates,
        acme_challenges,
        acme_tls_alpn,
        node_trust,
        client_trust,
        dns_zones,
    })
}

#[derive(FromRow)]
struct DnsZoneRow {
    id: String,
    tenant_id: String,
    name: String,
    ttl: i64,
    soa_serial: i64,
    soa_mname: String,
    soa_rname: String,
    dnssec_key_tag: Option<i64>,
    dnssec_public_key: Option<String>,
    dnssec_ds_record: Option<String>,
    dnssec_sealed_key: Option<Vec<u8>>,
    created_at: String,
    updated_at: String,
}

#[derive(FromRow)]
struct DnsRecordRow {
    id: String,
    zone_id: String,
    name: String,
    rtype: String,
    ttl: i64,
    values_json: String,
    health_pool: Option<String>,
    updated_at: String,
}

impl DnsRecordRow {
    fn into_record(self) -> StoreResult<DnsRecord> {
        let rtype = opngw_core::dns::DnsRecordType::parse(&self.rtype)
            .ok_or_else(|| StoreError::Corrupt(format!("dns record type: {}", self.rtype)))?;
        let values: Vec<String> = serde_json::from_str(&self.values_json)
            .map_err(|e| StoreError::Corrupt(format!("dns record values: {e}")))?;
        Ok(DnsRecord {
            id: uuid(&self.id)?,
            zone_id: uuid(&self.zone_id)?,
            name: self.name,
            rtype,
            ttl: u32::try_from(self.ttl).unwrap_or(opngw_core::dns::DEFAULT_TTL),
            values,
            health_pool: self.health_pool,
            updated_at: ts(&self.updated_at)?,
        })
    }
}

impl DnsZoneRow {
    fn dnssec_info(&self) -> Option<DnssecInfo> {
        let key_tag = u16::try_from(self.dnssec_key_tag?).ok()?;
        Some(DnssecInfo {
            key_tag,
            algorithm: opngw_core::dns::DNSSEC_ALG_ECDSAP256SHA256,
            flags: opngw_core::dns::DNSSEC_FLAGS_CSK,
            public_key: self.dnssec_public_key.clone()?,
            ds_record: self.dnssec_ds_record.clone()?,
        })
    }

    fn into_zone(self, records: Vec<DnsRecord>) -> StoreResult<DnsZone> {
        let dnssec = self.dnssec_info();
        Ok(DnsZone {
            id: uuid(&self.id)?,
            tenant_id: uuid(&self.tenant_id)?,
            name: self.name,
            ttl: u32::try_from(self.ttl).unwrap_or(opngw_core::dns::DEFAULT_TTL),
            soa_serial: u32::try_from(self.soa_serial).unwrap_or(1),
            soa_mname: self.soa_mname,
            soa_rname: self.soa_rname,
            dnssec,
            records,
            created_at: ts(&self.created_at)?,
            updated_at: ts(&self.updated_at)?,
        })
    }
}

async fn load_snapshot_dns_zones(tx: &mut Tx) -> StoreResult<Vec<SnapshotDnsZone>> {
    let zone_rows: Vec<DnsZoneRow> = sqlx::query_as(
        "SELECT id, tenant_id, name, ttl, soa_serial, soa_mname, soa_rname, \
                dnssec_key_tag, dnssec_public_key, dnssec_ds_record, dnssec_sealed_key, \
                created_at, updated_at \
         FROM dns_zones ORDER BY name",
    )
    .fetch_all(&mut **tx)
    .await?;
    if zone_rows.is_empty() {
        return Ok(Vec::new());
    }
    let rec_rows: Vec<DnsRecordRow> = sqlx::query_as(
        "SELECT id, zone_id, name, rtype, ttl, values_json, health_pool, updated_at \
         FROM dns_records ORDER BY zone_id, name, rtype",
    )
    .fetch_all(&mut **tx)
    .await?;
    let mut by_zone: std::collections::HashMap<Uuid, Vec<opngw_core::dns::DnsRecordConfig>> =
        std::collections::HashMap::new();
    for row in rec_rows {
        let rec = row.into_record()?;
        by_zone
            .entry(rec.zone_id)
            .or_default()
            .push(opngw_core::dns::DnsRecordConfig {
                name: rec.name,
                rtype: rec.rtype,
                ttl: rec.ttl,
                values: rec.values,
                health_pool: rec.health_pool,
            });
    }
    zone_rows
        .into_iter()
        .map(|row| {
            let id = uuid(&row.id)?;
            let dnssec_info = row.dnssec_info();
            let sealed_dnssec_key = row.dnssec_sealed_key;
            let records = by_zone.remove(&id).unwrap_or_default();
            Ok(SnapshotDnsZone {
                id,
                config: opngw_core::dns::DnsZoneConfig {
                    name: row.name,
                    tenant: Some(row.tenant_id),
                    ttl: u32::try_from(row.ttl).unwrap_or(opngw_core::dns::DEFAULT_TTL),
                    soa_serial: u32::try_from(row.soa_serial).unwrap_or(1),
                    soa_mname: row.soa_mname,
                    soa_rname: row.soa_rname,
                    dnssec: None,
                    records,
                },
                sealed_dnssec_key,
                dnssec_info,
            })
        })
        .collect()
}

/// Builds per-tenant consumer mTLS trust from the PKI CA chain and issued client certificates.
async fn client_trust(tx: &mut Tx) -> StoreResult<Vec<opngw_core::snapshot::ClientTrust>> {
    let ca_ders: Vec<Vec<u8>> = sqlx::query_scalar(
        "SELECT cert_der FROM certificate_authorities WHERE id IN ('root', 'tenant') ORDER BY id",
    )
    .fetch_all(&mut **tx)
    .await?;
    if ca_ders.is_empty() {
        return Ok(Vec::new());
    }
    let ca_pem: String = ca_ders
        .into_iter()
        .map(|der| opngw_pki::export::pem(&der.into()))
        .collect::<Vec<_>>()
        .join("\n");
    let rows: Vec<(String, String, Option<String>)> = sqlx::query_as(
        "SELECT tenant_id, serial, revoked_at FROM certificates \
         WHERE profile = 'client' AND tenant_id IS NOT NULL ORDER BY tenant_id, serial",
    )
    .fetch_all(&mut **tx)
    .await?;
    let mut by_tenant: std::collections::BTreeMap<String, (Vec<String>, Vec<String>)> =
        std::collections::BTreeMap::new();
    for (tenant_id, serial, revoked_at) in rows {
        let entry = by_tenant.entry(tenant_id).or_default();
        if revoked_at.is_some() {
            entry.1.push(serial);
        } else {
            entry.0.push(serial);
        }
    }
    Ok(by_tenant
        .into_iter()
        .map(
            |(tenant, (allowed, revoked))| opngw_core::snapshot::ClientTrust {
                tenant,
                ca_pem: ca_pem.clone(),
                allowed_serials: Some(allowed),
                revoked_serials: revoked,
            },
        )
        .collect())
}

/// User directories whose domain is not proven yet (reported when routes need them).
async fn unverified_realms(tx: &mut Tx) -> StoreResult<Vec<crate::gateway::UnverifiedRealm>> {
    let rows: Vec<(String, String)> = sqlx::query_as(
        "SELECT id, domain FROM realms WHERE domain_verified_at IS NULL ORDER BY id",
    )
    .fetch_all(&mut **tx)
    .await?;
    rows.into_iter()
        .map(|(id, domain)| {
            Ok(crate::gateway::UnverifiedRealm {
                id: uuid(&id)?,
                record_name: crate::domains::record_name(&domain),
                domain,
            })
        })
        .collect()
}

/// User directories with a proven domain, with the keys tokens may still be signed with.
async fn realm_routing(tx: &mut Tx) -> StoreResult<Vec<crate::gateway::RealmRouting>> {
    let rows: Vec<(String, String, String, String)> = sqlx::query_as(
        "SELECT id, tenant_id, domain, audience FROM realms WHERE domain_verified_at IS NOT NULL ORDER BY id",
    )
    .fetch_all(&mut **tx)
    .await?;
    let mut realms = Vec::with_capacity(rows.len());
    for (id, tenant, domain, audience) in rows {
        let keys: Vec<(String, String, String)> = sqlx::query_as(
            "SELECT kid, x, y FROM realm_keys WHERE realm_id = ? ORDER BY created_at DESC, kid",
        )
        .bind(&id)
        .fetch_all(&mut **tx)
        .await?;
        let revoked: Vec<(String, i64)> = sqlx::query_as(
            "SELECT user_id, revoked_at FROM realm_revocations WHERE realm_id = ? AND revoked_at > ? \
             ORDER BY user_id",
        )
        .bind(&id)
        .bind(clock::now().unix_timestamp() - crate::realm::zero_trust::REVOCATION_SECONDS)
        .fetch_all(&mut **tx)
        .await?;
        realms.push(crate::gateway::RealmRouting {
            id: uuid(&id)?,
            revoked: revoked
                .into_iter()
                .map(|(sub, at)| opngw_core::auth::SessionRevocation {
                    sub,
                    at: u64::try_from(at).unwrap_or_default(),
                })
                .collect(),
            tenant: uuid(&tenant)?,
            issuer: crate::realm::origin(&domain),
            domain,
            audience,
            keys: keys
                .into_iter()
                .map(|(kid, x, y)| opngw_core::auth::TokenKey { kid, x, y })
                .collect(),
        });
    }
    Ok(realms)
}

/// Infrastructure CA and registered nodes, for node-to-node mTLS.
async fn node_trust(tx: &mut Tx) -> StoreResult<Option<opngw_core::snapshot::NodeTrust>> {
    let infra: Option<Vec<u8>> =
        sqlx::query_scalar("SELECT cert_der FROM certificate_authorities WHERE id = 'infra'")
            .fetch_optional(&mut **tx)
            .await?;
    let Some(infra) = infra else { return Ok(None) };
    let nodes: Vec<(String, String, Option<String>, Option<String>)> = sqlx::query_as(
        "SELECT id, role, region, edge_endpoint FROM nodes \
         WHERE approved = 1 AND role IN ('edge', 'gateway') ORDER BY id",
    )
    .fetch_all(&mut **tx)
    .await?;
    let ids = |role: &str| {
        nodes
            .iter()
            .filter(|(_, r, _, _)| r == role)
            .map(|(id, ..)| id.clone())
            .collect()
    };
    let endpoints = nodes
        .iter()
        .filter_map(|(id, role, region, address)| {
            Some(opngw_core::snapshot::NodeEndpoint {
                id: id.clone(),
                role: opngw_core::NodeRole::parse(role)?,
                region: region.clone(),
                address: address.clone(),
            })
        })
        .collect();
    Ok(Some(opngw_core::snapshot::NodeTrust {
        ca_pem: opngw_pki::export::pem(&infra.into()),
        edges: ids("edge"),
        gateways: ids("gateway"),
        endpoints,
    }))
}

type AcmeSnapshot = (
    Vec<opngw_core::snapshot::ListenerCertificate>,
    Vec<opngw_core::snapshot::AcmeChallenge>,
    Vec<opngw_core::snapshot::AcmeTlsAlpnChallenge>,
);

/// Issued listener certificates and the challenges of running ACME orders.
async fn acme_snapshot(tx: &mut Tx) -> StoreResult<AcmeSnapshot> {
    let certs: Vec<(String, String, String)> = sqlx::query_as(
        "SELECT id, hosts, chain_pem FROM public_certificates WHERE chain_pem IS NOT NULL ORDER BY id",
    )
    .fetch_all(&mut **tx)
    .await?;
    let listener_certificates = certs
        .into_iter()
        .map(|(id, hosts, chain_pem)| {
            Ok(opngw_core::snapshot::ListenerCertificate {
                id,
                hosts: serde_json::from_str(&hosts)
                    .map_err(|e| StoreError::Corrupt(format!("hosts: {e}")))?,
                chain_pem,
            })
        })
        .collect::<StoreResult<Vec<_>>>()?;
    let challenges: Vec<(String, String)> =
        sqlx::query_as("SELECT token, key_authorization FROM acme_challenges WHERE kind = 'http-01' ORDER BY token")
            .fetch_all(&mut **tx)
            .await?;
    let acme_challenges = challenges
        .into_iter()
        .map(
            |(token, key_authorization)| opngw_core::snapshot::AcmeChallenge {
                token,
                key_authorization,
            },
        )
        .collect();
    let tls_alpn: Vec<(String, String)> = sqlx::query_as(
        "SELECT host, key_authorization FROM acme_challenges WHERE kind = 'tls-alpn-01' ORDER BY host",
    )
    .fetch_all(&mut **tx)
    .await?;
    let acme_tls_alpn = tls_alpn
        .into_iter()
        .map(
            |(host, key_authorization)| opngw_core::snapshot::AcmeTlsAlpnChallenge {
                host,
                key_authorization,
            },
        )
        .collect();
    Ok((listener_certificates, acme_challenges, acme_tls_alpn))
}

#[derive(FromRow)]
struct ApiKeyRow {
    id: String,
    tenant_id: String,
    name: String,
    sha256: String,
    scopes: String,
    created_at: String,
    created_by: String,
    expires_at: Option<String>,
}

impl ApiKeyRow {
    fn into_key(self) -> StoreResult<ApiKey> {
        Ok(ApiKey {
            id: self.id,
            tenant_id: uuid(&self.tenant_id)?,
            name: self.name,
            sha256: self.sha256,
            scopes: serde_json::from_str(&self.scopes)
                .map_err(|e| StoreError::Corrupt(e.to_string()))?,
            created_at: ts(&self.created_at)?,
            created_by: uuid(&self.created_by)?,
            expires_at: opt_ts(self.expires_at.as_deref())?,
        })
    }
}

#[derive(FromRow)]
struct DirectoryRow {
    id: String,
    tenant_id: String,
    name: String,
    issuer: String,
    jwks_uri: String,
    audiences: String,
    algorithms: String,
    updated_at: String,
    introspection_endpoint: Option<String>,
    introspection_client_id: Option<String>,
    introspection_secret_id: Option<String>,
}

impl DirectoryRow {
    fn into_directory(self) -> StoreResult<Directory> {
        let list = |text: &str| -> StoreResult<Vec<String>> {
            serde_json::from_str(text).map_err(|e| StoreError::Corrupt(e.to_string()))
        };
        Ok(Directory {
            id: uuid(&self.id)?,
            tenant_id: uuid(&self.tenant_id)?,
            audiences: list(&self.audiences)?,
            algorithms: list(&self.algorithms)?,
            name: self.name,
            issuer: self.issuer,
            jwks_uri: self.jwks_uri,
            updated_at: ts(&self.updated_at)?,
            introspection: match (
                self.introspection_endpoint,
                self.introspection_client_id,
                self.introspection_secret_id,
            ) {
                (Some(endpoint), Some(client_id), Some(secret_id)) => Some(Introspection {
                    endpoint,
                    client_id,
                    secret_id,
                }),
                _ => None,
            },
        })
    }
}

fn json<T: serde::Serialize>(value: &T) -> StoreResult<String> {
    serde_json::to_string(value).map_err(|e| StoreError::Corrupt(e.to_string()))
}

#[derive(FromRow)]
struct PoolRow {
    id: String,
    tenant_id: String,
    name: String,
    health_check: Option<String>,
    #[sqlx(try_from = "crate::store::db::Flag")]
    tls: bool,
    circuit_breaker: Option<String>,
    slow_start_ms: Option<i64>,
    protocol: String,
    updated_at: String,
}

/// Milliseconds as stored (route timeout, slow start; the API caps both at minutes).
fn millis(ms: Option<u64>) -> Option<i64> {
    ms.and_then(|t| i64::try_from(t).ok())
}

/// HTTP version of a pool as stored.
fn parse_protocol(text: &str) -> StoreResult<UpstreamProtocol> {
    match text {
        "http1" => Ok(UpstreamProtocol::Http1),
        "http2" => Ok(UpstreamProtocol::Http2),
        other => Err(StoreError::Corrupt(format!("pool protocol {other:?}"))),
    }
}

/// An optional JSON column.
fn parse_opt<T: serde::de::DeserializeOwned>(
    text: Option<&str>,
    what: &str,
) -> StoreResult<Option<T>> {
    text.map(serde_json::from_str)
        .transpose()
        .map_err(|e| StoreError::Corrupt(format!("{what}: {e}")))
}

/// Body limit as stored (SQLite integers are signed; the API caps it at 1 GiB).
fn body_limit(bytes: Option<u64>) -> Option<i64> {
    bytes.and_then(|b| i64::try_from(b).ok())
}

#[derive(FromRow)]
struct RouteRow {
    id: String,
    tenant_id: String,
    api_id: String,
    host: String,
    prefix: String,
    pool_id: String,
    #[sqlx(try_from = "crate::store::db::Flag")]
    strip_prefix: bool,
    access: String,
    rate_limits: String,
    quotas: String,
    max_body_bytes: Option<i64>,
    crs: Option<String>,
    version: String,
    timeout_ms: Option<i64>,
    retries: Option<String>,
    rewrite: Option<String>,
    cors: Option<String>,
    #[sqlx(try_from = "crate::store::db::Flag")]
    websockets: bool,
    waiting_room: Option<String>,
    cache: Option<String>,
    wasm_plugins: String,
    updated_at: String,
}

fn parse_draft(text: &str) -> StoreResult<Draft> {
    serde_json::from_str(text).map_err(|e| StoreError::Corrupt(format!("deployment draft: {e}")))
}

async fn insert_dns_declarations(
    tx: &mut Tx,
    tenant: Uuid,
    records: &[DnsDeclaration],
) -> StoreResult<()> {
    for record in records {
        sqlx::query(
            "INSERT INTO tenant_dns_declarations \
            (tenant_id, dns_provider_id, name, kind, content) VALUES (?, ?, ?, ?, ?)",
        )
        .bind(tenant.to_string())
        .bind(record.dns_provider_id.to_string())
        .bind(&record.name)
        .bind(&record.kind)
        .bind(&record.content)
        .execute(&mut **tx)
        .await
        .map_err(map_conflict)?;
    }
    Ok(())
}

fn health_json(hc: Option<&HealthCheckConfig>) -> StoreResult<Option<String>> {
    hc.map(|h| serde_json::to_string(h).map_err(|e| StoreError::Corrupt(e.to_string())))
        .transpose()
}

#[async_trait]
impl ConfigStore for SqliteStore {
    async fn pools(&self, tenant: Uuid) -> StoreResult<Vec<Pool>> {
        let rows: Vec<PoolRow> = sqlx::query_as(
            "SELECT id, tenant_id, name, health_check, tls, circuit_breaker, slow_start_ms, protocol, updated_at FROM target_pools \
             WHERE tenant_id = ? ORDER BY name",
        )
        .bind(tenant.to_string())
        .fetch_all(&self.pool)
        .await?;
        let mut pools = Vec::with_capacity(rows.len());
        for r in rows {
            let targets: Vec<String> = sqlx::query_scalar(
                "SELECT address FROM targets WHERE pool_id = ? ORDER BY position",
            )
            .bind(&r.id)
            .fetch_all(&self.pool)
            .await?;
            let health_check = r
                .health_check
                .as_deref()
                .map(serde_json::from_str)
                .transpose()
                .map_err(|e| StoreError::Corrupt(format!("health_check: {e}")))?;
            pools.push(Pool {
                id: uuid(&r.id)?,
                tenant_id: uuid(&r.tenant_id)?,
                name: r.name,
                targets,
                health_check,
                tls: r.tls,
                circuit_breaker: parse_opt(r.circuit_breaker.as_deref(), "circuit_breaker")?,
                slow_start_ms: r.slow_start_ms.and_then(|ms| u64::try_from(ms).ok()),
                protocol: parse_protocol(&r.protocol)?,
                updated_at: ts(&r.updated_at)?,
            });
        }
        Ok(pools)
    }

    async fn save_pool(&self, pool: &Pool, create: bool, audit: AuditEntry) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        let now = clock::format(pool.updated_at);
        let health = health_json(pool.health_check.as_ref())?;
        let breaker = pool.circuit_breaker.as_ref().map(json).transpose()?;
        if create {
            sqlx::query(
                "INSERT INTO target_pools (id, tenant_id, name, health_check, tls, circuit_breaker, slow_start_ms, \
                 protocol, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            )
            .bind(pool.id.to_string())
            .bind(pool.tenant_id.to_string())
            .bind(&pool.name)
            .bind(health)
            .bind(pool.tls)
            .bind(breaker)
            .bind(millis(pool.slow_start_ms))
            .bind(pool.protocol.as_str())
            .bind(&now)
            .bind(&now)
            .execute(&mut *tx)
            .await
            .map_err(map_conflict)?;
        } else {
            let n = sqlx::query(
                "UPDATE target_pools SET name = ?, health_check = ?, tls = ?, circuit_breaker = ?, slow_start_ms = ?, protocol = ?, \
                 updated_at = ? \
                 WHERE id = ? AND tenant_id = ?",
            )
            .bind(&pool.name)
            .bind(health)
            .bind(pool.tls)
            .bind(breaker)
            .bind(millis(pool.slow_start_ms))
            .bind(pool.protocol.as_str())
            .bind(&now)
            .bind(pool.id.to_string())
            .bind(pool.tenant_id.to_string())
            .execute(&mut *tx)
            .await
            .map_err(map_conflict)?
            .rows_affected();
            if n == 0 {
                return Err(StoreError::NotFound);
            }
            sqlx::query("DELETE FROM targets WHERE pool_id = ?")
                .bind(pool.id.to_string())
                .execute(&mut *tx)
                .await?;
        }
        for (position, address) in pool.targets.iter().enumerate() {
            sqlx::query("INSERT INTO targets (pool_id, address, position) VALUES (?, ?, ?)")
                .bind(pool.id.to_string())
                .bind(address)
                .bind(i64::try_from(position).unwrap_or(i64::MAX))
                .execute(&mut *tx)
                .await
                .map_err(map_conflict)?;
        }
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn delete_pool(&self, tenant: Uuid, id: Uuid, audit: AuditEntry) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        let used: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM routes WHERE pool_id = ?")
            .bind(id.to_string())
            .fetch_one(&mut *tx)
            .await?;
        if used > 0 {
            return Err(StoreError::Rejected("the pool is still used by routes"));
        }
        let n = sqlx::query("DELETE FROM target_pools WHERE id = ? AND tenant_id = ?")
            .bind(id.to_string())
            .bind(tenant.to_string())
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

    async fn apis(&self, tenant: Uuid) -> StoreResult<Vec<Api>> {
        let rows: Vec<(String, String, String, Option<String>, String, String)> = sqlx::query_as(
            "SELECT id, tenant_id, name, schema, created_at, versions FROM apis WHERE tenant_id = ? \
             ORDER BY name",
        )
        .bind(tenant.to_string())
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter()
            .map(|(id, tenant_id, name, schema, created_at, versions)| {
                Ok(Api {
                    id: uuid(&id)?,
                    tenant_id: uuid(&tenant_id)?,
                    name,
                    schema: schema
                        .map(|s| serde_json::from_str(&s))
                        .transpose()
                        .map_err(|e| StoreError::Corrupt(format!("api schema: {e}")))?,
                    versions: serde_json::from_str(&versions)
                        .map_err(|e| StoreError::Corrupt(format!("api versions: {e}")))?,
                    created_at: ts(&created_at)?,
                })
            })
            .collect()
    }

    async fn create_api(&self, api: &Api, audit: AuditEntry) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        insert_api(&mut tx, api).await?;
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn set_api_schema(
        &self,
        tenant: Uuid,
        id: Uuid,
        schema: Option<&crate::gateway::ApiSchema>,
        audit: AuditEntry,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        let n = sqlx::query("UPDATE apis SET schema = ? WHERE id = ? AND tenant_id = ?")
            .bind(schema.map(json).transpose()?)
            .bind(id.to_string())
            .bind(tenant.to_string())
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

    async fn set_api_versions(
        &self,
        tenant: Uuid,
        id: Uuid,
        versions: &[crate::gateway::ApiVersion],
        audit: AuditEntry,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        let n = sqlx::query("UPDATE apis SET versions = ? WHERE id = ? AND tenant_id = ?")
            .bind(json(&versions)?)
            .bind(id.to_string())
            .bind(tenant.to_string())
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

    async fn delete_api(&self, tenant: Uuid, id: Uuid, audit: AuditEntry) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        let n = sqlx::query("DELETE FROM apis WHERE id = ? AND tenant_id = ?")
            .bind(id.to_string())
            .bind(tenant.to_string())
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

    async fn import_api(
        &self,
        api: &Api,
        create: bool,
        routes: &[Route],
        audit: AuditEntry,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        if create {
            insert_api(&mut tx, api).await?;
        } else {
            let n = sqlx::query(
                "UPDATE apis SET schema = ?, versions = ? WHERE id = ? AND tenant_id = ?",
            )
            .bind(api.schema.as_ref().map(json).transpose()?)
            .bind(json(&api.versions)?)
            .bind(api.id.to_string())
            .bind(api.tenant_id.to_string())
            .execute(&mut *tx)
            .await?
            .rows_affected();
            if n == 0 {
                return Err(StoreError::NotFound);
            }
        }
        for route in routes {
            insert_route(&mut tx, route).await?;
            check_owned(&mut tx, route).await?;
        }
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn routes(&self, tenant: Uuid) -> StoreResult<Vec<Route>> {
        let rows: Vec<RouteRow> = sqlx::query_as(
            "SELECT id, tenant_id, api_id, host, prefix, pool_id, strip_prefix, access, rate_limits, quotas, max_body_bytes, version, \
             timeout_ms, retries, rewrite, cors, websockets, crs, waiting_room, cache, wasm_plugins, updated_at FROM routes \
             WHERE tenant_id = ? ORDER BY host, prefix",
        )
        .bind(tenant.to_string())
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter()
            .map(|r| {
                Ok(Route {
                    id: uuid(&r.id)?,
                    tenant_id: uuid(&r.tenant_id)?,
                    api_id: uuid(&r.api_id)?,
                    host: (!r.host.is_empty()).then_some(r.host),
                    prefix: r.prefix,
                    pool_id: uuid(&r.pool_id)?,
                    strip_prefix: r.strip_prefix,
                    access: serde_json::from_str(&r.access)
                        .map_err(|e| StoreError::Corrupt(format!("route access: {e}")))?,
                    rate_limits: serde_json::from_str(&r.rate_limits)
                        .map_err(|e| StoreError::Corrupt(format!("route rate limits: {e}")))?,
                    quotas: serde_json::from_str(&r.quotas)
                        .map_err(|e| StoreError::Corrupt(format!("route quotas: {e}")))?,
                    max_body_bytes: r.max_body_bytes.and_then(|b| u64::try_from(b).ok()),
                    crs: parse_opt(r.crs.as_deref(), "route CRS")?,
                    version: (!r.version.is_empty()).then_some(r.version),
                    timeout_ms: r.timeout_ms.and_then(|t| u64::try_from(t).ok()),
                    retries: parse_opt(r.retries.as_deref(), "route retries")?,
                    rewrite: parse_opt(r.rewrite.as_deref(), "route rewrite")?,
                    cors: parse_opt(r.cors.as_deref(), "route cors")?,
                    websockets: r.websockets,
                    waiting_room: parse_opt(r.waiting_room.as_deref(), "route waiting_room")?,
                    cache: parse_opt(r.cache.as_deref(), "route cache")?,
                    wasm_plugins: serde_json::from_str(&r.wasm_plugins)
                        .map_err(|e| StoreError::Corrupt(format!("route wasm_plugins: {e}")))?,
                    updated_at: ts(&r.updated_at)?,
                })
            })
            .collect()
    }

    async fn save_route(&self, route: &Route, create: bool, audit: AuditEntry) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        let now = clock::format(route.updated_at);
        let host = route.host.clone().unwrap_or_default();
        let access =
            serde_json::to_string(&route.access).map_err(|e| StoreError::Corrupt(e.to_string()))?;
        let rate_limits = serde_json::to_string(&route.rate_limits)
            .map_err(|e| StoreError::Corrupt(e.to_string()))?;
        let quotas = json(&route.quotas)?;
        let n = if create {
            insert_route(&mut tx, route).await?;
            1
        } else {
            sqlx::query(
                "UPDATE routes SET api_id = ?, host = ?, prefix = ?, pool_id = ?, strip_prefix = ?, access = ?, \
                 rate_limits = ?, quotas = ?, max_body_bytes = ?, updated_at = ?, version = ?, timeout_ms = ?, \
                 retries = ?, rewrite = ?, cors = ?, websockets = ?, waiting_room = ?, cache = ?, wasm_plugins = ? WHERE id = ? AND tenant_id = ?",
            )
            .bind(route.api_id.to_string())
            .bind(&host)
            .bind(&route.prefix)
            .bind(route.pool_id.to_string())
            .bind(route.strip_prefix)
            .bind(&access)
            .bind(&rate_limits)
            .bind(&quotas)
            .bind(body_limit(route.max_body_bytes))
            .bind(&now)
            .bind(route.version.as_deref().unwrap_or_default())
            .bind(millis(route.timeout_ms))
            .bind(route.retries.as_ref().map(json).transpose()?)
            .bind(route.rewrite.as_ref().map(json).transpose()?)
            .bind(route.cors.as_ref().map(json).transpose()?)
            .bind(route.websockets)
            .bind(route.waiting_room.as_ref().map(json).transpose()?)
            .bind(route.cache.as_ref().map(json).transpose()?)
            .bind(json(&route.wasm_plugins)?)
            .bind(route.id.to_string())
            .bind(route.tenant_id.to_string())
            .execute(&mut *tx)
            .await
            .map_err(map_conflict)?
            .rows_affected()
        };
        if n == 0 {
            return Err(StoreError::NotFound);
        }
        check_owned(&mut tx, route).await?;
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn set_route_crs(
        &self,
        tenant: Uuid,
        id: Uuid,
        crs: Option<&CrsConfig>,
        audit: AuditEntry,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        let rows =
            sqlx::query("UPDATE routes SET crs = ?, updated_at = ? WHERE id = ? AND tenant_id = ?")
                .bind(crs.map(json).transpose()?)
                .bind(clock::format(clock::now()))
                .bind(id.to_string())
                .bind(tenant.to_string())
                .execute(&mut *tx)
                .await?
                .rows_affected();
        if rows == 0 {
            return Err(StoreError::NotFound);
        }
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn delete_route(&self, tenant: Uuid, id: Uuid, audit: AuditEntry) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        let n = sqlx::query("DELETE FROM routes WHERE id = ? AND tenant_id = ?")
            .bind(id.to_string())
            .bind(tenant.to_string())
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

    async fn deploy(
        &self,
        tenant: Uuid,
        actor: Uuid,
        routing: &TenantRouting,
        draft: Option<&Draft>,
        build: &SnapshotBuilder,
        audit: AuditEntry,
    ) -> StoreResult<(Deployment, SignedSnapshot)> {
        // IMMEDIATE: take the write lock before reading the version counters.
        let mut tx = self.pool.begin_write().await?;
        let version: i64 =
            sqlx::query_scalar("SELECT COALESCE(MAX(version), 0) + 1 FROM config_versions")
                .fetch_one(&mut *tx)
                .await?;
        let revision: i64 = sqlx::query_scalar(
            "SELECT COALESCE(MAX(revision), 0) + 1 FROM tenant_deployments WHERE tenant_id = ?",
        )
        .bind(tenant.to_string())
        .fetch_one(&mut *tx)
        .await?;
        let config =
            serde_json::to_string(routing).map_err(|e| StoreError::Corrupt(e.to_string()))?;
        let draft = draft.map(json).transpose()?;
        let now = clock::now();
        sqlx::query(
            "INSERT INTO tenant_deployments (tenant_id, revision, config, draft, config_version, created_at, created_by) \
             VALUES (?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(tenant.to_string())
        .bind(revision)
        .bind(&config)
        .bind(&draft)
        .bind(version)
        .bind(clock::format(now))
        .bind(actor.to_string())
        .execute(&mut *tx)
        .await?;

        if let Some(draft) = draft {
            let draft: Draft = parse_draft(&draft)?;
            for record in &draft.dns {
                sqlx::query(
                    "INSERT INTO deployment_dns_declarations \
                    (tenant_id, revision, dns_provider_id, name, kind, content) \
                    VALUES (?, ?, ?, ?, ?, ?)",
                )
                .bind(tenant.to_string())
                .bind(revision)
                .bind(record.dns_provider_id.to_string())
                .bind(&record.name)
                .bind(&record.kind)
                .bind(&record.content)
                .execute(&mut *tx)
                .await
                .map_err(map_conflict)?;
            }
        }

        let input = snapshot_input(&mut tx).await?;
        let signed = build(u64::try_from(version).unwrap_or_default(), &input)
            .map_err(StoreError::Invalid)?;

        sqlx::query("INSERT INTO config_versions (version, snapshot, sha256, signature, created_at) VALUES (?, ?, ?, ?, ?)")
            .bind(version)
            .bind(&signed.bytes)
            .bind(&signed.sha256)
            .bind(&signed.signature)
            .bind(clock::format(now))
            .execute(&mut *tx)
            .await?;
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        let deployment = Deployment {
            revision,
            config_version: version,
            created_at: now,
            created_by: actor,
            routes: routing.routes.len(),
        };
        Ok((deployment, signed))
    }

    async fn rules(&self, tenant: Uuid) -> StoreResult<Vec<Rule>> {
        super::firewall::rules(&self.pool, tenant).await
    }

    async fn save_rule(&self, rule: &Rule, create: bool, audit: AuditEntry) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        if create {
            super::firewall::insert_rule(&mut tx, rule).await?;
        } else {
            super::firewall::update_rule(&mut tx, rule).await?;
        }
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn delete_rule(&self, tenant: Uuid, id: Uuid, audit: AuditEntry) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        super::firewall::delete(&mut tx, "firewall_rules", tenant, id).await?;
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn rule_lists(&self, tenant: Uuid) -> StoreResult<Vec<RuleList>> {
        super::firewall::lists(&self.pool, tenant).await
    }

    async fn save_rule_list(
        &self,
        list: &RuleList,
        create: bool,
        audit: AuditEntry,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        if create {
            super::firewall::insert_list(&mut tx, list).await?;
        } else {
            super::firewall::update_list(&mut tx, list).await?;
        }
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn delete_rule_list(&self, tenant: Uuid, id: Uuid, audit: AuditEntry) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        super::firewall::delete(&mut tx, "rule_lists", tenant, id).await?;
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn add_security_events(
        &self,
        node: Uuid,
        events: &[SecurityEvent],
    ) -> StoreResult<usize> {
        super::firewall::add_events(&self.pool, node, events).await
    }

    async fn add_traffic(
        &self,
        node: Uuid,
        entries: &[(String, TrafficEntry)],
    ) -> StoreResult<usize> {
        super::traffic::add(&self.pool, node, entries).await
    }

    async fn traffic(
        &self,
        tenant: Uuid,
        filter: &TrafficFilter,
    ) -> StoreResult<Vec<TrafficEntry>> {
        super::traffic::list(&self.pool, tenant, filter).await
    }

    async fn log_exports(&self, tenant: Uuid) -> StoreResult<Vec<crate::export::LogExport>> {
        super::export::list(&self.pool, tenant).await
    }

    async fn enabled_log_exports(&self) -> StoreResult<Vec<crate::export::LogExport>> {
        super::export::enabled(&self.pool).await
    }

    async fn create_log_export(
        &self,
        export: &crate::export::LogExport,
        audit: AuditEntry,
    ) -> StoreResult<crate::export::LogExport> {
        super::export::create(&self.pool, export, audit).await
    }

    async fn update_log_export(
        &self,
        export: &crate::export::LogExport,
        audit: AuditEntry,
    ) -> StoreResult<()> {
        super::export::update(&self.pool, export, audit).await
    }

    async fn delete_log_export(
        &self,
        tenant: Uuid,
        id: Uuid,
        audit: AuditEntry,
    ) -> StoreResult<()> {
        super::export::delete(&self.pool, tenant, id, audit).await
    }

    async fn record_log_export(
        &self,
        id: Uuid,
        cursors: &crate::export::Cursors,
        error: Option<&str>,
    ) -> StoreResult<()> {
        super::export::record(&self.pool, id, cursors, error).await
    }

    async fn traffic_after(
        &self,
        tenant: Uuid,
        after: i64,
        limit: i64,
    ) -> StoreResult<Vec<TrafficEntry>> {
        super::export::traffic_after(&self.pool, tenant, after, limit).await
    }

    async fn security_events_after(
        &self,
        tenant: Uuid,
        after: i64,
        limit: i64,
    ) -> StoreResult<Vec<SecurityEvent>> {
        super::export::security_events_after(&self.pool, tenant, after, limit).await
    }

    async fn retention(&self, tenant: Uuid) -> StoreResult<Retention> {
        super::retention::get(&self.pool, tenant).await
    }

    async fn set_retention(
        &self,
        tenant: Uuid,
        retention: &Retention,
        audit: AuditEntry,
    ) -> StoreResult<()> {
        super::retention::set(&self.pool, tenant, retention, audit).await
    }

    async fn browser_limits(&self, tenant: Uuid) -> StoreResult<crate::browser::BrowserLimits> {
        super::browser::get(&self.pool, tenant).await
    }

    async fn set_browser_limits(
        &self,
        tenant: Uuid,
        limits: &crate::browser::BrowserLimits,
        audit: AuditEntry,
    ) -> StoreResult<()> {
        super::browser::set(&self.pool, tenant, limits, audit).await
    }

    async fn browser_egress(
        &self,
        application: Uuid,
        environment: &str,
    ) -> StoreResult<Vec<String>> {
        super::browser::egress(&self.pool, application, environment).await
    }

    async fn set_browser_egress(
        &self,
        application: Uuid,
        environment: &str,
        networks: &[String],
        audit: AuditEntry,
    ) -> StoreResult<()> {
        super::browser::set_egress(&self.pool, (application, environment), networks, audit).await
    }

    async fn apply_retention(&self, now: OffsetDateTime) -> StoreResult<Vec<RetentionRun>> {
        super::retention::apply(&self.pool, now).await
    }

    async fn add_quota_usage(&self, entries: &[UsageCount]) -> StoreResult<Vec<UsageCount>> {
        super::firewall::add_usage(&self.pool, entries).await
    }

    async fn add_version_usage(&self, entries: &[VersionUsageCount]) -> StoreResult<()> {
        super::firewall::add_version_usage(&self.pool, entries).await
    }

    async fn version_usage(
        &self,
        tenant: Uuid,
        api: Uuid,
        since: &str,
    ) -> StoreResult<Vec<VersionUsageCount>> {
        super::firewall::version_usage(&self.pool, tenant, api, since).await
    }

    async fn add_tenant_usage(
        &self,
        entries: &[super::billing::TenantUsageCount],
    ) -> StoreResult<()> {
        super::billing::add_tenant_usage(&self.pool, entries).await
    }

    async fn turn_master(&self) -> StoreResult<Option<(String, Vec<u8>)>> {
        super::realtime::master(&self.pool).await
    }

    async fn ensure_turn_master(
        &self,
        secret_id: &str,
        sealed: &[u8],
    ) -> StoreResult<(String, Vec<u8>)> {
        super::realtime::ensure_master(&self.pool, secret_id, sealed).await
    }

    async fn turn_keys(
        &self,
        tenant: Uuid,
        offset: i64,
        limit: i64,
    ) -> StoreResult<(Vec<super::realtime::TurnKey>, i64)> {
        super::realtime::keys(&self.pool, tenant, offset, limit).await
    }

    async fn turn_key(&self, id: Uuid) -> StoreResult<Option<super::realtime::TurnKey>> {
        super::realtime::key(&self.pool, id).await
    }

    async fn environment_turn_key(
        &self,
        application: Uuid,
        environment: &str,
    ) -> StoreResult<Option<super::realtime::TurnKey>> {
        super::realtime::environment_key(&self.pool, application, environment).await
    }

    async fn create_turn_key(
        &self,
        key: &super::realtime::TurnKey,
        audit: Option<AuditEntry>,
    ) -> StoreResult<()> {
        super::realtime::create_key(&self.pool, key, audit).await
    }

    async fn rename_turn_key(
        &self,
        tenant: Uuid,
        id: Uuid,
        name: &str,
        audit: AuditEntry,
    ) -> StoreResult<()> {
        super::realtime::rename_key(&self.pool, (tenant, id), name, audit).await
    }

    async fn delete_turn_key(&self, tenant: Uuid, id: Uuid, audit: AuditEntry) -> StoreResult<()> {
        super::realtime::delete_key(&self.pool, (tenant, id), audit).await
    }

    async fn revoke_turn_credential(
        &self,
        key: Uuid,
        username: &str,
        expires: i64,
    ) -> StoreResult<()> {
        super::realtime::revoke(&self.pool, key, username, expires).await
    }

    async fn add_realtime_usage(
        &self,
        entries: &[super::realtime::RealtimeUsageCount],
    ) -> StoreResult<()> {
        super::realtime::add_usage(&self.pool, entries).await
    }

    async fn realtime_apps(
        &self,
        tenant: Uuid,
        offset: i64,
        limit: i64,
    ) -> StoreResult<(Vec<super::realtime::RealtimeApp>, i64)> {
        super::realtime::apps(&self.pool, tenant, offset, limit).await
    }

    async fn realtime_app(&self, id: Uuid) -> StoreResult<Option<super::realtime::RealtimeApp>> {
        super::realtime::app(&self.pool, id).await
    }

    async fn environment_realtime_app(
        &self,
        application: Uuid,
        environment: &str,
    ) -> StoreResult<Option<super::realtime::RealtimeApp>> {
        super::realtime::environment_app(&self.pool, application, environment).await
    }

    async fn create_realtime_app(
        &self,
        app: &super::realtime::RealtimeApp,
        audit: AuditEntry,
    ) -> StoreResult<()> {
        super::realtime::create_app(&self.pool, app, audit).await
    }

    async fn rename_realtime_app(
        &self,
        tenant: Uuid,
        id: Uuid,
        name: &str,
        audit: AuditEntry,
    ) -> StoreResult<()> {
        super::realtime::rename_app(&self.pool, (tenant, id), name, audit).await
    }

    async fn delete_realtime_app(
        &self,
        tenant: Uuid,
        id: Uuid,
        audit: AuditEntry,
    ) -> StoreResult<()> {
        super::realtime::delete_app(&self.pool, (tenant, id), audit).await
    }

    async fn ensure_kit_presets(&self, app: Uuid, tenant: Uuid) -> StoreResult<()> {
        super::realtime_kit::ensure_presets(&self.pool, app, tenant).await
    }

    async fn kit_meetings(
        &self,
        app: Uuid,
        offset: i64,
        limit: i64,
    ) -> StoreResult<(Vec<super::realtime_kit::Meeting>, i64)> {
        super::realtime_kit::meetings(&self.pool, app, offset, limit).await
    }

    async fn kit_meeting(&self, id: &str) -> StoreResult<Option<super::realtime_kit::Meeting>> {
        super::realtime_kit::meeting(&self.pool, id).await
    }

    async fn put_kit_meeting(
        &self,
        meeting: &super::realtime_kit::Meeting,
        audit: AuditEntry,
    ) -> StoreResult<()> {
        super::realtime_kit::put_meeting(&self.pool, meeting, audit).await
    }

    async fn kit_presets(&self, app: Uuid) -> StoreResult<Vec<super::realtime_kit::Preset>> {
        super::realtime_kit::presets(&self.pool, app).await
    }

    async fn put_kit_preset(
        &self,
        preset: &super::realtime_kit::Preset,
        audit: AuditEntry,
    ) -> StoreResult<()> {
        super::realtime_kit::put_preset(&self.pool, preset, audit).await
    }

    async fn delete_kit_preset(&self, app: Uuid, id: &str, audit: AuditEntry) -> StoreResult<bool> {
        super::realtime_kit::delete_preset(&self.pool, app, id, audit).await
    }

    async fn kit_participants(
        &self,
        meeting: &str,
        offset: i64,
        limit: i64,
    ) -> StoreResult<(Vec<super::realtime_kit::Participant>, i64)> {
        super::realtime_kit::participants(&self.pool, meeting, offset, limit).await
    }

    async fn kit_participant(
        &self,
        id: &str,
    ) -> StoreResult<Option<super::realtime_kit::Participant>> {
        super::realtime_kit::participant(&self.pool, id).await
    }

    async fn add_kit_participant(
        &self,
        participant: &super::realtime_kit::Participant,
    ) -> StoreResult<()> {
        super::realtime_kit::add_participant(&self.pool, participant).await
    }

    async fn bump_kit_token(&self, id: &str) -> StoreResult<Option<i64>> {
        super::realtime_kit::bump_token(&self.pool, id).await
    }

    async fn delete_kit_participant(&self, id: &str) -> StoreResult<bool> {
        super::realtime_kit::delete_participant(&self.pool, id).await
    }

    async fn realtime_usage(
        &self,
        tenant: Uuid,
        since: &str,
    ) -> StoreResult<Vec<super::realtime::RealtimeUsageDay>> {
        super::realtime::usage(&self.pool, tenant, since).await
    }

    async fn tenant_version_usage(
        &self,
        tenant: Uuid,
        since: &str,
    ) -> StoreResult<Vec<VersionUsageCount>> {
        super::firewall::tenant_version_usage(&self.pool, tenant, since).await
    }

    async fn tenant_quota_usage(&self, tenant: Uuid) -> StoreResult<Vec<UsageCount>> {
        super::firewall::tenant_quota_usage(&self.pool, tenant).await
    }

    async fn portal(&self, tenant: Uuid) -> StoreResult<Option<PortalSettings>> {
        #[derive(FromRow)]
        struct PortalRow {
            tenant_id: String,
            #[sqlx(try_from = "crate::store::db::Flag")]
            enabled: bool,
            title: String,
            description: String,
            #[sqlx(try_from = "crate::store::db::Flag")]
            public_docs: bool,
            #[sqlx(try_from = "crate::store::db::Flag")]
            self_service_keys: bool,
            allowed_scopes: String,
            max_keys_per_user: i64,
            default_key_ttl_days: i64,
            updated_at: String,
        }

        let row: Option<PortalRow> = sqlx::query_as(
            "SELECT tenant_id, enabled, title, description, public_docs, self_service_keys, \
             allowed_scopes, max_keys_per_user, default_key_ttl_days, updated_at \
             FROM developer_portals WHERE tenant_id = ?",
        )
        .bind(tenant.to_string())
        .fetch_optional(&self.pool)
        .await?;
        row.map(|r| {
            Ok(PortalSettings {
                tenant_id: uuid(&r.tenant_id)?,
                enabled: r.enabled,
                title: r.title,
                description: r.description,
                public_docs: r.public_docs,
                self_service_keys: r.self_service_keys,
                allowed_scopes: serde_json::from_str(&r.allowed_scopes)
                    .map_err(|e| StoreError::Corrupt(format!("portal allowed_scopes: {e}")))?,
                max_keys_per_user: u32::try_from(r.max_keys_per_user).unwrap_or(5),
                default_key_ttl_days: u32::try_from(r.default_key_ttl_days).unwrap_or(90),
                updated_at: ts(&r.updated_at)?,
            })
        })
        .transpose()
    }

    async fn save_portal(&self, portal: &PortalSettings, audit: AuditEntry) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        let now = clock::format(portal.updated_at);
        let scopes = json(&portal.allowed_scopes)?;
        sqlx::query(
            "INSERT INTO developer_portals \
             (tenant_id, enabled, title, description, public_docs, self_service_keys, \
              allowed_scopes, max_keys_per_user, default_key_ttl_days, updated_at) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?) \
             ON CONFLICT (tenant_id) DO UPDATE SET \
              enabled = excluded.enabled, \
              title = excluded.title, \
              description = excluded.description, \
              public_docs = excluded.public_docs, \
              self_service_keys = excluded.self_service_keys, \
              allowed_scopes = excluded.allowed_scopes, \
              max_keys_per_user = excluded.max_keys_per_user, \
              default_key_ttl_days = excluded.default_key_ttl_days, \
              updated_at = excluded.updated_at",
        )
        .bind(portal.tenant_id.to_string())
        .bind(portal.enabled)
        .bind(&portal.title)
        .bind(&portal.description)
        .bind(portal.public_docs)
        .bind(portal.self_service_keys)
        .bind(&scopes)
        .bind(i64::from(portal.max_keys_per_user))
        .bind(i64::from(portal.default_key_ttl_days))
        .bind(&now)
        .execute(&mut *tx)
        .await?;
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn security_events(
        &self,
        tenant: Uuid,
        filter: &EventFilter,
    ) -> StoreResult<Vec<SecurityEvent>> {
        super::firewall::events(&self.pool, tenant, filter).await
    }

    async fn waf_settings(&self, tenant: Uuid) -> StoreResult<Option<WafSettings>> {
        super::firewall::waf(&self.pool, tenant).await
    }

    async fn save_waf_settings(
        &self,
        tenant: Uuid,
        waf: &WafSettings,
        audit: AuditEntry,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        super::firewall::set_waf(&mut tx, &tenant.to_string(), Some(waf)).await?;
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn draft(&self, tenant: Uuid) -> StoreResult<Draft> {
        Ok(Draft {
            apis: self.apis(tenant).await?,
            pools: self.pools(tenant).await?,
            routes: self.routes(tenant).await?,
            rules: self.rules(tenant).await?,
            lists: self.rule_lists(tenant).await?,
            waf: self.waf_settings(tenant).await?,
            dns: self.dns_declarations(tenant).await?,
        })
    }

    async fn dns_declarations(&self, tenant: Uuid) -> StoreResult<Vec<DnsDeclaration>> {
        let rows: Vec<(String, String, String, String)> = sqlx::query_as(
            "SELECT dns_provider_id, name, kind, content FROM tenant_dns_declarations \
             WHERE tenant_id = ? ORDER BY name, kind",
        )
        .bind(tenant.to_string())
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter()
            .map(|(provider, name, kind, content)| {
                Ok(DnsDeclaration {
                    dns_provider_id: uuid(&provider)?,
                    name,
                    kind,
                    content,
                })
            })
            .collect()
    }

    async fn deployment_dns_declarations(
        &self,
        tenant: Uuid,
        revision: i64,
    ) -> StoreResult<Vec<DnsDeclaration>> {
        let rows: Vec<(String, String, String, String)> = sqlx::query_as(
            "SELECT dns_provider_id, name, kind, content FROM deployment_dns_declarations \
             WHERE tenant_id = ? AND revision = ? ORDER BY name, kind",
        )
        .bind(tenant.to_string())
        .bind(revision)
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter()
            .map(|(provider, name, kind, content)| {
                Ok(DnsDeclaration {
                    dns_provider_id: uuid(&provider)?,
                    name,
                    kind,
                    content,
                })
            })
            .collect()
    }

    async fn save_dns_declarations(
        &self,
        tenant: Uuid,
        declarations: &[DnsDeclaration],
        audit: AuditEntry,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        sqlx::query("DELETE FROM tenant_dns_declarations WHERE tenant_id = ?")
            .bind(tenant.to_string())
            .execute(&mut *tx)
            .await?;
        insert_dns_declarations(&mut tx, tenant, declarations).await?;
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn deployed_draft(&self, tenant: Uuid) -> StoreResult<Option<(i64, Option<Draft>)>> {
        let row: Option<(i64, Option<String>)> = sqlx::query_as(
            "SELECT revision, draft FROM tenant_deployments WHERE tenant_id = ? ORDER BY revision DESC LIMIT 1",
        )
        .bind(tenant.to_string())
        .fetch_optional(&self.pool)
        .await?;
        row.map(|(revision, draft)| Ok((revision, draft.as_deref().map(parse_draft).transpose()?)))
            .transpose()
    }

    async fn deployment_draft(&self, tenant: Uuid, revision: i64) -> StoreResult<Option<Draft>> {
        let draft: Option<Option<String>> = sqlx::query_scalar(
            "SELECT draft FROM tenant_deployments WHERE tenant_id = ? AND revision = ?",
        )
        .bind(tenant.to_string())
        .bind(revision)
        .fetch_optional(&self.pool)
        .await?;
        draft.flatten().as_deref().map(parse_draft).transpose()
    }

    async fn replace_draft(
        &self,
        tenant: Uuid,
        draft: &Draft,
        audit: AuditEntry,
    ) -> StoreResult<()> {
        let t = tenant.to_string();
        let mut tx = self.pool.begin_write().await?;
        sqlx::query("DELETE FROM tenant_dns_declarations WHERE tenant_id = ?")
            .bind(&t)
            .execute(&mut *tx)
            .await?;
        insert_dns_declarations(&mut tx, tenant, &draft.dns).await?;
        super::firewall::clear(&mut tx, &t).await?;
        for rule in &draft.rules {
            super::firewall::insert_rule(&mut tx, rule).await?;
        }
        for list in &draft.lists {
            super::firewall::insert_list(&mut tx, list).await?;
        }
        super::firewall::set_waf(&mut tx, &t, draft.waf.as_ref()).await?;
        // Routes reference APIs and pools, so they go first and come back last.
        sqlx::query("DELETE FROM routes WHERE tenant_id = ?")
            .bind(&t)
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM target_pools WHERE tenant_id = ?")
            .bind(&t)
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM apis WHERE tenant_id = ?")
            .bind(&t)
            .execute(&mut *tx)
            .await?;
        for api in &draft.apis {
            insert_api(&mut tx, api).await?;
        }
        for pool in &draft.pools {
            let at = clock::format(pool.updated_at);
            sqlx::query(
                "INSERT INTO target_pools (id, tenant_id, name, health_check, tls, circuit_breaker, slow_start_ms, \
                 protocol, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            )
            .bind(pool.id.to_string())
            .bind(&t)
            .bind(&pool.name)
            .bind(health_json(pool.health_check.as_ref())?)
            .bind(pool.tls)
            .bind(pool.circuit_breaker.as_ref().map(json).transpose()?)
            .bind(millis(pool.slow_start_ms))
            .bind(pool.protocol.as_str())
            .bind(&at)
            .bind(&at)
            .execute(&mut *tx)
            .await?;
            for (position, address) in pool.targets.iter().enumerate() {
                sqlx::query("INSERT INTO targets (pool_id, address, position) VALUES (?, ?, ?)")
                    .bind(pool.id.to_string())
                    .bind(address)
                    .bind(i64::try_from(position).unwrap_or(i64::MAX))
                    .execute(&mut *tx)
                    .await?;
            }
        }
        for route in &draft.routes {
            insert_route(&mut tx, route).await?;
        }
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn deployments(&self, tenant: Uuid) -> StoreResult<Vec<Deployment>> {
        let rows: Vec<(i64, i64, String, String, String)> = sqlx::query_as(
            "SELECT revision, config_version, created_at, created_by, config FROM tenant_deployments \
             WHERE tenant_id = ? ORDER BY revision DESC",
        )
        .bind(tenant.to_string())
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter()
            .map(
                |(revision, config_version, created_at, created_by, config)| {
                    let routes = serde_json::from_str::<TenantRouting>(&config)
                        .map_or(0, |c| c.routes.len());
                    Ok(Deployment {
                        revision,
                        config_version,
                        created_at: ts(&created_at)?,
                        created_by: uuid(&created_by)?,
                        routes,
                    })
                },
            )
            .collect()
    }

    async fn deployment_config(
        &self,
        tenant: Uuid,
        revision: i64,
    ) -> StoreResult<Option<TenantRouting>> {
        let config: Option<String> = sqlx::query_scalar(
            "SELECT config FROM tenant_deployments WHERE tenant_id = ? AND revision = ?",
        )
        .bind(tenant.to_string())
        .bind(revision)
        .fetch_optional(&self.pool)
        .await?;
        config
            .map(|c| serde_json::from_str(&c).map_err(|e| StoreError::Corrupt(e.to_string())))
            .transpose()
    }

    async fn latest_snapshot(&self) -> StoreResult<Option<SignedSnapshot>> {
        let row: Option<(i64, Vec<u8>, Vec<u8>, Vec<u8>)> = sqlx::query_as(
            "SELECT version, snapshot, sha256, signature FROM config_versions ORDER BY version DESC LIMIT 1",
        )
        .fetch_optional(&self.pool)
        .await?;
        Ok(
            row.map(|(version, bytes, sha256, signature)| SignedSnapshot {
                version: u64::try_from(version).unwrap_or_default(),
                bytes,
                sha256,
                signature,
            }),
        )
    }

    async fn nodes(&self) -> StoreResult<Vec<Node>> {
        let rows: Vec<NodeRow> = sqlx::query_as(concat!(
            "SELECT ",
            node_columns!(),
            " FROM nodes ORDER BY name"
        ))
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter().map(NodeRow::into_node).collect()
    }

    async fn create_node(
        &self,
        node: &Node,
        token_hash: &[u8],
        audit: AuditEntry,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        sqlx::query(
            "INSERT INTO nodes (id, name, role, token_hash, created_at, token_issued_at, region) \
             VALUES (?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(node.id.to_string())
        .bind(&node.name)
        .bind(node.role.as_str())
        .bind(token_hash)
        .bind(clock::format(node.created_at))
        .bind(clock::format(node.token_issued_at))
        .bind(node.region.as_deref())
        .execute(&mut *tx)
        .await
        .map_err(map_conflict)?;
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn delete_node(&self, id: Uuid, audit: AuditEntry) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        let n = sqlx::query("DELETE FROM nodes WHERE id = ?")
            .bind(id.to_string())
            .execute(&mut *tx)
            .await?
            .rows_affected();
        if n == 0 {
            return Err(StoreError::NotFound);
        }
        for statement in [
            "DELETE FROM runner_workloads WHERE node_id = ?",
            "DELETE FROM runner_containers WHERE node_id = ?",
        ] {
            sqlx::query(statement)
                .bind(id.to_string())
                .execute(&mut *tx)
                .await?;
        }
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn node(&self, id: Uuid) -> StoreResult<Option<Node>> {
        let row: Option<NodeRow> = sqlx::query_as(concat!(
            "SELECT ",
            node_columns!(),
            " FROM nodes WHERE id = ?"
        ))
        .bind(id.to_string())
        .fetch_optional(&self.pool)
        .await?;
        row.map(NodeRow::into_node).transpose()
    }

    async fn node_by_token(&self, token_hash: &[u8]) -> StoreResult<Option<Node>> {
        super::nodes::by_token(&self.pool, token_hash).await
    }

    async fn node_alive(&self, id: Uuid) -> StoreResult<()> {
        sqlx::query("UPDATE nodes SET last_seen_at = ? WHERE id = ?")
            .bind(clock::format(clock::now()))
            .bind(id.to_string())
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    async fn node_synced(&self, id: Uuid, version: u64) -> StoreResult<()> {
        sqlx::query(
            "UPDATE nodes SET last_seen_at = ?, reported_version = ?, report_ok = 1, \
             report_error = NULL WHERE id = ?",
        )
        .bind(clock::format(clock::now()))
        .bind(i64::try_from(version).unwrap_or(i64::MAX))
        .bind(id.to_string())
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn node_seen(&self, id: Uuid, software_version: &str) -> StoreResult<()> {
        sqlx::query("UPDATE nodes SET last_seen_at = ?, software_version = ? WHERE id = ?")
            .bind(clock::format(clock::now()))
            .bind(software_version)
            .bind(id.to_string())
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    async fn node_report(
        &self,
        id: Uuid,
        version: i64,
        sha256: &[u8],
        ok: bool,
        error: Option<&str>,
    ) -> StoreResult<()> {
        sqlx::query(
            "UPDATE nodes SET last_seen_at = ?, reported_version = ?, reported_sha256 = ?, report_ok = ?, \
             report_error = ? WHERE id = ?",
        )
        .bind(clock::format(clock::now()))
        .bind(version)
        .bind(sha256)
        .bind(ok)
        .bind(error)
        .bind(id.to_string())
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn gateways_activated(&self, since: OffsetDateTime) -> StoreResult<Option<i64>> {
        let (count, version, ok): (i64, Option<i64>, Option<i64>) = sqlx::query_as(
            "SELECT COUNT(*), MIN(reported_version), MIN(COALESCE(report_ok, 0)) FROM nodes \
             WHERE role = 'gateway' AND last_seen_at >= ?",
        )
        .bind(clock::format(since))
        .fetch_one(&self.pool)
        .await?;
        Ok(match (count, version, ok) {
            (0, _, _) => Some(0),
            (_, Some(version), Some(1)) => Some(version),
            _ => None,
        })
    }

    async fn config_snapshot(&self, version: i64) -> StoreResult<Option<Vec<u8>>> {
        Ok(
            sqlx::query_scalar("SELECT snapshot FROM config_versions WHERE version = ?")
                .bind(version)
                .fetch_optional(&self.pool)
                .await?,
        )
    }

    async fn set_node_identity_keys(&self, id: Uuid, keys: &[IdentityKey]) -> StoreResult<bool> {
        let keys = json(&keys)?;
        let n =
            sqlx::query("UPDATE nodes SET identity_keys = ? WHERE id = ? AND identity_keys != ?")
                .bind(&keys)
                .bind(id.to_string())
                .bind(&keys)
                .execute(&self.pool)
                .await?
                .rows_affected();
        Ok(n > 0)
    }

    async fn set_node_endpoint(&self, id: Uuid, address: Option<&str>) -> StoreResult<bool> {
        let n = sqlx::query(
            "UPDATE nodes SET edge_endpoint = ? WHERE id = ? AND edge_endpoint IS DISTINCT FROM ?",
        )
        .bind(address)
        .bind(id.to_string())
        .bind(address)
        .execute(&self.pool)
        .await?
        .rows_affected();
        Ok(n > 0)
    }

    async fn setup_keys(&self) -> StoreResult<Vec<SetupKey>> {
        super::nodes::setup_keys(&self.pool).await
    }

    async fn create_setup_key(
        &self,
        key: &SetupKey,
        secret_hash: &[u8],
        audit: AuditEntry,
    ) -> StoreResult<()> {
        super::nodes::create_setup_key(&self.pool, key, secret_hash, audit).await
    }

    async fn setup_key_exists(&self, secret_hash: &[u8]) -> StoreResult<bool> {
        Ok(sqlx::query_scalar::<_, crate::store::db::Flag>(
            "SELECT EXISTS (SELECT 1 FROM setup_keys WHERE secret_hash = ?)",
        )
        .bind(secret_hash)
        .fetch_one(&self.pool)
        .await?
        .0)
    }

    async fn revoke_setup_key(&self, id: Uuid, audit: AuditEntry) -> StoreResult<()> {
        super::nodes::revoke_setup_key(&self.pool, id, audit).await
    }

    async fn join_node(
        &self,
        secret_hash: &[u8],
        name: &str,
        token_hash: &[u8],
    ) -> StoreResult<Option<Node>> {
        super::nodes::join(&self.pool, secret_hash, name, token_hash).await
    }

    async fn approve_node(&self, id: Uuid, audit: AuditEntry) -> StoreResult<()> {
        super::nodes::flag(
            &self.pool,
            id,
            "UPDATE nodes SET approved = 1 WHERE id = ?",
            audit,
        )
        .await
    }

    async fn request_rotation(&self, id: Uuid, audit: AuditEntry) -> StoreResult<()> {
        super::nodes::flag(
            &self.pool,
            id,
            "UPDATE nodes SET rotate_requested = 1 WHERE id = ?",
            audit,
        )
        .await
    }

    async fn rotate_node_token(&self, id: Uuid, next_hash: &[u8]) -> StoreResult<()> {
        sqlx::query("UPDATE nodes SET next_token_hash = ?, rotate_requested = 0 WHERE id = ?")
            .bind(next_hash)
            .bind(id.to_string())
            .execute(&self.pool)
            .await
            .map_err(map_conflict)?;
        Ok(())
    }

    async fn publish(
        &self,
        build: &SnapshotBuilder,
        audit: Option<AuditEntry>,
    ) -> StoreResult<SignedSnapshot> {
        let mut tx = self.pool.begin_write().await?;
        let version: i64 =
            sqlx::query_scalar("SELECT COALESCE(MAX(version), 0) + 1 FROM config_versions")
                .fetch_one(&mut *tx)
                .await?;
        let input = snapshot_input(&mut tx).await?;
        let signed = build(u64::try_from(version).unwrap_or_default(), &input)
            .map_err(StoreError::Invalid)?;
        sqlx::query("INSERT INTO config_versions (version, snapshot, sha256, signature, created_at) VALUES (?, ?, ?, ?, ?)")
            .bind(version)
            .bind(&signed.bytes)
            .bind(&signed.sha256)
            .bind(&signed.signature)
            .bind(clock::format(clock::now()))
            .execute(&mut *tx)
            .await?;
        if let Some(audit) = audit {
            append_audit(&mut tx, audit).await?;
        }
        tx.commit().await?;
        Ok(signed)
    }

    async fn api_keys(&self, tenant: Uuid) -> StoreResult<Vec<ApiKey>> {
        let rows: Vec<ApiKeyRow> = sqlx::query_as(
            "SELECT id, tenant_id, name, sha256, scopes, created_at, created_by, expires_at FROM api_keys \
             WHERE tenant_id = ? ORDER BY created_at",
        )
        .bind(tenant.to_string())
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter().map(ApiKeyRow::into_key).collect()
    }

    async fn create_api_key(&self, key: &ApiKey, audit: AuditEntry) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        sqlx::query(
            "INSERT INTO api_keys (id, tenant_id, name, sha256, scopes, created_at, created_by, expires_at) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(&key.id)
        .bind(key.tenant_id.to_string())
        .bind(&key.name)
        .bind(&key.sha256)
        .bind(json(&key.scopes)?)
        .bind(clock::format(key.created_at))
        .bind(key.created_by.to_string())
        .bind(key.expires_at.map(clock::format))
        .execute(&mut *tx)
        .await
        .map_err(map_conflict)?;
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn expire_api_key(
        &self,
        tenant: Uuid,
        id: &str,
        at: OffsetDateTime,
        audit: AuditEntry,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        let at = clock::format(at);
        let n = sqlx::query(
            "UPDATE api_keys SET expires_at = ? WHERE id = ? AND tenant_id = ? AND (expires_at IS NULL OR expires_at > ?)",
        )
        .bind(&at)
        .bind(id)
        .bind(tenant.to_string())
        .bind(&at)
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

    async fn delete_api_key(&self, tenant: Uuid, id: &str, audit: AuditEntry) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        let n = sqlx::query("DELETE FROM api_keys WHERE id = ? AND tenant_id = ?")
            .bind(id)
            .bind(tenant.to_string())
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

    async fn directories(&self, tenant: Uuid) -> StoreResult<Vec<Directory>> {
        let rows: Vec<DirectoryRow> = sqlx::query_as(
            "SELECT id, tenant_id, name, issuer, jwks_uri, audiences, algorithms, updated_at, introspection_endpoint, \
             introspection_client_id, introspection_secret_id FROM directories \
             WHERE tenant_id = ? ORDER BY name",
        )
        .bind(tenant.to_string())
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter().map(DirectoryRow::into_directory).collect()
    }

    async fn save_directory(
        &self,
        d: &Directory,
        sealed_secret: Option<&[u8]>,
        create: bool,
        audit: AuditEntry,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        let introspection = d.introspection.as_ref();
        let now = clock::format(d.updated_at);
        let result = if create {
            sqlx::query(
                "INSERT INTO directories (id, tenant_id, name, issuer, jwks_uri, audiences, algorithms, created_at, updated_at) \
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            )
            .bind(d.id.to_string())
            .bind(d.tenant_id.to_string())
            .bind(&d.name)
            .bind(&d.issuer)
            .bind(&d.jwks_uri)
            .bind(json(&d.audiences)?)
            .bind(json(&d.algorithms)?)
            .bind(&now)
            .bind(&now)
            .execute(&mut *tx)
            .await
        } else {
            sqlx::query(
                "UPDATE directories SET name = ?, issuer = ?, jwks_uri = ?, audiences = ?, algorithms = ?, updated_at = ? \
                 WHERE id = ? AND tenant_id = ?",
            )
            .bind(&d.name)
            .bind(&d.issuer)
            .bind(&d.jwks_uri)
            .bind(json(&d.audiences)?)
            .bind(json(&d.algorithms)?)
            .bind(&now)
            .bind(d.id.to_string())
            .bind(d.tenant_id.to_string())
            .execute(&mut *tx)
            .await
        };
        if result.map_err(map_conflict)?.rows_affected() == 0 {
            return Err(StoreError::NotFound);
        }
        sqlx::query(
            "UPDATE directories SET introspection_endpoint = ?, introspection_client_id = ?, introspection_secret_id = ?, \
             sealed_introspection_secret = CASE WHEN ?4 IS NULL THEN NULL ELSE COALESCE(?5, sealed_introspection_secret) END \
             WHERE id = ?6",
        )
        .bind(introspection.map(|i| i.endpoint.as_str()))
        .bind(introspection.map(|i| i.client_id.as_str()))
        .bind(introspection.map(|i| i.secret_id.as_str()))
        .bind(introspection.map(|i| i.secret_id.as_str()))
        .bind(sealed_secret)
        .bind(d.id.to_string())
        .execute(&mut *tx)
        .await?;
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn introspection_secret(&self, secret_id: &str) -> StoreResult<Option<Vec<u8>>> {
        Ok(sqlx::query_scalar(
            "SELECT sealed_introspection_secret FROM directories WHERE introspection_secret_id = ?",
        )
        .bind(secret_id)
        .fetch_optional(&self.pool)
        .await?
        .flatten())
    }

    async fn delete_directory(&self, tenant: Uuid, id: Uuid, audit: AuditEntry) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        let id_text = id.to_string();
        // Draft routes and the newest deployed revision must not reference the directory.
        let pattern = format!("%\"{id_text}\"%");
        let used: i64 = sqlx::query_scalar(
            "SELECT (SELECT COUNT(*) FROM routes WHERE tenant_id = ? AND access LIKE ?) + \
                    (SELECT COUNT(*) FROM tenant_deployments d WHERE d.tenant_id = ? AND d.config LIKE ? \
                     AND d.revision = (SELECT MAX(revision) FROM tenant_deployments WHERE tenant_id = d.tenant_id))",
        )
        .bind(tenant.to_string())
        .bind(&pattern)
        .bind(tenant.to_string())
        .bind(&pattern)
        .fetch_one(&mut *tx)
        .await?;
        if used > 0 {
            return Err(StoreError::Rejected(
                "the directory is still used by routes",
            ));
        }
        let n = sqlx::query("DELETE FROM directories WHERE id = ? AND tenant_id = ?")
            .bind(&id_text)
            .bind(tenant.to_string())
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

    async fn dns_zones(&self, tenant: Uuid) -> StoreResult<Vec<DnsZone>> {
        let zones: Vec<DnsZoneRow> = sqlx::query_as(
            "SELECT id, tenant_id, name, ttl, soa_serial, soa_mname, soa_rname, \
                    dnssec_key_tag, dnssec_public_key, dnssec_ds_record, dnssec_sealed_key, \
                    created_at, updated_at \
             FROM dns_zones WHERE tenant_id = ? ORDER BY name",
        )
        .bind(tenant.to_string())
        .fetch_all(&self.pool)
        .await?;
        let records: Vec<DnsRecordRow> = sqlx::query_as(
            "SELECT r.id, r.zone_id, r.name, r.rtype, r.ttl, r.values_json, r.health_pool, r.updated_at \
             FROM dns_records r JOIN dns_zones z ON z.id = r.zone_id \
             WHERE z.tenant_id = ? ORDER BY r.name, r.rtype",
        )
        .bind(tenant.to_string())
        .fetch_all(&self.pool)
        .await?;
        let mut by_zone: std::collections::HashMap<Uuid, Vec<DnsRecord>> =
            std::collections::HashMap::new();
        for row in records {
            let rec = row.into_record()?;
            by_zone.entry(rec.zone_id).or_default().push(rec);
        }
        zones
            .into_iter()
            .map(|row| {
                let id = uuid(&row.id)?;
                let recs = by_zone.remove(&id).unwrap_or_default();
                row.into_zone(recs)
            })
            .collect()
    }

    async fn dns_zone(&self, tenant: Uuid, id: Uuid) -> StoreResult<Option<DnsZone>> {
        let Some(row) = sqlx::query_as::<_, DnsZoneRow>(
            "SELECT id, tenant_id, name, ttl, soa_serial, soa_mname, soa_rname, \
                    dnssec_key_tag, dnssec_public_key, dnssec_ds_record, dnssec_sealed_key, \
                    created_at, updated_at \
             FROM dns_zones WHERE id = ? AND tenant_id = ?",
        )
        .bind(id.to_string())
        .bind(tenant.to_string())
        .fetch_optional(&self.pool)
        .await?
        else {
            return Ok(None);
        };
        let rec_rows: Vec<DnsRecordRow> = sqlx::query_as(
            "SELECT id, zone_id, name, rtype, ttl, values_json, health_pool, updated_at \
             FROM dns_records WHERE zone_id = ? ORDER BY name, rtype",
        )
        .bind(id.to_string())
        .fetch_all(&self.pool)
        .await?;
        let recs = rec_rows
            .into_iter()
            .map(DnsRecordRow::into_record)
            .collect::<StoreResult<Vec<_>>>()?;
        Ok(Some(row.into_zone(recs)?))
    }

    async fn create_dns_zone(
        &self,
        zone: &DnsZone,
        sealed_dnssec_key: Option<&[u8]>,
        audit: AuditEntry,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        sqlx::query(
            "INSERT INTO dns_zones \
             (id, tenant_id, name, ttl, soa_serial, soa_mname, soa_rname, \
              dnssec_key_tag, dnssec_public_key, dnssec_ds_record, dnssec_sealed_key, \
              created_at, updated_at) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(zone.id.to_string())
        .bind(zone.tenant_id.to_string())
        .bind(&zone.name)
        .bind(i64::from(zone.ttl))
        .bind(i64::from(zone.soa_serial))
        .bind(&zone.soa_mname)
        .bind(&zone.soa_rname)
        .bind(zone.dnssec.as_ref().map(|d| i64::from(d.key_tag)))
        .bind(zone.dnssec.as_ref().map(|d| d.public_key.as_str()))
        .bind(zone.dnssec.as_ref().map(|d| d.ds_record.as_str()))
        .bind(sealed_dnssec_key)
        .bind(clock::format(zone.created_at))
        .bind(clock::format(zone.updated_at))
        .execute(&mut *tx)
        .await
        .map_err(map_conflict)?;
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn delete_dns_zone(&self, tenant: Uuid, id: Uuid, audit: AuditEntry) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        let n = sqlx::query("DELETE FROM dns_zones WHERE id = ? AND tenant_id = ?")
            .bind(id.to_string())
            .bind(tenant.to_string())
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

    async fn save_dns_record(
        &self,
        tenant: Uuid,
        record: &DnsRecord,
        create: bool,
        audit: AuditEntry,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        let now = clock::format(record.updated_at);
        let owned = sqlx::query(
            "UPDATE dns_zones SET soa_serial = soa_serial + 1, updated_at = ? \
             WHERE id = ? AND tenant_id = ?",
        )
        .bind(&now)
        .bind(record.zone_id.to_string())
        .bind(tenant.to_string())
        .execute(&mut *tx)
        .await?
        .rows_affected();
        if owned == 0 {
            return Err(StoreError::NotFound);
        }
        let values_json = json(&record.values)?;
        let res = if create {
            sqlx::query(
                "INSERT INTO dns_records (id, zone_id, name, rtype, ttl, values_json, health_pool, updated_at) \
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            )
            .bind(record.id.to_string())
            .bind(record.zone_id.to_string())
            .bind(&record.name)
            .bind(record.rtype.as_str())
            .bind(i64::from(record.ttl))
            .bind(&values_json)
            .bind(record.health_pool.as_deref())
            .bind(&now)
            .execute(&mut *tx)
            .await
        } else {
            sqlx::query(
                "UPDATE dns_records SET name = ?, rtype = ?, ttl = ?, values_json = ?, health_pool = ?, updated_at = ? \
                 WHERE id = ? AND zone_id = ?",
            )
            .bind(&record.name)
            .bind(record.rtype.as_str())
            .bind(i64::from(record.ttl))
            .bind(&values_json)
            .bind(record.health_pool.as_deref())
            .bind(&now)
            .bind(record.id.to_string())
            .bind(record.zone_id.to_string())
            .execute(&mut *tx)
            .await
        };
        if res.map_err(map_conflict)?.rows_affected() == 0 {
            return Err(StoreError::NotFound);
        }
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn delete_dns_record(
        &self,
        tenant: Uuid,
        zone_id: Uuid,
        record_id: Uuid,
        audit: AuditEntry,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin_write().await?;
        let now = clock::format(clock::now());
        let owned = sqlx::query(
            "UPDATE dns_zones SET soa_serial = soa_serial + 1, updated_at = ? \
             WHERE id = ? AND tenant_id = ?",
        )
        .bind(&now)
        .bind(zone_id.to_string())
        .bind(tenant.to_string())
        .execute(&mut *tx)
        .await?
        .rows_affected();
        if owned == 0 {
            return Err(StoreError::NotFound);
        }
        let n = sqlx::query("DELETE FROM dns_records WHERE id = ? AND zone_id = ?")
            .bind(record_id.to_string())
            .bind(zone_id.to_string())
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
}
