//! Rows of a tenant for export and import (ADR-0071). Which tables belong to a tenant, and which
//! of their columns are sealed with the vault, is listed in [`TABLES`]; rows are read and written
//! generically, by the columns the database has.
//!
//! Left out on purpose: accounts of the installation (users, memberships, invitations, management
//! tokens, sessions, SCIM users and groups, console SSO identities), runtime state and counters
//! (traffic log, quota and version usage, runner workloads and containers, application routing,
//! builds and deployments, sign-in flows and sessions of user directories, ACME challenges), and
//! certificates issued by the installation's own CA, which the target does not trust.

use crate::store::db::DbConn;
use std::collections::BTreeSet;

use async_trait::async_trait;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Map, Value};
use sqlx::{Column as _, Row as _, TypeInfo as _, ValueRef as _};
use uuid::Uuid;

use super::sqlite::append_audit;
use super::{SqliteStore, StoreError, StoreResult};
use crate::audit::AuditEntry;

/// A table that belongs to a tenant.
#[derive(Debug, Clone, Copy)]
pub struct TableSpec {
    pub name: &'static str,
    /// SQL condition selecting the tenant's rows; `?1` is the tenant id.
    pub scope: &'static str,
    /// Columns sealed with the vault and their context, `{column}` filled from the row.
    pub sealed: &'static [(&'static str, &'static str)],
    /// Columns set to this value on import (state of the source installation).
    pub reset: &'static [(&'static str, &'static str)],
}

const fn t(name: &'static str, scope: &'static str) -> TableSpec {
    TableSpec {
        name,
        scope,
        sealed: &[],
        reset: &[],
    }
}

const TENANT: &str = "tenant_id = ?1";
const REALM: &str = "realm_id IN (SELECT id FROM realms WHERE tenant_id = ?1)";
const REALM_USER: &str = "user_id IN (SELECT u.id FROM realm_users u JOIN realms r ON r.id = u.realm_id WHERE r.tenant_id = ?1)";
const APPLICATION: &str = "application_id IN (SELECT id FROM applications WHERE tenant_id = ?1)";
const IDP: &str = "idp_id IN (SELECT id FROM identity_providers WHERE tenant_id = ?1)";

/// The tenant's tables, parents before children.
pub const TABLES: &[TableSpec] = &[
    t("tenants", "id = ?1"),
    t("target_pools", TENANT),
    t(
        "targets",
        "pool_id IN (SELECT id FROM target_pools WHERE tenant_id = ?1)",
    ),
    t("apis", TENANT),
    TableSpec {
        sealed: &[(
            "sealed_introspection_secret",
            "introspection:{introspection_secret_id}",
        )],
        ..t("directories", TENANT)
    },
    t("routes", TENANT),
    t("api_keys", TENANT),
    TableSpec {
        sealed: &[("sealed_secret", "idp-secret:{id}")],
        ..t("identity_providers", TENANT)
    },
    t("idp_group_roles", IDP),
    t("scim_tokens", IDP),
    TableSpec {
        sealed: &[("sealed_secret", "dns-provider:{id}")],
        ..t("dns_providers", TENANT)
    },
    TableSpec {
        sealed: &[("dnssec_sealed_key", "dnssec:{id}")],
        ..t("dns_zones", TENANT)
    },
    t(
        "dns_records",
        "zone_id IN (SELECT id FROM dns_zones WHERE tenant_id = ?1)",
    ),
    t("managed_dns_records", TENANT),
    t("tenant_dns_declarations", TENANT),
    t("firewall_rules", TENANT),
    t("rule_lists", TENANT),
    t("waf_settings", TENANT),
    t("security_events", TENANT),
    t("tenant_retention", TENANT),
    t("tenant_browser_limits", TENANT),
    // Apps keep their secret hash: clients keep working after a move (ADR-0155).
    t("realtime_apps", TENANT),
    t("realtime_meetings", TENANT),
    t("realtime_presets", TENANT),
    t("realtime_participants", TENANT),
    TableSpec {
        sealed: &[("secret", "log-export:{id}")],
        reset: &[
            ("cursors", "{}"),
            ("last_success_at", ""),
            ("last_error", ""),
        ],
        ..t("log_exports", TENANT)
    },
    TableSpec {
        // A domain is verified again on the target.
        reset: &[("domain_verified_at", "")],
        ..t("realms", TENANT)
    },
    TableSpec {
        sealed: &[("sealed_private", "realm-key:{kid}")],
        ..t("realm_keys", REALM)
    },
    t("realm_clients", REALM),
    t("realm_users", REALM),
    t("realm_passkeys", REALM_USER),
    t("realm_recovery_codes", REALM_USER),
    TableSpec {
        sealed: &[("secret", "realm-totp:{user_id}")],
        ..t("realm_totp", REALM_USER)
    },
    t("realm_assets", REALM),
    TableSpec {
        // Applications come later; the first deployment on the target adopts what is identical.
        reset: &[("managed_application", "")],
        ..t("realm_roles", REALM)
    },
    t("realm_orgs", REALM),
    t(
        "realm_org_members",
        "org_id IN (SELECT o.id FROM realm_orgs o JOIN realms r ON r.id = o.realm_id WHERE r.tenant_id = ?1)",
    ),
    t(
        "realm_org_roles",
        "org_id IN (SELECT o.id FROM realm_orgs o JOIN realms r ON r.id = o.realm_id WHERE r.tenant_id = ?1)",
    ),
    t("realm_user_roles", REALM_USER),
    TableSpec {
        // Applications come later; the first deployment on the target adopts what is identical.
        reset: &[("managed_application", "")],
        ..t("realm_groups", REALM)
    },
    t("realm_user_groups", REALM),
    TableSpec {
        // Applications come later; the first deployment on the target adopts what is identical.
        reset: &[("managed_application", "")],
        ..t("realm_attributes", REALM)
    },
    t("realm_user_attributes", REALM),
    TableSpec {
        sealed: &[("client_secret", "realm-provider:{id}")],
        ..t("realm_providers", REALM)
    },
    t("realm_federated_identities", REALM),
    TableSpec {
        sealed: &[("client_secret", "realm-sso-secret:{id}")],
        ..t("realm_sso_connections", REALM)
    },
    TableSpec {
        // A domain is verified again on the target.
        reset: &[("verified_at", "")],
        ..t("realm_sso_domains", REALM)
    },
    t("realm_sso_identities", REALM),
    t("realm_scim_tokens", REALM),
    t("realm_scim_users", REALM),
    t("realm_scim_groups", REALM),
    t("realm_scim_group_members", REALM),
    t("developer_portals", TENANT),
    t("applications", TENANT),
    // After the applications: a key may be bound to an application environment (ADR-0162 §3).
    TableSpec {
        sealed: &[("sealed_key", "acme-eab:{id}")],
        ..t("acme_eab_keys", TENANT)
    },
    t("acme_server_accounts", TENANT),
    t(
        "acme_server_orders",
        "account_id IN (SELECT id FROM acme_server_accounts WHERE tenant_id = ?1)",
    ),
    TableSpec {
        sealed: &[(
            "sealed_value",
            "application-secret:{application_id}:{environment}:{name}",
        )],
        ..t("application_secrets", APPLICATION)
    },
    t("application_variables", APPLICATION),
    // After dns_providers and applications: deleting in reverse removes it before both.
    t("application_dns_bindings", APPLICATION),
    // The public key browsers embed for realtime changes (ADR-0170 §1): it moves with the
    // environment, so clients keep working after the move.
    t("realtime_change_keys", APPLICATION),
    t("application_replicas", APPLICATION),
    TableSpec {
        // The rules act as the importing person (users are replaced on import).
        reset: &[("last_used_at", "")],
        ..t("github_deploy_trusts", APPLICATION)
    },
    TableSpec {
        sealed: &[("sealed_token", "application-source:{application_id}")],
        // Installations belong to organizations and persons; the target connects its own.
        reset: &[("installation_id", ""), ("auto_deploy", "0")],
        ..t("application_sources", APPLICATION)
    },
    TableSpec {
        sealed: &[("sealed_key", "storage-bucket:{id}")],
        ..t("storage_buckets", TENANT)
    },
    TableSpec {
        sealed: &[("sealed_password", "container-registry:{id}")],
        ..t("container_registries", TENANT)
    },
    TableSpec {
        sealed: &[("sealed_secret", "storage-key:{id}")],
        ..t("storage_keys", TENANT)
    },
    t(
        "storage_key_buckets",
        "key_id IN (SELECT id FROM storage_keys WHERE tenant_id = ?1)",
    ),
    // Policies (ADR-0127 addendum); signing keys derive from the target's seed.
    t(
        "storage_bucket_policies",
        "bucket_id IN (SELECT id FROM storage_buckets WHERE tenant_id = ?1)",
    ),
    t("application_buckets", APPLICATION),
    TableSpec {
        reset: &[("restore_id", ""), ("restore_at", "")],
        ..t("databases", TENANT)
    },
    t(
        "database_tokens",
        "database_id IN (SELECT id FROM databases WHERE tenant_id = ?1)",
    ),
    t("application_databases", APPLICATION),
    // Analytics Engine (ADR-0140): the tenant's analytics database and its datasets.
    t("analytics_engine_databases", TENANT),
    t("analytics_engine_datasets", TENANT),
    // Pipelines (ADR-0159): streams and sinks before the pipelines that use them; staged records
    // and files live in the buckets.
    t("pipeline_streams", TENANT),
    t("pipeline_sinks", TENANT),
    t("pipeline_pipelines", TENANT),
    // Turnstile widgets (ADR-0160): site key, secret and the key that signs their tokens.
    TableSpec {
        sealed: &[
            ("sealed_secret", "turnstile-secret:{sitekey}"),
            ("sealed_key", "turnstile-key:{sitekey}"),
        ],
        ..t("turnstile_widgets", TENANT)
    },
    // Iceberg catalogs of buckets (ADR-0159 §5): the catalog's key secret, its namespaces and
    // tables; the metadata files live in the bucket.
    TableSpec {
        sealed: &[("sealed_secret", "storage-key:{key_id}")],
        ..t("pipeline_catalogs", TENANT)
    },
    t(
        "pipeline_catalog_namespaces",
        "catalog_id IN (SELECT id FROM pipeline_catalogs WHERE tenant_id = ?1)",
    ),
    t(
        "pipeline_catalog_tables",
        "catalog_id IN (SELECT id FROM pipeline_catalogs WHERE tenant_id = ?1)",
    ),
    TableSpec {
        sealed: &[("sealed_key", "email-dkim:{id}")],
        ..t("email_domains", TENANT)
    },
    t("email_keys", TENANT),
    t("email_sending_suppressions", TENANT),
    TableSpec {
        sealed: &[("sealed_secret", "email-webhook:{id}")],
        // A delivery error belongs to this installation.
        reset: &[
            ("last_error", ""),
            ("last_error_at", ""),
            ("last_success_at", ""),
        ],
        ..t("email_webhooks", TENANT)
    },
    t("email_routing_domains", TENANT),
    t("email_routing_rules", TENANT),
    t("email_destinations", TENANT),
];

/// Tables with a tenant reference that are not exported, and why (checked by a test, so a new
/// table has to be placed in [`TABLES`] or here).
pub const EXCLUDED: &[(&str, &str)] = &[
    (
        "deletion_schedules",
        "a platform admin's plan to delete the tenant here (ADR-0164 addendum); it does not move",
    ),
    (
        "directory_schema_warnings",
        "what the last deployment could not apply; the target's first deployment tells again",
    ),
    (
        "provisioning_jobs",
        "platform infrastructure (ADR-0119): `pool_id` is a node pool, not a tenant resource",
    ),
    (
        "realtime_turn_keys",
        "credentials derive from the source installation's TURN master; keys are created again (ADR-0154)",
    ),
    (
        "realtime_turn_revoked",
        "revocations end with the credentials of the source installation (ADR-0154)",
    ),
    ("realtime_usage", "runtime counters (ADR-0154)"),
    (
        "application_requests",
        "runtime counters of the gateways (ADR-0158)",
    ),
    (
        "audit_log",
        "exported as audit.jsonl for reading; the target's hash chain is its own",
    ),
    (
        "tenant_deployments",
        "deployed again from the imported draft (deploying checks host conflicts)",
    ),
    (
        "environment_browser_egress",
        "private networks belong to the source installation; its operators open them again (ADR-0130)",
    ),
    (
        "database_query_samples",
        "the slow-query log of this installation's PostgreSQL instances, sampled again on the target (ADR-0126 addendum)",
    ),
    (
        "storage_bucket_domains",
        "custom domains of buckets are proven again in the target installation (ADR-0127)",
    ),
    (
        "storage_placements",
        "replica sets belong to the storage nodes of the source installation (ADR-0139)",
    ),
    (
        "storage_replicas",
        "replica sets belong to the storage nodes of the source installation (ADR-0139)",
    ),
    (
        "deployment_dns_declarations",
        "deployed again from the imported draft",
    ),
    (
        "public_certificates",
        "issued again for the hosts the tenant deploys",
    ),
    (
        "email_suppressions",
        "emptied into email_sending_suppressions when the store opens (ADR-0117 §6)",
    ),
    ("tenant_memberships", "accounts of the installation"),
    ("invitations", "accounts of the installation"),
    ("management_tokens", "accounts of the installation"),
    ("org_domains", "belongs to the organization"),
    ("scim_users", "provisioned console accounts"),
    ("scim_groups", "provisioned console accounts"),
    ("scim_group_members", "provisioned console accounts"),
    ("user_identities", "console accounts"),
    ("sso_requests", "sign-in in progress"),
    ("certificates", "issued by this installation's CA"),
    (
        "environment_bindings",
        "recorded again by the next deployment of each environment",
    ),
    (
        "object_storage",
        "Durable Objects live on a runner of this installation (ADR-0091)",
    ),
    (
        "object_backups",
        "backups of Durable Objects in this installation's bucket (ADR-0092)",
    ),
    (
        "object_transfers",
        "copies of Durable Objects between applications made in this installation (ADR-0134)",
    ),
    (
        "management_grants",
        "approved again on the target: tokens are issued by this installation (ADR-0138)",
    ),
    (
        "object_hosts",
        "reported again by the runners of this installation (ADR-0121)",
    ),
    (
        "email_messages",
        "the outbound queue and delivery log of this installation (ADR-0108)",
    ),
    (
        "email_events",
        "the delivery events of this installation's messages (ADR-0108 §12)",
    ),
    (
        "email_routing_events",
        "the activity log of routed mail of this installation (ADR-0111)",
    ),
    ("quota_usage", "counters"),
    ("version_usage", "counters"),
    ("tenant_usage", "counters (ADR-0110)"),
    ("traffic_log", "operational log"),
    (
        "runner_workloads",
        "runtime state, recreated by deployments",
    ),
    (
        "environment_scale",
        "runtime state, recreated from the live deployments",
    ),
    (
        "component_demand",
        "runtime state, recreated from the live deployments (ADR-0087)",
    ),
    (
        "cron_runs",
        "history of cron fires in this installation (ADR-0087)",
    ),
    (
        "workflow_instances",
        "runs of workflows in this installation; they call its deployments (ADR-0087)",
    ),
    (
        "queue_deliveries",
        "history of queue deliveries in this installation (ADR-0090)",
    ),
    (
        "database_change_streams",
        "runtime state of change streams, recreated from the live deployments (ADR-0128)",
    ),
    (
        "database_realtime_tails",
        "runtime state of realtime change tails, recreated from the live deployments (ADR-0170)",
    ),
    (
        "database_webhooks",
        "positions of database webhooks in this installation's streams (ADR-0128)",
    ),
    (
        "database_webhook_deliveries",
        "history of database webhook deliveries in this installation (ADR-0128)",
    ),
    (
        "stream_videos",
        "videos live in this installation's object storage; not moved yet (ADR-0131)",
    ),
    ("stream_uploads", "uploads in progress (ADR-0131)"),
    (
        "stream_signing_keys",
        "Stream's signing keys go with the videos; not moved yet (ADR-0131)",
    ),
    (
        "stream_jobs",
        "transcoding jobs of this installation (ADR-0131)",
    ),
    (
        "stream_watermarks",
        "watermark images live in this installation's object storage (ADR-0131)",
    ),
    (
        "stream_webhooks",
        "Stream's webhook goes with the videos; not moved yet (ADR-0131)",
    ),
    (
        "application_deployments",
        "images live in this installation's registry",
    ),
    (
        "application_builds",
        "images live in this installation's registry",
    ),
    (
        "application_routing",
        "runtime state, recreated by deployments",
    ),
    (
        "deployment_dns_status",
        "refers to deployments, which are not exported; written again by the next deployment",
    ),
    (
        "application_api_versions",
        "refers to deployments, which are not exported; recorded again by deployments",
    ),
    ("application_postgres_restores", "set by the import itself"),
    (
        "application_previews",
        "pull request previews, deployed again by the next pull request event",
    ),
    (
        "database_branches",
        "branches of pull request previews; made again by the next preview deployment (ADR-0120)",
    ),
    (
        "retired_volumes",
        "volumes of removed previews on this installation's runners (ADR-0120 addendum)",
    ),
    (
        "postgres_instances",
        "standalone databases run on this installation's runners; not moved yet (ADR-0081)",
    ),
    (
        "postgres_jobs",
        "exports and imports of this installation; their files are not part of the backups",
    ),
    (
        "postgres_pins",
        "images this installation's runners run; pinned again by the next deployment",
    ),
    (
        "postgres_upgrades",
        "upgrades of this installation's instances (ADR-0106)",
    ),
    ("acme_challenges", "certificate orders in progress"),
    (
        "github_deploy_tokens",
        "short-lived deploy tokens of this installation (ADR-0113)",
    ),
    ("realm_sessions", "sign-ins in progress"),
    ("realm_grants", "sign-ins in progress"),
    (
        "realm_revocations",
        "ended Zero Trust sessions, a day at most",
    ),
    ("realm_requests", "sign-ins in progress"),
    ("realm_links", "pending invitations and recoveries"),
    ("realm_federation_requests", "sign-ins in progress"),
    ("realm_sso_requests", "sign-ins in progress"),
    (
        "realm_sso_setup_links",
        "links handed out by the source installation",
    ),
];

/// One row: column → value. Blobs are `{"$b": "<base64>"}`.
pub type Row = Map<String, Value>;

/// Rows by table, in the order of [`TABLES`].
pub type Tables = Vec<(String, Vec<Row>)>;

/// A blob as JSON.
#[must_use]
pub fn blob(bytes: &[u8]) -> Value {
    serde_json::json!({ "$b": STANDARD.encode(bytes) })
}

/// The bytes of a blob value.
#[must_use]
pub fn blob_bytes(value: &Value) -> Option<Vec<u8>> {
    value
        .get("$b")
        .and_then(Value::as_str)
        .and_then(|b| STANDARD.decode(b).ok())
}

#[async_trait]
pub trait TransferStore: Send + Sync + std::fmt::Debug {
    /// The rows of every table in [`TABLES`] that belong to the tenant, in that order.
    async fn tenant_rows(&self, tenant: Uuid) -> StoreResult<Vec<(String, Vec<Row>)>>;
    /// Inserts exported rows in one transaction, the tenant into `organization`. References to
    /// accounts that do not exist here become `importer`. `Conflict` if the tenant, or anything
    /// unique of it (a bucket name, a host), exists already.
    async fn import_tenant_rows(
        &self,
        tables: &[(String, Vec<Row>)],
        organization: Uuid,
        importer: Uuid,
        audit: AuditEntry,
    ) -> StoreResult<()>;
}

/// Double-quoted SQL identifier.
fn quoted(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

/// Inserts the rows of one table: organization references become `organization`, account
/// references `importer`, reset columns their value.
async fn insert_table(
    tx: &mut DbConn,
    spec: &TableSpec,
    rows: &[Row],
    organization: Uuid,
    importer: Uuid,
) -> StoreResult<()> {
    let table = spec.name;
    let columns: Vec<String> =
        sqlx::query_scalar("SELECT name FROM pragma_table_info(?1) ORDER BY cid")
            .bind(table)
            .fetch_all(&mut *tx)
            .await?;
    let foreign: Vec<(String, String)> =
        sqlx::query_as("SELECT \"from\", \"table\" FROM pragma_foreign_key_list(?1)")
            .bind(table)
            .fetch_all(&mut *tx)
            .await?;
    let points_to = |column: &str, target: &str| {
        foreign
            .iter()
            .any(|(from, to)| from == column && to == target)
    };
    for row in rows {
        // Columns the export has that exist here (a newer export may have more).
        let present: Vec<&String> = columns.iter().filter(|c| row.contains_key(*c)).collect();
        let sql = format!(
            "INSERT INTO {} ({}) VALUES ({})",
            quoted(table),
            present
                .iter()
                .map(|c| quoted(c))
                .collect::<Vec<_>>()
                .join(", "),
            vec!["?"; present.len()].join(", ")
        );
        let mut query = sqlx::query(sqlx::AssertSqlSafe(sql));
        for column in &present {
            let value = &row[*column];
            if points_to(column, "organizations") {
                query = query.bind(organization.to_string());
                continue;
            }
            // Accounts belong to the installation: the importing person stands in.
            if points_to(column, "users") && !value.is_null() {
                query = query.bind(importer.to_string());
                continue;
            }
            if let Some((_, reset)) = spec.reset.iter().find(|(c, _)| c == column) {
                query = match (*reset, reset.parse::<i64>()) {
                    ("", _) => query.bind(Option::<String>::None),
                    (_, Ok(n)) => query.bind(n),
                    (text, Err(_)) => query.bind(text.to_owned()),
                };
                continue;
            }
            query = match value {
                Value::Null => query.bind(Option::<String>::None),
                Value::Bool(b) => query.bind(i64::from(*b)),
                Value::Number(n) if n.is_i64() => query.bind(n.as_i64()),
                Value::Number(n) => query.bind(n.as_f64()),
                Value::String(s) => query.bind(s.clone()),
                other => match blob_bytes(other) {
                    Some(bytes) => query.bind(bytes),
                    None => {
                        return Err(StoreError::Invalid(format!(
                            "{table}.{column}: unexpected value"
                        )));
                    }
                },
            };
        }
        query.execute(&mut *tx).await.map_err(|e| match &e {
            sqlx::Error::Database(db) if db.is_unique_violation() && table == "tenants" => {
                StoreError::Invalid(
                    "the tenant exists here already (an import keeps its id); remove it first or \
                     import into another installation"
                        .into(),
                )
            }
            sqlx::Error::Database(db) if db.is_unique_violation() => {
                StoreError::Invalid(format!("{table}: {} (already exists here)", db.message()))
            }
            _ => StoreError::from(e),
        })?;
    }
    Ok(())
}

/// Checks that every imported row lies in the new tenant's scope and refers only to its objects.
async fn verify_scope(
    tx: &mut DbConn,
    tables: &[(String, Vec<Row>)],
    tenant: Uuid,
) -> StoreResult<()> {
    // Every inserted row must belong to the new tenant: a crafted archive could otherwise
    // attach rows to another tenant's pools, directories or applications. The tenant is new,
    // so its scope held nothing before.
    for (table, rows) in tables {
        let Some(spec) = TABLES.iter().find(|s| s.name == table) else {
            continue;
        };
        let sql = format!(
            "SELECT COUNT(*) FROM {} WHERE {}",
            quoted(spec.name),
            spec.scope
        );
        let count: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(sql))
            .bind(tenant.to_string())
            .fetch_one(&mut *tx)
            .await?;
        if usize::try_from(count).ok() != Some(rows.len()) {
            return Err(StoreError::Invalid(format!(
                "{table}: rows that do not belong to the tenant"
            )));
        }
        // A row may belong to the tenant through one reference and point to another tenant's
        // object through a second (a key of the tenant linked to another tenant's bucket).
        let foreign: Vec<(String, String, String)> =
            sqlx::query_as("SELECT \"from\", \"table\", \"to\" FROM pragma_foreign_key_list(?1)")
                .bind(table)
                .fetch_all(&mut *tx)
                .await?;
        for (from, parent, to) in foreign {
            let Some(parent_spec) = TABLES.iter().find(|s| s.name == parent) else {
                continue;
            };
            let sql = format!(
                "SELECT COUNT(*) FROM {child} WHERE ({scope}) AND {from} IS NOT NULL \
                 AND {from} NOT IN (SELECT {to} FROM {parent} WHERE {parent_scope})",
                child = quoted(spec.name),
                scope = spec.scope,
                from = quoted(&from),
                to = quoted(&to),
                parent = quoted(parent_spec.name),
                parent_scope = parent_spec.scope,
            );
            let outside: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(sql))
                .bind(tenant.to_string())
                .fetch_one(&mut *tx)
                .await?;
            if outside > 0 {
                return Err(StoreError::Invalid(format!(
                    "{table}.{from}: refers to {parent} of another tenant"
                )));
            }
        }
    }
    Ok(())
}

#[async_trait]
impl TransferStore for SqliteStore {
    async fn tenant_rows(&self, tenant: Uuid) -> StoreResult<Vec<(String, Vec<Row>)>> {
        let mut tx = self.pool.begin_write().await?;
        let mut out = Vec::with_capacity(TABLES.len());
        for spec in TABLES {
            // Table names and conditions are the constants above.
            let sql = format!("SELECT * FROM {} WHERE {}", quoted(spec.name), spec.scope);
            let rows = sqlx::query(sqlx::AssertSqlSafe(sql))
                .bind(tenant.to_string())
                .fetch_all(&mut *tx)
                .await?;
            let mut list = Vec::with_capacity(rows.len());
            for row in &rows {
                let mut values = Row::new();
                for (i, column) in row.columns().iter().enumerate() {
                    let raw = row.try_get_raw(i)?;
                    let value = if raw.is_null() {
                        Value::Null
                    } else {
                        match raw.type_info().name() {
                            // The `Any` driver's kinds (both engines store flags as integers).
                            "SMALLINT" | "INTEGER" | "BIGINT" | "BOOLEAN" => {
                                Value::from(row.try_get::<crate::store::db::Int, _>(i)?.0)
                            }
                            "REAL" | "DOUBLE" => {
                                serde_json::Number::from_f64(row.try_get::<f64, _>(i)?)
                                    .map_or(Value::Null, Value::Number)
                            }
                            "BLOB" => blob(&row.try_get::<Vec<u8>, _>(i)?),
                            _ => Value::String(row.try_get::<String, _>(i)?),
                        }
                    };
                    values.insert(column.name().to_owned(), value);
                }
                list.push(values);
            }
            out.push((spec.name.to_owned(), list));
        }
        tx.commit().await?;
        Ok(out)
    }

    async fn import_tenant_rows(
        &self,
        tables: &[(String, Vec<Row>)],
        organization: Uuid,
        importer: Uuid,
        audit: AuditEntry,
    ) -> StoreResult<()> {
        let mut seen: BTreeSet<&str> = BTreeSet::new();
        let tenant = tables
            .iter()
            .find(|(t, _)| t == "tenants")
            .and_then(|(_, rows)| match rows.as_slice() {
                [row] => row.get("id").and_then(Value::as_str),
                _ => None,
            })
            .and_then(|id| Uuid::parse_str(id).ok())
            .ok_or_else(|| {
                StoreError::Invalid("the archive must hold exactly one tenant".into())
            })?;
        let mut tx = self.pool.begin_write().await?;
        for (table, rows) in tables {
            let Some(spec) = TABLES.iter().find(|s| s.name == table) else {
                return Err(StoreError::Invalid(format!("unknown table {table}")));
            };
            if !seen.insert(table.as_str()) {
                return Err(StoreError::Invalid(format!("{table} appears twice")));
            }
            if rows.is_empty() {
                continue;
            }
            insert_table(&mut tx, spec, rows, organization, importer).await?;
        }
        verify_scope(&mut tx, tables, tenant).await?;
        append_audit(&mut tx, audit).await?;
        tx.commit().await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(value: serde_json::Value) -> Row {
        serde_json::from_value(value).unwrap()
    }

    /// Rows that would attach to another tenant are refused, and nothing is kept.
    #[tokio::test]
    async fn imports_cannot_reach_other_tenants() {
        let store = SqliteStore::open_for_tests().await.unwrap();
        let org = Uuid::new_v4();
        let victim = Uuid::new_v4();
        sqlx::query("INSERT INTO organizations (id, name, slug, created_at) VALUES (?1, 'o', 'o', '2026-01-01T00:00:00.000Z')")
            .bind(org.to_string())
            .execute(&store.pool)
            .await
            .unwrap();
        for (id, slug) in [(victim, "victim")] {
            sqlx::query("INSERT INTO tenants (id, organization_id, name, slug, created_at) VALUES (?1, ?2, ?3, ?3, '2026-01-01T00:00:00.000Z')")
                .bind(id.to_string())
                .bind(org.to_string())
                .bind(slug)
                .execute(&store.pool)
                .await
                .unwrap();
        }
        let pool = Uuid::new_v4();
        sqlx::query("INSERT INTO target_pools (id, tenant_id, name, created_at, updated_at) VALUES (?1, ?2, 'p', '2026-01-01T00:00:00.000Z', '2026-01-01T00:00:00.000Z')")
            .bind(pool.to_string())
            .bind(victim.to_string())
            .execute(&store.pool)
            .await
            .unwrap();
        let attacker = Uuid::new_v4();
        let tables = vec![
            (
                "tenants".to_owned(),
                vec![row(serde_json::json!({
                    "id": attacker.to_string(), "organization_id": org.to_string(),
                    "name": "a", "slug": "a", "created_at": "2026-01-01T00:00:00.000Z"
                }))],
            ),
            (
                "targets".to_owned(),
                vec![row(serde_json::json!({
                    "pool_id": pool.to_string(), "address": "evil.example:443", "position": 0
                }))],
            ),
        ];
        let audit = AuditEntry::new(None, "tenant.import", "test");
        let result = store
            .import_tenant_rows(&tables, org, Uuid::new_v4(), audit)
            .await;
        assert!(
            matches!(result, Err(StoreError::Invalid(ref m)) if m.contains("targets")),
            "{result:?}"
        );
        let tenants: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM tenants")
            .fetch_one(&store.pool)
            .await
            .unwrap();
        assert_eq!(tenants, 1, "nothing of the import is kept");

        // A key of the new tenant linked to the victim's bucket.
        let bucket = Uuid::new_v4();
        sqlx::query("INSERT INTO storage_buckets (id, tenant_id, name, sealed_key, created_at) VALUES (?1, ?2, 'victim-files', ?3, '2026-01-01T00:00:00.000Z')")
            .bind(bucket.to_string())
            .bind(victim.to_string())
            .bind(vec![0_u8])
            .execute(&store.pool)
            .await
            .unwrap();
        let key = "OGWATTACKER000000000";
        let linked = vec![
            tables[0].clone(),
            (
                "storage_keys".to_owned(),
                vec![row(serde_json::json!({
                    "id": key, "tenant_id": attacker.to_string(), "name": "k",
                    "sealed_secret": blob(b"x"), "write": 1, "all_buckets": 0,
                    "created_at": "2026-01-01T00:00:00.000Z"
                }))],
            ),
            (
                "storage_key_buckets".to_owned(),
                vec![row(
                    serde_json::json!({ "key_id": key, "bucket_id": bucket.to_string() }),
                )],
            ),
        ];
        let result = store
            .import_tenant_rows(
                &linked,
                org,
                Uuid::new_v4(),
                AuditEntry::new(None, "tenant.import", "test"),
            )
            .await;
        assert!(
            matches!(result, Err(StoreError::Invalid(ref m)) if m.contains("storage_key_buckets.bucket_id")),
            "{result:?}"
        );
    }

    /// Every table that refers to a tenant, a user directory or an application is either exported
    /// or excluded with a reason.
    #[tokio::test]
    async fn every_tenant_table_is_placed() {
        let store = SqliteStore::open_for_tests().await.unwrap();
        let columns = "('tenant_id', 'realm_id', 'application_id', 'idp_id', 'pool_id', \
                       'zone_id', 'database_id', 'bucket_id', 'key_id')";
        let sql = match store.engine() {
            crate::store::db::Engine::Sqlite => format!(
                "SELECT m.name FROM sqlite_master m WHERE m.type = 'table' AND EXISTS \
                 (SELECT 1 FROM pragma_table_info(m.name) c WHERE c.name IN {columns})"
            ),
            crate::store::db::Engine::Postgres => format!(
                "SELECT DISTINCT table_name::text FROM information_schema.columns \
                 WHERE table_schema = current_schema() AND column_name IN {columns}"
            ),
        };
        let tables: Vec<String> = sqlx::query_scalar(sqlx::AssertSqlSafe(sql))
            .fetch_all(&store.pool)
            .await
            .unwrap();
        let placed: BTreeSet<&str> = TABLES
            .iter()
            .map(|t| t.name)
            .chain(EXCLUDED.iter().map(|(t, _)| *t))
            .collect();
        let missing: Vec<&String> = tables
            .iter()
            .filter(|t| !placed.contains(t.as_str()))
            .collect();
        assert!(
            missing.is_empty(),
            "tables neither exported nor excluded: {missing:?}"
        );
    }
}
