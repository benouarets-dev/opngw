//! Declarative configuration (PLAN §9, ADR-0033): a tenant's draft as one document in which objects
//! refer to each other by name. `opngw config export` fetches it, `opngw config apply` sends it
//! back; applying replaces what the document describes in one transaction. Objects keep their ids
//! where they are found again (pools, APIs and lists by name, routes by host, prefix and version,
//! rules by description), so applying an exported document changes nothing.

use std::collections::HashSet;

use axum::Json;
use axum::extract::{Path, Query, State};
use opngw_core::auth::RouteAccess;
use opngw_core::config::{
    CircuitBreakerConfig, CrsConfig, HealthCheckConfig, RetryConfig, UpstreamProtocol,
    VersionStatus, is_version_name,
};
use opngw_core::firewall::{
    LeakedCredentialsConfig, ResponseInspectionConfig, RuleAction, ScriptMonitoringConfig,
    SequenceRuleConfig, SpamConfig, WafConfig, WafException, WafMode,
};
use opngw_core::ratelimit::{Quota, RateLimit};
use opngw_core::transform::{CorsConfig, RewriteConfig};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use utoipa::ToSchema;
use uuid::Uuid;

use super::config::{
    PoolInput, RouteInput, audit, check_schema, pool_from_input, route_from_input, tenant_scope,
};
use super::firewall::{ListInput, RuleInput, list_from_input, rule_from_input};
use super::versions::check_link;
use super::{ApiError, ApiResult, AppStateRef, Authed};
use crate::clock;
use crate::domain::Permission;
use crate::gateway::{
    Api, ApiSchema, ApiVersion, Directory, Draft, DraftChanges, Pool, Route, Rule, RuleList,
    TenantRouting, WafSettings, expression_lists, same_content,
};

/// Version of the document format.
const FORMAT: u32 = 1;

/// The declarative configuration of a tenant. An absent section stays as it is; a present section
/// replaces all objects of its kind (an empty list removes them).
#[derive(Debug, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ConfigDocument {
    /// Format version: `1`.
    pub format: u32,
    /// Target pools.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pools: Option<Vec<PoolSpec>>,
    /// APIs with their versions and OpenAPI documents.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub apis: Option<Vec<ApiSpec>>,
    /// Routes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub routes: Option<Vec<RouteSpec>>,
    /// Custom firewall rules in order.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rules: Option<Vec<RuleSpec>>,
    /// Named lists for rule expressions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lists: Option<Vec<ListSpec>>,
    /// Managed ruleset settings.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub waf: Option<WafSpec>,
}

/// A target pool.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct PoolSpec {
    /// Name, unique within the tenant; routes refer to it.
    pub name: String,
    /// Target addresses `host:port`.
    pub targets: Vec<String>,
    /// Active health check.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<Object>)]
    pub health_check: Option<HealthCheckConfig>,
    /// mTLS to the targets.
    #[serde(default, skip_serializing_if = "is_default")]
    pub tls: bool,
    /// Circuit breaker per target.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<Object>)]
    pub circuit_breaker: Option<CircuitBreakerConfig>,
    /// Slow start in ms.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slow_start_ms: Option<u64>,
    /// `http1` (default) or `http2`.
    #[serde(default, skip_serializing_if = "is_default")]
    #[schema(value_type = Option<String>)]
    pub protocol: UpstreamProtocol,
}

/// An API.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ApiSpec {
    /// Name, unique within the tenant; routes refer to it.
    pub name: String,
    /// OpenAPI document of the API and its validation mode.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schema: Option<ApiSchema>,
    /// Versions.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub versions: Vec<VersionSpec>,
}

/// A version of an API.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct VersionSpec {
    /// Name, e.g. `2` (a number is read as its digits).
    #[serde(deserialize_with = "name_or_number")]
    pub name: String,
    /// `draft`, `beta`, `stable` (at most one), `deprecated` or `retired`.
    #[schema(value_type = String)]
    pub status: VersionStatus,
    /// Planned end (RFC 3339).
    #[serde(
        default,
        with = "time::serde::rfc3339::option",
        skip_serializing_if = "Option::is_none"
    )]
    pub sunset_at: Option<OffsetDateTime>,
    /// Migration documentation (https URL).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub link: Option<String>,
    /// OpenAPI document of this version.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schema: Option<ApiSchema>,
}

/// A route; `api`, `pool` and `access.oauth.directory` are names.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct RouteSpec {
    /// API of the route.
    pub api: String,
    /// Version of the API; absent = unversioned.
    #[serde(
        default,
        deserialize_with = "optional_name_or_number",
        skip_serializing_if = "Option::is_none"
    )]
    pub version: Option<String>,
    /// Exact or wildcard host; absent = any host.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    /// Path prefix.
    pub prefix: String,
    /// Target pool.
    pub pool: String,
    /// Remove the prefix before forwarding.
    #[serde(default, skip_serializing_if = "is_default")]
    pub strip_prefix: bool,
    /// Who may call the route (`oauth.directory` is the directory's name).
    #[schema(value_type = Object)]
    pub access: RouteAccess,
    /// Rate limits.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[schema(value_type = Vec<Object>)]
    pub rate_limits: Vec<RateLimit>,
    /// Quotas.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[schema(value_type = Vec<Object>)]
    pub quotas: Vec<Quota>,
    /// Largest request body in bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_body_bytes: Option<u64>,
    /// Imported anomaly scoring policy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<Object>)]
    pub crs: Option<CrsConfig>,
    /// Time to the response head in ms.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u64>,
    /// Retries.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<Object>)]
    pub retries: Option<RetryConfig>,
    /// Path and header rewrites.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<Object>)]
    pub rewrite: Option<RewriteConfig>,
    /// CORS.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<Object>)]
    pub cors: Option<CorsConfig>,
    /// Forward WebSocket upgrades.
    #[serde(default, skip_serializing_if = "is_default")]
    pub websockets: bool,
    /// Waiting room for traffic peaks (M12).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<Object>)]
    pub waiting_room: Option<opngw_core::config::WaitingRoomConfig>,
    /// Tenant-isolated response caching (M13).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<Object>)]
    pub cache: Option<opngw_core::config::CacheConfig>,
    /// `proxy-wasm` plugins attached to this route (M13).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[schema(value_type = Vec<Object>)]
    pub wasm_plugins: Vec<opngw_core::config::WasmPluginConfig>,
}

/// A custom firewall rule; rules run in the order of the document.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct RuleSpec {
    /// Shown in security events; identifies the rule between applies.
    #[serde(default)]
    pub description: String,
    /// Condition.
    pub expression: String,
    /// What happens on a match.
    #[schema(value_type = Object)]
    pub action: RuleAction,
    /// Disabled rules are kept but not deployed.
    #[serde(default = "enabled", skip_serializing_if = "is_enabled")]
    pub enabled: bool,
}

const fn enabled() -> bool {
    true
}

#[allow(clippy::trivially_copy_pass_by_ref)] // serde passes a reference
const fn is_enabled(enabled: &bool) -> bool {
    *enabled
}

/// A named list.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ListSpec {
    /// Name (`a-z`, `0-9`, `_`), used as `$name` in rules.
    pub name: String,
    /// Items.
    pub items: Vec<String>,
}

/// Managed ruleset settings.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct WafSpec {
    /// `off`, `monitor` or `block`.
    #[schema(value_type = String)]
    pub mode: WafMode,
    /// Disabled categories.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub disabled: Vec<String>,
    /// Ignored findings.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[schema(value_type = Vec<Object>)]
    pub exceptions: Vec<WafException>,
    /// Spam heuristics.
    #[serde(default, skip_serializing_if = "is_default")]
    #[schema(value_type = Object)]
    pub spam: SpamConfig,
    /// Response inspection (sensitive data detection and masking).
    #[serde(default, skip_serializing_if = "is_default")]
    #[schema(value_type = Object)]
    pub response: ResponseInspectionConfig,
    /// Leaked-credential checks for sign-in endpoints (local hash list).
    #[serde(default, skip_serializing_if = "is_default")]
    #[schema(value_type = Object)]
    pub leaked_credentials: LeakedCredentialsConfig,
    /// Multi-step abuse sequence detection rules.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[schema(value_type = Vec<Object>)]
    pub sequences: Vec<SequenceRuleConfig>,
    /// Client-side script monitoring (CSP reports and script inventory).
    #[serde(default, skip_serializing_if = "is_default")]
    #[schema(value_type = Object)]
    pub script_monitoring: ScriptMonitoringConfig,
    /// Adaptive L7 `DDoS` protection (edge and gateway, M12).
    #[serde(default, skip_serializing_if = "is_default")]
    #[schema(value_type = Object)]
    pub ddos: opngw_core::firewall::DdosConfig,
}

/// A version name as text or as a number: YAML reads `name: 2` as the number 2.
#[derive(Deserialize)]
#[serde(untagged)]
enum NameOrNumber {
    Name(String),
    Number(u64),
}

impl From<NameOrNumber> for String {
    fn from(name: NameOrNumber) -> Self {
        match name {
            NameOrNumber::Name(name) => name,
            NameOrNumber::Number(n) => n.to_string(),
        }
    }
}

fn name_or_number<'de, D: serde::Deserializer<'de>>(d: D) -> Result<String, D::Error> {
    NameOrNumber::deserialize(d).map(String::from)
}

fn optional_name_or_number<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Option<String>, D::Error> {
    Option::<NameOrNumber>::deserialize(d).map(|n| n.map(String::from))
}

fn is_default<T: Default + PartialEq>(value: &T) -> bool {
    *value == T::default()
}

/// Options of an apply.
#[derive(Debug, Deserialize, utoipa::IntoParams)]
pub struct ApplyQuery {
    /// Only report what would change.
    #[serde(default)]
    pub dry_run: bool,
}

/// What an apply changed in the draft (or would change, with `dry_run`).
#[derive(Debug, Serialize, ToSchema)]
pub struct ApplyResult {
    /// Differences per kind of object.
    pub changes: DraftChanges,
    /// Nothing was stored.
    pub dry_run: bool,
}

// ----------------------------------------------------------------------------- export

/// The name of the object with `id` (its id if it is gone).
fn name_of<'a>(id: Uuid, mut names: impl Iterator<Item = (Uuid, &'a str)>) -> String {
    names
        .find(|(i, _)| *i == id)
        .map_or_else(|| id.to_string(), |(_, n)| n.to_owned())
}

/// A route with names instead of ids.
fn route_spec(r: &Route, draft: &Draft, directories: &[Directory]) -> RouteSpec {
    let mut access = r.access.clone();
    if let Some(oauth) = &mut access.oauth
        && let Ok(id) = oauth.directory.parse()
    {
        oauth.directory = name_of(id, directories.iter().map(|d| (d.id, d.name.as_str())));
    }
    if let Some(zt) = &mut access.zero_trust
        && let Ok(id) = zt.directory.parse()
    {
        zt.directory = name_of(id, directories.iter().map(|d| (d.id, d.name.as_str())));
    }
    RouteSpec {
        api: name_of(r.api_id, draft.apis.iter().map(|a| (a.id, a.name.as_str()))),
        version: r.version.clone(),
        host: r.host.clone(),
        prefix: r.prefix.clone(),
        pool: name_of(
            r.pool_id,
            draft.pools.iter().map(|p| (p.id, p.name.as_str())),
        ),
        strip_prefix: r.strip_prefix,
        access,
        rate_limits: r.rate_limits.clone(),
        quotas: r.quotas.clone(),
        max_body_bytes: r.max_body_bytes,
        crs: r.crs.clone(),
        timeout_ms: r.timeout_ms,
        retries: r.retries.clone(),
        rewrite: r.rewrite.clone(),
        cors: r.cors.clone(),
        websockets: r.websockets,
        waiting_room: r.waiting_room.clone(),
        cache: r.cache.clone(),
        wasm_plugins: r.wasm_plugins.clone(),
    }
}

/// The draft as a document; every section is present.
fn document(draft: &Draft, directories: &[Directory]) -> ConfigDocument {
    let mut rules: Vec<&Rule> = draft.rules.iter().collect();
    rules.sort_by_key(|r| (r.position, r.id));
    ConfigDocument {
        format: FORMAT,
        pools: Some(
            draft
                .pools
                .iter()
                .map(|p| PoolSpec {
                    name: p.name.clone(),
                    targets: p.targets.clone(),
                    health_check: p.health_check.clone(),
                    tls: p.tls,
                    circuit_breaker: p.circuit_breaker,
                    slow_start_ms: p.slow_start_ms,
                    protocol: p.protocol,
                })
                .collect(),
        ),
        apis: Some(
            draft
                .apis
                .iter()
                .map(|a| ApiSpec {
                    name: a.name.clone(),
                    schema: a.schema.clone(),
                    versions: a
                        .versions
                        .iter()
                        .map(|v| VersionSpec {
                            name: v.name.clone(),
                            status: v.status,
                            sunset_at: v.sunset_at,
                            link: v.link.clone(),
                            schema: v.schema.clone(),
                        })
                        .collect(),
                })
                .collect(),
        ),
        routes: Some(
            draft
                .routes
                .iter()
                .map(|r| route_spec(r, draft, directories))
                .collect(),
        ),
        rules: Some(
            rules
                .into_iter()
                .map(|r| RuleSpec {
                    description: r.description.clone(),
                    expression: r.expression.clone(),
                    action: r.action.clone(),
                    enabled: r.enabled,
                })
                .collect(),
        ),
        lists: Some(
            draft
                .lists
                .iter()
                .map(|l| ListSpec {
                    name: l.name.clone(),
                    items: l.items.clone(),
                })
                .collect(),
        ),
        waf: draft.waf.as_ref().map(|w| WafSpec {
            mode: w.mode,
            disabled: w.disabled.clone(),
            exceptions: w.exceptions.clone(),
            spam: w.spam.clone(),
            response: w.response.clone(),
            leaked_credentials: w.leaked_credentials.clone(),
            sequences: w.sequences.clone(),
            script_monitoring: w.script_monitoring.clone(),
            ddos: w.ddos.clone(),
        }),
    }
}

// ----------------------------------------------------------------------------- apply

/// A name as stored: trimmed; versions also in lower case.
fn version_name(name: &str) -> String {
    name.trim().to_ascii_lowercase()
}

fn duplicate(kind: &str, name: &str) -> ApiError {
    ApiError::bad_request(format!("{kind} {name:?} appears more than once"))
}

fn pools(specs: Vec<PoolSpec>, current: &[Pool], tenant: Uuid) -> ApiResult<Vec<Pool>> {
    let mut names = HashSet::new();
    let mut pools = Vec::with_capacity(specs.len());
    for (i, spec) in specs.into_iter().enumerate() {
        let place = format!("pools[{i}]");
        let old = current.iter().find(|p| p.name == spec.name.trim());
        let input = PoolInput {
            name: spec.name,
            targets: spec.targets,
            health_check: spec.health_check,
            tls: spec.tls,
            circuit_breaker: spec.circuit_breaker,
            slow_start_ms: spec.slow_start_ms,
            protocol: spec.protocol,
        };
        let mut pool = pool_from_input(old.map_or_else(Uuid::now_v7, |p| p.id), tenant, input)
            .map_err(|e| e.at(&place))?;
        if !names.insert(pool.name.clone()) {
            return Err(duplicate("pool", &pool.name).at(place));
        }
        if let Some(old) = old.filter(|old| same_content(&pool, *old)) {
            pool.updated_at = old.updated_at;
        }
        pools.push(pool);
    }
    Ok(pools)
}

fn versions(
    specs: Vec<VersionSpec>,
    current: &[ApiVersion],
    place: &str,
) -> ApiResult<Vec<ApiVersion>> {
    let now = clock::now();
    let mut versions: Vec<ApiVersion> = Vec::with_capacity(specs.len());
    for (j, spec) in specs.into_iter().enumerate() {
        let place = format!("{place}.versions[{j}]");
        let name = version_name(&spec.name);
        if !is_version_name(&name) {
            return Err(ApiError::bad_request(
                "version name: 1–32 characters a-z, 0-9, '.' and '-'",
            )
            .at(place));
        }
        if versions.iter().any(|v| v.name == name) {
            return Err(duplicate("version", &name).at(place));
        }
        let link = spec.link.filter(|l| !l.is_empty());
        if let Some(link) = &link {
            check_link(link).map_err(|e| e.at(&place))?;
        }
        if let Some(schema) = &spec.schema {
            check_schema(&schema.document).map_err(|e| e.at(&place))?;
        }
        // A version that was already deprecated keeps the date it was deprecated on.
        let since = current
            .iter()
            .find(|v| v.name == name)
            .and_then(|v| v.deprecated_at);
        let deprecated = matches!(
            spec.status,
            VersionStatus::Deprecated | VersionStatus::Retired
        );
        versions.push(ApiVersion {
            name,
            status: spec.status,
            deprecated_at: deprecated.then(|| since.unwrap_or(now)),
            sunset_at: spec.sunset_at,
            link,
            schema: spec.schema,
        });
    }
    if versions
        .iter()
        .filter(|v| v.status == VersionStatus::Stable)
        .count()
        > 1
    {
        return Err(ApiError::bad_request("at most one version can be stable").at(place));
    }
    Ok(versions)
}

fn apis(specs: Vec<ApiSpec>, current: &[Api], tenant: Uuid) -> ApiResult<Vec<Api>> {
    let mut apis: Vec<Api> = Vec::with_capacity(specs.len());
    for (i, spec) in specs.into_iter().enumerate() {
        let place = format!("apis[{i}]");
        let name = spec.name.trim().to_owned();
        if name.is_empty() || name.chars().count() > 100 {
            return Err(ApiError::bad_request("name must have 1–100 characters").at(place));
        }
        if apis.iter().any(|a| a.name == name) {
            return Err(duplicate("API", &name).at(place));
        }
        if let Some(schema) = &spec.schema {
            check_schema(&schema.document).map_err(|e| e.at(&place))?;
        }
        let old = current.iter().find(|a| a.name == name);
        apis.push(Api {
            id: old.map_or_else(Uuid::now_v7, |a| a.id),
            tenant_id: tenant,
            versions: versions(
                spec.versions,
                old.map_or(&[], |a| a.versions.as_slice()),
                &place,
            )?,
            name,
            schema: spec.schema,
            created_at: old.map_or_else(clock::now, |a| a.created_at),
        });
    }
    Ok(apis)
}

fn routes(
    specs: Vec<RouteSpec>,
    current: &[Route],
    tenant: Uuid,
    (apis, pools, directories): (&[Api], &[Pool], &[Directory]),
) -> ApiResult<Vec<Route>> {
    let mut routes: Vec<Route> = Vec::with_capacity(specs.len());
    for (i, spec) in specs.into_iter().enumerate() {
        let place = format!("routes[{i}]");
        let api = apis
            .iter()
            .find(|a| a.name == spec.api.trim())
            .ok_or_else(|| ApiError::bad_request(format!("unknown API {:?}", spec.api)))
            .map_err(|e| e.at(&place))?;
        let pool = pools
            .iter()
            .find(|p| p.name == spec.pool.trim())
            .ok_or_else(|| ApiError::bad_request(format!("unknown pool {:?}", spec.pool)))
            .map_err(|e| e.at(&place))?;
        let mut access = spec.access;
        if let Some(oauth) = &mut access.oauth {
            let directory = directories
                .iter()
                .find(|d| d.name == oauth.directory.trim())
                .ok_or_else(|| {
                    ApiError::bad_request(format!("unknown directory {:?}", oauth.directory))
                })
                .map_err(|e| e.at(&place))?;
            oauth.directory = directory.id.to_string();
        }
        if let Some(zt) = &mut access.zero_trust {
            let directory = directories
                .iter()
                .find(|d| d.name == zt.directory.trim())
                .ok_or_else(|| {
                    ApiError::bad_request(format!("unknown directory {:?}", zt.directory))
                })
                .map_err(|e| e.at(&place))?;
            zt.directory = directory.id.to_string();
        }
        let input = RouteInput {
            api_id: api.id,
            host: spec.host,
            prefix: spec.prefix,
            pool_id: pool.id,
            strip_prefix: spec.strip_prefix,
            access,
            rate_limits: spec.rate_limits,
            quotas: spec.quotas,
            version: spec.version.as_deref().map(version_name),
            max_body_bytes: spec.max_body_bytes,
            timeout_ms: spec.timeout_ms,
            retries: spec.retries,
            rewrite: spec.rewrite,
            cors: spec.cors,
            websockets: spec.websockets,
            waiting_room: spec.waiting_room,
            cache: spec.cache,
            wasm_plugins: spec.wasm_plugins,
        };
        let mut route = route_from_input(Uuid::nil(), tenant, &input).map_err(|e| e.at(&place))?;
        if let Some(crs) = &spec.crs {
            crate::gateway::validate_crs(crs)
                .map_err(|e| ApiError::bad_request(e).at(format!("{place}.crs")))?;
        }
        route.crs = spec.crs;
        let at_same_place = |r: &Route| {
            r.host == route.host && r.prefix == route.prefix && r.version == route.version
        };
        if routes.iter().any(at_same_place) {
            let name = format!(
                "{}{}",
                route.host.as_deref().unwrap_or_default(),
                route.prefix
            );
            return Err(duplicate("route", &name).at(place));
        }
        let old = current.iter().find(|r| at_same_place(r));
        route.id = old.map_or_else(Uuid::now_v7, |r| r.id);
        if let Some(old) = old.filter(|old| same_content(&route, *old)) {
            route.updated_at = old.updated_at;
        }
        routes.push(route);
    }
    Ok(routes)
}

fn lists(specs: Vec<ListSpec>, current: &[RuleList], tenant: Uuid) -> ApiResult<Vec<RuleList>> {
    if specs.len() > opngw_core::firewall::MAX_LISTS {
        return Err(ApiError::bad_request("too many lists").at("lists"));
    }
    let mut lists: Vec<RuleList> = Vec::with_capacity(specs.len());
    for (i, spec) in specs.into_iter().enumerate() {
        let place = format!("lists[{i}]");
        let old = current.iter().find(|l| l.name == spec.name.trim());
        let input = ListInput {
            name: spec.name,
            items: spec.items,
        };
        let mut list = list_from_input(old.map_or_else(Uuid::now_v7, |l| l.id), tenant, &input)
            .map_err(|e| e.at(&place))?;
        if lists.iter().any(|l| l.name == list.name) {
            return Err(duplicate("list", &list.name).at(place));
        }
        if let Some(old) = old.filter(|old| same_content(&list, *old)) {
            list.updated_at = old.updated_at;
        }
        lists.push(list);
    }
    Ok(lists)
}

fn rules(
    specs: Vec<RuleSpec>,
    current: &[Rule],
    tenant: Uuid,
    lists: &[RuleList],
) -> ApiResult<Vec<Rule>> {
    if specs.len() > opngw_core::firewall::MAX_RULES {
        return Err(ApiError::bad_request("too many rules").at("rules"));
    }
    let lists = expression_lists(lists);
    let mut rules: Vec<Rule> = Vec::with_capacity(specs.len());
    for (i, spec) in specs.into_iter().enumerate() {
        let place = format!("rules[{i}]");
        let old = current.iter().find(|r| {
            r.description == spec.description.trim() && rules.iter().all(|n| n.id != r.id)
        });
        // Positions only order the rules; existing ones keep theirs while the order allows it.
        let previous = rules.last().map(|r| r.position);
        let position = match (old, previous) {
            (Some(old), Some(p)) if old.position > p => old.position,
            (Some(old), None) => old.position,
            (_, p) => p.map_or(0, |p| p.saturating_add(1)),
        };
        let input = RuleInput {
            description: spec.description,
            expression: spec.expression,
            action: spec.action,
            position: None,
            enabled: spec.enabled,
        };
        let id = old.map_or_else(Uuid::now_v7, |r| r.id);
        let mut rule =
            rule_from_input(id, tenant, position, input, &lists).map_err(|e| e.at(&place))?;
        if let Some(old) = old.filter(|old| same_content(&rule, *old)) {
            rule.updated_at = old.updated_at;
        }
        rules.push(rule);
    }
    Ok(rules)
}

fn waf(spec: WafSpec, current: Option<&WafSettings>, tenant: Uuid) -> ApiResult<WafSettings> {
    let mut settings = WafSettings {
        tenant_id: tenant,
        mode: spec.mode,
        disabled: spec.disabled,
        exceptions: spec.exceptions,
        spam: spec.spam,
        response: spec.response,
        leaked_credentials: spec.leaked_credentials,
        sequences: spec.sequences,
        script_monitoring: spec.script_monitoring,
        ddos: spec.ddos,
        updated_at: clock::now(),
    };
    opngw_core::firewall::validate_waf(&WafConfig {
        tenant: None,
        mode: settings.mode,
        disabled: settings.disabled.clone(),
        exceptions: settings.exceptions.clone(),
        spam: settings.spam.clone(),
        response: settings.response.clone(),
        leaked_credentials: settings.leaked_credentials.clone(),
        sequences: settings.sequences.clone(),
        script_monitoring: settings.script_monitoring.clone(),
        ddos: settings.ddos.clone(),
    })
    .map_err(|e| ApiError::bad_request(e.to_string()).at("waf"))?;
    if let Some(old) = current.filter(|old| same_content(&settings, *old)) {
        settings.updated_at = old.updated_at;
    }
    Ok(settings)
}

/// Routes the document keeps must still find their API, version and pool.
fn check_references(draft: &Draft) -> ApiResult<()> {
    for route in &draft.routes {
        let place = format!(
            "route {}{}",
            route.host.as_deref().unwrap_or_default(),
            route.prefix
        );
        let api = draft
            .apis
            .iter()
            .find(|a| a.id == route.api_id)
            .ok_or_else(|| ApiError::bad_request("its API is no longer configured").at(&place))?;
        if !draft.pools.iter().any(|p| p.id == route.pool_id) {
            return Err(ApiError::bad_request("its pool is no longer configured").at(place));
        }
        if let Some(name) = &route.version
            && !api.versions.iter().any(|v| &v.name == name)
        {
            return Err(ApiError::bad_request(format!(
                "the API {:?} has no version {name:?}",
                api.name
            ))
            .at(place));
        }
    }
    Ok(())
}

/// The draft a document results in; it is valid for deployment.
fn plan(
    doc: ConfigDocument,
    current: &Draft,
    tenant: Uuid,
    directories: &[Directory],
) -> ApiResult<Draft> {
    if doc.format != FORMAT {
        return Err(ApiError::bad_request(format!(
            "format {} is not supported (expected {FORMAT})",
            doc.format
        )));
    }
    let mut draft = current.clone();
    if let Some(specs) = doc.lists {
        draft.lists = lists(specs, &current.lists, tenant)?;
    }
    if let Some(specs) = doc.rules {
        draft.rules = rules(specs, &current.rules, tenant, &draft.lists)?;
    }
    if let Some(spec) = doc.waf {
        draft.waf = Some(waf(spec, current.waf.as_ref(), tenant)?);
    }
    if let Some(specs) = doc.pools {
        draft.pools = pools(specs, &current.pools, tenant)?;
    }
    if let Some(specs) = doc.apis {
        draft.apis = apis(specs, &current.apis, tenant)?;
    }
    if let Some(specs) = doc.routes {
        draft.routes = routes(
            specs,
            &current.routes,
            tenant,
            (&draft.apis, &draft.pools, directories),
        )?;
    }
    check_references(&draft)?;
    // Everything a deployment would reject (overlapping routes, rule expressions, …).
    TenantRouting::from_draft(&draft, directories).map_err(ApiError::bad_request)?;
    Ok(draft)
}

// ----------------------------------------------------------------------------- handlers

/// The draft as a declarative document (names instead of ids, no secrets).
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/config", tag = "configuration",
    params(("tenant" = Uuid, Path)), responses((status = 200, body = ConfigDocument)))]
pub async fn export(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
) -> ApiResult<Json<ConfigDocument>> {
    tenant_scope(&state, &authed, tenant).await?;
    let draft = state.config.draft(tenant).await?;
    let directories = super::config::issuers(&state, tenant).await?;
    Ok(Json(document(&draft, &directories)))
}

/// Replaces the parts of the draft a declarative document describes; deploy afterwards.
#[utoipa::path(put, path = "/api/v1/tenants/{tenant}/config", tag = "configuration",
    request_body = ConfigDocument, params(("tenant" = Uuid, Path), ApplyQuery),
    responses((status = 200, body = ApplyResult), (status = 400, body = super::ErrorBody)))]
pub async fn apply(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
    Query(query): Query<ApplyQuery>,
    Json(doc): Json<ConfigDocument>,
) -> ApiResult<Json<ApplyResult>> {
    let (org, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigWrite, scope)?;
    let current = state.config.draft(tenant).await?;
    let directories = super::config::issuers(&state, tenant).await?;
    let draft = plan(doc, &current, tenant, &directories)?;
    super::reserved::check_tenant(
        &state,
        tenant,
        draft.routes.iter().filter_map(|r| r.host.as_deref()),
    )
    .await?;
    let changes = DraftChanges::between(&draft, &current);
    if !query.dry_run && changes.any() {
        let entry = audit(
            &authed,
            org,
            tenant,
            "config.apply",
            format!("tenant:{tenant}"),
        )
        .after(changes);
        state.config.replace_draft(tenant, &draft, entry).await?;
    }
    Ok(Json(ApplyResult {
        changes,
        dry_run: query.dry_run,
    }))
}
