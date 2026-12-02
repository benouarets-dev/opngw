//! API versions and their lifecycle (PLAN §5.3, ADR-0028). Versions are part of the draft: they go
//! live with the next deployment like routes.

use axum::Json;
use std::collections::{BTreeMap, HashMap};

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use opngw_core::config::{VersionStatus, is_version_name};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use utoipa::ToSchema;
use uuid::Uuid;

use super::config::{audit, check_schema, tenant_scope};
use super::{ApiError, ApiResult, AppStateRef, Authed};
use crate::clock;
use crate::domain::Permission;
use crate::gateway::{Api, ApiSchema, ApiVersion, VersionUsageCount};

/// A version to create.
#[derive(Deserialize, ToSchema)]
pub struct VersionInput {
    /// Name: 1–32 characters `a-z`, `0-9`, `.`, `-` (e.g. `2`, `2024-06`).
    pub name: String,
    /// Initial state (default `draft`).
    #[schema(value_type = Option<String>)]
    pub status: Option<VersionStatus>,
}

/// Changes of a version's lifecycle.
#[derive(Deserialize, ToSchema)]
pub struct VersionUpdate {
    /// New state; `stable` deprecates the previous stable version.
    #[schema(value_type = String)]
    pub status: VersionStatus,
    /// Planned end (RFC 3339), sent as `Sunset` while deprecated.
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub sunset_at: Option<OffsetDateTime>,
    /// Migration documentation (https URL), sent as `Link`.
    pub link: Option<String>,
}

pub(super) async fn load_api(state: &AppStateRef, tenant: Uuid, id: Uuid) -> ApiResult<Api> {
    state
        .config
        .apis(tenant)
        .await?
        .into_iter()
        .find(|a| a.id == id)
        .ok_or_else(ApiError::not_found)
}

/// Migration links must be https URLs (an empty link removes it).
pub(super) fn check_link(link: &str) -> ApiResult<()> {
    if link.is_empty()
        || (link.starts_with("https://") && link.len() <= 2048 && url::Url::parse(link).is_ok())
    {
        Ok(())
    } else {
        Err(ApiError::bad_request("link must be an https URL"))
    }
}

/// Sets `status` on `versions[index]`, keeping at most one stable version.
pub(super) fn transition(versions: &mut [ApiVersion], index: usize, status: VersionStatus) {
    let now = clock::now();
    if status == VersionStatus::Stable {
        for (i, other) in versions.iter_mut().enumerate() {
            if i != index && other.status == VersionStatus::Stable {
                other.status = VersionStatus::Deprecated;
                other.deprecated_at.get_or_insert(now);
            }
        }
    }
    let version = &mut versions[index];
    if status == VersionStatus::Deprecated || status == VersionStatus::Retired {
        version.deprecated_at.get_or_insert(now);
    } else {
        version.deprecated_at = None;
    }
    version.status = status;
}

/// Adds a version to an API.
#[utoipa::path(post, path = "/api/v1/tenants/{tenant}/apis/{id}/versions", tag = "configuration",
    request_body = VersionInput, params(("tenant" = Uuid, Path), ("id" = Uuid, Path)),
    responses((status = 201, body = Api), (status = 409, body = super::ErrorBody)))]
pub async fn create_version(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id)): Path<(Uuid, Uuid)>,
    Json(input): Json<VersionInput>,
) -> ApiResult<(StatusCode, Json<Api>)> {
    let (org, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigWrite, scope)?;
    let name = input.name.trim().to_ascii_lowercase();
    if !is_version_name(&name) {
        return Err(ApiError::bad_request(
            "version name: 1–32 characters a-z, 0-9, '.' and '-'",
        ));
    }
    let mut api = load_api(&state, tenant, id).await?;
    if api.versions.iter().any(|v| v.name == name) {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "conflict",
            format!("version {name} exists"),
        ));
    }
    api.versions.push(ApiVersion {
        name: name.clone(),
        status: VersionStatus::Draft,
        deprecated_at: None,
        sunset_at: None,
        link: None,
        schema: None,
    });
    let index = api.versions.len() - 1;
    transition(
        &mut api.versions,
        index,
        input.status.unwrap_or(VersionStatus::Draft),
    );
    let entry = audit(
        &authed,
        org,
        tenant,
        "api.version.create",
        format!("api:{id}"),
    )
    .after(&api.versions[index]);
    state
        .config
        .set_api_versions(tenant, id, &api.versions, entry)
        .await?;
    Ok((StatusCode::CREATED, Json(api)))
}

/// Changes the lifecycle of a version.
#[utoipa::path(put, path = "/api/v1/tenants/{tenant}/apis/{id}/versions/{name}",
    tag = "configuration", request_body = VersionUpdate,
    params(("tenant" = Uuid, Path), ("id" = Uuid, Path), ("name" = String, Path)),
    responses((status = 200, body = Api)))]
pub async fn update_version(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id, name)): Path<(Uuid, Uuid, String)>,
    Json(input): Json<VersionUpdate>,
) -> ApiResult<Json<Api>> {
    let (org, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigWrite, scope)?;
    if let Some(link) = &input.link {
        check_link(link)?;
    }
    let mut api = load_api(&state, tenant, id).await?;
    let index = api
        .versions
        .iter()
        .position(|v| v.name == name)
        .ok_or_else(ApiError::not_found)?;
    let before = api.versions[index].clone();
    transition(&mut api.versions, index, input.status);
    api.versions[index].sunset_at = input.sunset_at;
    api.versions[index].link = input.link.filter(|l| !l.is_empty());
    let entry = audit(
        &authed,
        org,
        tenant,
        "api.version.update",
        format!("api:{id}"),
    )
    .before(&before)
    .after(&api.versions[index]);
    state
        .config
        .set_api_versions(tenant, id, &api.versions, entry)
        .await?;
    Ok(Json(api))
}

/// Removes a version that no route uses.
#[utoipa::path(delete, path = "/api/v1/tenants/{tenant}/apis/{id}/versions/{name}",
    tag = "configuration",
    params(("tenant" = Uuid, Path), ("id" = Uuid, Path), ("name" = String, Path)),
    responses((status = 204), (status = 409, body = super::ErrorBody)))]
pub async fn delete_version(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id, name)): Path<(Uuid, Uuid, String)>,
) -> ApiResult<StatusCode> {
    let (org, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigWrite, scope)?;
    let mut api = load_api(&state, tenant, id).await?;
    let used = state
        .config
        .routes(tenant)
        .await?
        .iter()
        .any(|r| r.api_id == id && r.version.as_deref() == Some(name.as_str()));
    if used {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "in_use",
            "routes still belong to this version",
        ));
    }
    let before = api.versions.len();
    api.versions.retain(|v| v.name != name);
    if api.versions.len() == before {
        return Err(ApiError::not_found());
    }
    let entry = audit(
        &authed,
        org,
        tenant,
        "api.version.delete",
        format!("api:{id}"),
    )
    .before(serde_json::json!({ "version": name }));
    state
        .config
        .set_api_versions(tenant, id, &api.versions, entry)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Sets the OpenAPI document of a version; its routes are validated against it instead of the
/// API's document (draft).
#[utoipa::path(put, path = "/api/v1/tenants/{tenant}/apis/{id}/versions/{name}/schema",
    tag = "configuration", request_body = ApiSchema,
    params(("tenant" = Uuid, Path), ("id" = Uuid, Path), ("name" = String, Path)),
    responses((status = 200, body = Api)))]
pub async fn set_version_schema(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id, name)): Path<(Uuid, Uuid, String)>,
    Json(input): Json<ApiSchema>,
) -> ApiResult<Json<Api>> {
    let (org, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigWrite, scope)?;
    check_schema(&input.document)?;
    let mode = input.mode;
    let api = replace_version_schema(&state, tenant, id, &name, Some(input), |version| {
        audit(
            &authed,
            org,
            tenant,
            "api.version.schema",
            format!("api:{id}"),
        )
        .after(serde_json::json!({ "version": version, "mode": mode }))
    })
    .await?;
    Ok(Json(api))
}

/// Removes the OpenAPI document of a version; its routes use the API's document again (draft).
#[utoipa::path(delete, path = "/api/v1/tenants/{tenant}/apis/{id}/versions/{name}/schema",
    tag = "configuration",
    params(("tenant" = Uuid, Path), ("id" = Uuid, Path), ("name" = String, Path)),
    responses((status = 204)))]
pub async fn delete_version_schema(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id, name)): Path<(Uuid, Uuid, String)>,
) -> ApiResult<StatusCode> {
    let (org, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigWrite, scope)?;
    replace_version_schema(&state, tenant, id, &name, None, |version| {
        audit(
            &authed,
            org,
            tenant,
            "api.version.schema_delete",
            format!("api:{id}"),
        )
        .after(serde_json::json!({ "version": version }))
    })
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn replace_version_schema(
    state: &AppStateRef,
    tenant: Uuid,
    id: Uuid,
    name: &str,
    schema: Option<ApiSchema>,
    entry: impl FnOnce(&str) -> crate::audit::AuditEntry,
) -> ApiResult<Api> {
    let mut api = load_api(state, tenant, id).await?;
    let version = api
        .versions
        .iter_mut()
        .find(|v| v.name == name)
        .ok_or_else(ApiError::not_found)?;
    version.schema = schema;
    state
        .config
        .set_api_versions(tenant, id, &api.versions, entry(name))
        .await?;
    Ok(api)
}

/// Period of the usage statistics.
#[derive(Debug, Deserialize, utoipa::IntoParams)]
pub struct UsageQuery {
    /// Days up to today (UTC), 1–90 (default 30).
    pub days: Option<u16>,
}

/// Requests per version of an API (PLAN §5.3): who still calls which version.
#[derive(Debug, Serialize, ToSchema)]
pub struct ApiUsage {
    /// Days covered, ending today (UTC).
    pub days: u16,
    /// First day covered (`2026-10-26`).
    pub since: String,
    /// The API's versions in order, then versions with requests that no longer exist.
    pub versions: Vec<VersionUsage>,
}

/// Requests to one version.
#[derive(Debug, Serialize, ToSchema)]
pub struct VersionUsage {
    /// Version name.
    pub version: String,
    /// Requests in the period.
    pub requests: u64,
    /// Last request.
    #[serde(with = "time::serde::rfc3339::option")]
    pub last_at: Option<OffsetDateTime>,
    /// Requests per day (days without requests are left out).
    pub daily: Vec<DayCount>,
    /// Callers, most requests first.
    pub callers: Vec<CallerUsage>,
}

/// Requests on one day.
#[derive(Debug, Serialize, ToSchema)]
pub struct DayCount {
    /// Day (`2026-11-24`).
    pub day: String,
    /// Requests.
    pub requests: u64,
}

/// Requests of one caller to a version.
#[derive(Debug, Serialize, ToSchema)]
pub struct CallerUsage {
    /// `api_key`, `oauth_client` or `anonymous` (no or an invalid credential).
    pub kind: &'static str,
    /// API key id or OAuth client id.
    pub id: Option<String>,
    /// Name of the API key (absent for deleted keys and OAuth clients).
    pub name: Option<String>,
    /// Requests in the period.
    pub requests: u64,
    /// Last request.
    #[serde(with = "time::serde::rfc3339")]
    pub last_at: OffsetDateTime,
}

/// Callers listed per version at most.
const MAX_CALLERS: usize = 200;

/// Sums the stored counts per version, day and caller.
fn summarize(
    versions: &[ApiVersion],
    counts: &[VersionUsageCount],
    key_names: &HashMap<String, String>,
) -> Vec<VersionUsage> {
    let mut names: Vec<String> = versions.iter().map(|v| v.name.clone()).collect();
    for c in counts {
        if !names.contains(&c.version) {
            names.push(c.version.clone());
        }
    }
    let at =
        |secs: i64| OffsetDateTime::from_unix_timestamp(secs).unwrap_or(OffsetDateTime::UNIX_EPOCH);
    names
        .into_iter()
        .map(|version| {
            let mut daily: BTreeMap<&str, u64> = BTreeMap::new();
            let mut callers: HashMap<&str, (u64, i64)> = HashMap::new();
            for c in counts.iter().filter(|c| c.version == version) {
                *daily.entry(&c.day).or_default() += c.count;
                let caller = callers.entry(&c.caller).or_default();
                caller.0 += c.count;
                caller.1 = caller.1.max(c.last_at);
            }
            let mut callers: Vec<CallerUsage> = callers
                .into_iter()
                .map(|(caller, (requests, last_at))| {
                    let (kind, id) = if let Some(id) = caller.strip_prefix("key:") {
                        ("api_key", Some(id.to_owned()))
                    } else if let Some(id) = caller.strip_prefix("client:") {
                        ("oauth_client", Some(id.to_owned()))
                    } else {
                        ("anonymous", None)
                    };
                    CallerUsage {
                        kind,
                        name: id
                            .as_ref()
                            .filter(|_| kind == "api_key")
                            .and_then(|id| key_names.get(id).cloned()),
                        id,
                        requests,
                        last_at: at(last_at),
                    }
                })
                .collect();
            callers.sort_by(|a, b| b.requests.cmp(&a.requests).then(b.last_at.cmp(&a.last_at)));
            callers.truncate(MAX_CALLERS);
            VersionUsage {
                requests: daily.values().sum(),
                last_at: callers.iter().map(|c| c.last_at).max(),
                daily: daily
                    .into_iter()
                    .map(|(day, requests)| DayCount {
                        day: day.to_owned(),
                        requests,
                    })
                    .collect(),
                callers,
                version,
            }
        })
        .collect()
}

/// Requests per version and caller over the last days, to plan the retirement of old versions.
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/apis/{id}/usage", tag = "configuration",
    params(("tenant" = Uuid, Path), ("id" = Uuid, Path), UsageQuery),
    responses((status = 200, body = ApiUsage)))]
pub async fn usage(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id)): Path<(Uuid, Uuid)>,
    Query(query): Query<UsageQuery>,
) -> ApiResult<Json<ApiUsage>> {
    tenant_scope(&state, &authed, tenant).await?;
    let days = query.days.unwrap_or(30);
    if !(1..=90).contains(&days) {
        return Err(ApiError::bad_request("days must be 1–90"));
    }
    let api = load_api(&state, tenant, id).await?;
    let since = (clock::now() - time::Duration::days(i64::from(days) - 1))
        .date()
        .to_string();
    let counts = state.config.version_usage(tenant, id, &since).await?;
    let key_names = state
        .config
        .api_keys(tenant)
        .await?
        .into_iter()
        .map(|k| (k.id, k.name))
        .collect();
    Ok(Json(ApiUsage {
        days,
        since,
        versions: summarize(&api.versions, &counts, &key_names),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn version(name: &str, status: VersionStatus) -> ApiVersion {
        ApiVersion {
            name: name.into(),
            status,
            deprecated_at: None,
            sunset_at: None,
            link: None,
            schema: None,
        }
    }

    #[test]
    fn one_stable_version_at_a_time() {
        let mut versions = vec![
            version("1", VersionStatus::Stable),
            version("2", VersionStatus::Beta),
        ];
        transition(&mut versions, 1, VersionStatus::Stable);
        assert_eq!(versions[0].status, VersionStatus::Deprecated);
        assert!(versions[0].deprecated_at.is_some());
        assert_eq!(versions[1].status, VersionStatus::Stable);
        transition(&mut versions, 0, VersionStatus::Retired);
        assert_eq!(versions[0].status, VersionStatus::Retired);
        transition(&mut versions, 0, VersionStatus::Beta);
        assert_eq!(versions[0].deprecated_at, None);
    }

    #[test]
    fn usage_is_summed_per_version_and_caller() {
        let count = |version: &str, caller: &str, day: &str, count, last_at| VersionUsageCount {
            tenant: String::new(),
            api: String::new(),
            version: version.into(),
            caller: caller.into(),
            day: day.into(),
            count,
            last_at,
        };
        let names = HashMap::from([("k1".to_owned(), "shop backend".to_owned())]);
        let usage = summarize(
            &[
                version("1", VersionStatus::Deprecated),
                version("2", VersionStatus::Stable),
            ],
            &[
                count("1", "key:k1", "2026-11-23", 5, 100),
                count("1", "key:k1", "2026-11-24", 2, 300),
                count("1", "", "2026-11-24", 9, 200),
                count("0", "client:app", "2026-11-24", 1, 50),
            ],
            &names,
        );
        let names: Vec<_> = usage.iter().map(|v| v.version.as_str()).collect();
        assert_eq!(names, ["1", "2", "0"], "API order, then removed versions");
        let v1 = &usage[0];
        assert_eq!(v1.requests, 16);
        assert_eq!(v1.daily.len(), 2);
        assert_eq!(v1.daily[1].requests, 11);
        assert_eq!(v1.callers[0].kind, "anonymous");
        assert_eq!(v1.callers[1].name.as_deref(), Some("shop backend"));
        assert_eq!(v1.callers[1].requests, 7);
        assert_eq!(v1.last_at.map(OffsetDateTime::unix_timestamp), Some(300));
        assert_eq!(usage[1].requests, 0);
        assert!(usage[1].last_at.is_none());
        assert_eq!(usage[2].callers[0].kind, "oauth_client");
    }
}
