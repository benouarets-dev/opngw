//! Developer-portal entries of an application's `api` components and the versions of their
//! OpenAPI documents (ADR-0082 addendum 2026-12-06).

use std::collections::{BTreeMap, BTreeSet};

use axum::extract::{Path, Query, State};
use axum::routing::get;
use axum::{Json, Router};
use opngw_core::manifest::ComponentKind;
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

use super::config::tenant_scope;
use super::environments::{application, parsed};
use super::{ApiError, ApiResult, AppStateRef, Authed};
use crate::store::ApiVersion;

/// Versions listed per API in the portal entry; the rest are paged under `…/apis/versions`.
const RECENT_VERSIONS: usize = 20;

pub(super) fn routes() -> Router<AppStateRef> {
    Router::new()
        .route("/tenants/{tenant}/applications/{id}/apis", get(apis))
        .route(
            "/tenants/{tenant}/applications/{id}/apis/versions",
            get(versions),
        )
}

/// An API as one environment runs it.
#[derive(Debug, Serialize, ToSchema)]
pub struct ApiEnvironment {
    pub environment: String,
    /// `info.version` of the live document; `null` while the environment runs no document.
    pub version: Option<String>,
    /// The live deployment.
    pub deployment: Option<Uuid>,
    /// RFC 3339: when the live deployment was created.
    pub deployed_at: Option<String>,
    /// Where the gateways serve the component (`https://host/prefix`).
    pub urls: Vec<String>,
    /// Operations (path and method pairs) of the live document.
    pub operations: usize,
    /// The live document as JSON.
    pub openapi_path: Option<String>,
}

/// One version of an API across environments.
#[derive(Debug, Serialize, ToSchema)]
pub struct ApiVersionSummary {
    pub version: String,
    /// Environments that run it now.
    pub live_in: Vec<String>,
    /// Environments it went live in.
    pub environments: Vec<String>,
    /// RFC 3339: the newest deployment that went live with it.
    pub last_deployed_at: String,
    /// Most different documents deployed under this version in one environment.
    pub revisions: i64,
}

/// The portal entry of one `api` component.
#[derive(Debug, Serialize, ToSchema)]
pub struct ApplicationApi {
    pub component: String,
    /// `info.title` of the newest live document (else the component's name).
    pub title: String,
    /// `info.description` of the newest live document (at most 2000 characters).
    pub description: Option<String>,
    /// The document's path in the repository (`openapi:` of the manifest).
    pub path: String,
    /// What the gateway does with requests the document does not allow (`block`, `monitor`,
    /// `off`).
    pub validation: String,
    pub environments: Vec<ApiEnvironment>,
    /// The newest versions, newest first (at most 20).
    pub versions: Vec<ApiVersionSummary>,
}

/// The developer-portal listing of an application.
#[derive(Debug, Serialize, ToSchema)]
pub struct ApplicationApis {
    pub application: Uuid,
    pub name: String,
    pub apis: Vec<ApplicationApi>,
}

/// One version with whether its environment runs it.
#[derive(Debug, Serialize, ToSchema)]
pub struct ApiVersionView {
    #[serde(flatten)]
    pub version: ApiVersion,
    pub live: bool,
    /// The version's document as JSON.
    pub openapi_path: String,
}

/// A page of versions.
#[derive(Debug, Serialize, ToSchema)]
pub struct ApiVersionPage {
    pub versions: Vec<ApiVersionView>,
    pub total: i64,
}

/// Which versions.
#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct VersionQuery {
    pub environment: Option<String>,
    pub component: Option<String>,
    /// Default 0.
    pub offset: Option<i64>,
    /// 1–200, default 50.
    pub limit: Option<i64>,
}

fn openapi_path(tenant: Uuid, id: Uuid, environment: &str, component: &str) -> String {
    format!(
        "/api/v1/tenants/{tenant}/applications/{id}/environments/{environment}/openapi/{component}"
    )
}

/// Path and method pairs of an OpenAPI document.
fn operations(document: &serde_json::Value) -> usize {
    const METHODS: [&str; 8] = [
        "get", "put", "post", "delete", "options", "head", "patch", "trace",
    ];
    document
        .get("paths")
        .and_then(serde_json::Value::as_object)
        .map_or(0, |paths| {
            paths
                .values()
                .filter_map(serde_json::Value::as_object)
                .map(|item| METHODS.iter().filter(|m| item.contains_key(**m)).count())
                .sum()
        })
}

/// `info.version` of a document (as [`crate::store::api_version_of`] reads it).
fn version_of(document: &serde_json::Value) -> String {
    document
        .get("info")
        .and_then(|i| i.get("version"))
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map_or_else(
            || crate::store::UNVERSIONED.to_owned(),
            |v| v.chars().take(64).collect(),
        )
}

/// The live deployment of an environment and its OpenAPI documents by component.
struct Live {
    deployment: Uuid,
    deployed_at: String,
    documents: BTreeMap<String, serde_json::Value>,
}

/// The developer-portal listing of an application: every `api` component with an `openapi:`
/// document, its version and URLs per environment and its newest versions (ADR-0082 addendum).
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/applications/{id}/apis",
    tag = "applications", params(("tenant" = Uuid, Path), ("id" = Uuid, Path)),
    responses((status = 200, body = ApplicationApis)))]
#[allow(clippy::too_many_lines)] // one listing: environments, documents, URLs, versions
pub async fn apis(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id)): Path<(Uuid, Uuid)>,
) -> ApiResult<Json<ApplicationApis>> {
    tenant_scope(&state, &authed, tenant).await?;
    let app = application(&state, tenant, id).await?;
    let manifest = parsed(&app)?;
    let components: Vec<_> = manifest
        .components
        .iter()
        .filter(|c| c.kind == ComponentKind::Api)
        .filter_map(|c| c.openapi.as_ref().map(|o| (c, o)))
        .collect();
    let (recorded, _) = state
        .hosting
        .api_versions(id, (None, None), (0, 1_000))
        .await?;
    // The manifest's environments, then previews and removed ones that ran a document.
    let mut environments: Vec<String> = manifest
        .environments
        .iter()
        .map(|e| e.name.clone())
        .collect();
    for v in &recorded {
        if !environments.contains(&v.environment) {
            environments.push(v.environment.clone());
        }
    }
    let mut live: BTreeMap<String, Live> = BTreeMap::new();
    for environment in &environments {
        let Some(d) = state.hosting.live_app_deployment(id, environment).await? else {
            continue;
        };
        // Deployments that went live before versions were recorded are recorded on first sight.
        state
            .hosting
            .record_api_versions(d.id, crate::clock::now())
            .await?;
        let documents = state
            .hosting
            .deployment_openapi(d.id)
            .await?
            .into_iter()
            .filter_map(|(c, text)| Some((c, serde_json::from_str(&text).ok()?)))
            .collect();
        live.insert(
            environment.clone(),
            Live {
                deployment: d.id,
                deployed_at: crate::clock::format(d.created_at),
                documents,
            },
        );
    }
    // Recorded again: versions of deployments recorded just now.
    let (recorded, _) = state
        .hosting
        .api_versions(id, (None, None), (0, 1_000))
        .await?;
    let mut urls: BTreeMap<(String, String), Vec<String>> = BTreeMap::new();
    for (application, environment, _, text) in state.hosting.application_routing().await? {
        if application != id {
            continue;
        }
        let Ok(routing) = serde_json::from_str::<crate::gateway::TenantRouting>(&text) else {
            continue;
        };
        for (component, _) in &components {
            let pool = crate::hosting::pool_name(id, &environment, &component.name);
            let list = urls
                .entry((environment.clone(), component.name.clone()))
                .or_default();
            for route in routing.routes.iter().filter(|r| r.pool == pool) {
                if let Some(host) = &route.host {
                    list.push(format!("https://{host}{}", route.prefix));
                }
            }
            list.sort();
            list.dedup();
        }
    }

    let mut apis = Vec::with_capacity(components.len());
    for (component, openapi) in components {
        let name = &component.name;
        let mut views = Vec::new();
        let mut newest: Option<(&str, &serde_json::Value)> = None;
        for environment in &environments {
            let running = live.get(environment);
            let document = running.and_then(|l| l.documents.get(name));
            let deployed_at = running.map(|l| l.deployed_at.as_str());
            if let (Some(doc), Some(at)) = (document, deployed_at)
                && newest.is_none_or(|(t, _)| at > t)
            {
                newest = Some((at, doc));
            }
            let in_manifest = manifest.environments.iter().any(|e| e.name == *environment);
            if document.is_none() && !in_manifest {
                continue;
            }
            views.push(ApiEnvironment {
                environment: environment.clone(),
                version: document.map(version_of),
                deployment: running.map(|l| l.deployment),
                deployed_at: deployed_at.map(ToOwned::to_owned),
                urls: urls
                    .get(&(environment.clone(), name.clone()))
                    .cloned()
                    .unwrap_or_default(),
                operations: document.map_or(0, operations),
                openapi_path: document.map(|_| openapi_path(tenant, id, environment, name)),
            });
        }
        let info = newest.and_then(|(_, d)| d.get("info"));
        let text = |key: &str| {
            info.and_then(|i| i.get(key))
                .and_then(serde_json::Value::as_str)
                .map(|t| t.trim().chars().take(2_000).collect::<String>())
                .filter(|t| !t.is_empty())
        };
        let mut versions: BTreeMap<&str, ApiVersionSummary> = BTreeMap::new();
        for v in recorded.iter().filter(|v| v.component == *name) {
            let is_live = live
                .get(&v.environment)
                .is_some_and(|l| l.deployment.to_string() == v.deployment_id);
            let entry = versions
                .entry(v.version.as_str())
                .or_insert_with(|| ApiVersionSummary {
                    version: v.version.clone(),
                    live_in: Vec::new(),
                    environments: Vec::new(),
                    last_deployed_at: v.last_deployed_at.clone(),
                    revisions: v.revisions,
                });
            if is_live {
                entry.live_in.push(v.environment.clone());
            }
            entry.environments.push(v.environment.clone());
            if v.last_deployed_at > entry.last_deployed_at {
                entry.last_deployed_at.clone_from(&v.last_deployed_at);
            }
            entry.revisions = entry.revisions.max(v.revisions);
        }
        let mut versions: Vec<ApiVersionSummary> = versions.into_values().collect();
        for v in &mut versions {
            v.live_in.sort();
            v.environments = v
                .environments
                .drain(..)
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect();
        }
        versions.sort_by(|a, b| b.last_deployed_at.cmp(&a.last_deployed_at));
        versions.truncate(RECENT_VERSIONS);
        apis.push(ApplicationApi {
            component: name.clone(),
            title: text("title").unwrap_or_else(|| name.clone()),
            description: text("description"),
            path: openapi.path.clone(),
            validation: serde_json::to_value(openapi.validation)
                .ok()
                .and_then(|v| v.as_str().map(ToOwned::to_owned))
                .unwrap_or_default(),
            environments: views,
            versions,
        });
    }
    Ok(Json(ApplicationApis {
        application: id,
        name: app.name,
        apis,
    }))
}

/// Versions of an application's APIs, newest deployment first, a page at a time; one
/// environment's or component's with `environment` and `component`.
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/applications/{id}/apis/versions",
    tag = "applications", params(("tenant" = Uuid, Path), ("id" = Uuid, Path), VersionQuery),
    responses((status = 200, body = ApiVersionPage)))]
pub async fn versions(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id)): Path<(Uuid, Uuid)>,
    Query(query): Query<VersionQuery>,
) -> ApiResult<Json<ApiVersionPage>> {
    tenant_scope(&state, &authed, tenant).await?;
    application(&state, tenant, id).await?;
    let limit = query.limit.unwrap_or(50);
    if !(1..=200).contains(&limit) {
        return Err(ApiError::bad_request("limit: 1 to 200"));
    }
    let offset = query.offset.unwrap_or(0).max(0);
    let (rows, total) = state
        .hosting
        .api_versions(
            id,
            (query.environment.as_deref(), query.component.as_deref()),
            (offset, limit),
        )
        .await?;
    let mut live: BTreeMap<String, Option<String>> = BTreeMap::new();
    let mut versions = Vec::with_capacity(rows.len());
    for v in rows {
        let live_id = if let Some(known) = live.get(&v.environment) {
            known.clone()
        } else {
            let found = state
                .hosting
                .live_app_deployment(id, &v.environment)
                .await?
                .map(|d| d.id.to_string());
            live.insert(v.environment.clone(), found.clone());
            found
        };
        let is_live = live_id.as_deref() == Some(v.deployment_id.as_str());
        let path = format!(
            "{}?version={}",
            openapi_path(tenant, id, &v.environment, &v.component),
            urlencoding(&v.version)
        );
        versions.push(ApiVersionView {
            version: v,
            live: is_live,
            openapi_path: path,
        });
    }
    Ok(Json(ApiVersionPage { versions, total }))
}

/// Percent-encodes a query value.
fn urlencoding(value: &str) -> String {
    use std::fmt::Write as _;
    value.bytes().fold(String::new(), |mut out, b| {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(b));
        } else {
            let _ = write!(out, "%{b:02X}");
        }
        out
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn operations_count_methods_of_paths() {
        let doc = serde_json::json!({
            "paths": {
                "/a": { "get": {}, "post": {}, "parameters": [] },
                "/b": { "delete": {} },
            }
        });
        assert_eq!(operations(&doc), 3);
        assert_eq!(operations(&serde_json::json!({})), 0);
        assert_eq!(urlencoding("1.0 beta+1"), "1.0%20beta%2B1");
    }
}
