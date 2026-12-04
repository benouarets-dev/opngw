//! OpenAPI import (PLAN §11, ADR-0032): one document becomes an API, optionally a version, its
//! validation schema and the route that exposes it. Everything lands in the draft in one
//! transaction and goes live with the next deployment.

use axum::Json;
use axum::extract::{Path, State};
use opngw_core::auth::RouteAccess;
use opngw_core::config::{VersionStatus, is_version_name, normalize_host, normalize_prefix};
use opngw_core::firewall::WafMode;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use utoipa::ToSchema;
use uuid::Uuid;

use super::config::{
    RouteInput, audit, check_access, check_schema, route_from_input, tenant_scope,
};
use super::versions::transition;
use super::{ApiError, ApiResult, AppStateRef, Authed};
use crate::clock;
use crate::domain::Permission;
use crate::gateway::{Api, ApiSchema, ApiVersion, Route};

/// An OpenAPI document to import.
#[derive(Deserialize, ToSchema)]
pub struct ImportInput {
    /// The OpenAPI 3.x document (JSON).
    #[schema(value_type = Object)]
    pub document: Value,
    /// API to import into; absent = the API named `name` (created if missing).
    #[serde(default)]
    pub api_id: Option<Uuid>,
    /// Name of the API; absent = `info.title` of the document.
    #[serde(default)]
    pub name: Option<String>,
    /// Version the document describes (created if missing); absent = the API itself.
    #[serde(default)]
    pub version: Option<String>,
    /// State of the version (default `draft` for a new version, unchanged for an existing one).
    #[serde(default)]
    #[schema(value_type = Option<String>)]
    pub status: Option<VersionStatus>,
    /// Validation mode: `monitor` (default), `block` or `off`.
    #[serde(default = "monitor")]
    #[schema(value_type = String)]
    pub mode: WafMode,
    /// Target pool of the route.
    pub pool_id: Uuid,
    /// Host of the route; absent = the host of the first server URL, empty = any host.
    #[serde(default)]
    pub host: Option<String>,
    /// Who may call the route (as for routes).
    #[schema(value_type = Object)]
    pub access: RouteAccess,
    /// Only report what would change.
    #[serde(default)]
    pub dry_run: bool,
}

const fn monitor() -> WafMode {
    WafMode::Monitor
}

/// What an import changed (or would change, with `dry_run`).
#[derive(Serialize, ToSchema)]
pub struct ImportResult {
    /// The API with its document and versions.
    pub api: Api,
    /// The route that exposes the document.
    pub route: Route,
    /// What was created; an existing route with the same host, prefix and version is kept
    /// unchanged.
    pub created: Created,
    /// Nothing was stored.
    pub dry_run: bool,
}

/// Parts an import created.
#[derive(Serialize, ToSchema)]
pub struct Created {
    /// The API.
    pub api: bool,
    /// The version.
    pub version: bool,
    /// The route.
    pub route: bool,
}

/// Host and path prefix of the route for a document, from its first server URL. A leading
/// version segment (`/v2` for version `2`) is left out: the gateway selects versions by it.
fn layout(doc: &Value, version: Option<&str>) -> (Option<String>, String) {
    let server = doc
        .get("servers")
        .and_then(Value::as_array)
        .and_then(|s| s.first());
    let host = server
        .and_then(opngw_waf::openapi::server_url)
        .and_then(|url| {
            let (_, rest) = url.split_once("://")?;
            let authority = rest.split(['/', '?', '#']).next()?;
            let authority = authority.rsplit_once('@').map_or(authority, |(_, a)| a);
            let name = authority.split(':').next()?;
            // Servers on a developer machine say nothing about the public host.
            let local = name == "localhost" || name.parse::<std::net::IpAddr>().is_ok();
            (!local).then(|| normalize_host(name)).flatten()
        });
    let path = server
        .and_then(opngw_waf::openapi::server_path)
        .unwrap_or_default();
    let segment = version.map(|v| format!("/v{v}"));
    let path = match segment {
        Some(s) if path == s => String::new(),
        Some(s) if path.starts_with(&format!("{s}/")) => path[s.len()..].to_owned(),
        _ => path,
    };
    let prefix = normalize_prefix(&path).unwrap_or_else(|| "/".to_owned());
    (host, prefix)
}

/// The API to import into: the given one, else the one named like the document (new if missing).
fn target_api(apis: Vec<Api>, tenant: Uuid, input: &ImportInput) -> ApiResult<(Api, bool)> {
    if let Some(id) = input.api_id {
        let api = apis
            .into_iter()
            .find(|a| a.id == id)
            .ok_or_else(ApiError::not_found)?;
        return Ok((api, false));
    }
    let name = input
        .name
        .as_deref()
        .or_else(|| {
            input
                .document
                .pointer("/info/title")
                .and_then(Value::as_str)
        })
        .unwrap_or_default()
        .trim()
        .to_owned();
    if name.is_empty() || name.chars().count() > 100 {
        return Err(ApiError::bad_request(
            "name must have 1–100 characters (the document has no info.title)",
        ));
    }
    Ok(match apis.into_iter().find(|a| a.name == name) {
        Some(api) => (api, false),
        None => (
            Api {
                id: Uuid::now_v7(),
                tenant_id: tenant,
                name,
                schema: None,
                versions: Vec::new(),
                created_at: clock::now(),
            },
            true,
        ),
    })
}

/// Stores the document on the version (created if missing) or on the API; returns whether the
/// version was created.
fn attach(
    api: &mut Api,
    version: Option<&str>,
    status: Option<VersionStatus>,
    schema: ApiSchema,
) -> ApiResult<bool> {
    let Some(name) = version else {
        api.schema = Some(schema);
        return Ok(false);
    };
    if !is_version_name(name) {
        return Err(ApiError::bad_request(
            "version name: 1–32 characters a-z, 0-9, '.' and '-'",
        ));
    }
    let existing = api.versions.iter().position(|v| v.name == name);
    let index = existing.unwrap_or_else(|| {
        api.versions.push(ApiVersion {
            name: name.to_owned(),
            status: VersionStatus::Draft,
            deprecated_at: None,
            sunset_at: None,
            link: None,
            schema: None,
        });
        api.versions.len() - 1
    });
    if let Some(status) = status {
        transition(&mut api.versions, index, status);
    }
    api.versions[index].schema = Some(schema);
    Ok(existing.is_none())
}

/// The route for the document: an existing one of the API at the same place, else a new one.
async fn import_route(
    state: &AppStateRef,
    api: &Api,
    candidate: Route,
) -> ApiResult<(Route, bool)> {
    let tenant = api.tenant_id;
    let existing = state.config.routes(tenant).await?.into_iter().find(|r| {
        r.host == candidate.host && r.prefix == candidate.prefix && r.version == candidate.version
    });
    match existing {
        Some(r) if r.api_id == api.id => Ok((r, false)),
        Some(r) => Err(ApiError::new(
            axum::http::StatusCode::CONFLICT,
            "conflict",
            format!(
                "the route {}{} belongs to another API",
                r.host.unwrap_or_default(),
                r.prefix
            ),
        )),
        None => {
            check_access(state, &candidate).await?;
            let pools = state.config.pools(tenant).await?;
            if !pools.iter().any(|p| p.id == candidate.pool_id) {
                return Err(ApiError::bad_request("unknown pool"));
            }
            Ok((candidate, true))
        }
    }
}

/// Imports an OpenAPI document: API, version, validation schema and route (draft). Importing the
/// same document again replaces the document and keeps the route.
#[utoipa::path(post, path = "/api/v1/tenants/{tenant}/apis/import", tag = "configuration",
    request_body = ImportInput, params(("tenant" = Uuid, Path)),
    responses((status = 200, body = ImportResult), (status = 409, body = super::ErrorBody)))]
pub async fn import(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
    Json(input): Json<ImportInput>,
) -> ApiResult<Json<ImportResult>> {
    let (org, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigWrite, scope)?;
    check_schema(&input.document)?;
    let (mut api, api_created) = target_api(state.config.apis(tenant).await?, tenant, &input)?;
    let version = input
        .version
        .as_deref()
        .map(|v| v.trim().to_ascii_lowercase())
        .filter(|v| !v.is_empty());
    let (derived, prefix) = layout(&input.document, version.as_deref());
    let host = match input.host.as_deref().map(str::trim) {
        None => derived,
        Some("") => None,
        Some(h) => Some(h.to_owned()),
    };
    let candidate = route_from_input(
        Uuid::now_v7(),
        tenant,
        &RouteInput::new(
            api.id,
            host,
            prefix,
            input.pool_id,
            input.access,
            version.clone(),
        ),
    )?;
    super::reserved::check_tenant(&state, tenant, candidate.host.as_deref()).await?;
    let schema = ApiSchema {
        mode: input.mode,
        document: input.document,
    };
    let version_created = attach(&mut api, version.as_deref(), input.status, schema)?;
    let (route, route_created) = import_route(&state, &api, candidate).await?;
    let created = Created {
        api: api_created,
        version: version_created,
        route: route_created,
    };
    if !input.dry_run {
        let entry = audit(
            &authed,
            org,
            tenant,
            "api.import",
            format!("api:{}", api.id),
        )
        .after(
            serde_json::json!({ "api": api.name, "version": route.version, "route": route.id,
                "created": &created }),
        );
        let new_routes = if route_created {
            std::slice::from_ref(&route)
        } else {
            &[]
        };
        state
            .config
            .import_api(&api, api_created, new_routes, entry)
            .await?;
    }
    Ok(Json(ImportResult {
        api,
        route,
        created,
        dry_run: input.dry_run,
    }))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn layout_from_servers() {
        let doc = |servers: Value| json!({ "openapi": "3.1.0", "servers": servers, "paths": {} });
        let cases = [
            (
                json!([{ "url": "https://API.example.com:8443/shop/" }]),
                None,
                (Some("api.example.com"), "/shop"),
            ),
            (
                json!([{ "url": "https://api.example.com/v2" }]),
                Some("2"),
                (Some("api.example.com"), "/"),
            ),
            (
                json!([{ "url": "https://api.example.com/v2/shop" }]),
                Some("2"),
                (Some("api.example.com"), "/shop"),
            ),
            (
                json!([{ "url": "https://api.example.com/v20" }]),
                Some("2"),
                (Some("api.example.com"), "/v20"),
            ),
            (
                json!([{ "url": "https://{env}.example.com/api", "variables": { "env": { "default": "prod" } } }]),
                None,
                (Some("prod.example.com"), "/api"),
            ),
            (
                json!([{ "url": "/api" }, { "url": "https://other.example.com" }]),
                None,
                (None, "/api"),
            ),
            (
                json!([{ "url": "http://127.0.0.1:8080" }]),
                None,
                (None, "/"),
            ),
            (
                json!([{ "url": "http://localhost:8080/api" }]),
                None,
                (None, "/api"),
            ),
            (json!([]), None, (None, "/")),
        ];
        for (servers, version, (host, prefix)) in cases {
            let (h, p) = layout(&doc(servers.clone()), version);
            assert_eq!((h.as_deref(), p.as_str()), (host, prefix), "{servers}");
        }
    }
}
