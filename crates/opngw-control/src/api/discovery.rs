//! API discovery and learned OpenAPI schema export (M11, PLAN §5.8).
//!
//! Read-only (`config:read`): queries connected gateways for observed API endpoints
//! (`kind = "api_discovery"`, respecting data-region pinning via ADR-0042), merges multi-gateway
//! observations, flags undocumented (shadow) endpoints against the tenant's uploaded OpenAPI
//! schemas, and exports a ready-to-import OpenAPI 3.1.0 JSON document.

use std::collections::{BTreeMap, BTreeSet};

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::HeaderMap;
use opngw_core::regional::{DiscoveredEndpoint, QueryFilter};
use opngw_waf::discovery::{ExportEndpoint, ScalarKind, to_openapi};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

use super::config::tenant_scope;
use super::traffic::{partial, region_of};
use super::{ApiResult, AppState, AppStateRef, Authed};
use crate::domain::Permission;

/// Query parameters for API discovery and learned schema export.
#[derive(Debug, Default, Deserialize, IntoParams)]
pub struct DiscoveryQuery {
    /// Optional route prefix filter (`host/prefix`).
    pub route: Option<String>,
    /// Optional host filter (exact lowercase match).
    pub host: Option<String>,
    /// Maximum endpoints returned (default 200, max 500).
    pub limit: Option<usize>,
}

/// Discovered API endpoint annotated with documentation status.
#[derive(Debug, Serialize, ToSchema)]
pub struct DiscoveredEndpointView {
    /// Request host (without port).
    pub host: String,
    /// Matched route key (`host/prefix`).
    pub route: String,
    /// HTTP method.
    pub method: String,
    /// Normalized OpenAPI path template (e.g. `/users/{uuid}/orders/{id}`).
    pub path_template: String,
    /// Total observed requests across gateways.
    pub hits: u64,
    /// First observed timestamp (Unix ms).
    pub first_seen_ms: i64,
    /// Last observed timestamp (Unix ms).
    pub last_seen_ms: i64,
    /// Observed HTTP response status codes.
    pub statuses: Vec<u16>,
    /// Observed authentication methods (`public`, `api_key`, `oauth`).
    pub auth_methods: Vec<String>,
    /// Observed query parameters `(name, scalar_type)`.
    pub query_params: Vec<(String, String)>,
    /// Observed request content types.
    pub content_types: Vec<String>,
    /// Optional learned JSON Schema for `application/json` request bodies.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<Object>)]
    pub request_schema: Option<Value>,
    /// Whether this `(method, path_template)` is matched by any uploaded OpenAPI schema of the
    /// tenant (`false` = shadow/undocumented endpoint).
    pub documented: bool,
}

/// Response of `GET /api/v1/tenants/{tenant}/apis/discovery`.
#[derive(Debug, Serialize, ToSchema)]
pub struct DiscoveryResponse {
    /// Gateways that did not answer the live discovery query.
    pub partial_gateways: usize,
    /// Discovered endpoints merged across gateways, sorted by hits descending.
    pub endpoints: Vec<DiscoveredEndpointView>,
}

/// Response of `GET /api/v1/tenants/{tenant}/apis/discovery/schema`.
#[derive(Debug, Serialize, ToSchema)]
pub struct LearnedSchemaResponse {
    /// Gateways that did not answer the live discovery query.
    pub partial_gateways: usize,
    /// Number of endpoints included in the generated OpenAPI document.
    pub endpoint_count: usize,
    /// Generated OpenAPI 3.1.0 JSON document ready for `PUT /apis/{id}/schema`.
    #[schema(value_type = Object)]
    pub openapi: Value,
}

/// Lists discovered API endpoints and learned request metadata across connected gateways (M11).
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/apis/discovery", tag = "apis",
    params(("tenant" = Uuid, Path), DiscoveryQuery),
    responses((status = 200, body = DiscoveryResponse)))]
pub async fn list(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
    Query(query): Query<DiscoveryQuery>,
) -> ApiResult<(HeaderMap, Json<DiscoveryResponse>)> {
    let (_, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigRead, scope)?;

    let (merged, missing) = fetch_discovered(&state, tenant, &query).await?;
    let specs = load_tenant_specs(&state, tenant).await?;
    let endpoints = merged
        .into_iter()
        .map(|ep| {
            let documented = is_documented(&specs, &ep.method, &ep.path_template);
            DiscoveredEndpointView {
                host: ep.host,
                route: ep.route,
                method: ep.method,
                path_template: ep.path_template,
                hits: ep.hits,
                first_seen_ms: ep.first_seen_ms,
                last_seen_ms: ep.last_seen_ms,
                statuses: ep.statuses,
                auth_methods: ep.auth_methods,
                query_params: ep.query_params,
                content_types: ep.content_types,
                request_schema: ep.request_schema,
                documented,
            }
        })
        .collect();
    Ok((
        partial(missing),
        Json(DiscoveryResponse {
            partial_gateways: missing,
            endpoints,
        }),
    ))
}

/// Exports discovered API endpoints and learned schemas as an OpenAPI 3.1.0 JSON document (M11).
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/apis/discovery/schema", tag = "apis",
    params(("tenant" = Uuid, Path), DiscoveryQuery),
    responses((status = 200, body = LearnedSchemaResponse)))]
pub async fn schema(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
    Query(query): Query<DiscoveryQuery>,
) -> ApiResult<(HeaderMap, Json<LearnedSchemaResponse>)> {
    let (_, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigRead, scope)?;

    let (merged, missing) = fetch_discovered(&state, tenant, &query).await?;
    let export: Vec<ExportEndpoint> = merged
        .into_iter()
        .map(|ep| ExportEndpoint {
            method: ep.method,
            path_template: ep.path_template,
            query_params: ep
                .query_params
                .into_iter()
                .map(|(n, t)| (n, ScalarKind::parse(&t)))
                .collect(),
            content_types: ep.content_types,
            request_schema: ep.request_schema,
            statuses: ep.statuses,
        })
        .collect();
    let title = query
        .host
        .as_deref()
        .filter(|h| !h.is_empty())
        .unwrap_or("Discovered API");
    let openapi = to_openapi(title, &export);
    Ok((
        partial(missing),
        Json(LearnedSchemaResponse {
            partial_gateways: missing,
            endpoint_count: export.len(),
            openapi,
        }),
    ))
}

async fn fetch_discovered(
    state: &AppState,
    tenant: Uuid,
    query: &DiscoveryQuery,
) -> ApiResult<(Vec<DiscoveredEndpoint>, usize)> {
    let limit = query.limit.unwrap_or(200).clamp(1, 500);
    let filter = QueryFilter {
        route: query.route.clone().filter(|r| !r.is_empty()),
        limit,
        ..QueryFilter::default()
    };
    let body = serde_json::to_vec(&filter).unwrap_or_default();
    let answers = match region_of(state, tenant).await? {
        Some(region) => {
            state
                .hub
                .regional()
                .ask(&region, tenant, "api_discovery", &body)
                .await
        }
        None => {
            state
                .hub
                .regional()
                .ask_all(tenant, "api_discovery", &body)
                .await
        }
    };
    let mut missing = answers.missing;
    let mut raw: Vec<DiscoveredEndpoint> = Vec::new();
    for payload in answers.payloads {
        match serde_json::from_slice::<Vec<DiscoveredEndpoint>>(&payload) {
            Ok(mut batch) => raw.append(&mut batch),
            Err(_) => missing += 1,
        }
    }
    let host_filter = query
        .host
        .as_deref()
        .map(str::trim)
        .filter(|h| !h.is_empty());
    let mut merged = merge_endpoints(
        raw.into_iter()
            .filter(|ep| host_filter.is_none_or(|h| ep.host.eq_ignore_ascii_case(h))),
    );
    merged.truncate(limit);
    Ok((merged, missing))
}

fn merge_endpoints(iter: impl IntoIterator<Item = DiscoveredEndpoint>) -> Vec<DiscoveredEndpoint> {
    let mut by_key: BTreeMap<(String, String, String), DiscoveredEndpoint> = BTreeMap::new();
    for ep in iter {
        let key = (ep.host.clone(), ep.method.clone(), ep.path_template.clone());
        match by_key.get_mut(&key) {
            Some(existing) => {
                existing.hits = existing.hits.saturating_add(ep.hits);
                existing.first_seen_ms = existing.first_seen_ms.min(ep.first_seen_ms);
                existing.last_seen_ms = existing.last_seen_ms.max(ep.last_seen_ms);
                merge_sorted_u16(&mut existing.statuses, ep.statuses);
                merge_sorted_str(&mut existing.auth_methods, ep.auth_methods);
                merge_sorted_str(&mut existing.content_types, ep.content_types);
                merge_query_params(&mut existing.query_params, ep.query_params);
                existing.request_schema =
                    merge_json_schemas(existing.request_schema.take(), ep.request_schema);
            }
            None => {
                by_key.insert(key, ep);
            }
        }
    }
    let mut out: Vec<DiscoveredEndpoint> = by_key.into_values().collect();
    out.sort_by(|a, b| {
        b.hits
            .cmp(&a.hits)
            .then_with(|| a.path_template.cmp(&b.path_template))
            .then_with(|| a.method.cmp(&b.method))
    });
    out
}

fn merge_sorted_u16(target: &mut Vec<u16>, extra: Vec<u16>) {
    let mut set: BTreeSet<u16> = target.iter().copied().collect();
    set.extend(extra);
    *target = set.into_iter().take(16).collect();
}

fn merge_sorted_str(target: &mut Vec<String>, extra: Vec<String>) {
    let mut set: BTreeSet<String> = target.iter().cloned().collect();
    set.extend(extra);
    *target = set.into_iter().take(8).collect();
}

fn merge_query_params(target: &mut Vec<(String, String)>, extra: Vec<(String, String)>) {
    let mut map: BTreeMap<String, ScalarKind> = target
        .iter()
        .map(|(n, t)| (n.clone(), ScalarKind::parse(t)))
        .collect();
    for (n, t) in extra {
        let kind = ScalarKind::parse(&t);
        map.entry(n)
            .and_modify(|k| *k = k.widen(kind))
            .or_insert(kind);
    }
    *target = map
        .into_iter()
        .map(|(n, k)| (n, k.as_str().to_owned()))
        .collect();
}

fn merge_json_schemas(a: Option<Value>, b: Option<Value>) -> Option<Value> {
    match (a, b) {
        (Some(Value::Object(mut left)), Some(Value::Object(right)))
            if left.get("type") == Some(&Value::String("object".into()))
                && right.get("type") == Some(&Value::String("object".into())) =>
        {
            if let (Some(Value::Object(lprops)), Some(Value::Object(rprops))) =
                (left.get_mut("properties"), right.get("properties"))
            {
                for (k, v) in rprops {
                    lprops.entry(k.clone()).or_insert_with(|| v.clone());
                }
            }
            // Intersect required fields across gateways so optional fields aren't forced required.
            if let (Some(Value::Array(lreq)), Some(Value::Array(rreq))) =
                (left.get("required"), right.get("required"))
            {
                let kept: Vec<Value> = lreq
                    .iter()
                    .filter(|item| rreq.contains(item))
                    .cloned()
                    .collect();
                if kept.is_empty() {
                    left.remove("required");
                } else {
                    left.insert("required".into(), Value::Array(kept));
                }
            } else {
                left.remove("required");
            }
            Some(Value::Object(left))
        }
        (Some(v), _) | (None, Some(v)) => Some(v),
        (None, None) => None,
    }
}

async fn load_tenant_specs(
    state: &AppState,
    tenant: Uuid,
) -> ApiResult<Vec<opngw_waf::openapi::Spec>> {
    let apis = state.config.apis(tenant).await?;
    let mut specs = Vec::new();
    for api in apis {
        if let Some(schema) = api.schema
            && let Ok(compiled) = opngw_waf::openapi::Spec::compile(&schema.document)
        {
            specs.push(compiled);
        }
    }
    Ok(specs)
}

fn is_documented(specs: &[opngw_waf::openapi::Spec], method: &str, path_template: &str) -> bool {
    // Substitute placeholder segments with representative sample tokens so Spec::check matches.
    let probe: String = path_template
        .split('/')
        .map(|seg| {
            if seg.starts_with("{uuid") && seg.ends_with('}') {
                "550e8400-e29b-41d4-a716-446655440000"
            } else if seg.starts_with('{') && seg.ends_with('}') {
                "1"
            } else {
                seg
            }
        })
        .collect::<Vec<_>>()
        .join("/");
    let probe = if probe.is_empty() {
        "/"
    } else {
        probe.as_str()
    };
    let headers = axum::http::HeaderMap::new();
    let req = opngw_waf::openapi::Request {
        method,
        path: probe,
        version: None,
        query: "",
        headers: &headers,
    };
    specs.iter().any(|spec| {
        let matched = spec.check(&req);
        !matched
            .violations
            .iter()
            .any(|v| v.check == "path" || v.check == "method")
    })
}
