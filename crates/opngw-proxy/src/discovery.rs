//! Bounded in-memory API discovery and schema learner per tenant (M11, PLAN §5.8).
//!
//! Tracks observed `(host, method, path_template)` endpoints strictly in RAM (never persisted to
//! disk, never retaining request values). Queried by the control plane over the Sync `Queries`
//! stream (`kind = "api_discovery"`, respecting data-region pinning).

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::{Mutex, PoisonError};

use opngw_core::regional::{DiscoveredEndpoint, QueryFilter};
use opngw_waf::discovery::{
    LearnedSchema, MAX_QUERY_PARAMS, ScalarKind, infer_query_params, normalize_path,
};

/// Maximum discovered endpoints retained per tenant in memory.
pub const MAX_ENDPOINTS_PER_TENANT: usize = 500;
/// Maximum tenants tracked in memory on one gateway.
const MAX_TENANTS: usize = 512;

/// One observed API request recorded on completion.
#[derive(Debug)]
pub struct Observation<'a> {
    /// Request host (without port).
    pub host: &'a str,
    /// Matched route key (`host/prefix`).
    pub route: &'a str,
    /// Uppercase HTTP method.
    pub method: &'a str,
    /// Path without API version segment.
    pub path: &'a str,
    /// Raw query string (without `?`).
    pub query: &'a str,
    /// Request content type (MIME without parameters), if any.
    pub content_type: Option<&'a str>,
    /// Auth method (`public`, `api_key`, `oauth`).
    pub auth_method: &'a str,
    /// HTTP response status code.
    pub status: u16,
    /// Optional learned JSON request body schema.
    pub body_schema: Option<LearnedSchema>,
    /// Unix timestamp in milliseconds.
    pub at_ms: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct EndpointKey {
    host: String,
    method: String,
    path_template: String,
}

#[derive(Debug)]
struct Entry {
    route: String,
    hits: u64,
    first_seen_ms: i64,
    last_seen_ms: i64,
    statuses: BTreeSet<u16>,
    auth_methods: BTreeSet<String>,
    query_params: BTreeMap<String, ScalarKind>,
    content_types: BTreeSet<String>,
    body_schema: Option<LearnedSchema>,
}

/// Bounded in-memory API discovery table per tenant.
#[derive(Debug, Default)]
pub struct ApiDiscovery {
    tenants: Mutex<HashMap<String, HashMap<EndpointKey, Entry>>>,
}

impl ApiDiscovery {
    /// Records one completed routed request for `tenant`.
    pub fn record(&self, tenant: &str, obs: Observation<'_>) {
        let (path_template, _) = normalize_path(obs.path);
        let key = EndpointKey {
            host: obs.host.to_owned(),
            method: obs.method.to_owned(),
            path_template,
        };
        let mut tenants = self.tenants.lock().unwrap_or_else(PoisonError::into_inner);
        if !tenants.contains_key(tenant) && tenants.len() >= MAX_TENANTS {
            return;
        }
        let map = tenants.entry(tenant.to_owned()).or_default();
        if !map.contains_key(&key) && map.len() >= MAX_ENDPOINTS_PER_TENANT {
            return;
        }
        let entry = map.entry(key).or_insert_with(|| Entry {
            route: obs.route.to_owned(),
            hits: 0,
            first_seen_ms: obs.at_ms,
            last_seen_ms: obs.at_ms,
            statuses: BTreeSet::new(),
            auth_methods: BTreeSet::new(),
            query_params: BTreeMap::new(),
            content_types: BTreeSet::new(),
            body_schema: None,
        });
        entry.hits = entry.hits.saturating_add(1);
        entry.last_seen_ms = entry.last_seen_ms.max(obs.at_ms);
        entry.first_seen_ms = entry.first_seen_ms.min(obs.at_ms);
        if entry.statuses.len() < 16 {
            entry.statuses.insert(obs.status);
        }
        if !obs.auth_method.is_empty() && entry.auth_methods.len() < 8 {
            entry.auth_methods.insert(obs.auth_method.to_owned());
        }
        if let Some(ct) = obs.content_type
            && !ct.is_empty()
            && entry.content_types.len() < 8
        {
            entry.content_types.insert(ct.to_owned());
        }
        for (name, kind) in infer_query_params(obs.query) {
            if let Some(existing) = entry.query_params.get_mut(&name) {
                *existing = existing.widen(kind);
            } else if entry.query_params.len() < MAX_QUERY_PARAMS {
                entry.query_params.insert(name, kind);
            }
        }
        if let Some(schema) = obs.body_schema {
            match &mut entry.body_schema {
                Some(existing) => existing.merge(schema, 0),
                slot @ None => *slot = Some(schema),
            }
        }
    }

    /// Returns discovered endpoints for `tenant` matching `filter.route` (prefix), sorted by hit
    /// count descending, up to `filter.limit`.
    #[must_use]
    pub fn query(&self, tenant: &str, filter: &QueryFilter) -> Vec<DiscoveredEndpoint> {
        let limit = filter.limit.clamp(1, MAX_ENDPOINTS_PER_TENANT);
        let tenants = self.tenants.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(map) = tenants.get(tenant) else {
            return Vec::new();
        };
        let mut out: Vec<DiscoveredEndpoint> = map
            .iter()
            .filter(|(_, e)| {
                filter
                    .route
                    .as_deref()
                    .is_none_or(|prefix| e.route.starts_with(prefix))
            })
            .map(|(k, e)| DiscoveredEndpoint {
                host: k.host.clone(),
                route: e.route.clone(),
                method: k.method.clone(),
                path_template: k.path_template.clone(),
                hits: e.hits,
                first_seen_ms: e.first_seen_ms,
                last_seen_ms: e.last_seen_ms,
                statuses: e.statuses.iter().copied().collect(),
                auth_methods: e.auth_methods.iter().cloned().collect(),
                query_params: e
                    .query_params
                    .iter()
                    .map(|(n, kind)| (n.clone(), kind.as_str().to_owned()))
                    .collect(),
                content_types: e.content_types.iter().cloned().collect(),
                request_schema: e.body_schema.as_ref().map(LearnedSchema::to_json_schema),
            })
            .collect();
        out.sort_by(|a, b| {
            b.hits
                .cmp(&a.hits)
                .then_with(|| a.path_template.cmp(&b.path_template))
                .then_with(|| a.method.cmp(&b.method))
        });
        out.truncate(limit);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn merges_path_templates_query_types_and_body_schemas() {
        let store = ApiDiscovery::default();
        store.record(
            "t1",
            Observation {
                host: "api.example.com",
                route: "api.example.com/orders",
                method: "POST",
                path: "/orders/42",
                query: "dry_run=true&limit=10",
                content_type: Some("application/json"),
                auth_method: "api_key",
                status: 201,
                body_schema: LearnedSchema::from_json_bytes(
                    br#"{"email":"a@example.com","qty":2}"#,
                ),
                at_ms: 1_000,
            },
        );
        store.record(
            "t1",
            Observation {
                host: "api.example.com",
                route: "api.example.com/orders",
                method: "POST",
                path: "/orders/99",
                query: "dry_run=false&limit=10.5",
                content_type: Some("application/json"),
                auth_method: "api_key",
                status: 200,
                body_schema: LearnedSchema::from_json_bytes(
                    br#"{"email":"b@example.com","qty":3,"note":"rush"}"#,
                ),
                at_ms: 2_000,
            },
        );

        let items = store.query(
            "t1",
            &QueryFilter {
                limit: 50,
                ..QueryFilter::default()
            },
        );
        assert_eq!(items.len(), 1);
        let ep = &items[0];
        assert_eq!(ep.path_template, "/orders/{id}");
        assert_eq!(ep.hits, 2);
        assert_eq!(ep.statuses, vec![200, 201]);
        assert!(
            ep.query_params
                .contains(&("dry_run".into(), "boolean".into()))
        );
        assert!(ep.query_params.contains(&("limit".into(), "number".into())));
        let schema = ep.request_schema.as_ref().unwrap();
        assert_eq!(schema["properties"]["email"]["format"], "email");
        assert_eq!(schema["required"], serde_json::json!(["email", "qty"]));
    }
}
