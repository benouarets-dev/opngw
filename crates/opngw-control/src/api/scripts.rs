//! Client-side script monitoring: script inventory and CSP violation reports (M11, PLAN §9.1).
//!
//! Read-only (`config:read`): queries connected gateways (`kind = "script_inventory"`, respecting
//! data-region pinning via ADR-0042) and merges observed `<script>` entries and browser CSP
//! violation reports across gateways.

use std::collections::{BTreeMap, BTreeSet};

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::HeaderMap;
use opngw_core::regional::{
    CspReportEntry, QueryFilter, ScriptInventoryEntry, ScriptInventorySnapshot,
};
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

use super::config::tenant_scope;
use super::traffic::{partial, region_of};
use super::{ApiResult, AppState, AppStateRef, Authed};
use crate::domain::Permission;

/// Query parameters for the client-side script inventory endpoint.
#[derive(Debug, Default, Deserialize, IntoParams)]
pub struct ScriptQuery {
    /// Optional page host filter (exact lowercase match).
    pub host: Option<String>,
    /// Return only unapproved scripts (`true` to focus on unexpected third-party scripts).
    #[serde(default)]
    pub unapproved_only: bool,
    /// Maximum entries returned per list (default 200, max 500).
    pub limit: Option<usize>,
}

/// View of one discovered client-side script.
#[derive(Debug, Serialize, ToSchema)]
pub struct ScriptEntryView {
    /// Page host where the script appeared.
    pub host: String,
    /// Sanitized script URL (query & fragment stripped).
    pub url: String,
    /// Extracted script host (empty for same-origin relative URLs).
    pub script_host: String,
    /// Whether the script source is covered by `waf.script_monitoring.allowed_sources`.
    pub approved: bool,
    /// Observed Subresource Integrity hashes (`integrity="..."`).
    pub integrity: Vec<String>,
    /// Sample page paths where the script appeared.
    pub pages: Vec<String>,
    /// Total observations across gateways.
    pub hits: u64,
    /// First observed timestamp (Unix ms).
    pub first_seen_ms: i64,
    /// Most recent observed timestamp (Unix ms).
    pub last_seen_ms: i64,
}

/// View of one aggregated CSP violation report.
#[derive(Debug, Serialize, ToSchema)]
pub struct CspViolationView {
    /// Page host.
    pub host: String,
    /// Sanitized document URL.
    pub document_uri: String,
    /// Violated/effective CSP directive.
    pub directive: String,
    /// Sanitized blocked resource URL (or `inline`/`eval`/`data`).
    pub blocked_uri: String,
    /// Sanitized source script file, if reported.
    pub source_file: String,
    /// Line number, if reported.
    pub line_number: u32,
    /// Total reports received across gateways.
    pub count: u64,
    /// Most recent report timestamp (Unix ms).
    pub last_seen_ms: i64,
}

/// Response of `GET /api/v1/tenants/{tenant}/security/scripts`.
#[derive(Debug, Serialize, ToSchema)]
pub struct ScriptInventoryResponse {
    /// Gateways that did not answer the live inventory query.
    pub partial_gateways: usize,
    /// Discovered scripts merged across gateways (unapproved first, then by hits).
    pub scripts: Vec<ScriptEntryView>,
    /// Aggregated CSP violation reports merged across gateways.
    pub violations: Vec<CspViolationView>,
}

/// Lists observed client-side scripts and browser CSP violation reports across gateways (M11).
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/security/scripts", tag = "firewall",
    params(("tenant" = Uuid, Path), ScriptQuery),
    responses((status = 200, body = ScriptInventoryResponse)))]
pub async fn inventory(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
    Query(query): Query<ScriptQuery>,
) -> ApiResult<(HeaderMap, Json<ScriptInventoryResponse>)> {
    let (_, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigRead, scope)?;

    let limit = query.limit.unwrap_or(200).clamp(1, 500);
    let (merged, missing) = fetch_inventory(&state, tenant, limit).await?;
    let host_filter = query
        .host
        .as_deref()
        .map(str::trim)
        .filter(|h| !h.is_empty());

    let mut scripts: Vec<ScriptEntryView> = merged
        .scripts
        .into_iter()
        .filter(|s| host_filter.is_none_or(|h| s.host.eq_ignore_ascii_case(h)))
        .filter(|s| !query.unapproved_only || !s.approved)
        .map(|s| ScriptEntryView {
            host: s.host,
            url: s.url,
            script_host: s.script_host,
            approved: s.approved,
            integrity: s.integrity,
            pages: s.pages,
            hits: s.hits,
            first_seen_ms: s.first_seen_ms,
            last_seen_ms: s.last_seen_ms,
        })
        .collect();
    scripts.truncate(limit);

    let mut violations: Vec<CspViolationView> = merged
        .violations
        .into_iter()
        .filter(|v| host_filter.is_none_or(|h| v.host.eq_ignore_ascii_case(h)))
        .map(|v| CspViolationView {
            host: v.host,
            document_uri: v.document_uri,
            directive: v.directive,
            blocked_uri: v.blocked_uri,
            source_file: v.source_file,
            line_number: v.line_number,
            count: v.count,
            last_seen_ms: v.last_seen_ms,
        })
        .collect();
    violations.truncate(limit);

    Ok((
        partial(missing),
        Json(ScriptInventoryResponse {
            partial_gateways: missing,
            scripts,
            violations,
        }),
    ))
}

async fn fetch_inventory(
    state: &AppState,
    tenant: Uuid,
    limit: usize,
) -> ApiResult<(ScriptInventorySnapshot, usize)> {
    let filter = QueryFilter {
        limit,
        ..QueryFilter::default()
    };
    let body = serde_json::to_vec(&filter).unwrap_or_default();
    let answers = match region_of(state, tenant).await? {
        Some(region) => {
            state
                .hub
                .regional()
                .ask(&region, tenant, "script_inventory", &body)
                .await
        }
        None => {
            state
                .hub
                .regional()
                .ask_all(tenant, "script_inventory", &body)
                .await
        }
    };
    let mut missing = answers.missing;
    let mut snapshots = Vec::new();
    for payload in answers.payloads {
        match serde_json::from_slice::<ScriptInventorySnapshot>(&payload) {
            Ok(snap) => snapshots.push(snap),
            Err(_) => missing += 1,
        }
    }
    Ok((merge_snapshots(snapshots), missing))
}

fn merge_snapshots(snapshots: Vec<ScriptInventorySnapshot>) -> ScriptInventorySnapshot {
    let mut scripts_by_key: BTreeMap<(String, String), ScriptInventoryEntry> = BTreeMap::new();
    let mut violations_by_key: BTreeMap<(String, String, String, String), CspReportEntry> =
        BTreeMap::new();
    for snap in snapshots {
        for s in snap.scripts {
            let key = (s.host.clone(), s.url.clone());
            match scripts_by_key.get_mut(&key) {
                Some(existing) => {
                    existing.hits = existing.hits.saturating_add(s.hits);
                    existing.first_seen_ms = existing.first_seen_ms.min(s.first_seen_ms);
                    existing.last_seen_ms = existing.last_seen_ms.max(s.last_seen_ms);
                    existing.approved &= s.approved;
                    merge_set(&mut existing.integrity, s.integrity, 4);
                    merge_set(&mut existing.pages, s.pages, 8);
                }
                None => {
                    scripts_by_key.insert(key, s);
                }
            }
        }
        for v in snap.violations {
            let key = (
                v.host.clone(),
                v.document_uri.clone(),
                v.directive.clone(),
                v.blocked_uri.clone(),
            );
            match violations_by_key.get_mut(&key) {
                Some(existing) => {
                    existing.count = existing.count.saturating_add(v.count);
                    existing.last_seen_ms = existing.last_seen_ms.max(v.last_seen_ms);
                }
                None => {
                    violations_by_key.insert(key, v);
                }
            }
        }
    }
    let mut scripts: Vec<ScriptInventoryEntry> = scripts_by_key.into_values().collect();
    scripts.sort_by(|a, b| {
        a.approved
            .cmp(&b.approved)
            .then_with(|| b.hits.cmp(&a.hits))
            .then_with(|| a.url.cmp(&b.url))
    });
    let mut violations: Vec<CspReportEntry> = violations_by_key.into_values().collect();
    violations.sort_by(|a, b| {
        b.count
            .cmp(&a.count)
            .then_with(|| b.last_seen_ms.cmp(&a.last_seen_ms))
    });
    ScriptInventorySnapshot {
        scripts,
        violations,
    }
}

fn merge_set(target: &mut Vec<String>, extra: Vec<String>, max: usize) {
    let mut set: BTreeSet<String> = target.iter().cloned().collect();
    set.extend(extra);
    *target = set.into_iter().take(max).collect();
}
