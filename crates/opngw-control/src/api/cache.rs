//! Tenant-isolated cache purge API (`POST /api/v1/tenants/{tenant}/cache/purge`, M13).
//!
//! Broadcasts a `cache_purge` command over the Sync `Queries` stream to all connected edge (L1)
//! and gateway (L2) nodes. Every node purges strictly entries keyed under `tenant`.

use axum::Json;
use axum::extract::{Path, State};
use opngw_core::config::normalize_host;
use opngw_core::regional::{CachePurgeAck, CachePurgeRequest};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use super::config::{audit, tenant_scope};
use super::{ApiError, ApiResult, AppStateRef, Authed};
use crate::domain::Permission;

/// Request body for purging tenant-isolated cached responses across edge (L1) and gateway (L2)
/// tiers.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CachePurgeInput {
    /// Purge every cached entry belonging to this tenant.
    #[serde(default)]
    pub all: bool,
    /// Exact paths (`/catalog/1`) or prefix wildcards (`/catalog/*`) to purge (at most 100).
    #[serde(default)]
    pub paths: Vec<String>,
    /// Cache tags (`Cache-Tag` / `Surrogate-Key` values) to purge (at most 50).
    #[serde(default)]
    pub tags: Vec<String>,
    /// Optional host filter (without port).
    #[serde(default)]
    pub host: Option<String>,
}

/// Summary of a cluster-wide tenant cache purge.
#[derive(Debug, Serialize, ToSchema)]
pub struct CachePurgeResponse {
    /// Total tenant-owned entries removed across all reached edge and gateway nodes.
    pub purged_entries: u64,
    /// Connected edge and gateway nodes that acknowledged the purge.
    pub nodes_reached: usize,
    /// Connected nodes that did not answer in time or failed.
    pub nodes_missing: usize,
}

fn validate_purge(input: &CachePurgeInput) -> ApiResult<CachePurgeRequest> {
    if !input.all && input.paths.is_empty() && input.tags.is_empty() {
        return Err(ApiError::bad_request(
            "specify all = true, or at least one path or tag to purge",
        ));
    }
    if input.paths.len() > 100 {
        return Err(ApiError::bad_request("at most 100 paths per purge request"));
    }
    for path in &input.paths {
        if !path.starts_with('/')
            || path.len() > 512
            || path.bytes().any(|b| b <= 0x20 || b == 0x7f)
        {
            return Err(ApiError::bad_request(format!(
                "invalid purge path {path:?}: must start with '/' without whitespace"
            )));
        }
    }
    if input.tags.len() > 50 {
        return Err(ApiError::bad_request("at most 50 tags per purge request"));
    }
    for tag in &input.tags {
        if tag.trim().is_empty() || tag.len() > 128 || tag.bytes().any(|b| b <= 0x20 || b == 0x7f) {
            return Err(ApiError::bad_request(format!(
                "invalid cache tag {tag:?}: must be 1–128 printable non-whitespace characters"
            )));
        }
    }
    let host = match input.host.as_deref().map(str::trim) {
        None | Some("") => None,
        Some(h) => Some(
            normalize_host(h)
                .ok_or_else(|| ApiError::bad_request(format!("invalid host {h:?}")))?,
        ),
    };
    Ok(CachePurgeRequest {
        all: input.all,
        paths: input.paths.clone(),
        tags: input.tags.clone(),
        host,
    })
}

/// Purges cached responses of a tenant across all connected edge (L1) and gateway (L2) nodes.
#[utoipa::path(post, path = "/api/v1/tenants/{tenant}/cache/purge", tag = "configuration",
    request_body = CachePurgeInput,
    params(("tenant" = Uuid, Path)),
    responses((status = 200, body = CachePurgeResponse), (status = 400, body = super::ErrorBody)))]
pub async fn purge(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
    Json(input): Json<CachePurgeInput>,
) -> ApiResult<Json<CachePurgeResponse>> {
    let (org, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigWrite, scope)?;
    let request = validate_purge(&input)?;
    let filter = serde_json::to_vec(&request).map_err(|e| ApiError::internal(&e))?;
    let answers = state
        .hub
        .regional()
        .ask_all_nodes(tenant, "cache_purge", &filter)
        .await;
    let mut purged_entries = 0u64;
    for payload in &answers.payloads {
        if let Ok(ack) = serde_json::from_slice::<CachePurgeAck>(payload) {
            purged_entries = purged_entries.saturating_add(ack.purged);
        }
    }
    let entry = audit(
        &authed,
        org,
        tenant,
        "cache.purge",
        format!("tenant:{tenant}"),
    )
    .after(&request);
    let _ = state.store.record_audit(entry).await;
    Ok(Json(CachePurgeResponse {
        purged_entries,
        nodes_reached: answers.payloads.len(),
        nodes_missing: answers.missing,
    }))
}
