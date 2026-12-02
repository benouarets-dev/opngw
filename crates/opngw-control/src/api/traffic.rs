//! Traffic log of a tenant (M8, PLAN §5.10): one entry per routed request, reported by the
//! gateways, kept as the tenant's retention says (ADR-0038).

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, HeaderValue};
use opngw_core::regional::{QueryFilter, TrafficLine};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use uuid::Uuid;

use super::config::tenant_scope;
use super::{ApiError, ApiResult, AppState, AppStateRef, Authed};
use crate::domain::Permission;
use crate::gateway::{TrafficEntry, TrafficFilter};

/// Filter of the traffic log.
#[derive(Debug, Deserialize, utoipa::IntoParams)]
pub struct TrafficQuery {
    /// Only entries with an id below (next page).
    pub before: Option<i64>,
    /// Status code (`404`) or class (`5xx`).
    pub status: Option<String>,
    /// Route prefix, e.g. `api.example.com/orders`.
    pub route: Option<String>,
    /// Exact request id.
    pub request_id: Option<String>,
    /// Exact API key id or OAuth client id.
    pub credential: Option<String>,
    /// At most this many (default 100, at most 500).
    pub limit: Option<i64>,
    /// Only entries before this time (Unix milliseconds; paging, also across the gateways of a
    /// data region).
    pub before_at: Option<i64>,
}

pub(super) use crate::gateway::from_ms;

/// `x-opngw-partial: <n>` when `n` gateways of the data region did not answer.
pub(super) fn partial(missing: usize) -> HeaderMap {
    let mut headers = HeaderMap::new();
    if missing > 0 {
        headers.insert("x-opngw-partial", HeaderValue::from(missing));
    }
    headers
}

/// Records of a pinned tenant from the gateways of its region (ADR-0042); the second value counts
/// the gateways that did not answer.
pub(super) async fn regional<T: DeserializeOwned>(
    state: &AppState,
    region: &str,
    tenant: Uuid,
    kind: &str,
    filter: &QueryFilter,
) -> (Vec<T>, usize) {
    let body = serde_json::to_vec(filter).unwrap_or_default();
    let answers = state.hub.regional().ask(region, tenant, kind, &body).await;
    let mut missing = answers.missing;
    let mut records = Vec::new();
    for payload in answers.payloads {
        match serde_json::from_slice::<Vec<T>>(&payload) {
            Ok(mut found) => records.append(&mut found),
            Err(_) => missing += 1,
        }
    }
    (records, missing)
}

/// The data region a tenant is pinned to.
pub(super) async fn region_of(state: &AppState, tenant: Uuid) -> ApiResult<Option<String>> {
    Ok(state.store.tenant(tenant).await?.and_then(|t| t.region))
}

/// `404` → 404–404, `5xx` → 500–599.
fn status_range(status: &str) -> Option<(u16, u16)> {
    let status = status.trim().to_ascii_lowercase();
    if let Some(class) = status.strip_suffix("xx") {
        let class: u16 = class.parse().ok().filter(|c| (1..=5).contains(c))?;
        return Some((class * 100, class * 100 + 99));
    }
    let code: u16 = status.parse().ok().filter(|c| (100..=599).contains(c))?;
    Some((code, code))
}

/// Traffic log of a tenant, newest first. Readable with the configuration or the audit
/// permission. For a tenant pinned to a data region the records come from its gateways
/// (`x-opngw-partial` counts gateways that did not answer; page with `before_at`).
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/traffic", tag = "logs",
    params(("tenant" = Uuid, Path), TrafficQuery), responses((status = 200, body = Vec<TrafficEntry>)))]
pub async fn traffic(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
    Query(query): Query<TrafficQuery>,
) -> ApiResult<(HeaderMap, Json<Vec<TrafficEntry>>)> {
    let (_, scope) = tenant_scope(&state, &authed, tenant).await?;
    if !authed.actor.can(Permission::ConfigRead, scope)
        && !authed.actor.can(Permission::AuditRead, scope)
    {
        return Err(ApiError::forbidden());
    }
    let status = match query.status.as_deref().map(str::trim) {
        None | Some("") => None,
        Some(s) => Some(
            status_range(s)
                .ok_or_else(|| ApiError::bad_request("status: a code (404) or class (5xx)"))?,
        ),
    };
    let text = |v: Option<String>| v.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty());
    let filter = TrafficFilter {
        before: query.before,
        before_at: query.before_at.map(from_ms),
        status,
        route: text(query.route),
        request_id: text(query.request_id),
        credential: text(query.credential),
        limit: query.limit.unwrap_or(100).clamp(1, 500),
    };
    // Records from before the tenant was pinned stay central until they expire.
    let mut entries = state.config.traffic(tenant, &filter).await?;
    let mut missing = 0;
    if let Some(region) = region_of(&state, tenant).await? {
        let query = QueryFilter {
            before_ms: query.before_at,
            status: filter.status,
            route: filter.route.clone(),
            request_id: filter.request_id.clone(),
            credential: filter.credential.clone(),
            limit: usize::try_from(filter.limit).unwrap_or(100),
            ..QueryFilter::default()
        };
        let (lines, absent) =
            regional::<TrafficLine>(&state, &region, tenant, "traffic", &query).await;
        missing = absent;
        entries.extend(lines.into_iter().map(TrafficEntry::from_line));
        entries.sort_by_key(|e| std::cmp::Reverse(e.at));
        entries.truncate(usize::try_from(filter.limit).unwrap_or(100));
    }
    Ok((partial(missing), Json(entries)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_codes_and_classes() {
        assert_eq!(status_range("404"), Some((404, 404)));
        assert_eq!(status_range("5xx"), Some((500, 599)));
        assert_eq!(status_range("2XX"), Some((200, 299)));
        assert_eq!(status_range("6xx"), None);
        assert_eq!(status_range("abc"), None);
        assert_eq!(status_range("99"), None);
    }
}
