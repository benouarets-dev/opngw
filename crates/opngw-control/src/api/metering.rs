//! Tenant-wide usage metering, quota utilization and billing export (M13).

use std::collections::{BTreeMap, HashMap};
use std::fmt::Write as _;

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

use super::config::tenant_scope;
use super::{ApiError, ApiResult, AppStateRef, Authed};
use crate::clock;
use crate::gateway::{Api, Route, UsageCount, VersionUsageCount};

/// Maximum callers returned in the summary response.
const MAX_CALLERS: usize = 200;

/// Filter for tenant usage metering.
#[derive(Debug, Deserialize, IntoParams)]
pub struct MeteringQuery {
    /// Days up to today (UTC), 1–90 (default 30).
    pub days: Option<u16>,
    /// Filter to one API id.
    pub api_id: Option<Uuid>,
    /// Filter to one caller (`key:<id>`, `client:<id>`, or `anonymous`).
    pub caller: Option<String>,
}

/// Filter for usage billing export.
#[derive(Debug, Deserialize, IntoParams)]
pub struct ExportQuery {
    /// Days up to today (UTC), 1–90 (default 30).
    pub days: Option<u16>,
    /// Output format: `csv` (default) or `json`.
    pub format: Option<String>,
    /// Filter to one API id.
    pub api_id: Option<Uuid>,
}

/// Aggregated usage summary of a tenant for metering and billing.
#[derive(Debug, Serialize, ToSchema)]
pub struct UsageSummary {
    /// Tenant.
    pub tenant_id: Uuid,
    /// Number of UTC days covered, ending today.
    pub days: u16,
    /// First UTC day included (`YYYY-MM-DD`).
    pub since: String,
    /// Total metered requests in the window.
    pub total_requests: u64,
    /// Breakdown per API, highest request volume first.
    pub by_api: Vec<ApiUsageTotal>,
    /// Breakdown per caller, highest request volume first.
    pub by_caller: Vec<MeteredCaller>,
    /// Requests per UTC day, oldest day first.
    pub daily: Vec<MeteredDay>,
    /// Active quota utilization across routes of the tenant.
    pub quotas: Vec<QuotaUtilization>,
}

/// Metered request total for one API.
#[derive(Debug, Serialize, ToSchema)]
pub struct ApiUsageTotal {
    /// API id.
    pub api_id: String,
    /// API name (absent if deleted).
    pub api_name: Option<String>,
    /// Requests in the window.
    pub requests: u64,
    /// Last metered request.
    #[serde(with = "time::serde::rfc3339::option")]
    pub last_at: Option<OffsetDateTime>,
}

/// Metered request total for one caller.
#[derive(Debug, Serialize, ToSchema)]
pub struct MeteredCaller {
    /// `api_key`, `oauth_client` or `anonymous`.
    pub kind: &'static str,
    /// API key id or OAuth client id.
    pub id: Option<String>,
    /// API key label (if known).
    pub name: Option<String>,
    /// Requests in the window.
    pub requests: u64,
    /// Last metered request.
    #[serde(with = "time::serde::rfc3339")]
    pub last_at: OffsetDateTime,
}

/// Metered request total on one UTC day.
#[derive(Debug, Serialize, ToSchema)]
pub struct MeteredDay {
    /// Day (`YYYY-MM-DD`).
    pub day: String,
    /// Requests on that day.
    pub requests: u64,
}

/// Quota utilization for one quota key and period.
#[derive(Debug, Serialize, ToSchema)]
pub struct QuotaUtilization {
    /// Quota identifier (`<route>#q<index>`).
    pub quota_id: String,
    /// Matched route display label if still configured.
    pub route: Option<String>,
    /// Credential id or pseudonymized client key.
    pub key: String,
    /// Quota period label (day or month).
    pub period: String,
    /// Consumed requests in the period.
    pub used: u64,
    /// Configured request limit if the route quota still exists.
    pub limit: Option<u64>,
    /// Percentage of `limit` consumed (0.0–100.0+), when `limit` is known.
    pub utilization_pct: Option<f64>,
}

/// Machine-readable billing export payload (`format=json`).
#[derive(Debug, Serialize, ToSchema)]
pub struct UsageExport {
    /// Tenant.
    pub tenant_id: Uuid,
    /// Days covered.
    pub days: u16,
    /// First day included (`YYYY-MM-DD`).
    pub since: String,
    /// Export timestamp.
    #[serde(with = "time::serde::rfc3339")]
    pub exported_at: OffsetDateTime,
    /// Total metered requests across all exported records.
    pub total_requests: u64,
    /// Granular daily billing records.
    pub records: Vec<BillingRecord>,
    /// Current quota utilization.
    pub quotas: Vec<QuotaUtilization>,
}

/// One daily billing record (API + version + caller + UTC day).
#[derive(Debug, Serialize, ToSchema)]
pub struct BillingRecord {
    /// UTC day (`YYYY-MM-DD`).
    pub day: String,
    /// API id.
    pub api_id: String,
    /// API name (if still present).
    pub api_name: Option<String>,
    /// API version name (empty for unversioned routes).
    pub version: String,
    /// `api_key`, `oauth_client` or `anonymous`.
    pub caller_kind: &'static str,
    /// API key id or OAuth client id.
    pub caller_id: Option<String>,
    /// API key label (if still present).
    pub caller_name: Option<String>,
    /// Metered request count.
    pub requests: u64,
    /// Timestamp of the last metered request in this bucket.
    #[serde(with = "time::serde::rfc3339")]
    pub last_at: OffsetDateTime,
}

fn parse_days(days: Option<u16>) -> ApiResult<(u16, String)> {
    let days = days.unwrap_or(30);
    if !(1..=90).contains(&days) {
        return Err(ApiError::bad_request("days must be 1–90"));
    }
    let since = (clock::now() - time::Duration::days(i64::from(days) - 1))
        .date()
        .to_string();
    Ok((days, since))
}

fn decode_caller(raw: &str) -> (&'static str, Option<String>) {
    if let Some(id) = raw.strip_prefix("key:") {
        ("api_key", Some(id.to_owned()))
    } else if let Some(id) = raw.strip_prefix("client:") {
        ("oauth_client", Some(id.to_owned()))
    } else {
        ("anonymous", None)
    }
}

fn unix_to_ts(secs: i64) -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(secs).unwrap_or(OffsetDateTime::UNIX_EPOCH)
}

fn route_quota_limits(routes: &[Route]) -> HashMap<String, (String, u64)> {
    let mut map = HashMap::new();
    for route in routes {
        let base = match (&route.host, &route.version) {
            (Some(host), Some(ver)) => format!("{host}{}@v{ver}", route.prefix),
            (Some(host), None) => format!("{host}{}", route.prefix),
            (None, Some(ver)) => format!("{}@v{ver}", route.prefix),
            (None, None) => route.prefix.clone(),
        };
        let alt = route.host.as_deref().map_or_else(
            || format!("*{}", route.prefix),
            |host| format!("{host}{}", route.prefix),
        );
        for (idx, quota) in route.quotas.iter().enumerate() {
            map.insert(format!("{base}#q{idx}"), (base.clone(), quota.requests));
            map.entry(format!("{alt}#q{idx}"))
                .or_insert_with(|| (base.clone(), quota.requests));
        }
    }
    map
}

fn build_quotas(rows: &[UsageCount], routes: &[Route]) -> Vec<QuotaUtilization> {
    let limits = route_quota_limits(routes);
    rows.iter()
        .map(|row| {
            let (route, limit) = limits
                .get(&row.quota)
                .map_or((None, None), |(r, lim)| (Some(r.clone()), Some(*lim)));
            let utilization_pct = limit.and_then(|lim| {
                if lim == 0 {
                    None
                } else {
                    #[allow(clippy::cast_precision_loss)]
                    let pct = (row.count as f64 / lim as f64) * 100.0;
                    Some((pct * 100.0).round() / 100.0)
                }
            });
            QuotaUtilization {
                quota_id: row.quota.clone(),
                route,
                key: row.key.clone(),
                period: row.period.clone(),
                used: row.count,
                limit,
                utilization_pct,
            }
        })
        .collect()
}

fn filter_counts(
    counts: Vec<VersionUsageCount>,
    api_id: Option<Uuid>,
    caller: Option<&str>,
) -> Vec<VersionUsageCount> {
    let api_filter = api_id.map(|id| id.to_string());
    let caller_filter = caller.map(|c| if c == "anonymous" { "" } else { c });
    counts
        .into_iter()
        .filter(|c| api_filter.as_deref().is_none_or(|a| c.api == a))
        .filter(|c| caller_filter.is_none_or(|f| c.caller == f))
        .collect()
}

fn summarize(
    tenant_id: Uuid,
    days: u16,
    since: String,
    counts: &[VersionUsageCount],
    apis: &[Api],
    key_names: &HashMap<String, String>,
    quotas: Vec<QuotaUtilization>,
) -> UsageSummary {
    let api_names: HashMap<String, String> = apis
        .iter()
        .map(|a| (a.id.to_string(), a.name.clone()))
        .collect();
    let mut total_requests: u64 = 0;
    let mut per_api: HashMap<&str, (u64, i64)> = HashMap::new();
    let mut per_caller: HashMap<&str, (u64, i64)> = HashMap::new();
    let mut daily_map: BTreeMap<&str, u64> = BTreeMap::new();

    for c in counts {
        total_requests = total_requests.saturating_add(c.count);
        let api_entry = per_api.entry(&c.api).or_default();
        api_entry.0 = api_entry.0.saturating_add(c.count);
        api_entry.1 = api_entry.1.max(c.last_at);

        let caller_entry = per_caller.entry(&c.caller).or_default();
        caller_entry.0 = caller_entry.0.saturating_add(c.count);
        caller_entry.1 = caller_entry.1.max(c.last_at);

        *daily_map.entry(&c.day).or_default() += c.count;
    }

    let mut by_api: Vec<ApiUsageTotal> = per_api
        .into_iter()
        .map(|(api_id, (requests, last_at))| ApiUsageTotal {
            api_name: api_names.get(api_id).cloned(),
            api_id: api_id.to_owned(),
            requests,
            last_at: (requests > 0).then(|| unix_to_ts(last_at)),
        })
        .collect();
    by_api.sort_by(|a, b| b.requests.cmp(&a.requests).then(a.api_id.cmp(&b.api_id)));

    let mut by_caller: Vec<MeteredCaller> = per_caller
        .into_iter()
        .map(|(raw, (requests, last_at))| {
            let (kind, id) = decode_caller(raw);
            let name = id
                .as_ref()
                .filter(|_| kind == "api_key")
                .and_then(|k| key_names.get(k).cloned());
            MeteredCaller {
                kind,
                id,
                name,
                requests,
                last_at: unix_to_ts(last_at),
            }
        })
        .collect();
    by_caller.sort_by(|a, b| b.requests.cmp(&a.requests).then(b.last_at.cmp(&a.last_at)));
    by_caller.truncate(MAX_CALLERS);

    let daily = daily_map
        .into_iter()
        .map(|(day, requests)| MeteredDay {
            day: day.to_owned(),
            requests,
        })
        .collect();

    UsageSummary {
        tenant_id,
        days,
        since,
        total_requests,
        by_api,
        by_caller,
        daily,
        quotas,
    }
}

fn to_billing_records(
    counts: &[VersionUsageCount],
    apis: &[Api],
    key_names: &HashMap<String, String>,
) -> Vec<BillingRecord> {
    let api_names: HashMap<String, String> = apis
        .iter()
        .map(|a| (a.id.to_string(), a.name.clone()))
        .collect();
    counts
        .iter()
        .map(|c| {
            let (caller_kind, caller_id) = decode_caller(&c.caller);
            let caller_name = caller_id
                .as_ref()
                .filter(|_| caller_kind == "api_key")
                .and_then(|id| key_names.get(id).cloned());
            BillingRecord {
                day: c.day.clone(),
                api_name: api_names.get(&c.api).cloned(),
                api_id: c.api.clone(),
                version: c.version.clone(),
                caller_kind,
                caller_id,
                caller_name,
                requests: c.count,
                last_at: unix_to_ts(c.last_at),
            }
        })
        .collect()
}

/// Escapes a CSV cell per RFC 4180 and neutralizes spreadsheet formula prefixes.
fn csv_cell(value: &str) -> String {
    let safe = if value
        .bytes()
        .next()
        .is_some_and(|b| matches!(b, b'=' | b'+' | b'-' | b'@' | b'\t' | b'\r'))
    {
        format!("'{value}")
    } else {
        value.to_owned()
    };
    if safe.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", safe.replace('"', "\"\""))
    } else {
        safe
    }
}

fn render_csv(tenant_id: Uuid, records: &[BillingRecord]) -> String {
    let mut out = String::from(
        "day,tenant_id,api_id,api_name,version,caller_kind,caller_id,caller_name,requests,last_at\n",
    );
    let tenant_str = tenant_id.to_string();
    for r in records {
        let last_at = clock::format(r.last_at);
        let _ = writeln!(
            out,
            "{},{},{},{},{},{},{},{},{},{}",
            csv_cell(&r.day),
            csv_cell(&tenant_str),
            csv_cell(&r.api_id),
            csv_cell(r.api_name.as_deref().unwrap_or("")),
            csv_cell(&r.version),
            csv_cell(r.caller_kind),
            csv_cell(r.caller_id.as_deref().unwrap_or("")),
            csv_cell(r.caller_name.as_deref().unwrap_or("")),
            r.requests,
            csv_cell(&last_at),
        );
    }
    out
}

/// Tenant-wide API usage metering summary and quota utilization.
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/usage", tag = "logs",
    params(("tenant" = Uuid, Path), MeteringQuery),
    responses((status = 200, body = UsageSummary)))]
pub async fn summary(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
    Query(query): Query<MeteringQuery>,
) -> ApiResult<Json<UsageSummary>> {
    tenant_scope(&state, &authed, tenant).await?;
    let (days, since) = parse_days(query.days)?;
    let counts = filter_counts(
        state.config.tenant_version_usage(tenant, &since).await?,
        query.api_id,
        query.caller.as_deref(),
    );
    let apis = state.config.apis(tenant).await?;
    let routes = state.config.routes(tenant).await?;
    let key_names = state
        .config
        .api_keys(tenant)
        .await?
        .into_iter()
        .map(|k| (k.id, k.name))
        .collect();
    let quotas = build_quotas(&state.config.tenant_quota_usage(tenant).await?, &routes);
    Ok(Json(summarize(
        tenant, days, since, &counts, &apis, &key_names, quotas,
    )))
}

/// Exports granular daily tenant usage for billing (`format=csv` or `format=json`).
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/usage/export", tag = "logs",
    params(("tenant" = Uuid, Path), ExportQuery),
    responses(
        (status = 200, description = "CSV or JSON billing export", body = UsageExport),
        (status = 400, body = super::ErrorBody),
    ))]
pub async fn export(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
    Query(query): Query<ExportQuery>,
) -> ApiResult<Response> {
    tenant_scope(&state, &authed, tenant).await?;
    let (days, since) = parse_days(query.days)?;
    let format = query.format.as_deref().unwrap_or("csv");
    if !matches!(format, "csv" | "json") {
        return Err(ApiError::bad_request("format must be csv or json"));
    }
    let counts = filter_counts(
        state.config.tenant_version_usage(tenant, &since).await?,
        query.api_id,
        None,
    );
    let apis = state.config.apis(tenant).await?;
    let routes = state.config.routes(tenant).await?;
    let key_names = state
        .config
        .api_keys(tenant)
        .await?
        .into_iter()
        .map(|k| (k.id, k.name))
        .collect();
    let records = to_billing_records(&counts, &apis, &key_names);
    if format == "json" {
        let total_requests = records.iter().map(|r| r.requests).sum();
        let quotas = build_quotas(&state.config.tenant_quota_usage(tenant).await?, &routes);
        return Ok(Json(UsageExport {
            tenant_id: tenant,
            days,
            since,
            exported_at: clock::now(),
            total_requests,
            records,
            quotas,
        })
        .into_response());
    }
    let csv = render_csv(tenant, &records);
    let mut response = (StatusCode::OK, csv).into_response();
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/csv; charset=utf-8"),
    );
    if let Ok(disposition) =
        HeaderValue::from_str(&format!("attachment; filename=\"usage-{tenant}.csv\""))
    {
        response
            .headers_mut()
            .insert(header::CONTENT_DISPOSITION, disposition);
    }
    Ok(response)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn csv_cell_quotes_and_neutralizes_formulas() {
        assert_eq!(csv_cell("plain"), "plain");
        assert_eq!(csv_cell("a,b"), "\"a,b\"");
        assert_eq!(csv_cell("=SUM(A1:A2)"), "'=SUM(A1:A2)");
        assert_eq!(csv_cell("+1,2"), "\"'+1,2\"");
    }

    #[test]
    fn summarizes_versioned_and_unversioned_usage() {
        let tenant = Uuid::now_v7();
        let orders_id = Uuid::now_v7();
        let billing_id = Uuid::now_v7();
        let apis = vec![
            Api {
                id: orders_id,
                tenant_id: tenant,
                name: "orders".into(),
                schema: None,
                versions: Vec::new(),
                created_at: OffsetDateTime::UNIX_EPOCH,
            },
            Api {
                id: billing_id,
                tenant_id: tenant,
                name: "billing".into(),
                schema: None,
                versions: Vec::new(),
                created_at: OffsetDateTime::UNIX_EPOCH,
            },
        ];
        let counts = vec![
            VersionUsageCount {
                tenant: tenant.to_string(),
                api: orders_id.to_string(),
                version: String::new(),
                caller: "key:k1".into(),
                day: "2026-11-24".into(),
                count: 10,
                last_at: 200,
            },
            VersionUsageCount {
                tenant: tenant.to_string(),
                api: orders_id.to_string(),
                version: "2".into(),
                caller: "key:k1".into(),
                day: "2026-11-25".into(),
                count: 5,
                last_at: 300,
            },
            VersionUsageCount {
                tenant: tenant.to_string(),
                api: billing_id.to_string(),
                version: String::new(),
                caller: String::new(),
                day: "2026-11-25".into(),
                count: 3,
                last_at: 250,
            },
        ];
        let keys = HashMap::from([("k1".to_owned(), "partner-app".to_owned())]);
        let s = summarize(
            tenant,
            30,
            "2026-10-27".into(),
            &counts,
            &apis,
            &keys,
            Vec::new(),
        );
        assert_eq!(s.total_requests, 18);
        assert_eq!(s.by_api.len(), 2);
        assert_eq!(s.by_api[0].api_name.as_deref(), Some("orders"));
        assert_eq!(s.by_api[0].requests, 15);
        assert_eq!(s.by_caller[0].name.as_deref(), Some("partner-app"));
        assert_eq!(s.by_caller[0].requests, 15);
        assert_eq!(s.by_caller[1].kind, "anonymous");
        assert_eq!(s.daily.len(), 2);
        assert_eq!(s.daily[1].requests, 8);
    }
}
