//! Analytics Engine (ADR-0140 §4): the SQL API in Cloudflare's shape, under
//! `/tenants/{tenant}/analytics_engine/sql` and, so that Cloudflare's examples work with another
//! base URL, `/client/v4/accounts/{tenant}/analytics_engine/sql`; and the tenant's datasets.
//! Both need `config:read` on the tenant.

use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Path, Query, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

use super::config::tenant_scope;
use super::{ApiResult, AppStateRef, Authed};
use crate::analytics_engine::{self as engine, sql};
use crate::store::AnalyticsDataset;

pub(super) fn routes() -> Router<AppStateRef> {
    Router::new()
        .route(
            "/tenants/{tenant}/analytics_engine/sql",
            post(query).layer(DefaultBodyLimit::max(sql::MAX_SQL + 1024)),
        )
        .route("/tenants/{tenant}/analytics_engine/datasets", get(datasets))
}

/// Cloudflare's path, below `/client/v4`.
pub(super) fn cloudflare_routes() -> Router<AppStateRef> {
    Router::new().route(
        "/accounts/{tenant}/analytics_engine/sql",
        post(cloudflare_query).layer(DefaultBodyLimit::max(sql::MAX_SQL + 1024)),
    )
}

/// Paging of the console (ADR-0140 §4): used when the query has no LIMIT and no OFFSET.
#[derive(Debug, Default, Deserialize, IntoParams)]
#[serde(default)]
pub struct SqlPage {
    /// 1 and up.
    pub page: Option<u64>,
    /// 1–1000.
    pub per_page: Option<u64>,
}

/// A plain-text answer with a status, as Cloudflare's SQL API answers errors.
fn text(status: u16, message: String) -> Response {
    let status = StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    (
        status,
        [(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/plain; charset=utf-8"),
        )],
        message,
    )
        .into_response()
}

async fn run(
    state: &AppStateRef,
    authed: &Authed,
    tenant: Uuid,
    body: &Bytes,
    page: &SqlPage,
) -> Response {
    if let Err(e) = tenant_scope(state, authed, tenant).await {
        return e.into_response();
    }
    let Ok(text_body) = std::str::from_utf8(body) else {
        return text(400, "the query is not UTF-8 text".into());
    };
    if text_body.trim().is_empty() {
        return text(400, "the body is the SQL query".into());
    }
    let paging = match (page.page, page.per_page) {
        (None, None) => None,
        (p, n) => {
            let n = n.unwrap_or(50);
            if !(1..=1000).contains(&n) {
                return text(400, "per_page is 1 to 1000".into());
            }
            Some((p.unwrap_or(1).max(1), n))
        }
    };
    match engine::query(state, tenant, text_body, paging).await {
        Ok(answer) => {
            let mut response = (
                [(
                    header::CONTENT_TYPE,
                    HeaderValue::from_static(answer.content_type),
                )],
                answer.body,
            )
                .into_response();
            if let Ok(v) = HeaderValue::from_str(&answer.before_limit.to_string()) {
                response
                    .headers_mut()
                    .insert("x-opngw-rows-before-limit", v);
            }
            response
        }
        Err(e) => text(e.status, e.message),
    }
}

/// Runs a query of Analytics Engine's SQL (the body, plain text) over the tenant's datasets.
/// Answers `FORMAT JSON` (default), `JSONEachRow` or `TabSeparated`; errors as plain text.
#[utoipa::path(post, path = "/api/v1/tenants/{tenant}/analytics_engine/sql",
    tag = "analytics_engine", request_body(content = String, content_type = "text/plain"),
    params(("tenant" = Uuid, Path), SqlPage),
    responses((status = 200, description = "The result in the query's format"),
        (status = 422, description = "The query is not supported (plain text)")))]
pub async fn query(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
    Query(page): Query<SqlPage>,
    body: Bytes,
) -> Response {
    run(&state, &authed, tenant, &body, &page).await
}

async fn cloudflare_query(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
    body: Bytes,
) -> Response {
    run(&state, &authed, tenant, &body, &SqlPage::default()).await
}

/// Filter and page of the datasets.
#[derive(Debug, Default, Deserialize, IntoParams)]
#[serde(default)]
pub struct DatasetQuery {
    /// Part of the name.
    pub q: String,
    /// Only datasets this application writes.
    pub application: Option<Uuid>,
    pub offset: i64,
    /// 1–200, default 50.
    pub limit: Option<i64>,
}

/// A page of datasets.
#[derive(Debug, Serialize, ToSchema)]
pub struct DatasetPage {
    pub datasets: Vec<AnalyticsDataset>,
    pub total: i64,
    /// Days data points are kept.
    pub retention_days: u32,
}

/// The tenant's Analytics Engine datasets, by name, with the bindings that write them.
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/analytics_engine/datasets",
    tag = "analytics_engine", params(("tenant" = Uuid, Path), DatasetQuery),
    responses((status = 200, body = DatasetPage)))]
pub async fn datasets(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
    Query(query): Query<DatasetQuery>,
) -> ApiResult<Json<DatasetPage>> {
    tenant_scope(&state, &authed, tenant).await?;
    let limit = query.limit.unwrap_or(50).clamp(1, 200);
    let (datasets, total) = state
        .databases
        .analytics_datasets(
            tenant,
            (query.q.trim(), query.application),
            query.offset.max(0),
            limit,
        )
        .await?;
    Ok(Json(DatasetPage {
        datasets,
        total,
        retention_days: state.analytics_engine.retention_days,
    }))
}
