//! Traffic log (M8, PLAN §5.10): one record per routed request; the retention job removes expired
//! records (ADR-0038).

use crate::store::db::Db;
use sqlx::FromRow;
use uuid::Uuid;

use super::StoreResult;
use super::sqlite::ts;
use crate::clock;
use crate::gateway::{TrafficEntry, TrafficFilter};

/// Stores `(tenant, entry)` records of a node (unknown tenants are skipped); returns how many were
/// stored.
pub(super) async fn add(
    pool: &Db,
    node: Uuid,
    entries: &[(String, TrafficEntry)],
) -> StoreResult<usize> {
    let mut tx = pool.begin_write().await?;
    let mut stored = 0;
    for (tenant, e) in entries {
        let result = sqlx::query(
            "INSERT INTO traffic_log (tenant_id, node_id, at, request_id, route, version, method, status, \
             duration_us, auth, credential, client, upstream) \
             SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ? WHERE EXISTS (SELECT 1 FROM tenants WHERE id = ?)",
        )
        .bind(tenant)
        .bind(node.to_string())
        .bind(clock::format(e.at))
        .bind(&e.request_id)
        .bind(&e.route)
        .bind(&e.version)
        .bind(&e.method)
        .bind(i64::from(e.status))
        .bind(i64::try_from(e.duration_us).unwrap_or(i64::MAX))
        .bind(&e.auth)
        .bind(&e.credential)
        .bind(&e.client)
        .bind(&e.upstream)
        .bind(tenant)
        .execute(&mut *tx)
        .await?;
        stored += usize::try_from(result.rows_affected()).unwrap_or(0);
    }
    tx.commit().await?;
    Ok(stored)
}

#[derive(FromRow)]
struct Row {
    id: i64,
    at: String,
    request_id: String,
    route: String,
    version: String,
    method: String,
    status: i64,
    duration_us: i64,
    auth: String,
    credential: String,
    client: String,
    upstream: String,
}

/// Newest entries of a tenant, optionally filtered, before an id (paging).
pub(super) async fn list(
    pool: &Db,
    tenant: Uuid,
    filter: &TrafficFilter,
) -> StoreResult<Vec<TrafficEntry>> {
    let (from, to) = filter
        .status
        .map(|(from, to)| (i64::from(from), i64::from(to)))
        .unzip();
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT id, at, request_id, route, version, method, status, duration_us, auth, credential, client, \
         upstream FROM traffic_log \
         WHERE tenant_id = ? AND (? IS NULL OR id < ?) AND (? IS NULL OR at < ?) \
         AND (? IS NULL OR status BETWEEN ? AND ?) \
         AND (? IS NULL OR route LIKE ? || '%') AND (? IS NULL OR request_id = ?) \
         AND (? IS NULL OR credential = ?) ORDER BY id DESC LIMIT ?",
    )
    .bind(tenant.to_string())
    .bind(filter.before)
    .bind(filter.before)
    .bind(filter.before_at.map(clock::format))
    .bind(filter.before_at.map(clock::format))
    .bind(from)
    .bind(from)
    .bind(to)
    .bind(filter.route.as_deref())
    .bind(filter.route.as_deref())
    .bind(filter.request_id.as_deref())
    .bind(filter.request_id.as_deref())
    .bind(filter.credential.as_deref())
    .bind(filter.credential.as_deref())
    .bind(filter.limit)
    .fetch_all(pool)
    .await?;
    rows.into_iter().map(entry).collect()
}

fn entry(r: Row) -> StoreResult<TrafficEntry> {
    Ok(TrafficEntry {
        id: r.id,
        at: ts(&r.at)?,
        request_id: r.request_id,
        route: r.route,
        version: r.version,
        method: r.method,
        status: u16::try_from(r.status).unwrap_or(0),
        duration_us: u64::try_from(r.duration_us).unwrap_or(0),
        auth: r.auth,
        credential: r.credential,
        client: r.client,
        upstream: r.upstream,
    })
}

/// Entries of a tenant after id `after`, oldest first (log export).
pub(super) async fn after(
    pool: &Db,
    tenant: Uuid,
    after: i64,
    limit: i64,
) -> StoreResult<Vec<TrafficEntry>> {
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT id, at, request_id, route, version, method, status, duration_us, auth, credential, client, \
         upstream FROM traffic_log WHERE tenant_id = ? AND id > ? ORDER BY id LIMIT ?",
    )
    .bind(tenant.to_string())
    .bind(after)
    .bind(limit)
    .fetch_all(pool)
    .await?;
    rows.into_iter().map(entry).collect()
}
