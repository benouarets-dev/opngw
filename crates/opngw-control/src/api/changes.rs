//! Database change streams of an application environment (ADR-0128 §7): their state and the
//! events still in the source. The pump in the hosting loop reads the streams
//! ([`crate::changes`]); this API only looks, except for applying realtime changes (ADR-0170
//! §6), which restarts the environment's database instances briefly.

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use base64::Engine as _;
use std::collections::BTreeMap;

use opngw_core::manifest::{ChangeStream, Manifest, WebhookTarget};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

use super::config::{audit, tenant_scope};
use super::{ApiError, ApiResult, AppStateRef, Authed};
use crate::changes::{Engine, ReadError};
use crate::domain::Permission;

pub(super) fn routes() -> Router<AppStateRef> {
    let base = "/tenants/{tenant}/applications/{id}/environments/{environment}";
    Router::new()
        .route(&format!("{base}/changes"), get(streams))
        .route(&format!("{base}/changes/{{resource}}/events"), get(events))
        .route(
            &format!("{base}/changes/{{resource}}/webhooks/{{webhook}}/deliveries"),
            get(deliveries),
        )
        .route(
            &format!("{base}/changes/{{resource}}/webhooks/{{webhook}}/retry"),
            post(retry),
        )
        .route(
            &format!("{base}/realtime/changes/apply"),
            post(apply_realtime),
        )
        .route(&format!("{base}/realtime/changes"), get(realtime_settings))
        .route(&format!("{base}/realtime/changes/key"), post(rotate_key))
        .route(
            &format!("{base}/realtime/changes/tokens"),
            post(issue_token),
        )
        .route(
            &format!("{base}/realtime/changes/tokens/revoke"),
            post(revoke_tokens),
        )
        .route(
            &format!("{base}/realtime/changes/connections"),
            get(connections),
        )
        .route(
            &format!("{base}/realtime/changes/connections/{{connection}}"),
            delete(kick),
        )
}

/// The change streams of an environment's live deployment.
#[derive(Debug, Serialize, ToSchema)]
pub struct ChangeStreamList {
    pub streams: Vec<ChangeStreamView>,
}

/// A database resource's change stream and what its last pass saw.
#[derive(Debug, Serialize, ToSchema)]
pub struct ChangeStreamView {
    pub resource: String,
    /// `sqlite` or `postgres`.
    pub engine: String,
    /// Captured tables; empty: every table.
    pub tables: Vec<String>,
    pub retention_seconds: u64,
    /// `starting`, `active`, `reset` (the source lost events, see `reset_at`) or `error`.
    pub status: String,
    pub error: Option<String>,
    pub reset_at: Option<String>,
    /// The newest cursor in the source.
    pub head: Option<String>,
    /// Events in the source.
    pub pending: u64,
    pub oldest_pending_at: Option<String>,
    pub updated_at: Option<String>,
    pub webhooks: Vec<DatabaseWebhookView>,
    /// Changes pushed to browsers (ADR-0170); null while the stream does not enable them.
    pub realtime: Option<RealtimeChangesView>,
}

/// A stream's realtime changes (ADR-0170 §7).
#[derive(Debug, Serialize, ToSchema)]
pub struct RealtimeChangesView {
    /// Tables browsers may subscribe to; empty: every captured table (the instance does not run,
    /// so they are not known).
    pub tables: Vec<String>,
    /// DELETE delivery per table, `keys` or `none`, defaults resolved (ADR-0170 §2).
    pub deletes: BTreeMap<String, String>,
    /// Whether subscribers without a token are accepted.
    pub anon: bool,
    /// SQLite rules per table: `"all"`, `{"owner": column}` or `{"scope": scope}`.
    #[schema(value_type = Object)]
    pub rules: Value,
    /// `starting`, `active`, `reset` or `error`: the realtime tail of the stream.
    pub status: String,
    pub error: Option<String>,
    /// The last cursor fanned out.
    pub head: Option<String>,
    /// Open WebSocket connections and their `postgres_changes` bindings on this stream.
    pub connections: u64,
    pub subscriptions: u64,
    /// Realtime tables every subscriber sees every row of (ADR-0170 §2): PostgreSQL tables
    /// without row-level security (as the instance or the last check reported it; none while it
    /// is not known), SQLite tables whose rule is `all`.
    pub warnings: Vec<RealtimeChangesWarning>,
}

/// A realtime table every subscriber sees every row of (ADR-0170 §2).
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct RealtimeChangesWarning {
    /// As the stream names it: `schema.table` (PostgreSQL), the table (SQLite).
    pub table: String,
    /// `no_row_security`.
    pub code: &'static str,
    /// `every subscriber sees every row of <table>`.
    pub message: String,
}

/// How browsers reach an environment's realtime changes (ADR-0170 §1, §7).
#[derive(Debug, Serialize, ToSchema)]
pub struct RealtimeChangesSettings {
    /// `rtpk_…`: names the environment as `apikey` of the WebSocket; not a secret, it grants
    /// nothing.
    pub public_key: String,
    /// Changes tokens issued before this version are revoked.
    pub token_version: i64,
    pub created_at: String,
    pub rotated_at: Option<String>,
    /// The WebSocket's base URL for `RealtimeClient` (`wss://<api host>/realtime/v1`); null
    /// without `[realtime] hosts`.
    pub url: Option<String>,
    pub limits: RealtimeChangesLimits,
}

/// The limits of realtime changes (ADR-0170 §3).
#[derive(Debug, Serialize, ToSchema)]
pub struct RealtimeChangesLimits {
    pub connections_per_environment: u64,
    pub connections_per_tenant: u64,
    pub channels_per_connection: u64,
    pub bindings_per_channel: u64,
    pub joins_per_second: u64,
    pub events_per_second: u64,
    /// Longest lifetime of a changes token, in seconds.
    pub token_ttl_max_seconds: i64,
    /// Events `config.opngw.after` replays at most.
    pub replay_events: u64,
}

/// A changes token to issue (ADR-0170 §1): the claims its subscriber's checks run with.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ChangesTokenInput {
    /// The claims (`request.jwt.claims`), e.g. `identityClaims(identity)`; `{}` is `anon`.
    #[schema(value_type = Object)]
    #[serde(default)]
    pub claims: Value,
    /// Lifetime in seconds, 10 to 3600 (default 600).
    pub ttl: Option<i64>,
}

/// An issued changes token.
#[derive(Debug, Serialize, ToSchema)]
pub struct ChangesTokenIssued {
    pub token: String,
    pub expires_at: String,
    /// The environment's public key, the WebSocket's `apikey`.
    pub public_key: String,
}

/// The token version after a revoke.
#[derive(Debug, Serialize, ToSchema)]
pub struct RealtimeTokensRevoked {
    pub token_version: i64,
}

/// Open realtime connections of an environment, oldest first.
#[derive(Debug, Serialize, ToSchema)]
pub struct RealtimeConnectionList {
    pub connections: Vec<crate::realtime_changes::ConnectionView>,
    /// Pass it as `cursor` for the next page; null on the last.
    pub cursor: Option<String>,
}

#[derive(Debug, Deserialize, IntoParams)]
pub struct RealtimeConnectionQuery {
    /// 1–100, default 50.
    pub limit: Option<u32>,
    /// The `cursor` of the previous page.
    pub cursor: Option<String>,
}

/// What applying realtime changes started.
#[derive(Debug, Serialize, ToSchema)]
pub struct RealtimeApplied {
    /// The resources whose instances restart with realtime on; empty when every one runs with
    /// it already.
    pub resources: Vec<String>,
    /// The deployment that restarts them; null when nothing restarts.
    pub deployment: Option<Uuid>,
    /// `short` (the instances restart for a few seconds) or `none`.
    pub restart: String,
    pub message: String,
}

/// A database webhook and where it stands.
#[derive(Debug, Serialize, ToSchema)]
pub struct DatabaseWebhookView {
    pub name: String,
    /// The queue it writes to, or none.
    pub queue: Option<String>,
    /// The workflow it starts, or none.
    pub workflow: Option<String>,
    /// Tables; empty: every captured table.
    pub tables: Vec<String>,
    /// `insert`, `update`, `delete`, `truncate`; empty: all.
    pub events: Vec<String>,
    /// The last event it read (delivered or skipped by its filters).
    pub cursor: Option<String>,
    pub delivered: u64,
    /// Events that left the source before it could deliver them.
    pub dropped: u64,
    /// Failed attempts since the last success.
    pub attempts: u32,
    pub next_attempt_at: Option<String>,
    pub last_error: Option<String>,
    pub last_delivery_at: Option<String>,
}

/// Batches of a webhook, newest first.
#[derive(Debug, Serialize, ToSchema)]
pub struct DatabaseWebhookDeliveryList {
    pub deliveries: Vec<DatabaseWebhookDeliveryView>,
    /// Pass it as `cursor` for the next page; null on the last.
    pub cursor: Option<String>,
}

/// One batch of a webhook.
#[derive(Debug, Serialize, ToSchema)]
pub struct DatabaseWebhookDeliveryView {
    pub started_at: String,
    pub duration_ms: u64,
    pub events: u64,
    /// `delivered`, `failed` or `dropped`.
    pub status: String,
    pub first_cursor: Option<String>,
    pub last_cursor: Option<String>,
    pub error: Option<String>,
}

#[derive(Debug, Deserialize, IntoParams)]
pub struct WebhookDeliveryQuery {
    /// 1–100, default 50.
    pub limit: Option<u32>,
    /// The `cursor` of the previous page.
    pub cursor: Option<String>,
}

/// Events of a stream, oldest first.
#[derive(Debug, Serialize, ToSchema)]
pub struct ChangeEventList {
    /// Events as webhooks deliver them (ADR-0128 §2).
    #[schema(value_type = Vec<Object>)]
    pub events: Vec<Value>,
    /// Pass it as `after` for the next page; null when no more events follow.
    pub cursor: Option<String>,
}

#[derive(Debug, Deserialize, IntoParams)]
pub struct ChangeEventQuery {
    /// Events after this cursor; none: from the oldest.
    pub after: Option<String>,
    /// 1–100, default 50.
    pub limit: Option<u32>,
}

fn unavailable(message: impl Into<String>) -> ApiError {
    ApiError::new(StatusCode::BAD_GATEWAY, "unavailable", message)
}

/// The application's live manifest in `environment`, for a member with `config:read`.
async fn live_manifest(
    state: &AppStateRef,
    authed: &Authed,
    (tenant, id, environment): (Uuid, Uuid, &str),
) -> ApiResult<Manifest> {
    let (_, scope) = tenant_scope(state, authed, tenant).await?;
    authed.require(Permission::ConfigRead, scope)?;
    state
        .applications
        .application(tenant, id)
        .await?
        .ok_or_else(ApiError::not_found)?;
    let d = state
        .hosting
        .live_app_deployment(id, environment)
        .await?
        .ok_or_else(ApiError::not_found)?;
    opngw_core::manifest::parse(&d.manifest)
        .map_err(|_| ApiError::bad_request("the deployed manifest is not valid for this opngw"))
}

/// The change streams of an environment's live deployment with their state.
#[utoipa::path(get,
    path = "/api/v1/tenants/{tenant}/applications/{id}/environments/{environment}/changes",
    tag = "applications",
    params(("tenant" = Uuid, Path), ("id" = Uuid, Path), ("environment" = String, Path)),
    responses((status = 200, body = ChangeStreamList)))]
pub async fn streams(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id, env)): Path<(Uuid, Uuid, String)>,
) -> ApiResult<Json<ChangeStreamList>> {
    let manifest = live_manifest(&state, &authed, (tenant, id, &env)).await?;
    let stored = state.runners.change_streams(id, &env).await?;
    let tails = state.runners.realtime_tails(id, &env).await?;
    let mut streams = Vec::new();
    for (resource, spec, engine) in crate::changes::streams_of(&manifest) {
        let realtime = if spec.realtime.is_some() {
            Some(
                realtime_view(
                    &state,
                    (id, &manifest),
                    (&env, &resource),
                    (&spec, engine),
                    &tails,
                )
                .await,
            )
        } else {
            None
        };
        let positions = state.runners.webhook_states((id, &env, &resource)).await?;
        let webhooks = spec
            .webhooks
            .iter()
            .map(|w| {
                let p = positions.iter().find(|p| p.webhook == w.name);
                let (queue, workflow) = match &w.target {
                    WebhookTarget::Queue(q) => (Some(q.clone()), None),
                    WebhookTarget::Workflow(f) => (None, Some(f.clone())),
                };
                DatabaseWebhookView {
                    name: w.name.clone(),
                    queue,
                    workflow,
                    tables: w.tables.clone(),
                    events: w.events.clone(),
                    cursor: p.and_then(|p| p.cursor.clone()),
                    delivered: p.map_or(0, |p| p.delivered),
                    dropped: p.map_or(0, |p| p.dropped),
                    attempts: p.map_or(0, |p| p.attempts),
                    next_attempt_at: p.and_then(|p| p.next_attempt_at).map(crate::clock::format),
                    last_error: p.and_then(|p| p.last_error.clone()),
                    last_delivery_at: p.and_then(|p| p.last_delivery_at).map(crate::clock::format),
                }
            })
            .collect();
        let s = stored.iter().find(|s| s.resource == resource);
        streams.push(ChangeStreamView {
            engine: engine.as_str().to_owned(),
            tables: spec.tables.clone(),
            retention_seconds: spec.retention_seconds,
            status: s.map_or_else(|| "starting".to_owned(), |s| s.status.clone()),
            error: s.and_then(|s| s.error.clone()),
            reset_at: s.and_then(|s| s.reset_at).map(crate::clock::format),
            head: s.and_then(|s| s.head.clone()),
            pending: s.map_or(0, |s| s.pending),
            oldest_pending_at: s
                .and_then(|s| s.oldest_pending_at)
                .map(crate::clock::format),
            updated_at: s.map(|s| crate::clock::format(s.updated_at)),
            webhooks,
            realtime,
            resource,
        });
    }
    Ok(Json(ChangeStreamList { streams }))
}

/// The realtime part of a stream's view. The defaults of DELETE delivery follow the tables' RLS,
/// asked of a PostgreSQL instance when it runs; a failure leaves them at the private default.
async fn realtime_view(
    state: &AppStateRef,
    (application, manifest): (Uuid, &Manifest),
    (environment, resource): (&str, &str),
    (spec, engine): (&ChangeStream, Engine),
    tails: &[crate::store::RealtimeTailState],
) -> RealtimeChangesView {
    let realtime = spec.realtime.clone().unwrap_or_default();
    let security = if engine == Engine::Postgres {
        match crate::changes::postgres::target(
            state,
            application,
            manifest,
            (environment, resource),
        )
        .await
        {
            Ok(Some(target)) => crate::changes::postgres::row_security(
                &crate::realtime_changes::HubRunner(state),
                &target,
            )
            .await
            .inspect_err(|e| tracing::debug!(error = %e, resource, "cannot read row security"))
            .ok(),
            _ => None,
        }
    } else {
        None
    };
    let deletes: BTreeMap<String, String> =
        crate::changes::realtime_deletes(spec, engine, security.as_deref())
            .into_iter()
            .map(|(t, m)| (t, m.to_owned()))
            .collect();
    let listed = spec.realtime_tables().unwrap_or_default();
    let tables = if listed.is_empty() {
        deletes.keys().cloned().collect()
    } else {
        listed.to_vec()
    };
    let tail = tails.iter().find(|t| t.resource == resource);
    let stream = (application, environment.to_owned(), resource.to_owned());
    let (connections, subscriptions) = state.realtime.sockets.counts(&stream);
    // The instance's answer, else what the checks of this process last read of it.
    let known = security.unwrap_or_else(|| state.realtime.changes.row_security(&stream));
    let warnings = crate::changes::realtime_tables_without_row_security(spec, engine, Some(&known))
        .into_iter()
        .map(|table| RealtimeChangesWarning {
            message: crate::changes::no_row_security_message(&table),
            code: crate::changes::NO_ROW_SECURITY,
            table,
        })
        .collect();
    RealtimeChangesView {
        tables,
        deletes,
        anon: realtime.anon,
        rules: serde_json::to_value(&realtime.rules).unwrap_or_default(),
        status: tail.map_or_else(|| "starting".to_owned(), |t| t.status.clone()),
        error: tail.and_then(|t| t.error.clone()),
        head: tail.and_then(|t| t.cursor.clone()),
        connections,
        subscriptions,
        warnings,
    }
}

/// `409 runner_outdated` when `manifest` enables realtime changes and `node`, the runner of its
/// environment, does not report the capability `query-claims` (ADR-0170 §6): its events are
/// checked per subscriber by the runner and never delivered unchecked.
///
/// # Errors
///
/// The runner lacks the capability, or a store failure.
pub(super) async fn realtime_preflight(
    state: &AppStateRef,
    manifest: &Manifest,
    node: Uuid,
) -> ApiResult<()> {
    let resources = crate::changes::realtime_resources(manifest);
    if resources.is_empty() || crate::changes::runner_checks_claims(state, node).await? {
        return Ok(());
    }
    let runner = state
        .config
        .nodes()
        .await?
        .into_iter()
        .find(|n| n.id == node);
    let (name, version) = runner.map_or_else(
        || (node.to_string(), None),
        |n| (n.name, n.software_version),
    );
    Err(ApiError::new(
        StatusCode::CONFLICT,
        "runner_outdated",
        format!(
            "realtime changes of {} need the runner capability {} (opngw-agent {} or newer), and \
             the runner {name} (agent {}) does not report it; update the agent on the runner, or \
             turn changes.realtime off",
            resources
                .iter()
                .map(|r| format!("resources.{r}"))
                .collect::<Vec<_>>()
                .join(", "),
            crate::changes::QUERY_CLAIMS,
            crate::changes::QUERY_CLAIMS_AGENT,
            version.as_deref().unwrap_or("of unknown version"),
        ),
    ))
}

/// The resources of the live deployment that enable realtime but whose instance does not run
/// the deployment's shape of it (the realtime role is in its start script): no container of the
/// workload with its fingerprint reported. `409 realtime_not_enabled` when none enables it.
async fn pending_realtime(
    state: &AppStateRef,
    live: &crate::store::AppDeployment,
    manifest: &Manifest,
) -> ApiResult<Vec<String>> {
    let enabled = crate::changes::realtime_resources(manifest);
    if enabled.is_empty() {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "realtime_not_enabled",
            "the environment's live deployment enables changes.realtime on no database; turn it \
             on in opngw.yaml and deploy the environment first",
        ));
    }
    let containers = state
        .runners
        .application_containers(live.application_id)
        .await?;
    Ok(enabled
        .into_iter()
        .filter(|resource| {
            let Some(workload) = live.services.iter().find(|w| &w.component == resource) else {
                return true;
            };
            let fingerprint = workload.fingerprint();
            !containers.iter().any(|c| {
                c.workload_id == workload.id && c.replica == 0 && c.fingerprint == fingerprint
            })
        })
        .collect())
}

/// Applies realtime changes at once (ADR-0170 §6): restarts the database instances whose stream
/// enables `changes.realtime` in the environment's live deployment briefly with the realtime
/// role, instead of at the next deployment. It deploys the live deployment again (its manifest,
/// images and OpenAPI documents, previews included), so changes of `opngw.yaml` or of the
/// repository that are not deployed stay so and only instances whose shape differs restart.
/// Nothing restarts when every such instance runs with realtime already. A live deployment
/// without realtime is `409 realtime_not_enabled` (deploy first); a runner without the
/// capability `query-claims` refuses it (`409 runner_outdated`).
#[utoipa::path(post,
    path = "/api/v1/tenants/{tenant}/applications/{id}/environments/{environment}/realtime/changes/apply",
    tag = "applications",
    params(("tenant" = Uuid, Path), ("id" = Uuid, Path), ("environment" = String, Path)),
    responses((status = 202, body = RealtimeApplied), (status = 200, body = RealtimeApplied),
        (status = 409, body = super::ErrorBody)))]
pub async fn apply_realtime(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id, env)): Path<(Uuid, Uuid, String)>,
) -> ApiResult<(StatusCode, Json<RealtimeApplied>)> {
    let (org, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigDeploy, scope)?;
    let app = state
        .applications
        .application(tenant, id)
        .await?
        .ok_or_else(ApiError::not_found)?;
    let live = state
        .hosting
        .live_app_deployment(id, &env)
        .await?
        .ok_or_else(ApiError::not_found)?;
    let manifest = opngw_core::manifest::parse(&live.manifest).map_err(|_| {
        ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_manifest",
            "the deployed manifest is not valid for this opngw; deploy a valid one first",
        )
    })?;
    let pending = pending_realtime(&state, &live, &manifest).await?;
    realtime_preflight(&state, &manifest, live.node_id).await?;
    // The manifest and OpenAPI documents are the live deployment's own; a preview's commit is
    // where anything still read from its repository comes from.
    let reference = state
        .hosting
        .app_previews(id)
        .await?
        .into_iter()
        .find(|p| p.environment == env)
        .map(|p| p.sha);
    let (status, deployment, restart, message) = if pending.is_empty() {
        (
            StatusCode::OK,
            None,
            "none",
            "every database with changes.realtime runs with it already; nothing restarts"
                .to_owned(),
        )
    } else {
        let deployment = super::hosting::redeploy_as(
            &state,
            (&authed, org),
            &app,
            (&live, reference.as_deref()),
        )
        .await?;
        (
            StatusCode::ACCEPTED,
            Some(deployment.id),
            "short",
            format!(
                "short restart: {} restart for a few seconds with realtime changes on; open \
                 connections to them reconnect",
                pending
                    .iter()
                    .map(|r| format!("resources.{r}"))
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        )
    };
    let entry = audit(
        &authed,
        org,
        tenant,
        "application.realtime.apply",
        format!("application:{id}"),
    )
    .after(serde_json::json!({
        "environment": env,
        "resources": pending,
        "deployment": deployment,
        "restart": restart,
    }));
    state.store.record_audit(entry).await?;
    Ok((
        status,
        Json(RealtimeApplied {
            resources: pending,
            deployment,
            restart: restart.to_owned(),
            message,
        }),
    ))
}

/// Events still in a stream's source, oldest first, a page at a time; reading consumes nothing.
#[utoipa::path(get,
    path = "/api/v1/tenants/{tenant}/applications/{id}/environments/{environment}/changes/{resource}/events",
    tag = "applications",
    params(("tenant" = Uuid, Path), ("id" = Uuid, Path), ("environment" = String, Path),
        ("resource" = String, Path), ChangeEventQuery),
    responses((status = 200, body = ChangeEventList)))]
pub async fn events(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id, env, resource)): Path<(Uuid, Uuid, String, String)>,
    Query(query): Query<ChangeEventQuery>,
) -> ApiResult<Json<ChangeEventList>> {
    let limit = query.limit.unwrap_or(50);
    if !(1..=100).contains(&limit) {
        return Err(ApiError::bad_request("limit is 1 to 100"));
    }
    let manifest = live_manifest(&state, &authed, (tenant, id, &env)).await?;
    let mut events = Vec::new();
    let mut after = query.after.filter(|a| !a.is_empty());
    let limit = limit as usize;
    // Changes of tables the stream does not capture are skipped: read on until the page is
    // full or the source ends.
    let next = loop {
        let batch = crate::changes::read_events(
            &state,
            (id, &manifest),
            (&env, &resource),
            (after.as_deref(), limit),
        )
        .await
        .map_err(|e| match e {
            ReadError::NotFound => ApiError::not_found(),
            ReadError::NotRunning => ApiError::new(
                StatusCode::CONFLICT,
                "not_running",
                "the database is not running",
            ),
            ReadError::Invalid(message) => ApiError::bad_request(message),
            ReadError::Unavailable(message) => unavailable(message),
        })?;
        let read_all = batch.last.is_none() || batch.last == batch.newest;
        for event in batch.events {
            if events.len() == limit {
                break;
            }
            events.push(event);
        }
        if events.len() == limit {
            break events
                .last()
                .and_then(|e| e["cursor"].as_str().map(str::to_owned))
                .filter(|c| batch.newest.as_deref() != Some(c.as_str()));
        }
        if read_all {
            break None;
        }
        after = batch.last;
    };
    Ok(Json(ChangeEventList {
        events,
        cursor: next,
    }))
}

/// A webhook of a stream of the live manifest.
fn webhook_of(manifest: &Manifest, resource: &str, webhook: &str) -> ApiResult<()> {
    crate::changes::streams_of(manifest)
        .into_iter()
        .find(|(r, ..)| r == resource)
        .filter(|(_, spec, _)| spec.webhooks.iter().any(|w| w.name == webhook))
        .map(|_| ())
        .ok_or_else(ApiError::not_found)
}

/// Batches of a database webhook, newest first, a page at a time (the 100 newest are kept).
#[utoipa::path(get,
    path = "/api/v1/tenants/{tenant}/applications/{id}/environments/{environment}/changes/{resource}/webhooks/{webhook}/deliveries",
    tag = "applications",
    params(("tenant" = Uuid, Path), ("id" = Uuid, Path), ("environment" = String, Path),
        ("resource" = String, Path), ("webhook" = String, Path), WebhookDeliveryQuery),
    responses((status = 200, body = DatabaseWebhookDeliveryList)))]
pub async fn deliveries(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id, env, resource, webhook)): Path<(Uuid, Uuid, String, String, String)>,
    Query(query): Query<WebhookDeliveryQuery>,
) -> ApiResult<Json<DatabaseWebhookDeliveryList>> {
    let limit = query.limit.unwrap_or(50);
    if !(1..=100).contains(&limit) {
        return Err(ApiError::bad_request("limit is 1 to 100"));
    }
    let before = match query.cursor.as_deref().filter(|c| !c.is_empty()) {
        None => None,
        Some(cursor) => Some(
            base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(cursor)
                .ok()
                .and_then(|b| String::from_utf8(b).ok())
                .and_then(|t| t.parse::<i64>().ok())
                .ok_or_else(|| ApiError::bad_request("not a cursor of this list"))?,
        ),
    };
    let manifest = live_manifest(&state, &authed, (tenant, id, &env)).await?;
    webhook_of(&manifest, &resource, &webhook)?;
    let mut found = state
        .runners
        .webhook_deliveries(
            (id, &env, &resource),
            &webhook,
            (before, i64::from(limit) + 1),
        )
        .await?;
    let next = (found.len() > limit as usize).then(|| {
        found.truncate(limit as usize);
        found
            .last()
            .map(|d| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(d.id.to_string()))
    });
    Ok(Json(DatabaseWebhookDeliveryList {
        deliveries: found
            .into_iter()
            .map(|d| DatabaseWebhookDeliveryView {
                started_at: crate::clock::format(d.started_at),
                duration_ms: d.duration_ms,
                events: d.events,
                status: d.status,
                first_cursor: d.first_cursor,
                last_cursor: d.last_cursor,
                error: d.error,
            })
            .collect(),
        cursor: next.flatten(),
    }))
}

/// Lets a failing database webhook try again at the next pass instead of after its backoff.
#[utoipa::path(post,
    path = "/api/v1/tenants/{tenant}/applications/{id}/environments/{environment}/changes/{resource}/webhooks/{webhook}/retry",
    tag = "applications",
    params(("tenant" = Uuid, Path), ("id" = Uuid, Path), ("environment" = String, Path),
        ("resource" = String, Path), ("webhook" = String, Path)),
    responses((status = 204)))]
pub async fn retry(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id, env, resource, webhook)): Path<(Uuid, Uuid, String, String, String)>,
) -> ApiResult<StatusCode> {
    let (org, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigDeploy, scope)?;
    let manifest = live_manifest(&state, &authed, (tenant, id, &env)).await?;
    webhook_of(&manifest, &resource, &webhook)?;
    if !state
        .runners
        .retry_webhook((id, &env, &resource), &webhook)
        .await?
    {
        return Err(ApiError::not_found());
    }
    let entry = audit(
        &authed,
        org,
        tenant,
        "application.changes.retry",
        format!("application:{id}"),
    )
    .after(serde_json::json!({ "environment": env, "resource": resource, "webhook": webhook }));
    state.store.record_audit(entry).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// The application and its live deployment in `environment` for a member with `permission`;
/// the organization for the audit log.
async fn realtime_environment(
    state: &AppStateRef,
    authed: &Authed,
    (tenant, id, environment): (Uuid, Uuid, &str),
    permission: Permission,
) -> ApiResult<Uuid> {
    let (org, scope) = tenant_scope(state, authed, tenant).await?;
    authed.require(permission, scope)?;
    state
        .applications
        .application(tenant, id)
        .await?
        .ok_or_else(ApiError::not_found)?;
    state
        .hosting
        .live_app_deployment(id, environment)
        .await?
        .ok_or_else(ApiError::not_found)?;
    Ok(org)
}

async fn change_key(
    state: &AppStateRef,
    (tenant, id, environment): (Uuid, Uuid, &str),
) -> ApiResult<crate::store::RealtimeChangeKey> {
    crate::realtime_changes::auth::environment_key(state, (tenant, id, environment))
        .await
        .map_err(|e| ApiError::internal(&e))
}

fn settings_of(
    state: &AppStateRef,
    key: crate::store::RealtimeChangeKey,
) -> RealtimeChangesSettings {
    use crate::realtime_changes as rc;
    let (per_environment, per_tenant) = state.realtime.sockets.limits();
    let as_u64 = |n: usize| n as u64;
    RealtimeChangesSettings {
        public_key: key.public_key,
        token_version: key.token_version,
        created_at: crate::clock::format(key.created_at),
        rotated_at: key.rotated_at.map(crate::clock::format),
        url: state
            .realtime
            .config
            .hosts
            .first()
            .filter(|_| state.realtime.config.listen.is_some())
            .map(|host| format!("wss://{host}{}", crate::realtime::PUBLIC_PREFIX)),
        limits: RealtimeChangesLimits {
            connections_per_environment: as_u64(per_environment),
            connections_per_tenant: as_u64(per_tenant),
            channels_per_connection: as_u64(rc::CHANNELS_PER_CONNECTION),
            bindings_per_channel: as_u64(rc::BINDINGS_PER_CHANNEL),
            joins_per_second: as_u64(rc::JOINS_PER_SECOND),
            events_per_second: u64::from(rc::EVENTS_PER_SECOND),
            token_ttl_max_seconds: rc::auth::MAX_TOKEN_TTL,
            replay_events: as_u64(rc::REPLAY_EVENTS),
        },
    }
}

/// The environment's realtime public key (created on first read), its token version and the
/// limits of realtime changes (ADR-0170 §7).
#[utoipa::path(get,
    path = "/api/v1/tenants/{tenant}/applications/{id}/environments/{environment}/realtime/changes",
    tag = "applications",
    params(("tenant" = Uuid, Path), ("id" = Uuid, Path), ("environment" = String, Path)),
    responses((status = 200, body = RealtimeChangesSettings)))]
pub async fn realtime_settings(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id, env)): Path<(Uuid, Uuid, String)>,
) -> ApiResult<Json<RealtimeChangesSettings>> {
    realtime_environment(&state, &authed, (tenant, id, &env), Permission::ConfigRead).await?;
    let key = change_key(&state, (tenant, id, &env)).await?;
    Ok(Json(settings_of(&state, key)))
}

/// Rotates the environment's realtime public key: new connections need the new one, open
/// connections with the old one are closed (at once in this process, at their next check
/// otherwise). Changes tokens stay valid; revoke them separately.
#[utoipa::path(post,
    path = "/api/v1/tenants/{tenant}/applications/{id}/environments/{environment}/realtime/changes/key",
    tag = "applications",
    params(("tenant" = Uuid, Path), ("id" = Uuid, Path), ("environment" = String, Path)),
    responses((status = 200, body = RealtimeChangesSettings)))]
pub async fn rotate_key(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id, env)): Path<(Uuid, Uuid, String)>,
) -> ApiResult<Json<RealtimeChangesSettings>> {
    let org = realtime_environment(
        &state,
        &authed,
        (tenant, id, &env),
        Permission::ConfigDeploy,
    )
    .await?;
    change_key(&state, (tenant, id, &env)).await?;
    let public_key =
        crate::realtime_changes::auth::new_public_key().map_err(|e| ApiError::internal(&e))?;
    let key = state
        .runners
        .rotate_realtime_change_key(id, &env, &public_key)
        .await?
        .ok_or_else(ApiError::not_found)?;
    state.realtime.sockets.recheck(id, &env);
    let entry = audit(
        &authed,
        org,
        tenant,
        "application.realtime.key.rotate",
        format!("application:{id}"),
    )
    .after(serde_json::json!({ "environment": env, "public_key": key.public_key }));
    state.store.record_audit(entry).await?;
    Ok(Json(settings_of(&state, key)))
}

/// Issues a changes token for the environment (ADR-0170 §1), as the `realtime` binding's
/// `createChangesToken` does for the application's backend: for tools and debugging. The
/// claims are those the subscriber's checks run with.
#[utoipa::path(post,
    path = "/api/v1/tenants/{tenant}/applications/{id}/environments/{environment}/realtime/changes/tokens",
    tag = "applications", request_body = ChangesTokenInput,
    params(("tenant" = Uuid, Path), ("id" = Uuid, Path), ("environment" = String, Path)),
    responses((status = 201, body = ChangesTokenIssued)))]
pub async fn issue_token(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id, env)): Path<(Uuid, Uuid, String)>,
    Json(input): Json<ChangesTokenInput>,
) -> ApiResult<(StatusCode, Json<ChangesTokenIssued>)> {
    let org = realtime_environment(
        &state,
        &authed,
        (tenant, id, &env),
        Permission::ConfigDeploy,
    )
    .await?;
    let (claims, ttl) = crate::realtime_changes::auth::changes_request(&input.claims, input.ttl)
        .map_err(ApiError::bad_request)?;
    let key = change_key(&state, (tenant, id, &env)).await?;
    let master = super::realtime::master(&state).await?;
    let subject = claims.get("sub").cloned();
    let now = crate::clock::now().unix_timestamp();
    let (token, exp) =
        crate::realtime_changes::auth::changes_token(&master, &key, claims, (now, ttl));
    let entry = audit(
        &authed,
        org,
        tenant,
        "application.realtime.token.issue",
        format!("application:{id}"),
    )
    .after(serde_json::json!({ "environment": env, "subject": subject, "ttl": ttl }));
    state.store.record_audit(entry).await?;
    let expires_at = time::OffsetDateTime::from_unix_timestamp(exp)
        .map_or_else(|_| String::new(), crate::clock::format);
    Ok((
        StatusCode::CREATED,
        Json(ChangesTokenIssued {
            token,
            expires_at,
            public_key: key.public_key,
        }),
    ))
}

/// Revokes every changes token of the environment issued so far (raises its token version);
/// connections with one are closed (at once in this process, at their next check otherwise).
#[utoipa::path(post,
    path = "/api/v1/tenants/{tenant}/applications/{id}/environments/{environment}/realtime/changes/tokens/revoke",
    tag = "applications",
    params(("tenant" = Uuid, Path), ("id" = Uuid, Path), ("environment" = String, Path)),
    responses((status = 200, body = RealtimeTokensRevoked)))]
pub async fn revoke_tokens(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id, env)): Path<(Uuid, Uuid, String)>,
) -> ApiResult<Json<RealtimeTokensRevoked>> {
    let org = realtime_environment(
        &state,
        &authed,
        (tenant, id, &env),
        Permission::ConfigDeploy,
    )
    .await?;
    change_key(&state, (tenant, id, &env)).await?;
    let key = state
        .runners
        .revoke_realtime_change_tokens(id, &env)
        .await?
        .ok_or_else(ApiError::not_found)?;
    state.realtime.sockets.recheck(id, &env);
    let entry = audit(
        &authed,
        org,
        tenant,
        "application.realtime.tokens.revoke",
        format!("application:{id}"),
    )
    .after(serde_json::json!({ "environment": env, "token_version": key.token_version }));
    state.store.record_audit(entry).await?;
    Ok(Json(RealtimeTokensRevoked {
        token_version: key.token_version,
    }))
}

/// The open realtime connections of an environment on this control plane, oldest first, a
/// page at a time.
#[utoipa::path(get,
    path = "/api/v1/tenants/{tenant}/applications/{id}/environments/{environment}/realtime/changes/connections",
    tag = "applications",
    params(("tenant" = Uuid, Path), ("id" = Uuid, Path), ("environment" = String, Path),
        RealtimeConnectionQuery),
    responses((status = 200, body = RealtimeConnectionList)))]
pub async fn connections(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id, env)): Path<(Uuid, Uuid, String)>,
    Query(query): Query<RealtimeConnectionQuery>,
) -> ApiResult<Json<RealtimeConnectionList>> {
    let limit = query.limit.unwrap_or(50);
    if !(1..=100).contains(&limit) {
        return Err(ApiError::bad_request("limit is 1 to 100"));
    }
    let after = match query.cursor.as_deref().filter(|c| !c.is_empty()) {
        None => None,
        Some(cursor) => Some(
            base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(cursor)
                .ok()
                .and_then(|b| String::from_utf8(b).ok())
                .and_then(|t| Uuid::parse_str(&t).ok())
                .ok_or_else(|| ApiError::bad_request("not a cursor of this list"))?,
        ),
    };
    realtime_environment(&state, &authed, (tenant, id, &env), Permission::ConfigRead).await?;
    let mut found: Vec<_> = state
        .realtime
        .sockets
        .connections(id, &env)
        .into_iter()
        .filter(|c| after.is_none_or(|a| c.id > a))
        .collect();
    let next = (found.len() > limit as usize).then(|| {
        found.truncate(limit as usize);
        found
            .last()
            .map(|c| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(c.id.to_string()))
    });
    Ok(Json(RealtimeConnectionList {
        connections: found,
        cursor: next.flatten(),
    }))
}

/// Closes an open realtime connection of the environment (`system kicked`, then the socket).
/// The client may connect again; revoke its tokens to keep it out.
#[utoipa::path(delete,
    path = "/api/v1/tenants/{tenant}/applications/{id}/environments/{environment}/realtime/changes/connections/{connection}",
    tag = "applications",
    params(("tenant" = Uuid, Path), ("id" = Uuid, Path), ("environment" = String, Path),
        ("connection" = Uuid, Path)),
    responses((status = 204), (status = 404, body = super::ErrorBody)))]
pub async fn kick(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id, env, connection)): Path<(Uuid, Uuid, String, Uuid)>,
) -> ApiResult<StatusCode> {
    let org = realtime_environment(
        &state,
        &authed,
        (tenant, id, &env),
        Permission::ConfigDeploy,
    )
    .await?;
    if !state.realtime.sockets.kick(id, &env, connection) {
        return Err(ApiError::not_found());
    }
    let entry = audit(
        &authed,
        org,
        tenant,
        "application.realtime.connection.kick",
        format!("application:{id}"),
    )
    .after(serde_json::json!({ "environment": env, "connection": connection }));
    state.store.record_audit(entry).await?;
    Ok(StatusCode::NO_CONTENT)
}
