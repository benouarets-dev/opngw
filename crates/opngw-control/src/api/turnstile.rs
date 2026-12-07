//! Turnstile-like challenges (ADR-0160).
//!
//! Widgets in Cloudflare's API shape and envelope, under `/tenants/{tenant}/challenges/widgets`
//! and `/client/v4/accounts/{tenant}/challenges/widgets`. Reading needs `config:read`, changing
//! needs `config:write`, and changes are audited.
//!
//! The public paths are under `/api/v1/turnstile/v0/`, or `/turnstile/v0/` on the challenges
//! host:
//! - `api.js`: the widget script;
//! - `widget`: its iframe;
//! - `challenge` and `solve`: the proof of work;
//! - `siteverify`: Cloudflare's verification.

use std::sync::atomic::{AtomicI64, Ordering};

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use serde::Deserialize;
use serde_json::{Map, Value, json};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use super::stream::{StreamError as CfError, ok};
use super::{AppStateRef, Authed};
use crate::audit::AuditEntry;
use crate::clock;
use crate::domain::{Permission, Scope, TokenScope};
use crate::store::turnstile::{Claim, TurnstileDb, Widget};
use crate::turnstile::{self as core, Claims, TestSecret, TestSite, TokenError};

type CfResult<T> = Result<T, CfError>;

// ----------------------------------------------------------------------------------- widgets

/// The widget routes below `base` (`/tenants/{tenant}/challenges/widgets` or
/// `/accounts/{tenant}/challenges/widgets`).
pub(super) fn routes(base: &str) -> Router<AppStateRef> {
    Router::new()
        .route(base, get(list).post(create))
        .route(
            &format!("{base}/{{sitekey}}"),
            get(show).put(update).delete(delete),
        )
        .route(&format!("{base}/{{sitekey}}/rotate_secret"), post(rotate))
}

fn db(state: &AppStateRef) -> CfResult<TurnstileDb> {
    state
        .storage
        .turnstile()
        .ok_or_else(|| CfError::internal(&"the store has no Turnstile tables"))
}

fn vault(state: &AppStateRef) -> CfResult<&opngw_pki::vault::Vault> {
    state
        .vault
        .as_deref()
        .ok_or_else(|| CfError::internal(&"the vault is not configured"))
}

/// Checks the caller's rights on the tenant; returns the organization.
async fn access(state: &AppStateRef, authed: &Authed, tenant: Uuid, write: bool) -> CfResult<Uuid> {
    let t = state
        .store
        .tenant(tenant)
        .await?
        .ok_or_else(|| CfError::not_found("account"))?;
    let scope = Scope::Tenant {
        org: t.organization_id,
        tenant,
    };
    let permission = if write {
        Permission::ConfigWrite
    } else {
        Permission::ConfigRead
    };
    let allowed = match &authed.actor.grant {
        None => authed.actor.can(permission, scope),
        Some(grant) => {
            let scoped = grant.tenant == tenant
                && grant.scopes.iter().any(|s| match s {
                    TokenScope::ConfigWrite => true,
                    TokenScope::ConfigRead => !write,
                    _ => false,
                });
            let mut person = authed.actor.clone();
            person.grant = None;
            scoped && person.can(permission, scope)
        }
    };
    if !allowed {
        let mut person = authed.actor.clone();
        person.grant = None;
        return Err(if person.can(Permission::ConfigRead, scope) {
            CfError::new(StatusCode::FORBIDDEN, 10000, "missing permission")
        } else {
            CfError::not_found("account")
        });
    }
    Ok(t.organization_id)
}

fn audit(
    authed: &Authed,
    org: Uuid,
    tenant: Uuid,
    action: &'static str,
    sitekey: &str,
) -> AuditEntry {
    AuditEntry::new(Some(authed.actor.user.id), action, sitekey.to_owned())
        .org(org)
        .tenant(tenant)
}

/// A widget in Cloudflare's shape, with the secret when `secret` is given.
fn view(w: &Widget, secret: Option<&str>) -> Value {
    let option = |name: &str, default: Value| w.options.get(name).cloned().unwrap_or(default);
    let mut v = json!({
        "sitekey": w.sitekey,
        "name": w.name,
        "domains": w.domains,
        "mode": w.mode,
        "difficulty": w.difficulty,
        "bot_fight_mode": option("bot_fight_mode", Value::Bool(false)),
        "clearance_level": option("clearance_level", Value::from("no_clearance")),
        "ephemeral_id": option("ephemeral_id", Value::Bool(false)),
        "offlabel": option("offlabel", Value::Bool(false)),
        "region": option("region", Value::from("world")),
        "created_on": clock::format(w.created_at),
        "modified_on": clock::format(w.modified_at),
    });
    if let Some(secret) = secret {
        v["secret"] = Value::from(secret);
    }
    v
}

/// Where pages load the script and servers verify tokens (opngw's addition to the envelope).
fn endpoints(state: &AppStateRef) -> Value {
    let base = state
        .hosting_config
        .as_ref()
        .and_then(|h| h.challenges.clone())
        .unwrap_or_default()
        .base(&state.tenant_origin);
    json!({ "script": format!("{base}/api.js"), "siteverify": format!("{base}/siteverify") })
}

fn open_secret(state: &AppStateRef, w: &Widget) -> CfResult<String> {
    let plain = vault(state)?
        .open(&format!("turnstile-secret:{}", w.sitekey), &w.sealed_secret)
        .map_err(|e| CfError::internal(&e))?;
    String::from_utf8(plain).map_err(|e| CfError::internal(&e))
}

/// The fields of a create or update body, checked.
struct Fields {
    name: String,
    domains: Vec<String>,
    mode: String,
    difficulty: u32,
    options: Map<String, Value>,
}

fn fields(body: &Bytes, current: Option<&Widget>) -> CfResult<Fields> {
    let bad = |m: &str| CfError::bad_request(m);
    let v: Value = serde_json::from_slice(body).map_err(|e| bad(&format!("invalid JSON: {e}")))?;
    let Value::Object(v) = v else {
        return Err(bad("the body is a JSON object"));
    };
    let name = v
        .get("name")
        .and_then(Value::as_str)
        .map(str::trim)
        .map(str::to_owned)
        .ok_or_else(|| bad("name is required"))?;
    if name.is_empty() || name.chars().count() > 254 {
        return Err(bad("name has 1 to 254 characters"));
    }
    let mode = v
        .get("mode")
        .and_then(Value::as_str)
        .ok_or_else(|| bad("mode is required"))?;
    if !core::MODES.contains(&mode) {
        return Err(bad("mode is managed, non-interactive or invisible"));
    }
    let mut domains: Vec<String> = match v.get("domains") {
        Some(Value::Array(items)) => items
            .iter()
            .map(|d| {
                d.as_str()
                    .map(|d| d.trim().trim_end_matches('.').to_ascii_lowercase())
                    .ok_or_else(|| bad("domains is a list of host names"))
            })
            .collect::<CfResult<_>>()?,
        Some(_) => return Err(bad("domains is a list of host names")),
        None => current.map_or_else(Vec::new, |w| w.domains.clone()),
    };
    domains.sort();
    domains.dedup();
    if domains.len() > core::MAX_DOMAINS {
        return Err(bad(&format!("at most {} domains", core::MAX_DOMAINS)));
    }
    for d in &domains {
        core::check_domain(d).map_err(|e| bad(&e))?;
    }
    let difficulty = match v.get("difficulty") {
        None | Some(Value::Null) => current.map_or(core::DEFAULT_DIFFICULTY, |w| w.difficulty),
        Some(d) => d
            .as_u64()
            .and_then(|d| u32::try_from(d).ok())
            .filter(|d| core::DIFFICULTY_RANGE.contains(d))
            .ok_or_else(|| {
                bad(&format!(
                    "difficulty is {} to {} leading zero bits",
                    core::DIFFICULTY_RANGE.start(),
                    core::DIFFICULTY_RANGE.end()
                ))
            })?,
    };
    let mut options = current.map_or_else(Map::new, |w| w.options.clone());
    for flag in ["bot_fight_mode", "ephemeral_id", "offlabel"] {
        match v.get(flag) {
            None | Some(Value::Null) => {}
            Some(Value::Bool(b)) => {
                options.insert(flag.into(), Value::Bool(*b));
            }
            Some(_) => return Err(bad(&format!("{flag} is a boolean"))),
        }
    }
    if let Some(level) = v.get("clearance_level").filter(|l| !l.is_null()) {
        let level = level.as_str().unwrap_or_default();
        if !["no_clearance", "jschallenge", "managed", "interactive"].contains(&level) {
            return Err(bad(
                "clearance_level is no_clearance, jschallenge, managed or interactive",
            ));
        }
        options.insert("clearance_level".into(), Value::from(level));
    }
    if let Some(region) = v.get("region").filter(|r| !r.is_null()) {
        let region = region.as_str().unwrap_or_default();
        if !["world", "china"].contains(&region) {
            return Err(bad("region is world or china"));
        }
        options.insert("region".into(), Value::from(region));
    }
    Ok(Fields {
        name,
        domains,
        mode: mode.to_owned(),
        difficulty,
        options,
    })
}

async fn tenant_widget(db: &TurnstileDb, tenant: Uuid, sitekey: &str) -> CfResult<Widget> {
    db.widget(sitekey)
        .await?
        .filter(|w| w.tenant == tenant)
        .ok_or_else(|| CfError::not_found("widget"))
}

/// Paging of the widget list (Cloudflare's).
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct ListQuery {
    page: Option<i64>,
    per_page: Option<i64>,
}

/// The tenant's Turnstile widgets in Cloudflare's envelope, without their secrets.
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/challenges/widgets", tag = "turnstile",
    params(("tenant" = Uuid, Path), ("page" = Option<i64>, Query), ("per_page" = Option<i64>, Query)),
    responses((status = 200, description = "Cloudflare's envelope with the widgets and result_info")))]
pub async fn list(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
    Query(query): Query<ListQuery>,
) -> CfResult<Response> {
    access(&state, &authed, tenant, false).await?;
    let page = query.page.unwrap_or(1).max(1);
    let per_page = query.per_page.unwrap_or(25).clamp(5, 1000);
    let (widgets, total) = db(&state)?
        .widgets(tenant, (page - 1) * per_page, per_page)
        .await?;
    let result: Vec<Value> = widgets.iter().map(|w| view(w, None)).collect();
    Ok(axum::Json(json!({
        "result": result,
        "success": true,
        "errors": [],
        "messages": [],
        "result_info": {"page": page, "per_page": per_page, "count": result.len(), "total_count": total},
        "endpoints": endpoints(&state),
    }))
    .into_response())
}

/// Creates a widget; the answer carries its secret.
#[utoipa::path(post, path = "/api/v1/tenants/{tenant}/challenges/widgets", tag = "turnstile",
    params(("tenant" = Uuid, Path)),
    responses((status = 200, description = "Cloudflare's envelope with the widget and its secret")))]
pub async fn create(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
    body: Bytes,
) -> CfResult<Response> {
    let org = access(&state, &authed, tenant, true).await?;
    let f = fields(&body, None)?;
    let db = db(&state)?;
    let (_, total) = db.widgets(tenant, 0, 1).await?;
    if total >= core::MAX_WIDGETS {
        return Err(CfError::bad_request(format!(
            "a tenant has at most {} widgets",
            core::MAX_WIDGETS
        )));
    }
    let vault = vault(&state)?;
    let sitekey = core::new_sitekey();
    let secret = core::new_secret();
    let now = clock::now();
    let widget = Widget {
        sealed_secret: vault
            .seal(&format!("turnstile-secret:{sitekey}"), secret.as_bytes())
            .map_err(|e| CfError::internal(&e))?,
        sealed_key: vault
            .seal(&format!("turnstile-key:{sitekey}"), &core::new_token_key())
            .map_err(|e| CfError::internal(&e))?,
        sitekey,
        tenant,
        name: f.name,
        domains: f.domains,
        mode: f.mode,
        difficulty: f.difficulty,
        options: f.options,
        secret_hash: core::secret_hash(&secret),
        previous_hash: None,
        previous_until: None,
        created_at: now,
        modified_at: now,
    };
    db.create(
        &widget,
        audit(
            &authed,
            org,
            tenant,
            "turnstile.widget.create",
            &widget.sitekey,
        ),
    )
    .await?;
    Ok(ok(view(&widget, Some(&secret))))
}

/// A widget with its secret.
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/challenges/widgets/{sitekey}",
    tag = "turnstile", params(("tenant" = Uuid, Path), ("sitekey" = String, Path)),
    responses((status = 200, description = "Cloudflare's envelope with the widget and its secret")))]
pub async fn show(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, sitekey)): Path<(Uuid, String)>,
) -> CfResult<Response> {
    access(&state, &authed, tenant, false).await?;
    let widget = tenant_widget(&db(&state)?, tenant, &sitekey).await?;
    let secret = open_secret(&state, &widget)?;
    Ok(axum::Json(json!({
        "result": view(&widget, Some(&secret)),
        "success": true,
        "errors": [],
        "messages": [],
        "endpoints": endpoints(&state),
    }))
    .into_response())
}

/// Changes a widget's name, domains, mode, difficulty and Cloudflare's other fields.
#[utoipa::path(put, path = "/api/v1/tenants/{tenant}/challenges/widgets/{sitekey}",
    tag = "turnstile", params(("tenant" = Uuid, Path), ("sitekey" = String, Path)),
    responses((status = 200, description = "Cloudflare's envelope with the widget and its secret")))]
pub async fn update(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, sitekey)): Path<(Uuid, String)>,
    body: Bytes,
) -> CfResult<Response> {
    let org = access(&state, &authed, tenant, true).await?;
    let db = db(&state)?;
    let current = tenant_widget(&db, tenant, &sitekey).await?;
    let f = fields(&body, Some(&current))?;
    let widget = Widget {
        name: f.name,
        domains: f.domains,
        mode: f.mode,
        difficulty: f.difficulty,
        options: f.options,
        modified_at: clock::now(),
        ..current
    };
    db.update(
        &widget,
        audit(&authed, org, tenant, "turnstile.widget.update", &sitekey),
    )
    .await?;
    let secret = open_secret(&state, &widget)?;
    Ok(ok(view(&widget, Some(&secret))))
}

/// Deletes a widget; its tokens stop verifying.
#[utoipa::path(delete, path = "/api/v1/tenants/{tenant}/challenges/widgets/{sitekey}",
    tag = "turnstile", params(("tenant" = Uuid, Path), ("sitekey" = String, Path)),
    responses((status = 200, description = "Cloudflare's envelope with the deleted widget")))]
pub async fn delete(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, sitekey)): Path<(Uuid, String)>,
) -> CfResult<Response> {
    let org = access(&state, &authed, tenant, true).await?;
    let db = db(&state)?;
    let widget = tenant_widget(&db, tenant, &sitekey).await?;
    db.delete(
        tenant,
        &sitekey,
        audit(&authed, org, tenant, "turnstile.widget.delete", &sitekey),
    )
    .await?;
    Ok(ok(view(&widget, None)))
}

/// Body of `rotate_secret`.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct RotateBody {
    invalidate_immediately: bool,
}

/// Gives a widget a new secret. The old one keeps verifying for two hours unless
/// `invalidate_immediately` is set.
#[utoipa::path(post, path = "/api/v1/tenants/{tenant}/challenges/widgets/{sitekey}/rotate_secret",
    tag = "turnstile", params(("tenant" = Uuid, Path), ("sitekey" = String, Path)),
    responses((status = 200, description = "Cloudflare's envelope with the widget and its new secret")))]
pub async fn rotate(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, sitekey)): Path<(Uuid, String)>,
    body: Bytes,
) -> CfResult<Response> {
    let org = access(&state, &authed, tenant, true).await?;
    let body: RotateBody = if body.iter().all(u8::is_ascii_whitespace) {
        RotateBody::default()
    } else {
        serde_json::from_slice(&body)
            .map_err(|e| CfError::bad_request(format!("invalid JSON: {e}")))?
    };
    let db = db(&state)?;
    let current = tenant_widget(&db, tenant, &sitekey).await?;
    let secret = core::new_secret();
    let now = clock::now();
    let (previous_hash, previous_until) = if body.invalidate_immediately {
        (None, None)
    } else {
        (
            Some(current.secret_hash.clone()),
            Some(now + Duration::seconds(core::ROTATED_SECRET_TTL)),
        )
    };
    let widget = Widget {
        sealed_secret: vault(&state)?
            .seal(&format!("turnstile-secret:{sitekey}"), secret.as_bytes())
            .map_err(|e| CfError::internal(&e))?,
        secret_hash: core::secret_hash(&secret),
        previous_hash,
        previous_until,
        modified_at: now,
        ..current
    };
    db.update(
        &widget,
        audit(
            &authed,
            org,
            tenant,
            "turnstile.widget.rotate_secret",
            &sitekey,
        ),
    )
    .await?;
    Ok(ok(view(&widget, Some(&secret))))
}

// ------------------------------------------------------------------------------ public paths

/// The public paths, nested below `/api/v1`.
pub(super) fn public_routes() -> Router<AppStateRef> {
    Router::new()
        .route("/turnstile/v0/api.js", get(script))
        .route("/turnstile/v0/widget", get(widget_page))
        .route("/turnstile/v0/challenge", post(challenge))
        .route("/turnstile/v0/solve", post(solve))
        .route("/turnstile/v0/siteverify", post(siteverify))
}

fn now_secs(now: OffsetDateTime) -> i64 {
    now.unix_timestamp()
}

fn no_store(mut response: Response) -> Response {
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

/// An error of the widget, as the iframe hands it to `error-callback` (Cloudflare's codes).
fn widget_error(code: &str) -> Response {
    no_store(
        (
            StatusCode::BAD_REQUEST,
            axum::Json(json!({ "error": code })),
        )
            .into_response(),
    )
}

fn widget_key(state: &AppStateRef, w: &Widget) -> Option<Vec<u8>> {
    let vault = state.vault.as_deref()?;
    match vault.open(&format!("turnstile-key:{}", w.sitekey), &w.sealed_key) {
        Ok(key) => Some(key),
        Err(e) => {
            tracing::error!(error = %e, "turnstile: cannot open a widget's key");
            None
        }
    }
}

/// The widget script.
async fn script() -> Response {
    (
        [
            (
                header::CONTENT_TYPE,
                HeaderValue::from_static("text/javascript; charset=utf-8"),
            ),
            (
                header::CACHE_CONTROL,
                HeaderValue::from_static("public, max-age=300"),
            ),
            (
                header::ACCESS_CONTROL_ALLOW_ORIGIN,
                HeaderValue::from_static("*"),
            ),
        ],
        SCRIPT,
    )
        .into_response()
}

/// Query of the iframe page.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct PageQuery {
    host: String,
}

/// The iframe the script renders: it solves the challenge and posts the result to its parent.
/// The page's host comes from the `Referer` the browser sends for it (the embedding page's
/// origin); without one, from the script.
async fn widget_page(headers: HeaderMap, Query(query): Query<PageQuery>) -> Response {
    let referer_host = headers
        .get(header::REFERER)
        .and_then(|v| v.to_str().ok())
        .and_then(|r| url::Url::parse(r).ok())
        .and_then(|u| u.host_str().map(str::to_ascii_lowercase));
    let host = referer_host.unwrap_or_else(|| query.host.to_ascii_lowercase());
    let host = if host
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
    {
        host
    } else {
        String::new()
    };
    let nonce = core::new_sitekey()[10..].to_owned();
    let html = PAGE.replace("{nonce}", &nonce).replace("{host}", &host);
    let csp = format!(
        "default-src 'none'; script-src 'nonce-{nonce}'; style-src 'nonce-{nonce}'; \
         connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors *"
    );
    let mut response = (
        [(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/html; charset=utf-8"),
        )],
        html,
    )
        .into_response();
    if let Ok(v) = HeaderValue::from_str(&csp) {
        response
            .headers_mut()
            .insert(header::CONTENT_SECURITY_POLICY, v);
    }
    response.headers_mut().insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    no_store(response)
}

/// Body of `challenge`.
#[derive(Debug, Deserialize)]
struct ChallengeBody {
    sitekey: String,
    #[serde(default)]
    host: String,
    #[serde(default)]
    action: String,
    #[serde(default)]
    cdata: String,
}

/// A challenge for a page of `host`; for Cloudflare's test site keys only their behaviour.
async fn challenge(State(state): State<AppStateRef>, body: Bytes) -> Response {
    let Ok(body) = serde_json::from_slice::<ChallengeBody>(&body) else {
        return widget_error("110100");
    };
    if !core::valid_action(&body.action) {
        return widget_error("110420");
    }
    if !core::valid_cdata(&body.cdata) {
        return widget_error("110430");
    }
    if let Some(test) = core::test_site(&body.sitekey) {
        let test = match test {
            TestSite::Pass => "pass",
            TestSite::Fail => "fail",
            TestSite::Interactive => "interactive",
        };
        let mode = if body.sitekey.ends_with("BB") {
            "invisible"
        } else {
            "managed"
        };
        return no_store(axum::Json(json!({ "test": test, "mode": mode })).into_response());
    }
    let Ok(db) = db(&state) else {
        return widget_error("600010");
    };
    let widget = match db.widget(&body.sitekey).await {
        Ok(Some(w)) => w,
        Ok(None) => return widget_error("110100"),
        Err(_) => return widget_error("600010"),
    };
    let host = body.host.trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() || !core::domain_allowed(&widget.domains, &host) {
        return widget_error("110200");
    }
    let Some(key) = widget_key(&state, &widget) else {
        return widget_error("600010");
    };
    let challenge = core::issue_challenge(
        &key,
        Claims {
            k: widget.sitekey.clone(),
            h: host,
            a: body.action,
            c: body.cdata,
            t: now_secs(clock::now()),
            i: String::new(),
            d: widget.difficulty,
        },
    );
    no_store(
        axum::Json(json!({
            "challenge": challenge,
            "difficulty": widget.difficulty,
            "mode": widget.mode,
        }))
        .into_response(),
    )
}

/// Body of `solve`.
#[derive(Debug, Deserialize)]
struct SolveBody {
    sitekey: String,
    challenge: String,
    nonce: String,
}

/// Checks a proof of work and answers the token; one token per challenge.
async fn solve(State(state): State<AppStateRef>, body: Bytes) -> Response {
    let Ok(body) = serde_json::from_slice::<SolveBody>(&body) else {
        return widget_error("600010");
    };
    let Ok(db) = db(&state) else {
        return widget_error("600010");
    };
    let Ok(Some(widget)) = db.widget(&body.sitekey).await else {
        return widget_error("110100");
    };
    let Some(key) = widget_key(&state, &widget) else {
        return widget_error("600010");
    };
    let now = clock::now();
    let Some(claims) = core::open_challenge(&key, &body.challenge, now_secs(now)) else {
        return widget_error("600010");
    };
    if claims.k != widget.sitekey || !core::solves(&claims, &body.nonce) {
        return widget_error("600010");
    }
    let expires =
        OffsetDateTime::from_unix_timestamp(claims.t + core::CHALLENGE_TTL + 60).unwrap_or(now);
    match db
        .claim(
            &format!("c:{}", claims.i),
            &widget.sitekey,
            (None, None),
            expires,
        )
        .await
    {
        Ok(Claim::New) => {}
        Ok(Claim::Spent { .. }) | Err(_) => return widget_error("600010"),
    }
    prune(&db, now).await;
    let token = core::issue_token(&key, &claims, now_secs(now));
    no_store(axum::Json(json!({ "token": token })).into_response())
}

/// Deletes expired spent ids at most once a minute.
async fn prune(db: &TurnstileDb, now: OffsetDateTime) {
    static LAST: AtomicI64 = AtomicI64::new(0);
    let secs = now_secs(now);
    let last = LAST.load(Ordering::Relaxed);
    if secs - last >= 60
        && LAST
            .compare_exchange(last, secs, Ordering::Relaxed, Ordering::Relaxed)
            .is_ok()
        && let Err(e) = db.prune(now).await
    {
        tracing::warn!(error = %e, "turnstile: cannot prune spent ids");
    }
}

fn verify_failure(codes: &[&str]) -> Response {
    no_store(
        axum::Json(json!({
            "success": false,
            "error-codes": codes,
            "messages": [],
        }))
        .into_response(),
    )
}

fn json_answer(answer: &str) -> Response {
    no_store(
        (
            [(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/json"),
            )],
            answer.to_owned(),
        )
            .into_response(),
    )
}

/// The fields of a `siteverify` request, form-encoded or JSON.
#[derive(Debug, Default)]
struct VerifyRequest {
    secret: String,
    response: String,
    idempotency_key: Option<String>,
}

fn verify_request(headers: &HeaderMap, body: &Bytes) -> Option<VerifyRequest> {
    let json = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|t| t.starts_with("application/json"));
    let mut fields: Map<String, Value> = if json {
        match serde_json::from_slice(body).ok()? {
            Value::Object(map) => map,
            _ => return None,
        }
    } else {
        url::form_urlencoded::parse(body)
            .map(|(k, v)| (k.into_owned(), Value::from(v.into_owned())))
            .collect()
    };
    let mut take = |name: &str| match fields.remove(name) {
        Some(Value::String(s)) => Some(s),
        _ => None,
    };
    Some(VerifyRequest {
        secret: take("secret").unwrap_or_default(),
        response: take("response").unwrap_or_default(),
        idempotency_key: take("idempotency_key").filter(|k| !k.is_empty()),
    })
}

/// Cloudflare's `siteverify`: checks a token once, or again with the same idempotency key.
async fn siteverify(State(state): State<AppStateRef>, headers: HeaderMap, body: Bytes) -> Response {
    let Some(request) = verify_request(&headers, &body) else {
        return verify_failure(&["bad-request"]);
    };
    if request.secret.is_empty() {
        return verify_failure(&["missing-input-secret"]);
    }
    if request
        .idempotency_key
        .as_ref()
        .is_some_and(|k| k.len() > 64)
    {
        return verify_failure(&["bad-request"]);
    }
    let now = clock::now();
    if let Some(test) = core::test_secret(&request.secret) {
        if request.response.is_empty() {
            return verify_failure(&["missing-input-response"]);
        }
        return match test {
            TestSecret::Pass => no_store(
                axum::Json(json!({
                    "success": true,
                    "challenge_ts": clock::format(now),
                    "hostname": "example.com",
                    "error-codes": [],
                    "action": "",
                    "cdata": "",
                    "metadata": {"interactive": false},
                }))
                .into_response(),
            ),
            TestSecret::Fail => verify_failure(&["invalid-input-response"]),
            TestSecret::Spent => verify_failure(&["timeout-or-duplicate"]),
        };
    }
    let Ok(db) = db(&state) else {
        return verify_failure(&["internal-error"]);
    };
    let widget = match db.by_secret(&core::secret_hash(&request.secret), now).await {
        Ok(Some(w)) => w,
        Ok(None) => return verify_failure(&["invalid-input-secret"]),
        Err(_) => return verify_failure(&["internal-error"]),
    };
    if request.response.is_empty() {
        return verify_failure(&["missing-input-response"]);
    }
    let Some(key) = widget_key(&state, &widget) else {
        return verify_failure(&["internal-error"]);
    };
    let claims = match core::open_token(&key, &widget.sitekey, &request.response, now_secs(now)) {
        Ok(claims) => claims,
        Err(TokenError::Invalid) => return verify_failure(&["invalid-input-response"]),
        Err(TokenError::Expired) => return verify_failure(&["timeout-or-duplicate"]),
    };
    let issued = OffsetDateTime::from_unix_timestamp(claims.t).unwrap_or(now);
    let mut answer = json!({
        "success": true,
        "challenge_ts": clock::format(issued),
        "hostname": claims.h,
        "error-codes": [],
        "action": claims.a,
        "cdata": claims.c,
        "metadata": {"interactive": false},
    });
    if widget.options.get("ephemeral_id") == Some(&Value::Bool(true)) {
        answer["metadata"]["ephemeral_id"] = Value::from(format!("x:{}", claims.i));
    }
    let answer = answer.to_string();
    let expires = issued + Duration::seconds(core::TOKEN_TTL + 60);
    let claim = db
        .claim(
            &format!("t:{}", claims.i),
            &widget.sitekey,
            (request.idempotency_key.as_deref(), Some(&answer)),
            expires,
        )
        .await;
    prune(&db, now).await;
    match claim {
        Ok(Claim::New) => json_answer(&answer),
        Ok(Claim::Spent {
            idempotency_key: Some(stored),
            answer: Some(stored_answer),
        }) if request.idempotency_key.as_deref() == Some(stored.as_str()) => {
            json_answer(&stored_answer)
        }
        Ok(Claim::Spent { .. }) => verify_failure(&["timeout-or-duplicate"]),
        Err(_) => verify_failure(&["internal-error"]),
    }
}

// ------------------------------------------------------------------------------------- host

/// The challenges host, if configured.
pub(super) fn host(state: &AppStateRef) -> Option<String> {
    state
        .hosting_config
        .as_ref()?
        .challenges
        .as_ref()?
        .host
        .clone()
}

/// Serves the challenges host: `/turnstile/…` becomes `/api/v1/turnstile/…`; other hosts reach
/// `router` unchanged.
pub(super) fn on_host(router: Router, host: Option<String>) -> Router {
    match host {
        Some(host) => by_host(router, host),
        None => router,
    }
}

fn by_host(router: Router, host: String) -> Router {
    use axum::extract::Request;
    use axum::middleware::{Next, from_fn};
    Router::new().fallback_service(router).layer(from_fn(
        move |mut request: Request, next: Next| {
            let host = host.clone();
            async move {
                let on_host = request
                    .headers()
                    .get(header::HOST)
                    .and_then(|v| v.to_str().ok())
                    .map(|h| h.rsplit_once(':').map_or(h, |(name, _)| name))
                    .is_some_and(|h| h.eq_ignore_ascii_case(&host));
                if on_host {
                    let path = request.uri().path();
                    let target = if path.starts_with("/turnstile/") {
                        format!("/api/v1{path}")
                    } else {
                        // Nothing else of the API answers on this host.
                        "/api/v1/turnstile/none".to_owned()
                    };
                    let target = match request.uri().query() {
                        Some(query) => format!("{target}?{query}"),
                        None => target,
                    };
                    if let Ok(uri) = target.parse() {
                        *request.uri_mut() = uri;
                    }
                }
                next.run(request).await
            }
        },
    ))
}

/// The challenges host's own listener (`[hosting.challenges] listen`): its public paths only.
pub(super) fn host_router(state: AppStateRef) -> Option<Router> {
    let host = host(&state)?;
    let router = Router::new()
        .nest("/api/v1", public_routes())
        .layer(axum::extract::DefaultBodyLimit::max(64 * 1024))
        .with_state(state);
    Some(by_host(router, host))
}

const SCRIPT: &str = include_str!("turnstile/api.js");
const PAGE: &str = include_str!("turnstile/widget.html");

#[cfg(test)]
mod tests {
    use axum::body::Body;
    use axum::extract::Request;
    use axum::routing::any;
    use http_body_util::BodyExt as _;
    use tower::ServiceExt as _;

    use super::*;

    /// The challenges host reaches the Turnstile paths only; other hosts pass unchanged.
    #[tokio::test]
    async fn the_challenges_host_is_mapped_onto_the_turnstile_paths() {
        let echo =
            Router::new().fallback(any(
                |request: Request| async move { request.uri().to_string() },
            ));
        let app = by_host(echo, "challenges.example.com".into());
        let get = |host: &'static str, path: &'static str| {
            let app = app.clone();
            async move {
                let response = app
                    .oneshot(
                        Request::builder()
                            .uri(path)
                            .header(header::HOST, host)
                            .body(Body::empty())
                            .unwrap(),
                    )
                    .await
                    .unwrap();
                let bytes = response.into_body().collect().await.unwrap().to_bytes();
                String::from_utf8(bytes.to_vec()).unwrap()
            }
        };
        assert_eq!(
            get(
                "challenges.example.com",
                "/turnstile/v0/api.js?render=explicit"
            )
            .await,
            "/api/v1/turnstile/v0/api.js?render=explicit"
        );
        assert_eq!(
            get("Challenges.example.com:443", "/turnstile/v0/siteverify").await,
            "/api/v1/turnstile/v0/siteverify"
        );
        assert_eq!(
            get("challenges.example.com", "/api/v1/tenants").await,
            "/api/v1/turnstile/none"
        );
        assert_eq!(get("app.example.com", "/abc").await, "/abc");
    }
}
