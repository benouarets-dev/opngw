//! Deploys from GitHub Actions without stored secrets (ADR-0113): an application trusts GitHub's
//! OIDC ID tokens of given repositories, refs and environments; a workflow exchanges its ID token
//! (`POST /api/v1/github/oidc/token`) for a short-lived `opngw_gh_…` deploy token that reaches only
//! that application: deploy (push tokens) or the preview of its pull request (pull request
//! tokens), and read status and logs. The token acts as the person who created the trust rule.

use std::collections::HashMap;
use std::sync::LazyLock;
use std::time::{Duration as StdDuration, Instant};

use axum::Json;
use axum::Router;
use axum::extract::{Path, State};
use axum::http::{Method, StatusCode};
use axum::routing::{delete, get, post};
use opngw_identity::jwt::{self, JwkSet};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use utoipa::ToSchema;
use uuid::Uuid;

use super::config::{audit, tenant_scope};
use super::{ApiError, ApiResult, AppState, AppStateRef, Authed};
use crate::audit::AuditEntry;
use crate::auth::{self, Token};
use crate::clock;
use crate::domain::{Actor, GithubGrant, Permission, Surface, TokenGrant, TokenScope};
use crate::store::{
    GithubDeployToken, GithubExchange, GithubExchangeRefusal, GithubTrust, StoreError,
};

/// Prefix of exchanged deploy tokens.
pub const PREFIX: &str = "opngw_gh_";
/// GitHub Actions' OIDC issuer.
pub const ISSUER: &str = "https://token.actions.githubusercontent.com";
/// Lifetime of a deploy token.
pub const TOKEN_SECONDS: i64 = 3600;
/// Oldest ID token accepted (seconds since `iat`).
const MAX_AGE: u64 = 15 * 60;
/// Clock skew allowed for `iat` and `nbf`.
const SKEW: u64 = 60;
/// How long GitHub's keys are cached; an unknown `kid` reloads them at most once a minute.
const KEYS_TTL: StdDuration = StdDuration::from_secs(3600);
const KEYS_RETRY: StdDuration = StdDuration::from_secs(60);

pub(super) fn routes() -> Router<AppStateRef> {
    Router::new()
        .route(
            "/tenants/{tenant}/applications/{id}/github-trust",
            get(trusts).post(add_trust),
        )
        .route(
            "/tenants/{tenant}/applications/{id}/github-trust/{rule}",
            delete(delete_trust),
        )
}

/// The exchange: no credential and no `Origin` (the ID token is the credential).
pub(super) fn public_routes() -> Router<AppStateRef> {
    Router::new().route("/github/oidc/token", post(exchange))
}

// ----------------------------------------------------------------------------- rules

/// Validates a subject pattern: `repo:<owner>/<name>:` followed by `ref:<ref>`,
/// `environment:<name>` or `pull_request`; `*` only after the repository. Returns the pattern
/// (repository part in lower case) and the repository.
///
/// # Errors
///
/// A message for people.
pub fn subject_pattern(input: &str) -> Result<(String, String), String> {
    let input = input.trim();
    if input.len() > 255 || input.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err("subject: at most 255 characters, no spaces".into());
    }
    let rest = input
        .strip_prefix("repo:")
        .ok_or("subject must start with repo:<owner>/<name>:")?;
    let (repository, condition) = rest
        .split_once(':')
        .ok_or("subject must name what it trusts after the repository, e.g. ref:refs/heads/main")?;
    let (owner, name) = repository
        .split_once('/')
        .ok_or("the repository is <owner>/<name>")?;
    let part_ok = |p: &str| {
        !p.is_empty()
            && p.len() <= 100
            && p.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    };
    if !part_ok(owner) || !part_ok(name) || name.contains('/') {
        return Err(format!(
            "{repository:?} is no repository (<owner>/<name>, no wildcards)"
        ));
    }
    let valid_condition = condition == "pull_request"
        || condition
            .strip_prefix("ref:refs/")
            .is_some_and(|r| !r.is_empty() && !r.starts_with('*'))
        || condition
            .strip_prefix("environment:")
            .is_some_and(|e| !e.is_empty() && !e.starts_with('*'));
    if !valid_condition {
        return Err(
            "after the repository the subject has ref:refs/…, environment:<name> or pull_request"
                .into(),
        );
    }
    let repository = repository.to_ascii_lowercase();
    Ok((format!("repo:{repository}:{condition}"), repository))
}

/// Whether `subject` matches `pattern`: the repository part case-insensitively, `*` matches any
/// characters but `:`.
#[must_use]
pub fn subject_matches(pattern: &str, subject: &str) -> bool {
    fn glob(p: &[u8], s: &[u8]) -> bool {
        match p.split_first() {
            None => s.is_empty(),
            Some((b'*', rest)) => (0..=s.len())
                .take_while(|&i| i == 0 || s[i - 1] != b':')
                .any(|i| glob(rest, &s[i..])),
            Some((c, rest)) => s.first() == Some(c) && glob(rest, &s[1..]),
        }
    }
    let split = |text: &str| -> Option<(String, String)> {
        let rest = text.strip_prefix("repo:")?;
        let (repository, condition) = rest.split_once(':')?;
        Some((repository.to_ascii_lowercase(), condition.to_owned()))
    };
    match (split(pattern), split(subject)) {
        (Some((pr, pc)), Some((sr, sc))) => pr == sr && glob(pc.as_bytes(), sc.as_bytes()),
        _ => false,
    }
}

/// A trust rule as shown.
#[derive(Debug, Serialize, ToSchema)]
pub struct TrustView {
    pub id: Uuid,
    /// `owner/name`.
    pub repository: String,
    /// Pattern of the ID token's `sub`, e.g. `repo:acme/shop:ref:refs/heads/main`.
    pub subject: String,
    /// Environments a push token may deploy; empty: every one but previews.
    pub environments: Vec<String>,
    /// Pull request tokens (only the preview of their pull request) or push tokens.
    pub kind: &'static str,
    /// GitHub's repository id, pinned at the first exchange.
    pub repository_id: Option<String>,
    /// The person the tokens act as.
    pub created_by: Uuid,
    pub created_at: String,
    pub last_used_at: Option<String>,
}

impl From<GithubTrust> for TrustView {
    fn from(t: GithubTrust) -> Self {
        Self {
            kind: if t.subject.ends_with(":pull_request") {
                "pull_request"
            } else {
                "push"
            },
            id: t.id,
            repository: t.repository,
            subject: t.subject,
            environments: t.environments,
            repository_id: t.repository_id,
            created_by: t.created_by,
            created_at: clock::format(t.created_at),
            last_used_at: t.last_used_at.map(clock::format),
        }
    }
}

/// The application's trust rules and what a workflow needs.
#[derive(Debug, Serialize, ToSchema)]
pub struct TrustList {
    /// The `aud` the ID token must have (`core.getIDToken(audience)`): this installation's
    /// console origin.
    pub audience: String,
    /// Where the workflow exchanges it.
    pub token_endpoint: String,
    pub issuer: String,
    pub rules: Vec<TrustView>,
}

/// A new trust rule.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct TrustInput {
    /// Pattern of the `sub` claim: `repo:<owner>/<name>:ref:refs/heads/main`,
    /// `repo:<owner>/<name>:ref:refs/tags/v*`, `repo:<owner>/<name>:environment:production` or
    /// `repo:<owner>/<name>:pull_request`.
    pub subject: String,
    /// Environments push tokens may deploy (default: every one but previews).
    #[serde(default)]
    pub environments: Vec<String>,
}

fn audience(state: &AppState) -> String {
    state.tenant_origin.trim_end_matches('/').to_owned()
}

fn issuer(state: &AppState) -> String {
    state
        .hosting_config
        .as_ref()
        .map_or(ISSUER, |h| h.github_oidc.as_str())
        .trim_end_matches('/')
        .to_owned()
}

async fn application(
    state: &AppState,
    tenant: Uuid,
    id: Uuid,
) -> ApiResult<crate::store::Application> {
    state
        .applications
        .application(tenant, id)
        .await?
        .ok_or_else(ApiError::not_found)
}

/// Trust rules are changed only by people (sessions, CLI and app logins), never with tokens.
fn require_person(authed: &Authed) -> ApiResult<()> {
    if authed.actor.grant.is_some() {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "token_scope",
            "trust rules for GitHub Actions are changed by people, not with tokens",
        ));
    }
    Ok(())
}

/// The application's trust rules for GitHub Actions.
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/applications/{id}/github-trust",
    tag = "applications", params(("tenant" = Uuid, Path), ("id" = Uuid, Path)),
    responses((status = 200, body = TrustList)))]
pub async fn trusts(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id)): Path<(Uuid, Uuid)>,
) -> ApiResult<Json<TrustList>> {
    tenant_scope(&state, &authed, tenant).await?;
    application(&state, tenant, id).await?;
    let rules = state.store.github_trusts(id).await?;
    Ok(Json(TrustList {
        token_endpoint: format!("{}/api/v1/github/oidc/token", audience(&state)),
        audience: audience(&state),
        issuer: issuer(&state),
        rules: rules.into_iter().map(TrustView::from).collect(),
    }))
}

/// Trusts GitHub ID tokens whose `sub` matches the pattern: they are exchanged for deploy tokens
/// that act as the caller, limited to this application.
#[utoipa::path(post, path = "/api/v1/tenants/{tenant}/applications/{id}/github-trust",
    tag = "applications", request_body = TrustInput,
    params(("tenant" = Uuid, Path), ("id" = Uuid, Path)),
    responses((status = 201, body = TrustView), (status = 400, body = super::ErrorBody),
        (status = 409, description = "the application trusts that subject already")))]
pub async fn add_trust(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id)): Path<(Uuid, Uuid)>,
    Json(input): Json<TrustInput>,
) -> ApiResult<(StatusCode, Json<TrustView>)> {
    let (org, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigWrite, scope)?;
    authed.require(Permission::ConfigDeploy, scope)?;
    require_person(&authed)?;
    application(&state, tenant, id).await?;
    let (subject, repository) = subject_pattern(&input.subject).map_err(ApiError::bad_request)?;
    let mut environments: Vec<String> = Vec::new();
    for name in &input.environments {
        let name = name.trim();
        let valid = !name.is_empty()
            && name.len() <= 63
            && name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
        if !valid {
            return Err(ApiError::bad_request(format!(
                "{name:?} is no environment name"
            )));
        }
        if opngw_core::manifest::preview_of(name).is_some() {
            return Err(ApiError::bad_request(
                "previews are opened with pull request tokens, not named here",
            ));
        }
        if !environments.iter().any(|e| e == name) {
            environments.push(name.to_owned());
        }
    }
    if subject.ends_with(":pull_request") && !environments.is_empty() {
        return Err(ApiError::bad_request(
            "pull request tokens only reach their pull request's preview; leave environments empty",
        ));
    }
    let trust = GithubTrust {
        id: Uuid::now_v7(),
        tenant_id: tenant,
        application_id: id,
        repository,
        subject,
        environments,
        repository_id: None,
        owner_id: None,
        created_by: authed.actor.user.id,
        created_at: clock::now(),
        last_used_at: None,
    };
    let entry = audit(
        &authed,
        org,
        tenant,
        "application.github_trust.create",
        format!("application:{id}"),
    )
    .after(serde_json::json!({
        "rule": trust.id, "subject": trust.subject, "environments": trust.environments,
    }));
    state.store.add_github_trust(&trust, entry).await?;
    Ok((StatusCode::CREATED, Json(trust.into())))
}

/// Removes a trust rule; its deploy tokens stop working at once.
#[utoipa::path(delete, path = "/api/v1/tenants/{tenant}/applications/{id}/github-trust/{rule}",
    tag = "applications",
    params(("tenant" = Uuid, Path), ("id" = Uuid, Path), ("rule" = Uuid, Path)),
    responses((status = 204)))]
pub async fn delete_trust(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id, rule)): Path<(Uuid, Uuid, Uuid)>,
) -> ApiResult<StatusCode> {
    let (org, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigWrite, scope)?;
    require_person(&authed)?;
    application(&state, tenant, id).await?;
    let before = state.store.github_trust(rule).await?;
    let entry = audit(
        &authed,
        org,
        tenant,
        "application.github_trust.delete",
        format!("application:{id}"),
    )
    .before(serde_json::json!({
        "rule": rule, "subject": before.as_ref().map(|t| t.subject.clone()),
    }));
    state.store.delete_github_trust(id, rule, entry).await?;
    Ok(StatusCode::NO_CONTENT)
}

// ----------------------------------------------------------------------------- exchange

/// The exchange request.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ExchangeInput {
    /// The workflow's GitHub OIDC ID token (`core.getIDToken(audience)`).
    pub id_token: String,
    /// The application to deploy.
    pub application_id: Uuid,
}

/// A deploy token.
#[derive(Debug, Serialize, ToSchema)]
pub struct ExchangeResponse {
    /// `opngw_gh_…`; send it as `Authorization: Bearer`.
    pub access_token: String,
    /// `Bearer`.
    pub token_type: &'static str,
    /// Seconds until it expires.
    pub expires_in: i64,
    /// `deploy` (push tokens) or `preview` (pull request tokens).
    pub scope: &'static str,
    pub organization_id: Uuid,
    pub tenant_id: Uuid,
    pub application_id: Uuid,
    /// Name of the application.
    pub application: String,
    /// The pull request a preview token may open, update and remove the preview of.
    pub pull_request: Option<u64>,
    /// Environments a deploy token may deploy; empty: every one but previews.
    pub environments: Vec<String>,
    /// The matching rule.
    pub rule: Uuid,
}

/// The claims an exchange relies on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GithubClaims {
    pub subject: String,
    pub jti: String,
    pub exp: u64,
    /// `owner/name`, lower case.
    pub repository: String,
    pub repository_id: String,
    pub owner_id: String,
    pub git_ref: String,
    /// Pull request number of `refs/pull/<n>/merge|head`.
    pub pull_request: Option<u64>,
}

fn invalid(message: impl Into<String>) -> ApiError {
    ApiError::new(StatusCode::UNAUTHORIZED, "invalid_token", message)
}

/// Checks the verified claims (issuer and audience are checked by the caller): lifetime, age,
/// presence and agreement of the claims, and the event.
///
/// # Errors
///
/// A message for the workflow log.
pub fn check_claims(c: &Value, now: u64) -> Result<GithubClaims, String> {
    let text = |name: &str| {
        c[name]
            .as_str()
            .filter(|v| !v.is_empty())
            .map(str::to_owned)
            .ok_or_else(|| format!("the ID token has no {name} claim"))
    };
    let number = |name: &str| -> Result<u64, String> {
        c[name]
            .as_u64()
            .ok_or_else(|| format!("the ID token has no numeric {name} claim"))
    };
    let (iat, exp) = (number("iat")?, number("exp")?);
    if exp <= now {
        return Err("the ID token has expired".into());
    }
    if iat > now + SKEW || c["nbf"].as_u64().is_some_and(|nbf| nbf > now + SKEW) {
        return Err("the ID token is not valid yet".into());
    }
    if now.saturating_sub(iat) > MAX_AGE {
        return Err("the ID token is older than 15 minutes; request a fresh one".into());
    }
    let subject = text("sub")?;
    let repository = text("repository")?.to_ascii_lowercase();
    let git_ref = text("ref")?;
    let event = text("event_name")?;
    if event == "pull_request_target" {
        return Err(
            "pull_request_target runs with the base repository's rights for code of the pull \
             request; use pull_request"
                .into(),
        );
    }
    let repository_id = text("repository_id")?;
    let owner_id = text("repository_owner_id")?;
    let jti = text("jti")?;
    text("run_id")?;
    text("sha")?;
    let sub_repository = subject
        .strip_prefix("repo:")
        .and_then(|r| r.split_once(':'))
        .map(|(r, _)| r.to_ascii_lowercase());
    if sub_repository.as_deref() != Some(repository.as_str()) {
        return Err("sub and repository claims disagree".into());
    }
    let pull_request = git_ref
        .strip_prefix("refs/pull/")
        .and_then(|r| r.split_once('/'))
        .filter(|(_, kind)| matches!(*kind, "merge" | "head"))
        .and_then(|(n, _)| n.parse::<u64>().ok())
        .filter(|n| (1..=u64::from(u32::MAX)).contains(n));
    if git_ref.starts_with("refs/pull/") && pull_request.is_none() {
        return Err(format!("unexpected ref {git_ref}"));
    }
    if event == "pull_request" && pull_request.is_none() {
        return Err("a pull_request run without refs/pull/<n>/… ref".into());
    }
    Ok(GithubClaims {
        subject,
        jti,
        exp,
        repository,
        repository_id,
        owner_id,
        git_ref,
        pull_request,
    })
}

#[derive(Debug, Deserialize)]
struct IssuerDiscovery {
    issuer: String,
    jwks_uri: String,
}

struct CachedKeys {
    keys: JwkSet,
    loaded: Instant,
}

static KEYS: LazyLock<tokio::sync::Mutex<HashMap<String, CachedKeys>>> =
    LazyLock::new(|| tokio::sync::Mutex::new(HashMap::new()));

async fn load_keys(state: &AppState, issuer: &str) -> ApiResult<JwkSet> {
    let unavailable = |e: &dyn std::fmt::Display| {
        tracing::warn!(error = %e, "GitHub's OIDC keys could not be loaded");
        ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "github_unavailable",
            "GitHub's signing keys could not be loaded; try again",
        )
    };
    let discovery: IssuerDiscovery = state
        .oidc
        .get_json(&format!("{issuer}/.well-known/openid-configuration"))
        .await
        .map_err(|e| unavailable(&e))?;
    if discovery.issuer.trim_end_matches('/') != issuer {
        return Err(unavailable(&"the discovery document names another issuer"));
    }
    crate::sso::oidc::check_url(&discovery.jwks_uri).map_err(|e| unavailable(&e))?;
    state
        .oidc
        .get_json(&discovery.jwks_uri)
        .await
        .map_err(|e| unavailable(&e))
}

/// GitHub's keys for `kid`: cached for an hour, reloaded for an unknown `kid` at most once a
/// minute.
async fn keys_for(state: &AppState, issuer: &str, kid: Option<&str>) -> ApiResult<JwkSet> {
    let mut cache = KEYS.lock().await;
    let fresh = cache.get(issuer).filter(|c| c.loaded.elapsed() < KEYS_TTL);
    let known = fresh.is_some_and(|c| jwt::select_key(&c.keys, kid).is_some());
    let retry = fresh.is_none_or(|c| c.loaded.elapsed() >= KEYS_RETRY);
    if let Some(cached) = fresh
        && (known || !retry)
    {
        return Ok(cached.keys.clone());
    }
    let keys = load_keys(state, issuer).await?;
    cache.insert(
        issuer.to_owned(),
        CachedKeys {
            keys: keys.clone(),
            loaded: Instant::now(),
        },
    );
    Ok(keys)
}

/// Exchanges a GitHub Actions OIDC ID token for a deploy token of an application that trusts it.
#[utoipa::path(post, path = "/api/v1/github/oidc/token", tag = "applications",
    request_body = ExchangeInput,
    responses((status = 200, body = ExchangeResponse),
        (status = 400, description = "`bad_request`", body = super::ErrorBody),
        (status = 401, description = "`invalid_token` (signature, issuer, audience, lifetime, claims), `token_replayed`", body = super::ErrorBody),
        (status = 403, description = "`untrusted`: no rule of the application matches", body = super::ErrorBody),
        (status = 503, description = "`github_unavailable`", body = super::ErrorBody)))]
#[allow(clippy::too_many_lines)]
pub async fn exchange(
    State(state): State<AppStateRef>,
    Json(input): Json<ExchangeInput>,
) -> ApiResult<Json<ExchangeResponse>> {
    if state.surface != Surface::Tenant {
        return Err(ApiError::not_found());
    }
    let id_token = input.id_token.trim();
    if id_token.is_empty() || id_token.len() > 16 * 1024 {
        return Err(ApiError::bad_request("id_token is missing"));
    }
    let token = jwt::decode(id_token).map_err(|_| invalid("the ID token is no JWT"))?;
    if token.alg != "RS256" {
        return Err(invalid("GitHub signs ID tokens with RS256"));
    }
    let issuer = issuer(&state);
    let keys = keys_for(&state, &issuer, token.kid.as_deref()).await?;
    let key = jwt::select_key(&keys, token.kid.as_deref())
        .ok_or_else(|| invalid("unknown signing key"))?;
    jwt::verify_signature(&token, key).map_err(|_| invalid("invalid signature"))?;
    let c = token.claims();
    if c["iss"].as_str() != Some(issuer.as_str()) {
        return Err(invalid(format!("the issuer must be {issuer}")));
    }
    let audience = audience(&state);
    if c["aud"].as_str() != Some(audience.as_str()) {
        return Err(invalid(format!(
            "the audience must be {audience} (core.getIDToken(\"{audience}\"))"
        )));
    }
    let now = u64::try_from(clock::now().unix_timestamp()).unwrap_or_default();
    let claims = check_claims(c, now).map_err(invalid)?;
    let untrusted = || {
        ApiError::new(
            StatusCode::FORBIDDEN,
            "untrusted",
            format!(
                "no trust rule of the application matches {} (Application › Settings › Deploy \
                 from GitHub Actions)",
                claims.subject
            ),
        )
    };
    // An unknown application answers like an untrusted one.
    let Some(owner) = state.store.application_tenant(input.application_id).await? else {
        return Err(untrusted());
    };
    let Some(app) = state
        .applications
        .application(owner, input.application_id)
        .await?
    else {
        return Err(untrusted());
    };
    let rules = state.store.github_trusts(app.id).await?;
    let Some(rule) = rules.into_iter().find(|r| {
        r.repository == claims.repository && subject_matches(&r.subject, &claims.subject)
    }) else {
        return Err(untrusted());
    };
    let tenant = state
        .store
        .tenant(app.tenant_id)
        .await?
        .ok_or_else(untrusted)?;
    let secret = format!("{PREFIX}{}", Token::generate().secret);
    let hash = auth::hash_token(&secret);
    let created_at = clock::now();
    let recorded = serde_json::json!({
        "sub": claims.subject,
        "repository": claims.repository,
        "repository_id": claims.repository_id,
        "ref": claims.git_ref,
        "sha": c["sha"],
        "event_name": c["event_name"],
        "run_id": c["run_id"],
        "run_attempt": c["run_attempt"],
        "workflow_ref": c["workflow_ref"],
        "actor": c["actor"],
        "environment": c["environment"],
        "jti": claims.jti,
    });
    let deploy_token = GithubDeployToken {
        token_hash: hash,
        trust_id: rule.id,
        tenant_id: app.tenant_id,
        application_id: app.id,
        preview: claims.pull_request,
        claims: recorded.clone(),
        expires_at: created_at + time::Duration::seconds(TOKEN_SECONDS),
        created_at,
    };
    let exp = time::OffsetDateTime::from_unix_timestamp(i64::try_from(claims.exp).unwrap_or(0))
        .unwrap_or(created_at);
    let entry = AuditEntry::new(
        Some(rule.created_by),
        "application.github_token.exchange",
        format!("application:{}", app.id),
    )
    .org(tenant.organization_id)
    .tenant(app.tenant_id)
    .after(serde_json::json!({
        "rule": rule.id,
        "scope": if claims.pull_request.is_some() { "preview" } else { "deploy" },
        "pull_request": claims.pull_request,
        "claims": recorded,
    }));
    let outcome = state
        .store
        .exchange_github_token(
            &GithubExchange {
                jti: (
                    &claims.jti,
                    exp + time::Duration::seconds(i64::try_from(SKEW).unwrap_or(60)),
                ),
                ids: (&claims.repository_id, &claims.owner_id),
                token: &deploy_token,
            },
            entry,
        )
        .await;
    match outcome {
        Ok(Ok(())) => {}
        Ok(Err(GithubExchangeRefusal::Replayed)) => {
            return Err(ApiError::new(
                StatusCode::UNAUTHORIZED,
                "token_replayed",
                "this ID token was exchanged before; request a new one",
            ));
        }
        Ok(Err(GithubExchangeRefusal::OtherRepository)) => {
            return Err(ApiError::new(
                StatusCode::FORBIDDEN,
                "untrusted",
                "the rule belongs to another repository of that name (the repository or its \
                 owner was recreated); create the rule again",
            ));
        }
        Err(StoreError::NotFound) => return Err(untrusted()),
        Err(e) => return Err(e.into()),
    }
    Ok(Json(ExchangeResponse {
        access_token: secret,
        token_type: "Bearer",
        expires_in: TOKEN_SECONDS,
        scope: if claims.pull_request.is_some() {
            "preview"
        } else {
            "deploy"
        },
        organization_id: tenant.organization_id,
        tenant_id: app.tenant_id,
        application_id: app.id,
        application: app.name,
        pull_request: claims.pull_request,
        environments: if claims.pull_request.is_some() {
            Vec::new()
        } else {
            rule.environments
        },
        rule: rule.id,
    }))
}

// ----------------------------------------------------------------------------- deploy tokens

/// Whether a deploy token reaches `method path`: reads of its application, deploying (push
/// tokens) or its pull request's preview (pull request tokens).
#[must_use]
pub fn reachable(method: &Method, path: &str, token: &GithubDeployToken) -> bool {
    let path = path
        .strip_prefix("/api/v1")
        .or_else(|| path.strip_prefix("/api"))
        .unwrap_or(path);
    let base = format!(
        "/tenants/{}/applications/{}",
        token.tenant_id, token.application_id
    );
    let Some(rest) = path.strip_prefix(base.as_str()) else {
        return false;
    };
    let parts: Vec<&str> = rest.split('/').skip(1).collect();
    let read = *method == Method::GET || *method == Method::HEAD;
    let readable = matches!(
        parts.as_slice(),
        [] | ["source" | "deployments" | "logs" | "environments"]
            | ["deployments", _]
            | ["deployments", _, "events"]
            | ["logs", "stream"]
    );
    if read && readable {
        return true;
    }
    match (parts.as_slice(), token.preview) {
        ([], None) => *method == Method::PUT,
        (["deployments"], None) => *method == Method::POST,
        (["previews", n], Some(number)) => {
            (*method == Method::PUT || *method == Method::DELETE) && *n == number.to_string()
        }
        _ => false,
    }
}

/// Resolves an `opngw_gh_…` bearer to the rule's creator, limited to the application.
pub(super) async fn authenticate(
    state: &AppStateRef,
    method: &Method,
    path: &str,
    secret: &str,
) -> ApiResult<Authed> {
    if state.surface != Surface::Tenant {
        return Err(ApiError::unauthorized());
    }
    let token_hash = auth::hash_token(secret);
    let token = state
        .store
        .github_deploy_token(&token_hash)
        .await?
        .ok_or_else(ApiError::unauthorized)?;
    let trust = state
        .store
        .github_trust(token.trust_id)
        .await?
        .ok_or_else(ApiError::unauthorized)?;
    if !reachable(method, path, &token) {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "github_scope",
            if token.preview.is_some() {
                "a pull request's deploy token reaches only its application's preview of that \
                 pull request and reads its status and logs"
            } else {
                "a deploy token from GitHub Actions reaches only its application: deploy, read \
                 status and logs"
            },
        ));
    }
    let tenant = state
        .store
        .tenant(token.tenant_id)
        .await?
        .ok_or_else(ApiError::unauthorized)?;
    let (user, orgs, tenants) = state
        .store
        .user_with_memberships(trust.created_by)
        .await?
        .ok_or_else(ApiError::unauthorized)?;
    Ok(Authed {
        actor: Actor {
            platform: false,
            user,
            orgs,
            tenants,
            grant: Some(TokenGrant {
                token: trust.id,
                org: tenant.organization_id,
                tenant: tenant.id,
                scopes: vec![
                    TokenScope::ConfigRead,
                    TokenScope::ConfigWrite,
                    TokenScope::ConfigDeploy,
                ],
                github: Some(GithubGrant {
                    application: token.application_id,
                    preview: token.preview,
                    environments: trust.environments,
                }),
                directory: None,
            }),
        },
        token_hash,
        app_login: None,
        via: super::Via::Token,
    })
}

/// Refuses a deployment a GitHub deploy token may not start: a preview token only its pull
/// request's preview, a push token no preview and only its rule's environments.
///
/// # Errors
///
/// `403 github_scope`.
pub fn allow_environment(authed: &Authed, environment: &str) -> ApiResult<()> {
    let Some(grant) = authed.actor.grant.as_ref().and_then(|g| g.github.as_ref()) else {
        return Ok(());
    };
    let preview = opngw_core::manifest::preview_of(environment).map(|(_, n)| n);
    let allowed = match grant.preview {
        Some(number) => preview == Some(number),
        None => {
            preview.is_none()
                && (grant.environments.is_empty()
                    || grant.environments.iter().any(|e| e == environment))
        }
    };
    if allowed {
        Ok(())
    } else {
        Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "github_scope",
            format!("this deploy token from GitHub Actions may not deploy {environment}"),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn subject_patterns() {
        assert_eq!(
            subject_pattern("repo:Acme/Shop:ref:refs/heads/main").unwrap(),
            (
                "repo:acme/shop:ref:refs/heads/main".into(),
                "acme/shop".into()
            )
        );
        assert!(subject_pattern("repo:acme/shop:pull_request").is_ok());
        assert!(subject_pattern("repo:acme/shop:environment:production").is_ok());
        assert!(subject_pattern("repo:acme/shop:ref:refs/tags/v*").is_ok());
        for bad in [
            "repo:acme/*:ref:refs/heads/main",
            "repo:*:pull_request",
            "repo:acme/shop:*",
            "repo:acme/shop",
            "acme/shop:pull_request",
            "repo:acme/shop:ref:*",
            "repo:acme/shop:environment:*",
            "repo:acme:pull_request",
            "repo:acme/shop:pull_request_target",
        ] {
            assert!(subject_pattern(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn subjects_match_with_wildcards_inside_one_part() {
        assert!(subject_matches(
            "repo:acme/shop:ref:refs/heads/main",
            "repo:Acme/Shop:ref:refs/heads/main"
        ));
        assert!(subject_matches(
            "repo:acme/shop:ref:refs/tags/v*",
            "repo:acme/shop:ref:refs/tags/v1.2.0"
        ));
        assert!(subject_matches(
            "repo:acme/shop:ref:refs/heads/*",
            "repo:acme/shop:ref:refs/heads/feature/x"
        ));
        assert!(!subject_matches(
            "repo:acme/shop:ref:refs/heads/main",
            "repo:acme/shop:ref:refs/heads/main2"
        ));
        assert!(!subject_matches(
            "repo:acme/shop:environment:prod*",
            "repo:acme/shop:environment:prod:x"
        ));
        assert!(!subject_matches(
            "repo:acme/shop:pull_request",
            "repo:acme/shop2:pull_request"
        ));
    }

    fn claims(now: u64) -> Value {
        serde_json::json!({
            "sub": "repo:acme/shop:pull_request", "repository": "acme/shop",
            "repository_id": "1", "repository_owner_id": "2", "ref": "refs/pull/7/merge",
            "event_name": "pull_request", "jti": "j", "run_id": "9", "sha": "abc",
            "iat": now - 10, "exp": now + 300,
        })
    }

    #[test]
    fn claims_are_checked_strictly() {
        let now = 1_900_000_000;
        let ok = check_claims(&claims(now), now).unwrap();
        assert_eq!(ok.pull_request, Some(7));
        let mut push = claims(now);
        push["sub"] = "repo:acme/shop:ref:refs/heads/main".into();
        push["ref"] = "refs/heads/main".into();
        push["event_name"] = "push".into();
        assert_eq!(check_claims(&push, now).unwrap().pull_request, None);
        let broken: [(&str, Value); 7] = [
            ("exp", (now - 1).into()),
            ("iat", (now - 3600).into()),
            ("iat", (now + 600).into()),
            ("event_name", "pull_request_target".into()),
            ("repository", "acme/other".into()),
            ("ref", "refs/pull/x/merge".into()),
            ("jti", Value::Null),
        ];
        for (name, value) in broken {
            let mut c = claims(now);
            c[name] = value;
            assert!(check_claims(&c, now).is_err(), "{name}");
        }
    }

    #[test]
    fn deploy_tokens_reach_only_their_application() {
        let tenant = Uuid::now_v7();
        let app = Uuid::now_v7();
        let mut token = GithubDeployToken {
            token_hash: Vec::new(),
            trust_id: Uuid::now_v7(),
            tenant_id: tenant,
            application_id: app,
            preview: None,
            claims: Value::Null,
            expires_at: clock::now(),
            created_at: clock::now(),
        };
        let base = format!("/api/v1/tenants/{tenant}/applications/{app}");
        let ok = |token: &GithubDeployToken, method: Method, rest: &str| {
            reachable(&method, &format!("{base}{rest}"), token)
        };
        assert!(ok(&token, Method::GET, ""));
        assert!(ok(&token, Method::PUT, ""));
        assert!(ok(&token, Method::POST, "/deployments"));
        assert!(ok(&token, Method::GET, "/deployments/x"));
        assert!(ok(&token, Method::GET, "/logs"));
        assert!(!ok(&token, Method::DELETE, ""));
        assert!(!ok(&token, Method::PUT, "/secrets/production/x"));
        assert!(!ok(&token, Method::PUT, "/previews/3"));
        assert!(!ok(&token, Method::POST, "/github-trust"));
        assert!(!reachable(
            &Method::GET,
            &format!("/api/v1/tenants/{tenant}/applications/{}", Uuid::now_v7()),
            &token
        ));
        token.preview = Some(3);
        assert!(ok(&token, Method::PUT, "/previews/3"));
        assert!(ok(&token, Method::DELETE, "/previews/3"));
        assert!(!ok(&token, Method::PUT, "/previews/4"));
        assert!(!ok(&token, Method::POST, "/deployments"));
        assert!(!ok(&token, Method::PUT, ""));
        assert!(ok(&token, Method::GET, "/environments"));
    }
}
