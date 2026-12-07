//! Automatic DNS for sending domains (ADR-0108 §13): preview, apply and rollback through a
//! tenant's DNS provider. Only records of the plan are ever created, only where nothing of their
//! type is at the name, and only tracked ids are ever deleted.

use std::sync::Arc;

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::routing::post;
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use super::config::{audit, tenant_scope};
use super::email::{EmailDomainView, domain_view, with_routing};
use super::{ApiError, ApiResult, AppStateRef, Authed};
use crate::domain::Permission;
use crate::email::Email;
use crate::email::autodns::{self, Change, ChangeAction, RecordApi};
use crate::email::plan::PlannedRecord;
use crate::store::EmailDomain;

pub(super) fn routes() -> Router<AppStateRef> {
    Router::new()
        .route(
            "/tenants/{tenant}/email/domains/{domain}/dns/preview",
            post(preview),
        )
        .route(
            "/tenants/{tenant}/email/domains/{domain}/dns/apply",
            post(apply),
        )
        .route(
            "/tenants/{tenant}/email/domains/{domain}/dns/rollback",
            post(rollback),
        )
}

/// The DNS provider to use.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct DnsProviderChoice {
    /// A DNS provider of the tenant (`/tenants/{tenant}/dns-providers`): Cloudflare, Technitium or
    /// Hetzner.
    pub provider_id: Uuid,
}

/// What automatic DNS would do, record by record.
#[derive(Debug, Serialize, ToSchema)]
pub struct EmailDnsPreview {
    pub provider_id: Uuid,
    pub changes: Vec<Change>,
    /// Whether every required record can be created or is there (no conflict on one).
    pub applicable: bool,
}

/// The result of an apply or a rollback.
#[derive(Debug, Serialize, ToSchema)]
pub struct EmailDnsResult {
    pub domain: EmailDomainView,
    /// What was done (apply) or what would be done next.
    pub changes: Vec<Change>,
    /// Records that could not be created or deleted, and why.
    pub errors: Vec<DnsError>,
}

/// One record that failed.
#[derive(Debug, Serialize, ToSchema)]
pub struct DnsError {
    pub name: String,
    pub error: String,
}

pub(super) fn errors(list: Vec<(String, String)>) -> Vec<DnsError> {
    list.into_iter()
        .map(|(name, error)| DnsError { name, error })
        .collect()
}

fn service(state: &AppStateRef) -> ApiResult<&Email> {
    state
        .email
        .as_deref()
        .ok_or_else(|| ApiError::unavailable("email sending is not configured ([email])"))
}

/// The provider's record API: the test override, or the tenant's DNS provider (Cloudflare or
/// Technitium).
pub(super) async fn records(
    state: &AppStateRef,
    email: &Email,
    tenant: Uuid,
    provider: Uuid,
) -> ApiResult<Arc<dyn RecordApi>> {
    if let Some(api) = email.record_api() {
        return Ok(api);
    }
    let provider = super::acme::record_provider(state, tenant, provider).await?;
    Ok(Arc::new(autodns::ProviderRecords {
        provider,
        client: crate::dns::Client::default(),
    }))
}

async fn domain_and_plan(
    email: &Email,
    tenant: Uuid,
    name: &str,
) -> ApiResult<(EmailDomain, EmailDomainView, Vec<PlannedRecord>)> {
    let name = name.trim().trim_end_matches('.').to_ascii_lowercase();
    let found = email
        .store
        .email_domain(tenant, &name)
        .await?
        .ok_or_else(ApiError::not_found)?;
    let view = with_routing(email, &found, domain_view(email, found.clone())).await?;
    let plan = view.records.clone();
    Ok((found, view, plan))
}

pub(super) fn unreachable_provider(error: &str) -> ApiError {
    tracing::warn!(%error, "DNS provider not readable for automatic email DNS");
    ApiError::unavailable("cannot read the DNS provider's records; check its token and zone")
}

/// Compares every planned record with the provider's records at its exact name; changes
/// nothing.
#[utoipa::path(post, path = "/api/v1/tenants/{tenant}/email/domains/{domain}/dns/preview",
    tag = "email", request_body = DnsProviderChoice,
    params(("tenant" = Uuid, Path), ("domain" = String, Path)),
    responses((status = 200, body = EmailDnsPreview)))]
pub async fn preview(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, domain)): Path<(Uuid, String)>,
    Json(input): Json<DnsProviderChoice>,
) -> ApiResult<Json<EmailDnsPreview>> {
    let (_, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigWrite, scope)?;
    let email = service(&state)?;
    let (found, _, plan) = domain_and_plan(email, tenant, &domain).await?;
    let api = records(&state, email, tenant, input.provider_id).await?;
    let tracked = autodns::tracked(found.dns_records.as_ref());
    let changes = autodns::preview(api.as_ref(), &plan, &tracked)
        .await
        .map_err(|e| unreachable_provider(&e))?;
    let applicable = changes
        .iter()
        .all(|c| !c.required || c.action != ChangeAction::Conflict);
    Ok(Json(EmailDnsPreview {
        provider_id: input.provider_id,
        changes,
        applicable,
    }))
}

/// Opts the domain into automatic DNS: creates exactly the records the preview shows as
/// `create` (each marked with an operation id stored first, so a retry never makes a second one),
/// tracks their ids, updates tracked records whose planned value changed, and reports conflicts,
/// which it leaves alone. Verifying the domain stays its own step (records need to propagate).
#[utoipa::path(post, path = "/api/v1/tenants/{tenant}/email/domains/{domain}/dns/apply",
    tag = "email", request_body = DnsProviderChoice,
    params(("tenant" = Uuid, Path), ("domain" = String, Path)),
    responses((status = 200, body = EmailDnsResult),
        (status = 409, description = "the domain uses another DNS provider; roll back first")))]
pub async fn apply(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, domain)): Path<(Uuid, String)>,
    Json(input): Json<DnsProviderChoice>,
) -> ApiResult<Json<EmailDnsResult>> {
    let (org, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigWrite, scope)?;
    let email = service(&state)?;
    let (found, _, plan) = domain_and_plan(email, tenant, &domain).await?;
    let api = records(&state, email, tenant, input.provider_id).await?;
    let (changes, failed) = apply_plan(
        email,
        api.as_ref(),
        &authed,
        (org, tenant),
        &found,
        input.provider_id,
        &plan,
    )
    .await?;
    let (_, view, _) = domain_and_plan(email, tenant, &found.domain).await?;
    Ok(Json(EmailDnsResult {
        domain: view,
        changes,
        errors: errors(failed),
    }))
}

/// Applies `plan` through `api` for `found`: refuses another provider while records are
/// tracked, stores the operation ids before creating anything, creates, updates changed records
/// and audits. Returns the changes as they are afterwards and the records that failed.
pub(super) async fn apply_plan(
    email: &Email,
    api: &dyn RecordApi,
    authed: &Authed,
    (org, tenant): (Uuid, Uuid),
    found: &EmailDomain,
    provider: Uuid,
    plan: &[PlannedRecord],
) -> ApiResult<(Vec<Change>, Vec<(String, String)>)> {
    let tracked = autodns::tracked(found.dns_records.as_ref());
    if !tracked.is_empty() && found.dns_provider_id != Some(provider) {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "conflict",
            "the domain's records were created through another DNS provider; roll them back first",
        ));
    }
    let changes = autodns::preview(api, plan, &tracked)
        .await
        .map_err(|e| unreachable_provider(&e))?;
    let mut pending = autodns::plan_creates(&changes, plan, &tracked);
    let stored = serde_json::to_value(&pending).map_err(|e| ApiError::internal(&e))?;
    // The operation ids are stored before anything is created.
    email
        .store
        .set_email_dns(found.id, "automatic", Some(provider), Some(&stored), None)
        .await?;
    let mut failed = autodns::create_pending(api, &mut pending).await;
    failed.extend(autodns::update_changed(api, plan, &mut pending).await);
    let created: Vec<&autodns::Tracked> =
        pending.iter().filter(|t| t.record_id.is_some()).collect();
    let stored = serde_json::to_value(&pending).map_err(|e| ApiError::internal(&e))?;
    let entry = audit(
        authed,
        org,
        tenant,
        "email.domain.dns.apply",
        format!("email-domain:{}", found.domain),
    )
    .after(serde_json::json!({
        "provider_id": provider,
        "records": created.iter().map(|t| serde_json::json!({
            "type": t.kind, "name": t.name, "record_id": t.record_id,
        })).collect::<Vec<_>>(),
        "conflicts": changes.iter().filter(|c| c.action == ChangeAction::Conflict)
            .map(|c| &c.name).collect::<Vec<_>>(),
    }));
    email
        .store
        .set_email_dns(
            found.id,
            "automatic",
            Some(provider),
            Some(&stored),
            Some(entry),
        )
        .await?;
    let changes = autodns::preview(api, plan, &pending)
        .await
        .unwrap_or(changes);
    Ok((changes, failed))
}

/// Deletes the records automatic DNS created, each only after re-checking its zone, marker and
/// content; a record changed outside opngw stays (reported, still tracked). With nothing left
/// tracked the domain is back to manual DNS.
#[utoipa::path(post, path = "/api/v1/tenants/{tenant}/email/domains/{domain}/dns/rollback",
    tag = "email", params(("tenant" = Uuid, Path), ("domain" = String, Path)),
    responses((status = 200, body = EmailDnsResult)))]
pub async fn rollback(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, domain)): Path<(Uuid, String)>,
) -> ApiResult<Json<EmailDnsResult>> {
    let (org, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigWrite, scope)?;
    let email = service(&state)?;
    let (found, _, plan) = domain_and_plan(email, tenant, &domain).await?;
    let tracked = autodns::tracked(found.dns_records.as_ref());
    let Some(provider) = found.dns_provider_id else {
        let view = with_routing(email, &found, domain_view(email, found.clone())).await?;
        return Ok(Json(EmailDnsResult {
            domain: view,
            changes: Vec::new(),
            errors: Vec::new(),
        }));
    };
    let api = records(&state, email, tenant, provider).await?;
    let removed: Vec<String> = tracked.iter().map(|t| t.name.clone()).collect();
    let (kept, failed) = autodns::rollback(api.as_ref(), tracked).await;
    let entry = audit(
        &authed,
        org,
        tenant,
        "email.domain.dns.rollback",
        format!("email-domain:{}", found.domain),
    )
    .after(serde_json::json!({
        "provider_id": provider,
        "removed": removed.iter().filter(|n| !kept.iter().any(|k| &&k.name == n)).collect::<Vec<_>>(),
        "kept": kept.iter().map(|k| &k.name).collect::<Vec<_>>(),
    }));
    if kept.is_empty() {
        email
            .store
            .set_email_dns(found.id, "manual", None, None, Some(entry))
            .await?;
    } else {
        let stored = serde_json::to_value(&kept).map_err(|e| ApiError::internal(&e))?;
        email
            .store
            .set_email_dns(
                found.id,
                "automatic",
                Some(provider),
                Some(&stored),
                Some(entry),
            )
            .await?;
    }
    let changes = autodns::preview(api.as_ref(), &plan, &kept)
        .await
        .unwrap_or_default();
    let (_, view, _) = domain_and_plan(email, tenant, &found.domain).await?;
    Ok(Json(EmailDnsResult {
        domain: view,
        changes,
        errors: errors(failed),
    }))
}
