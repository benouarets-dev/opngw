//! Verified domains of an organization and their just-in-time members (ADR-0043). Owners and
//! admins of the organization manage them.

use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use serde::Deserialize;
use utoipa::ToSchema;
use uuid::Uuid;

use super::{ApiError, ApiResult, AppState, AppStateRef, Authed};
use crate::audit::AuditEntry;
use crate::domain::{Permission, Scope, TenantRole};
use crate::domains::{OrgDomain, normalize, record_name, record_value};

/// Domains an organization may hold at most.
const MAX_DOMAINS: usize = 20;

/// A domain to add.
#[derive(Deserialize, ToSchema)]
pub struct DomainInput {
    /// Domain, e.g. `example.com`.
    pub domain: String,
}

/// Just-in-time members of a verified domain.
#[derive(Deserialize, ToSchema)]
pub struct DomainHome {
    /// Home tenant (its IdP signs the members in); `null` switches just-in-time members off.
    pub tenant_id: Option<Uuid>,
    /// Their role in the home tenant (default `viewer`).
    #[schema(value_type = Option<String>)]
    pub role: Option<TenantRole>,
}

async fn authorize(state: &AppState, authed: &Authed, org: Uuid) -> ApiResult<()> {
    if state.store.organization(org).await?.is_none() || !authed.actor.sees_org(org) {
        return Err(ApiError::not_found());
    }
    authed.require(Permission::OrgManage, Scope::Org(org))
}

fn domain_param(domain: &str) -> ApiResult<String> {
    normalize(domain).ok_or_else(ApiError::not_found)
}

fn entry(authed: &Authed, org: Uuid, action: &'static str, domain: &str) -> AuditEntry {
    AuditEntry::new(
        Some(authed.actor.user.id),
        action,
        format!("domain:{domain}"),
    )
    .org(org)
}

/// Domains of the organization with their TXT records and status.
#[utoipa::path(get, path = "/api/v1/organizations/{org}/domains", tag = "organizations",
    params(("org" = Uuid, Path)), responses((status = 200, body = Vec<OrgDomain>)))]
pub async fn list(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(org): Path<Uuid>,
) -> ApiResult<Json<Vec<OrgDomain>>> {
    authorize(&state, &authed, org).await?;
    Ok(Json(state.store.org_domains(org).await?))
}

/// Adds a domain; it counts once its TXT record is found (`…/verify`).
#[utoipa::path(post, path = "/api/v1/organizations/{org}/domains", tag = "organizations",
    request_body = DomainInput, params(("org" = Uuid, Path)),
    responses((status = 201, body = OrgDomain), (status = 409, body = super::ErrorBody)))]
pub async fn add(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(org): Path<Uuid>,
    Json(input): Json<DomainInput>,
) -> ApiResult<(StatusCode, Json<OrgDomain>)> {
    authorize(&state, &authed, org).await?;
    let domain = normalize(&input.domain)
        .ok_or_else(|| ApiError::bad_request("a domain like example.com"))?;
    super::reserved::check_org(&state, org, &domain).await?;
    if state.store.org_domains(org).await?.len() >= MAX_DOMAINS {
        return Err(ApiError::bad_request(format!(
            "at most {MAX_DOMAINS} domains per organization"
        )));
    }
    let token = crate::sso::oidc::random();
    state
        .store
        .add_org_domain(
            org,
            &domain,
            &token,
            entry(&authed, org, "domain.add", &domain),
        )
        .await?;
    if let Some(suffix) = crate::domains::trusted_by(&domain, &state.trusted_domains) {
        verify_trusted(&state, org, &domain, suffix, Some(authed.actor.user.id)).await?;
        return Ok((StatusCode::CREATED, current(&state, org, &domain).await?));
    }
    // Through a tenant's DNS provider when one serves the zone (ADR-0115); verified in the
    // background once it resolves.
    publish_for_org(&state, &authed, org, &domain, &token).await;
    Ok((
        StatusCode::CREATED,
        Json(OrgDomain::new(org, domain, &token)),
    ))
}

/// Looks for the TXT record and marks the domain verified.
#[utoipa::path(post, path = "/api/v1/organizations/{org}/domains/{domain}/verify",
    tag = "organizations", params(("org" = Uuid, Path), ("domain" = String, Path)),
    responses((status = 200, body = OrgDomain), (status = 409, body = super::ErrorBody),
              (status = 422, body = super::ErrorBody)))]
pub async fn verify(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((org, domain)): Path<(Uuid, String)>,
) -> ApiResult<Json<OrgDomain>> {
    authorize(&state, &authed, org).await?;
    let domain = domain_param(&domain)?;
    let token = state.store.domain_token(org, &domain).await?;
    let (name, value) = (record_name(&domain), record_value(&token));
    if let Some(suffix) = crate::domains::trusted_by(&domain, &state.trusted_domains) {
        verify_trusted(&state, org, &domain, suffix, Some(authed.actor.user.id)).await?;
        return current(&state, org, &domain).await;
    }
    if !super::dns_records::txt_found(&state, &name, &value).await? {
        let auto = publish_for_org(&state, &authed, org, &domain, &token).await;
        let published = matches!(auto, super::dns_records::AutoDns::Published { .. });
        if !published || !super::dns_records::txt_found(&state, &name, &value).await? {
            return Err(ApiError::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "not_found",
                format!(
                    "no TXT record {name} = \"{value}\" yet (DNS changes can take a while){}",
                    auto.note()
                ),
            ));
        }
    }
    confirm(
        &state,
        org,
        &domain,
        entry(&authed, org, "domain.verify", &domain),
    )
    .await?;
    current(&state, org, &domain).await
}

/// Verifies an organization domain below a trusted suffix (ADR-0115 §5) without a TXT lookup.
pub(crate) async fn verify_trusted(
    state: &AppState,
    org: Uuid,
    domain: &str,
    suffix: &str,
    actor: Option<Uuid>,
) -> ApiResult<()> {
    let audit = AuditEntry::new(actor, "domain.verify", format!("domain:{domain}"))
        .org(org)
        .after(crate::domains::trust_detail(suffix));
    confirm(state, org, domain, audit).await
}

/// Marks an organization domain verified (its TXT record was found).
///
/// # Errors
///
/// `409` when another organization verified the domain first.
pub(crate) async fn confirm(
    state: &AppState,
    org: Uuid,
    domain: &str,
    audit: crate::audit::AuditEntry,
) -> ApiResult<()> {
    match state.store.verify_org_domain(org, domain, audit).await {
        Ok(()) | Err(crate::store::StoreError::NotFound) => Ok(()),
        Err(crate::store::StoreError::Conflict) => Err(ApiError::new(
            StatusCode::CONFLICT,
            "conflict",
            "another organization verified this domain",
        )),
        Err(e) => Err(e.into()),
    }
}

/// Publishes the domain's verification record through a DNS provider of one of the
/// organization's tenants that serves the zone (ADR-0115): the home tenant first, then the others
/// in order.
async fn publish_for_org(
    state: &AppState,
    authed: &Authed,
    org: Uuid,
    domain: &str,
    token: &str,
) -> super::dns_records::AutoDns {
    let pending = super::dns_records::Pending::org_domain(org, domain, token);
    let home = state
        .store
        .org_domains(org)
        .await
        .ok()
        .and_then(|domains| domains.into_iter().find(|d| d.domain == domain))
        .and_then(|d| d.tenant_id);
    let Ok(mut tenants) = state.store.tenants(org).await else {
        return super::dns_records::AutoDns::NoProvider;
    };
    tenants.sort_by_key(|t| (Some(t.id) != home, t.created_at));
    let mut outcome = super::dns_records::AutoDns::NoProvider;
    for tenant in tenants {
        outcome = super::dns_records::publish_verification(
            state,
            tenant.id,
            org,
            Some(authed.actor.user.id),
            &pending,
        )
        .await;
        if outcome != super::dns_records::AutoDns::NoProvider {
            break;
        }
    }
    outcome
}

async fn current(state: &AppState, org: Uuid, domain: &str) -> ApiResult<Json<OrgDomain>> {
    state
        .store
        .org_domains(org)
        .await?
        .into_iter()
        .find(|d| d.domain == domain)
        .map(Json)
        .ok_or_else(ApiError::not_found)
}

/// Sets the home tenant of a verified domain: unknown addresses of the domain sign in through the
/// tenant's IdP and become members with the role (just-in-time).
#[utoipa::path(put, path = "/api/v1/organizations/{org}/domains/{domain}/home",
    tag = "organizations", request_body = DomainHome,
    params(("org" = Uuid, Path), ("domain" = String, Path)),
    responses((status = 200, body = OrgDomain)))]
pub async fn set_home(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((org, domain)): Path<(Uuid, String)>,
    Json(input): Json<DomainHome>,
) -> ApiResult<Json<OrgDomain>> {
    authorize(&state, &authed, org).await?;
    let domain = domain_param(&domain)?;
    let home = match input.tenant_id {
        None => None,
        Some(tenant) => {
            if state
                .store
                .tenant(tenant)
                .await?
                .is_none_or(|t| t.organization_id != org)
            {
                return Err(ApiError::bad_request(
                    "the tenant is not in this organization",
                ));
            }
            if state.sso.idp_of(Some(tenant)).await?.is_none() {
                return Err(ApiError::bad_request(
                    "the tenant has no identity provider to sign the members in",
                ));
            }
            Some((tenant, input.role.unwrap_or(TenantRole::Viewer)))
        }
    };
    let audit = entry(&authed, org, "domain.home", &domain).after(serde_json::json!({
        "tenant": home.map(|(t, _)| t),
        "role": home.map(|(_, r)| r),
    }));
    match state.store.set_domain_home(org, &domain, home, audit).await {
        Err(crate::store::StoreError::NotFound) => Err(ApiError::bad_request(
            "verify the domain before setting up just-in-time members",
        )),
        Err(e) => Err(e.into()),
        Ok(()) => current(&state, org, &domain).await,
    }
}

/// Removes a domain.
#[utoipa::path(delete, path = "/api/v1/organizations/{org}/domains/{domain}",
    tag = "organizations", params(("org" = Uuid, Path), ("domain" = String, Path)),
    responses((status = 204)))]
pub async fn remove(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((org, domain)): Path<(Uuid, String)>,
) -> ApiResult<StatusCode> {
    authorize(&state, &authed, org).await?;
    let domain = domain_param(&domain)?;
    state
        .store
        .delete_org_domain(org, &domain, entry(&authed, org, "domain.remove", &domain))
        .await?;
    Ok(StatusCode::NO_CONTENT)
}
