//! Email routing (M26, ADR-0111): routing settings of sending domains with their MX records,
//! rules per address (forward, drop, an application's `email()` handler), destination addresses
//! that confirmed a verification mail, and the activity log with metrics (never message
//! contents). The confirmation of a destination is public: the link in the verification mail
//! opens a console page that posts the token.

use std::collections::BTreeMap;

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use super::config::{audit, tenant_scope};
use super::realms::PageQuery;
use super::{ApiError, ApiResult, AppStateRef, Authed};
use crate::audit::AuditEntry;
use crate::clock;
use crate::domain::Permission;
use crate::email::Email;
use crate::email::plan::PlannedRecord;
use crate::email::routing::{self, DestinationState, Routing};
use crate::store::{
    Destination, EmailDomain, EventFilter, RoutingDomain, RoutingEvent, RoutingRule, RuleAction,
    RuleMatch, StoreError,
};

/// Address rules per domain (the catch-all comes on top).
const MAX_RULES: i64 = 200;
/// Destinations per tenant.
const MAX_DESTINATIONS: i64 = 200;
/// Destinations of one forward rule.
const MAX_FORWARD: usize = 5;
/// Outcomes of the activity log.
pub const OUTCOMES: [&str; 6] = [
    "forwarded",
    "dropped",
    "rejected",
    "handled",
    "failed",
    "bounced",
];

pub(super) fn routes() -> Router<AppStateRef> {
    Router::new()
        .route("/tenants/{tenant}/email/routing/domains", get(domains))
        .route(
            "/tenants/{tenant}/email/routing/domains/{domain}",
            get(domain).put(put_domain),
        )
        .route(
            "/tenants/{tenant}/email/routing/domains/{domain}/verify",
            post(verify_domain),
        )
        .route(
            "/tenants/{tenant}/email/routing/rules",
            get(rules).post(create_rule),
        )
        .route(
            "/tenants/{tenant}/email/routing/rules/{id}",
            get(rule).put(update_rule).delete(delete_rule),
        )
        .route(
            "/tenants/{tenant}/email/routing/destinations",
            get(destinations).post(create_destination),
        )
        .route(
            "/tenants/{tenant}/email/routing/destinations/{id}",
            axum::routing::delete(delete_destination),
        )
        .route(
            "/tenants/{tenant}/email/routing/destinations/{id}/resend",
            post(resend_destination),
        )
        .route("/tenants/{tenant}/email/routing/activity", get(activity))
        .route("/tenants/{tenant}/email/routing/metrics", get(metrics))
}

/// Without a credential: the confirmation of a destination address.
pub(super) fn public_routes() -> Router<AppStateRef> {
    Router::new().route(
        "/email/destinations/confirm",
        get(confirmation).post(confirm),
    )
}

pub(super) fn services(state: &AppStateRef) -> ApiResult<(&Email, &Routing)> {
    state
        .email
        .as_deref()
        .and_then(|email| email.routing.as_ref().map(|routing| (email, routing)))
        .ok_or_else(|| ApiError::unavailable("email routing is not configured ([email.routing])"))
}

fn unprocessable(code: &'static str, message: impl Into<String>) -> ApiError {
    ApiError::new(StatusCode::UNPROCESSABLE_ENTITY, code, message)
}

fn domain_name(input: &str) -> ApiResult<String> {
    crate::domains::normalize(input).ok_or_else(|| ApiError::bad_request("not a valid domain name"))
}

// ------------------------------------------------------------------------------------ domains

/// The routing of a sending domain.
#[derive(Debug, Serialize, ToSchema)]
pub struct RoutingDomainView {
    /// The sending domain (ADR-0108).
    pub domain: String,
    /// Its DNS zone.
    pub zone: String,
    /// Where mail arrives and rules apply: the sending domain or `<subdomain>.<domain>`.
    pub address_domain: String,
    /// The labels in front of the sending domain (`mail`); empty for the domain itself.
    pub subdomain: String,
    /// The sending domain's verification (ADR-0108): routing needs `verified`.
    pub verification: &'static str,
    /// Whether the domain receives mail.
    pub enabled: bool,
    /// `user+tag@` reaches the rule of `user@`.
    pub subaddressing: bool,
    /// The tenant chose to receive at a name whose MX records pointed at another provider.
    pub takeover_apex: bool,
    /// `disabled`, `pending` (enabled, MX records not confirmed) or `active`.
    pub status: &'static str,
    /// The MX records to create, with the result of the last check.
    pub records: Vec<PlannedRecord>,
    /// MX hosts of another provider at the sending domain (from its last survey): it receives the
    /// domain's mail, so routing belongs on a subdomain unless the tenant takes the domain over.
    pub foreign_mx: Vec<String>,
    /// A free subdomain label to receive at, when `foreign_mx` is not empty.
    pub suggested_subdomain: Option<String>,
    /// What the current setting means for the existing provider, for people.
    pub warning: Option<String>,
    /// Address rules and the catch-all.
    pub rules: i64,
    pub checked_at: Option<String>,
    pub updated_at: Option<String>,
}

/// A page of routing domains by name: every sending domain of the tenant.
#[derive(Debug, Serialize, ToSchema)]
pub struct RoutingDomainPage {
    pub domains: Vec<RoutingDomainView>,
    pub total: i64,
}

/// The routing settings of a domain.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct RoutingDomainInput {
    /// Receive mail for the domain (it must be a verified sending domain).
    pub enabled: bool,
    /// `user+tag@` reaches the rule of `user@` (default `true`).
    #[serde(default)]
    pub subaddressing: Option<bool>,
    /// Receive at `<subdomain>.<domain>` (e.g. `mail`); empty for the sending domain itself.
    /// Default: the current setting, else the domain itself.
    #[serde(default)]
    pub subdomain: Option<String>,
    /// Receive at a name whose MX records point at another provider (e.g. Microsoft 365). Without
    /// it such a name is refused with `409 foreign_mx`: opngw never takes a domain's mail over
    /// by default.
    #[serde(default)]
    pub takeover_apex: Option<bool>,
}

/// The routing records of a domain with the statuses of its last check.
pub(crate) fn routing_records(
    email: &Email,
    routing: &Routing,
    address: &str,
    sending: &str,
    found: Option<&RoutingDomain>,
) -> Vec<PlannedRecord> {
    let mut records = routing::plan(&routing.config, email, address, sending);
    let checked: Vec<PlannedRecord> = found
        .and_then(|r| r.last_check.clone())
        .and_then(|value| serde_json::from_value(value).ok())
        .unwrap_or_default();
    for record in &mut records {
        if let Some(c) = checked.iter().find(|c| {
            c.purpose == record.purpose && c.name == record.name && c.value == record.value
        }) {
            record.status = c.status;
            record.detail.clone_from(&c.detail);
        }
    }
    records
}

pub(super) fn takeover_warning(name: &str, foreign: &[String]) -> String {
    format!(
        "{name} receives mail through {} today. Pointing its MX records at opngw replaces that \
         provider for every address of {name}: mail to addresses without a rule here is rejected. \
         opngw does not change the records itself.",
        foreign.join(", ")
    )
}

pub(super) async fn domain_view(
    email: &Email,
    routing: &Routing,
    d: &EmailDomain,
    found: Option<RoutingDomain>,
) -> ApiResult<RoutingDomainView> {
    let rules = match &found {
        Some(r) => {
            routing
                .store
                .routing_rules(d.tenant_id, Some(r.domain_id), 0, 1)
                .await?
                .1
        }
        None => 0,
    };
    let survey: crate::email::survey::Survey = d
        .survey
        .clone()
        .and_then(|value| serde_json::from_value(value).ok())
        .unwrap_or_default();
    let enabled = found.as_ref().is_some_and(|r| r.enabled);
    let address = found
        .as_ref()
        .map_or_else(|| d.domain.clone(), |r| r.domain.clone());
    let subdomain = found
        .as_ref()
        .map_or_else(String::new, |r| r.subdomain.clone());
    let takeover = found.as_ref().is_some_and(|r| r.takeover_apex);
    let warning = if takeover && subdomain.is_empty() && !survey.foreign_mx.is_empty() {
        Some(takeover_warning(&d.domain, &survey.foreign_mx))
    } else {
        None
    };
    Ok(RoutingDomainView {
        domain: d.domain.clone(),
        zone: d.zone.clone(),
        records: routing_records(email, routing, &address, &d.domain, found.as_ref()),
        address_domain: address,
        subdomain,
        verification: if d.verified { "verified" } else { "pending" },
        enabled,
        subaddressing: found.as_ref().is_none_or(|r| r.subaddressing),
        takeover_apex: takeover,
        status: match &found {
            Some(r) if r.enabled && r.mx_ok => "active",
            Some(r) if r.enabled => "pending",
            _ => "disabled",
        },
        foreign_mx: survey.foreign_mx,
        suggested_subdomain: survey.suggested_subdomain,
        warning,
        rules,
        checked_at: found.as_ref().and_then(|r| r.checked_at).map(clock::format),
        updated_at: found.as_ref().map(|r| clock::format(r.updated_at)),
    })
}

async fn sending_domain(email: &Email, tenant: Uuid, domain: &str) -> ApiResult<EmailDomain> {
    let name = domain_name(domain)?;
    email
        .store
        .email_domain(tenant, &name)
        .await?
        .ok_or_else(ApiError::not_found)
}

/// The tenant's sending domains with their routing.
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/email/routing/domains",
    tag = "email-routing", params(("tenant" = Uuid, Path), PageQuery),
    responses((status = 200, body = RoutingDomainPage),
        (status = 503, description = "email routing is not configured")))]
pub async fn domains(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
    Query(query): Query<PageQuery>,
) -> ApiResult<Json<RoutingDomainPage>> {
    tenant_scope(&state, &authed, tenant).await?;
    let (email, routing) = services(&state)?;
    let (offset, limit) = query.range();
    let (list, total) = email.store.email_domains(tenant, offset, limit).await?;
    let mut domains = Vec::with_capacity(list.len());
    for d in list {
        let found = routing.store.routing_domain_of(d.id).await?;
        domains.push(domain_view(email, routing, &d, found).await?);
    }
    Ok(Json(RoutingDomainPage { domains, total }))
}

/// The routing of one domain.
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/email/routing/domains/{domain}",
    tag = "email-routing", params(("tenant" = Uuid, Path), ("domain" = String, Path)),
    responses((status = 200, body = RoutingDomainView)))]
pub async fn domain(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, domain)): Path<(Uuid, String)>,
) -> ApiResult<Json<RoutingDomainView>> {
    tenant_scope(&state, &authed, tenant).await?;
    let (email, routing) = services(&state)?;
    let d = sending_domain(email, tenant, &domain).await?;
    let found = routing.store.routing_domain_of(d.id).await?;
    Ok(Json(domain_view(email, routing, &d, found).await?))
}

/// The labels in front of the sending domain, checked.
pub(super) fn routing_subdomain(email: &Email, domain: &str, input: &str) -> ApiResult<String> {
    let sub = input.trim().trim_end_matches('.').to_ascii_lowercase();
    let sub = sub
        .strip_suffix(&format!(".{domain}"))
        .map_or(sub.as_str(), |s| s)
        .to_owned();
    if sub.is_empty() || sub == domain {
        return Ok(String::new());
    }
    if sub
        .split('.')
        .any(|label| label == email.config.return_path || label.starts_with('_'))
        || crate::domains::normalize(&format!("{sub}.{domain}")).is_none()
    {
        return Err(ApiError::bad_request(format!(
            "{sub} is not a usable subdomain (a DNS label, not the return path)"
        )));
    }
    Ok(sub)
}

/// Turns receiving on or off for a verified sending domain. The domain's MX records decide
/// whether mail arrives; `verify` checks them.
///
/// Mail arrives at the domain itself or at a subdomain of it (`subdomain`). A name whose MX records point at another provider (Microsoft 365, Google Workspace, …) is
/// refused with `409 foreign_mx` and a suggested subdomain, unless `takeover_apex` is set.
#[utoipa::path(put, path = "/api/v1/tenants/{tenant}/email/routing/domains/{domain}",
    tag = "email-routing", request_body = RoutingDomainInput,
    params(("tenant" = Uuid, Path), ("domain" = String, Path)),
    responses((status = 200, body = RoutingDomainView),
        (status = 409, description = "another tenant routes the name, or another provider receives its mail"),
        (status = 422, description = "the domain is not a verified sending domain")))]
pub async fn put_domain(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, domain)): Path<(Uuid, String)>,
    Json(input): Json<RoutingDomainInput>,
) -> ApiResult<Json<RoutingDomainView>> {
    let (org, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigWrite, scope)?;
    let (email, routing) = services(&state)?;
    let d = sending_domain(email, tenant, &domain).await?;
    Ok(Json(
        put_routing(email, routing, &authed, (org, tenant), &d, &input).await?,
    ))
}

/// Stores the routing of the sending domain `d` (see [`put_domain`]): refuses an unverified
/// domain, another provider's MX records without `takeover_apex` and a name another domain or
/// tenant routes.
#[allow(clippy::too_many_lines)]
pub(super) async fn put_routing(
    email: &Email,
    routing: &Routing,
    authed: &Authed,
    (org, tenant): (Uuid, Uuid),
    d: &EmailDomain,
    input: &RoutingDomainInput,
) -> ApiResult<RoutingDomainView> {
    if input.enabled && !d.verified {
        return Err(unprocessable(
            "domain_not_verified",
            format!("verify {} as a sending domain first", d.domain),
        ));
    }
    let existing = routing.store.routing_domain_of(d.id).await?;
    let subdomain = match &input.subdomain {
        Some(sub) => routing_subdomain(email, &d.domain, sub)?,
        None => existing
            .as_ref()
            .map_or_else(String::new, |r| r.subdomain.clone()),
    };
    let address = if subdomain.is_empty() {
        d.domain.clone()
    } else {
        format!("{subdomain}.{}", d.domain)
    };
    let moved = existing.as_ref().is_some_and(|r| r.domain != address);
    let takeover = input
        .takeover_apex
        .unwrap_or_else(|| !moved && existing.as_ref().is_some_and(|r| r.takeover_apex));
    // Another provider's MX records at the name: never taken over without the explicit opt-in.
    if input.enabled {
        let foreign = routing::foreign_mx(&*routing.mx, &routing.config, &address)
            .await
            .map_err(|e| ApiError::unavailable(format!("MX lookup of {address}: {e}")))?;
        if !foreign.is_empty() && !takeover {
            let suggestion = crate::email::survey::suggest(
                std::sync::Arc::clone(&email.dns),
                &d.domain,
                &email.config.return_path,
            )
            .await;
            let hint = suggestion.as_ref().map_or_else(
                || "choose a subdomain without MX records".to_owned(),
                |s| format!("receive at a subdomain such as {s}.{}", d.domain),
            );
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                "foreign_mx",
                format!(
                    "{address} receives mail through {} today; {hint}, or set takeover_apex to \
                     replace that provider",
                    foreign.join(", ")
                ),
            ));
        }
    }
    let now = clock::now();
    let keep = existing.as_ref().filter(|_| !moved);
    let routed = RoutingDomain {
        domain_id: d.id,
        tenant_id: tenant,
        domain: address,
        subdomain,
        takeover_apex: takeover,
        enabled: input.enabled,
        subaddressing: input
            .subaddressing
            .unwrap_or_else(|| existing.as_ref().is_none_or(|r| r.subaddressing)),
        mx_ok: keep.is_some_and(|r| r.mx_ok),
        last_check: keep.and_then(|r| r.last_check.clone()),
        checked_at: keep.and_then(|r| r.checked_at),
        created_at: existing.as_ref().map_or(now, |r| r.created_at),
        updated_at: now,
    };
    let entry = audit(
        authed,
        org,
        tenant,
        "email.routing.domain.update",
        format!("email-domain:{}", d.domain),
    )
    .before(existing.as_ref().map(|r| {
        serde_json::json!({ "enabled": r.enabled, "subaddressing": r.subaddressing,
            "address_domain": r.domain, "takeover_apex": r.takeover_apex })
    }))
    .after(
        serde_json::json!({ "enabled": routed.enabled, "subaddressing": routed.subaddressing,
        "address_domain": routed.domain, "takeover_apex": routed.takeover_apex }),
    );
    routing
        .store
        .put_routing_domain(&routed, entry)
        .await
        .map_err(|e| match e {
            StoreError::Conflict => ApiError::new(
                StatusCode::CONFLICT,
                "domain_routed_elsewhere",
                format!(
                    "{} receives mail for another domain or tenant of this installation",
                    routed.domain
                ),
            ),
            other => other.into(),
        })?;
    let mut view = domain_view(email, routing, d, Some(routed)).await?;
    if takeover && view.warning.is_none() && input.enabled {
        let foreign = routing::foreign_mx(&*routing.mx, &routing.config, &view.address_domain)
            .await
            .unwrap_or_default();
        if !foreign.is_empty() {
            view.warning = Some(takeover_warning(&view.address_domain, &foreign));
        }
    }
    Ok(view)
}

/// Looks up the domain's MX records: `active` once every planned mail host is there and no other.
#[utoipa::path(post, path = "/api/v1/tenants/{tenant}/email/routing/domains/{domain}/verify",
    tag = "email-routing", params(("tenant" = Uuid, Path), ("domain" = String, Path)),
    responses((status = 200, body = RoutingDomainView),
        (status = 422, description = "routing is not set up for the domain")))]
pub async fn verify_domain(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, domain)): Path<(Uuid, String)>,
) -> ApiResult<Json<RoutingDomainView>> {
    let (org, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigWrite, scope)?;
    let (email, routing) = services(&state)?;
    let d = sending_domain(email, tenant, &domain).await?;
    Ok(Json(
        check_routing(email, routing, &authed, (org, tenant), &d).await?,
    ))
}

/// Looks up the MX records of the routing of `d` and stores the check; `422
/// routing_not_enabled` without routing.
pub(super) async fn check_routing(
    email: &Email,
    routing: &Routing,
    authed: &Authed,
    (org, tenant): (Uuid, Uuid),
    d: &EmailDomain,
) -> ApiResult<RoutingDomainView> {
    let Some(mut found) = routing.store.routing_domain_of(d.id).await? else {
        return Err(unprocessable(
            "routing_not_enabled",
            format!("enable routing for {} first", d.domain),
        ));
    };
    let mut records = routing::plan(&routing.config, email, &found.domain, &d.domain);
    routing::check(&*routing.mx, &mut records).await;
    let ok = routing::mx_ok(&records);
    let check = serde_json::to_value(&records).map_err(|e| ApiError::internal(&e))?;
    let now = clock::now();
    let entry = audit(
        authed,
        org,
        tenant,
        "email.routing.domain.verify",
        format!("email-domain:{}", d.domain),
    )
    .before(serde_json::json!({ "mx_ok": found.mx_ok }))
    .after(serde_json::json!({ "mx_ok": ok }));
    routing
        .store
        .record_routing_check(found.domain_id, &check, ok, now, entry)
        .await?;
    found.mx_ok = ok;
    found.last_check = Some(check);
    found.checked_at = Some(now);
    domain_view(email, routing, d, Some(found)).await
}

// -------------------------------------------------------------------------------------- rules

/// The component a `worker` rule calls.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct WorkerTarget {
    pub application_id: Uuid,
    pub environment: String,
    /// A component that declares `triggers.email: true`.
    pub component: String,
}

/// A routing rule.
#[derive(Debug, Serialize, ToSchema)]
pub struct RuleView {
    pub id: Uuid,
    pub domain: String,
    /// `address` or `catch_all`.
    #[serde(rename = "match")]
    pub matcher: &'static str,
    /// The local part of an `address` rule.
    pub local_part: Option<String>,
    /// The full address (`*@domain` for the catch-all).
    pub address: String,
    pub name: String,
    pub enabled: bool,
    /// `forward`, `drop` or `worker`.
    pub action: &'static str,
    /// Destination addresses of a `forward` rule.
    pub destinations: Vec<String>,
    pub worker: Option<WorkerTarget>,
    pub created_at: String,
    pub updated_at: String,
}

/// A page of rules.
#[derive(Debug, Serialize, ToSchema)]
pub struct RulePage {
    pub rules: Vec<RuleView>,
    pub total: i64,
}

/// A rule to create or replace.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct RuleInput {
    /// A routing domain of the tenant.
    pub domain: String,
    /// `address` or `catch_all`.
    #[serde(rename = "match")]
    pub matcher: String,
    /// The local part of an `address` rule (`info`, `orders+vip`), 1–64 characters.
    #[serde(default)]
    pub local_part: Option<String>,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default = "enabled_default")]
    pub enabled: bool,
    /// `forward`, `drop` or `worker`.
    pub action: String,
    /// 1–5 destination addresses of the tenant (`forward`).
    #[serde(default)]
    pub destinations: Vec<String>,
    /// The `email()` handler (`worker`).
    #[serde(default)]
    pub worker: Option<WorkerTarget>,
}

const fn enabled_default() -> bool {
    true
}

/// Filter of the rule list.
#[derive(Debug, Default, Deserialize, utoipa::IntoParams)]
#[serde(default)]
pub struct RuleQuery {
    /// Only the rules of this domain.
    pub domain: Option<String>,
    pub offset: i64,
    /// At most this many (default 50, at most 200).
    pub limit: Option<i64>,
}

fn rule_view(r: RoutingRule) -> RuleView {
    let (matcher, local_part, address) = match &r.matcher {
        RuleMatch::Address(local) => (
            "address",
            Some(local.clone()),
            format!("{local}@{}", r.domain),
        ),
        RuleMatch::CatchAll => ("catch_all", None, format!("*@{}", r.domain)),
    };
    let (destinations, worker) = match &r.action {
        RuleAction::Forward(list) => (list.clone(), None),
        RuleAction::Drop => (Vec::new(), None),
        RuleAction::Worker {
            application_id,
            environment,
            component,
        } => (
            Vec::new(),
            Some(WorkerTarget {
                application_id: *application_id,
                environment: environment.clone(),
                component: component.clone(),
            }),
        ),
    };
    RuleView {
        id: r.id,
        matcher,
        local_part,
        address,
        name: r.name,
        enabled: r.enabled,
        action: r.action.name(),
        destinations,
        worker,
        created_at: clock::format(r.created_at),
        updated_at: clock::format(r.updated_at),
        domain: r.domain,
    }
}

/// Checks a rule's input against the tenant's domains, destinations and applications.
#[allow(clippy::too_many_lines)]
async fn rule_from_input(
    state: &AppStateRef,
    routing: &Routing,
    tenant: Uuid,
    input: RuleInput,
) -> ApiResult<(RoutingDomain, RuleMatch, String, bool, RuleAction)> {
    let name = domain_name(&input.domain)?;
    let routed = routing
        .store
        .routing_domain(tenant, &name)
        .await?
        .ok_or_else(|| {
            unprocessable(
                "routing_not_enabled",
                format!("enable routing for {name} first"),
            )
        })?;
    let matcher = match input.matcher.as_str() {
        "address" => {
            let local = input
                .local_part
                .as_deref()
                .map_or_default(|l| l.trim().to_ascii_lowercase());
            if !routing::valid_local_part(&local) {
                return Err(ApiError::bad_request(
                    "local_part has 1–64 characters without spaces, @, quotes, <, >, (, ), ,, ;, : or \\",
                ));
            }
            RuleMatch::Address(local)
        }
        "catch_all" => {
            if input.local_part.is_some() {
                return Err(ApiError::bad_request("a catch_all rule has no local_part"));
            }
            RuleMatch::CatchAll
        }
        _ => return Err(ApiError::bad_request("match is address or catch_all")),
    };
    let label = input.name.unwrap_or_default().trim().to_owned();
    if label.chars().count() > 100 {
        return Err(ApiError::bad_request("name has at most 100 characters"));
    }
    let action = match input.action.as_str() {
        "forward" => {
            if input.worker.is_some() {
                return Err(ApiError::bad_request("a forward rule has no worker"));
            }
            let mut list: Vec<String> = Vec::new();
            for address in &input.destinations {
                let address = address.trim().to_ascii_lowercase();
                if routing
                    .store
                    .destination_by_address(tenant, &address)
                    .await?
                    .is_none()
                {
                    return Err(unprocessable(
                        "unknown_destination",
                        format!("add {address} as a destination address first"),
                    ));
                }
                if !list.contains(&address) {
                    list.push(address);
                }
            }
            if list.is_empty() || list.len() > MAX_FORWARD {
                return Err(ApiError::bad_request(format!(
                    "a forward rule has 1–{MAX_FORWARD} destinations"
                )));
            }
            RuleAction::Forward(list)
        }
        "drop" => {
            if input.worker.is_some() || !input.destinations.is_empty() {
                return Err(ApiError::bad_request(
                    "a drop rule has no destinations or worker",
                ));
            }
            RuleAction::Drop
        }
        "worker" => {
            if !input.destinations.is_empty() {
                return Err(ApiError::bad_request("a worker rule has no destinations"));
            }
            let target = input
                .worker
                .ok_or_else(|| ApiError::bad_request("a worker rule names its worker"))?;
            if state
                .applications
                .application(tenant, target.application_id)
                .await?
                .is_none()
            {
                return Err(unprocessable(
                    "unknown_application",
                    "the application is not one of the tenant's",
                ));
            }
            if let Some(live) = state
                .hosting
                .live_app_deployment(target.application_id, &target.environment)
                .await?
            {
                let handles = opngw_core::manifest::parse(&live.manifest)
                    .ok()
                    .and_then(|m| {
                        m.components
                            .iter()
                            .find(|c| c.name == target.component)
                            .map(|c| c.email)
                    });
                if handles != Some(true) {
                    return Err(unprocessable(
                        "no_email_handler",
                        format!(
                            "component {} of the live deployment does not declare triggers.email: true",
                            target.component
                        ),
                    ));
                }
            }
            RuleAction::Worker {
                application_id: target.application_id,
                environment: target.environment,
                component: target.component,
            }
        }
        _ => return Err(ApiError::bad_request("action is forward, drop or worker")),
    };
    Ok((routed, matcher, label, input.enabled, action))
}

fn rule_audit(r: &RoutingRule) -> serde_json::Value {
    let view = rule_view(r.clone());
    serde_json::json!({
        "address": view.address,
        "enabled": view.enabled,
        "action": view.action,
        "destinations": view.destinations.len(),
        "worker": view.worker,
    })
}

fn rule_conflict(e: StoreError) -> ApiError {
    match e {
        StoreError::Conflict => ApiError::new(
            StatusCode::CONFLICT,
            "conflict",
            "the domain has a rule for this address (or a catch-all) already",
        ),
        other => other.into(),
    }
}

/// The tenant's rules (of one domain), by domain and address.
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/email/routing/rules",
    tag = "email-routing", params(("tenant" = Uuid, Path), RuleQuery),
    responses((status = 200, body = RulePage)))]
pub async fn rules(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
    Query(query): Query<RuleQuery>,
) -> ApiResult<Json<RulePage>> {
    tenant_scope(&state, &authed, tenant).await?;
    let (_, routing) = services(&state)?;
    let domain_id = match &query.domain {
        Some(name) => match routing
            .store
            .routing_domain(tenant, &domain_name(name)?)
            .await?
        {
            Some(d) => Some(d.domain_id),
            None => {
                return Ok(Json(RulePage {
                    rules: Vec::new(),
                    total: 0,
                }));
            }
        },
        None => None,
    };
    let (offset, limit) = (query.offset.max(0), query.limit.unwrap_or(50).clamp(1, 200));
    let (list, total) = routing
        .store
        .routing_rules(tenant, domain_id, offset, limit)
        .await?;
    Ok(Json(RulePage {
        rules: list.into_iter().map(rule_view).collect(),
        total,
    }))
}

/// One rule.
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/email/routing/rules/{id}",
    tag = "email-routing", params(("tenant" = Uuid, Path), ("id" = Uuid, Path)),
    responses((status = 200, body = RuleView)))]
pub async fn rule(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id)): Path<(Uuid, Uuid)>,
) -> ApiResult<Json<RuleView>> {
    tenant_scope(&state, &authed, tenant).await?;
    let (_, routing) = services(&state)?;
    let found = routing
        .store
        .routing_rule(tenant, id)
        .await?
        .ok_or_else(ApiError::not_found)?;
    Ok(Json(rule_view(found)))
}

/// Creates a rule: an address or the catch-all of a routing domain, and what happens to its
/// mail. Forward rules name destination addresses of the tenant (mail goes only to confirmed
/// ones); worker rules name a component with `triggers.email: true`.
#[utoipa::path(post, path = "/api/v1/tenants/{tenant}/email/routing/rules",
    tag = "email-routing", request_body = RuleInput, params(("tenant" = Uuid, Path)),
    responses((status = 201, body = RuleView),
        (status = 409, description = "the domain has a rule for the address or a catch-all"),
        (status = 422, description = "routing not enabled, unknown destination or application, no email handler")))]
pub async fn create_rule(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
    Json(input): Json<RuleInput>,
) -> ApiResult<(StatusCode, Json<RuleView>)> {
    let (org, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigWrite, scope)?;
    let (_, routing) = services(&state)?;
    let (routed, matcher, name, enabled, action) =
        rule_from_input(&state, routing, tenant, input).await?;
    if matches!(matcher, RuleMatch::Address(_)) {
        let (_, count) = routing
            .store
            .routing_rules(tenant, Some(routed.domain_id), 0, 1)
            .await?;
        if count > MAX_RULES {
            return Err(unprocessable(
                "rejected",
                format!("a domain has at most {MAX_RULES} address rules"),
            ));
        }
    }
    let now = clock::now();
    let rule = RoutingRule {
        id: Uuid::now_v7(),
        tenant_id: tenant,
        domain_id: routed.domain_id,
        domain: routed.domain.clone(),
        matcher,
        name,
        enabled,
        action,
        created_at: now,
        updated_at: now,
    };
    let entry = audit(
        &authed,
        org,
        tenant,
        "email.routing.rule.create",
        format!("email-routing-rule:{}", rule.id),
    )
    .after(rule_audit(&rule));
    routing
        .store
        .create_routing_rule(&rule, entry)
        .await
        .map_err(rule_conflict)?;
    Ok((StatusCode::CREATED, Json(rule_view(rule))))
}

/// Replaces a rule (its domain stays).
#[utoipa::path(put, path = "/api/v1/tenants/{tenant}/email/routing/rules/{id}",
    tag = "email-routing", request_body = RuleInput,
    params(("tenant" = Uuid, Path), ("id" = Uuid, Path)),
    responses((status = 200, body = RuleView)))]
pub async fn update_rule(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id)): Path<(Uuid, Uuid)>,
    Json(input): Json<RuleInput>,
) -> ApiResult<Json<RuleView>> {
    let (org, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigWrite, scope)?;
    let (_, routing) = services(&state)?;
    let existing = routing
        .store
        .routing_rule(tenant, id)
        .await?
        .ok_or_else(ApiError::not_found)?;
    let (routed, matcher, name, enabled, action) =
        rule_from_input(&state, routing, tenant, input).await?;
    if routed.domain_id != existing.domain_id {
        return Err(ApiError::bad_request("a rule keeps its domain"));
    }
    let rule = RoutingRule {
        matcher,
        name,
        enabled,
        action,
        updated_at: clock::now(),
        ..existing.clone()
    };
    let entry = audit(
        &authed,
        org,
        tenant,
        "email.routing.rule.update",
        format!("email-routing-rule:{id}"),
    )
    .before(rule_audit(&existing))
    .after(rule_audit(&rule));
    routing
        .store
        .update_routing_rule(&rule, entry)
        .await
        .map_err(rule_conflict)?;
    Ok(Json(rule_view(rule)))
}

/// Removes a rule.
#[utoipa::path(delete, path = "/api/v1/tenants/{tenant}/email/routing/rules/{id}",
    tag = "email-routing", params(("tenant" = Uuid, Path), ("id" = Uuid, Path)),
    responses((status = 204)))]
pub async fn delete_rule(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id)): Path<(Uuid, Uuid)>,
) -> ApiResult<StatusCode> {
    let (org, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigWrite, scope)?;
    let (_, routing) = services(&state)?;
    let entry = audit(
        &authed,
        org,
        tenant,
        "email.routing.rule.delete",
        format!("email-routing-rule:{id}"),
    );
    routing.store.delete_routing_rule(tenant, id, entry).await?;
    Ok(StatusCode::NO_CONTENT)
}

// ------------------------------------------------------------------------------ destinations

/// A destination address.
#[derive(Debug, Serialize, ToSchema)]
pub struct DestinationView {
    pub id: Uuid,
    pub address: String,
    /// `pending` (the verification mail is out), `verified` or `expired` (resend it).
    #[schema(value_type = String)]
    pub status: DestinationState,
    pub sent_at: Option<String>,
    pub verified_at: Option<String>,
    pub created_at: String,
}

/// A page of destinations by address.
#[derive(Debug, Serialize, ToSchema)]
pub struct DestinationPage {
    pub destinations: Vec<DestinationView>,
    pub total: i64,
}

/// A destination address to add.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct DestinationInput {
    /// The inbox mail is forwarded to.
    pub address: String,
}

fn destination_view(d: Destination) -> DestinationView {
    DestinationView {
        id: d.id,
        status: routing::destination_state(&d),
        address: d.address,
        sent_at: d.sent_at.map(clock::format),
        verified_at: d.verified_at.map(clock::format),
        created_at: clock::format(d.created_at),
    }
}

/// The tenant's destination addresses.
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/email/routing/destinations",
    tag = "email-routing", params(("tenant" = Uuid, Path), PageQuery),
    responses((status = 200, body = DestinationPage)))]
pub async fn destinations(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
    Query(query): Query<PageQuery>,
) -> ApiResult<Json<DestinationPage>> {
    tenant_scope(&state, &authed, tenant).await?;
    let (_, routing) = services(&state)?;
    let (offset, limit) = query.range();
    let (list, total) = routing.store.destinations(tenant, offset, limit).await?;
    Ok(Json(DestinationPage {
        destinations: list.into_iter().map(destination_view).collect(),
        total,
    }))
}

fn no_routing_domain() -> ApiError {
    ApiError::new(
        StatusCode::CONFLICT,
        "no_routing_domain",
        "enable routing for a verified sending domain first: the verification mail is sent from it",
    )
}

/// Adds a destination address and sends it a verification mail (through the send queue, from
/// `opngw-verify@` the tenant's first verified routing domain). Mail is forwarded to it only
/// after someone confirmed the link in that mail.
#[utoipa::path(post, path = "/api/v1/tenants/{tenant}/email/routing/destinations",
    tag = "email-routing", request_body = DestinationInput, params(("tenant" = Uuid, Path)),
    responses((status = 201, body = DestinationView),
        (status = 409, description = "the address exists, or the tenant has no verified routing domain")))]
pub async fn create_destination(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
    Json(input): Json<DestinationInput>,
) -> ApiResult<(StatusCode, Json<DestinationView>)> {
    let (org, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigWrite, scope)?;
    let (email, routing) = services(&state)?;
    let address = input.address.trim().to_ascii_lowercase();
    let valid = address
        .parse::<lettre::Address>()
        .is_ok_and(|a| crate::domains::normalize(a.domain()).is_some())
        && address.len() <= 254;
    if !valid {
        return Err(ApiError::bad_request(format!(
            "{address:?} is not an address"
        )));
    }
    let (_, count) = routing.store.destinations(tenant, 0, 1).await?;
    if count >= MAX_DESTINATIONS {
        return Err(unprocessable(
            "rejected",
            format!("a tenant has at most {MAX_DESTINATIONS} destination addresses"),
        ));
    }
    if routing
        .store
        .destination_by_address(tenant, &address)
        .await?
        .is_some()
    {
        return Err(StoreError::Conflict.into());
    }
    let now = clock::now();
    let (token, hash) = routing::new_token();
    let destination = Destination {
        id: Uuid::now_v7(),
        tenant_id: tenant,
        address: address.clone(),
        token_until: Some(now + time::Duration::hours(routing::CONFIRM_HOURS)),
        sent_at: Some(now),
        verified_at: None,
        created_at: now,
    };
    // The sender must exist before the destination is stored.
    let (domains, _) = routing.store.routing_domains(tenant, 0, 100).await?;
    let mut has_sender = false;
    for d in &domains {
        if email
            .store
            .email_domain(tenant, d.sending_domain())
            .await?
            .is_some_and(|found| found.verified)
        {
            has_sender = true;
            break;
        }
    }
    if !has_sender {
        return Err(no_routing_domain());
    }
    let entry = audit(
        &authed,
        org,
        tenant,
        "email.routing.destination.create",
        format!("email-destination:{}", destination.id),
    )
    .after(serde_json::json!({ "address": address }));
    routing
        .store
        .create_destination(&destination, &hash, entry)
        .await?;
    match routing::send_verification(&state, email, &destination, &token).await {
        Ok(Some(_)) => {}
        Ok(None) => return Err(no_routing_domain()),
        Err(error) => {
            tracing::warn!(%error, "verification mail not queued");
            return Err(ApiError::new(
                StatusCode::TOO_MANY_REQUESTS,
                "not_sent",
                format!("the verification mail was not queued ({error}); resend it later"),
            ));
        }
    }
    Ok((StatusCode::CREATED, Json(destination_view(destination))))
}

/// Sends a pending destination a new verification mail (at most once a minute); the old link
/// stops working.
#[utoipa::path(post, path = "/api/v1/tenants/{tenant}/email/routing/destinations/{id}/resend",
    tag = "email-routing", params(("tenant" = Uuid, Path), ("id" = Uuid, Path)),
    responses((status = 200, body = DestinationView),
        (status = 409, description = "already verified"),
        (status = 429, description = "sent less than a minute ago")))]
pub async fn resend_destination(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id)): Path<(Uuid, Uuid)>,
) -> ApiResult<Json<DestinationView>> {
    let (_, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigWrite, scope)?;
    let (email, routing) = services(&state)?;
    let mut found = routing
        .store
        .destination(tenant, id)
        .await?
        .ok_or_else(ApiError::not_found)?;
    if found.verified_at.is_some() {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "verified",
            "the address is verified already",
        ));
    }
    let now = clock::now();
    if found
        .sent_at
        .is_some_and(|at| now - at < time::Duration::minutes(1))
    {
        return Err(ApiError::new(
            StatusCode::TOO_MANY_REQUESTS,
            "too_soon",
            "a verification mail was sent less than a minute ago",
        ));
    }
    let (token, hash) = routing::new_token();
    let until = now + time::Duration::hours(routing::CONFIRM_HOURS);
    routing
        .store
        .reissue_destination(id, &hash, until, now)
        .await?;
    found.token_until = Some(until);
    found.sent_at = Some(now);
    match routing::send_verification(&state, email, &found, &token).await {
        Ok(Some(_)) => Ok(Json(destination_view(found))),
        Ok(None) => Err(no_routing_domain()),
        Err(error) => Err(ApiError::new(
            StatusCode::TOO_MANY_REQUESTS,
            "not_sent",
            format!("the verification mail was not queued ({error}); resend it later"),
        )),
    }
}

/// Removes a destination address; rules that name it forward to it no longer.
#[utoipa::path(delete, path = "/api/v1/tenants/{tenant}/email/routing/destinations/{id}",
    tag = "email-routing", params(("tenant" = Uuid, Path), ("id" = Uuid, Path)),
    responses((status = 204)))]
pub async fn delete_destination(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id)): Path<(Uuid, Uuid)>,
) -> ApiResult<StatusCode> {
    let (org, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigWrite, scope)?;
    let (_, routing) = services(&state)?;
    let entry = audit(
        &authed,
        org,
        tenant,
        "email.routing.destination.delete",
        format!("email-destination:{id}"),
    );
    routing.store.delete_destination(tenant, id, entry).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// The token of a verification link.
#[derive(Debug, Deserialize, ToSchema, utoipa::IntoParams)]
#[serde(deny_unknown_fields)]
pub struct ConfirmInput {
    pub token: String,
}

/// What a verification link is for.
#[derive(Debug, Serialize, ToSchema)]
pub struct ConfirmationView {
    pub address: String,
    /// `pending`, `verified` or `expired`.
    #[schema(value_type = String)]
    pub status: DestinationState,
}

async fn by_token(routing: &Routing, token: &str) -> ApiResult<Destination> {
    if token.is_empty() || token.len() > 100 {
        return Err(ApiError::not_found());
    }
    routing
        .store
        .destination_by_token(&routing::token_hash(token))
        .await?
        .ok_or_else(ApiError::not_found)
}

/// The address a verification link confirms (nothing changes; link scanners may open it).
#[utoipa::path(get, path = "/api/v1/email/destinations/confirm", tag = "email-routing",
    params(ConfirmInput),
    responses((status = 200, body = ConfirmationView),
        (status = 404, description = "unknown or used link")))]
pub async fn confirmation(
    State(state): State<AppStateRef>,
    Query(input): Query<ConfirmInput>,
) -> ApiResult<Json<ConfirmationView>> {
    let (_, routing) = services(&state)?;
    let found = by_token(routing, &input.token).await?;
    Ok(Json(ConfirmationView {
        status: routing::destination_state(&found),
        address: found.address,
    }))
}

/// Confirms a destination address with the token of its verification link (public).
#[utoipa::path(post, path = "/api/v1/email/destinations/confirm", tag = "email-routing",
    request_body = ConfirmInput,
    responses((status = 200, body = ConfirmationView),
        (status = 404, description = "unknown or used link"),
        (status = 410, description = "the link expired; resend it from the console")))]
pub async fn confirm(
    State(state): State<AppStateRef>,
    Json(input): Json<ConfirmInput>,
) -> ApiResult<Json<ConfirmationView>> {
    let (_, routing) = services(&state)?;
    let found = by_token(routing, &input.token).await?;
    if routing::destination_state(&found) == DestinationState::Expired {
        return Err(ApiError::new(
            StatusCode::GONE,
            "expired",
            "the link expired; send a new one from the console",
        ));
    }
    let tenant = state
        .store
        .tenant(found.tenant_id)
        .await?
        .ok_or_else(ApiError::not_found)?;
    let entry = AuditEntry::new(
        None,
        "email.routing.destination.confirm",
        format!("email-destination:{}", found.id),
    )
    .org(tenant.organization_id)
    .tenant(found.tenant_id)
    .after(serde_json::json!({ "address": found.address }));
    routing
        .store
        .confirm_destination(found.id, clock::now(), entry)
        .await?;
    Ok(Json(ConfirmationView {
        address: found.address,
        status: DestinationState::Verified,
    }))
}

// ------------------------------------------------------------------------- activity and metrics

/// One recipient of a routed message (never its subject or contents).
#[derive(Debug, Serialize, ToSchema)]
pub struct RoutingEventView {
    pub id: Uuid,
    pub domain: String,
    /// The edge's queue id (in the message's `Received` header).
    pub message_id: String,
    /// Envelope sender; empty for bounces.
    pub mail_from: String,
    pub recipient: String,
    pub rule_id: Option<Uuid>,
    pub action: Option<String>,
    /// `forwarded`, `dropped`, `rejected`, `handled`, `failed` (temporary; the sender retries)
    /// or `bounced`.
    pub outcome: String,
    pub detail: Option<String>,
    pub spf: Option<String>,
    pub dkim: Option<String>,
    pub dmarc: Option<String>,
    pub size: i64,
    pub tls: bool,
    pub created_at: String,
}

/// A page of the activity log, newest first.
#[derive(Debug, Serialize, ToSchema)]
pub struct RoutingEventPage {
    pub events: Vec<RoutingEventView>,
    pub total: i64,
}

/// Filter of the activity log.
#[derive(Debug, Default, Deserialize, utoipa::IntoParams)]
#[serde(default)]
pub struct ActivityQuery {
    pub domain: Option<String>,
    /// One of the outcomes.
    pub outcome: Option<String>,
    pub offset: i64,
    /// At most this many (default 50, at most 200).
    pub limit: Option<i64>,
}

fn event_view(e: RoutingEvent) -> RoutingEventView {
    RoutingEventView {
        id: e.id,
        domain: e.domain,
        message_id: e.message_id,
        mail_from: e.mail_from,
        recipient: e.recipient,
        rule_id: e.rule_id,
        action: e.action,
        outcome: e.outcome,
        detail: e.detail,
        spf: e.spf,
        dkim: e.dkim,
        dmarc: e.dmarc,
        size: e.size,
        tls: e.tls,
        created_at: clock::format(e.created_at),
    }
}

/// The activity log of routed mail (kept 30 days).
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/email/routing/activity",
    tag = "email-routing", params(("tenant" = Uuid, Path), ActivityQuery),
    responses((status = 200, body = RoutingEventPage)))]
pub async fn activity(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
    Query(query): Query<ActivityQuery>,
) -> ApiResult<Json<RoutingEventPage>> {
    tenant_scope(&state, &authed, tenant).await?;
    let (_, routing) = services(&state)?;
    if let Some(outcome) = &query.outcome
        && !OUTCOMES.contains(&outcome.as_str())
    {
        return Err(ApiError::bad_request(format!(
            "outcome is one of {}",
            OUTCOMES.join(", ")
        )));
    }
    let filter = EventFilter {
        domain: query.domain.as_deref().map(domain_name).transpose()?,
        outcome: query.outcome.clone(),
    };
    let (offset, limit) = (query.offset.max(0), query.limit.unwrap_or(50).clamp(1, 200));
    let (list, total) = routing
        .store
        .routing_events(tenant, &filter, offset, limit)
        .await?;
    Ok(Json(RoutingEventPage {
        events: list.into_iter().map(event_view).collect(),
        total,
    }))
}

/// Filter of the metrics.
#[derive(Debug, Default, Deserialize, utoipa::IntoParams)]
#[serde(default)]
pub struct MetricsQuery {
    /// Days back, today included (1–30, default 7).
    pub days: Option<i64>,
    pub domain: Option<String>,
}

/// Messages per outcome (`received` is all of them).
#[derive(Debug, Default, Clone, Serialize, ToSchema)]
pub struct OutcomeTotals {
    pub received: i64,
    pub forwarded: i64,
    pub dropped: i64,
    pub rejected: i64,
    pub handled: i64,
    pub failed: i64,
    pub bounced: i64,
}

impl OutcomeTotals {
    fn add(&mut self, outcome: &str, count: i64) {
        self.received += count;
        match outcome {
            "forwarded" => self.forwarded += count,
            "dropped" => self.dropped += count,
            "rejected" => self.rejected += count,
            "handled" => self.handled += count,
            "failed" => self.failed += count,
            "bounced" => self.bounced += count,
            _ => {}
        }
    }
}

/// One day of the metrics.
#[derive(Debug, Serialize, ToSchema)]
pub struct DayTotals {
    /// `YYYY-MM-DD` (UTC).
    pub day: String,
    #[serde(flatten)]
    pub totals: OutcomeTotals,
}

/// Routed mail per outcome, in all and per day.
#[derive(Debug, Serialize, ToSchema)]
pub struct RoutingMetrics {
    pub days: i64,
    pub totals: OutcomeTotals,
    /// Every day of the range, oldest first (days without mail are zero).
    pub series: Vec<DayTotals>,
}

/// Metrics of routed mail: received, forwarded, dropped, rejected, handled by an application,
/// failed and bounced, per day.
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/email/routing/metrics",
    tag = "email-routing", params(("tenant" = Uuid, Path), MetricsQuery),
    responses((status = 200, body = RoutingMetrics)))]
pub async fn metrics(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
    Query(query): Query<MetricsQuery>,
) -> ApiResult<Json<RoutingMetrics>> {
    tenant_scope(&state, &authed, tenant).await?;
    let (_, routing) = services(&state)?;
    let days = query.days.unwrap_or(7).clamp(1, routing::ACTIVITY_DAYS);
    let domain = query.domain.as_deref().map(domain_name).transpose()?;
    let today = clock::now().date();
    let first = today - time::Duration::days(days - 1);
    let since = first.midnight().assume_utc();
    let counts = routing
        .store
        .routing_counts(tenant, domain.as_deref(), since)
        .await?;
    let mut per_day: BTreeMap<String, OutcomeTotals> = BTreeMap::new();
    for offset in 0..days {
        per_day.insert(
            (first + time::Duration::days(offset)).to_string(),
            OutcomeTotals::default(),
        );
    }
    let mut totals = OutcomeTotals::default();
    for c in counts {
        totals.add(&c.outcome, c.count);
        per_day.entry(c.day).or_default().add(&c.outcome, c.count);
    }
    Ok(Json(RoutingMetrics {
        days,
        totals,
        series: per_day
            .into_iter()
            .map(|(day, totals)| DayTotals { day, totals })
            .collect(),
    }))
}
