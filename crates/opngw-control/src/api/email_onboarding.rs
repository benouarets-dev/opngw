//! Domain onboarding as one flow (M22, ADR-0133), like Cloudflare's Email Service: add a domain
//! for sending, routing or both; its DNS plan (DKIM, the return path's SPF, DMARC where none
//! applies, routing MX) is applied through a configured DNS provider or shown for manual entry;
//! one verification then covers sending and routing.
//!
//! The flow composes the existing parts and adds no second state: the sending domain (ADR-0108)
//! with its DKIM key and check, automatic DNS (ADR-0108 §13, only new names, only tracked ids
//! change), the routing of the domain (ADR-0111, never another provider's MX without
//! `takeover_apex`). What the tenant asked for (purpose, routing subdomain, takeover) is stored
//! with the domain so that a re-run, `GET` and `verify` know it.

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use super::config::{audit, tenant_scope};
use super::email::{
    EmailDomainInput, EmailDomainView, create_domain, domain_and_zone, domain_name, domain_view,
    find_domain, service, survey_of, with_routing,
};
use super::email_dns::{DnsError, apply_plan, errors, records};
use super::email_routing::{
    RoutingDomainInput, RoutingDomainView, check_routing, put_routing, routing_subdomain,
};
use super::{ApiError, ApiResult, AppStateRef, Authed};
use crate::domain::Permission;
use crate::email::Email;
use crate::email::autodns::{self, Change, ChangeAction};
use crate::email::plan::{PlannedRecord, Purpose as RecordPurpose, RecordStatus};
use crate::email::routing;
use crate::store::EmailDomain;

pub(super) fn routes() -> Router<AppStateRef> {
    Router::new()
        .route("/tenants/{tenant}/email/onboarding", post(onboard))
        .route(
            "/tenants/{tenant}/email/onboarding/{domain}",
            get(onboarding),
        )
        .route(
            "/tenants/{tenant}/email/onboarding/{domain}/verify",
            post(verify),
        )
}

/// What a domain is onboarded for.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum OnboardingPurpose {
    /// Sending only (ADR-0108).
    #[default]
    Sending,
    /// Receiving only (email routing, ADR-0111); sending from the domain stays off.
    Routing,
    /// Sending and routing with one verification.
    Both,
}

impl OnboardingPurpose {
    const fn sending(self) -> bool {
        matches!(self, Self::Sending | Self::Both)
    }

    const fn routing(self) -> bool {
        matches!(self, Self::Routing | Self::Both)
    }
}

/// How the DNS plan gets into DNS.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum DnsChoice {
    /// Through a DNS provider of the tenant (Cloudflare, Technitium or Hetzner): only new names,
    /// never a record opngw did not create.
    Auto,
    /// The records are shown to be copied into the domain's DNS.
    Manual,
}

/// A domain to onboard, or an onboarding to run again. A missing field keeps what the domain
/// has (or the default for a new one), so the same request can be repeated safely.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct EmailOnboardingInput {
    /// The domain: a zone (`example.com`) or a subdomain of one (`mail.example.com`).
    pub name: String,
    /// The DNS zone when `name` is a subdomain (`example.com` for `mail.example.com`); default
    /// the name itself. The zone's existing mail records are surveyed and kept.
    #[serde(default)]
    pub zone: Option<String>,
    /// `sending` (default), `routing` or `both`.
    #[serde(default)]
    pub purpose: Option<OnboardingPurpose>,
    /// `auto` or `manual`; default `auto` when a provider is given or the domain uses one
    /// already, else `manual`.
    #[serde(default)]
    pub dns: Option<DnsChoice>,
    /// The DNS provider of `auto` (`/tenants/{tenant}/dns-providers`); default the one the
    /// domain uses, else the tenant's only provider that manages records.
    #[serde(default)]
    pub provider_id: Option<Uuid>,
    /// Receive at `<routing_subdomain>.<name>` (e.g. `in`) instead of the domain itself: the way
    /// to receive next to Microsoft 365/Exchange or another provider at the apex.
    #[serde(default)]
    pub routing_subdomain: Option<String>,
    /// Receive at a name whose MX records point at another provider. opngw still never changes
    /// those records; they have to be replaced by hand.
    #[serde(default)]
    pub takeover_apex: Option<bool>,
    /// Verify right away (default `false`: records take a while to propagate).
    #[serde(default)]
    pub verify: bool,
}

/// What the tenant asked for, stored with the domain.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
struct Intent {
    purpose: OnboardingPurpose,
    #[serde(default)]
    routing_subdomain: String,
    #[serde(default)]
    takeover_apex: bool,
}

/// One step of the flow.
#[derive(Debug, Serialize, ToSchema)]
pub struct OnboardingStep {
    /// `domain`, `dns`, `verification`, `sending` or `routing`, in this order.
    pub id: &'static str,
    /// `done`, `pending` (waits for DNS or an earlier step), `action_required` (the tenant has
    /// to decide or change something), `failed` or `skipped` (not part of the purpose).
    pub status: &'static str,
    /// Machine-readable reason of a step that is not done, e.g. `dns_records_missing`,
    /// `dns_conflict`, `dns_provider_error`, `records_not_found`, `foreign_mx`, `mx_not_found`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code: Option<&'static str>,
    /// What happened or what to do, for people.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// A DNS provider the tenant can choose for `auto`.
#[derive(Debug, Serialize, ToSchema)]
pub struct DnsProviderOption {
    pub id: Uuid,
    pub name: String,
    /// `cloudflare` or `technitium`.
    pub kind: String,
}

/// The DNS part of an onboarding.
#[derive(Debug, Serialize, ToSchema)]
pub struct OnboardingDns {
    /// `manual` or `automatic`.
    pub mode: String,
    /// The provider of `automatic`.
    pub provider_id: Option<Uuid>,
    /// The tenant's providers that can manage records, for a choice.
    pub providers: Vec<DnsProviderOption>,
    /// What automatic DNS did in this call, record by record; empty otherwise.
    pub changes: Vec<Change>,
    /// Records automatic DNS could not create in this call, and why.
    pub errors: Vec<DnsError>,
}

/// A domain's onboarding: its steps, its whole DNS plan and the sending and routing views.
#[derive(Debug, Serialize, ToSchema)]
pub struct EmailOnboarding {
    pub domain: String,
    pub zone: String,
    pub purpose: OnboardingPurpose,
    /// `active` (every step of the purpose done), `pending` (waits for DNS or verification) or
    /// `action_required` (a step needs the tenant).
    pub status: &'static str,
    pub steps: Vec<OnboardingStep>,
    /// What to do next, for people; `null` once active.
    pub next: Option<String>,
    /// Every record the purpose needs, with the last check and the provider id of records
    /// automatic DNS created: the list to copy for manual DNS. Records of other providers are
    /// never in it (see `sending.existing`).
    pub records: Vec<PlannedRecord>,
    pub dns: OnboardingDns,
    /// Where routed mail arrives: the domain or `<routing_subdomain>.<domain>`.
    pub routing_subdomain: String,
    pub takeover_apex: bool,
    /// The sending domain (ADR-0108): verification, existing records, DMARC, settings.
    pub sending: EmailDomainView,
    /// The routing (ADR-0111); `null` when the installation has no email routing.
    pub routing: Option<RoutingDomainView>,
}

/// The outcome of the parts of this call that are not stored (automatic DNS, turning routing
/// on), for the steps.
#[derive(Default)]
struct Outcome {
    changes: Vec<Change>,
    errors: Vec<(String, String)>,
    routing: Option<(&'static str, String)>,
}

fn unprocessable(code: &'static str, message: impl Into<String>) -> ApiError {
    ApiError::new(StatusCode::UNPROCESSABLE_ENTITY, code, message)
}

/// The stored intent, or for a domain added without the flow what it does today.
async fn intent_of(email: &Email, d: &EmailDomain) -> ApiResult<Intent> {
    if let Some(intent) = d
        .onboarding
        .clone()
        .and_then(|v| serde_json::from_value::<Intent>(v).ok())
    {
        return Ok(intent);
    }
    let routed = match &email.routing {
        Some(routing) => routing.store.routing_domain_of(d.id).await?,
        None => None,
    };
    Ok(match routed {
        Some(r) => Intent {
            purpose: if d.enabled {
                OnboardingPurpose::Both
            } else {
                OnboardingPurpose::Routing
            },
            routing_subdomain: r.subdomain,
            takeover_apex: r.takeover_apex,
        },
        None => Intent::default(),
    })
}

/// The domain and zone of the input.
fn name_and_zone(email: &Email, input: &EmailOnboardingInput) -> ApiResult<(String, String)> {
    let name = domain_name(&input.name)?;
    let Some(zone) = &input.zone else {
        return domain_and_zone(
            email,
            &EmailDomainInput {
                zone: None,
                subdomain: None,
                domain: Some(name),
            },
        );
    };
    let zone = domain_name(zone)?;
    if name == zone {
        return Ok((name, zone));
    }
    let Some(subdomain) = name.strip_suffix(&format!(".{zone}")) else {
        return Err(ApiError::bad_request(format!(
            "{name} is not in the zone {zone}"
        )));
    };
    domain_and_zone(
        email,
        &EmailDomainInput {
            zone: Some(zone.clone()),
            subdomain: Some(subdomain.to_owned()),
            domain: None,
        },
    )
}

/// Where routed mail arrives.
fn address(d: &EmailDomain, intent: &Intent) -> String {
    if intent.routing_subdomain.is_empty() {
        d.domain.clone()
    } else {
        format!("{}.{}", intent.routing_subdomain, d.domain)
    }
}

/// Routing at the domain itself while another provider receives its mail, without the opt-in:
/// opngw proposes no MX records there.
fn blocked_by_foreign_mx(d: &EmailDomain, intent: &Intent) -> Option<String> {
    if !intent.routing_subdomain.is_empty() || intent.takeover_apex {
        return None;
    }
    let survey = survey_of(d).unwrap_or_default();
    if survey.foreign_mx.is_empty() {
        return None;
    }
    let hint = survey.suggested_subdomain.as_ref().map_or_else(
        || "choose a routing_subdomain without MX records".to_owned(),
        |s| {
            format!(
                "receive at a subdomain such as {s}.{} (routing_subdomain)",
                d.domain
            )
        },
    );
    Some(format!(
        "{} receives mail through {} today, which stays as it is; {hint}, or set takeover_apex \
         and replace those MX records yourself",
        d.domain,
        survey.foreign_mx.join(", ")
    ))
}

/// Every record the purpose needs: the sending plan with the routing records it has, plus the
/// MX records of routing that is not on yet.
async fn full_plan(
    email: &Email,
    d: &EmailDomain,
    intent: &Intent,
) -> ApiResult<(EmailDomainView, Vec<PlannedRecord>)> {
    let view = with_routing(email, d, domain_view(email, d.clone())).await?;
    let mut records = view.records.clone();
    if intent.purpose.routing()
        && let Some(routing) = &email.routing
    {
        let on = routing
            .store
            .routing_domain_of(d.id)
            .await?
            .is_some_and(|r| r.enabled);
        if !on && blocked_by_foreign_mx(d, intent).is_none() {
            for record in routing::plan(&routing.config, email, &address(d, intent), &d.domain) {
                if !records.iter().any(|r| {
                    r.purpose == record.purpose && r.name == record.name && r.value == record.value
                }) {
                    records.push(record);
                }
            }
        }
    }
    autodns::mark_managed(&mut records, &autodns::tracked(d.dns_records.as_ref()));
    Ok((view, records))
}

/// The tenant's DNS providers that manage records.
async fn providers(state: &AppStateRef, tenant: Uuid) -> ApiResult<Vec<DnsProviderOption>> {
    Ok(state
        .acme
        .dns_providers(tenant)
        .await?
        .into_iter()
        .filter(|p| crate::dns::manages_records(&p.kind))
        .map(|p| DnsProviderOption {
            id: p.id,
            name: p.name,
            kind: p.kind,
        })
        .collect())
}

fn step(
    id: &'static str,
    status: &'static str,
    code: Option<&'static str>,
    detail: Option<String>,
) -> OnboardingStep {
    OnboardingStep {
        id,
        status,
        code,
        detail,
    }
}

/// Whether a record has to be in DNS for the purpose.
fn needed(record: &PlannedRecord, intent: &Intent) -> bool {
    record.required || (intent.purpose.routing() && record.purpose == RecordPurpose::RoutingMx)
}

fn names(records: &[&PlannedRecord]) -> String {
    records
        .iter()
        .map(|r| format!("{} {}", r.kind, r.name))
        .collect::<Vec<_>>()
        .join(", ")
}

fn dns_step(
    d: &EmailDomain,
    intent: &Intent,
    records: &[PlannedRecord],
    outcome: &Outcome,
) -> OnboardingStep {
    let open: Vec<&PlannedRecord> = records
        .iter()
        .filter(|r| needed(r, intent) && r.status != RecordStatus::Ok && r.managed_id.is_none())
        .collect();
    if d.dns_mode != "automatic" {
        return if open.is_empty() {
            step("dns", "done", None, None)
        } else {
            step(
                "dns",
                "action_required",
                Some("dns_records_missing"),
                Some(format!(
                    "create the records in `records` at the domain's DNS provider ({}), then \
                     verify",
                    names(&open)
                )),
            )
        };
    }
    if !outcome.errors.is_empty() {
        let text: Vec<String> = outcome
            .errors
            .iter()
            .map(|(name, error)| format!("{name}: {error}"))
            .collect();
        return step(
            "dns",
            "failed",
            Some("dns_provider_error"),
            Some(format!(
                "the DNS provider did not take every record ({}); run the onboarding again",
                text.join("; ")
            )),
        );
    }
    let conflicts: Vec<&Change> = outcome
        .changes
        .iter()
        .filter(|c| c.action == ChangeAction::Conflict)
        .filter(|c| {
            c.required || (intent.purpose.routing() && c.purpose == RecordPurpose::RoutingMx)
        })
        .collect();
    if !conflicts.is_empty() {
        return step(
            "dns",
            "action_required",
            Some("dns_conflict"),
            Some(format!(
                "other records are at {}; opngw does not change them: decide by hand, then run \
                 the onboarding again",
                conflicts
                    .iter()
                    .map(|c| c.name.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            )),
        );
    }
    let exists = |r: &&PlannedRecord| {
        outcome
            .changes
            .iter()
            .any(|c| c.action == ChangeAction::Exists && c.name == r.name && c.value == r.value)
    };
    let open: Vec<&PlannedRecord> = open.into_iter().filter(|r| !exists(r)).collect();
    if open.is_empty() {
        step("dns", "done", None, None)
    } else {
        step(
            "dns",
            "pending",
            Some("dns_not_applied"),
            Some(format!(
                "not created through the DNS provider yet: {}; run the onboarding again",
                names(&open)
            )),
        )
    }
}

fn verification_step(d: &EmailDomain, records: &[PlannedRecord]) -> OnboardingStep {
    if d.verified {
        return step("verification", "done", None, None);
    }
    if d.checked_at.is_none() {
        return step(
            "verification",
            "pending",
            Some("not_checked"),
            Some("verify once the records are in DNS".to_owned()),
        );
    }
    let open: Vec<&PlannedRecord> = records
        .iter()
        .filter(|r| r.required && r.status != RecordStatus::Ok)
        .collect();
    if open
        .iter()
        .any(|r| matches!(r.status, RecordStatus::Conflict | RecordStatus::Mismatch))
    {
        return step(
            "verification",
            "action_required",
            Some("dns_conflict"),
            Some(format!(
                "other content at {}; see `records` for what was found",
                names(&open)
            )),
        );
    }
    step(
        "verification",
        "pending",
        Some("records_not_found"),
        Some(format!(
            "not found yet: {}; DNS changes can take a while, verify again later",
            names(&open)
        )),
    )
}

fn sending_step(d: &EmailDomain, intent: &Intent) -> OnboardingStep {
    if !intent.purpose.sending() {
        return step("sending", "skipped", None, None);
    }
    match (d.verified, d.enabled) {
        (true, true) => step("sending", "done", None, None),
        (true, false) => step(
            "sending",
            "action_required",
            Some("sending_disabled"),
            Some("sending is turned off for the domain (PATCH …/email/domains/{domain})".into()),
        ),
        _ => step(
            "sending",
            "pending",
            Some("waits_for_verification"),
            Some("sending starts once the domain is verified".to_owned()),
        ),
    }
}

fn routing_step(
    email: &Email,
    d: &EmailDomain,
    intent: &Intent,
    routing: Option<&RoutingDomainView>,
    outcome: &Outcome,
) -> OnboardingStep {
    if !intent.purpose.routing() {
        return step("routing", "skipped", None, None);
    }
    if email.routing.is_none() {
        return step(
            "routing",
            "failed",
            Some("routing_unavailable"),
            Some("email routing is not configured on this installation".to_owned()),
        );
    }
    if let Some(view) = routing.filter(|r| r.enabled) {
        return if view.status == "active" {
            step("routing", "done", None, None)
        } else {
            let open: Vec<&PlannedRecord> = view
                .records
                .iter()
                .filter(|r| r.purpose == RecordPurpose::RoutingMx && r.status != RecordStatus::Ok)
                .collect();
            step(
                "routing",
                "pending",
                Some("mx_not_found"),
                Some(format!(
                    "routing is on; mail arrives once the MX records are found ({}); verify \
                     again later",
                    names(&open)
                )),
            )
        };
    }
    if let Some((code, message)) = &outcome.routing {
        return step(
            "routing",
            "action_required",
            Some(code),
            Some(message.clone()),
        );
    }
    if let Some(message) = blocked_by_foreign_mx(d, intent) {
        return step(
            "routing",
            "action_required",
            Some("foreign_mx"),
            Some(message),
        );
    }
    step(
        "routing",
        "pending",
        Some("waits_for_verification"),
        Some(format!(
            "routing to {} turns on with the verification",
            address(d, intent)
        )),
    )
}

/// The onboarding of `d` as it is, with the outcome of this call.
async fn view(
    state: &AppStateRef,
    email: &Email,
    d: &EmailDomain,
    intent: &Intent,
    outcome: Outcome,
) -> ApiResult<EmailOnboarding> {
    let (sending, records) = full_plan(email, d, intent).await?;
    let routing = match &email.routing {
        Some(routing) => {
            let found = routing.store.routing_domain_of(d.id).await?;
            Some(super::email_routing::domain_view(email, routing, d, found).await?)
        }
        None => None,
    };
    let steps = vec![
        step("domain", "done", None, None),
        dns_step(d, intent, &records, &outcome),
        verification_step(d, &records),
        sending_step(d, intent),
        routing_step(email, d, intent, routing.as_ref(), &outcome),
    ];
    let status = if steps
        .iter()
        .any(|s| matches!(s.status, "action_required" | "failed"))
    {
        "action_required"
    } else if steps.iter().all(|s| matches!(s.status, "done" | "skipped")) {
        "active"
    } else {
        "pending"
    };
    let next = steps
        .iter()
        .find(|s| matches!(s.status, "action_required" | "failed"))
        .or_else(|| steps.iter().find(|s| s.status == "pending"))
        .and_then(|s| s.detail.clone());
    Ok(EmailOnboarding {
        domain: d.domain.clone(),
        zone: d.zone.clone(),
        purpose: intent.purpose,
        status,
        steps,
        next,
        records,
        dns: OnboardingDns {
            mode: d.dns_mode.clone(),
            provider_id: d.dns_provider_id,
            providers: providers(state, d.tenant_id).await?,
            changes: outcome.changes,
            errors: errors(outcome.errors),
        },
        routing_subdomain: intent.routing_subdomain.clone(),
        takeover_apex: intent.takeover_apex,
        sending,
        routing,
    })
}

/// The one verification of sending and routing: checks the sending plan; once the domain is
/// verified and the purpose includes routing, turns routing on (as requested) and checks its MX
/// records. A routing that cannot be turned on (another provider's MX, a name routed elsewhere)
/// is reported in the outcome, not as an error.
async fn verify_all(
    email: &Email,
    authed: &Authed,
    ctx: (Uuid, Uuid),
    d: EmailDomain,
    intent: &Intent,
    outcome: &mut Outcome,
) -> ApiResult<EmailDomain> {
    let d = super::email::check_domain(email, authed, ctx, d).await?;
    let Some(routing) = email.routing.as_ref().filter(|_| intent.purpose.routing()) else {
        return Ok(d);
    };
    if !d.verified || blocked_by_foreign_mx(&d, intent).is_some() {
        return Ok(d);
    }
    let current = routing.store.routing_domain_of(d.id).await?;
    let wanted = address(&d, intent);
    let on = current.as_ref().is_some_and(|r| {
        r.enabled && r.domain == wanted && r.takeover_apex == intent.takeover_apex
    });
    if !on {
        let input = RoutingDomainInput {
            enabled: true,
            subaddressing: None,
            subdomain: Some(intent.routing_subdomain.clone()),
            takeover_apex: Some(intent.takeover_apex),
        };
        if let Err(error) = put_routing(email, routing, authed, ctx, &d, &input).await {
            if matches!(error.code, "foreign_mx" | "domain_routed_elsewhere") {
                outcome.routing = Some((error.code, error.message));
                return Ok(d);
            }
            return Err(error);
        }
    }
    check_routing(email, routing, authed, ctx, &d).await?;
    Ok(d)
}

/// Resolves the DNS choice: the mode and, for `auto`, the provider.
async fn dns_choice(
    state: &AppStateRef,
    tenant: Uuid,
    input: &EmailOnboardingInput,
    existing: Option<&EmailDomain>,
) -> ApiResult<Option<Uuid>> {
    let current = existing
        .filter(|d| d.dns_mode == "automatic")
        .and_then(|d| d.dns_provider_id);
    let choice = input
        .dns
        .unwrap_or(if input.provider_id.is_some() || current.is_some() {
            DnsChoice::Auto
        } else {
            DnsChoice::Manual
        });
    if choice == DnsChoice::Manual {
        if existing.is_some_and(|d| !autodns::tracked(d.dns_records.as_ref()).is_empty()) {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                "dns_records_tracked",
                "automatic DNS created records for this domain; roll them back first \
                 (POST …/email/domains/{domain}/dns/rollback)",
            ));
        }
        return Ok(None);
    }
    if let Some(provider) = input.provider_id.or(current) {
        return Ok(Some(provider));
    }
    let candidates = providers(state, tenant).await?;
    match candidates.as_slice() {
        [only] => Ok(Some(only.id)),
        [] => Err(unprocessable(
            "dns_provider_required",
            "the tenant has no DNS provider that manages records; add one \
             (/tenants/{tenant}/dns-providers) or choose manual DNS",
        )),
        many => Err(unprocessable(
            "dns_provider_required",
            format!(
                "choose a DNS provider (provider_id): {}",
                many.iter()
                    .map(|p| format!("{} ({})", p.name, p.id))
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        )),
    }
}

/// Onboards a domain in one flow: adds it (DKIM key, survey of the zone's mail records, which
/// are kept), applies its DNS plan through the DNS provider (`auto`) or returns it for manual
/// entry, and with `verify` checks it right away. Running it again with the same input is safe:
/// the domain is kept, records opngw created are not created twice, missing ones are retried.
#[utoipa::path(post, path = "/api/v1/tenants/{tenant}/email/onboarding", tag = "email",
    request_body = EmailOnboardingInput, params(("tenant" = Uuid, Path)),
    responses((status = 201, body = EmailOnboarding, description = "the domain was added"),
        (status = 200, body = EmailOnboarding, description = "the domain existed; onboarding ran again"),
        (status = 409, description = "another zone, or tracked records with manual DNS or another provider"),
        (status = 422, description = "no DNS provider to choose"),
        (status = 503, description = "email sending or routing is not configured")))]
pub async fn onboard(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
    Json(input): Json<EmailOnboardingInput>,
) -> ApiResult<(StatusCode, Json<EmailOnboarding>)> {
    let (org, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigWrite, scope)?;
    let email = service(&state)?;
    let ctx = (org, tenant);
    let (name, zone) = name_and_zone(email, &input)?;
    let existing = email.store.email_domain(tenant, &name).await?;
    if let Some(found) = &existing
        && input.zone.is_some()
        && found.zone != zone
    {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "conflict",
            format!("{name} was added in the zone {}", found.zone),
        ));
    }
    let prior = match &existing {
        Some(found) => Some(intent_of(email, found).await?),
        None => None,
    };
    let routing_subdomain = match &input.routing_subdomain {
        Some(sub) => routing_subdomain(email, &name, sub)?,
        None => prior
            .as_ref()
            .map_or_else(String::new, |p| p.routing_subdomain.clone()),
    };
    let intent = Intent {
        purpose: input
            .purpose
            .or(prior.as_ref().map(|p| p.purpose))
            .unwrap_or_default(),
        routing_subdomain,
        takeover_apex: input
            .takeover_apex
            .or(prior.as_ref().map(|p| p.takeover_apex))
            .unwrap_or(false),
    };
    if intent.purpose.routing() && email.routing.is_none() {
        return Err(ApiError::unavailable(
            "email routing is not configured ([email.routing])",
        ));
    }
    let provider = dns_choice(&state, tenant, &input, existing.as_ref()).await?;
    let api = match provider {
        Some(id) => Some(records(&state, email, tenant, id).await?),
        None => None,
    };
    let stored = serde_json::to_value(&intent).map_err(|e| ApiError::internal(&e))?;
    let created = existing.is_none();
    let mut d = match existing {
        Some(found) => found,
        None => {
            create_domain(
                &state,
                email,
                &authed,
                ctx,
                (name, zone),
                intent.purpose.sending(),
                Some(stored.clone()),
            )
            .await?
        }
    };
    if !created {
        d = rerun(email, &authed, ctx, d, prior.as_ref(), &intent, &stored).await?;
    }
    let mut outcome = Outcome::default();
    if let (Some(api), Some(provider)) = (api, provider) {
        let (_, plan) = full_plan(email, &d, &intent).await?;
        match apply_plan(email, api.as_ref(), &authed, ctx, &d, provider, &plan).await {
            Ok((changes, failed)) => {
                outcome.changes = changes;
                outcome.errors = failed;
            }
            // The provider could not be read: the onboarding is kept, the step failed.
            Err(error) if error.status == StatusCode::SERVICE_UNAVAILABLE => {
                outcome.errors = vec![("provider".to_owned(), error.message)];
            }
            Err(error) => return Err(error),
        }
        d = find_domain(email, tenant, &d.domain).await?;
    }
    if input.verify {
        d = verify_all(email, &authed, ctx, d, &intent, &mut outcome).await?;
    }
    let status = if created {
        StatusCode::CREATED
    } else {
        StatusCode::OK
    };
    Ok((
        status,
        Json(view(&state, email, &d, &intent, outcome).await?),
    ))
}

/// Runs the onboarding of an existing domain again: stores a changed intent and turns sending
/// on when the purpose includes it. Never turns anything off.
async fn rerun(
    email: &Email,
    authed: &Authed,
    (org, tenant): (Uuid, Uuid),
    d: EmailDomain,
    prior: Option<&Intent>,
    intent: &Intent,
    stored: &serde_json::Value,
) -> ApiResult<EmailDomain> {
    if prior != Some(intent) || d.onboarding.is_none() {
        let entry = audit(
            authed,
            org,
            tenant,
            "email.domain.onboarding",
            format!("email-domain:{}", d.domain),
        )
        .before(d.onboarding.clone())
        .after(stored.clone());
        email
            .store
            .set_email_onboarding(d.id, stored, entry)
            .await?;
    }
    if intent.purpose.sending() && !d.enabled {
        let entry = audit(
            authed,
            org,
            tenant,
            "email.domain.update",
            format!("email-domain:{}", d.domain),
        )
        .after(serde_json::json!({ "enabled": true }));
        email
            .store
            .set_email_domain_settings(d.id, Some(true), None, entry)
            .await?;
    }
    find_domain(email, tenant, &d.domain).await
}

/// The onboarding of a domain: its steps, its DNS plan and what the last check found. Works for
/// every sending domain, also one added without the flow.
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/email/onboarding/{domain}",
    tag = "email", params(("tenant" = Uuid, Path), ("domain" = String, Path)),
    responses((status = 200, body = EmailOnboarding)))]
pub async fn onboarding(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, domain)): Path<(Uuid, String)>,
) -> ApiResult<Json<EmailOnboarding>> {
    tenant_scope(&state, &authed, tenant).await?;
    let email = service(&state)?;
    let d = find_domain(email, tenant, &domain).await?;
    let intent = intent_of(email, &d).await?;
    Ok(Json(
        view(&state, email, &d, &intent, Outcome::default()).await?,
    ))
}

/// One verification for sending and routing: checks the DNS plan; a verified domain sends (when
/// its purpose includes sending) and, when its purpose includes routing, gets routing turned on
/// and its MX records checked. Run it again until the status is `active`.
#[utoipa::path(post, path = "/api/v1/tenants/{tenant}/email/onboarding/{domain}/verify",
    tag = "email", params(("tenant" = Uuid, Path), ("domain" = String, Path)),
    responses((status = 200, body = EmailOnboarding)))]
pub async fn verify(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, domain)): Path<(Uuid, String)>,
) -> ApiResult<Json<EmailOnboarding>> {
    let (org, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigWrite, scope)?;
    let email = service(&state)?;
    let d = find_domain(email, tenant, &domain).await?;
    let intent = intent_of(email, &d).await?;
    let mut outcome = Outcome::default();
    let d = verify_all(email, &authed, (org, tenant), d, &intent, &mut outcome).await?;
    Ok(Json(view(&state, email, &d, &intent, outcome).await?))
}
