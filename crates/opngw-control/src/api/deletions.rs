//! Deleting tenants and organizations from the platform console, now or on a date (ADR-0164
//! addendum 2026-12-07).
//!
//! A platform admin schedules the deletion of one tenant or a whole organization for a date at
//! least an hour ahead, suspended meanwhile by default (no routing, no workloads, no tenant API;
//! the data stays), or deletes it now with a fresh confirmation in the opngw app and the name
//! typed. Owners get an e-mail when it is scheduled and a day before; an admin can cancel until
//! the run starts. On the date the scheduler of one control plane instance claims the row with a
//! lease and runs the ADR-0164 cascade; a run cut short by a crash is claimed again after the
//! lease and continues.

use axum::Json;
use axum::Router;
use axum::extract::{Path, Query, Request, State};
use axum::http::{HeaderMap, Method, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get};
use serde::{Deserialize, Serialize};
use time::{Duration, OffsetDateTime};
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

use super::{ApiError, ApiResult, AppState, AppStateRef, Authed};
use crate::audit::AuditEntry;
use crate::domain::{OrgRole, Permission, Scope, Tenant};
use crate::store::{DeletionSchedule, StoreError};

/// The earliest date a deletion can be scheduled for, from now.
pub const MIN_NOTICE: Duration = Duration::hours(1);
/// When the owners get the reminder before the date.
pub const REMINDER: Duration = Duration::hours(24);
/// How long a claimed run holds its row before another instance may take it over.
pub const LEASE: Duration = Duration::minutes(15);
/// How often the scheduler looks.
const TICK: std::time::Duration = std::time::Duration::from_secs(30);
/// The purpose of the app confirmation of an immediate deletion.
const PURPOSE: &str = "deletion";

/// Routes of the platform surface.
pub(super) fn platform_routes() -> Router<AppStateRef> {
    Router::new()
        .route("/platform/deletions", get(list).post(create))
        .route("/platform/deletions/preview", get(preview))
        .route("/platform/deletions/{id}", delete(cancel))
}

/// Routes of both surfaces: what members see of a deletion.
pub(super) fn routes() -> Router<AppStateRef> {
    Router::new()
        .route("/tenants/{tenant}/deletion", get(tenant_deletion))
        .route(
            "/organizations/{org}/deletion-schedule",
            get(organization_deletion),
        )
}

/// A scheduled or running deletion.
#[derive(Debug, Serialize, ToSchema)]
pub struct DeletionView {
    pub id: Uuid,
    /// `tenant` or `organization`.
    pub kind: String,
    pub organization_id: Uuid,
    pub organization_name: Option<String>,
    pub tenant_id: Option<Uuid>,
    pub tenant_name: Option<String>,
    /// When it runs (RFC 3339).
    pub run_at: String,
    /// Seconds until then (0 when due or running), for the countdown.
    pub seconds_left: i64,
    /// The tenant (or the organization's tenants) is suspended until then.
    pub suspend: bool,
    /// `scheduled` or `running`.
    pub state: String,
    pub created_by: Option<Uuid>,
    pub created_at: String,
}

fn view(s: &DeletionSchedule, org: Option<String>, tenant: Option<String>) -> DeletionView {
    let left = (s.run_at - crate::clock::now()).whole_seconds().max(0);
    DeletionView {
        id: s.id,
        kind: s.kind.clone(),
        organization_id: s.organization_id,
        organization_name: org,
        tenant_id: s.tenant_id,
        tenant_name: tenant,
        run_at: crate::clock::format(s.run_at),
        seconds_left: left,
        suspend: s.suspend,
        state: s.state.clone(),
        created_by: s.created_by,
        created_at: crate::clock::format(s.created_at),
    }
}

async fn named(state: &AppState, s: &DeletionSchedule) -> ApiResult<DeletionView> {
    let org = state.store.organization(s.organization_id).await?;
    let tenant = match s.tenant_id {
        Some(id) => state.store.tenant(id).await?,
        None => None,
    };
    Ok(view(s, org.map(|o| o.name), tenant.map(|t| t.name)))
}

fn platform_admin(authed: &Authed) -> ApiResult<()> {
    authed.require(Permission::PlatformManage, Scope::Platform)
}

/// Scheduled and running deletions, the soonest first.
#[utoipa::path(get, path = "/api/v1/platform/deletions", tag = "platform",
    responses((status = 200, body = [DeletionView])))]
pub(crate) async fn list(
    State(state): State<AppStateRef>,
    authed: Authed,
) -> ApiResult<Json<Vec<DeletionView>>> {
    platform_admin(&authed)?;
    let mut out = Vec::new();
    for s in state.store.deletion_schedules().await? {
        out.push(named(&state, &s).await?);
    }
    Ok(Json(out))
}

/// What a deletion would remove: one tenant or a whole organization.
#[derive(Debug, Deserialize, IntoParams)]
pub struct Target {
    pub tenant_id: Option<Uuid>,
    pub organization_id: Option<Uuid>,
}

/// What deleting a target means, before it is scheduled.
#[derive(Debug, Serialize, ToSchema)]
pub struct DeletionPreview {
    /// `tenant` or `organization`.
    pub kind: String,
    /// The name to type for an immediate deletion: the tenant's name, or the organization's slug.
    pub confirm: String,
    pub organization_id: Uuid,
    pub organization_name: String,
    pub tenant_name: Option<String>,
    /// Tenants that go with it.
    pub tenants: usize,
    /// The tenant is the organization's last one: the organization stays, without tenants.
    pub last_tenant: bool,
    /// What happens to the organization, in words.
    pub organization_after: String,
    /// A deletion that covers it already.
    pub scheduled: Option<DeletionView>,
}

/// The tenant or organization of a request: exactly one of the two.
async fn target(state: &AppState, t: &Target) -> ApiResult<(Uuid, Option<Tenant>)> {
    match (t.tenant_id, t.organization_id) {
        (Some(id), None) => {
            let tenant = state
                .store
                .tenant(id)
                .await?
                .ok_or_else(ApiError::not_found)?;
            Ok((tenant.organization_id, Some(tenant)))
        }
        (None, Some(org)) => {
            state
                .store
                .organization(org)
                .await?
                .ok_or_else(ApiError::not_found)?;
            Ok((org, None))
        }
        _ => Err(ApiError::bad_request(
            "name exactly one of tenant_id and organization_id",
        )),
    }
}

async fn preview_of(state: &AppState, t: &Target) -> ApiResult<DeletionPreview> {
    let (org, tenant) = target(state, t).await?;
    let organization = state
        .store
        .organization(org)
        .await?
        .ok_or_else(ApiError::not_found)?;
    let tenants = state.store.tenants(org).await?;
    let last_tenant = tenant.is_some() && tenants.len() == 1;
    let organization_after = match (&tenant, last_tenant) {
        (None, _) => format!(
            "The organization {} is deleted with its {} tenants, members and tokens.",
            organization.name,
            tenants.len()
        ),
        (Some(_), true) => format!(
            "This is the last tenant of {}: the organization stays, without tenants. Delete the \
             organization instead to remove it as well.",
            organization.name
        ),
        (Some(_), false) => format!(
            "The organization {} stays with its other {} tenants.",
            organization.name,
            tenants.len() - 1
        ),
    };
    let scheduled = match state
        .store
        .deletion_of(org, tenant.as_ref().map(|t| t.id))
        .await?
    {
        Some(s) => Some(named(state, &s).await?),
        None => None,
    };
    Ok(DeletionPreview {
        kind: if tenant.is_some() {
            "tenant"
        } else {
            "organization"
        }
        .to_owned(),
        confirm: tenant
            .as_ref()
            .map_or_else(|| organization.slug.clone(), |t| t.name.clone()),
        organization_id: org,
        organization_name: organization.name,
        tenant_name: tenant.map(|t| t.name),
        tenants: tenants.len(),
        last_tenant,
        organization_after,
        scheduled,
    })
}

/// What deleting a tenant or an organization means, and whether one is scheduled.
#[utoipa::path(get, path = "/api/v1/platform/deletions/preview", tag = "platform",
    params(Target), responses((status = 200, body = DeletionPreview)))]
pub(crate) async fn preview(
    State(state): State<AppStateRef>,
    authed: Authed,
    Query(t): Query<Target>,
) -> ApiResult<Json<DeletionPreview>> {
    platform_admin(&authed)?;
    Ok(Json(preview_of(&state, &t).await?))
}

/// A deletion to schedule, or to run now.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateDeletion {
    pub tenant_id: Option<Uuid>,
    pub organization_id: Option<Uuid>,
    /// When to delete (RFC 3339), at least an hour ahead; leave out with `now`.
    pub at: Option<String>,
    /// Delete at once: needs `confirm` and the app confirmation (`mfa_challenge`).
    #[serde(default)]
    pub now: bool,
    /// Suspend until the date (default true): no routing, no workloads, no tenant API.
    pub suspend: Option<bool>,
    /// For `now`: the tenant's name, or the organization's slug, typed by the admin.
    pub confirm: Option<String>,
    /// For `now`: the approved step-up challenge (from a 428 `mfa_confirmation_required`).
    pub mfa_challenge: Option<Uuid>,
}

/// The result of a deletion request.
#[derive(Debug, Serialize, ToSchema)]
pub struct DeletionCreated {
    /// The schedule; `null` when the deletion ran at once.
    pub scheduled: Option<DeletionView>,
    /// What happens to the organization.
    pub organization_after: String,
}

/// Schedules the deletion of a tenant or an organization, or deletes it now. A tenant whose
/// organization is scheduled is covered by that (409).
#[utoipa::path(post, path = "/api/v1/platform/deletions", tag = "platform",
    request_body = CreateDeletion,
    responses((status = 201, body = DeletionCreated), (status = 200, body = DeletionCreated),
        (status = 400, body = super::ErrorBody), (status = 409, body = super::ErrorBody),
        (status = 428, body = super::ErrorBody)))]
pub(crate) async fn create(
    State(state): State<AppStateRef>,
    authed: Authed,
    headers: HeaderMap,
    Json(input): Json<CreateDeletion>,
) -> ApiResult<(StatusCode, Json<DeletionCreated>)> {
    platform_admin(&authed)?;
    let t = Target {
        tenant_id: input.tenant_id,
        organization_id: input.organization_id,
    };
    let preview = preview_of(&state, &t).await?;
    if let Some(s) = &preview.scheduled
        && (s.state == "running" || !input.now)
    {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "deletion_scheduled",
            format!("a deletion is scheduled for {} already", s.run_at),
        ));
    }
    let (org, tenant) = target(&state, &t).await?;
    let actor = Some(authed.actor.user.id);
    if input.now {
        if input.confirm.as_deref().map(str::trim) != Some(preview.confirm.as_str()) {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "confirmation_mismatch",
                if tenant.is_some() {
                    "confirm with the tenant's name"
                } else {
                    "confirm with the organization's slug"
                },
            ));
        }
        let what = tenant.as_ref().map_or_else(
            || format!("Delete the organization {} now?", preview.organization_name),
            |t| format!("Delete the tenant {} now?", t.name),
        );
        super::mfa::require_step_up(
            &state,
            &authed,
            PURPOSE,
            input.mfa_challenge,
            &what,
            &headers,
        )
        .await?;
        // A schedule that covers it goes with it.
        execute(&state, actor, org, tenant.as_ref().map(|t| t.id), None).await?;
        return Ok((
            StatusCode::OK,
            Json(DeletionCreated {
                scheduled: None,
                organization_after: preview.organization_after,
            }),
        ));
    }
    let now = crate::clock::now();
    let run_at = run_at_of(input.at.as_deref(), now)?;
    let schedule = DeletionSchedule {
        id: Uuid::now_v7(),
        kind: preview.kind.clone(),
        organization_id: org,
        tenant_id: tenant.as_ref().map(|t| t.id),
        run_at,
        suspend: input.suspend.unwrap_or(true),
        state: "scheduled".to_owned(),
        // Less than a day ahead: the first e-mail is the reminder.
        reminded_at: (run_at - now <= REMINDER).then_some(now),
        created_by: actor,
        created_at: now,
        started_at: None,
    };
    let (action, subject) = action_of(&schedule, "schedule");
    let mut entry = AuditEntry::new(actor, action, subject)
        .org(org)
        .after(serde_json::json!({
            "run_at": crate::clock::format(run_at),
            "suspend": schedule.suspend,
            "organization_after": preview.organization_after,
        }));
    if let Some(t) = &tenant {
        entry = entry.tenant(t.id);
    }
    state
        .store
        .schedule_deletion(&schedule, entry)
        .await
        .map_err(covered)?;
    if schedule.suspend {
        suspension_changed(&state).await?;
    }
    notify_owners(&state, &schedule, Notice::Scheduled).await;
    Ok((
        StatusCode::CREATED,
        Json(DeletionCreated {
            scheduled: Some(named(&state, &schedule).await?),
            organization_after: preview.organization_after,
        }),
    ))
}

/// The date of a scheduled deletion: RFC 3339, at least [`MIN_NOTICE`] ahead.
fn run_at_of(at: Option<&str>, now: OffsetDateTime) -> ApiResult<OffsetDateTime> {
    let at = at.ok_or_else(|| ApiError::bad_request("give `at` (a date) or `now`"))?;
    let run_at = OffsetDateTime::parse(at, &time::format_description::well_known::Rfc3339)
        .map_err(|_| ApiError::bad_request("at: an RFC 3339 date such as 2026-12-31T12:00:00Z"))?
        .to_offset(time::UtcOffset::UTC);
    if run_at < now + MIN_NOTICE {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "deletion_too_soon",
            "schedule a deletion at least an hour ahead, or delete now",
        ));
    }
    Ok(run_at)
}

fn covered(e: StoreError) -> ApiError {
    match e {
        StoreError::Conflict => ApiError::new(
            StatusCode::CONFLICT,
            "deletion_scheduled",
            "a deletion covers it already",
        ),
        other => other.into(),
    }
}

/// Cancels a scheduled deletion; a running one cannot be (409). The suspension ends.
#[utoipa::path(delete, path = "/api/v1/platform/deletions/{id}", tag = "platform",
    params(("id" = Uuid, Path)),
    responses((status = 204), (status = 404, body = super::ErrorBody),
        (status = 409, body = super::ErrorBody)))]
pub(crate) async fn cancel(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    platform_admin(&authed)?;
    let schedule = state
        .store
        .deletion_schedule(id)
        .await?
        .ok_or_else(ApiError::not_found)?;
    let (action, subject) = action_of(&schedule, "cancel");
    let mut entry = AuditEntry::new(Some(authed.actor.user.id), action, subject)
        .org(schedule.organization_id)
        .before(serde_json::json!({
            "run_at": crate::clock::format(schedule.run_at),
            "suspend": schedule.suspend,
        }));
    if let Some(t) = schedule.tenant_id {
        entry = entry.tenant(t);
    }
    state
        .store
        .cancel_deletion(id, entry)
        .await
        .map_err(|e| match e {
            StoreError::Rejected(message) => {
                ApiError::new(StatusCode::CONFLICT, "deletion_running", message)
            }
            other => other.into(),
        })?;
    if schedule.suspend {
        suspension_changed(&state).await?;
    }
    notify_owners(&state, &schedule, Notice::Cancelled).await;
    Ok(StatusCode::NO_CONTENT)
}

/// The deletion that covers a tenant, for its members (the countdown in the console).
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/deletion", tag = "tenants",
    params(("tenant" = Uuid, Path)),
    responses((status = 200, body = DeletionView), (status = 404, body = super::ErrorBody)))]
pub(crate) async fn tenant_deletion(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
) -> ApiResult<Json<DeletionView>> {
    let (org, scope) = super::config::tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigRead, scope)?;
    let s = state
        .store
        .deletion_of(org, Some(tenant))
        .await?
        .ok_or_else(ApiError::not_found)?;
    Ok(Json(named(&state, &s).await?))
}

/// The deletion of an organization, for its members.
#[utoipa::path(get, path = "/api/v1/organizations/{org}/deletion-schedule", tag = "organizations",
    params(("org" = Uuid, Path)),
    responses((status = 200, body = DeletionView), (status = 404, body = super::ErrorBody)))]
pub(crate) async fn organization_deletion(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(org): Path<Uuid>,
) -> ApiResult<Json<DeletionView>> {
    super::organizations::visible_org(&state, &authed, org).await?;
    let s = state
        .store
        .deletion_of(org, None)
        .await?
        .filter(|s| s.kind == "organization")
        .ok_or_else(ApiError::not_found)?;
    Ok(Json(named(&state, &s).await?))
}

fn action_of(s: &DeletionSchedule, step: &str) -> (&'static str, String) {
    match (s.tenant_id, step) {
        (Some(t), "schedule") => ("tenant.delete.schedule", format!("tenant:{t}")),
        (Some(t), _) => ("tenant.delete.cancel", format!("tenant:{t}")),
        (None, "schedule") => (
            "organization.delete.schedule",
            format!("organization:{}", s.organization_id),
        ),
        (None, _) => (
            "organization.delete.cancel",
            format!("organization:{}", s.organization_id),
        ),
    }
}

/// Routing and workloads of suspended tenants change: gateways and runners look again.
async fn suspension_changed(state: &AppState) -> ApiResult<()> {
    state.runner_hub.notify();
    state.storage_hub.notify();
    super::config::republish(state, None).await.map(drop)
}

/// Deletes a tenant (`tenant`) or the whole organization now, through the ADR-0164 cascade.
/// `lease`: the schedule row and owner of a scheduled run, renewed between the steps.
async fn execute(
    state: &AppState,
    actor: Option<Uuid>,
    org: Uuid,
    tenant: Option<Uuid>,
    lease: Option<(Uuid, &str)>,
) -> ApiResult<()> {
    let renew = || async {
        if let Some((id, owner)) = lease
            && !state
                .store
                .renew_deletion(id, owner, crate::clock::now() + LEASE)
                .await?
        {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                "deletion_lease_lost",
                "another instance took the deletion over",
            ));
        }
        Ok(())
    };
    if let Some(tenant) = tenant {
        let before = state.store.tenant(tenant).await?;
        renew().await?;
        super::org_delete::stop_workloads(state, actor, org, tenant).await?;
        renew().await?;
        super::org_delete::delete_data(state, actor, org, tenant).await?;
        renew().await?;
        let entry = AuditEntry::new(actor, "tenant.delete", format!("tenant:{tenant}"))
            .org(org)
            .tenant(tenant)
            .before(serde_json::json!({
                "id": tenant,
                "name": before.as_ref().map(|t| t.name.clone()),
                "slug": before.as_ref().map(|t| t.slug.clone()),
            }));
        match state.store.delete_tenant(tenant, entry).await {
            Ok(()) | Err(StoreError::NotFound) => {}
            Err(e) => return Err(e.into()),
        }
    } else {
        let organization = state.store.organization(org).await?;
        renew().await?;
        super::org_delete::cascade(state, actor, org).await?;
        renew().await?;
        let entry = AuditEntry::new(actor, "organization.delete", format!("organization:{org}"))
            .org(org)
            .before(serde_json::json!({
                "id": org,
                "slug": organization.as_ref().map(|o| o.slug.clone()),
                "name": organization.as_ref().map(|o| o.name.clone()),
            }))
            .after(serde_json::json!({ "cascade": true, "scheduled": lease.is_some() }));
        match state.store.delete_organization(org, false, entry).await {
            Ok(()) | Err(StoreError::NotFound) => {}
            Err(e) => return Err(e.into()),
        }
    }
    state.runner_hub.notify();
    state.storage_hub.notify();
    state.database_hub.notify();
    super::config::republish(state, None).await.map(drop)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Notice {
    Scheduled,
    Reminder,
    Cancelled,
}

/// E-mails the organization's owners about a deletion; without mail nothing is sent.
async fn notify_owners(state: &AppState, s: &DeletionSchedule, notice: Notice) {
    let Some(mail) = state.mail.as_ref() else {
        return;
    };
    let Ok(Some(org)) = state.store.organization(s.organization_id).await else {
        return;
    };
    let tenant = match s.tenant_id {
        Some(id) => state.store.tenant(id).await.ok().flatten().map(|t| t.name),
        None => None,
    };
    let what = tenant.map_or_else(
        || format!("the organization {}", org.name),
        |t| format!("the tenant {t} of {}", org.name),
    );
    let date = crate::clock::format(s.run_at);
    let (subject, body) = match notice {
        Notice::Scheduled => (
            format!("Scheduled for deletion: {what}"),
            format!(
                "A platform administrator scheduled {what} for deletion on {date} (UTC). {}On \
                 that date all of its applications, databases, buckets and settings are deleted \
                 for good. Contact your platform administrator if this is a mistake.",
                if s.suspend {
                    "It is suspended until then: applications are stopped and the console is \
                     closed, the data is kept. "
                } else {
                    ""
                }
            ),
        ),
        Notice::Reminder => (
            format!("Deleted in 24 hours: {what}"),
            format!(
                "{what} is deleted on {date} (UTC), in about a day, with all of its applications, \
                 databases, buckets and settings."
            ),
        ),
        Notice::Cancelled => (
            format!("Deletion cancelled: {what}"),
            format!(
                "The deletion of {what} planned for {date} (UTC) was cancelled.{}",
                if s.suspend {
                    " The suspension has ended."
                } else {
                    ""
                }
            ),
        ),
    };
    let Ok(members) = state.store.org_members(s.organization_id).await else {
        return;
    };
    for (user, role) in members {
        if role != OrgRole::Owner {
            continue;
        }
        // A full queue is logged by the mailer.
        let _queued = mail.send(crate::mail::Message {
            kind: match notice {
                Notice::Scheduled => "deletion.scheduled",
                Notice::Reminder => "deletion.reminder",
                Notice::Cancelled => "deletion.cancelled",
            },
            to: user.email,
            from_name: "opngw".to_owned(),
            subject: subject.clone(),
            html: format!("<p>{}</p>", html_escape(&body)),
            text: body.clone(),
        });
    }
}

fn html_escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

/// The scheduler of every control plane instance: reminders a day before, and due deletions,
/// each claimed with a lease so that one instance runs it (and another continues it after a
/// crash). Ends when `stop` turns true.
pub async fn run(state: AppStateRef, mut stop: tokio::sync::watch::Receiver<bool>) {
    let owner = Uuid::now_v7().to_string();
    loop {
        if let Err(err) = pass(&state, &owner, crate::clock::now()).await {
            tracing::warn!(error = %err.message(), "deletion scheduler");
        }
        tokio::select! {
            () = tokio::time::sleep(TICK) => {}
            _ = stop.changed() => {}
        }
        if *stop.borrow() {
            return;
        }
    }
}

/// One look: reminders, then the due deletions this instance can claim.
///
/// # Errors
///
/// The store failed, or a cascade step did (the run continues at the next pass after its lease).
pub async fn pass(state: &AppState, owner: &str, now: OffsetDateTime) -> ApiResult<()> {
    for s in state.store.deletion_schedules().await? {
        if s.state == "scheduled"
            && s.reminded_at.is_none()
            && s.run_at - now <= REMINDER
            && state.store.claim_deletion_reminder(s.id, now).await?
        {
            notify_owners(state, &s, Notice::Reminder).await;
        }
        if s.run_at > now
            || !state
                .store
                .claim_deletion(s.id, owner, now, now + LEASE)
                .await?
        {
            continue;
        }
        tracing::info!(deletion = %s.id, kind = s.kind, "deletion runs");
        execute(
            state,
            s.created_by,
            s.organization_id,
            s.tenant_id,
            Some((s.id, owner)),
        )
        .await?;
    }
    Ok(())
}

/// Tenants (or organizations) suspended for their deletion take no requests on the tenant
/// surface but the few that show the deletion: 423 `scheduled_for_deletion`.
pub(super) async fn gate(
    State(state): State<AppStateRef>,
    request: Request,
    next: Next,
) -> Response {
    let path = request.uri().path();
    let path = path
        .strip_prefix("/api/v1/")
        .or_else(|| path.strip_prefix("/api/"))
        .unwrap_or(path)
        .trim_start_matches('/');
    let parts: Vec<&str> = path.split('/').collect();
    let read = *request.method() == Method::GET;
    let covered = match parts.as_slice() {
        ["tenants", id, rest @ ..] => {
            let Ok(id) = id.parse::<Uuid>() else {
                return next.run(request).await;
            };
            if read && (rest.is_empty() || rest == ["deletion"]) {
                return next.run(request).await;
            }
            match state.store.tenant(id).await {
                Ok(Some(t)) => state.store.deletion_of(t.organization_id, Some(id)).await,
                _ => Ok(None),
            }
        }
        ["organizations", id, rest @ ..] => {
            let Ok(id) = id.parse::<Uuid>() else {
                return next.run(request).await;
            };
            if read && (rest.is_empty() || rest == ["deletion-schedule"]) {
                return next.run(request).await;
            }
            state
                .store
                .deletion_of(id, None)
                .await
                .map(|s| s.filter(|s| s.kind == "organization"))
        }
        _ => return next.run(request).await,
    };
    match covered {
        Ok(Some(s)) if s.suspend => ApiError::new(
            StatusCode::LOCKED,
            "scheduled_for_deletion",
            format!(
                "suspended: scheduled for deletion on {}",
                crate::clock::format(s.run_at)
            ),
        )
        .with_diagnostics(serde_json::json!({
            "run_at": crate::clock::format(s.run_at),
            "deletion": s.id,
        }))
        .into_response(),
        Ok(_) => next.run(request).await,
        Err(err) => ApiError::from(err).into_response(),
    }
}
