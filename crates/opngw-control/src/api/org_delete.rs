//! Deleting an organization (ADR-0164): org owners on the tenant surface and platform admins on
//! the platform surface. Resources refuse it (409, listed by kind) unless the request cascades;
//! a cascade removes them through their own delete paths, workloads first, then data, then what
//! points outside (DNS records, registry, GitHub, domains). The organization's row goes last and
//! takes tenants, members, invitations and tokens with it; users and audit records stay.

use std::collections::BTreeMap;

use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use super::{ApiError, ApiResult, AppState, AppStateRef, Authed};
use crate::audit::AuditEntry;
use crate::domain::{OrgRole, Organization};
use crate::store::InstallationOwner;

/// Page size while a cascade empties a list.
const BATCH: i64 = 200;

/// Confirmation of an organization's deletion.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct DeleteOrganization {
    /// The organization's slug, typed by the person.
    pub confirm: String,
    /// Delete every resource of the organization first (applications, databases, buckets, …).
    #[serde(default)]
    pub cascade: bool,
    /// On the platform surface: the approved step-up challenge of the app (ADR-0164 addendum);
    /// without it the request answers 428 `mfa_confirmation_required`.
    pub mfa_challenge: Option<Uuid>,
}

/// Resources of one kind that keep an organization.
#[derive(Serialize, ToSchema)]
pub struct Blocker {
    /// `applications`, `postgres`, `databases`, `buckets`, `managed_dns_records`,
    /// `registry_repositories`, `github_installations` or `domains`.
    pub kind: String,
    pub count: i64,
}

/// What deleting an organization would remove.
#[derive(Serialize, ToSchema)]
pub struct Deletion {
    pub slug: String,
    pub name: String,
    /// Kinds with at least one resource; empty: the organization can be deleted as it is.
    pub blockers: Vec<Blocker>,
}

/// The organization, if the caller may delete it: its owner (not with a management token), or a
/// platform admin on the platform surface. 404 when it is not visible, 403 otherwise.
async fn deletable(state: &AppState, authed: &Authed, org: Uuid) -> ApiResult<Organization> {
    let organization = super::organizations::visible_org(state, authed, org).await?;
    let owner = authed.actor.org_role(org) == Some(OrgRole::Owner);
    if authed.actor.grant.is_some() || !(owner || authed.actor.is_platform_admin()) {
        return Err(ApiError::forbidden());
    }
    Ok(organization)
}

/// Repositories of the organization that still hold a tag.
async fn registry_repositories(state: &AppState, org: Uuid) -> ApiResult<Vec<String>> {
    let Some(registry) = state.registry.as_ref() else {
        return Ok(Vec::new());
    };
    let mut out = Vec::new();
    for path in registry
        .repositories(org)
        .await
        .map_err(super::registry::upstream)?
    {
        match registry.tags(org, &path).await {
            Ok(tags) if !tags.is_empty() => out.push(path),
            Ok(_) | Err(crate::registry::UpstreamError::NotFound) => {}
            Err(err) => return Err(super::registry::upstream(err)),
        }
    }
    Ok(out)
}

async fn blockers(state: &AppState, org: Uuid) -> ApiResult<Vec<Blocker>> {
    let mut counts: Vec<(&'static str, i64)> = state.store.organization_resources(org).await?;
    let repositories = registry_repositories(state, org).await?;
    counts.push((
        "registry_repositories",
        i64::try_from(repositories.len()).unwrap_or(i64::MAX),
    ));
    Ok(counts
        .into_iter()
        .filter(|(_, n)| *n > 0)
        .map(|(kind, count)| Blocker {
            kind: kind.to_owned(),
            count,
        })
        .collect())
}

/// What deleting the organization would remove (owners and platform admins).
#[utoipa::path(get, path = "/api/v1/organizations/{org}/deletion", tag = "organizations",
    params(("org" = Uuid, Path)),
    responses((status = 200, body = Deletion), (status = 403, body = super::ErrorBody),
        (status = 404, body = super::ErrorBody)))]
pub async fn deletion(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(org): Path<Uuid>,
) -> ApiResult<Json<Deletion>> {
    let organization = deletable(&state, &authed, org).await?;
    Ok(Json(Deletion {
        blockers: blockers(&state, org).await?,
        slug: organization.slug,
        name: organization.name,
    }))
}

/// Deletes an organization (owners and platform admins), confirmed with its slug. Without
/// `cascade` it must be empty (409 lists what keeps it in `diagnostics.blockers`); with it every
/// resource is deleted first. Members, invitations, tenants and tokens go with it; users and the
/// audit log stay.
#[utoipa::path(delete, path = "/api/v1/organizations/{org}", tag = "organizations",
    request_body = DeleteOrganization, params(("org" = Uuid, Path)),
    responses((status = 204), (status = 400, body = super::ErrorBody),
        (status = 403, body = super::ErrorBody), (status = 404, body = super::ErrorBody),
        (status = 409, body = super::ErrorBody)))]
pub async fn delete(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(org): Path<Uuid>,
    headers: axum::http::HeaderMap,
    Json(input): Json<DeleteOrganization>,
) -> ApiResult<StatusCode> {
    let organization = deletable(&state, &authed, org).await?;
    if input.confirm.trim() != organization.slug {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "confirmation_mismatch",
            "confirm with the organization's slug",
        ));
    }
    let found = blockers(&state, org).await?;
    if !found.is_empty() && !input.cascade {
        let list = found
            .iter()
            .map(|b| format!("{} {}", b.count, b.kind))
            .collect::<Vec<_>>()
            .join(", ");
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "organization_not_empty",
            format!("the organization still has {list}; delete them first or cascade"),
        )
        .with_diagnostics(serde_json::json!({ "blockers": found })));
    }
    // A platform admin deletes now only with a fresh confirmation in the app (ADR-0164
    // addendum); owners on the tenant surface confirm with the slug.
    if state.surface == crate::domain::Surface::Platform {
        super::mfa::require_step_up(
            &state,
            &authed,
            "deletion",
            input.mfa_challenge,
            &format!("Delete the organization {} now?", organization.name),
            &headers,
        )
        .await?;
    }
    let actor = Some(authed.actor.user.id);
    if input.cascade {
        cascade(&state, actor, org).await?;
    }
    let counts: BTreeMap<String, i64> = found.into_iter().map(|b| (b.kind, b.count)).collect();
    let entry = AuditEntry::new(actor, "organization.delete", format!("organization:{org}"))
        .org(org)
        .before(serde_json::json!({
            "id": organization.id,
            "slug": organization.slug,
            "name": organization.name,
        }))
        .after(serde_json::json!({ "cascade": input.cascade, "counts": counts }));
    state
        .store
        .delete_organization(org, !input.cascade, entry)
        .await
        .map_err(|err| match err {
            crate::store::StoreError::Rejected(message) => {
                ApiError::new(StatusCode::CONFLICT, "organization_not_empty", message)
            }
            other => other.into(),
        })?;
    // Runners, storage and database nodes and gateways drop what belonged to it.
    state.runner_hub.notify();
    state.storage_hub.notify();
    state.database_hub.notify();
    super::config::republish(&state, None).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Deletes every resource of the organization through its own path: workloads first, then data,
/// then what lives outside the installation. A failure stops it; running it again continues.
pub(super) async fn cascade(state: &AppState, actor: Option<Uuid>, org: Uuid) -> ApiResult<()> {
    let tenants = state.store.tenants(org).await?;
    for tenant in tenants.iter().map(|t| t.id) {
        stop_workloads(state, actor, org, tenant).await?;
    }
    for tenant in tenants.iter().map(|t| t.id) {
        delete_data(state, actor, org, tenant).await?;
    }
    if let Some(registry) = state.registry.as_ref() {
        for path in registry_repositories(state, org).await? {
            let mut digests = Vec::new();
            for tag in registry
                .tags(org, &path)
                .await
                .map_err(super::registry::upstream)?
            {
                let manifest = registry
                    .manifest(org, &path, &tag)
                    .await
                    .map_err(super::registry::upstream)?;
                if !digests.contains(&manifest.digest) {
                    digests.push(manifest.digest);
                }
            }
            for digest in digests {
                match registry.delete_manifest(org, &path, &digest).await {
                    Ok(()) | Err(crate::registry::UpstreamError::NotFound) => {}
                    Err(err) => return Err(super::registry::upstream(err)),
                }
            }
            let audit =
                AuditEntry::new(actor, "registry.delete", format!("registry:{path}")).org(org);
            state.registry_store.record_registry_change(audit).await?;
        }
    }
    let owner = InstallationOwner::Organization(org);
    for installation in state.github.github_installations(owner).await? {
        let audit = AuditEntry::new(actor, "github.installation.unbind", "github")
            .org(org)
            .before(serde_json::json!({
                "installation_id": installation.installation_id,
                "account": installation.account,
                "scope": "organization",
            }));
        state
            .github
            .unbind_github_installation(installation.installation_id, Some(owner), audit)
            .await?;
    }
    for domain in state.store.org_domains(org).await? {
        let audit =
            AuditEntry::new(actor, "domain.remove", format!("domain:{}", domain.domain)).org(org);
        state
            .store
            .delete_org_domain(org, &domain.domain, audit)
            .await?;
    }
    Ok(())
}

fn entry(
    actor: Option<Uuid>,
    org: Uuid,
    tenant: Uuid,
    action: &'static str,
    subject: String,
) -> AuditEntry {
    AuditEntry::new(actor, action, subject)
        .org(org)
        .tenant(tenant)
}

/// Applications (their workloads with them) and standalone PostgreSQL databases of a tenant.
pub(super) async fn stop_workloads(
    state: &AppState,
    actor: Option<Uuid>,
    org: Uuid,
    tenant: Uuid,
) -> ApiResult<()> {
    loop {
        let (apps, _) = state
            .applications
            .applications(tenant, "", 0, BATCH)
            .await?;
        if apps.is_empty() {
            break;
        }
        for app in apps {
            let subject = format!("application:{}", app.id);
            state
                .applications
                .delete_application(
                    tenant,
                    app.id,
                    entry(actor, org, tenant, "application.delete", subject),
                )
                .await?;
        }
    }
    for instance in state.databases.postgres_instances(tenant).await? {
        let subject = format!("postgres:{}", instance.id);
        let audit = entry(actor, org, tenant, "postgres.delete", subject)
            .before(serde_json::json!({ "name": instance.name }));
        state
            .databases
            .delete_postgres_instance(tenant, instance.id, audit)
            .await?;
    }
    state.runner_hub.notify();
    Ok(())
}

/// Pipelines, then their sinks and streams, the buckets' Iceberg catalogs and access keys of a
/// tenant, each through its own store path with the audit entry its API writes (ADR-0159).
async fn delete_pipelines(
    state: &AppState,
    actor: Option<Uuid>,
    org: Uuid,
    tenant: Uuid,
) -> ApiResult<()> {
    use crate::store::pipelines::Kind;
    if let Some(db) = state.storage.pipelines() {
        loop {
            let (pipelines, _) = db.pipelines(tenant, None, 0, BATCH).await?;
            if pipelines.is_empty() {
                break;
            }
            for p in pipelines {
                let audit = entry(
                    actor,
                    org,
                    tenant,
                    "pipelines.pipeline.delete",
                    p.id.clone(),
                )
                .before(serde_json::json!({ "name": p.name }));
                db.delete_pipeline(tenant, &p.id, audit).await?;
            }
        }
        for (kind, action) in [
            (Kind::Sink, "pipelines.sink.delete"),
            (Kind::Stream, "pipelines.stream.delete"),
        ] {
            loop {
                let (objects, _) = db.list(kind, tenant, None, None, 0, BATCH).await?;
                if objects.is_empty() {
                    break;
                }
                for o in objects {
                    let audit = entry(actor, org, tenant, action, o.id.clone())
                        .before(serde_json::json!({ "name": o.name }));
                    db.delete(kind, tenant, &o.id, audit).await?;
                }
            }
        }
        for c in db.catalogs(tenant).await? {
            let subject = format!("bucket:{}", c.bucket);
            db.delete_catalog(
                &c.id,
                entry(actor, org, tenant, "pipelines.catalog.disable", subject),
            )
            .await?;
        }
    }
    loop {
        let (keys, _) = state.storage.storage_keys(tenant, "", 0, BATCH).await?;
        if keys.is_empty() {
            break;
        }
        for key in keys {
            let subject = format!("storage-key:{}", key.id);
            state
                .storage
                .delete_storage_key(
                    tenant,
                    &key.id,
                    entry(actor, org, tenant, "storage.key.delete", subject),
                )
                .await?;
        }
    }
    Ok(())
}

/// Pipelines and their objects, databases, buckets and provider-managed DNS records of a tenant.
pub(super) async fn delete_data(
    state: &AppState,
    actor: Option<Uuid>,
    org: Uuid,
    tenant: Uuid,
) -> ApiResult<()> {
    delete_pipelines(state, actor, org, tenant).await?;
    loop {
        let (databases, _) = state.databases.databases(tenant, "", 0, BATCH).await?;
        if databases.is_empty() {
            break;
        }
        for database in databases {
            let subject = format!("database:{}", database.id);
            state
                .databases
                .delete_database(
                    tenant,
                    database.id,
                    entry(actor, org, tenant, "database.delete", subject),
                )
                .await?;
        }
    }
    // A bucket's Iceberg catalog goes first, with the storage key its clients received.
    if let Some(db) = state.storage.pipelines() {
        for catalog in db.catalogs(tenant).await? {
            super::iceberg::remove_catalog(state, actor, org, &catalog).await?;
        }
    }
    loop {
        let (buckets, _) = state.storage.storage_buckets(tenant, "", 0, BATCH).await?;
        if buckets.is_empty() {
            break;
        }
        for bucket in buckets {
            let subject = format!("bucket:{}", bucket.name);
            state
                .storage
                .delete_storage_bucket(
                    tenant,
                    &bucket.name,
                    entry(actor, org, tenant, "storage.bucket.delete", subject),
                )
                .await?;
        }
    }
    state.database_hub.notify();
    state.storage_hub.notify();
    for record in state.acme.managed_dns_records(tenant).await? {
        if record.state == "active" {
            super::acme::remove_managed_dns_record(state, actor, org, tenant, record.id).await?;
        }
    }
    Ok(())
}
