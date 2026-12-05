//! Management access of applications (ADR-0138): a `kind: management_access` resource gets a
//! management API token of the application's environment, limited to scopes and to the user
//! directory of a sign-in resource, once a person approved it. Until then the deployment waits on
//! a pending request; a covered (equal or narrower) request applies without asking.

use std::collections::{BTreeMap, BTreeSet};

use opngw_core::manifest::{MANAGEMENT_SECRET, ManagementAccess, Manifest};
use time::Duration;
use uuid::Uuid;

use crate::api::AppState;
use crate::audit::AuditEntry;
use crate::auth::{self, Token};
use crate::clock;
use crate::hosting::{PendingApproval, PrepareError};
use crate::store::{GrantRequest, ManagementGrant};

/// Prefix of every application management token (lets secret scanners recognize them).
pub const PREFIX: &str = "opngw_mgmt_";
/// Age at which a deployment rotates the token.
pub const ROTATE_AFTER: Duration = Duration::days(90);
/// How long the previous token keeps working after a rotation.
pub const OVERLAP: Duration = Duration::minutes(10);

/// The secret that carries the token of `resource`.
#[must_use]
pub fn secret_name(resource: &str) -> String {
    format!("{resource}-{MANAGEMENT_SECRET}")
}

/// The console page that approves a request.
#[must_use]
pub fn approval_url(origin: &str, code: &str) -> String {
    format!("{origin}/grants?code={code}")
}

/// A new token and its hash.
#[must_use]
pub fn new_token() -> (String, Vec<u8>) {
    let secret = format!("{PREFIX}{}", Token::generate().secret);
    let hash = auth::hash_token(&secret);
    (secret, hash)
}

/// Whether the approved part of `grant` covers `wanted` in `realm`.
#[must_use]
pub fn covers(grant: &ManagementGrant, wanted: &ManagementAccess, realm: Uuid) -> bool {
    grant.realm_id == Some(realm)
        && !grant.scopes.is_empty()
        && wanted.scopes.iter().all(|s| grant.scopes.contains(s))
}

fn internal(e: &dyn std::fmt::Display) -> PrepareError {
    PrepareError::Internal(e.to_string())
}

/// `application:<id>` with tenant, for the grant's audit entries.
#[must_use]
pub fn entry(grant: &ManagementGrant, action: &'static str, actor: Option<Uuid>) -> AuditEntry {
    AuditEntry::new(
        actor,
        action,
        format!("application:{}", grant.application_id),
    )
    .tenant(grant.tenant_id)
}

fn describe(grant: &ManagementGrant) -> serde_json::Value {
    serde_json::json!({
        "grant": grant.id,
        "environment": grant.environment,
        "resource": grant.resource,
        "scopes": grant.scopes,
        "directory": grant.directory,
        "realm": grant.realm_id,
    })
}

/// Issues a new token for an approved grant and stores it as the resource's secret; the
/// previous token keeps working for [`OVERLAP`]. `action` is `issue` or `rotate`.
///
/// # Errors
///
/// No vault or a store failure.
pub async fn issue(
    state: &AppState,
    grant: &mut ManagementGrant,
    action: &'static str,
    actor: Option<Uuid>,
) -> Result<(), PrepareError> {
    let vault = state.vault.as_ref().ok_or(PrepareError::NoVault)?;
    let (secret, hash) = new_token();
    let now = clock::now();
    crate::hosting::store_secret(
        state,
        vault,
        (
            grant.application_id,
            &grant.environment,
            &secret_name(&grant.resource),
        ),
        &secret,
        entry(grant, "application.secret.generate", actor),
    )
    .await?;
    grant.previous_token_hash = grant.token_hash.take();
    grant.previous_valid_until = grant.previous_token_hash.as_ref().map(|_| now + OVERLAP);
    grant.token_hash = Some(hash);
    grant.token_created_at = Some(now);
    let action = if action == "rotate" {
        "application.management_access.rotate"
    } else {
        "application.management_access.issue"
    };
    let audit = entry(grant, action, actor).after(describe(grant));
    state
        .store
        .save_management_grant(grant, Some(audit))
        .await
        .map_err(|e| internal(&e))
}

/// Whether the stored secret still holds the grant's token.
async fn secret_matches(
    state: &AppState,
    grant: &ManagementGrant,
    present: &BTreeSet<String>,
) -> Result<bool, PrepareError> {
    let name = secret_name(&grant.resource);
    let Some(hash) = &grant.token_hash else {
        return Ok(false);
    };
    if !present.contains(&name) {
        return Ok(false);
    }
    let vault = state.vault.as_ref().ok_or(PrepareError::NoVault)?;
    let value = crate::hosting::open_stored(
        state,
        vault,
        grant.application_id,
        &grant.environment,
        &name,
    )
    .await?;
    Ok(&auth::hash_token(&value) == hash)
}

/// The variables of the manifest's management access resources in one environment: issues
/// (and rotates) tokens of approved grants and records a request for every grant that does not
/// cover the manifest yet; those make the deployment wait (`PrepareError::Approval`). Grants of
/// resources the manifest no longer declares are revoked. `variables` are those of the sign-in
/// resources (their `<resource>-directory-id`).
///
/// # Errors
///
/// Approval needed, no vault, or a store failure.
#[allow(clippy::too_many_lines)]
pub(crate) async fn provision(
    state: &AppState,
    (tenant, application, environment): (Uuid, Uuid, &str),
    manifest: &Manifest,
    present: &BTreeSet<String>,
    variables: &BTreeMap<String, String>,
) -> Result<BTreeMap<String, String>, PrepareError> {
    let wanted: Vec<(&String, &ManagementAccess)> = manifest
        .resources
        .iter()
        .filter_map(|(name, spec)| spec.management.as_ref().map(|m| (name, m)))
        .collect();
    let mut out = BTreeMap::new();
    // Resources removed from the manifest lose their grant and token.
    let existing = state
        .store
        .environment_grants(application, environment)
        .await
        .map_err(|e| internal(&e))?;
    for grant in existing {
        if wanted.iter().any(|(name, _)| **name == grant.resource) {
            continue;
        }
        revoke(state, &grant, None, "the resource left the manifest").await?;
    }
    let mut pending = Vec::new();
    let now = clock::now();
    for (resource, access) in wanted {
        let realm = variables
            .get(&format!("{}-directory-id", access.directory))
            .and_then(|v| Uuid::parse_str(v).ok())
            .ok_or_else(|| {
                PrepareError::Refused(format!(
                    "resources.{resource}: the sign-in resource {} has no user directory",
                    access.directory
                ))
            })?;
        let mut grant = state
            .store
            .management_grant_for(application, environment, resource)
            .await
            .map_err(|e| internal(&e))?
            .unwrap_or_else(|| ManagementGrant {
                id: Uuid::now_v7(),
                tenant_id: tenant,
                application_id: application,
                environment: environment.to_owned(),
                resource: resource.clone(),
                scopes: Vec::new(),
                directory: None,
                realm_id: None,
                approved_by: None,
                approved_at: None,
                request: None,
                denied_by: None,
                denied_at: None,
                resumed_deployment: None,
                resume_error: None,
                token_hash: None,
                token_created_at: None,
                previous_token_hash: None,
                previous_valid_until: None,
                last_used_at: None,
                created_at: now,
            });
        if !covers(&grant, access, realm)
            && let Some((base, _)) = opngw_core::manifest::preview_of(environment)
        {
            // A preview inherits its base environment's approval, limited to its own
            // directory (ADR-0138 §2).
            let inherited = state
                .store
                .management_grant_for(application, base, resource)
                .await
                .map_err(|e| internal(&e))?
                .filter(|b| {
                    !b.scopes.is_empty() && access.scopes.iter().all(|s| b.scopes.contains(s))
                });
            if let Some(base) = inherited {
                grant.scopes.clone_from(&access.scopes);
                grant.directory = Some(access.directory.clone());
                grant.realm_id = Some(realm);
                grant.approved_by = base.approved_by;
                grant.approved_at = Some(now);
                grant.request = None;
                let audit = entry(&grant, "application.management_access.inherit", None)
                    .after(describe(&grant));
                state
                    .store
                    .save_management_grant(&grant, Some(audit))
                    .await
                    .map_err(|e| internal(&e))?;
            }
        }
        if covers(&grant, access, realm) {
            let narrower = grant.scopes != access.scopes;
            let obsolete = grant.request.is_some();
            if narrower || obsolete {
                // Equal or narrower scopes apply without asking; a request the manifest no
                // longer makes is dropped.
                let before = describe(&grant);
                grant.scopes.clone_from(&access.scopes);
                grant.request = None;
                let audit = narrower.then(|| {
                    entry(&grant, "application.management_access.narrow", None)
                        .before(before)
                        .after(describe(&grant))
                });
                state
                    .store
                    .save_management_grant(&grant, audit)
                    .await
                    .map_err(|e| internal(&e))?;
            }
            let old = grant
                .token_created_at
                .is_none_or(|at| now - at >= ROTATE_AFTER);
            if !secret_matches(state, &grant, present).await? {
                issue(state, &mut grant, "issue", None).await?;
            } else if old {
                issue(state, &mut grant, "rotate", None).await?;
            }
            out.insert(format!("{resource}-url"), state.tenant_origin.clone());
            out.insert(format!("{resource}-tenant-id"), tenant.to_string());
            continue;
        }
        // Not covered: the deployment waits on a request (kept while it asks the same).
        let same = grant.request.as_ref().is_some_and(|r| {
            r.scopes == access.scopes && r.realm_id == realm && r.directory == access.directory
        });
        if !same {
            grant.request = Some(GrantRequest {
                scopes: access.scopes.clone(),
                directory: access.directory.clone(),
                realm_id: realm,
                user_code: crate::cli_login::user_code(),
                requested_by: None,
                requested_at: now,
                resume: None,
            });
            let audit = entry(&grant, "application.management_access.request", None).after(
                serde_json::json!({
                    "grant": grant.id,
                    "environment": environment,
                    "resource": resource,
                    "scopes": access.scopes,
                    "directory": access.directory,
                    "realm": realm,
                }),
            );
            state
                .store
                .save_management_grant(&grant, Some(audit))
                .await
                .map_err(|e| internal(&e))?;
        }
        let realm_name = state
            .realms
            .realm(realm)
            .await
            .map_err(|e| internal(&e))?
            .map_or_else(|| realm.to_string(), |r| r.name);
        let code = grant
            .request
            .as_ref()
            .map_or_else(String::new, |r| r.user_code.clone());
        pending.push(PendingApproval {
            grant: grant.id,
            summary: format!(
                "resources.{resource}: {} ({environment}) requests {} in user directory {realm_name}; \
                 approve at {} (code {code})",
                manifest.name,
                access.scopes.join(", "),
                approval_url(&state.tenant_origin, &code),
            ),
            code,
        });
    }
    if pending.is_empty() {
        Ok(out)
    } else {
        Err(PrepareError::Approval(pending))
    }
}

/// Deletes a grant, its token and its secret.
///
/// # Errors
///
/// A store failure.
pub async fn revoke(
    state: &AppState,
    grant: &ManagementGrant,
    actor: Option<Uuid>,
    reason: &str,
) -> Result<(), PrepareError> {
    let audit = entry(grant, "application.management_access.revoke", actor)
        .before(describe(grant))
        .after(serde_json::json!({ "reason": reason }));
    match state.store.delete_management_grant(grant.id, audit).await {
        Ok(()) | Err(crate::store::StoreError::NotFound) => {}
        Err(e) => return Err(internal(&e)),
    }
    let name = secret_name(&grant.resource);
    match state
        .hosting
        .delete_app_secret(
            grant.application_id,
            &grant.environment,
            &name,
            entry(grant, "application.secret.delete", actor),
        )
        .await
    {
        Ok(()) | Err(crate::store::StoreError::NotFound) => Ok(()),
        Err(e) => Err(internal(&e)),
    }
}

/// Revokes every grant of an environment that is removed.
///
/// # Errors
///
/// A store failure.
pub async fn revoke_environment(
    state: &AppState,
    application: Uuid,
    environment: &str,
) -> Result<(), crate::store::StoreError> {
    for grant in state
        .store
        .environment_grants(application, environment)
        .await?
    {
        let audit = entry(&grant, "application.management_access.revoke", None)
            .before(describe(&grant))
            .after(serde_json::json!({ "reason": "the environment was removed" }));
        match state.store.delete_management_grant(grant.id, audit).await {
            Ok(()) | Err(crate::store::StoreError::NotFound) => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}
