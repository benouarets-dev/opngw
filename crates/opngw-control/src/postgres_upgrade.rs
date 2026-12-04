//! Minor upgrades of managed PostgreSQL instances (ADR-0106).
//!
//! Every instance is pinned to the image it runs; a deployment keeps that image even when
//! `[hosting] postgres_images` names a newer one for the major version. An upgrade moves an
//! instance to the configured image in steps the hosting loop drives:
//!
//! 1. `scheduled` until its time comes;
//! 2. `backing_up`: an export of the database (ADR-0080) is taken first; if it fails, nothing
//!    changes and the upgrade fails;
//! 3. `switching`: the instance gets the new image (a standalone database's workload, or the pin
//!    and a new deployment of the application environment) and the runner replaces the container
//!    on the same volume; once a container of the new workload has run for a while the upgrade
//!    succeeded. If it fails, exits or does not come up in time, the old image is rolled out
//!    again (`rolled_back`): minor versions of a major share the data format, so the old binary
//!    reads what the new one wrote.

use std::time::Duration;

use uuid::Uuid;

use crate::api::AppState;
use crate::audit::AuditEntry;
use crate::postgres::Instance;
use crate::store::{PostgresJob, PostgresUpgrade};

/// A new container has to run this long before the upgrade counts as done.
const SETTLE: Duration = Duration::from_secs(30);
/// Without a running new container after this time the upgrade is rolled back.
const SWITCH_TIMEOUT: Duration = Duration::from_mins(15);

/// The audit entry of an upgrade step: `application.postgres.upgrade.<step>` on the application
/// or `postgres.upgrade.<step>` on a standalone database.
#[must_use]
pub fn audit(upgrade: &PostgresUpgrade, user: Option<Uuid>, step: &str) -> AuditEntry {
    let (action, subject, details) = match &upgrade.application {
        Some((id, environment)) => (
            match step {
                "schedule" => "application.postgres.upgrade.schedule",
                "cancel" => "application.postgres.upgrade.cancel",
                "switch" => "application.postgres.upgrade.switch",
                "succeed" => "application.postgres.upgrade.succeed",
                "rollback" => "application.postgres.upgrade.rollback",
                _ => "application.postgres.upgrade.fail",
            },
            format!("application:{id}"),
            serde_json::json!({ "environment": environment, "resource": upgrade.resource }),
        ),
        None => (
            match step {
                "schedule" => "postgres.upgrade.schedule",
                "cancel" => "postgres.upgrade.cancel",
                "switch" => "postgres.upgrade.switch",
                "succeed" => "postgres.upgrade.succeed",
                "rollback" => "postgres.upgrade.rollback",
                _ => "postgres.upgrade.fail",
            },
            format!("postgres:{}", upgrade.workload_id),
            serde_json::json!({ "name": upgrade.resource }),
        ),
    };
    let mut details = details;
    if let Some(map) = details.as_object_mut() {
        map.insert("upgrade".into(), upgrade.id.to_string().into());
        map.insert("from_image".into(), upgrade.from_image.clone().into());
        map.insert("to_image".into(), upgrade.to_image.clone().into());
        if let Some(message) = &upgrade.message {
            map.insert("message".into(), message.clone().into());
        }
    }
    AuditEntry::new(user, action, subject)
        .tenant(upgrade.tenant_id)
        .after(details)
}

/// The image the instance runs now: a standalone database's workload image, or an application
/// instance's pin (else the image of the environment's live deployment).
///
/// # Errors
///
/// The store failed.
pub async fn current_image(
    state: &AppState,
    instance: &Instance,
) -> Result<Option<String>, crate::store::StoreError> {
    if let Some(standalone) = instance.standalone() {
        return Ok(Some(standalone.spec.image.clone()));
    }
    if let Some((_, image)) = state
        .databases
        .postgres_pin(&instance.workload_id)
        .await?
        .filter(|(version, _)| *version == instance.version)
    {
        return Ok(Some(image));
    }
    let Some((id, _, environment)) = instance.application() else {
        return Ok(None);
    };
    Ok(state
        .hosting
        .live_app_deployment(id, environment)
        .await?
        .and_then(|d| d.images.get(&instance.resource).cloned()))
}

/// The image `[hosting] postgres_images` names for the instance's major version.
#[must_use]
pub fn configured_image(state: &AppState, instance: &Instance) -> Option<String> {
    state
        .hosting_config
        .as_ref()
        .and_then(|h| h.postgres_images.get(&instance.version).cloned())
}

/// The image a deployment gives an application's PostgreSQL resource: its pin of the same major
/// version, else the configured image, which becomes the pin.
///
/// # Errors
///
/// The store failed.
pub async fn deployment_image(
    state: &AppState,
    (tenant, workload): (Uuid, &str),
    version: &str,
    configured: &str,
) -> Result<String, crate::store::StoreError> {
    if let Some((pinned_version, image)) = state.databases.postgres_pin(workload).await?
        && pinned_version == version
    {
        return Ok(image);
    }
    state
        .databases
        .set_postgres_pin(tenant, workload, (version, configured))
        .await?;
    Ok(configured.to_owned())
}

/// Moves every unfinished upgrade on by one step. Called by the hosting loop.
pub async fn advance(state: &std::sync::Arc<AppState>) {
    let upgrades = match state.databases.active_postgres_upgrades().await {
        Ok(upgrades) => upgrades,
        Err(err) => {
            tracing::error!(error = %err, "cannot list PostgreSQL upgrades");
            return;
        }
    };
    for upgrade in upgrades {
        if let Err(error) = step(state, upgrade.clone()).await {
            tracing::error!(upgrade = %upgrade.id, error, "PostgreSQL upgrade step failed");
        }
    }
}

async fn instance(state: &AppState, upgrade: &PostgresUpgrade) -> Result<Option<Instance>, String> {
    Ok(crate::postgres::tenant_instances(state, upgrade.tenant_id)
        .await
        .map_err(|e| e.to_string())?
        .into_iter()
        .find(|i| i.workload_id == upgrade.workload_id))
}

/// Ends an upgrade with `status` and `message`.
async fn finish(
    state: &AppState,
    mut upgrade: PostgresUpgrade,
    status: &str,
    message: impl Into<String>,
) -> Result<(), String> {
    let from = upgrade.status.clone();
    upgrade.status = status.to_owned();
    upgrade.message = Some(message.into());
    upgrade.finished_at = Some(crate::clock::now());
    let step = match status {
        "succeeded" => "succeed",
        "rolled_back" => "rollback",
        "cancelled" => "cancel",
        _ => "fail",
    };
    let entry = audit(&upgrade, None, step);
    if status == "failed" || status == "rolled_back" {
        tracing::warn!(upgrade = %upgrade.id, workload = upgrade.workload_id, status, message = upgrade.message, "PostgreSQL upgrade did not complete");
    }
    state
        .databases
        .advance_postgres_upgrade(&upgrade, &from, Some(entry))
        .await
        .map(|_| ())
        .map_err(|e| e.to_string())
}

async fn step(state: &std::sync::Arc<AppState>, upgrade: PostgresUpgrade) -> Result<(), String> {
    let now = crate::clock::now();
    match upgrade.status.as_str() {
        "scheduled" if upgrade.scheduled_at <= now => back_up(state, upgrade).await,
        "backing_up" => backed_up(state, upgrade).await,
        "switching" => verify(state, upgrade).await,
        _ => Ok(()),
    }
}

/// Starts the export taken before the switch.
async fn back_up(state: &AppState, mut upgrade: PostgresUpgrade) -> Result<(), String> {
    let Some(instance) = instance(state, &upgrade).await? else {
        return finish(state, upgrade, "failed", "the database no longer exists").await;
    };
    if current_image(state, &instance)
        .await
        .map_err(|e| e.to_string())?
        .as_deref()
        != Some(upgrade.from_image.as_str())
    {
        return finish(
            state,
            upgrade,
            "cancelled",
            "the database's image changed since the upgrade was planned",
        )
        .await;
    }
    if let Some((id, _, environment)) = instance.application()
        && state
            .hosting
            .live_app_deployment(id, environment)
            .await
            .map_err(|e| e.to_string())?
            .is_none()
    {
        return finish(
            state,
            upgrade,
            "failed",
            "the environment has no live deployment, so the database does not run",
        )
        .await;
    }
    if crate::postgres::bucket(state).await?.is_none() {
        return finish(
            state,
            upgrade,
            "failed",
            "PostgreSQL backups are not configured ([hosting] backup_endpoint)",
        )
        .await;
    }
    let job = PostgresJob {
        id: Uuid::new_v4(),
        tenant_id: upgrade.tenant_id,
        workload_id: instance.workload_id.clone(),
        application: instance
            .application()
            .map(|(id, _, environment)| (id, environment.to_owned(), instance.resource.clone())),
        kind: "export".to_owned(),
        format: "custom".to_owned(),
        status: "pending".to_owned(),
        script: crate::postgres::export_script(&instance),
        bytes: None,
        file_name: None,
        message: None,
        node_id: None,
        requested_by: upgrade.requested_by,
        created_at: crate::clock::now(),
        started_at: None,
        finished_at: None,
        expires_at: None,
        file_removed: false,
    };
    let entry = AuditEntry::new(
        None,
        if upgrade.application.is_some() {
            "application.postgres.export"
        } else {
            "postgres.export"
        },
        match &upgrade.application {
            Some((id, _)) => format!("application:{id}"),
            None => format!("postgres:{}", upgrade.workload_id),
        },
    )
    .tenant(upgrade.tenant_id)
    .after(serde_json::json!({ "job": job.id, "upgrade": upgrade.id }));
    match state.databases.create_postgres_job(&job, entry).await {
        Ok(()) => {}
        // Another export or import runs: try again on the next pass.
        Err(crate::store::StoreError::Conflict) => return Ok(()),
        Err(err) => return Err(err.to_string()),
    }
    state.runner_hub.notify();
    "backing_up".clone_into(&mut upgrade.status);
    upgrade.backup_job = Some(job.id);
    state
        .databases
        .advance_postgres_upgrade(&upgrade, "scheduled", None)
        .await
        .map(|_| ())
        .map_err(|e| e.to_string())
}

/// After the export: switches to the new image, or fails without a change.
async fn backed_up(
    state: &std::sync::Arc<AppState>,
    upgrade: PostgresUpgrade,
) -> Result<(), String> {
    let Some(job) = upgrade.backup_job else {
        return finish(state, upgrade, "failed", "no backup was taken").await;
    };
    let job = state
        .databases
        .postgres_job(upgrade.tenant_id, job)
        .await
        .map_err(|e| e.to_string())?;
    match job.as_ref().map(|j| j.status.as_str()) {
        Some("succeeded") => {}
        Some("failed") | None => {
            let reason = job
                .and_then(|j| j.message)
                .unwrap_or_else(|| "the backup failed".to_owned());
            return finish(
                state,
                upgrade,
                "failed",
                format!("the backup before the upgrade failed: {reason}"),
            )
            .await;
        }
        _ => return Ok(()),
    }
    let Some(instance) = instance(state, &upgrade).await? else {
        return finish(state, upgrade, "failed", "the database no longer exists").await;
    };
    let old_fingerprint = container(state, &upgrade).await?.map(|c| c.fingerprint);
    let mut next = upgrade.clone();
    "switching".clone_into(&mut next.status);
    next.old_fingerprint = old_fingerprint;
    next.switched_at = Some(crate::clock::now());
    // Claim the step first, so a second control-plane instance does not switch as well.
    if !state
        .databases
        .advance_postgres_upgrade(&next, "backing_up", Some(audit(&next, None, "switch")))
        .await
        .map_err(|e| e.to_string())?
    {
        return Ok(());
    }
    match roll_out(state, &instance, &next, &next.to_image).await {
        Ok(deployment) => {
            if deployment.is_some() {
                let mut recorded = next.clone();
                recorded.deployment_id = deployment;
                state
                    .databases
                    .advance_postgres_upgrade(&recorded, "switching", None)
                    .await
                    .map_err(|e| e.to_string())?;
            }
            Ok(())
        }
        Err(error) => roll_back(state, &instance, next, &error).await,
    }
}

/// Gives the instance `image`: a standalone database's workload, or the pin plus a deployment
/// of the application environment (returned).
async fn roll_out(
    state: &std::sync::Arc<AppState>,
    instance: &Instance,
    upgrade: &PostgresUpgrade,
    image: &str,
) -> Result<Option<Uuid>, String> {
    state
        .databases
        .set_postgres_pin(
            upgrade.tenant_id,
            &upgrade.workload_id,
            (&instance.version, image),
        )
        .await
        .map_err(|e| e.to_string())?;
    if let Some(standalone) = instance.standalone() {
        let mut changed = standalone.clone();
        changed.spec.image = image.to_owned();
        let entry = AuditEntry::new(
            None,
            "postgres.update",
            format!("postgres:{}", upgrade.workload_id),
        )
        .tenant(upgrade.tenant_id)
        .after(serde_json::json!({ "image": image, "upgrade": upgrade.id }));
        state
            .databases
            .update_postgres_instance(&changed, entry)
            .await
            .map_err(|e| e.to_string())?;
        state.runner_hub.notify();
        return Ok(None);
    }
    let Some((application, _, environment)) = instance.application() else {
        return Ok(None);
    };
    let deployment = crate::api::redeploy_environment(
        state,
        (upgrade.tenant_id, application),
        environment,
        "postgres-upgrade",
    )
    .await
    .map_err(|e| e.message().to_owned())?;
    Ok(Some(deployment))
}

/// Puts the old image back and ends the upgrade as rolled back.
async fn roll_back(
    state: &std::sync::Arc<AppState>,
    instance: &Instance,
    upgrade: PostgresUpgrade,
    reason: &str,
) -> Result<(), String> {
    let restored = roll_out(state, instance, &upgrade, &upgrade.from_image).await;
    let message = match restored {
        Ok(_) => format!("{reason}; the previous image runs again"),
        Err(error) => format!("{reason}; putting the previous image back failed too: {error}"),
    };
    finish(state, upgrade, "rolled_back", message).await
}

/// Replica 0 of the instance's container as its runner reports it.
async fn container(
    state: &AppState,
    upgrade: &PostgresUpgrade,
) -> Result<Option<crate::store::ContainerState>, String> {
    let list = match &upgrade.application {
        Some((id, _)) => state.runners.application_containers(*id).await,
        None => state.runners.standalone_containers(upgrade.tenant_id).await,
    }
    .map_err(|e| e.to_string())?;
    Ok(list
        .into_iter()
        .find(|c| c.workload_id == upgrade.workload_id && c.replica == 0))
}

/// Whether the new container runs; rolls back when it does not come up.
async fn verify(state: &std::sync::Arc<AppState>, upgrade: PostgresUpgrade) -> Result<(), String> {
    let now = crate::clock::now();
    let switched = upgrade.switched_at.unwrap_or(now);
    let since = now - switched;
    let failed_deployment = match (upgrade.deployment_id, &upgrade.application) {
        (Some(id), Some((application, _))) => state
            .hosting
            .app_deployment(*application, id)
            .await
            .map_err(|e| e.to_string())?
            .is_some_and(|d| d.status == crate::store::DeploymentStatus::Failed),
        _ => false,
    };
    let current = container(state, &upgrade).await?;
    let new = current
        .as_ref()
        .filter(|c| upgrade.old_fingerprint.as_deref() != Some(c.fingerprint.as_str()));
    let reason = if failed_deployment {
        Some("the deployment with the new image failed".to_owned())
    } else if let Some(c) =
        new.filter(|c| matches!(c.state.as_str(), "failed" | "exited" | "unhealthy"))
    {
        Some(format!(
            "the new container is {}{}",
            c.state,
            c.message
                .as_ref()
                .map_or_else(String::new, |m| format!(": {m}"))
        ))
    } else if since > time::Duration::try_from(SWITCH_TIMEOUT).unwrap_or(time::Duration::ZERO) {
        Some("the new container did not come up within 15 minutes".to_owned())
    } else {
        None
    };
    if let Some(reason) = reason {
        let Some(instance) = instance(state, &upgrade).await? else {
            return finish(state, upgrade, "failed", "the database no longer exists").await;
        };
        return roll_back(state, &instance, upgrade, &reason).await;
    }
    let settled = since >= time::Duration::try_from(SETTLE).unwrap_or(time::Duration::ZERO);
    if settled && new.is_some_and(|c| matches!(c.state.as_str(), "running" | "healthy")) {
        return finish(state, upgrade, "succeeded", "the new image runs").await;
    }
    Ok(())
}
