//! Cron triggers on demand (ADR-0087). The hosting loop calls [`tick`] every pass: it records
//! which components of live deployments run only on demand, ends demand that has passed, and
//! fires the cron triggers that are due — once per minute and trigger across control planes,
//! catching up at most [`CATCH_UP`] after a pause.

use std::sync::Arc;
use std::time::Duration;

use opngw_core::cron::Schedule;
use opngw_core::manifest::{ComponentKind, Manifest};
use time::OffsetDateTime;

use crate::api::AppState;
use crate::store::{AppDeployment, CronFire, CronOutcome};

/// The oldest missed fire that still runs.
pub const CATCH_UP: u32 = 5;
/// The longest a fire of a component other than a workflow may take.
pub const FIRE_TIMEOUT: Duration = Duration::from_mins(15);

/// The components of a manifest that run only on demand: its workflows.
#[must_use]
pub fn on_demand(manifest: &Manifest) -> Vec<String> {
    manifest
        .components
        .iter()
        .filter(|c| c.kind == ComponentKind::Workflow)
        .map(|c| c.name.clone())
        .collect()
}

/// The fires due in the minute of `now`: component, expression and the minute, for triggers whose
/// newest matching minute lies after `after` (the deployment's start, or a fire recorded before).
#[must_use]
pub fn due(
    manifest: &Manifest,
    after: OffsetDateTime,
    now: OffsetDateTime,
) -> Vec<(String, String, OffsetDateTime)> {
    let mut out = Vec::new();
    let (after, now) = (after.unix_timestamp(), now.unix_timestamp());
    for component in &manifest.components {
        for expression in &component.cron {
            let Some(schedule) = Schedule::parse(expression) else {
                continue;
            };
            if let Some(minute) = schedule.latest(after, now, CATCH_UP)
                && let Ok(at) = OffsetDateTime::from_unix_timestamp(minute)
            {
                out.push((component.name.clone(), expression.clone(), at));
            }
        }
    }
    out
}

/// One pass: on-demand components, expired demand, due fires.
///
/// # Errors
///
/// Returns the first store error.
pub async fn tick(state: &Arc<AppState>) -> Result<(), String> {
    let now = crate::clock::now();
    for node in state
        .runners
        .expire_demand(now)
        .await
        .map_err(|e| e.to_string())?
    {
        tracing::debug!(%node, "on-demand components stopped");
        state.runner_hub.notify();
    }
    let live = state
        .hosting
        .live_app_deployments()
        .await
        .map_err(|e| e.to_string())?;
    let rolling = state
        .hosting
        .active_app_deployments()
        .await
        .map_err(|e| e.to_string())?;
    // A rollout runs every component, also the workflows a live version had let go of: their
    // demand rows would keep them out of the runner's assignment and the rollout would wait
    // for them forever.
    for d in &rolling {
        if state
            .runners
            .set_on_demand((d.application_id, &d.environment, d.node_id), &[])
            .await
            .map_err(|e| e.to_string())?
        {
            state
                .runners
                .bump_assignment(d.node_id)
                .await
                .map_err(|e| e.to_string())?;
            state.runner_hub.notify();
        }
    }
    let active: std::collections::BTreeSet<(uuid::Uuid, String)> = rolling
        .into_iter()
        .map(|d| (d.application_id, d.environment))
        .collect();
    for d in live {
        let Ok(manifest) = opngw_core::manifest::parse(&d.manifest) else {
            continue;
        };
        // A rollout runs every component (it proves the version starts); afterwards workflows
        // leave the runner until they have work.
        if !active.contains(&(d.application_id, d.environment.clone())) {
            let components = on_demand(&manifest);
            if state
                .runners
                .set_on_demand((d.application_id, &d.environment, d.node_id), &components)
                .await
                .map_err(|e| e.to_string())?
            {
                state
                    .runners
                    .bump_assignment(d.node_id)
                    .await
                    .map_err(|e| e.to_string())?;
                state.runner_hub.notify();
            }
        }
        for (component, cron, minute) in due(&manifest, d.updated_at, now) {
            let fire = CronFire {
                tenant: d.tenant_id,
                application: d.application_id,
                environment: d.environment.clone(),
                component,
                cron,
                scheduled_at: minute,
            };
            if state
                .runners
                .claim_cron_fire(&fire, now)
                .await
                .map_err(|e| e.to_string())?
            {
                let state = Arc::clone(state);
                let (d, manifest) = (d.clone(), manifest.clone());
                tokio::spawn(async move { fire_now(&state, &d, &manifest, fire).await });
            }
        }
    }
    Ok(())
}

/// Delivers one fire: a workflow component starts an instance, any other gets
/// `POST /.opngw/v1/scheduled`.
async fn fire_now(state: &AppState, d: &AppDeployment, manifest: &Manifest, fire: CronFire) {
    let scheduled_ms = fire.scheduled_at.unix_timestamp() * 1000;
    let component = manifest
        .components
        .iter()
        .find(|c| c.name == fire.component);
    let workflow = component.and_then(|c| c.workflow.as_ref());
    let outcome = if component.is_some_and(|c| c.kind == ComponentKind::Workflow) {
        let params = serde_json::json!({ "cron": fire.cron, "scheduled_time": scheduled_ms });
        match crate::workflows::create(state, d, (&fire.component, None), &params, None).await {
            Ok(instance) => CronOutcome {
                succeeded: true,
                http_status: None,
                duration_ms: 0,
                error: None,
                instance: Some(instance),
            },
            Err(e) => CronOutcome {
                succeeded: false,
                http_status: None,
                duration_ms: 0,
                error: Some(crate::invoke::cut(&e.to_string(), 4096)),
                instance: None,
            },
        }
    } else {
        let body = serde_json::json!({ "cron": fire.cron, "scheduled_time": scheduled_ms });
        let timeout = workflow.map_or(FIRE_TIMEOUT, |w| Duration::from_secs(w.timeout_seconds));
        let answer = crate::invoke::call(
            state,
            d,
            &fire.component,
            (crate::invoke::SCHEDULED, body.to_string().into_bytes()),
            timeout,
        )
        .await;
        CronOutcome {
            succeeded: answer.ok(),
            http_status: answer.status,
            duration_ms: answer.duration_ms,
            error: answer.problem(),
            instance: None,
        }
    };
    if outcome.succeeded {
        tracing::info!(application = %fire.application, environment = fire.environment, component = fire.component, cron = fire.cron, "cron fire delivered");
    } else {
        tracing::warn!(application = %fire.application, environment = fire.environment, component = fire.component, cron = fire.cron, error = outcome.error, "cron fire failed");
    }
    if let Err(e) = state
        .runners
        .finish_cron_fire(&fire, &outcome, crate::clock::now())
        .await
    {
        tracing::error!(error = %e, "cannot record a cron fire");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MANIFEST: &str = "version: 1\nname: shop\ncomponents:\n  api:\n    kind: api\n    image: api\n    port: 8080\n    triggers:\n      cron: ['*/15 * * * *', '0 3 * * *']\n  jobs:\n    kind: workflow\n    image: jobs\n    port: 8080\n    workflow: { api: true }\n";

    fn at(text: &str) -> OffsetDateTime {
        OffsetDateTime::parse(text, &time::format_description::well_known::Rfc3339).unwrap()
    }

    #[test]
    fn fires_are_due_in_their_minute_and_caught_up_briefly() {
        let manifest = opngw_core::manifest::parse(MANIFEST).unwrap();
        assert_eq!(on_demand(&manifest), ["jobs"]);
        let deployed = at("2026-12-04T02:00:00Z");
        let due_at = |now: &str| {
            due(&manifest, deployed, at(now))
                .into_iter()
                .map(|(c, e, m)| {
                    format!("{c} {e} {}", m.unix_timestamp() - deployed.unix_timestamp())
                })
                .collect::<Vec<_>>()
        };
        assert_eq!(
            due_at("2026-12-04T03:00:30Z"),
            ["api */15 * * * * 3600", "api 0 3 * * * 3600"]
        );
        // Four minutes late: still fired; six minutes late: skipped.
        assert_eq!(
            due_at("2026-12-04T03:04:10Z"),
            ["api */15 * * * * 3600", "api 0 3 * * * 3600"]
        );
        assert_eq!(due_at("2026-12-04T03:06:10Z").len(), 0);
        // Nothing before the deployment.
        let early = due(
            &manifest,
            at("2026-12-04T03:00:00Z"),
            at("2026-12-04T03:00:30Z"),
        );
        assert_eq!(early.len(), 0);
    }
}
