//! Scale to zero for containers (ADR-0085): environments whose manifest turns it on stop their
//! sleeping components after an idle period and start them again when a gateway holds a request
//! for one of them.
//!
//! Gateways report activity and ask for wakes over the sync API; the hosting loop calls [`tick`]
//! every pass and leaves the participants out of the runner's assignment while an environment is
//! idle.

use std::collections::BTreeSet;

use opngw_core::manifest::Manifest;
use opngw_core::workload::Workload;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::api::AppState;
use crate::store::{AppDeployment, ContainerState, EnvironmentScale, ScaleConfig, ScaleState};

/// How long the containers of a stopping environment keep running after their pools went empty,
/// so requests in flight finish.
pub const STOP_GRACE: time::Duration = time::Duration::seconds(10);
/// A woken environment whose components are not ready after this counts as running again (its
/// idle period starts over); the gateway has answered its held requests with 503 long before.
pub const START_LIMIT: time::Duration = time::Duration::minutes(5);

/// The services of an environment while it is idle: everything but the participants, except
/// that participating isolates stay, marked asleep, so their warm host keeps them loaded and a
/// wake needs no new generation (ADR-0086, warm isolate hosts), and participating containers
/// that host Durable Object classes stay, marked asleep, so the runner runs none of their
/// replicas but can start their class host for an alarm or an object event (ADR-0121 §2).
#[must_use]
pub fn while_idle(services: &[Workload], participants: &[String]) -> Vec<Workload> {
    services
        .iter()
        .filter_map(|w| {
            if !participants.contains(&w.component) {
                Some(w.clone())
            } else if w.isolate.is_some() || crate::provision::hosts_classes(w) {
                Some(Workload {
                    asleep: true,
                    ..w.clone()
                })
            } else {
                None
            }
        })
        .collect()
}

/// The scale-to-zero configuration of an environment in a deployed manifest.
#[must_use]
pub fn configuration(d: &AppDeployment, manifest: &Manifest) -> Option<ScaleConfig> {
    let environment = manifest
        .environments
        .iter()
        .find(|e| e.name == d.environment)?;
    let settings = environment.scale_to_zero.as_ref()?;
    let mut participants: Vec<String> = manifest
        .components
        .iter()
        .filter(|c| c.sleeps())
        .map(|c| c.name.clone())
        .collect();
    participants.sort();
    if participants.is_empty() {
        return None;
    }
    Some(ScaleConfig {
        application: d.application_id,
        environment: d.environment.clone(),
        tenant: d.tenant_id,
        node: d.node_id,
        participants,
        idle_seconds: settings.idle_seconds,
    })
}

/// Whether every participant has a ready container (reported healthy, or running without a
/// readiness check).
fn participants_ready(
    d: &AppDeployment,
    participants: &[String],
    containers: &[ContainerState],
) -> bool {
    participants.iter().all(|component| {
        let Some(workload) = d.services.iter().find(|w| &w.component == component) else {
            return true;
        };
        containers.iter().any(|c| {
            c.node_id == d.node_id
                && c.workload_id == workload.id
                && match c.state.as_str() {
                    "healthy" => true,
                    "running" => workload.health.is_none(),
                    _ => false,
                }
        })
    })
}

/// How long an environment woken only for invocations stays awake after the last one ended
/// (ADR-0087).
pub const INVOCATION_LINGER: time::Duration = time::Duration::seconds(30);

/// Whether an environment woken for invocations may sleep again: none runs, no request arrived
/// since the wake, and the linger after the last one passed.
#[must_use]
pub fn invocations_done(scale: &EnvironmentScale, now: OffsetDateTime) -> bool {
    scale.woken_for.as_deref() == Some("invocation")
        && scale.invocations == 0
        && scale
            .last_activity_at
            .is_none_or(|a| scale.woken_at.is_some_and(|w| a <= w))
        && now
            - scale
                .invoked_at
                .map_or(scale.changed_at, |i| i.max(scale.changed_at))
            >= INVOCATION_LINGER
}

/// What to do with a `running` environment at `now`.
#[must_use]
pub fn idle_elapsed(scale: &EnvironmentScale, now: OffsetDateTime) -> bool {
    let last = scale
        .last_activity_at
        .map_or(scale.changed_at, |a| a.max(scale.changed_at));
    now - last
        >= time::Duration::seconds(i64::try_from(scale.config.idle_seconds).unwrap_or(i64::MAX))
}

/// The environment and pool name a gateway knows a participant by.
fn pools(scale: &EnvironmentScale) -> impl Iterator<Item = String> + '_ {
    scale.config.participants.iter().map(|component| {
        crate::hosting::pool_name(
            scale.config.application,
            &scale.config.environment,
            component,
        )
    })
}

/// The environment a participant's pool belongs to.
#[must_use]
pub fn by_pool<'a>(rows: &'a [EnvironmentScale], pool: &str) -> Option<&'a EnvironmentScale> {
    rows.iter().find(|row| pools(row).any(|p| p == pool))
}

async fn assign(state: &AppState, d: &AppDeployment, workloads: &[Workload]) -> Result<(), String> {
    state
        .runners
        .assign(
            d.node_id,
            d.tenant_id,
            d.application_id,
            &d.environment,
            workloads,
        )
        .await
        .map_err(|e| e.to_string())?;
    state.runner_hub.notify();
    Ok(())
}

/// One pass over the environments with scale to zero: records their configuration from the live
/// deployments and moves them through their states.
///
/// # Errors
///
/// Returns the first store error.
pub async fn tick(state: &AppState) -> Result<(), String> {
    let now = crate::clock::now();
    let rows = state
        .runners
        .scaled_environments()
        .await
        .map_err(|e| e.to_string())?;
    let live = state
        .hosting
        .live_app_deployments()
        .await
        .map_err(|e| e.to_string())?;
    let active: BTreeSet<(Uuid, String)> = state
        .hosting
        .active_app_deployments()
        .await
        .map_err(|e| e.to_string())?
        .into_iter()
        .map(|d| (d.application_id, d.environment))
        .collect();
    let mut seen = BTreeSet::new();
    for d in &live {
        let key = (d.application_id, d.environment.clone());
        let row = rows.iter().find(|r| {
            r.config.application == d.application_id && r.config.environment == d.environment
        });
        let config = opngw_core::manifest::parse(&d.manifest)
            .ok()
            .and_then(|m| configuration(d, &m));
        let Some(config) = config else {
            if let Some(row) = row {
                // Turned off: everything runs again.
                if matches!(row.state, ScaleState::Idle | ScaleState::Starting)
                    && !active.contains(&key)
                {
                    assign(state, d, &d.services).await?;
                }
                state
                    .runners
                    .remove_scale(d.application_id, &d.environment)
                    .await
                    .map_err(|e| e.to_string())?;
                tracing::info!(application = %d.application_id, environment = d.environment, "scale to zero turned off");
            }
            continue;
        };
        seen.insert(key.clone());
        if row.is_none_or(|r| r.config != config) {
            state
                .runners
                .configure_scale(&config, now)
                .await
                .map_err(|e| e.to_string())?;
        }
        let Some(row) = row else { continue };
        if active.contains(&key) {
            // A rollout runs every component; the idle period starts when it is done.
            if row.state != ScaleState::Running {
                state
                    .runners
                    .force_running(d.application_id, &d.environment, now)
                    .await
                    .map_err(|e| e.to_string())?;
            }
            continue;
        }
        step(state, d, row, now).await?;
    }
    for row in rows
        .iter()
        .filter(|r| !seen.contains(&(r.config.application, r.config.environment.clone())))
    {
        state
            .runners
            .remove_scale(row.config.application, &row.config.environment)
            .await
            .map_err(|e| e.to_string())?;
    }
    Ok(())
}

async fn step(
    state: &AppState,
    d: &AppDeployment,
    row: &EnvironmentScale,
    now: OffsetDateTime,
) -> Result<(), String> {
    let (application, environment) = (d.application_id, d.environment.as_str());
    let transition = |from, to| async move {
        state
            .runners
            .transition_scale(application, environment, from, to, now)
            .await
            .map_err(|e| e.to_string())
    };
    match row.state {
        ScaleState::Running => {
            // An invocation in flight keeps the environment awake (ADR-0087).
            if row.invocations == 0
                && (idle_elapsed(row, now) || invocations_done(row, now))
                && transition(ScaleState::Running, ScaleState::Stopping).await?
            {
                tracing::info!(%application, environment, "environment idle, stopping");
            }
        }
        ScaleState::Stopping => {
            if now - row.changed_at >= STOP_GRACE
                && transition(ScaleState::Stopping, ScaleState::Idle).await?
            {
                assign(state, d, &while_idle(&d.services, &row.config.participants)).await?;
                tracing::info!(%application, environment, "environment asleep");
            }
        }
        ScaleState::Idle => {}
        ScaleState::Starting => {
            let containers = state
                .runners
                .application_containers(application)
                .await
                .map_err(|e| e.to_string())?;
            if participants_ready(d, &row.config.participants, &containers) {
                if transition(ScaleState::Starting, ScaleState::Running).await? {
                    let ms = row.woken_at.map(|w| (now - w).whole_milliseconds());
                    tracing::info!(%application, environment, cold_start_ms = ms, "environment woken");
                }
            } else if now - row.changed_at >= START_LIMIT
                && transition(ScaleState::Starting, ScaleState::Running).await?
            {
                tracing::warn!(%application, environment, "woken environment did not become ready");
            }
        }
    }
    Ok(())
}

/// How a wake request ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Wake {
    /// The environment starts (or was starting or running already).
    Started(ScaleState),
    /// No environment with scale to zero has this pool.
    Unknown,
}

/// Wakes the environment of a participant's pool (a gateway holds a request for it).
///
/// # Errors
///
/// Returns store errors.
pub async fn wake(state: &AppState, pool: &str) -> Result<Wake, String> {
    let rows = state
        .runners
        .scaled_environments()
        .await
        .map_err(|e| e.to_string())?;
    let Some(row) = by_pool(&rows, pool) else {
        return Ok(Wake::Unknown);
    };
    wake_row(state, row, "request").await
}

/// Wakes an environment for an invocation of one of its components (ADR-0087); it sleeps again
/// soon after its invocations end unless a request arrives meanwhile.
///
/// # Errors
///
/// Returns store errors.
pub async fn wake_for_invocation(
    state: &AppState,
    application: Uuid,
    environment: &str,
) -> Result<Wake, String> {
    let rows = state
        .runners
        .scaled_environments()
        .await
        .map_err(|e| e.to_string())?;
    let Some(row) = rows
        .iter()
        .find(|r| r.config.application == application && r.config.environment == environment)
    else {
        return Ok(Wake::Unknown);
    };
    wake_row(state, row, "invocation").await
}

async fn wake_row(state: &AppState, row: &EnvironmentScale, reason: &str) -> Result<Wake, String> {
    let (application, environment) = (row.config.application, row.config.environment.as_str());
    let now = crate::clock::now();
    if matches!(row.state, ScaleState::Idle | ScaleState::Stopping) {
        state
            .runners
            .set_woken_for((application, environment), reason)
            .await
            .map_err(|e| e.to_string())?;
    }
    match row.state {
        ScaleState::Idle => {
            if state
                .runners
                .transition_scale(
                    application,
                    environment,
                    ScaleState::Idle,
                    ScaleState::Starting,
                    now,
                )
                .await
                .map_err(|e| e.to_string())?
            {
                let d = state
                    .hosting
                    .live_app_deployment(application, environment)
                    .await
                    .map_err(|e| e.to_string())?;
                if let Some(d) = d {
                    assign(state, &d, &d.services).await?;
                }
                // Sleeping isolates are loaded and reported ready: the next pass routes them
                // without waiting for the runner (ADR-0086, warm isolate hosts).
                state.runner_hub.kick();
                tracing::info!(%application, environment, reason, "waking environment");
            }
        }
        ScaleState::Stopping => {
            state
                .runners
                .transition_scale(
                    application,
                    environment,
                    ScaleState::Stopping,
                    ScaleState::Running,
                    now,
                )
                .await
                .map_err(|e| e.to_string())?;
            if reason == "request" {
                state
                    .runners
                    .record_activity(application, environment, now)
                    .await
                    .map_err(|e| e.to_string())?;
            }
            state.runner_hub.kick();
        }
        ScaleState::Running | ScaleState::Starting => {}
    }
    Ok(Wake::Started(match row.state {
        ScaleState::Idle => ScaleState::Starting,
        ScaleState::Stopping => ScaleState::Running,
        other => other,
    }))
}

/// Records gateway activity: pool name and the time of its newest request.
///
/// # Errors
///
/// Returns store errors.
pub async fn activity(state: &AppState, pools: &[(String, OffsetDateTime)]) -> Result<(), String> {
    if pools.is_empty() {
        return Ok(());
    }
    let rows = state
        .runners
        .scaled_environments()
        .await
        .map_err(|e| e.to_string())?;
    for (pool, at) in pools {
        if let Some(row) = by_pool(&rows, pool) {
            state
                .runners
                .record_activity(row.config.application, &row.config.environment, *at)
                .await
                .map_err(|e| e.to_string())?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn deployment(manifest: &str) -> AppDeployment {
        let services = ["web", "api"]
            .into_iter()
            .map(|component| Workload {
                id: format!("w-{component}"),
                component: component.into(),
                ..Workload::default()
            })
            .collect();
        AppDeployment {
            id: Uuid::nil(),
            tenant_id: Uuid::from_u128(1),
            application_id: Uuid::from_u128(2),
            environment: "preview".into(),
            manifest: manifest.into(),
            commit_sha: None,
            images: std::collections::BTreeMap::new(),
            releases: Vec::new(),
            services,
            node_id: Uuid::from_u128(3),
            status: crate::store::DeploymentStatus::Succeeded,
            message: None,
            created_by: None,
            created_at: OffsetDateTime::UNIX_EPOCH,
            updated_at: OffsetDateTime::UNIX_EPOCH,
        }
    }

    const MANIFEST: &str = "version: 1\nname: shop\ncomponents:\n  web:\n    kind: application\n    image: web\n    port: 3000\n    routes:\n      - { host: shop.example.com, access: { public: true } }\n  api:\n    kind: worker\n    image: api\nenvironments:\n  production: {}\n  preview:\n    pull_requests: true\n    scale_to_zero: { idle: 5m }\n";

    fn scale(state: ScaleState) -> EnvironmentScale {
        let d = deployment(MANIFEST);
        let manifest = opngw_core::manifest::parse(MANIFEST).expect("valid");
        EnvironmentScale {
            config: configuration(&d, &manifest).expect("enabled"),
            state,
            last_activity_at: None,
            changed_at: OffsetDateTime::UNIX_EPOCH,
            woken_at: None,
            cold_starts: 0,
            last_cold_start_ms: None,
            woken_for: None,
            invocations: 0,
            invoked_at: None,
        }
    }

    #[test]
    fn the_configuration_comes_from_the_environment_of_the_deployment() {
        let manifest = opngw_core::manifest::parse(MANIFEST).expect("valid");
        let mut d = deployment(MANIFEST);
        let config = configuration(&d, &manifest).expect("preview sleeps");
        assert_eq!(config.participants, ["web"]);
        assert_eq!(config.idle_seconds, 300);
        assert_eq!(config.node, d.node_id);
        d.environment = "production".into();
        assert_eq!(configuration(&d, &manifest), None);
    }

    #[test]
    fn idle_environments_keep_only_what_does_not_sleep() {
        let mut d = deployment(MANIFEST);
        let kept = while_idle(&d.services, &["web".to_owned()]);
        assert_eq!(kept.len(), 1);
        assert_eq!(kept[0].component, "api");
        assert!(!kept[0].asleep);
        // A sleeping isolate stays loaded in its warm host (ADR-0086).
        d.services[0].isolate = Some(opngw_core::manifest::Isolate {
            main: "index.js".into(),
            compatibility_date: "2026-11-01".into(),
            compatibility_flags: Vec::new(),
        });
        let kept = while_idle(&d.services, &["web".to_owned()]);
        assert_eq!(kept.len(), 2);
        assert_eq!((kept[0].component.as_str(), kept[0].asleep), ("web", true));
        assert_eq!((kept[1].component.as_str(), kept[1].asleep), ("api", false));
        // A container that hosts classes stays for its class host (ADR-0121 §2); one whose
        // bindings only use the classes of others does not.
        d.services[0].isolate = None;
        d.services[0].env.insert(
            "OPNGW_BINDINGS".into(),
            r#"{"counters":{"kind":"durable_object","class_name":"Counter","component":"web","runtime":"container"}}"#.into(),
        );
        let kept = while_idle(&d.services, &["web".to_owned()]);
        assert_eq!(kept.len(), 2);
        assert_eq!((kept[0].component.as_str(), kept[0].asleep), ("web", true));
        d.services[0].component = "worker".into();
        let kept = while_idle(&d.services, &["worker".to_owned()]);
        assert_eq!(kept.len(), 1);
        assert_eq!(kept[0].component, "api");
    }

    #[test]
    fn the_idle_period_counts_from_the_newest_request_or_change() {
        let mut row = scale(ScaleState::Running);
        let start = OffsetDateTime::UNIX_EPOCH;
        assert!(!idle_elapsed(&row, start + time::Duration::minutes(4)));
        assert!(idle_elapsed(&row, start + time::Duration::minutes(5)));
        row.last_activity_at = Some(start + time::Duration::minutes(3));
        assert!(!idle_elapsed(&row, start + time::Duration::minutes(5)));
        assert!(idle_elapsed(&row, start + time::Duration::minutes(8)));
    }

    #[test]
    fn an_environment_woken_for_invocations_sleeps_soon_after_them() {
        let start = OffsetDateTime::UNIX_EPOCH;
        let mut row = scale(ScaleState::Running);
        row.woken_for = Some("invocation".into());
        row.woken_at = Some(start);
        row.invocations = 1;
        assert!(!invocations_done(&row, start + time::Duration::minutes(1)));
        row.invocations = 0;
        row.invoked_at = Some(start + time::Duration::seconds(40));
        assert!(!invocations_done(&row, start + time::Duration::seconds(60)));
        assert!(invocations_done(&row, start + time::Duration::seconds(70)));
        // A request since the wake makes it an ordinary wake.
        row.last_activity_at = Some(start + time::Duration::seconds(5));
        assert!(!invocations_done(&row, start + time::Duration::seconds(70)));
        row.last_activity_at = None;
        row.woken_for = Some("request".into());
        assert!(!invocations_done(&row, start + time::Duration::seconds(70)));
    }

    #[test]
    fn pools_lead_to_their_environment() {
        let rows = [scale(ScaleState::Idle)];
        let pool = crate::hosting::pool_name(Uuid::from_u128(2), "preview", "web");
        assert!(by_pool(&rows, &pool).is_some());
        let other = crate::hosting::pool_name(Uuid::from_u128(2), "preview", "api");
        assert!(by_pool(&rows, &other).is_none());
    }

    #[test]
    fn a_woken_environment_runs_once_every_participant_is_ready() {
        let d = deployment(MANIFEST);
        let container = |workload: &str, state: &str| ContainerState {
            node_id: d.node_id,
            workload_id: workload.into(),
            replica: 0,
            state: state.into(),
            fingerprint: String::new(),
            address: Some("10.0.0.1:30000".into()),
            exit_code: None,
            message: None,
            restart: None,
            isolate_host: None,
            heap: None,
            updated_at: OffsetDateTime::UNIX_EPOCH,
        };
        let web = ["web".to_owned()];
        assert!(!participants_ready(
            &d,
            &web,
            &[container("w-web", "starting")]
        ));
        assert!(participants_ready(
            &d,
            &web,
            &[container("w-web", "running")]
        ));
        assert!(!participants_ready(
            &d,
            &web,
            &[container("w-api", "running")]
        ));
    }
}
