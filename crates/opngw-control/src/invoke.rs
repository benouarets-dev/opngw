//! Invocations (ADR-0087): the control plane calls a component of a live deployment through its
//! runner, for a cron fire or a workflow step. It makes the component run first — demand for a
//! component that runs only on demand, a wake for a participant of a sleeping environment —,
//! waits for a ready instance, sends the call and lets the component sleep again afterwards.

use std::time::Duration;

use opngw_core::workload::Workload;
use opngw_proto::runner::Invocation;
use uuid::Uuid;

use crate::api::AppState;
use crate::store::{AppDeployment, ScaleState};

/// Path of a cron fire.
pub const SCHEDULED: &str = "/.opngw/v1/scheduled";
/// Path of a workflow call.
pub const WORKFLOW: &str = "/.opngw/v1/workflow";
/// Largest body in either direction.
pub const MAX_BODY: usize = 1 << 20;
/// How long a call waits for a ready instance.
pub const READY_LIMIT: time::Duration = time::Duration::minutes(2);
/// How long an on-demand component keeps running after a call, so the next one finds it.
pub const LINGER: time::Duration = time::Duration::seconds(30);
/// How often the readiness of the target is checked while waiting.
const POLL: Duration = Duration::from_millis(250);

/// What came back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Answer {
    /// The HTTP status; `None` without an answer.
    pub status: Option<u16>,
    pub body: Vec<u8>,
    /// Why there is no (good) answer: `not_ready`, `not_running`, `timeout`, `unreachable…`,
    /// `runner_unsupported`, …
    pub error: Option<String>,
    pub duration_ms: u64,
}

impl Answer {
    fn failed(error: impl Into<String>, started: std::time::Instant) -> Self {
        Self {
            status: None,
            body: Vec::new(),
            error: Some(error.into()),
            duration_ms: elapsed_ms(started),
        }
    }

    /// A 2xx answer.
    #[must_use]
    pub fn ok(&self) -> bool {
        self.error.is_none() && self.status.is_some_and(|s| (200..300).contains(&s))
    }

    /// The error or the status and the start of the body, at most 4 KiB, for the history.
    #[must_use]
    pub fn problem(&self) -> Option<String> {
        if self.ok() {
            return None;
        }
        let text = match (&self.error, self.status) {
            (Some(error), _) => error.clone(),
            (None, Some(status)) => format!(
                "status {status}: {}",
                String::from_utf8_lossy(&self.body[..self.body.len().min(2048)])
            ),
            (None, None) => "no answer".to_owned(),
        };
        Some(cut(&text, 4096))
    }
}

fn elapsed_ms(started: std::time::Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}

/// `text` cut to at most `max` bytes on a character boundary.
#[must_use]
pub fn cut(text: &str, max: usize) -> String {
    if text.len() <= max {
        return text.to_owned();
    }
    let mut end = max;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    text[..end].to_owned()
}

/// Whether one of the workload's instances can take a call: healthy, or running without a
/// readiness check (the scale-to-zero rule, ADR-0085).
fn ready(
    d: &AppDeployment,
    workload: &Workload,
    containers: &[crate::store::ContainerState],
) -> bool {
    containers.iter().any(|c| {
        c.node_id == d.node_id
            && c.workload_id == workload.id
            && match c.state.as_str() {
                "healthy" => true,
                "running" => workload.health.is_none(),
                _ => false,
            }
    })
}

/// Calls `component` of the live deployment `d` with `path` and `body`, waiting at most
/// `timeout` for its answer (plus up to [`READY_LIMIT`] for it to start).
pub async fn call(
    state: &AppState,
    d: &AppDeployment,
    component: &str,
    (path, body): (&str, Vec<u8>),
    timeout: Duration,
) -> Answer {
    let started = std::time::Instant::now();
    let Some(workload) = d.services.iter().find(|w| w.component == component) else {
        return Answer::failed(format!("component {component} is not deployed"), started);
    };
    let (application, environment) = (d.application_id, d.environment.as_str());
    let token = match token(state, application, environment).await {
        Ok(token) => token,
        Err(e) => return Answer::failed(e, started),
    };
    // Make it run.
    let on_demand = state
        .runners
        .on_demand((application, environment, component))
        .await
        .unwrap_or(false);
    let span = time::Duration::try_from(timeout).unwrap_or(time::Duration::HOUR) + READY_LIMIT;
    let scaled = state
        .runners
        .scaled_environments()
        .await
        .unwrap_or_default()
        .into_iter()
        .find(|s| s.config.application == application && s.config.environment == environment);
    if on_demand {
        match state
            .runners
            .demand(
                (application, environment, component),
                crate::clock::now() + span,
            )
            .await
        {
            Ok(Some(_)) => state.runner_hub.notify(),
            Ok(None) => {}
            Err(e) => return Answer::failed(e.to_string(), started),
        }
    }
    if let Some(scaled) = &scaled {
        let _ = state
            .runners
            .count_invocation((application, environment), 1)
            .await;
        if scaled.config.participants.iter().any(|p| p == component)
            && matches!(scaled.state, ScaleState::Idle | ScaleState::Stopping)
            && let Err(e) = crate::scale::wake_for_invocation(state, application, environment).await
        {
            tracing::warn!(%application, environment, error = e, "cannot wake for an invocation");
        }
    }
    let answer = send(state, d, workload, (path, body, &token), timeout, started).await;
    if scaled.is_some() {
        let _ = state
            .runners
            .count_invocation((application, environment), -1)
            .await;
    }
    if on_demand {
        let _ = state
            .runners
            .release_demand(
                (application, environment, component),
                crate::clock::now() + LINGER,
            )
            .await;
    }
    answer
}

async fn send(
    state: &AppState,
    d: &AppDeployment,
    workload: &Workload,
    (path, body, token): (&str, Vec<u8>, &str),
    timeout: Duration,
    started: std::time::Instant,
) -> Answer {
    let deadline = started + Duration::try_from(READY_LIMIT).unwrap_or(Duration::from_secs(120));
    loop {
        let containers = state
            .runners
            .application_containers(d.application_id)
            .await
            .unwrap_or_default();
        if ready(d, workload, &containers) {
            break;
        }
        if std::time::Instant::now() >= deadline {
            return Answer::failed("not_ready", started);
        }
        state.runner_hub.kick();
        tokio::time::sleep(POLL).await;
    }
    let invocation = Invocation {
        id: String::new(),
        workload: workload.id.clone(),
        path: path.to_owned(),
        body,
        timeout_ms: u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX),
        token: token.to_owned(),
    };
    match state
        .runner_hub
        .invoke(d.node_id, invocation, timeout + Duration::from_secs(10))
        .await
    {
        Ok(answer) => Answer {
            status: u16::try_from(answer.status).ok().filter(|s| *s != 0),
            body: answer.body,
            error: Some(answer.error).filter(|e| !e.is_empty()),
            duration_ms: elapsed_ms(started),
        },
        Err(e) if e.contains("takes no") => Answer::failed("runner_unsupported", started),
        Err(e) => Answer::failed(e, started),
    }
}

/// The environment's invocation token.
async fn token(state: &AppState, application: Uuid, environment: &str) -> Result<String, String> {
    let vault = state
        .vault
        .as_ref()
        .ok_or("no vault for the invocation token")?;
    crate::hosting::open_stored(
        state,
        vault,
        application,
        environment,
        crate::hosting::INVOCATION_TOKEN,
    )
    .await
    .map_err(|e| format!("no invocation token: {e:?}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn answers_tell_what_went_wrong() {
        let ok = Answer {
            status: Some(204),
            body: Vec::new(),
            error: None,
            duration_ms: 3,
        };
        assert!(ok.ok());
        assert_eq!(ok.problem(), None);
        let failed = Answer {
            status: Some(500),
            body: "boom".repeat(2000).into_bytes(),
            error: None,
            duration_ms: 3,
        };
        assert!(!failed.ok());
        let problem = failed.problem().unwrap();
        assert!(problem.starts_with("status 500: boomboom"));
        assert!(problem.len() <= 4096);
        assert_eq!(cut("äöü", 3), "ä");
    }
}
