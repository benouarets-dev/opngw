//! The workflow engine (ADR-0087): durable instances of `kind: workflow` components. The engine
//! keeps every step's output, retry, sleep and event in the control plane and calls the
//! component (`POST /.opngw/v1/workflow`) only when there is work: each call replays the
//! recorded steps and answers with the steps it finished and what comes next.

use std::sync::Arc;
use std::time::Duration;

use opngw_core::manifest::{ComponentKind, Manifest, Workflow};
use serde::Deserialize;
use serde_json::{Map, Value, json};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::api::AppState;
use crate::store::{AppDeployment, InstanceUpdate, WorkflowInstance, WorkflowStep};

/// Largest params, output or event payload (JSON text).
pub const MAX_JSON: usize = 1 << 20;
/// Longest step name.
pub const MAX_STEP_NAME: usize = 256;
/// Most calls in flight per environment.
pub const MAX_CALLS: i64 = 8;
/// Default delay before a retry.
pub const RETRY_DELAY: time::Duration = time::Duration::seconds(10);
/// Longest delay between retries.
pub const MAX_RETRY_DELAY: time::Duration = time::Duration::hours(1);
/// Default timeout of `waitForEvent`.
pub const WAIT_TIMEOUT: time::Duration = time::Duration::hours(24);
/// Longest sleep.
pub const MAX_SLEEP: time::Duration = time::Duration::days(365);

/// How a step's delay grows between attempts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Backoff {
    Constant,
    Linear,
    #[default]
    Exponential,
}

/// The delay before attempt `attempt + 1` (`attempt` ≥ 1 failed so far).
#[must_use]
pub fn retry_delay(base: time::Duration, backoff: Backoff, attempt: u32) -> time::Duration {
    let attempt = attempt.max(1);
    let delay = match backoff {
        Backoff::Constant => base,
        Backoff::Linear => base * i32::try_from(attempt).unwrap_or(i32::MAX),
        Backoff::Exponential => base * 2_i32.saturating_pow(attempt.saturating_sub(1).min(30)),
    };
    delay.min(MAX_RETRY_DELAY)
}

/// A finished step in a call's answer.
#[derive(Debug, Deserialize)]
struct DoneStep {
    name: String,
    #[serde(default)]
    output: Value,
}

/// A step's own retry settings.
#[derive(Debug, Deserialize, Default)]
struct Retries {
    limit: Option<u32>,
    delay_ms: Option<u64>,
    #[serde(default)]
    backoff: Backoff,
}

/// What comes next after a call.
#[derive(Debug, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum Next {
    Continue,
    Sleep {
        name: String,
        until: String,
    },
    Wait {
        name: String,
        event: String,
        timeout_ms: Option<u64>,
    },
    Retry {
        name: String,
        error: String,
        #[serde(default)]
        retries: Retries,
    },
    Complete {
        #[serde(default)]
        output: Value,
    },
    Fail {
        error: String,
    },
}

/// A call's answer.
#[derive(Debug, Deserialize)]
struct Reply {
    #[serde(default)]
    steps: Vec<DoneStep>,
    next: Next,
}

/// Longest call of a workflow without a `workflow:` block (the manifest's default, 15 minutes).
const DEFAULT_TIMEOUT_SECONDS: u64 = 900;

/// The settings of a deployed workflow component; the defaults when it has no `workflow:` block
/// (a workflow started by cron or a workflow binding needs none).
fn workflow_settings(manifest: &Manifest, name: &str) -> Option<Workflow> {
    let component = manifest
        .components
        .iter()
        .find(|c| c.name == name && c.kind == ComponentKind::Workflow)?;
    Some(component.workflow.clone().unwrap_or_else(|| Workflow {
        entry: String::new(),
        schedules: Vec::new(),
        events: Vec::new(),
        api: false,
        retries: opngw_core::manifest::DEFAULT_WORKFLOW_RETRIES,
        timeout_seconds: DEFAULT_TIMEOUT_SECONDS,
    }))
}

/// Longest id code may give an instance (Cloudflare's limit).
pub const MAX_INSTANCE_NAME: usize = 100;

/// Whether `name` can be an instance's id (ADR-0091): 1–100 characters of `[A-Za-z0-9_-]`, not
/// starting with `-`.
#[must_use]
pub fn valid_instance_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_INSTANCE_NAME
        && !name.starts_with('-')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// An instance's status in Cloudflare Workflows' words (ADR-0091): `queued`, `running` (also
/// while retrying), `waiting` (sleeping or waiting for an event), `paused`, `waitingForPause`
/// (paused while a call holds it), `complete`, `errored` or `terminated`.
#[must_use]
pub fn public_status(instance: &WorkflowInstance, now: OffsetDateTime) -> &'static str {
    match instance.status.as_str() {
        "complete" => return "complete",
        "errored" => return "errored",
        "terminated" => return "terminated",
        _ => {}
    }
    if instance.paused_at.is_some() {
        return if instance.busy(now) {
            "waitingForPause"
        } else {
            "paused"
        };
    }
    match instance.status.as_str() {
        "queued" => "queued",
        "sleeping" | "waiting" => "waiting",
        _ => "running",
    }
}

/// Why an instance was not created.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CreateError {
    /// No such workflow, an invalid id or params too large.
    Invalid(String),
    /// The workflow already has an instance with that id.
    Exists,
    Internal(String),
}

impl std::fmt::Display for CreateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Invalid(message) | Self::Internal(message) => f.write_str(message),
            Self::Exists => f.write_str("an instance with this id exists"),
        }
    }
}

/// Starts an instance of `workflow` in the live deployment's environment, with the id `name`
/// when code gives one (ADR-0091).
///
/// # Errors
///
/// No such workflow, an invalid or taken id, params too large, or a store error.
pub async fn create(
    state: &AppState,
    d: &AppDeployment,
    (workflow, name): (&str, Option<&str>),
    params: &Value,
    created_by: Option<Uuid>,
) -> Result<Uuid, CreateError> {
    let manifest = opngw_core::manifest::parse(&d.manifest)
        .map_err(|_| CreateError::Invalid("the deployed manifest is invalid".into()))?;
    if !manifest
        .components
        .iter()
        .any(|c| c.name == workflow && c.kind == ComponentKind::Workflow)
    {
        return Err(CreateError::Invalid(format!(
            "no workflow {workflow:?} in the deployment"
        )));
    }
    if let Some(name) = name
        && !valid_instance_name(name)
    {
        return Err(CreateError::Invalid(format!(
            "an instance id has 1–{MAX_INSTANCE_NAME} characters of A–Z, a–z, 0–9, _ and -, not \
             starting with -"
        )));
    }
    let params = params.to_string();
    if params.len() > MAX_JSON {
        return Err(CreateError::Invalid("params are larger than 1 MiB".into()));
    }
    let now = crate::clock::now();
    let id = Uuid::new_v4();
    state
        .runners
        .create_instance(&WorkflowInstance {
            id,
            name: name.map_or_else(|| id.to_string(), str::to_owned),
            tenant: d.tenant_id,
            application: d.application_id,
            environment: d.environment.clone(),
            workflow: workflow.to_owned(),
            status: "queued".into(),
            params,
            output: None,
            error: None,
            attempt: 0,
            next_at: Some(now),
            wait_step: None,
            wait_event: None,
            created_by,
            created_at: now,
            updated_at: now,
            finished_at: None,
            paused_at: None,
            lease_until: None,
        })
        .await
        .map_err(|e| match e {
            crate::store::StoreError::Conflict => CreateError::Exists,
            e => CreateError::Internal(e.to_string()),
        })?;
    state.runner_hub.kick();
    Ok(id)
}

/// One pass: calls every instance that is due, at most [`MAX_CALLS`] per environment at once,
/// and forgets instances that ended more than 30 days ago.
///
/// # Errors
///
/// Returns the first store error.
pub async fn tick(state: &Arc<AppState>) -> Result<(), String> {
    let now = crate::clock::now();
    let due = state
        .runners
        .due_instances(now, 64)
        .await
        .map_err(|e| e.to_string())?;
    for instance in due {
        let busy = state
            .runners
            .leased_instances((instance.application, &instance.environment), now)
            .await
            .map_err(|e| e.to_string())?;
        if busy >= MAX_CALLS {
            continue;
        }
        let Some(d) = state
            .hosting
            .live_app_deployment(instance.application, &instance.environment)
            .await
            .map_err(|e| e.to_string())?
        else {
            continue;
        };
        let Ok(manifest) = opngw_core::manifest::parse(&d.manifest) else {
            continue;
        };
        let Some(settings) = workflow_settings(&manifest, &instance.workflow) else {
            state
                .runners
                .update_instance(
                    instance.id,
                    &InstanceUpdate {
                        status: "errored".into(),
                        error: Some("the workflow is no longer deployed".into()),
                        ..InstanceUpdate::default()
                    },
                    now,
                )
                .await
                .map_err(|e| e.to_string())?;
            continue;
        };
        let timeout = Duration::from_secs(settings.timeout_seconds);
        let hold = time::Duration::try_from(timeout).unwrap_or(time::Duration::HOUR)
            + crate::invoke::READY_LIMIT
            + time::Duration::minutes(1);
        if !state
            .runners
            .lease_instance(instance.id, now + hold, now)
            .await
            .map_err(|e| e.to_string())?
        {
            continue;
        }
        let state = Arc::clone(state);
        tokio::spawn(async move {
            if let Err(error) = run(&state, &d, &settings, instance, timeout).await {
                tracing::error!(error, "workflow call failed");
            }
        });
    }
    if now.minute() == 0 && now.second() < 3 {
        let _ = state
            .runners
            .prune_workflows(now - time::Duration::days(crate::store::WORKFLOW_HISTORY_DAYS))
            .await;
    }
    Ok(())
}

/// The step outputs a call replays.
fn replay(steps: &[WorkflowStep]) -> Map<String, Value> {
    let mut map = Map::new();
    for step in steps {
        let value = match step.status.as_str() {
            "complete" => {
                let output = step
                    .output
                    .as_deref()
                    .and_then(|o| serde_json::from_str(o).ok())
                    .unwrap_or(Value::Null);
                json!({ "output": output })
            }
            "failed" => match &step.error {
                // Retries left: run it again; the attempts so far are known.
                None => json!({ "attempts": step.attempts }),
                Some(error) => json!({ "error": error, "attempts": step.attempts }),
            },
            // Sleeping or waiting: not done yet; the call that resumes it records it first.
            _ => continue,
        };
        map.insert(step.name.clone(), value);
    }
    map
}

/// One call of an instance, and what follows from its answer.
#[allow(clippy::too_many_lines)]
async fn run(
    state: &AppState,
    d: &AppDeployment,
    settings: &Workflow,
    instance: WorkflowInstance,
    timeout: Duration,
) -> Result<(), String> {
    let store = &state.runners;
    let err = |e: crate::store::StoreError| e.to_string();
    let now = crate::clock::now();
    // Resume what the instance waited for.
    if let Some(name) = &instance.wait_step {
        let step = |status: &str, output: Option<String>, error: Option<String>| WorkflowStep {
            seq: 0,
            name: name.clone(),
            status: status.into(),
            output,
            error,
            attempts: 1,
            started_at: instance.updated_at,
            finished_at: Some(now),
        };
        match instance.status.as_str() {
            "sleeping" => store
                .record_step(instance.id, &step("complete", Some("null".into()), None))
                .await
                .map_err(err)?,
            "waiting" => {
                let kind = instance.wait_event.clone().unwrap_or_default();
                match store
                    .take_event(instance.id, &kind, now)
                    .await
                    .map_err(err)?
                {
                    Some(payload) => store
                        .record_step(instance.id, &step("complete", Some(payload), None))
                        .await
                        .map_err(err)?,
                    None if instance.next_at.is_some_and(|n| n <= now) => store
                        .record_step(instance.id, &step("failed", None, Some("timeout".into())))
                        .await
                        .map_err(err)?,
                    None => {
                        // Woken too early (an event of another type): keep waiting.
                        store
                            .update_instance(
                                instance.id,
                                &InstanceUpdate {
                                    status: "waiting".into(),
                                    next_at: instance.next_at,
                                    attempt: instance.attempt,
                                    wait_step: instance.wait_step.clone(),
                                    wait_event: instance.wait_event.clone(),
                                    ..InstanceUpdate::default()
                                },
                                now,
                            )
                            .await
                            .map_err(err)?;
                        return Ok(());
                    }
                }
            }
            _ => {}
        }
    }
    let steps = store.workflow_steps(instance.id).await.map_err(err)?;
    let params: Value = serde_json::from_str(&instance.params).unwrap_or(Value::Null);
    let body = json!({
        "version": 1,
        "workflow": instance.workflow,
        "instance": {
            "id": instance.name,
            "params": params,
            "created_at": crate::clock::format(instance.created_at),
        },
        "steps": replay(&steps),
    });
    let answer = crate::invoke::call(
        state,
        d,
        &instance.workflow,
        (crate::invoke::WORKFLOW, body.to_string().into_bytes()),
        timeout,
    )
    .await;
    let now = crate::clock::now();
    let call = serde_json::json!({
        "duration_ms": answer.duration_ms,
        "http_status": answer.status,
        "error": answer.problem(),
    });
    if let Err(e) = store
        .record_history(instance.id, now, ("call", None), Some(&call))
        .await
    {
        tracing::warn!(error = %e, "cannot record a workflow call");
    }
    let reply = if answer.ok() {
        serde_json::from_slice::<Reply>(&answer.body).map_err(|e| format!("invalid answer: {e}"))
    } else {
        Err(answer.problem().unwrap_or_default())
    };
    let update = match reply {
        Err(problem) => {
            // The call failed: retried like a step, with the workflow's limit.
            let attempt = instance.attempt + 1;
            if attempt > settings.retries {
                InstanceUpdate {
                    status: "errored".into(),
                    attempt,
                    error: Some(problem),
                    ..InstanceUpdate::default()
                }
            } else {
                InstanceUpdate {
                    status: "retrying".into(),
                    next_at: Some(now + retry_delay(RETRY_DELAY, Backoff::Exponential, attempt)),
                    attempt,
                    error: Some(problem),
                    ..InstanceUpdate::default()
                }
            }
        }
        Ok(reply) => match apply(state, &instance, settings, &steps, reply, now).await {
            Ok(update) => update,
            Err(problem) => InstanceUpdate {
                status: "errored".into(),
                error: Some(problem),
                ..InstanceUpdate::default()
            },
        },
    };
    tracing::debug!(instance = %instance.id, status = update.status, "workflow call done");
    store
        .update_instance(instance.id, &update, now)
        .await
        .map_err(err)?;
    if update.status == "queued" {
        state.runner_hub.kick();
    }
    Ok(())
}

fn valid_name(name: &str) -> Result<(), String> {
    if name.is_empty() || name.len() > MAX_STEP_NAME {
        return Err(format!("step names have 1–{MAX_STEP_NAME} characters"));
    }
    Ok(())
}

/// Records the finished steps of an answer and turns `next` into the instance's new state.
#[allow(clippy::too_many_lines)]
async fn apply(
    state: &AppState,
    instance: &WorkflowInstance,
    settings: &Workflow,
    steps: &[WorkflowStep],
    reply: Reply,
    now: OffsetDateTime,
) -> Result<InstanceUpdate, String> {
    let store = &state.runners;
    let step = |name: &str, status: &str| WorkflowStep {
        seq: 0,
        name: name.to_owned(),
        status: status.into(),
        output: None,
        error: None,
        attempts: steps
            .iter()
            .find(|s| s.name == name)
            .map_or(0, |s| s.attempts)
            + 1,
        started_at: now,
        finished_at: None,
    };
    for done in reply.steps {
        valid_name(&done.name)?;
        if steps
            .iter()
            .any(|s| s.name == done.name && s.status == "complete")
        {
            continue;
        }
        let output = done.output.to_string();
        if output.len() > MAX_JSON {
            return Err(format!(
                "the output of step {} is larger than 1 MiB",
                done.name
            ));
        }
        store
            .record_step(
                instance.id,
                &WorkflowStep {
                    output: Some(output),
                    finished_at: Some(now),
                    ..step(&done.name, "complete")
                },
            )
            .await
            .map_err(|e| match e {
                crate::store::StoreError::Conflict => {
                    format!("more than {} steps", crate::store::WORKFLOW_MAX_STEPS)
                }
                other => other.to_string(),
            })?;
    }
    let running = |status: &str| InstanceUpdate {
        status: status.into(),
        next_at: Some(now),
        ..InstanceUpdate::default()
    };
    Ok(match reply.next {
        Next::Continue => running("queued"),
        Next::Sleep { name, until } => {
            valid_name(&name)?;
            let until = crate::clock::parse(&until)
                .map_err(|_| format!("sleep {name}: until is not an RFC 3339 time"))?
                .clamp(now, now + MAX_SLEEP);
            store
                .record_step(instance.id, &step(&name, "sleeping"))
                .await
                .map_err(|e| e.to_string())?;
            InstanceUpdate {
                status: "sleeping".into(),
                next_at: Some(until),
                wait_step: Some(name),
                ..InstanceUpdate::default()
            }
        }
        Next::Wait {
            name,
            event,
            timeout_ms,
        } => {
            valid_name(&name)?;
            if event.is_empty() || event.len() > MAX_STEP_NAME {
                return Err(format!("wait {name}: an event type of 1–256 characters"));
            }
            let timeout = timeout_ms.map_or(WAIT_TIMEOUT, |ms| {
                time::Duration::milliseconds(i64::try_from(ms).unwrap_or(i64::MAX)).min(MAX_SLEEP)
            });
            // An event that came first is taken at once.
            if let Some(payload) = store
                .take_event(instance.id, &event, now)
                .await
                .map_err(|e| e.to_string())?
            {
                store
                    .record_step(
                        instance.id,
                        &WorkflowStep {
                            output: Some(payload),
                            finished_at: Some(now),
                            ..step(&name, "complete")
                        },
                    )
                    .await
                    .map_err(|e| e.to_string())?;
                return Ok(running("queued"));
            }
            store
                .record_step(instance.id, &step(&name, "waiting"))
                .await
                .map_err(|e| e.to_string())?;
            InstanceUpdate {
                status: "waiting".into(),
                next_at: Some(now + timeout),
                wait_step: Some(name),
                wait_event: Some(event),
                ..InstanceUpdate::default()
            }
        }
        Next::Retry {
            name,
            error,
            retries,
        } => {
            valid_name(&name)?;
            let failed = step(&name, "failed");
            let limit = retries.limit.unwrap_or(settings.retries);
            let exhausted = failed.attempts > limit;
            store
                .record_step(
                    instance.id,
                    &WorkflowStep {
                        error: exhausted.then(|| crate::invoke::cut(&error, 4096)),
                        finished_at: exhausted.then_some(now),
                        ..failed.clone()
                    },
                )
                .await
                .map_err(|e| e.to_string())?;
            if exhausted {
                // The step throws in the next call; the workflow may catch it.
                running("queued")
            } else {
                let base = retries.delay_ms.map_or(RETRY_DELAY, |ms| {
                    time::Duration::milliseconds(i64::try_from(ms).unwrap_or(i64::MAX))
                });
                InstanceUpdate {
                    status: "retrying".into(),
                    next_at: Some(now + retry_delay(base, retries.backoff, failed.attempts)),
                    error: Some(crate::invoke::cut(&error, 4096)),
                    ..InstanceUpdate::default()
                }
            }
        }
        Next::Complete { output } => {
            let output = output.to_string();
            if output.len() > MAX_JSON {
                return Err("the output is larger than 1 MiB".into());
            }
            InstanceUpdate {
                status: "complete".into(),
                output: Some(output),
                ..InstanceUpdate::default()
            }
        }
        Next::Fail { error } => InstanceUpdate {
            status: "errored".into(),
            error: Some(crate::invoke::cut(&error, 4096)),
            ..InstanceUpdate::default()
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn delays_grow_by_backoff_up_to_an_hour() {
        let base = time::Duration::seconds(10);
        assert_eq!(retry_delay(base, Backoff::Exponential, 1), base);
        assert_eq!(retry_delay(base, Backoff::Exponential, 3), base * 4);
        assert_eq!(retry_delay(base, Backoff::Linear, 3), base * 3);
        assert_eq!(retry_delay(base, Backoff::Constant, 7), base);
        assert_eq!(retry_delay(base, Backoff::Exponential, 40), MAX_RETRY_DELAY);
    }

    #[test]
    fn calls_replay_finished_and_failed_steps() {
        let at = OffsetDateTime::UNIX_EPOCH;
        let step =
            |name: &str, status: &str, output: Option<&str>, error: Option<&str>| WorkflowStep {
                seq: 1,
                name: name.into(),
                status: status.into(),
                output: output.map(Into::into),
                error: error.map(Into::into),
                attempts: 2,
                started_at: at,
                finished_at: None,
            };
        let map = replay(&[
            step("reserve", "complete", Some("{\"id\":7}"), None),
            step("pay", "failed", None, None),
            step("ship", "failed", None, Some("no stock")),
            step("cool-off", "sleeping", None, None),
        ]);
        assert_eq!(map["reserve"], json!({ "output": { "id": 7 } }));
        assert_eq!(map["pay"], json!({ "attempts": 2 }));
        assert_eq!(map["ship"], json!({ "error": "no stock", "attempts": 2 }));
        assert!(!map.contains_key("cool-off"));
    }

    #[test]
    fn answers_name_what_comes_next() {
        let reply: Reply = serde_json::from_str(
            r#"{"steps":[{"name":"a","output":1}],"next":{"kind":"retry","name":"b","error":"x","retries":{"limit":2,"backoff":"linear"}}}"#,
        )
        .unwrap();
        assert_eq!(reply.steps.len(), 1);
        assert!(
            matches!(reply.next, Next::Retry { ref retries, .. } if retries.limit == Some(2) && retries.backoff == Backoff::Linear)
        );
        let reply: Reply = serde_json::from_str(r#"{"next":{"kind":"complete"}}"#).unwrap();
        assert!(matches!(
            reply.next,
            Next::Complete {
                output: Value::Null
            }
        ));
        assert!(serde_json::from_str::<Reply>(r#"{"next":{"kind":"explode"}}"#).is_err());
    }
}
