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
use crate::store::{AppDeployment, InstanceUpdate, RunnerStore, WorkflowInstance, WorkflowStep};

/// Largest params, output or event payload (JSON text).
pub const MAX_JSON: usize = 1 << 20;
/// Longest step name.
pub const MAX_STEP_NAME: usize = 256;
/// Most calls in flight per environment.
pub const MAX_CALLS: i64 = 8;
/// Default delay before a retry.
pub const RETRY_DELAY: time::Duration = time::Duration::seconds(10);
/// Shortest delay before a retry: a step's delay of 0 (or less) becomes this, so a retry is never
/// immediate (ADR-0087 addendum "Limits the engine enforces").
pub const MIN_RETRY_DELAY: time::Duration = time::Duration::seconds(1);
/// Longest delay between retries.
pub const MAX_RETRY_DELAY: time::Duration = time::Duration::hours(1);
/// Most retries of one step, whatever limit the step's own `retries` asks for.
pub const MAX_STEP_RETRIES: u32 = 100;
/// Most calls of one instance (since it was created, restarted or retried): an instance that
/// reached it ends `errored` with `invocation_limit` instead of being called again.
pub const MAX_INSTANCE_CALLS: u32 = 10_000;
/// Start of the error of an instance that answered `retry` for a step whose retries are used up.
pub const RETRIES_EXHAUSTED: &str = "retries_exhausted";
/// Start of the error of an instance that reached [`MAX_INSTANCE_CALLS`].
pub const INVOCATION_LIMIT: &str = "invocation_limit";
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

/// The delay before attempt `attempt + 1` (`attempt` ≥ 1 failed so far): `base` (at least
/// [`MIN_RETRY_DELAY`]) grown by `backoff`, at most [`MAX_RETRY_DELAY`].
#[must_use]
pub fn retry_delay(base: time::Duration, backoff: Backoff, attempt: u32) -> time::Duration {
    let attempt = attempt.max(1);
    let base = base.clamp(MIN_RETRY_DELAY, MAX_RETRY_DELAY);
    let delay = match backoff {
        Backoff::Constant => base,
        Backoff::Linear => base.saturating_mul(i32::try_from(attempt).unwrap_or(i32::MAX)),
        Backoff::Exponential => {
            base.saturating_mul(2_i32.saturating_pow(attempt.saturating_sub(1).min(30)))
        }
    };
    delay.clamp(MIN_RETRY_DELAY, MAX_RETRY_DELAY)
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
            calls: 0,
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
        if !begin(state.runners.as_ref(), &instance, now + hold, now)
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

/// Holds a due instance for a call until `until` and counts the call; an instance that was
/// called [`MAX_INSTANCE_CALLS`] times ends `errored` (`invocation_limit`) instead. Returns
/// whether the call may go ahead.
async fn begin(
    store: &dyn RunnerStore,
    instance: &WorkflowInstance,
    until: OffsetDateTime,
    now: OffsetDateTime,
) -> Result<bool, crate::store::StoreError> {
    if instance.calls >= MAX_INSTANCE_CALLS {
        // A last check that no call holds it (the update lets go of any lease).
        if !store.lease_instance(instance.id, until, now).await? {
            return Ok(false);
        }
        store
            .update_instance(
                instance.id,
                &InstanceUpdate {
                    status: "errored".into(),
                    error: Some(format!(
                        "{INVOCATION_LIMIT}: the instance was called {} times, the most one \
                         instance may be called; retry or restart it to go on",
                        instance.calls
                    )),
                    history: vec![
                        ("code", json!(INVOCATION_LIMIT)),
                        ("calls", json!(instance.calls)),
                        ("limit", json!(MAX_INSTANCE_CALLS)),
                    ],
                    ..InstanceUpdate::default()
                },
                now,
            )
            .await?;
        return Ok(false);
    }
    store.lease_instance(instance.id, until, now).await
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

/// Resumes what a leased instance waited for and builds the body of its call: its steps and the
/// body, or `None` when it goes on waiting without a call (woken by an event of another type).
async fn prepare(
    store: &dyn RunnerStore,
    instance: &WorkflowInstance,
    now: OffsetDateTime,
) -> Result<Option<(Vec<WorkflowStep>, Value)>, String> {
    let err = |e: crate::store::StoreError| e.to_string();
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
                        return Ok(None);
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
    Ok(Some((steps, body)))
}

/// One call of an instance, and what follows from its answer.
async fn run(
    state: &AppState,
    d: &AppDeployment,
    settings: &Workflow,
    instance: WorkflowInstance,
    timeout: Duration,
) -> Result<(), String> {
    let store = state.runners.as_ref();
    let Some((steps, body)) = prepare(store, &instance, crate::clock::now()).await? else {
        return Ok(());
    };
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
    let update = finish(store, &instance, settings, &steps, reply, now).await?;
    tracing::debug!(instance = %instance.id, status = update.status, "workflow call done");
    if update.status == "queued" && update.next_at.is_none_or(|at| at <= now) {
        state.runner_hub.kick();
    }
    Ok(())
}

/// Turns a call's answer (or why there is none) into the instance's new state and stores it.
async fn finish(
    store: &dyn RunnerStore,
    instance: &WorkflowInstance,
    settings: &Workflow,
    steps: &[WorkflowStep],
    reply: Result<Reply, String>,
    now: OffsetDateTime,
) -> Result<InstanceUpdate, String> {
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
        Ok(reply) => match apply(store, instance, settings, steps, reply, now).await {
            Ok(update) => update,
            Err(problem) => InstanceUpdate {
                status: "errored".into(),
                error: Some(problem),
                ..InstanceUpdate::default()
            },
        },
    };
    store
        .update_instance(instance.id, &update, now)
        .await
        .map_err(|e| e.to_string())?;
    Ok(update)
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
    store: &dyn RunnerStore,
    instance: &WorkflowInstance,
    settings: &Workflow,
    steps: &[WorkflowStep],
    reply: Reply,
    now: OffsetDateTime,
) -> Result<InstanceUpdate, String> {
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
    let mut finished = 0;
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
        finished += 1;
    }
    let running = |status: &str| InstanceUpdate {
        status: status.into(),
        next_at: Some(now),
        ..InstanceUpdate::default()
    };
    Ok(match reply.next {
        // An answer that finished nothing made no progress: the next call waits a moment.
        Next::Continue if finished == 0 => InstanceUpdate {
            status: "queued".into(),
            next_at: Some(now + MIN_RETRY_DELAY),
            ..InstanceUpdate::default()
        },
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
            retry(
                store,
                instance,
                settings,
                steps,
                (name, error, retries),
                now,
            )
            .await?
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

/// A step threw (ADR-0087 addendum "Limits the engine enforces"). The engine counts the
/// attempts: below the limit the step runs again after its delay (never at once); the attempt
/// that reaches it records the step as failed for good, and the next call throws its error in the
/// workflow, which may catch it. A `retry` for a step that failed for good ends the instance
/// (`retries_exhausted`), whatever the answer asks for.
async fn retry(
    store: &dyn RunnerStore,
    instance: &WorkflowInstance,
    settings: &Workflow,
    steps: &[WorkflowStep],
    (name, error, retries): (String, String, Retries),
    now: OffsetDateTime,
) -> Result<InstanceUpdate, String> {
    valid_name(&name)?;
    let error = crate::invoke::cut(&error, 4096);
    let limit = retries
        .limit
        .unwrap_or(settings.retries)
        .min(MAX_STEP_RETRIES);
    let previous = steps.iter().find(|s| s.name == name);
    match previous {
        Some(p) if p.status == "failed" && p.error.is_some() => {
            return Ok(InstanceUpdate {
                status: "errored".into(),
                error: Some(format!(
                    "{RETRIES_EXHAUSTED}: step {name:?} failed for good after {} attempts and \
                     was answered with retry again: {error}",
                    p.attempts
                )),
                step: Some(name),
                history: vec![
                    ("code", json!(RETRIES_EXHAUSTED)),
                    ("attempts", json!(p.attempts)),
                ],
                ..InstanceUpdate::default()
            });
        }
        Some(p) if p.status == "complete" => {
            return Err(format!(
                "step {name:?} finished already and cannot be retried"
            ));
        }
        _ => {}
    }
    let attempts = previous.map_or(0, |p| p.attempts) + 1;
    let exhausted = attempts > limit;
    store
        .record_step(
            instance.id,
            &WorkflowStep {
                seq: 0,
                name: name.clone(),
                status: "failed".into(),
                output: None,
                error: exhausted.then(|| error.clone()),
                attempts,
                started_at: now,
                finished_at: exhausted.then_some(now),
            },
        )
        .await
        .map_err(|e| match e {
            crate::store::StoreError::Conflict => {
                format!("more than {} steps", crate::store::WORKFLOW_MAX_STEPS)
            }
            other => other.to_string(),
        })?;
    if exhausted {
        // The step throws in the next call; the workflow may catch it.
        return Ok(InstanceUpdate {
            status: "queued".into(),
            next_at: Some(now),
            ..InstanceUpdate::default()
        });
    }
    let base = retries.delay_ms.map_or(RETRY_DELAY, |ms| {
        time::Duration::milliseconds(i64::try_from(ms).unwrap_or(i64::MAX))
    });
    let delay = retry_delay(base, retries.backoff, attempts);
    Ok(InstanceUpdate {
        status: "retrying".into(),
        next_at: Some(now + delay),
        error: Some(error),
        step: Some(name),
        history: vec![
            ("attempts", json!(attempts)),
            ("limit", json!(limit)),
            (
                "delay_ms",
                json!(i64::try_from(delay.whole_milliseconds()).unwrap_or(i64::MAX)),
            ),
        ],
        ..InstanceUpdate::default()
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
    fn a_retry_is_never_immediate() {
        let zero = time::Duration::ZERO;
        let second = time::Duration::SECOND;
        assert_eq!(retry_delay(zero, Backoff::Constant, 5), MIN_RETRY_DELAY);
        assert_eq!(retry_delay(zero, Backoff::Linear, 3), second * 3);
        assert_eq!(retry_delay(zero, Backoff::Exponential, 3), second * 4);
        assert_eq!(
            retry_delay(time::Duration::milliseconds(-5), Backoff::Constant, 1),
            MIN_RETRY_DELAY
        );
        assert_eq!(
            retry_delay(time::Duration::milliseconds(200), Backoff::Exponential, 1),
            MIN_RETRY_DELAY
        );
        // A delay far beyond the cap neither overflows nor exceeds it.
        let huge = time::Duration::milliseconds(i64::MAX);
        assert_eq!(retry_delay(huge, Backoff::Exponential, 30), MAX_RETRY_DELAY);
        assert_eq!(
            retry_delay(huge, Backoff::Linear, u32::MAX),
            MAX_RETRY_DELAY
        );
    }

    /// The settings of a workflow with `retries`.
    fn settings(retries: u32) -> Workflow {
        Workflow {
            entry: String::new(),
            schedules: Vec::new(),
            events: Vec::new(),
            api: false,
            retries,
            timeout_seconds: DEFAULT_TIMEOUT_SECONDS,
        }
    }

    async fn queued(store: &dyn RunnerStore, now: OffsetDateTime) -> Uuid {
        let id = Uuid::new_v4();
        store
            .create_instance(&WorkflowInstance {
                id,
                name: id.to_string(),
                tenant: Uuid::new_v4(),
                application: Uuid::new_v4(),
                environment: "production".into(),
                workflow: "checkout".into(),
                status: "queued".into(),
                params: "{}".into(),
                output: None,
                error: None,
                attempt: 0,
                next_at: Some(now),
                wait_step: None,
                wait_event: None,
                created_by: None,
                created_at: now,
                updated_at: now,
                finished_at: None,
                paused_at: None,
                lease_until: None,
                calls: 0,
            })
            .await
            .unwrap();
        id
    }

    /// Runs an instance through the engine on a virtual clock until it ends (or `most` calls),
    /// with `component` answering every call: each call happens exactly when the instance is due,
    /// so the gaps between calls are the delays the engine chose. Returns when and with which
    /// body the component was called.
    async fn drive(
        store: &dyn RunnerStore,
        (id, settings): (Uuid, &Workflow),
        mut now: OffsetDateTime,
        most: usize,
        mut component: impl FnMut(&Value) -> Value,
    ) -> Vec<(OffsetDateTime, Value)> {
        let mut calls = Vec::new();
        while calls.len() < most {
            let current = store.workflow_instance(id).await.unwrap().unwrap();
            if current.finished() {
                break;
            }
            now = now.max(
                current
                    .next_at
                    .expect("a running instance is due some time"),
            );
            let instance = store
                .due_instances(now, 64)
                .await
                .unwrap()
                .into_iter()
                .find(|i| i.id == id)
                .expect("due at next_at");
            if !begin(store, &instance, now + time::Duration::HOUR, now)
                .await
                .unwrap()
            {
                continue;
            }
            let (steps, body) = prepare(store, &instance, now).await.unwrap().unwrap();
            let reply: Reply = serde_json::from_value(component(&body)).unwrap();
            calls.push((now, body));
            finish(store, &instance, settings, &steps, Ok(reply), now)
                .await
                .unwrap();
        }
        calls
    }

    fn gaps(calls: &[(OffsetDateTime, Value)]) -> Vec<i64> {
        calls
            .windows(2)
            .map(|w| i64::try_from((w[1].0 - w[0].0).whole_milliseconds()).unwrap())
            .collect()
    }

    async fn history(store: &dyn RunnerStore, id: Uuid) -> Vec<(String, Option<String>, Value)> {
        store
            .workflow_history(id, 0, 500)
            .await
            .unwrap()
            .into_iter()
            .map(|e| {
                let detail = e
                    .detail
                    .map_or(Value::Null, |d| serde_json::from_str(&d).unwrap());
                (e.kind, e.step, detail)
            })
            .collect()
    }

    #[tokio::test]
    async fn a_component_that_always_answers_retry_ends_errored_after_the_limit() {
        let store = crate::store::workflow_test_store().await;
        let store: &dyn RunnerStore = &store;
        let start = crate::clock::now();
        let id = queued(store, start).await;
        let settings = settings(3);
        // The bug: once the retries were used up, every answer re-queued the instance at once.
        let calls = drive(store, (id, &settings), start, 100, |_| {
            json!({ "next": { "kind": "retry", "name": "pay", "error": "card declined",
                              "retries": { "limit": 3, "delay_ms": 2000 } } })
        })
        .await;
        // Four attempts (1 + 3 retries) after 2, 4 and 8 s; the call that would throw the
        // recorded error answers retry again and ends the instance.
        assert_eq!(calls.len(), 5);
        assert_eq!(gaps(&calls), [2000, 4000, 8000, 0]);
        assert_eq!(calls[3].1["steps"]["pay"], json!({ "attempts": 3 }));
        assert_eq!(
            calls[4].1["steps"]["pay"],
            json!({ "error": "card declined", "attempts": 4 })
        );
        let instance = store.workflow_instance(id).await.unwrap().unwrap();
        assert_eq!(instance.status, "errored");
        assert_eq!(instance.calls, 5);
        let error = instance.error.unwrap();
        assert!(
            error.starts_with("retries_exhausted: step \"pay\" failed for good after 4 attempts"),
            "{error}"
        );
        let steps = store.workflow_steps(id).await.unwrap();
        assert_eq!(steps.len(), 1);
        assert_eq!((steps[0].status.as_str(), steps[0].attempts), ("failed", 4));

        // The history shows each scheduled retry and why the instance ended.
        let entries = history(store, id).await;
        let retries: Vec<&Value> = entries
            .iter()
            .filter(|(kind, step, _)| kind == "retrying" && step.as_deref() == Some("pay"))
            .map(|(_, _, detail)| detail)
            .collect();
        assert_eq!(retries.len(), 3);
        assert_eq!(retries[0]["attempts"], 1);
        assert_eq!(retries[0]["limit"], 3);
        assert_eq!(retries[0]["delay_ms"], 2000);
        assert_eq!(retries[2]["delay_ms"], 8000);
        let (kind, step, detail) = entries.last().unwrap();
        assert_eq!((kind.as_str(), step.as_deref()), ("errored", Some("pay")));
        assert_eq!(detail["code"], "retries_exhausted");
        assert_eq!(detail["attempts"], 4);

        // A retry through the API runs the step again with fresh attempts and a fresh budget.
        let later = calls[4].0 + time::Duration::MINUTE;
        assert_eq!(
            store.retry_instance(id, later).await.unwrap(),
            crate::store::WorkflowRetry::Retried(1)
        );
        let instance = store.workflow_instance(id).await.unwrap().unwrap();
        assert_eq!((instance.status.as_str(), instance.calls), ("queued", 0));
        let again = drive(store, (id, &settings), later, 100, |body| {
            assert!(
                body["steps"]
                    .get("pay")
                    .is_none_or(|s| s.get("error").is_none())
            );
            json!({ "steps": [{ "name": "pay", "output": "paid" }],
                    "next": { "kind": "complete", "output": null } })
        })
        .await;
        assert_eq!(again.len(), 1);
        let instance = store.workflow_instance(id).await.unwrap().unwrap();
        assert_eq!(instance.status, "complete");
    }

    #[tokio::test]
    async fn retries_wait_at_least_a_second_and_the_step_limit_is_capped() {
        let store = crate::store::workflow_test_store().await;
        let store: &dyn RunnerStore = &store;
        let start = crate::clock::now();

        // No delay (or 0): one second, growing by the backoff; the workflow's limit applies.
        let id = queued(store, start).await;
        let calls = drive(store, (id, &settings(3)), start, 100, |_| {
            json!({ "next": { "kind": "retry", "name": "pay", "error": "x",
                              "retries": { "delay_ms": 0, "backoff": "constant" } } })
        })
        .await;
        assert_eq!(gaps(&calls), [1000, 1000, 1000, 0]);
        let instance = store.workflow_instance(id).await.unwrap().unwrap();
        assert!(instance.error.unwrap().starts_with("retries_exhausted"));

        // No retries of its own: the default delay of 10 s, exponential.
        let id = queued(store, start).await;
        let calls = drive(
            store,
            (id, &settings(2)),
            start,
            100,
            |_| json!({ "next": { "kind": "retry", "name": "pay", "error": "x" } }),
        )
        .await;
        assert_eq!(gaps(&calls), [10_000, 20_000, 0]);

        // A step asking for more retries than the engine allows gets MAX_STEP_RETRIES.
        let id = queued(store, start).await;
        let calls = drive(store, (id, &settings(3)), start, 1000, |_| {
            json!({ "next": { "kind": "retry", "name": "pay", "error": "x",
                              "retries": { "limit": 1_000_000, "delay_ms": 1, "backoff": "constant" } } })
        })
        .await;
        let most = usize::try_from(MAX_STEP_RETRIES).unwrap();
        assert_eq!(calls.len(), most + 2);
        assert!(gaps(&calls)[..most].iter().all(|&gap| gap == 1000));
        let instance = store.workflow_instance(id).await.unwrap().unwrap();
        assert_eq!(instance.status, "errored");
    }

    #[tokio::test]
    async fn a_workflow_may_still_catch_a_step_that_failed_for_good() {
        let store = crate::store::workflow_test_store().await;
        let store: &dyn RunnerStore = &store;
        let start = crate::clock::now();
        let id = queued(store, start).await;
        let calls = drive(store, (id, &settings(3)), start, 100, |body| {
            match body["steps"]["pay"].get("error") {
                // The SDK throws the recorded error at the step; the workflow catches it.
                Some(error) => json!({ "steps": [{ "name": "refund", "output": error }],
                                       "next": { "kind": "complete", "output": "refunded" } }),
                None => json!({ "next": { "kind": "retry", "name": "pay", "error": "declined",
                                          "retries": { "limit": 1, "delay_ms": 5000 } } }),
            }
        })
        .await;
        assert_eq!(gaps(&calls), [5000, 0]);
        let instance = store.workflow_instance(id).await.unwrap().unwrap();
        assert_eq!(instance.status, "complete");
        assert_eq!(instance.error, None);

        // A NonRetryableError (limit 0) throws in the next call; uncaught, the run fails.
        let id = queued(store, start).await;
        let calls = drive(store, (id, &settings(3)), start, 100, |body| {
            if body["steps"]["pay"].get("error").is_some() {
                json!({ "next": { "kind": "fail", "error": "declined" } })
            } else {
                json!({ "next": { "kind": "retry", "name": "pay", "error": "declined",
                                  "retries": { "limit": 0 } } })
            }
        })
        .await;
        assert_eq!(calls.len(), 2);
        let instance = store.workflow_instance(id).await.unwrap().unwrap();
        assert_eq!(
            (instance.status.as_str(), instance.error.as_deref()),
            ("errored", Some("declined"))
        );
    }

    #[tokio::test]
    async fn an_instance_is_called_at_most_max_instance_calls_times() {
        let store = crate::store::workflow_test_store().await;
        let store: &dyn RunnerStore = &store;
        let start = crate::clock::now();
        let id = queued(store, start).await;
        let limit = usize::try_from(MAX_INSTANCE_CALLS).unwrap();
        // A component that never gets anywhere: `continue` without finishing a step.
        let calls = drive(
            store,
            (id, &settings(3)),
            start,
            limit + 10,
            |_| json!({ "next": { "kind": "continue" } }),
        )
        .await;
        assert_eq!(calls.len(), limit);
        // Without progress the next call waits a second.
        assert!(gaps(&calls).iter().all(|&gap| gap == 1000));
        let instance = store.workflow_instance(id).await.unwrap().unwrap();
        assert_eq!(instance.status, "errored");
        let error = instance.error.unwrap();
        assert!(
            error.starts_with("invocation_limit: the instance was called 10000 times"),
            "{error}"
        );
        let (kind, _, detail) = history(store, id).await.pop().unwrap();
        assert_eq!(kind, "errored");
        assert_eq!(
            (&detail["code"], &detail["calls"], &detail["limit"]),
            (&json!("invocation_limit"), &json!(10_000), &json!(10_000))
        );
        // A restart starts the count again.
        let later = calls[limit - 1].0 + time::Duration::MINUTE;
        store.restart_instance(id, later).await.unwrap();
        let instance = store.workflow_instance(id).await.unwrap().unwrap();
        assert_eq!((instance.status.as_str(), instance.calls), ("queued", 0));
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
