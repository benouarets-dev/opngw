//! Isolates raised to the next memory class after their V8 heap ran out (ADR-0086 addendum
//! 2026-12-08, option A): an update must not leave an isolate in a restart loop. A restart for
//! `heap` raises the component's effective budget one class (128 → 256 → 512 MiB), at most two
//! classes above the manifest and never above the largest budget, and only when the runner has
//! the memory; otherwise the old generation keeps running (the runner restarts it with its
//! backoff) and the deployment carries the warning `isolate_memory_raise_failed`. workerd's abort
//! names no isolate, so every isolate of the host is raised (targeted raises need heap figures per
//! isolate, v0.2.1). One abort raises a host once, and a host is raised at most once in
//! [`HOST_WINDOW`]. The first raise mails the organization's owners (one mail for all components
//! of the abort); every raise and refusal is audited.

use opngw_core::manifest::{ISOLATE_MEMORY, isolate_budget, isolate_heap_class};
use opngw_core::workload::Workload;

use crate::api::AppState;
use crate::audit::AuditEntry;
use crate::hosting::DeploymentWarning;
use crate::store::{AppDeployment, ContainerState, IsolateRaise};

/// Classes an isolate is raised above its manifest's budget at most.
pub const MAX_STEPS: u32 = 2;

/// A host is raised at most once in this time (several aborts in a row raise once).
pub const HOST_WINDOW: std::time::Duration = std::time::Duration::from_secs(600);

/// The latest raise per isolate host: the abort it handled and when (this control plane's).
static HOSTS: std::sync::Mutex<
    std::collections::BTreeMap<String, (time::OffsetDateTime, std::time::Instant)>,
> = std::sync::Mutex::new(std::collections::BTreeMap::new());

/// Whether the abort at `at` of `host` may raise: the abort a raise of the host handled (its
/// other isolates), or any once [`HOST_WINDOW`] has passed since.
fn host_may_raise(host: &str, at: time::OffsetDateTime) -> bool {
    let hosts = HOSTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    hosts
        .get(host)
        .is_none_or(|(handled, when)| *handled == at || when.elapsed() >= HOST_WINDOW)
}

fn host_raised(host: &str, at: time::OffsetDateTime) {
    let mut hosts = HOSTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if hosts.get(host).is_none_or(|(handled, _)| *handled != at) {
        hosts.insert(host.to_owned(), (at, std::time::Instant::now()));
    }
}

/// What a restart for `heap` leads to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    /// The next class, `steps` above the manifest.
    Raise { memory_bytes: u64, steps: u32 },
    /// Not raised: `max_steps` or `max_memory`.
    Refuse(&'static str),
}

/// The raise of an isolate that runs with `budget` (effective), `steps` classes above its
/// manifest.
#[must_use]
pub fn decide(budget: u64, steps: u32) -> Decision {
    let next = isolate_heap_class(budget).saturating_mul(2);
    if steps >= MAX_STEPS {
        Decision::Refuse("max_steps")
    } else if next > *ISOLATE_MEMORY.end() {
        Decision::Refuse("max_memory")
    } else {
        Decision::Raise {
            memory_bytes: next,
            steps: steps + 1,
        }
    }
}

/// Gives the isolates of an environment their raised budgets (never less than the manifest's).
pub fn apply(raises: &[IsolateRaise], environment: &str, services: &mut [Workload]) {
    for r in raises
        .iter()
        .filter(|r| r.environment == environment && r.steps > 0)
    {
        for w in services
            .iter_mut()
            .filter(|w| w.component == r.component && w.isolate.is_some())
        {
            if r.memory_bytes > isolate_budget(w.memory_bytes) {
                w.memory_bytes = Some(r.memory_bytes);
            }
        }
    }
}

/// Raises the isolates of a live deployment whose host restarted for `heap` since the restart
/// handled last. Every isolate of the host is a candidate: workerd's abort names none.
///
/// # Errors
///
/// When the store cannot be read or written.
pub async fn check(
    state: &AppState,
    d: &AppDeployment,
    containers: &[ContainerState],
) -> Result<(), String> {
    let heap: Vec<(&Workload, time::OffsetDateTime, Option<String>)> = d
        .services
        .iter()
        .filter(|w| w.isolate.is_some())
        .filter_map(|w| {
            containers
                .iter()
                .filter(|c| c.node_id == d.node_id && c.workload_id == w.id)
                .filter_map(|c| {
                    c.restart
                        .as_ref()
                        .filter(|r| r.reason == "heap")
                        .map(|r| (r.at, c.isolate_host.clone()))
                })
                .max_by_key(|(at, _)| *at)
                .map(|(at, host)| (w, at, host))
        })
        .collect();
    if heap.is_empty() {
        return Ok(());
    }
    let raises = state
        .hosting
        .isolate_raises(d.application_id)
        .await
        .map_err(|e| e.to_string())?;
    // The components raised for the first time: one mail for all of them.
    let mut first = Vec::new();
    let mut applied = Vec::new();
    for (w, at, host) in heap {
        // Stored in milliseconds.
        let at = at
            .replace_nanosecond(at.nanosecond() / 1_000_000 * 1_000_000)
            .unwrap_or(at);
        let known = raises
            .iter()
            .find(|r| r.environment == d.environment && r.component == w.component);
        if known.is_some_and(|r| r.restarted_at >= at) {
            continue;
        }
        // The host's runner name and group: unique per runner.
        let host = format!("{}/{}", d.node_id, host.unwrap_or_default());
        if !host_may_raise(&host, at) {
            continue;
        }
        let steps = known.map_or(0, |r| r.steps);
        let budget = isolate_budget(w.memory_bytes);
        let decision = match decide(budget, steps) {
            Decision::Raise { memory_bytes, .. }
                if !crate::api::raise_fits(state, d, &w.component, memory_bytes)
                    .await
                    .map_err(|e| e.message().to_owned())? =>
            {
                Decision::Refuse("no_capacity")
            }
            decision => decision,
        };
        let raise = match decision {
            Decision::Raise {
                memory_bytes,
                steps,
            } => IsolateRaise {
                application_id: d.application_id,
                environment: d.environment.clone(),
                component: w.component.clone(),
                memory_bytes,
                steps,
                restarted_at: at,
                refused: None,
            },
            Decision::Refuse(reason) => IsolateRaise {
                memory_bytes: known.map_or(budget, |r| r.memory_bytes),
                steps,
                restarted_at: at,
                refused: Some(reason.to_owned()),
                application_id: d.application_id,
                environment: d.environment.clone(),
                component: w.component.clone(),
            },
        };
        record(state, d, &raise, budget).await?;
        host_raised(&host, at);
        if raise.refused.is_none() {
            if steps == 0 {
                first.push((raise.component.clone(), budget, raise.memory_bytes));
            }
            applied.push(raise);
        }
    }
    // The host's isolates take their raised budgets together: one new generation.
    apply_live(state, d, &applied).await?;
    if !first.is_empty() {
        mail_owners(state, d, &first).await;
    }
    Ok(())
}

async fn record(
    state: &AppState,
    d: &AppDeployment,
    raise: &IsolateRaise,
    budget: u64,
) -> Result<(), String> {
    let action = if raise.refused.is_some() {
        "application.isolate.memory_raise_failed"
    } else {
        "application.isolate.memory_raised"
    };
    let mut entry = AuditEntry::new(None, action, format!("application:{}", d.application_id))
        .after(serde_json::json!({
            "environment": raise.environment,
            "component": raise.component,
            "from_bytes": budget,
            "memory_bytes": raise.memory_bytes,
            "steps": raise.steps,
            "refused": raise.refused,
        }));
    entry.tenant_id = Some(d.tenant_id);
    entry.organization_id = state
        .store
        .tenant(d.tenant_id)
        .await
        .ok()
        .flatten()
        .map(|t| t.organization_id);
    tracing::warn!(
        event = action,
        application = %d.application_id,
        environment = raise.environment,
        component = raise.component,
        memory_mib = raise.memory_bytes >> 20,
        refused = raise.refused.as_deref(),
        "an isolate's V8 heap ran out"
    );
    state
        .hosting
        .record_isolate_raise(raise, entry)
        .await
        .map_err(|e| e.to_string())
}

/// The live version takes the raised budget at once: a new generation of the isolate's host.
async fn apply_live(
    state: &AppState,
    d: &AppDeployment,
    raised: &[IsolateRaise],
) -> Result<(), String> {
    let mut services = d.services.clone();
    apply(raised, &d.environment, &mut services);
    if services == d.services {
        return Ok(());
    }
    state
        .hosting
        .set_deployment_services(d.id, &services)
        .await
        .map_err(|e| e.to_string())?;
    let asleep = state
        .runners
        .scaled_environments()
        .await
        .map_err(|e| e.to_string())?
        .iter()
        .any(|s| {
            s.config.application == d.application_id
                && s.config.environment == d.environment
                && matches!(
                    s.state,
                    crate::store::ScaleState::Stopping | crate::store::ScaleState::Idle
                )
        });
    if !asleep {
        state
            .runners
            .assign(
                d.node_id,
                d.tenant_id,
                d.application_id,
                &d.environment,
                &services,
            )
            .await
            .map_err(|e| e.to_string())?;
        state.runner_hub.notify();
    }
    Ok(())
}

/// Tells the organization's owners about the first raise of components (one mail for a host's
/// isolates): component, budget before and effective budget.
async fn mail_owners(state: &AppState, d: &AppDeployment, raised: &[(String, u64, u64)]) {
    let Some(mail) = &state.mail else {
        return;
    };
    let Ok(Some(tenant)) = state.store.tenant(d.tenant_id).await else {
        return;
    };
    let Ok(members) = state.store.org_members(tenant.organization_id).await else {
        return;
    };
    let lines: Vec<String> = raised
        .iter()
        .map(|(component, from, to)| {
            format!(
                "components.{component}: {} MiB instead of {} MiB (set resources.memory: {}Mi \
                 to keep it)",
                to >> 20,
                from >> 20,
                to >> 20
            )
        })
        .collect();
    let subject = match raised {
        [(component, from, to)] => format!(
            "{component}: effective memory budget {} MiB instead of {} MiB",
            to >> 20,
            from >> 20
        ),
        _ => format!("{} isolates run with a larger memory budget", raised.len()),
    };
    let text = format!(
        "An isolate host of the environment {} aborted because an isolate reached its V8 heap \
         limit, and it was started again. So that it does not restart again and again, these \
         isolates now run with a larger effective memory budget:\n\n{}\n\nOnce billing by \
         budget applies, the effective budget counts.",
        d.environment,
        lines.join("\n")
    );
    for (user, role) in members {
        if role != crate::domain::OrgRole::Owner {
            continue;
        }
        // A full queue is logged by the mailer.
        let _queued = mail.send(crate::mail::Message {
            kind: "application.isolate.memory_raised",
            to: user.email,
            from_name: "opngw".to_owned(),
            subject: subject.clone(),
            html: format!(
                "<p>{}</p>",
                text.replace('&', "&amp;")
                    .replace('<', "&lt;")
                    .replace('>', "&gt;")
                    .replace("\n\n", "</p><p>")
            ),
            text: text.clone(),
        });
    }
}

/// The warnings of a deployment's raised or refused isolates.
#[must_use]
pub fn warnings(raises: &[IsolateRaise], environment: &str) -> Vec<DeploymentWarning> {
    raises
        .iter()
        .filter(|r| r.environment == environment)
        .filter_map(|r| {
            let base = isolate_heap_class(r.memory_bytes) >> r.steps;
            let (code, reason, message) = match r.refused.as_deref() {
                None if r.steps > 0 => (
                    "isolate_memory_raised",
                    "heap_exhausted",
                    format!(
                        "the isolate of components.{} reached its V8 heap limit; it runs with an \
                         effective budget of {} MiB instead of {} MiB (set resources.memory: \
                         {}Mi to keep it)",
                        r.component,
                        r.memory_bytes >> 20,
                        base >> 20,
                        r.memory_bytes >> 20
                    ),
                ),
                None => return None,
                Some(refused) => (
                    "isolate_memory_raise_failed",
                    match refused {
                        "max_steps" => "max_steps",
                        "max_memory" => "max_memory",
                        _ => "no_capacity",
                    },
                    format!(
                        "the isolate of components.{} reached its V8 heap limit again and was \
                         not raised above {} MiB ({}); reduce what it keeps in memory{}",
                        r.component,
                        r.memory_bytes >> 20,
                        match refused {
                            "max_steps" => "it is already two classes above its manifest",
                            "max_memory" => "it has the largest budget",
                            _ => "its runner has no memory for more",
                        },
                        if refused == "max_steps" {
                            " or set a larger resources.memory"
                        } else {
                            ""
                        }
                    ),
                ),
            };
            Some(DeploymentWarning {
                code,
                reason,
                directory: String::new(),
                hosts: Vec::new(),
                routes: Vec::new(),
                entries: vec![format!("component:{}", r.component)],
                message,
                suggested_memory: None,
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use uuid::Uuid;

    use super::*;

    #[test]
    fn a_heap_restart_raises_one_class_at_most_twice_and_to_512_mib() {
        assert_eq!(
            decide(128 << 20, 0),
            Decision::Raise {
                memory_bytes: 256 << 20,
                steps: 1
            }
        );
        assert_eq!(
            decide(256 << 20, 1),
            Decision::Raise {
                memory_bytes: 512 << 20,
                steps: 2
            }
        );
        assert_eq!(decide(512 << 20, 2), Decision::Refuse("max_steps"));
        assert_eq!(decide(512 << 20, 0), Decision::Refuse("max_memory"));
        // Below the smallest budget it counts as 128 MiB.
        assert_eq!(
            decide(64 << 20, 0),
            Decision::Raise {
                memory_bytes: 256 << 20,
                steps: 1
            }
        );
    }

    #[test]
    fn raised_budgets_apply_to_isolates_only_and_never_lower() {
        let raise = |memory: u64| IsolateRaise {
            application_id: Uuid::nil(),
            environment: "production".into(),
            component: "web".into(),
            memory_bytes: memory,
            steps: 1,
            restarted_at: time::OffsetDateTime::UNIX_EPOCH,
            refused: None,
        };
        let isolate = Workload {
            component: "web".into(),
            memory_bytes: None,
            isolate: Some(opngw_core::manifest::Isolate {
                main: opngw_core::manifest::ISOLATE_MAIN.into(),
                compatibility_date: "2026-12-01".into(),
                compatibility_flags: Vec::new(),
            }),
            ..Workload::default()
        };
        let container = Workload {
            isolate: None,
            ..isolate.clone()
        };
        let mut services = vec![isolate.clone(), container];
        apply(&[raise(256 << 20)], "production", &mut services);
        assert_eq!(services[0].memory_bytes, Some(256 << 20));
        assert_eq!(services[1].memory_bytes, None);
        // Another environment, or a manifest that asks for more, keeps its own.
        let mut other = vec![isolate.clone()];
        apply(&[raise(256 << 20)], "staging", &mut other);
        assert_eq!(other[0].memory_bytes, None);
        let mut more = vec![Workload {
            memory_bytes: Some(512 << 20),
            ..isolate
        }];
        apply(&[raise(256 << 20)], "production", &mut more);
        assert_eq!(more[0].memory_bytes, Some(512 << 20));
        // The warning tells the effective budget.
        let list = warnings(&[raise(256 << 20)], "production");
        assert_eq!(
            (list[0].code, list[0].reason),
            ("isolate_memory_raised", "heap_exhausted")
        );
        assert!(
            list[0].message.contains("256 MiB instead of 128 MiB"),
            "{}",
            list[0].message
        );
        let refused = IsolateRaise {
            refused: Some("no_capacity".into()),
            ..raise(256 << 20)
        };
        let list = warnings(&[refused], "production");
        assert_eq!(
            (list[0].code, list[0].reason),
            ("isolate_memory_raise_failed", "no_capacity")
        );
    }
}
