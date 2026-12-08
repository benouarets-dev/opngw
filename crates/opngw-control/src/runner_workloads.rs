//! Placement by the kinds of workload a runner runs (`RuntimeInfo.workloads`, ADR-0169 addendum,
//! B2): a runner whose engine runs only some of them (containerd runs applications only, for now)
//! gets only what it runs. A runner that has reported no list (an agent from before the field, or
//! none reported yet) runs everything, as the Docker Engine does.

use std::collections::{BTreeMap, BTreeSet};

use axum::http::StatusCode;
use serde::Serialize;
use uuid::Uuid;

use crate::api::ApiError;
use crate::store::RunnerRuntime;

/// Containers of an application's components (`api`, `application`, `worker`, `workflow`).
pub const APPLICATIONS: &str = "applications";
/// Class and object hosts of Durable Object classes in containers (ADR-0121).
pub const CLASS_HOSTS: &str = "class-hosts";
/// One-off container jobs of the control plane, such as the Stream transcoder.
pub const CONTAINER_JOBS: &str = "container-jobs";
/// PostgreSQL instances opngw runs (components with `postgres: true`, managed databases).
pub const POSTGRES: &str = "postgres";
/// Isolate components in workerd (ADR-0086).
pub const ISOLATES: &str = "isolates";
/// Browser sessions (headless Chromium, `kind: browser`).
pub const BROWSER: &str = "browser";
/// Containers of Durable Objects (Wrangler's `containers`, ADR-0136 §2).
pub const DURABLE_CONTAINERS: &str = "durable-containers";
/// Image builds of a deployment's components.
pub const BUILDS: &str = "builds";

/// Every kind, in the order a refusal names the first missing one.
pub const ALL: [&str; 8] = [
    APPLICATIONS,
    POSTGRES,
    ISOLATES,
    CLASS_HOSTS,
    DURABLE_CONTAINERS,
    BROWSER,
    BUILDS,
    CONTAINER_JOBS,
];

/// The reported list, known words only; empty when the runner sent none.
#[must_use]
pub fn known(reported: Vec<String>) -> Vec<String> {
    let mut words: Vec<String> = reported
        .into_iter()
        .filter(|w| ALL.contains(&w.as_str()))
        .collect();
    words.sort();
    words.dedup();
    words
}

/// What `runtime` lacks of `needed`, in the order of [`ALL`]. No runtime, or an empty list, lacks
/// nothing.
#[must_use]
pub fn missing(
    runtime: Option<&RunnerRuntime>,
    needed: &BTreeSet<&'static str>,
) -> Vec<&'static str> {
    let Some(reported) = runtime.map(|r| &r.workloads).filter(|w| !w.is_empty()) else {
        return Vec::new();
    };
    ALL.iter()
        .copied()
        .filter(|w| needed.contains(w) && !reported.iter().any(|r| r == w))
        .collect()
}

/// The runtimes of all runners by node.
///
/// # Errors
///
/// The store's.
pub async fn runtimes(
    runners: &dyn crate::store::RunnerStore,
) -> crate::store::StoreResult<BTreeMap<Uuid, RunnerRuntime>> {
    Ok(runners
        .runner_runtimes()
        .await?
        .into_iter()
        .map(|r| (r.node_id, r))
        .collect())
}

/// What an application environment's deployment needs its runner to run.
#[must_use]
pub fn needed(manifest: &opngw_core::manifest::Manifest, builds: bool) -> BTreeSet<&'static str> {
    use opngw_core::manifest::{ComponentKind, ResourceKind};
    let mut needed = BTreeSet::new();
    for c in &manifest.components {
        if c.kind == ComponentKind::Isolate {
            needed.insert(ISOLATES);
        } else if c.postgres {
            needed.insert(POSTGRES);
        } else {
            needed.insert(APPLICATIONS);
        }
        if c.env.contains_key("OPNGW_CONTAINERS") {
            needed.insert(DURABLE_CONTAINERS);
        }
    }
    if !manifest.class_host_components().is_empty() {
        needed.insert(CLASS_HOSTS);
    }
    // A PostgreSQL resource opngw runs is a container on the environment's runner.
    if manifest
        .resources
        .values()
        .any(opngw_core::manifest::ResourceSpec::runs_postgres)
    {
        needed.insert(POSTGRES);
    }
    if manifest
        .resources
        .values()
        .any(|r| r.kind == ResourceKind::Browser)
    {
        needed.insert(BROWSER);
    }
    if builds {
        needed.insert(BUILDS);
    }
    needed
}

/// A runner that lacks a kind the workload needs (`diagnostics` of `409 no_runner_capacity`).
#[derive(Debug, Clone, Serialize, utoipa::ToSchema)]
pub struct Lacking {
    pub runner: Uuid,
    pub runner_name: String,
    /// The kinds it does not run, of those needed.
    pub missing: Vec<String>,
}

/// `409 no_runner_capacity` with the reason `missing_feature: <kind>`: no runner that runs every
/// kind the workload needs. `lacking` are the runners left out for it.
#[must_use]
pub fn refusal(lacking: &[Lacking]) -> ApiError {
    let first = ALL
        .iter()
        .find(|w| lacking.iter().any(|l| l.missing.iter().any(|m| m == *w)))
        .copied()
        .unwrap_or(APPLICATIONS);
    let reason = format!("missing_feature: {first}");
    let names: Vec<&str> = lacking.iter().map(|l| l.runner_name.as_str()).collect();
    ApiError::new(
        StatusCode::CONFLICT,
        "no_runner_capacity",
        format!(
            "{reason}: no approved runner runs {first} (left out: {}); add a runner with the \
             Docker Engine, or one whose engine runs {first}",
            names.join(", ")
        ),
    )
    .with_diagnostics(serde_json::json!({ "reason": reason, "runners": lacking }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn runtime(words: &[&str]) -> RunnerRuntime {
        RunnerRuntime {
            node_id: Uuid::nil(),
            engine: "containerd".into(),
            sandboxes: Vec::new(),
            workloads: words.iter().map(|w| (*w).to_owned()).collect(),
            runsc_version: None,
            probed_at: None,
            verified_at: None,
            probe_error: None,
            updated_at: time::OffsetDateTime::UNIX_EPOCH,
        }
    }

    #[test]
    fn a_runner_without_a_list_runs_everything() {
        let all: BTreeSet<&str> = ALL.into_iter().collect();
        assert_eq!(missing(None, &all), [] as [&str; 0]);
        assert_eq!(missing(Some(&runtime(&[])), &all), [] as [&str; 0]);
        assert_eq!(
            missing(Some(&runtime(&[APPLICATIONS])), &all),
            vec![
                POSTGRES,
                ISOLATES,
                CLASS_HOSTS,
                DURABLE_CONTAINERS,
                BROWSER,
                BUILDS,
                CONTAINER_JOBS
            ]
        );
        assert_eq!(
            missing(
                Some(&runtime(&[APPLICATIONS])),
                &BTreeSet::from([APPLICATIONS])
            ),
            [] as [&str; 0]
        );
    }

    #[test]
    fn unknown_words_are_dropped() {
        assert_eq!(
            known(vec![
                "isolates".into(),
                "gpu".into(),
                "applications".into(),
                "isolates".into()
            ]),
            vec!["applications".to_owned(), "isolates".to_owned()]
        );
    }

    #[test]
    fn a_manifest_needs_the_kinds_of_its_components() {
        let manifest = opngw_core::manifest::parse(&format!(
            "version: 1\nname: shop\nresources:\n  db: {{ kind: postgres, version: \"17\" }}\ncomponents:\n  web:\n    kind: api\n    image: ghcr.io/acme/api@sha256:{a}\n    port: 8080\n    depends_on: [db]\n",
            a = "a".repeat(64)
        ))
        .unwrap();
        assert_eq!(
            needed(&manifest, false),
            BTreeSet::from([APPLICATIONS, POSTGRES])
        );
        assert_eq!(
            needed(&manifest, true),
            BTreeSet::from([APPLICATIONS, POSTGRES, BUILDS])
        );
    }

    #[test]
    fn the_refusal_names_the_first_missing_kind() {
        let lacking = vec![Lacking {
            runner: Uuid::nil(),
            runner_name: "cd-1".into(),
            missing: vec![ISOLATES.into(), POSTGRES.into()],
        }];
        let error = refusal(&lacking);
        assert_eq!(error.status(), StatusCode::CONFLICT);
        assert!(
            error.message().starts_with("missing_feature: postgres:"),
            "{}",
            error.message()
        );
    }
}
