//! Placement by memory budget (M18): the memory budgets of the workloads assigned to a runner
//! must fit into the memory it reports minus a reserve.
//!
//! - A container's budget is its `memory_bytes` (the runner's default, 1 GiB) times its replicas.
//! - An isolate's budget is its `memory_bytes`: 128 MiB by default and at least 128 MiB (a
//!   smaller one is raised, with a warning of the manifest). Isolates go to hosts (one workerd
//!   process each, 96 MiB on top of its isolates) by tenant, or by environment with Durable
//!   Objects, and within that by heap class: up to 128, 256, 512, 1024 MiB, every step above its own
//!   class. Two isolates of 128 and 512 MiB of one tenant need two hosts.
//! - The reserve keeps memory for the system, the agent and a rollout: the larger of 512 MiB and
//!   a tenth of the runner's memory, unless `[hosting] memory_reserve` sets it.
//!
//! The check counts the stationary demand: the new version of an environment instead of the
//! old one. While a rollout runs, both run for a while (the peak); the deployment's answer warns
//! when that exceeds the budget.

use std::collections::{BTreeMap, BTreeSet};

use axum::http::StatusCode;
use opngw_core::workload::Workload;
use serde::Serialize;
use time::Duration;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::api::ApiError;
use crate::store::RunnerMemory;

/// What an isolate host takes on top of its isolates' budgets: the workerd process and its native
/// memory.
pub const ISOLATE_HOST_MEMORY: u64 = opngw_core::manifest::ISOLATE_HOST_BASE_MEMORY
    + opngw_core::manifest::ISOLATE_HOST_NATIVE_MEMORY;
/// A container's budget when its workload sets none (the agent's default limit).
pub const CONTAINER_MEMORY: u64 = 1 << 30;
/// The smallest reserve.
pub const MIN_RESERVE: u64 = 512 << 20;
/// A runner's measurement older than this counts as missing (it measures every five minutes).
pub const STALE_AFTER: Duration = Duration::minutes(15);

/// The reserve of a runner with `total` bytes: `configured`, else the larger of 512 MiB and a
/// tenth.
#[must_use]
pub fn reserve(total: u64, configured: Option<u64>) -> u64 {
    configured.unwrap_or_else(|| MIN_RESERVE.max(total / 10))
}

/// What a set of workloads needs of a runner's memory.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Demand {
    /// Budget per component, `<environment>/<component>` of the application: replicas times the
    /// container's budget, or the isolate's.
    pub components: BTreeMap<String, u64>,
    /// The isolate hosts the isolates need (each adds [`ISOLATE_HOST_MEMORY`]).
    pub hosts: BTreeSet<String>,
}

impl Demand {
    /// The sum: budgets plus one base per isolate host.
    #[must_use]
    pub fn bytes(&self) -> u64 {
        let budgets: u64 = self
            .components
            .values()
            .copied()
            .fold(0, u64::saturating_add);
        budgets.saturating_add(ISOLATE_HOST_MEMORY.saturating_mul(self.hosts.len() as u64))
    }

    /// Both together (isolate hosts counted once).
    #[must_use]
    pub fn plus(&self, other: &Self) -> Self {
        let mut sum = self.clone();
        for (key, bytes) in &other.components {
            let entry = sum.components.entry(key.clone()).or_default();
            *entry = entry.saturating_add(*bytes);
        }
        sum.hosts.extend(other.hosts.iter().cloned());
        sum
    }
}

/// Whether a workload's isolates go to its environment's object host (it describes Durable
/// Objects that run as isolates), as the runner decides.
fn has_objects(w: &Workload) -> bool {
    w.env
        .get("OPNGW_BINDINGS")
        .and_then(|text| serde_json::from_str::<BTreeMap<String, serde_json::Value>>(text).ok())
        .is_some_and(|bindings| {
            bindings.values().any(|v| {
                v.get("kind").and_then(serde_json::Value::as_str) == Some("durable_object")
                    && v.get("runtime").and_then(serde_json::Value::as_str) != Some("container")
            })
        })
}

/// The demand of `workloads` on a runner. Isolate hosts are counted per tenant (the runner's
/// default); a runner that shares one host between tenants needs less.
#[must_use]
pub fn demand<'a>(workloads: impl IntoIterator<Item = &'a Workload>) -> Demand {
    let mut demand = Demand::default();
    for w in workloads {
        let key = format!("{}/{}/{}", w.application, w.environment, w.component);
        let bytes = if w.isolate.is_some() {
            let budget = opngw_core::manifest::isolate_budget(w.memory_bytes);
            let group = if has_objects(w) {
                format!("objects-{}", w.network)
            } else {
                w.tenant.clone()
            };
            demand.hosts.insert(format!(
                "{group}/{}",
                opngw_core::manifest::isolate_heap_class(budget)
            ));
            budget
        } else if w.asleep {
            // A sleeping container that hosts Durable Object classes runs no replicas.
            0
        } else {
            w.memory_bytes
                .unwrap_or(CONTAINER_MEMORY)
                .saturating_mul(u64::from(w.replicas))
        };
        let entry = demand.components.entry(key).or_default();
        *entry = entry.saturating_add(bytes);
    }
    demand
}

/// What a runner offers: its fresh measurement and the reserve.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Capacity {
    pub total: u64,
    pub reserve: u64,
}

impl Capacity {
    /// What workloads may take: the total minus the reserve.
    #[must_use]
    pub const fn budget(&self) -> u64 {
        self.total.saturating_sub(self.reserve)
    }
}

/// The capacity of a runner from its last measurement; none without one or when it is stale.
#[must_use]
pub fn capacity(
    memory: Option<&RunnerMemory>,
    configured_reserve: Option<u64>,
    now: time::OffsetDateTime,
) -> Option<Capacity> {
    let m = memory.filter(|m| now - m.updated_at <= STALE_AFTER && m.total_bytes > 0)?;
    Some(Capacity {
        total: m.total_bytes,
        reserve: reserve(m.total_bytes, configured_reserve),
    })
}

/// One environment's deployment on one runner.
#[derive(Debug, Clone)]
pub struct Fit {
    pub node: Uuid,
    /// The runner's name, for messages.
    pub name: String,
    pub capacity: Option<Capacity>,
    /// Everything else assigned to the runner.
    pub others: Demand,
    /// The environment as it runs now (empty for a new one or another runner).
    pub old: Demand,
    /// The environment as the deployment wants it.
    pub new: Demand,
}

/// How a deployment fits a runner.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// Within the budget.
    Fits,
    /// The runner has not reported its memory (lately): allowed, with a warning.
    Unknown,
    /// Over the budget, but the environment needs no more than now: allowed, with a warning, so
    /// that a new measurement never blocks a hotfix.
    OverAsBefore,
    /// Over the budget: refused.
    Over,
}

impl Fit {
    /// What the runner's workloads need once the deployment runs (the old version gone).
    #[must_use]
    pub fn stationary(&self) -> u64 {
        self.others.plus(&self.new).bytes()
    }

    /// What they need while the rollout runs old and new side by side.
    #[must_use]
    pub fn peak(&self) -> u64 {
        self.stationary().saturating_add(self.old.bytes())
    }

    /// What the environment adds to the rest: its budgets and the isolate hosts only it needs.
    #[must_use]
    pub fn needed(&self) -> u64 {
        self.stationary().saturating_sub(self.others.bytes())
    }

    /// What the environment takes now.
    fn taken(&self) -> u64 {
        self.others
            .plus(&self.old)
            .bytes()
            .saturating_sub(self.others.bytes())
    }

    /// What the rest leaves of the budget.
    #[must_use]
    pub fn free(&self) -> Option<u64> {
        self.capacity
            .map(|c| c.budget().saturating_sub(self.others.bytes()))
    }

    #[must_use]
    pub fn verdict(&self) -> Verdict {
        let Some(capacity) = self.capacity else {
            return Verdict::Unknown;
        };
        if self.stationary() <= capacity.budget() {
            Verdict::Fits
        } else if !self.old.components.is_empty() && self.needed() <= self.taken() {
            Verdict::OverAsBefore
        } else {
            Verdict::Over
        }
    }

    /// The refusal: what is needed, what is free and on which runner, and what to do.
    #[must_use]
    pub fn refusal(&self) -> ApiError {
        ApiError::new(
            StatusCode::CONFLICT,
            "no_runner_capacity",
            self.refusal_message(),
        )
        .with_diagnostics(serde_json::to_value(self.diagnosis()).unwrap_or_default())
    }

    /// The message of [`Self::refusal`].
    #[must_use]
    pub fn refusal_message(&self) -> String {
        let free = self.free().unwrap_or(0);
        format!(
            "not enough memory on runner {}: the deployment needs {} and {} is free ({} of the \
             runner's {} minus a reserve of {}, the rest taken by other workloads); lower the \
             components' memory budgets (resources.memory), reduce replicas, or add a runner",
            self.name,
            mib(self.needed()),
            mib(free),
            mib(self.capacity.map_or(0, |c| c.budget())),
            mib(self.capacity.map_or(0, |c| c.total)),
            mib(self.capacity.map_or(0, |c| c.reserve)),
        )
    }

    /// The numbers behind a decision.
    #[must_use]
    pub fn diagnosis(&self) -> Diagnosis {
        Diagnosis {
            runner: self.node,
            runner_name: self.name.clone(),
            total_bytes: self.capacity.map(|c| c.total),
            reserve_bytes: self.capacity.map(|c| c.reserve),
            budget_bytes: self.capacity.map(|c| c.budget()),
            assigned_bytes: self.others.bytes(),
            needed_bytes: self.needed(),
            free_bytes: self.free(),
            peak_bytes: self.peak(),
            components: self
                .new
                .components
                .iter()
                .map(|(k, v)| (k.rsplit('/').next().unwrap_or(k).to_owned(), *v))
                .collect(),
            isolate_hosts: self.new.hosts.len(),
        }
    }

    /// A warning for the deployment: the runner's memory is unknown, already over the budget, or
    /// the rollout's peak exceeds it.
    #[must_use]
    pub fn warning(&self) -> Option<crate::hosting::DeploymentWarning> {
        let (reason, message) = match self.verdict() {
            Verdict::Unknown => (
                "memory_unknown",
                format!(
                    "runner {} has not reported its memory (update its agent): the deployment \
                     was placed without checking its memory budget",
                    self.name
                ),
            ),
            Verdict::OverAsBefore | Verdict::Over => (
                "over_budget",
                format!(
                    "runner {} is over its memory budget: its workloads need {} and it offers {}; \
                     lower the components' memory budgets, reduce replicas or add a runner",
                    self.name,
                    mib(self.stationary()),
                    mib(self.capacity.map_or(0, |c| c.budget())),
                ),
            ),
            Verdict::Fits
                if self.capacity.is_some_and(|c| {
                    !self.old.components.is_empty() && self.peak() > c.budget()
                }) =>
            {
                (
                    "rollout_peak",
                    format!(
                        "while the rollout runs old and new side by side, runner {} needs {} for \
                         a while, more than its budget of {}",
                        self.name,
                        mib(self.peak()),
                        mib(self.capacity.map_or(0, |c| c.budget())),
                    ),
                )
            }
            Verdict::Fits => return None,
        };
        Some(crate::hosting::DeploymentWarning {
            code: "runner_memory",
            reason,
            directory: String::new(),
            hosts: Vec::new(),
            routes: Vec::new(),
            entries: Vec::new(),
            message,
            suggested_memory: None,
        })
    }
}

/// The numbers of a placement by memory budget (`diagnostics` of `409 no_runner_capacity`).
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct Diagnosis {
    pub runner: Uuid,
    pub runner_name: String,
    /// The runner's memory; null when it has not reported it lately.
    pub total_bytes: Option<u64>,
    pub reserve_bytes: Option<u64>,
    /// Total minus reserve.
    pub budget_bytes: Option<u64>,
    /// What the runner's other workloads take.
    pub assigned_bytes: u64,
    /// What the deployment needs on top.
    pub needed_bytes: u64,
    /// Budget minus assigned.
    pub free_bytes: Option<u64>,
    /// What the runner needs while the rollout runs old and new side by side.
    pub peak_bytes: u64,
    /// The deployment's budget per component.
    pub components: BTreeMap<String, u64>,
    /// The isolate hosts the deployment's isolates need (96 MiB each: base plus native memory).
    pub isolate_hosts: usize,
}

/// `1.5 GiB`, `640 MiB`.
#[must_use]
pub fn mib(bytes: u64) -> String {
    const MIB: u64 = 1 << 20;
    const GIB: u64 = 1 << 30;
    if bytes >= GIB {
        let tenths = bytes.saturating_mul(10) / GIB;
        if tenths.is_multiple_of(10) {
            format!("{} GiB", tenths / 10)
        } else {
            format!("{}.{} GiB", tenths / 10, tenths % 10)
        }
    } else {
        format!("{} MiB", bytes.div_ceil(MIB))
    }
}

/// A runner's memory on `GET /api/v1/nodes` (M18 placement by memory budget).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct MemoryView {
    /// The budgets of its assigned workloads and of the deployments in progress on it, isolate
    /// hosts included.
    pub assigned_bytes: u64,
    /// What its workloads may use (its cgroup's limit, else the machine's); null without a fresh
    /// measurement.
    pub total_bytes: Option<u64>,
    /// Available at the measurement.
    pub available_bytes: Option<u64>,
    /// RFC 3339 time of the measurement.
    pub measured_at: Option<String>,
    /// No measurement in the last 15 minutes (or none at all, an older agent): placement does not
    /// check this runner's memory.
    pub stale: bool,
    pub reserve_bytes: Option<u64>,
    /// Total minus reserve.
    pub budget_bytes: Option<u64>,
    /// Budget minus assigned (0 when over).
    pub free_bytes: Option<u64>,
    /// Assigned over the budget.
    pub over: bool,
}

/// The memory view of a runner with `workloads` assigned.
#[must_use]
pub fn view(
    workloads: &[Workload],
    memory: Option<&RunnerMemory>,
    configured_reserve: Option<u64>,
    now: time::OffsetDateTime,
) -> MemoryView {
    let assigned = demand(workloads).bytes();
    let capacity = capacity(memory, configured_reserve, now);
    let fresh = memory.filter(|_| capacity.is_some());
    MemoryView {
        assigned_bytes: assigned,
        total_bytes: fresh.map(|m| m.total_bytes),
        available_bytes: fresh.map(|m| m.available_bytes),
        measured_at: fresh.map(|m| crate::clock::format(m.measured_at)),
        stale: capacity.is_none(),
        reserve_bytes: capacity.map(|c| c.reserve),
        budget_bytes: capacity.map(|c| c.budget()),
        free_bytes: capacity.map(|c| c.budget().saturating_sub(assigned)),
        over: capacity.is_some_and(|c| assigned > c.budget()),
    }
}

/// The workloads a manifest asks for in `environment`, as far as memory goes (images, variables
/// and secrets left out): before its images are built, a deployment is placed by these.
#[must_use]
pub fn manifest_workloads(
    tenant: Uuid,
    application: Uuid,
    manifest: &opngw_core::manifest::Manifest,
    environment: &str,
) -> Vec<Workload> {
    use opngw_core::manifest::{ComponentKind, ResourceKind};
    let Some(env) = manifest.environment(environment) else {
        return Vec::new();
    };
    // The isolates of an environment with Durable Objects go to its object host.
    let objects = manifest
        .resources
        .values()
        .any(|r| r.kind == ResourceKind::DurableObject);
    let mut out = Vec::new();
    for component in &manifest.components {
        let overrides = env.overrides.get(&component.name);
        let replicas = overrides
            .and_then(|o| o.replicas)
            .unwrap_or(component.replicas);
        if component.kind == ComponentKind::Worker && replicas == 0 {
            continue;
        }
        let resources = overrides
            .and_then(|o| o.resources)
            .unwrap_or(component.resources);
        let mut env_vars = BTreeMap::new();
        if component.isolate.is_some() && objects && component.kind != ComponentKind::Workflow {
            env_vars.insert(
                "OPNGW_BINDINGS".to_owned(),
                r#"{"objects":{"kind":"durable_object"}}"#.to_owned(),
            );
        }
        out.push(Workload {
            id: crate::hosting::workload_id(application, environment, &component.name),
            tenant: tenant.to_string(),
            application: application.to_string(),
            environment: environment.to_owned(),
            component: component.name.clone(),
            replicas: if component.isolate.is_some() {
                1
            } else {
                replicas
            },
            memory_bytes: resources.memory_bytes,
            network: crate::hosting::network_label(application, environment),
            isolate: component.isolate.clone(),
            env: env_vars,
            ..Workload::default()
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const MIB: u64 = 1 << 20;
    const GIB: u64 = 1 << 30;

    fn container(
        app: &str,
        env: &str,
        component: &str,
        memory: Option<u64>,
        replicas: u32,
    ) -> Workload {
        Workload {
            tenant: "t1".into(),
            application: app.into(),
            environment: env.into(),
            component: component.into(),
            replicas,
            memory_bytes: memory,
            network: format!("{app}-{env}"),
            ..Workload::default()
        }
    }

    fn isolate(tenant: &str, app: &str, component: &str, memory: Option<u64>) -> Workload {
        Workload {
            tenant: tenant.into(),
            isolate: Some(opngw_core::manifest::Isolate {
                main: "index.js".into(),
                compatibility_date: "2026-01-01".into(),
                compatibility_flags: Vec::new(),
            }),
            ..container(app, "production", component, memory, 1)
        }
    }

    #[test]
    fn containers_count_replicas_and_isolates_their_hosts() {
        let d = demand(&[
            container("a", "production", "web", Some(512 * MIB), 2),
            container("a", "production", "jobs", None, 1),
        ]);
        assert_eq!(d.bytes(), GIB + GIB);
        // 128 and 512 MiB of one tenant: two heap classes, two hosts; a smaller budget is raised.
        let d = demand(&[
            isolate("t1", "a", "edge", Some(128 * MIB)),
            isolate("t1", "a", "api", Some(512 * MIB)),
            isolate("t1", "b", "tiny", Some(16 * MIB)),
        ]);
        assert_eq!(d.hosts.len(), 2);
        assert_eq!(
            d.bytes(),
            128 * MIB + 512 * MIB + 128 * MIB + 2 * ISOLATE_HOST_MEMORY
        );
        // Another tenant has hosts of its own.
        let d = demand(&[
            isolate("t1", "a", "edge", None),
            isolate("t2", "c", "edge", None),
        ]);
        assert_eq!(d.bytes(), 2 * 128 * MIB + 2 * ISOLATE_HOST_MEMORY);
        // A sleeping container that hosts Durable Object classes takes nothing.
        let mut asleep = container("a", "production", "rooms", None, 1);
        asleep.asleep = true;
        assert_eq!(demand(&[asleep]).bytes(), 0);
    }

    #[test]
    fn the_reserve_is_a_tenth_and_at_least_512_mib() {
        assert_eq!(reserve(2 * GIB, None), 512 * MIB);
        assert_eq!(reserve(16 * GIB, None), 16 * GIB / 10);
        assert_eq!(reserve(16 * GIB, Some(GIB)), GIB);
        assert_eq!(mib(1536 * MIB), "1.5 GiB");
        assert_eq!(mib(640 * MIB), "640 MiB");
        assert_eq!(mib(2 * GIB), "2 GiB");
    }

    fn fit(total: Option<u64>, others: &[Workload], old: &[Workload], new: &[Workload]) -> Fit {
        Fit {
            node: Uuid::nil(),
            name: "runner-1".into(),
            capacity: total.map(|t| Capacity {
                total: t,
                reserve: reserve(t, None),
            }),
            others: demand(others),
            old: demand(old),
            new: demand(new),
        }
    }

    #[test]
    fn verdicts() {
        // 4 GiB, 512 MiB reserve: 3.5 GiB budget.
        let others = [container("b", "production", "db", None, 2)];
        let small = [container("a", "production", "web", Some(512 * MIB), 1)];
        let large = [container("a", "production", "web", Some(512 * MIB), 4)];
        assert_eq!(
            fit(Some(4 * GIB), &others, &[], &small).verdict(),
            Verdict::Fits
        );
        let over = fit(Some(4 * GIB), &others, &[], &large);
        assert_eq!(over.verdict(), Verdict::Over);
        assert_eq!(over.needed(), 2 * GIB);
        assert_eq!(over.free(), Some(1536 * MIB));
        assert_eq!(over.refusal().status(), StatusCode::CONFLICT);
        let message = over.refusal_message();
        assert!(message.contains("runner runner-1"), "{message}");
        assert!(
            message.contains("needs 2 GiB and 1.5 GiB is free"),
            "{message}"
        );
        assert!(message.contains("add a runner"), "{message}");
        // Without a report: allowed with a warning.
        let unknown = fit(None, &others, &[], &large);
        assert_eq!(unknown.verdict(), Verdict::Unknown);
        assert_eq!(unknown.warning().unwrap().reason, "memory_unknown");
        // A redeploy that needs no more than before is never refused, only warned about.
        let same = fit(Some(4 * GIB), &others, &large, &large);
        assert_eq!(same.verdict(), Verdict::OverAsBefore);
        assert_eq!(same.warning().unwrap().reason, "over_budget");
        let larger = [container("a", "production", "web", Some(512 * MIB), 5)];
        let smaller = fit(Some(4 * GIB), &others, &larger, &large);
        assert_eq!(smaller.verdict(), Verdict::OverAsBefore);
        let more = fit(
            Some(4 * GIB),
            &others,
            &large,
            &[container("a", "production", "web", Some(512 * MIB), 5)],
        );
        assert_eq!(more.verdict(), Verdict::Over);
        // Stationary fits, the rollout's peak does not: a hint.
        let peak = fit(Some(4 * GIB), &others, &small, &small);
        assert_eq!(peak.verdict(), Verdict::Fits);
        assert_eq!(peak.peak(), 2 * GIB + GIB);
        assert!(peak.warning().is_none());
        let tight = [container("a", "production", "web", Some(GIB), 1)];
        let peak = fit(Some(4 * GIB), &others, &tight, &tight);
        assert_eq!(peak.verdict(), Verdict::Fits);
        assert_eq!(peak.warning().unwrap().reason, "rollout_peak");
    }

    #[test]
    fn a_stale_measurement_counts_as_none() {
        let now = time::OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap();
        let memory = RunnerMemory {
            node_id: Uuid::nil(),
            total_bytes: 8 * GIB,
            available_bytes: 4 * GIB,
            measured_at: now,
            updated_at: now - Duration::minutes(5),
        };
        let view = view(
            &[container("a", "production", "web", None, 2)],
            Some(&memory),
            None,
            now,
        );
        assert_eq!(view.total_bytes, Some(8 * GIB));
        assert_eq!(view.budget_bytes, Some(8 * GIB - 8 * GIB / 10));
        assert_eq!(view.assigned_bytes, 2 * GIB);
        assert!(!view.stale && !view.over);
        let old = RunnerMemory {
            updated_at: now - Duration::minutes(20),
            ..memory
        };
        let view = super::view(&[], Some(&old), None, now);
        assert!(view.stale);
        assert_eq!(view.total_bytes, None);
        assert_eq!(super::view(&[], None, None, now).free_bytes, None);
    }
}
