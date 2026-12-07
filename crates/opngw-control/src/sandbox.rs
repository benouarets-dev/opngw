//! gVisor sandboxes for hosted components (ADR-0169): which components run under `runsc`, which
//! runners may take them and what the preflight tells a deployment that needs one.
//!
//! A runner is verified while its last report lists `runsc` among its sandboxes: its probe ran a
//! container under gVisor and saw gVisor's kernel. A sandboxed workload goes only to a verified
//! runner and always carries `runtime_class: runsc`, so the agent never starts it with `runc`.

use std::collections::BTreeSet;

use opngw_core::manifest::{Isolation, Manifest};
use opngw_core::workload::Workload;
use opngw_wrangler::{Diagnostic, Level};
use uuid::Uuid;

use crate::config::SandboxPolicy;
use crate::store::{RunnerStore, StoreResult};

/// The OCI runtime of gVisor.
pub const RUNSC: &str = "runsc";
/// The diagnostic and error code of a deployment that needs a sandbox nobody offers.
pub const UNAVAILABLE: &str = "sandbox_unavailable";
/// The conflict of a runner choice without a verified runner.
pub const NO_RUNNER: &str = "no_sandboxed_runner";
const DOCS: &str = "https://developers.opngw.com/self-hosting/sandboxes";

/// The diagnostic of what gVisor does not run in this release (ADR-0169 §7).
pub const UNSUPPORTED: &str = "sandbox_unsupported";

/// The container components of a manifest that run under gVisor with this policy. Isolate
/// components run in V8 isolates of a hardened workerd host and are not among them (ADR-0169
/// §7): `required` leaves them be, `isolation: sandboxed` on one is a preflight error.
#[must_use]
pub fn sandboxed_components(policy: SandboxPolicy, manifest: &Manifest) -> BTreeSet<String> {
    manifest
        .components
        .iter()
        .filter(|c| c.isolate.is_none())
        .filter(|c| policy == SandboxPolicy::Required || c.isolation == Isolation::Sandboxed)
        .map(|c| c.name.clone())
        .collect()
}

/// The limits of gVisor in this release as errors (ADR-0169 §7): isolate components cannot ask
/// for it.
#[must_use]
pub fn unsupported(manifest: &Manifest) -> Vec<Diagnostic> {
    manifest
        .components
        .iter()
        .filter(|c| c.isolate.is_some() && c.isolation == Isolation::Sandboxed)
        .map(|c| Diagnostic {
            level: Level::Error,
            path: format!("components.{}.isolation", c.name),
            code: UNSUPPORTED,
            message: format!(
                "components.{}: isolate components run in V8 isolates of a hardened workerd host, \
                 which does not run under gVisor yet; remove isolation: sandboxed, or make it a \
                 container component ({DOCS}#limits)",
                c.name
            ),
            docs: format!("{DOCS}#{UNSUPPORTED}"),
        })
        .collect()
}

/// The approved runners whose last probe verified gVisor.
///
/// # Errors
///
/// A store failure.
pub async fn verified_runners(runners: &dyn RunnerStore) -> StoreResult<BTreeSet<Uuid>> {
    Ok(runners
        .runner_runtimes()
        .await?
        .into_iter()
        .filter(crate::store::RunnerRuntime::sandboxed)
        .map(|r| r.node_id)
        .collect())
}

/// The preflight of the sandbox (ADR-0169 §6, ADR-0166 §4): an error per component that needs
/// gVisor while no approved runner has it verified; with `preferred`, a warning instead.
#[must_use]
pub fn check(policy: SandboxPolicy, manifest: &Manifest, any_verified: bool) -> Vec<Diagnostic> {
    if any_verified {
        return Vec::new();
    }
    let level = if policy == SandboxPolicy::Preferred {
        Level::Warning
    } else {
        Level::Error
    };
    sandboxed_components(policy, manifest)
        .into_iter()
        .map(|name| {
            let why = if policy == SandboxPolicy::Required {
                "the installation's policy ([hosting] sandbox = \"required\") runs every component under gVisor"
            } else {
                "isolation: sandboxed runs the component under gVisor"
            };
            let outcome = if level == Level::Warning {
                "it runs on the default runtime until one is (policy \"preferred\")"
            } else {
                "the deployment is refused"
            };
            Diagnostic {
                level,
                path: format!("components.{name}.isolation"),
                code: UNAVAILABLE,
                message: format!(
                    "components.{name}: {why}, and no approved runner has a verified gVisor \
                     sandbox, so {outcome}; install gVisor on a runner with \
                     `./install.sh --sandbox gvisor` and wait for its probe ({DOCS}), or remove \
                     isolation: sandboxed"
                ),
                docs: format!("{DOCS}#{UNAVAILABLE}"),
            }
        })
        .collect()
}

/// Sets the runtime of a deployment's workloads (ADR-0169 §2): `runsc` for the sandboxed
/// components when the runner is verified. Without a verified runner a `preferred` policy runs
/// them on the default runtime (the returned warnings say which); otherwise it is an error.
///
/// # Errors
///
/// A sandboxed component and a runner whose gVisor is not verified (any more).
pub fn classify(
    policy: SandboxPolicy,
    manifest: &Manifest,
    verified: bool,
    workloads: &mut [Workload],
) -> Result<Vec<String>, String> {
    let wanted = sandboxed_components(policy, manifest);
    let mut warnings = Vec::new();
    for workload in workloads {
        if !wanted.contains(&workload.component) {
            workload.runtime_class = None;
            continue;
        }
        if verified {
            workload.runtime_class = Some(RUNSC.to_owned());
        } else if policy == SandboxPolicy::Preferred {
            workload.runtime_class = None;
            warnings.push(format!(
                "components.{}: no verified gVisor sandbox on the runner; it runs on the default runtime",
                workload.component
            ));
        } else {
            return Err(format!(
                "components.{} runs under gVisor, and the runner has no verified gVisor sandbox \
                 (any more); see {DOCS}#{UNAVAILABLE}",
                workload.component
            ));
        }
    }
    warnings.dedup();
    Ok(warnings)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn manifest(isolation: &str) -> Manifest {
        opngw_core::manifest::parse(&format!(
            "version: 1\nname: shop\ncomponents:\n  web:\n    kind: api\n    image: ghcr.io/acme/api@sha256:{a}\n    port: 8080\n{isolation}  jobs:\n    kind: api\n    image: ghcr.io/acme/jobs@sha256:{a}\n    port: 8080\n",
            a = "a".repeat(64)
        ))
        .unwrap()
    }

    fn workloads() -> Vec<Workload> {
        ["web", "jobs"]
            .into_iter()
            .map(|c| Workload {
                id: c.into(),
                component: c.into(),
                ..Workload::default()
            })
            .collect()
    }

    #[test]
    fn only_sandboxed_components_get_runsc_and_never_on_an_unverified_runner() {
        let m = manifest("    isolation: sandboxed\n");
        let mut w = workloads();
        assert_eq!(
            classify(SandboxPolicy::Available, &m, true, &mut w).unwrap(),
            Vec::<String>::new()
        );
        assert_eq!(w[0].runtime_class.as_deref(), Some(RUNSC));
        assert_eq!(w[1].runtime_class, None);
        let err = classify(SandboxPolicy::Available, &m, false, &mut workloads()).unwrap_err();
        assert!(err.contains("components.web runs under gVisor"), "{err}");
        let mut w = workloads();
        let warnings = classify(SandboxPolicy::Preferred, &m, false, &mut w).unwrap();
        assert_eq!(warnings.len(), 1);
        assert!(w.iter().all(|w| w.runtime_class.is_none()));
        let mut w = workloads();
        classify(SandboxPolicy::Required, &manifest(""), true, &mut w).unwrap();
        assert!(w.iter().all(|w| w.runtime_class.as_deref() == Some(RUNSC)));
        // Without isolation and policy "available" nothing changes.
        let mut w = workloads();
        classify(SandboxPolicy::Available, &manifest(""), false, &mut w).unwrap();
        assert!(w.iter().all(|w| w.runtime_class.is_none()));
    }

    #[test]
    fn the_preflight_names_the_component_and_the_fix() {
        let m = manifest("    isolation: sandboxed\n");
        assert_eq!(check(SandboxPolicy::Available, &m, true).len(), 0);
        assert_eq!(
            check(SandboxPolicy::Available, &manifest(""), false).len(),
            0
        );
        let found = check(SandboxPolicy::Available, &m, false);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].path, "components.web.isolation");
        assert_eq!(found[0].level, Level::Error);
        assert!(
            found[0].message.contains("./install.sh --sandbox gvisor"),
            "{}",
            found[0].message
        );
        let found = check(SandboxPolicy::Preferred, &m, false);
        assert_eq!(found[0].level, Level::Warning);
        assert_eq!(
            check(SandboxPolicy::Required, &manifest(""), false).len(),
            2
        );
    }

    #[test]
    fn isolate_components_are_never_sandboxed_and_cannot_ask() {
        let m = opngw_core::manifest::parse(
            "version: 1\nname: edge\ncomponents:\n  edge:\n    kind: isolate\n    build: { context: ., dockerfile: Dockerfile }\n    isolate: { main: dist/index.js, compatibility_date: 2026-11-01 }\n    isolation: sandboxed\n",
        )
        .unwrap();
        assert_eq!(sandboxed_components(SandboxPolicy::Required, &m).len(), 0);
        let found = unsupported(&m);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].code, UNSUPPORTED);
        assert_eq!(found[0].path, "components.edge.isolation");
    }
}
