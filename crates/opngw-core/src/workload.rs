//! Desired state the control plane assigns to a runner node (M18, ADR-0053).
//!
//! The control plane signs the JSON of an [`Assignment`] like a routing snapshot; the runner
//! verifies the signature, checks every workload with [`Workload::check`] (default-deny) and
//! reconciles its containers against the list. The list is complete: a container of a workload
//! that is no longer listed is removed.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// Most workloads one assignment may carry.
pub const MAX_WORKLOADS: usize = 512;
/// Most replicas of one workload.
pub const MAX_REPLICAS: u32 = 100;
/// Most retired volumes and objects directories one assignment may carry.
pub const MAX_RETIRED: usize = 512;

/// Everything one runner should run.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Assignment {
    /// Increases with every change; the runner reports the version it applied.
    pub version: u64,
    pub workloads: Vec<Workload>,
    /// Volumes of workloads removed for good (a removed preview's, ADR-0120 addendum), by their
    /// [`Mount::name`]: the runner removes each one no assigned workload mounts. Sent only to
    /// runners from agent 0.1.6 on (older ones refuse unknown fields).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub retired_volumes: Vec<String>,
    /// Durable Object directories of removed environments (`<tenant>/<application>/<environment>`
    /// in the runner's objects volume): removed when no assigned workload belongs to that
    /// environment.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub retired_objects: Vec<String>,
    /// The runner's part of the internal DNS zone (ADR-0118). Sent only to runners from agent
    /// 0.1.6 on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub internal_dns: Option<crate::internal_dns::RunnerZone>,
}

/// What a workload is for.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum WorkloadKind {
    /// Runs continuously with its replicas and is restarted when it exits.
    #[default]
    Service,
    /// Runs once to completion (the release step of a rollout); never restarted.
    Release,
}

/// One component of one application environment.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Workload {
    /// Stable id, unique on the runner: lowercase letters, digits and `-`, at most 63 characters.
    pub id: String,
    pub tenant: String,
    /// Application id.
    pub application: String,
    pub environment: String,
    pub component: String,
    #[serde(default)]
    pub kind: WorkloadKind,
    /// Image pinned by digest (`registry/name@sha256:…`).
    pub image: String,
    /// Replaces the start command of the image; empty keeps it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub command: Vec<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub env: BTreeMap<String, String>,
    /// Variables from application secrets: variable → secret name. The runner fetches the values
    /// when it creates a container; they are never part of the signed assignment.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub secrets: BTreeMap<String, String>,
    /// Changes whenever a referenced secret value changes, so containers are replaced.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub secret_revision: String,
    /// Container port; published on the runner's private address for the gateway.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    /// Publish the port for the gateway (routed components only).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub publish: bool,
    pub replicas: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_millis: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub volumes: Vec<Mount>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub health: Option<Health>,
    /// Private network shared by the components of one application environment; components reach
    /// each other by component name.
    pub network: String,
    /// A PostgreSQL instance opngw generated: the runner archives its WAL and takes base backups
    /// (ADR-0069).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub postgres_backup: bool,
    /// A requested restore of the PostgreSQL instance: the runner rebuilds the data directory
    /// from the backups before it creates the container, once per id (ADR-0070).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub postgres_restore: Option<PostgresRestore>,
    /// An isolate in workerd instead of a container (ADR-0086): the image carries the bundle in
    /// `/worker`. Stays the last field: runners on an older core take it out before parsing and
    /// compute the fingerprint with it appended.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub isolate: Option<crate::manifest::Isolate>,
    /// A workload of a sleeping environment, not part of the fingerprint: an isolate stays loaded
    /// in its warm host but gets no traffic (ADR-0086, warm isolate hosts); a container that hosts
    /// Durable Object classes runs no replicas, only its class host while that is needed (an
    /// alarm, an object event; ADR-0121 §2).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub asleep: bool,
    /// The OCI runtime of the workload's containers: `runsc` (gVisor) for a sandboxed component
    /// (ADR-0169); `None`: the runner's default. Not part of the fingerprint (runners on an older
    /// core take it out before parsing); a runner recreates containers whose runtime differs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime_class: Option<String>,
}

/// A point-in-time restore of a PostgreSQL instance.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PostgresRestore {
    pub id: String,
    /// Unix milliseconds to recover to; [`RESTORE_LATEST_MS`] and later: all archived WAL.
    pub at_ms: u64,
}

/// A restore to this time (9999-12-31T23:59:59Z) or later replays all archived WAL, from the
/// newest base backup (an imported instance, whose WAL may end before the export's time).
pub const RESTORE_LATEST_MS: u64 = 253_402_300_799_000;

/// Data directory of a generated PostgreSQL instance, on its volume (`/var/lib/postgresql`). Not
/// `…/data`: images up to version 17 declare a volume there, which would hide the data in an
/// anonymous volume that a replaced container does not get back.
pub const POSTGRES_DATA: &str = "/var/lib/postgresql/pgdata";
/// Where a generated PostgreSQL instance archives finished WAL segments (on its data volume); the
/// runner moves them to the object storage.
pub const POSTGRES_ARCHIVE: &str = "/var/lib/postgresql/archive";

/// A managed volume mounted into the container.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Mount {
    /// Volume name on the runner, unique per application environment.
    pub name: String,
    /// Absolute path in the container.
    pub path: String,
}

/// HTTP readiness check through the published port.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Health {
    pub path: String,
    pub interval_seconds: u32,
    pub timeout_seconds: u32,
}

/// Whether `name` is a lowercase DNS label of at most `max` characters.
fn label(name: &str, max: usize) -> bool {
    !name.is_empty()
        && name.len() <= max
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !name.starts_with('-')
        && !name.ends_with('-')
}

/// Whether `key` is an environment variable name.
fn variable(key: &str) -> bool {
    let mut bytes = key.bytes();
    bytes
        .next()
        .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
        && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// Whether the image reference is pinned by a SHA-256 digest.
#[must_use]
pub fn pinned(image: &str) -> bool {
    image.split_once("@sha256:").is_some_and(|(name, digest)| {
        !name.is_empty()
            && digest.len() == 64
            && digest
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}

/// Image name without tag and digest, with Docker Hub's defaults made explicit
/// (`postgres` → `docker.io/library/postgres`).
#[must_use]
pub fn repository(image: &str) -> String {
    let name = image.split_once('@').map_or(image, |(name, _)| name);
    // A tag follows the last `:` after the last `/` (a registry may carry a port).
    let name = match name.rsplit_once(':') {
        Some((head, tag)) if !tag.contains('/') => head,
        _ => name,
    };
    let first = name.split('/').next().unwrap_or_default();
    let has_registry =
        name.contains('/') && (first.contains('.') || first.contains(':') || first == "localhost");
    if has_registry {
        name.to_owned()
    } else if name.contains('/') {
        format!("docker.io/{name}")
    } else {
        format!("docker.io/library/{name}")
    }
}

/// An isolate runs its bundle in workerd: no port, command, volumes or readiness check of its
/// own, one instance per runner.
fn check_isolate(workload: &Workload, isolate: &crate::manifest::Isolate) -> Result<(), String> {
    if workload.kind != WorkloadKind::Service
        || workload.replicas != 1
        || workload.port.is_some()
        || !workload.command.is_empty()
        || !workload.volumes.is_empty()
        || workload.health.is_some()
        || workload.postgres_backup
    {
        return Err("an isolate has one instance and no port, command, volumes or check".into());
    }
    let main = &isolate.main;
    if main.is_empty()
        || main.starts_with('/')
        || main
            .split('/')
            .any(|p| p.is_empty() || p == "." || p == "..")
        || !std::path::Path::new(main)
            .extension()
            .is_some_and(|e| e == "js" || e == "mjs")
    {
        return Err(format!("invalid isolate main module {main:?}"));
    }
    if !crate::manifest::compatibility_date(&isolate.compatibility_date) {
        return Err("invalid isolate compatibility date".into());
    }
    Ok(())
}

impl Workload {
    /// Checks the workload before anything runs (the runner trusts nothing it did not check).
    ///
    /// # Errors
    ///
    /// Returns the first problem found.
    pub fn check(&self) -> Result<(), String> {
        if !label(&self.id, 63) {
            return Err(format!("workload id {:?} is not a DNS label", self.id));
        }
        if let Some(class) = &self.runtime_class
            && class != "runc"
            && class != "runsc"
        {
            return Err(format!(
                "workload {}: runtime_class {class:?} is not runc or runsc",
                self.id
            ));
        }
        for (what, value) in [
            ("component", &self.component),
            ("environment", &self.environment),
        ] {
            if !label(value, 63) {
                return Err(format!("{what} {value:?} is not a DNS label"));
            }
        }
        if !label(&self.network, 63) {
            return Err(format!("network {:?} is not a DNS label", self.network));
        }
        if !pinned(&self.image) {
            return Err(format!("image {:?} is not pinned by digest", self.image));
        }
        if self.replicas == 0 || self.replicas > MAX_REPLICAS {
            return Err(format!("replicas must be 1–{MAX_REPLICAS}"));
        }
        if self.kind == WorkloadKind::Release && (self.replicas != 1 || self.publish) {
            return Err("a release runs once and is not published".into());
        }
        if let Some(isolate) = &self.isolate {
            check_isolate(self, isolate)?;
        } else if self.asleep && self.kind == WorkloadKind::Release {
            return Err("a release does not sleep".into());
        } else if self.publish && self.port.is_none_or(|p| p == 0) {
            return Err("a published workload needs a port".into());
        }
        if self.health.is_some() && !self.publish {
            return Err("a readiness check needs a published port".into());
        }
        if let Some(health) = &self.health
            && (!health.path.starts_with('/')
                || health.path.contains(char::is_whitespace)
                || health.interval_seconds == 0
                || health.timeout_seconds == 0)
        {
            return Err("invalid readiness check".into());
        }
        if self.command.iter().any(|arg| arg.contains('\0')) {
            return Err("command contains a NUL byte".into());
        }
        for (key, value) in &self.env {
            if !variable(key) || value.contains('\0') {
                return Err(format!("invalid variable {key:?}"));
            }
        }
        for (key, name) in &self.secrets {
            if !variable(key) || self.env.contains_key(key) {
                return Err(format!("invalid secret variable {key:?}"));
            }
            if name.is_empty()
                || name.len() > 128
                || !name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            {
                return Err(format!("invalid secret name {name:?}"));
            }
        }
        let mut paths = std::collections::BTreeSet::new();
        for mount in &self.volumes {
            if !label(&mount.name, 63) {
                return Err(format!("volume {:?} is not a DNS label", mount.name));
            }
            if !mount.path.starts_with('/')
                || mount.path == "/"
                || mount.path.split('/').any(|part| part == "..")
                || !paths.insert(mount.path.as_str())
            {
                return Err(format!("invalid volume path {:?}", mount.path));
            }
        }
        Ok(())
    }

    /// SHA-256 (hex) of everything that shapes a container; a change replaces the containers.
    /// The number of replicas is left out, so scaling keeps the running ones, and so is whether an
    /// isolate sleeps.
    #[must_use]
    pub fn fingerprint(&self) -> String {
        let shape = Self {
            replicas: 0,
            asleep: false,
            runtime_class: None,
            ..self.clone()
        };
        let bytes = serde_json::to_vec(&shape).unwrap_or_default();
        ring::digest::digest(&ring::digest::SHA256, &bytes)
            .as_ref()
            .iter()
            .fold(String::with_capacity(64), |mut hex, byte| {
                use std::fmt::Write;
                let _ = write!(hex, "{byte:02x}");
                hex
            })
    }
}

/// `<tenant>/<application>/<environment>` of the objects volume: three DNS labels.
fn objects_directory(path: &str) -> bool {
    let parts: Vec<&str> = path.split('/').collect();
    parts.len() == 3 && parts.iter().all(|p| label(p, 63))
}

impl Assignment {
    /// Parses and checks an assignment.
    ///
    /// # Errors
    ///
    /// Returns the first problem: invalid JSON, too many workloads, a duplicate id or a workload
    /// that fails [`Workload::check`].
    pub fn from_json(bytes: &[u8]) -> Result<Self, String> {
        let assignment: Self = serde_json::from_slice(bytes).map_err(|e| e.to_string())?;
        if assignment.workloads.len() > MAX_WORKLOADS {
            return Err(format!("more than {MAX_WORKLOADS} workloads"));
        }
        if assignment.retired_volumes.len() + assignment.retired_objects.len() > MAX_RETIRED {
            return Err(format!("more than {MAX_RETIRED} retired volumes"));
        }
        if let Some(bad) = assignment.retired_volumes.iter().find(|v| !label(v, 63)) {
            return Err(format!("retired volume {bad:?} is not a DNS label"));
        }
        if let Some(bad) = assignment
            .retired_objects
            .iter()
            .find(|d| !objects_directory(d))
        {
            return Err(format!(
                "retired objects directory {bad:?} is not tenant/application/environment"
            ));
        }
        if let Some(zone) = &assignment.internal_dns {
            zone.check()?;
        }
        let mut ids = std::collections::BTreeSet::new();
        for workload in &assignment.workloads {
            workload
                .check()
                .map_err(|e| format!("{}: {e}", workload.id))?;
            if !ids.insert(workload.id.as_str()) {
                return Err(format!("duplicate workload {}", workload.id));
            }
        }
        Ok(assignment)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DIGEST: &str = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    fn web() -> Workload {
        Workload {
            id: "w-0123456789ab-production-web".into(),
            tenant: "t".into(),
            application: "a".into(),
            environment: "production".into(),
            component: "web".into(),
            image: format!("ghcr.io/acme/web@{DIGEST}"),
            port: Some(3000),
            publish: true,
            replicas: 2,
            health: Some(Health {
                path: "/healthz".into(),
                interval_seconds: 10,
                timeout_seconds: 2,
            }),
            network: "n-0123456789ab-production".into(),
            ..Workload::default()
        }
    }

    type Case = (fn(&mut Workload), &'static str);

    #[test]
    fn checks_workloads_default_deny() {
        assert_eq!(web().check(), Ok(()));
        let cases: [Case; 8] = [
            (|w| w.image = "ghcr.io/acme/web:latest".into(), "pinned"),
            (|w| w.replicas = 0, "replicas"),
            (|w| w.id = "Web".into(), "DNS label"),
            (|w| w.port = None, "needs a port"),
            (|w| w.publish = false, "readiness check"),
            (
                |w| {
                    w.volumes.push(Mount {
                        name: "data".into(),
                        path: "/data/../etc".into(),
                    });
                },
                "volume path",
            ),
            (
                |w| {
                    w.env.insert("1X".into(), "y".into());
                },
                "variable",
            ),
            (|w| w.kind = WorkloadKind::Release, "release"),
        ];
        for (change, message) in cases {
            let mut workload = web();
            change(&mut workload);
            let error = workload.check().unwrap_err();
            assert!(error.contains(message), "{error} should mention {message}");
        }
    }

    #[test]
    fn images_and_repositories() {
        assert!(pinned(&format!("postgres@{DIGEST}")));
        assert!(!pinned("postgres:18@sha256:abc"));
        assert_eq!(repository("postgres:18"), "docker.io/library/postgres");
        assert_eq!(
            repository(&format!("postgres:18-alpine@{DIGEST}")),
            "docker.io/library/postgres"
        );
        assert_eq!(repository("acme/web"), "docker.io/acme/web");
        assert_eq!(
            repository(&format!("localhost:5000/web@{DIGEST}")),
            "localhost:5000/web"
        );
        assert_eq!(repository("ghcr.io/acme/web:1.2"), "ghcr.io/acme/web");
    }

    #[test]
    fn assignments_reject_duplicates_and_change_fingerprints() {
        let assignment = Assignment {
            version: 3,
            workloads: vec![web(), web()],
            ..Assignment::default()
        };
        let bytes = serde_json::to_vec(&assignment).unwrap();
        assert!(
            Assignment::from_json(&bytes)
                .unwrap_err()
                .contains("duplicate")
        );
        let mut scaled = web();
        scaled.replicas = 3;
        assert_eq!(web().fingerprint(), scaled.fingerprint());
        let mut other = web();
        other.command = vec!["web".into(), "--verbose".into()];
        assert_ne!(web().fingerprint(), other.fingerprint());
        assert_eq!(web().fingerprint(), web().fingerprint());
    }

    /// ADR-0120 addendum: retired volumes ride in the signed assignment only when there are any,
    /// so assignments without them stay readable by agents that refuse unknown fields.
    #[test]
    fn assignments_carry_retired_volumes_only_when_there_are_any() {
        let plain = Assignment {
            version: 1,
            workloads: vec![web()],
            ..Assignment::default()
        };
        let text = String::from_utf8(serde_json::to_vec(&plain).unwrap()).unwrap();
        assert!(!text.contains("retired"), "{text}");
        let retired = Assignment {
            version: 2,
            workloads: vec![web()],
            retired_volumes: vec!["w-0123456789ab-preview-pr-7-db-data".into()],
            retired_objects: vec!["t/a/preview-pr-7".into()],
            internal_dns: None,
        };
        let parsed = Assignment::from_json(&serde_json::to_vec(&retired).unwrap()).unwrap();
        assert_eq!(parsed, retired);
        for (volumes, objects) in [
            (vec!["../etc".to_owned()], vec![]),
            (vec!["Data".to_owned()], vec![]),
            (vec![], vec!["t/a".to_owned()]),
            (vec![], vec!["t/a/../b".to_owned()]),
            (vec![], vec!["/t/a/b".to_owned()]),
        ] {
            let bad = Assignment {
                version: 3,
                workloads: Vec::new(),
                retired_volumes: volumes,
                retired_objects: objects,
                internal_dns: None,
            };
            assert!(
                Assignment::from_json(&serde_json::to_vec(&bad).unwrap())
                    .unwrap_err()
                    .contains("retired"),
                "{bad:?}"
            );
        }
    }

    /// ADR-0086, warm isolate hosts, and ADR-0121 §2, class hosts: isolates and containers
    /// sleep (releases do not), and sleeping changes neither the fingerprint nor the JSON of an
    /// awake workload.
    /// The runtime class (ADR-0169) is checked and not part of the fingerprint.
    #[test]
    fn the_runtime_class_is_runc_or_runsc_and_keeps_the_fingerprint() {
        let sandboxed = Workload {
            runtime_class: Some("runsc".into()),
            ..web()
        };
        assert_eq!(sandboxed.check(), Ok(()));
        assert_eq!(sandboxed.fingerprint(), web().fingerprint());
        let other = Workload {
            runtime_class: Some("kata".into()),
            ..web()
        };
        assert!(other.check().unwrap_err().contains("runtime_class"));
        let json = serde_json::to_string(&web()).unwrap();
        assert!(!json.contains("runtime_class"), "{json}");
    }

    #[test]
    fn workloads_sleep_and_sleeping_keeps_the_fingerprint() {
        let mut container = web();
        container.asleep = true;
        assert_eq!(container.check(), Ok(()));
        assert_eq!(container.fingerprint(), web().fingerprint());
        let release = Workload {
            kind: WorkloadKind::Release,
            publish: false,
            port: None,
            health: None,
            replicas: 1,
            asleep: true,
            ..web()
        };
        assert_eq!(release.check(), Err("a release does not sleep".into()));
        let edge = Workload {
            port: None,
            replicas: 1,
            health: None,
            isolate: Some(crate::manifest::Isolate {
                main: "index.js".into(),
                compatibility_date: "2026-11-01".into(),
                compatibility_flags: Vec::new(),
            }),
            ..web()
        };
        assert_eq!(edge.check(), Ok(()));
        let asleep = Workload {
            asleep: true,
            ..edge.clone()
        };
        assert_eq!(asleep.check(), Ok(()));
        assert_eq!(asleep.fingerprint(), edge.fingerprint());
        let json = serde_json::to_string(&edge).unwrap();
        assert!(!json.contains("asleep"), "{json}");
        assert!(json.ends_with('}') && json.contains("\"isolate\":{"));
        let json = serde_json::to_string(&asleep).unwrap();
        assert!(json.ends_with(",\"asleep\":true}"), "{json}");
        let parsed: Workload = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, asleep);
    }
}
