//! Before a new deployment: does this installation have what the manifest's resources need
//! (ADR-0166 §4)? The preflight runs where a deployment starts and in the Wrangler translation;
//! it never touches a running deployment.

use opngw_core::NodeRole;
use opngw_core::manifest::{Manifest, ResourceKind, ResourceProvider};
use opngw_wrangler::{Diagnostic, Level};

use crate::api::AppState;
use crate::store::StoreResult;

/// The diagnostic code of a missing capability.
pub const CODE: &str = "binding_unavailable";
const DATA_NODES: &str = "https://developers.opngw.com/self-hosting/data-nodes";
const CONFIGURATION: &str = "https://developers.opngw.com/self-hosting/configuration";

/// What the installation offers resources.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)]
pub struct Capabilities {
    /// `[hosting.bindings]`.
    pub bindings: bool,
    /// `[hosting.bindings] control`.
    pub control: bool,
    /// `[hosting] storage_endpoint`.
    pub storage_endpoint: bool,
    /// `[hosting] database_endpoint`.
    pub database_endpoint: bool,
    /// The vault (application secrets).
    pub vault: bool,
    /// `[email]`.
    pub email: bool,
    /// An approved storage node.
    pub storage_node: bool,
    /// An approved database node.
    pub database_node: bool,
}

impl Capabilities {
    /// Everything (for tests and installations that check nothing).
    #[must_use]
    pub const fn all() -> Self {
        Self {
            bindings: true,
            control: true,
            storage_endpoint: true,
            database_endpoint: true,
            vault: true,
            email: true,
            storage_node: true,
            database_node: true,
        }
    }
}

/// The installation's capabilities now.
///
/// # Errors
///
/// A store failure.
pub async fn capabilities(state: &AppState) -> StoreResult<Capabilities> {
    let hosting = state.hosting_config.as_ref();
    let bindings = hosting.and_then(|h| h.bindings.as_ref());
    let nodes = state.config.nodes().await?;
    let approved = |role: NodeRole| nodes.iter().any(|n| n.approved && n.role == role);
    Ok(Capabilities {
        bindings: bindings.is_some(),
        control: bindings.is_some_and(|b| b.control.is_some()),
        storage_endpoint: hosting.is_some_and(|h| h.storage_endpoint.is_some()),
        database_endpoint: hosting.is_some_and(|h| h.database_endpoint.is_some()),
        vault: state.vault.is_some(),
        email: state.email.is_some(),
        storage_node: approved(NodeRole::Storage),
        database_node: approved(NodeRole::Database),
    })
}

/// What one missing capability means for a resource: the fix.
fn missing(what: &str, fix: &str) -> String {
    format!("{what}; {fix}")
}

fn bindings_fix() -> String {
    format!(
        "add [hosting.bindings] to control.toml (install.sh writes it on a single host; \
         {DATA_NODES}#platform-routes-for-public-endpoints)"
    )
}

fn control_fix() -> String {
    format!(
        "set control and control_listen in [hosting.bindings] of control.toml \
         ({DATA_NODES}#platform-routes-for-public-endpoints)"
    )
}

/// The problems of one resource: what is missing and how to add it.
fn problems(
    kind: ResourceKind,
    provider: ResourceProvider,
    standalone: bool,
    c: Capabilities,
) -> Vec<String> {
    let mut out = Vec::new();
    let vault = |out: &mut Vec<String>| {
        if !c.vault {
            out.push(missing(
                "this installation has no vault for the binding's credentials",
                "set [pki] master_key in control.toml (install.sh does; the vault key is created at the first start)",
            ));
        }
    };
    if standalone {
        if !c.bindings {
            out.push(missing(
                "standalone PostgreSQL databases are reached through the bindings proxy, which this installation does not have",
                &bindings_fix(),
            ));
        }
        return out;
    }
    match kind {
        ResourceKind::Bucket if provider == ResourceProvider::Opngw => {
            if !c.storage_node {
                out.push(missing(
                    "this installation has no approved storage node",
                    &format!("add one ({DATA_NODES}#a-storage-node-on-another-host) and approve it on the platform console's Nodes page"),
                ));
            }
            if !c.bindings && !c.storage_endpoint {
                out.push(missing(
                    "buckets are reached through the bindings proxy or the object storage endpoint, and this installation has neither",
                    &bindings_fix(),
                ));
            }
            vault(&mut out);
        }
        ResourceKind::Sqlite => {
            if !c.database_node {
                out.push(missing(
                    "this installation has no approved database node",
                    &format!("add one with install.sh on a host of its own ({DATA_NODES}#a-database-node-on-another-host) and approve it on the platform console's Nodes page"),
                ));
            }
            if !c.bindings && !c.database_endpoint {
                out.push(missing(
                    "SQLite (D1) databases are reached through the bindings proxy or the database endpoint, and this installation has neither",
                    &bindings_fix(),
                ));
            }
            vault(&mut out);
        }
        ResourceKind::Kv | ResourceKind::Queue | ResourceKind::AnalyticsEngine => {
            if !c.bindings {
                out.push(missing(
                    "this kind is reached through the bindings proxy, which this installation does not have",
                    &bindings_fix(),
                ));
            }
            vault(&mut out);
        }
        ResourceKind::Workflow
        | ResourceKind::Images
        | ResourceKind::Realtime
        | ResourceKind::Stream
        | ResourceKind::Media
        | ResourceKind::Email => {
            if kind == ResourceKind::Email && !c.email {
                out.push(missing(
                    "email bindings send through opngw's email service, which this installation does not have",
                    &format!("add an [email] section to control.toml ({CONFIGURATION}#email-sending)"),
                ));
            }
            if !c.control {
                out.push(missing(
                    "this kind reaches the control plane through the bindings API, which this installation does not have",
                    &control_fix(),
                ));
            }
            if kind != ResourceKind::Email {
                vault(&mut out);
            }
        }
        _ => {}
    }
    out
}

/// The kind as `opngw.yaml` names it.
fn kind_name(kind: ResourceKind) -> String {
    serde_json::to_value(kind)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_default()
}

/// The preflight of a manifest (ADR-0166 §4): one error per resource and missing capability,
/// on `resources.<name>` (or the path `path_of` gives it).
#[must_use]
pub fn check(
    manifest: &Manifest,
    capabilities: &Capabilities,
    path_of: &dyn Fn(&str) -> String,
) -> Vec<Diagnostic> {
    let mut out = Vec::new();
    for (name, spec) in &manifest.resources {
        for message in problems(
            spec.kind,
            spec.provider,
            spec.database.is_some(),
            *capabilities,
        ) {
            out.push(Diagnostic {
                level: Level::Error,
                path: path_of(name),
                code: CODE,
                message: format!("resources.{name} ({}): {message}", kind_name(spec.kind)),
                docs: format!("{}#{CODE}", opngw_core::workers_runtime::DOCS),
            });
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn manifest(resources: &str) -> Manifest {
        opngw_core::manifest::parse(&format!(
            "version: 1\nname: shop\ncomponents:\n  web:\n    kind: api\n    image: ghcr.io/acme/api@sha256:{}\n    port: 8080\nresources:\n{resources}",
            "a".repeat(64)
        ))
        .unwrap()
    }

    #[test]
    fn every_missing_capability_is_named_with_its_fix() {
        let m =
            manifest("  files: { kind: bucket }\n  db: { kind: sqlite }\n  cache: { kind: kv }\n");
        let path = |r: &str| format!("resources.{r}");
        assert_eq!(check(&m, &Capabilities::all(), &path).len(), 0);
        let none = Capabilities::default();
        let found = check(&m, &none, &path);
        let text: Vec<String> = found
            .iter()
            .map(|d| format!("{}: {}", d.path, d.message))
            .collect();
        assert!(text.iter().any(|t| t.starts_with("resources.files: resources.files (bucket): this installation has no approved storage node; add one")), "{text:#?}");
        assert!(text.iter().any(|t| t.starts_with("resources.db: resources.db (sqlite): this installation has no approved database node")), "{text:#?}");
        assert!(
            text.iter().any(|t| t
                .contains("resources.cache (kv): this kind is reached through the bindings proxy")
                && t.contains("[hosting.bindings]")),
            "{text:#?}"
        );
        assert!(
            found
                .iter()
                .all(|d| d.code == CODE && d.level == Level::Error)
        );
        // A storage node and the bindings proxy are enough for a bucket.
        let some = Capabilities {
            storage_node: true,
            bindings: true,
            vault: true,
            ..none
        };
        assert_eq!(
            check(&manifest("  files: { kind: bucket }\n"), &some, &path).len(),
            0
        );
    }
}
