//! Deployments of hosted applications (M18, ADR-0054): turns a manifest, the image per component
//! and the environment's secrets into runner workloads, and drives each deployment through its
//! release step and rollout. A failed deployment assigns the previous version again.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use std::collections::BTreeSet;

use opngw_core::manifest::{ComponentKind, Generate, Manifest, Protocol, SecretSource};
use opngw_core::workload::{self, Health, Mount, Workload, WorkloadKind};
use time::OffsetDateTime;
use tokio::sync::watch;
use uuid::Uuid;

use opngw_core::config::{PoolConfig, RouteConfig, UpstreamProtocol};

use crate::api::AppState;
use crate::gateway::TenantRouting;
use crate::store::{AppDeployment, ContainerState, DeploymentStatus};

/// How often the driver looks at unfinished deployments.
const TICK: Duration = Duration::from_secs(2);
/// Longest the new containers may take to become ready (including image pulls).
const ROLLOUT_TIMEOUT: time::Duration = time::Duration::minutes(15);
/// Longest the builds of a deployment may take together.
const BUILD_TIMEOUT: time::Duration = time::Duration::minutes(60);
/// Added to a release step's own timeout for pulling the image.
const PULL_ALLOWANCE: time::Duration = time::Duration::minutes(10);

/// Seals a secret value for one application environment and name (authenticated context).
///
/// # Errors
///
/// Returns the vault's error if encryption fails.
pub fn seal_secret(
    vault: &opngw_pki::vault::Vault,
    application: Uuid,
    environment: &str,
    name: &str,
    value: &[u8],
) -> Result<Vec<u8>, opngw_pki::PkiError> {
    vault.seal(
        &format!("application-secret:{application}:{environment}:{name}"),
        value,
    )
}

/// Opens a value sealed by [`seal_secret`]; only for the runner that creates the container.
///
/// # Errors
///
/// Returns the vault's error if the value does not decrypt for this context.
pub fn open_secret(
    vault: &opngw_pki::vault::Vault,
    application: Uuid,
    environment: &str,
    name: &str,
    sealed: &[u8],
) -> Result<Vec<u8>, opngw_pki::PkiError> {
    vault.open(
        &format!("application-secret:{application}:{environment}:{name}"),
        sealed,
    )
}

/// A value opngw generates for a declared secret.
#[must_use]
pub fn generate_value(kind: Generate, length: u32) -> String {
    use base64::Engine;
    use ring::rand::SecureRandom;
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    let rng = ring::rand::SystemRandom::new();
    let length = length as usize;
    let mut bytes = vec![0u8; length];
    // The system generator does not fail in practice; a zeroed value would be caught by tests.
    let _ = rng.fill(&mut bytes);
    match kind {
        Generate::Hex => bytes
            .iter()
            .fold(String::with_capacity(length * 2), |mut hex, b| {
                use std::fmt::Write;
                let _ = write!(hex, "{b:02x}");
                hex
            }),
        Generate::Base64 => base64::engine::general_purpose::STANDARD.encode(&bytes),
        Generate::Password => {
            // Rejection sampling keeps every character equally likely (62 symbols).
            let mut out = String::with_capacity(length);
            let mut byte = [0u8; 1];
            while out.len() < length {
                let _ = rng.fill(&mut byte);
                if byte[0] < 248 {
                    out.push(char::from(ALPHABET[usize::from(byte[0] % 62)]));
                }
            }
            out
        }
    }
}

/// Something an environment needs before it can be deployed.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, utoipa::ToSchema)]
pub struct MissingInput {
    /// `secret` or `variable`.
    pub kind: &'static str,
    pub name: String,
    pub description: Option<String>,
}

/// A management access request a deployment waits on (ADR-0138).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingApproval {
    /// The grant.
    pub grant: Uuid,
    /// `ABCD-EFGH`.
    pub code: String,
    /// What is asked, for the deployment's answer.
    pub summary: String,
}

/// Why an environment cannot be prepared.
#[derive(Debug)]
pub enum PrepareError {
    Missing(Vec<MissingInput>),
    /// Management access waits for a person's approval (ADR-0138).
    Approval(Vec<PendingApproval>),
    NoVault,
    /// The tenant's settings stand in the way (a name is taken, sign-in pages are not set up).
    Refused(String),
    Internal(String),
}

impl From<crate::api::ApiError> for PrepareError {
    fn from(error: crate::api::ApiError) -> Self {
        if error.status().is_client_error() {
            Self::Refused(error.message().to_owned())
        } else {
            Self::Internal(error.message().to_owned())
        }
    }
}

/// The environment's secret that authenticates the runner's calls on its components
/// (`OPNGW_INVOCATION_TOKEN`, ADR-0087).
pub const INVOCATION_TOKEN: &str = "opngw-invocation-token";
/// The variable that carries it.
pub const INVOCATION_TOKEN_VARIABLE: &str = "OPNGW_INVOCATION_TOKEN";

/// Whether the control plane calls a component of the manifest: a cron trigger, a queue consumer,
/// an `email()` handler (ADR-0111) or a workflow.
#[must_use]
pub fn invoked(manifest: &Manifest) -> bool {
    manifest.components.iter().any(component_invoked)
        || manifest
            .resources
            .values()
            .any(|r| r.durable_object.is_some())
}

/// Whether a component defines Durable Object classes: the proxy (container classes) and the
/// gateway (isolate classes) deliver their events with the invocation token (ADR-0121 §4).
fn defines_classes(manifest: &Manifest, component: &str) -> bool {
    manifest
        .resources
        .values()
        .filter_map(|r| r.durable_object.as_ref())
        .any(|o| o.component == component)
}

fn component_invoked(component: &opngw_core::manifest::Component) -> bool {
    !component.cron.is_empty()
        || !component.consumers.is_empty()
        || component.email
        || component.kind == ComponentKind::Workflow
}

/// Secrets the components reference without declaring them: asked for like declared inputs.
pub(crate) fn referenced(manifest: &Manifest) -> BTreeSet<String> {
    manifest
        .components
        .iter()
        .flat_map(|c| c.secrets.values())
        .chain(
            manifest
                .environments
                .iter()
                .flat_map(|e| e.overrides.values())
                .flat_map(|o| o.secrets.values()),
        )
        .filter(|name| !manifest.secrets.contains_key(*name))
        .filter(|name| !manifest.resource_secrets().contains(*name))
        .cloned()
        .collect()
}

/// Gets an environment ready for a deployment: generates declared secrets that have no value
/// yet, recomputes template secrets, and resolves the variables (stored value, else default).
/// Returns the variables, or everything that still has to be provided.
///
/// # Errors
///
/// Missing inputs, no vault (when secrets are needed) or a store failure.
#[allow(clippy::too_many_lines)]
pub async fn prepare(
    state: &AppState,
    (tenant, application): (Uuid, Uuid),
    manifest: &Manifest,
    environment: &str,
    audit: &(dyn Fn(&'static str) -> crate::audit::AuditEntry + Sync),
) -> Result<BTreeMap<String, String>, PrepareError> {
    let internal = |e: &dyn std::fmt::Display| PrepareError::Internal(e.to_string());
    let stored: BTreeMap<String, String> = state
        .hosting
        .app_variables(application)
        .await
        .map_err(|e| internal(&e))?
        .into_iter()
        .filter(|(env, ..)| env == environment)
        .map(|(_, name, value)| (name, value))
        .collect();
    let mut missing = Vec::new();
    let mut variables = BTreeMap::new();
    for (name, spec) in &manifest.variables {
        match stored.get(name).or(spec.default.as_ref()) {
            Some(value) => {
                variables.insert(name.clone(), value.clone());
            }
            None => missing.push(MissingInput {
                kind: "variable",
                name: name.clone(),
                description: spec.description.clone(),
            }),
        }
    }
    let present: BTreeSet<String> = state
        .hosting
        .app_secrets(application)
        .await
        .map_err(|e| internal(&e))?
        .into_iter()
        .filter(|s| s.environment == environment)
        .map(|s| s.name)
        .collect();
    variables.extend(
        crate::provision::resources(
            state,
            (tenant, application, environment),
            manifest,
            &present,
            audit,
        )
        .await?,
    );
    for name in referenced(manifest) {
        if !present.contains(&name) {
            missing.push(MissingInput {
                kind: "secret",
                name,
                description: None,
            });
        }
    }
    for (name, spec) in &manifest.secrets {
        if spec.source == SecretSource::Input && !present.contains(name) {
            missing.push(MissingInput {
                kind: "secret",
                name: name.clone(),
                description: spec.description.clone(),
            });
        }
    }
    if !missing.is_empty() {
        return Err(PrepareError::Missing(missing));
    }
    if invoked(manifest) && !present.contains(INVOCATION_TOKEN) {
        // The token the runner presents when it calls a component (ADR-0087).
        let vault = state.vault.as_ref().ok_or(PrepareError::NoVault)?;
        store_secret(
            state,
            vault,
            (application, environment, INVOCATION_TOKEN),
            &generate_value(Generate::Hex, 32),
            audit("application.secret.generate"),
        )
        .await?;
    }
    if manifest.secrets.is_empty() {
        return Ok(variables);
    }
    let vault = state.vault.as_ref().ok_or(PrepareError::NoVault)?;
    for (name, spec) in &manifest.secrets {
        if let SecretSource::Generate { kind, length } = spec.source
            && !present.contains(name)
        {
            let value = generate_value(kind, length);
            let entry = audit("application.secret.generate");
            store_secret(
                state,
                vault,
                (application, environment, name),
                &value,
                entry,
            )
            .await?;
        }
    }
    compute_templates(
        state,
        vault,
        (application, environment),
        manifest,
        &variables,
        audit,
    )
    .await?;
    Ok(variables)
}

pub(crate) async fn store_secret(
    state: &AppState,
    vault: &opngw_pki::vault::Vault,
    (application, environment, name): (Uuid, &str, &str),
    value: &str,
    audit: crate::audit::AuditEntry,
) -> Result<(), PrepareError> {
    let sealed = seal_secret(vault, application, environment, name, value.as_bytes())
        .map_err(|e| PrepareError::Internal(e.to_string()))?;
    state
        .hosting
        .set_app_secret(application, environment, name, &sealed, audit)
        .await
        .map_err(|e| PrepareError::Internal(e.to_string()))
}

/// Computes the template secrets; templates may use other templates, so in rounds.
async fn compute_templates(
    state: &AppState,
    vault: &opngw_pki::vault::Vault,
    (application, environment): (Uuid, &str),
    manifest: &Manifest,
    variables: &BTreeMap<String, String>,
    audit: &(dyn Fn(&'static str) -> crate::audit::AuditEntry + Sync),
) -> Result<(), PrepareError> {
    let mut values: BTreeMap<String, String> = BTreeMap::new();
    let mut pending: Vec<(&String, &String)> = manifest
        .secrets
        .iter()
        .filter_map(|(name, spec)| match &spec.source {
            SecretSource::Template(text) => Some((name, text)),
            _ => None,
        })
        .collect();
    while !pending.is_empty() {
        let before = pending.len();
        let mut next = Vec::new();
        for (name, text) in pending {
            let mut needed = BTreeMap::new();
            let mut ready = true;
            for r in opngw_core::manifest::placeholders(text).unwrap_or_default() {
                if let Some(value) = variables.get(&r).or(values.get(&r)) {
                    needed.insert(r, value.clone());
                } else if pending_template(manifest, &r) && !values.contains_key(&r) {
                    ready = false;
                } else {
                    let value = open_stored(state, vault, application, environment, &r).await?;
                    values.insert(r.clone(), value.clone());
                    needed.insert(r, value);
                }
            }
            if !ready {
                next.push((name, text));
                continue;
            }
            let value = opngw_core::manifest::expand(text, &|r| needed.get(r).cloned())
                .map_err(PrepareError::Internal)?;
            let current = open_stored(state, vault, application, environment, name)
                .await
                .ok();
            if current.as_deref() != Some(value.as_str()) {
                let entry = audit("application.secret.compute");
                store_secret(
                    state,
                    vault,
                    (application, environment, name),
                    &value,
                    entry,
                )
                .await?;
            }
            values.insert(name.clone(), value);
        }
        if next.len() == before {
            return Err(PrepareError::Internal(
                "template secrets refer to each other".into(),
            ));
        }
        pending = next;
    }
    Ok(())
}

fn pending_template(manifest: &Manifest, name: &str) -> bool {
    manifest
        .secrets
        .get(name)
        .is_some_and(|s| matches!(s.source, SecretSource::Template(_)))
}

pub(crate) async fn open_stored(
    state: &AppState,
    vault: &opngw_pki::vault::Vault,
    application: Uuid,
    environment: &str,
    name: &str,
) -> Result<String, PrepareError> {
    let (sealed, _) = state
        .hosting
        .app_secret_value(application, environment, name)
        .await
        .map_err(|e| PrepareError::Internal(e.to_string()))?
        .ok_or_else(|| PrepareError::Internal(format!("secret {name} is missing")))?;
    let value = open_secret(vault, application, environment, name, &sealed)
        .map_err(|e| PrepareError::Internal(e.to_string()))?;
    String::from_utf8(value)
        .map_err(|_| PrepareError::Internal(format!("secret {name} is not text")))
}

/// Seals the access token of an application's source repository.
///
/// # Errors
///
/// Returns the vault's error if encryption fails.
pub fn seal_source_token(
    vault: &opngw_pki::vault::Vault,
    application: Uuid,
    token: &str,
) -> Result<Vec<u8>, opngw_pki::PkiError> {
    vault.seal(
        &format!("application-source:{application}"),
        token.as_bytes(),
    )
}

/// Seals the password of a tenant's external container registry (ADR-0167).
///
/// # Errors
///
/// The vault failed.
pub fn seal_registry_password(
    vault: &opngw_pki::vault::Vault,
    registry: Uuid,
    password: &str,
) -> Result<Vec<u8>, opngw_pki::PkiError> {
    vault.seal(
        &format!("container-registry:{registry}"),
        password.as_bytes(),
    )
}

/// Opens a password sealed by [`seal_registry_password`]; only for one build job or one pull.
///
/// # Errors
///
/// The vault cannot open it.
pub fn open_registry_password(
    vault: &opngw_pki::vault::Vault,
    registry: Uuid,
    sealed: &[u8],
) -> Result<String, String> {
    let bytes = vault
        .open(&format!("container-registry:{registry}"), sealed)
        .map_err(|e| e.to_string())?;
    String::from_utf8(bytes).map_err(|_| "the password is not text".to_owned())
}

/// Opens a token sealed by [`seal_source_token`]; only for a build or a manifest fetch.
///
/// # Errors
///
/// Returns why the token cannot be opened.
pub fn open_source_token(
    vault: &opngw_pki::vault::Vault,
    application: Uuid,
    sealed: &[u8],
) -> Result<String, String> {
    let bytes = vault
        .open(&format!("application-source:{application}"), sealed)
        .map_err(|e| e.to_string())?;
    String::from_utf8(bytes).map_err(|_| "the token is not text".to_owned())
}

/// Name of the gateway pool of a routed component; also the audience of the identity header the
/// gateway signs for it.
#[must_use]
pub fn pool_name(application: Uuid, environment: &str, component: &str) -> String {
    label(&["app", &short(application), environment, component])
}

/// The last 12 hex digits of an id (the random part of a v7 UUID).
fn short(id: Uuid) -> String {
    let hex = id.simple().to_string();
    hex[hex.len() - 12..].to_owned()
}

/// Hex of the first `bytes` bytes of the SHA-256 of `text`.
fn hash(text: &str, bytes: usize) -> String {
    use std::fmt::Write;
    let digest = ring::digest::digest(&ring::digest::SHA256, text.as_bytes());
    digest.as_ref()[..bytes]
        .iter()
        .fold(String::with_capacity(bytes * 2), |mut hex, b| {
            let _ = write!(hex, "{b:02x}");
            hex
        })
}

/// A DNS label from parts; too long ones end in a hash of the parts instead.
/// Id of a component's workload in an environment (also the key prefix of its PostgreSQL
/// backups).
pub(crate) fn workload_id(application: Uuid, environment: &str, component: &str) -> String {
    label(&[&short(application), environment, component])
}

/// The private network of an application environment (its workloads' `network`).
pub(crate) fn network_label(application: Uuid, environment: &str) -> String {
    label(&[&short(application), environment])
}

fn label(parts: &[&str]) -> String {
    let joined = parts.join("-");
    if joined.len() <= 63 {
        return joined;
    }
    format!("{}-{}", parts[0], hash(&joined, 8))
}

/// The image of each deployable component: from the request, else the manifest's own pinned
/// image.
///
/// # Errors
///
/// Lists every component without a pinned image and every unknown component in `images`.
pub fn images(
    manifest: &Manifest,
    requested: &BTreeMap<String, String>,
) -> Result<BTreeMap<String, String>, Vec<String>> {
    let (images, unbuilt, mut problems) = plan(manifest, requested);
    problems.extend(
        unbuilt
            .iter()
            .map(|c| format!("images.{c}: an image is required (components built from source)")),
    );
    if problems.is_empty() {
        Ok(images)
    } else {
        Err(problems)
    }
}

/// The variable that describes the other components of the environment (ADR-0162 §1).
pub const COMPONENTS_VARIABLE: &str = "OPNGW_COMPONENTS";
/// Who may call a component (ADR-0162 addendum 2026-12-08): SPIFFE ID patterns for the SDKs'
/// `verifyCaller`, `{"version": 1, "callers": [...]}`; a pattern ending in `/` is a prefix.
pub const CALLERS_VARIABLE: &str = "OPNGW_CALLERS";
/// `optional` or `required` for a component with `mtls` (ADR-0162 §3).
pub const MTLS_VARIABLE: &str = "OPNGW_MTLS";
/// Prefix of the provisioning variables that carry the ids of applications named in `callers`.
pub const APPLICATION_ID_VARIABLE_PREFIX: &str = "opngw-application-id:";

/// The `OPNGW_CALLERS` value of a component: its `callers` resolved to SPIFFE ID patterns in the
/// receiver's environment; without `callers` only its own application and environment.
fn callers_description(
    application: Uuid,
    manifest: &Manifest,
    environment: &str,
    callers: Option<&[String]>,
    variables: &BTreeMap<String, String>,
) -> String {
    let prefix = opngw_core::snapshot::COMPONENT_IDENTITY;
    let own = || format!("{prefix}{application}/{environment}/");
    let patterns: Vec<String> = match callers {
        None => vec![own()],
        Some(callers) => callers
            .iter()
            .filter_map(|caller| {
                let (name, component) = match caller.split_once('/') {
                    Some((name, component)) => (name, component),
                    None => (caller.as_str(), ""),
                };
                let id = if name == manifest.name {
                    application.to_string()
                } else {
                    variables
                        .get(&format!("{APPLICATION_ID_VARIABLE_PREFIX}{name}"))?
                        .clone()
                };
                Some(format!("{prefix}{id}/{environment}/{component}"))
            })
            .collect(),
    };
    serde_json::json!({ "version": 1, "callers": patterns }).to_string()
}

/// Version of the `OPNGW_COMPONENTS` description; a change that breaks readers raises it.
pub const COMPONENTS_VERSION: u32 = 1;

/// `OPNGW_COMPONENTS` of each component (ADR-0162 §1): the other components it reaches by name in
/// the environment's network, `{"version": 1, "components": {"<name>": {"host", "port",
/// "protocol", "url"?}}}`. Listed are components with a port that run as containers: not
/// workflows (they run per invocation), isolates, workers that are only built, or the databases
/// of `kind: postgres` resources (reached through their bindings, ADR-0083). `url` is
/// `http://<host>:<port>` for HTTP, HTTP/2 and gRPC (cleartext inside the network); TCP has none.
/// Components without any such sibling get no variable.
fn components_description(manifest: &Manifest) -> BTreeMap<String, String> {
    let reachable: Vec<(&str, u16, Protocol, bool)> = manifest
        .components
        .iter()
        .filter(|c| {
            c.kind != ComponentKind::Workflow
                && c.isolate.is_none()
                && !c.postgres
                && !(c.kind == ComponentKind::Worker && c.replicas == 0)
        })
        .filter_map(|c| {
            c.port
                .map(|port| (c.name.as_str(), port, c.protocol, c.mtls.is_some()))
        })
        .collect();
    let mut out = BTreeMap::new();
    for component in &manifest.components {
        let mut map = serde_json::Map::new();
        for (name, port, protocol, tls) in &reachable {
            if *name == component.name {
                continue;
            }
            let mut entry = serde_json::json!({
                "host": name,
                "port": port,
                "protocol": protocol,
            });
            if *protocol != Protocol::Tcp {
                let scheme = if *tls { "https" } else { "http" };
                entry["url"] = format!("{scheme}://{name}:{port}").into();
            }
            // Served with the component's identity (ADR-0162 §3).
            if *tls {
                entry["tls"] = true.into();
            }
            map.insert((*name).to_owned(), entry);
        }
        if !map.is_empty() {
            out.insert(
                component.name.clone(),
                serde_json::json!({ "version": COMPONENTS_VERSION, "components": map }).to_string(),
            );
        }
    }
    out
}

/// CPU budget of an isolate without `resources` (ADR-0086); its memory budget is
/// [`opngw_core::manifest::isolate_budget`].
const ISOLATE_CPU_MILLIS: u32 = 100;

/// Ready images by component, and the components that still need a build.
pub type ImagePlan = (BTreeMap<String, String>, Vec<String>);

/// Like [`images`], but components built from source without an image are returned separately:
/// they can be built from the application's repository.
///
/// # Errors
///
/// Lists unpinned images and unknown components in `requested`.
pub fn plan_images(
    manifest: &Manifest,
    requested: &BTreeMap<String, String>,
) -> Result<ImagePlan, Vec<String>> {
    let (images, unbuilt, problems) = plan(manifest, requested);
    if problems.is_empty() {
        Ok((images, unbuilt))
    } else {
        Err(problems)
    }
}

/// Ready images, components without one, and problems.
fn plan(
    manifest: &Manifest,
    requested: &BTreeMap<String, String>,
) -> (BTreeMap<String, String>, Vec<String>, Vec<String>) {
    let mut unbuilt = Vec::new();
    let mut problems = Vec::new();
    for name in requested.keys() {
        if !manifest.components.iter().any(|c| &c.name == name) {
            problems.push(format!("images.{name}: no such component"));
        }
    }
    let mut images = BTreeMap::new();
    for component in &manifest.components {
        let image = requested
            .get(&component.name)
            .cloned()
            .or_else(|| match &component.source {
                opngw_core::manifest::Source::Image(image) => Some(image.clone()),
                opngw_core::manifest::Source::Build(_) => None,
            });
        match image {
            Some(image) if workload::pinned(&image) => {
                images.insert(component.name.clone(), image);
            }
            Some(image) => problems.push(format!(
                "images.{}: {image:?} is not pinned by digest (name@sha256:…)",
                component.name
            )),
            None => unbuilt.push(component.name.clone()),
        }
    }
    (images, unbuilt, problems)
}

/// The first agent release whose runner builds a generated Dockerfile (ADR-0101).
pub const PRESET_RUNNER: &str = "0.1.6";

/// The first agent release that runs class hosts and routes objects in its proxy (ADR-0121).
pub const CLASS_HOST_RUNNER: &str = "0.1.6";

/// Whether a software version (`0.1.6`, `v0.2.0-beta.1`) is at least `need`.
#[must_use]
pub fn version_at_least(version: Option<&str>, need: &str) -> bool {
    let parse = |v: &str| -> Option<(u64, u64, u64)> {
        let core = v.trim().trim_start_matches('v').split(['-', '+']).next()?;
        let mut parts = core.split('.').map(|p| p.parse::<u64>().ok());
        Some((parts.next()??, parts.next()??, parts.next()??))
    };
    matches!((version.and_then(parse), parse(need)), (Some(have), Some(need)) if have >= need)
}

/// A repository address as a Git source for `BuildKit`: an `https` address without `.git` would
/// be fetched as a web page (GitHub's HTML) and read as the Dockerfile.
pub(crate) fn git_url(repository: &str) -> String {
    let url = repository.trim().trim_end_matches('/');
    if url.starts_with("https://") && !url.to_ascii_lowercase().ends_with(".git") {
        format!("{url}.git")
    } else {
        url.to_owned()
    }
}

/// What to build for a component from the application's repository.
///
/// # Errors
///
/// A component with a ready image, or without a Dockerfile and a preset that builds an image.
/// A preset's Dockerfile is generated (ADR-0101) and sent with the build.
pub fn build_spec(
    component: &opngw_core::manifest::Component,
    source: &crate::store::AppSource,
    image: String,
) -> Result<crate::store::BuildSpec, String> {
    let opngw_core::manifest::Source::Build(build) = &component.source else {
        return Err(format!("components.{}: uses a ready image", component.name));
    };
    let (dockerfile, dockerfile_text) = match (&build.dockerfile, component.preset) {
        (Some(dockerfile), _) => (dockerfile.clone(), String::new()),
        (None, Some(preset)) => {
            let text = preset
                .dockerfile(build.command.as_deref(), component.start.as_deref())
                .ok_or_else(|| {
                    format!(
                        "components.{}: preset {} is not built as an image",
                        component.name,
                        preset.as_str()
                    )
                })?;
            (String::new(), text)
        }
        (None, None) => {
            return Err(format!(
                "components.{}: add build.dockerfile or a preset",
                component.name
            ));
        }
    };
    let join = |base: &str, rel: &str| {
        let parts: Vec<&str> = base
            .split('/')
            .chain(rel.split('/'))
            .filter(|p| !p.is_empty() && *p != ".")
            .collect();
        parts.join("/")
    };
    Ok(crate::store::BuildSpec {
        repository: git_url(&source.repository),
        reference: source.branch.clone(),
        context: join(&source.path, &build.context),
        dockerfile,
        dockerfile_text,
        args: build.args.clone(),
        image,
        registry: None,
    })
}

/// Release steps and services of one environment.
///
/// `secrets` holds the last change of every secret of the environment; a referenced secret
/// that does not exist is a problem.
///
/// # Errors
///
/// Lists every problem (unknown environment, workflows, missing secrets, invalid workloads).
#[allow(clippy::too_many_lines)]
pub fn workloads(
    tenant: Uuid,
    application: Uuid,
    manifest: &Manifest,
    environment: &str,
    images: &BTreeMap<String, String>,
    secrets: &BTreeMap<String, OffsetDateTime>,
    variables: &BTreeMap<String, String>,
) -> Result<(Vec<Workload>, Vec<Workload>), Vec<String>> {
    let Some(env) = manifest.environment(environment) else {
        return Err(vec![format!(
            "no environment {environment:?} in the manifest"
        )]);
    };
    let app = short(application);
    let network = network_label(application, environment);
    let mut problems = Vec::new();
    let mut releases = Vec::new();
    let mut services = Vec::new();
    let siblings = components_description(manifest);
    for component in &manifest.components {
        if component.kind == ComponentKind::Workflow
            && component.port.is_none()
            && component.isolate.is_none()
        {
            problems.push(format!(
                "components.{}: the workflow engine calls a workflow over HTTP; set port (or \
                 isolate settings)",
                component.name
            ));
            continue;
        }
        let Some(image) = images.get(&component.name) else {
            problems.push(format!("images.{}: missing", component.name));
            continue;
        };
        let overrides = env.overrides.get(&component.name);
        // A worker without replicas is only built: other components start its image
        // (`${OPNGW_IMAGE_<component>}`, ADR-0136 §2 addendum 2026-12-07).
        if component.kind == ComponentKind::Worker
            && overrides
                .and_then(|o| o.replicas)
                .unwrap_or(component.replicas)
                == 0
        {
            continue;
        }
        let mut vars = component.env.clone();
        let mut refs = component.secrets.clone();
        if let Some(o) = overrides {
            vars.extend(o.env.clone());
            refs.extend(o.secrets.clone());
        }
        // A variable comes from one place: an override wins over the other kind.
        for key in overrides.map(|o| o.env.keys()).into_iter().flatten() {
            refs.remove(key);
        }
        for key in overrides.map(|o| o.secrets.keys()).into_iter().flatten() {
            vars.remove(key);
        }
        let builtin = |name: &str| match name {
            "OPNGW_IDENTITY_AUDIENCE" => Some(pool_name(application, environment, &component.name)),
            "OPNGW_APPLICATION" => Some(application.to_string()),
            "OPNGW_ENVIRONMENT" => Some(environment.to_owned()),
            "OPNGW_COMPONENT" => Some(component.name.clone()),
            _ => name
                .strip_prefix(opngw_core::manifest::IMAGE_VARIABLE_PREFIX)
                .and_then(|c| images.get(c).cloned()),
        };
        for (key, value) in &mut vars {
            match opngw_core::manifest::expand(value, &|name| {
                variables.get(name).cloned().or_else(|| builtin(name))
            }) {
                Ok(expanded) => *value = expanded,
                Err(e) => problems.push(format!("components.{}.env.{key}: {e}", component.name)),
            }
        }
        // The SDK endpoint of the bindings (ADR-0083) and, for PostgreSQL, the application
        // role's password as `OPNGW_BINDING_<NAME>_PASSWORD`; runners pass these `OPNGW_`
        // variables.
        // Workflows run on demand; Durable Objects would put them into their environment's
        // object host, whose every change restarts the objects (ADR-0091).
        let objects = component.kind != ComponentKind::Workflow;
        let unique_key = |class: &str| object_unique_key(application, environment, class);
        if let Some(description) = manifest.bindings_description(
            variables,
            objects.then_some(&unique_key as &dyn Fn(&str) -> String),
        ) {
            vars.insert(
                "OPNGW_BINDINGS_URL".to_owned(),
                "http://opngw-bindings".to_owned(),
            );
            vars.insert("OPNGW_BINDINGS".to_owned(), description);
            for (name, spec) in &manifest.resources {
                if spec.kind == opngw_core::manifest::ResourceKind::Postgres
                    && (spec.is_binding() || spec.runs_postgres())
                {
                    refs.entry(binding_password_variable(name))
                        .or_insert_with(|| format!("{name}-password"));
                }
            }
        }
        // The other components a container reaches by name (ADR-0162 §1).
        if component.isolate.is_none()
            && !component.postgres
            && let Some(description) = siblings.get(&component.name)
        {
            vars.insert(COMPONENTS_VARIABLE.to_owned(), description.clone());
        }
        // Served with TLS and the component's identity (ADR-0162 §3).
        if let Some(mtls) = component.mtls {
            vars.insert(MTLS_VARIABLE.to_owned(), mtls.as_str().to_owned());
        }
        // The environment's ACME key, to these components only (ADR-0162 §3).
        if component.acme
            && let (Some(directory), Some(kid)) = (
                variables.get(crate::provision::ACME_DIRECTORY),
                variables.get(crate::provision::ACME_KID),
            )
        {
            vars.insert("OPNGW_ACME_DIRECTORY".to_owned(), directory.clone());
            vars.insert("OPNGW_ACME_EAB_KID".to_owned(), kid.clone());
            refs.insert(
                "OPNGW_ACME_EAB_HMAC".to_owned(),
                crate::provision::ACME_SECRET.to_owned(),
            );
        }
        // Who may call it, for the SDKs' verifyCaller (ADR-0162 addendum 2026-12-08).
        if !component.postgres {
            vars.insert(
                CALLERS_VARIABLE.to_owned(),
                callers_description(
                    application,
                    manifest,
                    environment,
                    component.callers.as_deref(),
                    variables,
                ),
            );
        }
        // Object hosts answer the object protocol with the invocation token (ADR-0121 §4).
        let invoked = component_invoked(component) || defines_classes(manifest, &component.name);
        if invoked {
            refs.insert(
                INVOCATION_TOKEN_VARIABLE.to_owned(),
                INVOCATION_TOKEN.to_owned(),
            );
        }
        let mut revision = String::new();
        for (key, name) in &refs {
            match secrets.get(name) {
                Some(updated) => {
                    use std::fmt::Write;
                    let _ = write!(revision, "{name}@{};", updated.unix_timestamp_nanos());
                }
                None => problems.push(format!(
                    "components.{}.secrets.{key}: secret {name:?} is not set for {environment}",
                    component.name
                )),
            }
        }
        let secret_revision = if revision.is_empty() {
            String::new()
        } else {
            hash(&revision, 12)
        };
        let resources = overrides
            .and_then(|o| o.resources)
            .unwrap_or(component.resources);
        let base = Workload {
            id: workload_id(application, environment, &component.name),
            tenant: tenant.to_string(),
            application: application.to_string(),
            environment: environment.to_owned(),
            component: component.name.clone(),
            kind: WorkloadKind::Service,
            image: image.clone(),
            command: Vec::new(),
            env: vars,
            secrets: refs,
            secret_revision,
            port: None,
            publish: false,
            replicas: 1,
            cpu_millis: resources.cpu_millis,
            memory_bytes: resources.memory_bytes,
            volumes: Vec::new(),
            health: None,
            network: network.clone(),
            postgres_backup: component.postgres,
            postgres_restore: None,
            isolate: None,
            asleep: false,
            runtime_class: None,
        };
        if let Some(isolate) = &component.isolate {
            // An isolate in the tenant's workerd host (ADR-0086): its budget is the manifest's,
            // at least the smallest (raised with a warning, ADR-0086 addendum 2026-12-08).
            services.push(Workload {
                publish: !component.routes.is_empty() || invoked,
                memory_bytes: Some(opngw_core::manifest::isolate_budget(resources.memory_bytes)),
                cpu_millis: Some(resources.cpu_millis.unwrap_or(ISOLATE_CPU_MILLIS)),
                isolate: Some(isolate.clone()),
                ..base
            });
            continue;
        }
        if let Some(release) = &component.release {
            releases.push(Workload {
                id: label(&[&app, environment, &component.name, "release"]),
                kind: WorkloadKind::Release,
                command: release
                    .command
                    .split_whitespace()
                    .map(str::to_owned)
                    .collect(),
                ..base.clone()
            });
        }
        let routed = !component.routes.is_empty() && component.protocol != Protocol::Tcp;
        // The runner calls invoked components on their published port (ADR-0087); a workflow
        // runs one instance while it has work. The gateways pass service bindings to the
        // published port as well (ADR-0087 §5), so every component a binding may name (an HTTP
        // port, not a workflow) is published, with or without a route of its own and whether or
        // not a binding names it yet: a binding made later works at once. Published ports are
        // bound to the runner's internal address only.
        let workflow = component.kind == ComponentKind::Workflow;
        let bindable = !workflow && component.protocol != Protocol::Tcp;
        services.push(Workload {
            command: if component.command.is_empty() {
                component.start.as_deref().map_or_else(Vec::new, |s| {
                    s.split_whitespace().map(str::to_owned).collect()
                })
            } else {
                component.command.clone()
            },
            port: component.port,
            publish: routed || ((invoked || bindable) && component.port.is_some()),
            replicas: if workflow {
                1
            } else {
                overrides
                    .and_then(|o| o.replicas)
                    .unwrap_or(component.replicas)
            },
            volumes: component
                .volumes
                .iter()
                .map(|v| Mount {
                    name: label(&[&app, environment, &v.name]),
                    path: v.path.clone(),
                })
                .collect(),
            health: component
                .health
                .as_ref()
                .filter(|_| routed)
                .map(|h| Health {
                    path: h.path.clone(),
                    interval_seconds: u32::try_from(h.interval_seconds).unwrap_or(u32::MAX),
                    timeout_seconds: u32::try_from(h.timeout_seconds).unwrap_or(u32::MAX),
                }),
            ..base
        });
    }
    for w in releases.iter().chain(&services) {
        if let Err(e) = w.check() {
            problems.push(format!("components.{}: {e}", w.component));
        }
    }
    if problems.is_empty() {
        Ok((releases, services))
    } else {
        Err(problems)
    }
}

/// A Durable Object namespace's unique key, `<application id>-<environment>-<class>`: workerd's
/// `uniqueKey`, the directory of its objects and the key its ids are made with (ADR-0091,
/// ADR-0121).
#[must_use]
pub fn object_unique_key(application: Uuid, environment: &str, class_name: &str) -> String {
    format!("{application}-{environment}-{class_name}")
}

/// The variable that carries a PostgreSQL binding's application password (ADR-0083):
/// `OPNGW_BINDING_<NAME>_PASSWORD`, the name in upper case with `-` as `_`.
#[must_use]
pub fn binding_password_variable(name: &str) -> String {
    format!(
        "OPNGW_BINDING_{}_PASSWORD",
        name.to_ascii_uppercase().replace('-', "_")
    )
}

/// What the reported containers say about a set of workloads.
#[derive(Debug, PartialEq, Eq)]
enum Progress {
    Waiting,
    Done,
    Failed(String),
}

/// Release steps: done when each exited with 0, failed when one failed.
fn release_progress(releases: &[Workload], containers: &[ContainerState]) -> Progress {
    let mut done = true;
    for w in releases {
        let fingerprint = w.fingerprint();
        let state = containers
            .iter()
            .find(|c| c.workload_id == w.id && c.fingerprint == fingerprint);
        match state {
            Some(c) if c.state == "exited" => {}
            Some(c) if c.state == "failed" => {
                let detail = c
                    .exit_code
                    .map(|code| format!("exit code {code}"))
                    .or_else(|| c.message.clone())
                    .unwrap_or_default();
                return Progress::Failed(format!(
                    "release step of {} failed: {detail}",
                    w.component
                ));
            }
            _ => done = false,
        }
    }
    if done {
        Progress::Done
    } else {
        Progress::Waiting
    }
}

/// Services: done when every replica of the new version runs (and passes its readiness check).
/// The release step: first what it needs (started and ready), then the release workloads.
async fn releasing(
    state: &AppState,
    d: &AppDeployment,
    elapsed: time::Duration,
) -> Result<(), String> {
    let containers = containers(state, d).await?;
    let running = previous(state, d).await?;
    let needed = release_dependencies(d, &running);
    if !needed.is_empty() {
        let started = containers
            .iter()
            .any(|c| d.releases.iter().any(|r| r.id == c.workload_id));
        if !started {
            if service_progress(&needed, &containers) == Progress::Done {
                let mut workloads = running;
                workloads.extend(needed);
                workloads.extend(d.releases.iter().cloned());
                assign(state, d, &workloads).await?;
            } else if elapsed > release_timeout(d) + PULL_ALLOWANCE {
                let detail = last_problem(&needed, &containers)
                    .map_or_else(String::new, |p| format!(": {p}"));
                fail(
                    state,
                    d,
                    &format!("what the release step needs did not become ready{detail}"),
                )
                .await?;
            }
            return Ok(());
        }
    }
    match release_progress(&d.releases, &containers) {
        Progress::Done => {
            if advance(state, d, DeploymentStatus::RollingOut).await? {
                assign(state, d, &d.services).await?;
            }
        }
        Progress::Failed(message) => fail(state, d, &message).await?,
        Progress::Waiting => {
            let limit = release_timeout(d) + PULL_ALLOWANCE;
            if elapsed > limit {
                fail(state, d, "the release step did not finish in time").await?;
            }
        }
    }
    Ok(())
}

/// New services the release step needs: what the released components depend on (transitively)
/// and opngw's PostgreSQL instances (migrations need them), unless the previous version runs them
/// already; e.g. the database on the first deployment.
fn release_dependencies(d: &AppDeployment, running: &[Workload]) -> Vec<Workload> {
    let Ok(manifest) = opngw_core::manifest::parse(&d.manifest) else {
        return Vec::new();
    };
    let mut wanted = BTreeSet::new();
    let mut open: Vec<String> = d.releases.iter().map(|w| w.component.clone()).collect();
    while let Some(name) = open.pop() {
        if let Some(component) = manifest.components.iter().find(|c| c.name == name) {
            for dependency in &component.depends_on {
                if wanted.insert(dependency.clone()) {
                    open.push(dependency.clone());
                }
            }
        }
    }
    d.services
        .iter()
        .filter(|w| w.postgres_backup || wanted.contains(&w.component))
        .filter(|w| !running.iter().any(|r| r.component == w.component))
        .cloned()
        .collect()
}

fn service_progress(services: &[Workload], containers: &[ContainerState]) -> Progress {
    for w in services {
        let fingerprint = w.fingerprint();
        for replica in 0..w.replicas {
            let ready = containers.iter().any(|c| {
                c.workload_id == w.id
                    && c.replica == replica
                    && c.fingerprint == fingerprint
                    && match c.state.as_str() {
                        "healthy" => true,
                        // PostgreSQL reports healthy once it answers on TCP (the runner asks it).
                        "running" => w.health.is_none() && !w.postgres_backup,
                        _ => false,
                    }
            });
            if !ready {
                return Progress::Waiting;
            }
        }
    }
    Progress::Done
}

/// The last problem reported for the new version, for the message of a timed-out deployment.
fn last_problem(workloads: &[Workload], containers: &[ContainerState]) -> Option<String> {
    workloads.iter().find_map(|w| {
        let fingerprint = w.fingerprint();
        containers
            .iter()
            .filter(|c| c.workload_id == w.id && c.fingerprint == fingerprint)
            .find(|c| matches!(c.state.as_str(), "failed" | "unhealthy"))
            .map(|c| {
                format!(
                    "{} replica {}: {}{}",
                    w.component,
                    c.replica,
                    c.state,
                    c.message
                        .as_deref()
                        .map_or_else(String::new, |m| format!(" ({m})"))
                )
            })
    })
}

/// Whether a container of `workload` takes requests: healthy, or running without a health check.
fn ready(c: &ContainerState, workload: &Workload) -> bool {
    c.workload_id == workload.id
        && match c.state.as_str() {
            "healthy" => true,
            "running" => workload.health.is_none(),
            _ => false,
        }
}

/// Pools and routes of a live deployment: one pool per routed component with the published
/// addresses of its ready containers (of any version, so the gateway keeps reaching old
/// containers while new ones take over), and the manifest's routes in the normal route model.
/// Components without a ready container are left out. Access rules name a user directory by
/// name (or id); the snapshot knows it by id, so a route whose directory the tenant does not have
/// is left out instead of failing the configuration of every tenant.
fn routing(
    d: &AppDeployment,
    containers: &[ContainerState],
    directories: &[crate::gateway::Directory],
    scale: Option<&crate::store::EnvironmentScale>,
    restarting: &BTreeSet<String>,
) -> Option<TenantRouting> {
    let manifest = opngw_core::manifest::parse(&d.manifest).ok()?;
    let mut routing = TenantRouting::default();
    let preview = opngw_core::manifest::preview_of(&d.environment).map(|(_, number)| number);
    for component in &manifest.components {
        if component.routes.is_empty() || component.protocol == Protocol::Tcp {
            continue;
        }
        let Some(workload) = d.services.iter().find(|w| w.component == component.name) else {
            continue;
        };
        let mut targets: Vec<String> = containers
            .iter()
            .filter(|c| c.node_id == d.node_id && ready(c, workload))
            .filter_map(|c| c.address.clone())
            .collect();
        targets.sort();
        targets.dedup();
        // The isolate host it runs in, for the gateways' limit of requests in flight per host.
        let isolate_host = containers
            .iter()
            .filter(|c| c.node_id == d.node_id && ready(c, workload) && c.address.is_some())
            .find_map(|c| c.isolate_host.as_deref())
            .map(|host| format!("{}/{host}", d.node_id));
        // A sleeping component keeps its pool (empty while it sleeps), so the gateway holds its
        // requests and wakes it (ADR-0085).
        let sleeps = scale.filter(|s| s.config.participants.contains(&component.name));
        if sleeps.is_some_and(|s| {
            matches!(
                s.state,
                crate::store::ScaleState::Stopping | crate::store::ScaleState::Idle
            )
        }) {
            targets.clear();
        }
        // An isolate that served and lost its host keeps its routes, without targets: the gateway
        // answers 503 with Retry-After, never 404 for a component that exists (ADR-0086
        // addendum 2026-12-08; which ones, [`RestartGrace::held`]).
        let restarts = targets.is_empty() && sleeps.is_none() && restarting.contains(&workload.id);
        if targets.is_empty() && sleeps.is_none() && !restarts {
            continue;
        }
        let isolate_host = isolate_host.filter(|_| !targets.is_empty());
        let pool = pool_name(d.application_id, &d.environment, &component.name);
        routing.pools.push(PoolConfig {
            name: pool.clone(),
            targets,
            // The runner checks readiness (any 2xx/3xx) and only ready containers become
            // targets; a second check by the gateway would only disagree with it.
            health_check: None,
            // A component with `mtls` serves TLS with its identity; the gateways present their
            // target client certificate and check the component's name (ADR-0162 §3).
            tls: component.mtls.is_some(),
            tls_name: component.mtls.map(|_| component.name.clone()),
            circuit_breaker: None,
            slow_start_ms: None,
            protocol: match component.protocol {
                Protocol::Http2 | Protocol::Grpc => UpstreamProtocol::Http2,
                Protocol::Http | Protocol::Tcp => UpstreamProtocol::Http1,
            },
            wake: sleeps.is_some(),
            restarting: restarts,
            isolate_host,
        });
        for route in &component.routes {
            // A preview serves its routes on hosts of its own (ADR-0100).
            let host = match preview {
                Some(number) => match opngw_core::manifest::preview_host(&route.host, number) {
                    Some(host) => host,
                    None => continue,
                },
                None => route.host.clone(),
            };
            let mut access = route.access.clone();
            if let Err(name) = directory_ids(&mut access, directories) {
                tracing::error!(
                    application = %d.application_id,
                    host = %route.host,
                    prefix = %route.prefix,
                    directory = name,
                    "route left out: the tenant has no such user directory"
                );
                continue;
            }
            let config = serde_json::json!({
                "host": host,
                "prefix": route.prefix,
                "pool": pool,
                "access": access,
                "rate_limits": route.rate_limits,
                "tenant": d.tenant_id.to_string(),
            });
            match serde_json::from_value::<RouteConfig>(config) {
                Ok(mut config) => {
                    route_options(&mut config, route);
                    routing.routes.push(config);
                }
                Err(err) => tracing::error!(error = %err, "cannot build an application route"),
            }
        }
    }
    routing.images = image_hosts(&manifest, &routing.routes, d.tenant_id);
    Some(routing)
}

/// The hosts of an application with an `images` resource (ADR-0131 §3): every host its routes
/// serve, with the origins of all its `images` resources.
fn image_hosts(
    manifest: &opngw_core::manifest::Manifest,
    routes: &[RouteConfig],
    tenant: Uuid,
) -> Vec<opngw_core::snapshot::ImageHost> {
    let images: Vec<_> = manifest
        .resources
        .values()
        .filter(|spec| spec.kind == opngw_core::manifest::ResourceKind::Images)
        .collect();
    if images.is_empty() {
        return Vec::new();
    }
    let mut origins: Vec<String> = images.iter().flat_map(|s| s.origins.clone()).collect();
    origins.sort();
    origins.dedup();
    let mut hosts: Vec<&str> = routes.iter().filter_map(|r| r.host.as_deref()).collect();
    hosts.sort_unstable();
    hosts.dedup();
    hosts
        .into_iter()
        .filter(|h| !h.starts_with("*."))
        .map(|host| opngw_core::snapshot::ImageHost {
            host: host.to_owned(),
            tenant: tenant.to_string(),
            origins: origins.clone(),
        })
        .collect()
}

/// The options of a manifest route on its gateway route (ADR-0082): timeout, retries, CORS,
/// body limit and WebSocket upgrades.
fn route_options(config: &mut RouteConfig, route: &opngw_core::manifest::Route) {
    config.timeout_ms = route.timeout_seconds.map(|s| s * 1000);
    config.retries = route
        .retries
        .map(|attempts| opngw_core::config::RetryConfig {
            attempts,
            per_try_timeout_ms: None,
            on: vec![502, 503, 504],
        });
    config.cors.clone_from(&route.cors);
    config.max_body_bytes = route.max_body_bytes;
    config.websockets = route.websocket;
}

/// Request validation of the routed `api` components that name an OpenAPI document (ADR-0082):
/// one schema per component (its pool name as id), referenced by the component's routes.
fn with_openapi(
    routing: &mut TenantRouting,
    d: &AppDeployment,
    documents: &BTreeMap<String, String>,
) {
    let Ok(manifest) = opngw_core::manifest::parse(&d.manifest) else {
        return;
    };
    for component in &manifest.components {
        let Some(openapi) = &component.openapi else {
            continue;
        };
        if openapi.validation == opngw_core::firewall::WafMode::Off {
            continue;
        }
        let Some(document) = documents
            .get(&component.name)
            .and_then(|text| serde_json::from_str(text).ok())
        else {
            continue;
        };
        let pool = pool_name(d.application_id, &d.environment, &component.name);
        let mut used = false;
        for route in routing.routes.iter_mut().filter(|r| r.pool == pool) {
            route.schema = Some(pool.clone());
            used = true;
        }
        if used {
            routing.schemas.push(opngw_core::firewall::SchemaConfig {
                id: pool,
                tenant: Some(d.tenant_id.to_string()),
                mode: openapi.validation,
                document,
            });
        }
    }
}

/// Applies the replicas set without a commit (ADR-0082) to the services of an environment.
pub(crate) async fn apply_replicas(
    state: &AppState,
    application: Uuid,
    environment: &str,
    services: &mut [Workload],
) -> Result<(), String> {
    let overrides = state
        .hosting
        .replica_overrides(application)
        .await
        .map_err(|e| e.to_string())?;
    for (_, component, replicas) in overrides.iter().filter(|(e, _, _)| e == environment) {
        for w in services.iter_mut().filter(|w| &w.component == component) {
            w.replicas = *replicas;
        }
    }
    Ok(())
}

/// Replaces the directory names in `access` with the ids the snapshot uses; `Err` names the
/// directory the tenant does not have.
fn directory_ids(
    access: &mut opngw_core::auth::RouteAccess,
    directories: &[crate::gateway::Directory],
) -> Result<(), String> {
    let names = access
        .oauth
        .as_mut()
        .map(|o| &mut o.directory)
        .into_iter()
        .chain(access.zero_trust.as_mut().map(|z| &mut z.directory));
    for name in names {
        let found = directories
            .iter()
            .find(|d| d.id.to_string() == *name)
            .or_else(|| directories.iter().find(|d| d.name == *name))
            .ok_or_else(|| name.clone())?;
        *name = found.id.to_string();
    }
    Ok(())
}

/// Something about a deployment its status does not tell: it can be `succeeded` while the
/// gateways do not serve some of its routes.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, utoipa::ToSchema)]
pub struct DeploymentWarning {
    /// `routes_withheld`: the gateways do not serve the routes in `routes`.
    /// `isolate_memory_raised` (reason `below_minimum`): an isolate's `resources.memory` is
    /// below 128 MiB and it runs with 128 MiB (`entries`: `component:<name>`; ADR-0086 addendum
    /// 2026-12-08).
    /// `isolate_heap_oom` (reason `heap_exhausted`): an isolate reached its V8 heap limit and its
    /// host was started again; `message` and `suggested_memory` name the memory to set
    /// (`entries`: `component:<name>`).
    /// `directory_schema`: the deployment could not apply the roles, groups or profile fields in
    /// `entries` its manifest defines (ADR-0076 addendum "directory schema").
    pub code: &'static str,
    /// Why: `directory_unverified` (the routes admit people of a user directory whose domain is
    /// not verified yet; the gateways answer them with 401 until it is) or `directory_missing`
    /// (the tenant has no user directory of that name; the gateways leave the routes out);
    /// for `directory_schema` `managed_elsewhere` (another application's manifest defines them),
    /// `differs` (people made them with other settings) or `in_use` (dropped from the manifest
    /// or of a changed type, but people still have them).
    pub reason: &'static str,
    /// The user directory (its name, or the id the manifest gives).
    pub directory: String,
    /// Hosts of those routes.
    pub hosts: Vec<String>,
    /// The routes as host and path prefix (`shop.example.com/account`).
    pub routes: Vec<String>,
    /// `directory_schema`: the roles, groups and profile fields concerned, as `role:<name>`,
    /// `group:<name>` and `attribute:<key>`.
    pub entries: Vec<String>,
    /// What to do, for people.
    pub message: String,
    /// `isolate_heap_oom`: the `resources.memory` to set, as in the manifest (`256Mi`); absent
    /// when the isolate already has the largest budget.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub suggested_memory: Option<String>,
}

/// A user directory or token issuer of a tenant, as the gateways know it.
#[derive(Debug, Clone)]
pub struct KnownDirectory {
    pub id: Uuid,
    pub name: String,
    /// `false` for a user directory whose domain is not verified yet: the gateways only receive
    /// directories with a proven domain (ADR-0048) and serve routes naming it closed
    /// (ADR-0115 §5).
    pub served: bool,
}

/// The routes of a deployment the gateways withhold because of the user directories they name:
/// [`routing`] leaves out a route naming a directory the tenant does not have, the snapshot
/// serves one naming a directory with an unverified domain closed.
#[must_use]
pub fn withheld_routes(
    manifest: &Manifest,
    environment: &str,
    directories: &[KnownDirectory],
) -> Vec<DeploymentWarning> {
    let preview = opngw_core::manifest::preview_of(environment).map(|(_, number)| number);
    // Per (reason, directory): the routes, as (host, prefix).
    let mut withheld: BTreeMap<(&'static str, String), BTreeSet<(String, String)>> =
        BTreeMap::new();
    for component in &manifest.components {
        if component.protocol == Protocol::Tcp {
            continue;
        }
        for route in &component.routes {
            let host = match preview {
                Some(number) => match opngw_core::manifest::preview_host(&route.host, number) {
                    Some(host) => host,
                    None => continue,
                },
                None => route.host.clone(),
            };
            let names = route
                .access
                .oauth
                .as_ref()
                .map(|o| &o.directory)
                .into_iter()
                .chain(route.access.zero_trust.as_ref().map(|z| &z.directory));
            for name in names {
                let found = directories
                    .iter()
                    .find(|d| d.id.to_string() == *name)
                    .or_else(|| directories.iter().find(|d| d.name == *name));
                let key = match found {
                    None => ("directory_missing", name.clone()),
                    Some(d) if !d.served => ("directory_unverified", d.name.clone()),
                    Some(_) => continue,
                };
                withheld
                    .entry(key)
                    .or_default()
                    .insert((host.clone(), route.prefix.clone()));
            }
        }
    }
    withheld
        .into_iter()
        .map(|((reason, directory), routes)| {
            let mut hosts: Vec<String> = routes.iter().map(|(h, _)| h.clone()).collect();
            hosts.dedup();
            let message = if reason == "directory_missing" {
                format!(
                    "the tenant has no user directory {directory:?}: the gateways leave out the \
                     routes that name it"
                )
            } else {
                format!(
                    "the domain of the user directory {directory:?} is not verified: the gateways \
                     answer the routes that name it with 401 until it is (verify the directory's \
                     domain)"
                )
            };
            DeploymentWarning {
                code: "routes_withheld",
                reason,
                directory,
                hosts,
                routes: routes
                    .into_iter()
                    .map(|(host, prefix)| {
                        if prefix == "/" {
                            host
                        } else {
                            format!("{host}{prefix}")
                        }
                    })
                    .collect(),
                entries: Vec::new(),
                message,
                suggested_memory: None,
            }
        })
        .collect()
}

/// Isolates whose `resources.memory` in `environment` is below the smallest budget: raised to it
/// (ADR-0086 addendum 2026-12-08; rejected from v0.3).
#[must_use]
pub fn raised_isolate_budgets(manifest: &Manifest, environment: &str) -> Vec<DeploymentWarning> {
    let Some(env) = manifest.environment(environment) else {
        return Vec::new();
    };
    let min = opngw_core::manifest::ISOLATE_MIN_MEMORY;
    manifest
        .components
        .iter()
        .filter(|c| c.isolate.is_some())
        .filter_map(|c| {
            let resources = env
                .overrides
                .get(&c.name)
                .and_then(|o| o.resources)
                .unwrap_or(c.resources);
            let memory = resources.memory_bytes.filter(|m| *m < min)?;
            Some(DeploymentWarning {
                code: "isolate_memory_raised",
                reason: "below_minimum",
                directory: String::new(),
                hosts: Vec::new(),
                routes: Vec::new(),
                entries: vec![format!("component:{}", c.name)],
                message: format!(
                    "components.{}.resources.memory is {} MiB; an isolate runs with at least {} \
                     MiB, so it runs with that (set {}Mi or more; from v0.3 a smaller value is \
                     rejected)",
                    c.name,
                    memory >> 20,
                    min >> 20,
                    min >> 20
                ),
                suggested_memory: None,
            })
        })
        .collect()
}

/// Isolates of a deployment whose host workerd aborted at their V8 heap limit (restart reason
/// `heap`, ADR-0086 addendum 2026-12-08): the warning `isolate_heap_oom` (reason
/// `heap_exhausted`) names the next memory class to set, unlike a host killed for its memory
/// limit (`memory`).
#[must_use]
pub fn heap_exhausted(d: &AppDeployment, containers: &[ContainerState]) -> Vec<DeploymentWarning> {
    let max = *opngw_core::manifest::ISOLATE_MEMORY.end();
    d.services
        .iter()
        .filter(|w| {
            w.isolate.is_some()
                && containers.iter().any(|c| {
                    c.workload_id == w.id && c.restart.as_ref().is_some_and(|r| r.reason == "heap")
                })
        })
        .map(|w| {
            let budget = opngw_core::manifest::isolate_budget(w.memory_bytes);
            let class = opngw_core::manifest::isolate_heap_class(budget);
            let heap = opngw_core::manifest::isolate_heap_mib(class);
            let next = class.saturating_mul(2);
            let suggested = (next <= max).then(|| format!("{}Mi", next >> 20));
            let advice = suggested.as_ref().map_or_else(
                || "it already has the largest budget; reduce what it keeps in memory".to_owned(),
                |memory| format!("set resources.memory: {memory}"),
            );
            DeploymentWarning {
                code: "isolate_heap_oom",
                reason: "heap_exhausted",
                directory: String::new(),
                hosts: Vec::new(),
                routes: Vec::new(),
                entries: vec![format!("component:{}", w.component)],
                message: format!(
                    "the isolate of components.{} reached its V8 heap limit ({heap} MiB with a \
                     budget of {} MiB) and its host was started again; {advice}",
                    w.component,
                    budget >> 20
                ),
                suggested_memory: suggested,
            }
        })
        .collect()
}

/// Rebuilds the routing of all live deployments and publishes a new snapshot when it changed
/// (also when an application was deleted with its routing).
/// How long the routes of an isolate whose host is gone stay (answered with 503).
pub const RESTART_GRACE: Duration = Duration::from_secs(60);

/// A routed component of a live deployment, as [`RestartGrace::held`] needs it.
#[derive(Debug)]
pub struct Routed<'a> {
    /// The component's workload.
    pub workload: &'a str,
    /// Served by a workerd isolate host (ADR-0086).
    pub isolate: bool,
    /// It has a ready container now.
    pub ready: bool,
    /// The restart its starting container reports (the runner restarts a host in place).
    pub restart: Option<&'a crate::store::Restart>,
    /// Its routes go away at once: its environment sleeps (the wake path, ADR-0085) or its
    /// tenant is suspended or waits for its deletion.
    pub paused: bool,
}

/// Since when an isolate lost its host.
#[derive(Debug)]
struct Lost {
    since: tokio::time::Instant,
    /// The restart reported while it was gone (a later one counts anew).
    restart: Option<i64>,
    /// Logged as `isolate_host_not_back`; routed as usual since.
    expired: bool,
}

/// Isolates whose host went away while they served (ADR-0086 addendum 2026-12-08), by
/// deployment and workload, on this control plane's clock.
#[derive(Debug, Default)]
pub struct RestartGrace {
    /// Isolates with a ready container at their last pass.
    ready: BTreeSet<(Uuid, String)>,
    lost: BTreeMap<(Uuid, String), Lost>,
    seen: BTreeSet<(Uuid, String)>,
}

impl RestartGrace {
    /// The workloads of `deployment` whose routes stay without a ready container, for at most
    /// [`RESTART_GRACE`]: an isolate that had a ready container at an earlier pass (its host was
    /// killed, stalled or is starting again; the runner reports it before and after the restart),
    /// and any component the runner reports starting with a restart. Never a first start, a
    /// sleeping environment or a suspended tenant; an undeployed or deleted deployment is not
    /// routed at all. One not back in time is logged once (`isolate_host_not_back`) and routed as
    /// usual: left out until it answers.
    pub fn held(&mut self, deployment: Uuid, routed: &[Routed<'_>]) -> BTreeSet<String> {
        let now = tokio::time::Instant::now();
        let mut held = BTreeSet::new();
        for r in routed {
            let key = (deployment, r.workload.to_owned());
            self.seen.insert(key.clone());
            if r.paused {
                self.ready.remove(&key);
                self.lost.remove(&key);
                continue;
            }
            if r.ready {
                if r.isolate {
                    self.ready.insert(key.clone());
                }
                self.lost.remove(&key);
                continue;
            }
            let restart = r.restart.map(|x| x.at.unix_timestamp());
            if !self.ready.contains(&key) && restart.is_none() && !self.lost.contains_key(&key) {
                // A first start: nothing to keep.
                continue;
            }
            let lost = self.lost.entry(key.clone()).or_insert(Lost {
                since: now,
                restart,
                expired: false,
            });
            if restart.is_some() && lost.restart != restart {
                // Another restart: it counts anew.
                *lost = Lost {
                    since: now,
                    restart,
                    expired: false,
                };
            }
            if now.duration_since(lost.since) < RESTART_GRACE {
                held.insert(r.workload.to_owned());
            } else if !lost.expired {
                lost.expired = true;
                self.ready.remove(&key);
                tracing::warn!(
                    event = "isolate_host_not_back",
                    deployment = %deployment,
                    workload = %r.workload,
                    reason = r.restart.map_or("gone", |x| x.reason.as_str()),
                    "isolate host not back within 60 s; its routes are removed"
                );
            }
        }
        held
    }

    /// Forgets deployments and workloads no pass saw since the last call (undeployed, deleted).
    pub fn finish(&mut self) {
        let seen = std::mem::take(&mut self.seen);
        self.ready.retain(|key| seen.contains(key));
        self.lost.retain(|key, _| seen.contains(key));
    }
}

/// The routed components of a live deployment for [`RestartGrace::held`].
fn routed<'a>(
    d: &'a AppDeployment,
    containers: &'a [ContainerState],
    scale: Option<&crate::store::EnvironmentScale>,
    suspended: bool,
) -> Vec<Routed<'a>> {
    let Ok(manifest) = opngw_core::manifest::parse(&d.manifest) else {
        return Vec::new();
    };
    manifest
        .components
        .iter()
        .filter(|c| !c.routes.is_empty() && c.protocol != Protocol::Tcp)
        .filter_map(|component| {
            let workload = d.services.iter().find(|w| w.component == component.name)?;
            let mine = || {
                containers
                    .iter()
                    .filter(|c| c.node_id == d.node_id && c.workload_id == workload.id)
            };
            Some(Routed {
                workload: &workload.id,
                isolate: component.kind == ComponentKind::Isolate,
                ready: mine().any(|c| ready(c, workload)),
                restart: mine()
                    .filter(|c| c.state == "starting")
                    .find_map(|c| c.restart.as_ref()),
                paused: suspended
                    || scale.is_some_and(|s| s.config.participants.contains(&component.name)),
            })
        })
        .collect()
}

async fn sync_routing(
    state: &AppState,
    published: &mut Option<String>,
    grace: &mut RestartGrace,
) -> Result<(), String> {
    let mut rows = Vec::new();
    let suspended = state
        .hosting
        .suspended_tenants()
        .await
        .map_err(|e| e.to_string())?;
    let scaled = state
        .runners
        .scaled_environments()
        .await
        .map_err(|e| e.to_string())?;
    for d in state
        .hosting
        .live_app_deployments()
        .await
        .map_err(|e| e.to_string())?
    {
        let containers = state
            .runners
            .application_containers(d.application_id)
            .await
            .map_err(|e| e.to_string())?;
        let directories = crate::api::config::issuers(state, d.tenant_id)
            .await
            .map_err(|e| format!("{e:?}"))?;
        let scale = scaled.iter().find(|s| {
            s.config.application == d.application_id && s.config.environment == d.environment
        });
        let documents = state
            .hosting
            .deployment_openapi(d.id)
            .await
            .map_err(|e| e.to_string())?;
        let restarting = grace.held(
            d.id,
            &routed(&d, &containers, scale, suspended.contains(&d.tenant_id)),
        );
        if let Some(mut routing) = routing(&d, &containers, &directories, scale, &restarting)
            .filter(|r| !r.routes.is_empty())
        {
            with_openapi(&mut routing, &d, &documents);
            let text = serde_json::to_string(&routing).map_err(|e| e.to_string())?;
            rows.push((d.application_id, d.environment.clone(), d.tenant_id, text));
        }
    }
    grace.finish();
    let stored = state
        .hosting
        .application_routing()
        .await
        .map_err(|e| e.to_string())?;
    if stored != rows {
        state
            .hosting
            .replace_application_routing(&rows)
            .await
            .map_err(|e| e.to_string())?;
    }
    // Bindings of environments (ADR-0083); a standalone PostgreSQL database becomes a target
    // once its container runs.
    let bindings = state
        .databases
        .binding_routes()
        .await
        .map_err(|e| e.to_string())?;
    let digest = format!("{rows:?}{bindings:?}");
    if published.as_ref() != Some(&digest) {
        if published.is_some() || !rows.is_empty() || !bindings.is_empty() {
            let version = crate::api::republish(state, None)
                .await
                .map_err(|e| format!("cannot publish the configuration: {}", e.message()))?;
            tracing::info!(
                version,
                applications = rows.len(),
                "application routing published"
            );
        }
        *published = Some(digest);
    }
    Ok(())
}

/// Whether a certificate for `hosts` serves `host` (a wildcard covers one label).
#[must_use]
pub fn certificate_covers(hosts: &[String], host: &str) -> bool {
    hosts.iter().any(|h| {
        h == host
            || h.strip_prefix("*.").is_some_and(|base| {
                !host.starts_with("*.")
                    && host
                        .split_once('.')
                        .is_some_and(|(_, parent)| parent == base)
            })
    })
}

/// Whether an existing certificate takes care of `host`: one that names it (it is retried on its
/// own after a failure), or a wildcard over it that has not failed. A failed wildcard (e.g. no
/// usable DNS provider for DNS-01) must not keep the host on the self-signed fallback.
fn counts_for(cert: &crate::store::PublicCert, host: &str) -> bool {
    cert.hosts.iter().any(|h| h == host)
        || (cert.status != "failed" && certificate_covers(&cert.hosts, host))
}

/// Requests a certificate for every host of a live application, and every proven sign-in domain
/// of its tenant, that none covers: HTTP-01 for a host, DNS-01 with the tenant's DNS provider for
/// a wildcard (only when the tenant has exactly one; otherwise the certificate has to be requested
/// by hand). `asked` remembers hosts already handled, so certificates are only read when the set
/// of hosts changes.
/// Tenant and host of every route of a live application.
async fn application_hosts(state: &AppState) -> Result<BTreeSet<(Uuid, String)>, String> {
    let mut wanted = BTreeSet::new();
    for d in state
        .hosting
        .live_app_deployments()
        .await
        .map_err(|e| e.to_string())?
    {
        let Ok(manifest) = opngw_core::manifest::parse(&d.manifest) else {
            continue;
        };
        for component in &manifest.components {
            if component.protocol == Protocol::Tcp {
                continue;
            }
            let preview = opngw_core::manifest::preview_of(&d.environment).map(|(_, n)| n);
            for route in &component.routes {
                let host = match preview {
                    Some(number) => opngw_core::manifest::preview_host(&route.host, number),
                    None => Some(route.host.clone()),
                };
                if let Some(host) = host {
                    wanted.insert((d.tenant_id, host));
                }
            }
        }
    }
    Ok(wanted)
}

async fn ensure_certificates(
    state: &AppState,
    asked: &mut BTreeSet<(Uuid, String)>,
) -> Result<(), String> {
    let mut wanted = application_hosts(state).await?;
    // Every proven sign-in domain: the gateways serve its sign-in pages (with or without an
    // application of the tenant), and an application's sign-in (`kind: oidc`) reads the issuer's
    // discovery over HTTPS.
    for realm in state
        .realms
        .verified_realms()
        .await
        .map_err(|e| e.to_string())?
    {
        if !crate::realm::is_localhost(&realm.domain) {
            wanted.insert((realm.tenant_id, realm.domain));
        }
    }
    let new: Vec<(Uuid, String)> = wanted.difference(asked).cloned().collect();
    if new.is_empty() {
        return Ok(());
    }
    let certs = state.acme.public_certs().await.map_err(|e| e.to_string())?;
    let mut requested = false;
    for (tenant, host) in new {
        if certs.iter().any(|c| counts_for(c, &host)) {
            asked.insert((tenant, host));
            continue;
        }
        let (challenge, provider) = if host.starts_with("*.") {
            let providers = state
                .acme
                .dns_providers(tenant)
                .await
                .map_err(|e| e.to_string())?;
            let [only] = providers.as_slice() else {
                tracing::warn!(
                    host,
                    providers = providers.len(),
                    "a wildcard host needs a certificate via DNS-01: add exactly one DNS \
                     provider to the tenant or request the certificate by hand"
                );
                asked.insert((tenant, host));
                continue;
            };
            (crate::store::Challenge::Dns01, Some(only.id))
        } else {
            (crate::store::Challenge::Http01, None)
        };
        let cert = crate::store::PublicCert {
            id: Uuid::now_v7(),
            tenant_id: Some(tenant),
            hosts: vec![host.clone()],
            status: "pending".into(),
            chain_pem: None,
            sealed_key: None,
            not_before: None,
            not_after: None,
            last_error: None,
            attempted_at: None,
            created_at: crate::clock::now(),
            challenge,
            dns_provider_id: provider,
        };
        let entry = crate::audit::AuditEntry::new(
            None,
            "public_certificate.request",
            format!("public_certificate:{}", cert.id),
        )
        .tenant(tenant)
        .after(serde_json::json!({ "hosts": cert.hosts, "application": true }));
        match state.acme.create_public_cert(&cert, entry).await {
            Ok(()) => {
                tracing::info!(host, "certificate requested for an application host");
                requested = true;
            }
            Err(err) => tracing::warn!(host, error = %err, "cannot request a certificate"),
        }
        asked.insert((tenant, host));
    }
    if requested {
        state.acme_wake.notify_one();
    }
    Ok(())
}

/// Drives unfinished deployments until `stop` changes.
pub async fn run(state: Arc<AppState>, mut stop: watch::Receiver<bool>) {
    let mut published = None;
    let mut grace = RestartGrace::default();
    let mut certificates = BTreeSet::new();
    let mut bucket_certificates = BTreeSet::new();
    loop {
        if let Err(error) = crate::scale::tick(&state).await {
            tracing::error!(error, "scale to zero pass failed");
        }
        if let Err(error) = crate::triggers::tick(&state).await {
            tracing::error!(error, "cron and on-demand pass failed");
        }
        if let Err(error) = crate::workflows::tick(&state).await {
            tracing::error!(error, "workflow pass failed");
        }
        if let Err(error) = crate::queues::tick(&state).await {
            tracing::error!(error, "queue delivery pass failed");
        }
        if let Err(error) = crate::changes::tick(&state).await {
            tracing::error!(error, "database change stream pass failed");
        }
        if let Err(error) = sync_routing(&state, &mut published, &mut grace).await {
            tracing::error!(error, "cannot update the application routing");
        }
        if let Err(error) = ensure_certificates(&state, &mut certificates).await {
            tracing::error!(error, "cannot request certificates for applications");
        }
        if let Err(error) =
            crate::public_buckets::ensure_certificates(&state, &mut bucket_certificates).await
        {
            tracing::error!(error, "cannot request certificates for public buckets");
        }
        match state.hosting.active_app_deployments().await {
            Ok(active) => {
                for deployment in active {
                    if let Err(error) = step(&state, &deployment).await {
                        tracing::error!(deployment = %deployment.id, error, "deployment step failed");
                    }
                }
            }
            Err(err) => tracing::error!(error = %err, "cannot list deployments"),
        }
        crate::postgres::maintain(&state).await;
        // The slow-query log of PostgreSQL instances (ADR-0126 addendum).
        crate::advisors::sample(&state);
        crate::branches::maintain(&state).await;
        crate::postgres_upgrade::advance(&state).await;
        tokio::select! {
            () = tokio::time::sleep(TICK) => {}
            () = state.runner_hub.kicked() => {}
            _ = stop.changed() => return,
        }
    }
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

/// Services of the live deployment, kept while the release step runs and restored on failure.
async fn previous(state: &AppState, d: &AppDeployment) -> Result<Vec<Workload>, String> {
    let live = state
        .hosting
        .live_app_deployment(d.application_id, &d.environment)
        .await
        .map_err(|e| e.to_string())?;
    // On another runner the old version keeps running there; this runner starts empty.
    Ok(live
        .filter(|live| live.node_id == d.node_id)
        .map_or_else(Vec::new, |live| live.services))
}

/// Why the restore of Durable Objects a deployment carries failed, once the runner reported it
/// (ADR-0092 addendum): the deployment fails then instead of waiting for its timeout, and the
/// environment goes back to its live version with the data it had.
async fn failed_restore(state: &AppState, d: &AppDeployment) -> Result<Option<String>, String> {
    // A class moved from another application whose copy failed (ADR-0134 §2).
    let imports: Vec<Uuid> = d
        .services
        .iter()
        .find_map(|w| w.env.get(crate::provision::OBJECTS_IMPORT_VARIABLE))
        .and_then(|v| serde_json::from_str::<Vec<serde_json::Value>>(v).ok())
        .unwrap_or_default()
        .iter()
        .filter_map(|v| v.get("id")?.as_str()?.parse().ok())
        .collect();
    if !imports.is_empty() {
        let failed = state
            .runners
            .object_transfers(d.application_id, &d.environment)
            .await
            .map_err(|e| e.to_string())?
            .into_iter()
            .find(|t| {
                imports.contains(&t.id) && t.state == crate::store::ObjectRestoreState::Failed
            });
        if let Some(t) = failed {
            let error = t.error.unwrap_or_default();
            let error = error
                .strip_prefix("restore of Durable Objects: ")
                .unwrap_or(&error);
            return Ok(Some(format!(
                "moving the Durable Objects of {} failed on the runner: {error}",
                t.unique_key
            )));
        }
    }
    let Some(carried) = d
        .services
        .iter()
        .find_map(|w| w.env.get(crate::provision::OBJECTS_RESTORE_VARIABLE))
    else {
        return Ok(None);
    };
    let Some(id) = serde_json::from_str::<serde_json::Value>(carried)
        .ok()
        .and_then(|v| v.get("id")?.as_str()?.parse::<Uuid>().ok())
    else {
        return Ok(None);
    };
    let restore = state
        .runners
        .object_storage_info(d.application_id, &d.environment)
        .await
        .map_err(|e| e.to_string())?
        .and_then(|storage| storage.restore);
    Ok(restore
        .filter(|r| r.id == id && r.state == crate::store::ObjectRestoreState::Failed)
        .map(|r| {
            let error = r.error.unwrap_or_default();
            let error = error
                .strip_prefix("restore of Durable Objects: ")
                .unwrap_or(&error);
            format!("the restore of Durable Objects failed on the runner: {error}")
        }))
}

async fn fail(state: &AppState, d: &AppDeployment, message: &str) -> Result<(), String> {
    let restore = previous(state, d).await?;
    if state
        .hosting
        .set_app_deployment_status(d.id, DeploymentStatus::Failed, Some(message))
        .await
        .map_err(|e| e.to_string())?
    {
        assign(state, d, &restore).await?;
        tracing::warn!(deployment = %d.id, message, "deployment failed");
        notify_failed(state, d).await;
    }
    Ok(())
}

/// Tells the people of the tenant in the app (ADR-0078); the reason stays in the console.
async fn notify_failed(state: &AppState, d: &AppDeployment) {
    let name = match state
        .applications
        .application(d.tenant_id, d.application_id)
        .await
    {
        Ok(Some(app)) => app.name,
        _ => "An application".to_owned(),
    };
    state.apps.push.notify(
        d.tenant_id,
        "deployment_failed",
        crate::apps::Message {
            title: format!("{name}: deployment failed"),
            body: format!("The deployment to {} failed.", d.environment),
            data: std::collections::BTreeMap::from([
                ("tenant", d.tenant_id.to_string()),
                ("application", d.application_id.to_string()),
                ("deployment", d.id.to_string()),
            ]),
        },
    );
}

async fn advance(
    state: &AppState,
    d: &AppDeployment,
    status: DeploymentStatus,
) -> Result<bool, String> {
    state
        .hosting
        .set_app_deployment_status(d.id, status, None)
        .await
        .map_err(|e| e.to_string())
}

/// One look at one deployment.
async fn step(state: &Arc<AppState>, d: &AppDeployment) -> Result<(), String> {
    let elapsed = crate::clock::now() - d.updated_at;
    match d.status {
        DeploymentStatus::Building => {
            let builds = state
                .hosting
                .deployment_builds(d.id)
                .await
                .map_err(|e| e.to_string())?;
            if let Some(failed) = builds.iter().find(|b| b.status == "failed") {
                let reason = failed.error.as_deref().unwrap_or("failed");
                fail(
                    state,
                    d,
                    &format!("build of {}: {reason}", failed.component),
                )
                .await?;
            } else if builds.iter().all(|b| b.status == "succeeded") {
                if let Err(message) = built(state, d, &builds).await {
                    fail(state, d, &message).await?;
                }
            } else if elapsed > BUILD_TIMEOUT {
                fail(state, d, "the builds did not finish within an hour").await?;
            } else {
                crate::builders::reassign(state, d.node_id, &builds).await?;
            }
        }
        DeploymentStatus::Pending => {
            // A preview's database branches come first: its migrations run on them (ADR-0120).
            match crate::branches::gate(state, d, elapsed).await? {
                crate::branches::Gate::Open => {}
                crate::branches::Gate::Wait => return Ok(()),
                crate::branches::Gate::Failed(message) => return fail(state, d, &message).await,
            }
            if d.releases.is_empty() {
                if advance(state, d, DeploymentStatus::RollingOut).await? {
                    assign(state, d, &d.services).await?;
                }
            } else if advance(state, d, DeploymentStatus::Releasing).await? {
                let mut workloads = previous(state, d).await?;
                let needed = release_dependencies(d, &workloads);
                workloads.extend(needed.iter().cloned());
                // The release step starts once what it depends on is ready (next steps).
                if needed.is_empty() {
                    workloads.extend(d.releases.iter().cloned());
                }
                assign(state, d, &workloads).await?;
            }
        }
        DeploymentStatus::Releasing => {
            if let Some(message) = failed_restore(state, d).await? {
                return fail(state, d, &message).await;
            }
            releasing(state, d, elapsed).await?;
        }
        DeploymentStatus::RollingOut => {
            if let Some(message) = failed_restore(state, d).await? {
                return fail(state, d, &message).await;
            }
            let containers = containers(state, d).await?;
            match service_progress(&d.services, &containers) {
                Progress::Done => {
                    if advance(state, d, DeploymentStatus::Succeeded).await? {
                        tracing::info!(deployment = %d.id, environment = d.environment, "deployment live");
                        // API versions of its OpenAPI documents (ADR-0082 addendum 2026-12-06).
                        if let Err(err) = state
                            .hosting
                            .record_api_versions(d.id, crate::clock::now())
                            .await
                        {
                            tracing::warn!(deployment = %d.id, error = %err, "API versions not recorded");
                        }
                        // Its hosts in DNS (ADR-0168 §3), off the driver's path: a provider
                        // failure becomes the deployment's DNS status, never its failure.
                        crate::api::app_dns::spawn_sync(Arc::clone(state), d.clone());
                    }
                }
                Progress::Failed(message) => fail(state, d, &message).await?,
                Progress::Waiting if elapsed > ROLLOUT_TIMEOUT => {
                    let detail = last_problem(&d.services, &containers)
                        .map_or_else(String::new, |p| format!(": {p}"));
                    fail(
                        state,
                        d,
                        &format!("the new version did not become ready{detail}"),
                    )
                    .await?;
                }
                Progress::Waiting => {}
            }
        }
        DeploymentStatus::Succeeded | DeploymentStatus::Failed | DeploymentStatus::Superseded => {}
    }
    Ok(())
}

/// The image a runner pulls for a build: the pushed name in the pull registry, by digest.
#[must_use]
pub fn pulled_image(
    pushed: &str,
    build_registry: &str,
    pull_registry: &str,
    digest: &str,
) -> String {
    // Drop the tag of the last path segment; the digest pins the image.
    let untagged = |path: &str| match path.rsplit_once('/') {
        Some((head, last)) => format!("{head}/{}", last.split(':').next().unwrap_or(last)),
        None => path.split(':').next().unwrap_or(path).to_owned(),
    };
    match pushed
        .strip_prefix(build_registry)
        .and_then(|rest| rest.strip_prefix('/'))
    {
        Some(path) => format!("{pull_registry}/{}@{digest}", untagged(path)),
        // An external registry (ADR-0167): runners pull from where the build pushed.
        None => format!("{}@{digest}", untagged(pushed)),
    }
}

/// The manifest of a cf CLI project (`cloudflare.config.ts`, ADR-0122 addendum 2026-12-05):
/// its build evaluated the configuration and printed what Wrangler used; that is translated now,
/// before anything is provisioned. `None` for every other manifest.
fn cf_config_manifest(
    manifest: &Manifest,
    builds: &[crate::store::AppBuild],
) -> Result<Option<(String, Manifest)>, String> {
    let Some(worker) = manifest.components.iter().find(|c| {
        c.name == opngw_wrangler::COMPONENT
            && matches!(&c.source, opngw_core::manifest::Source::Build(b)
                if b.args.get("WRANGLER_DEFERRED").is_some_and(|d| d == "1")
                    || b.args.get("WRANGLER_CONFIG").is_some_and(|f| f == opngw_wrangler::CF_CONFIG))
    }) else {
        return Ok(None);
    };
    let log = builds
        .iter()
        .find(|b| b.component == worker.name)
        .and_then(|b| b.log.as_deref())
        .unwrap_or_default();
    let built =
        opngw_wrangler::built_config(log).map_err(|e| format!("cloudflare.config.ts: {e}"))?;
    let input = opngw_wrangler::Input {
        files: BTreeMap::new(),
        host: worker.routes.first().map(|r| r.host.clone()),
    };
    let t = opngw_wrangler::translate_built(&input, &built, Some(&manifest.name));
    match t.manifest {
        Some(text) if t.ok => {
            let translated = opngw_core::manifest::parse(&text).map_err(|_| {
                "cloudflare.config.ts: the translated manifest is invalid".to_owned()
            })?;
            // The builds ran before the configuration was known: a container image to build
            // from a Dockerfile has had none.
            if let Some(c) = translated.components.iter().find(|c| {
                matches!(&c.source, opngw_core::manifest::Source::Build(b) if b.dockerfile.is_some())
            }) {
                return Err(format!(
                    "cloudflare.config.ts: the container image of {} is built from a Dockerfile, \
                     which opngw does not build for a configuration the build writes; give an \
                     image reference (registry/name:tag)",
                    c.name
                ));
            }
            Ok(Some((text, translated)))
        }
        _ => Err(format!(
            "cloudflare.config.ts cannot run on opngw as it is:\n{}",
            t.errors()
        )),
    }
}

/// A Workers project's version metadata binding (ADR-0122, `OPNGW_VERSION_METADATA` of the
/// translation): the deployment's id and creation time as Cloudflare's version id and timestamp.
fn version_metadata(d: &AppDeployment, releases: &mut [Workload]) {
    for w in releases {
        if w.env.contains_key("OPNGW_VERSION_METADATA") {
            w.env
                .insert("OPNGW_VERSION_ID".to_owned(), d.id.to_string());
            let at = d
                .created_at
                .format(&time::format_description::well_known::Rfc3339)
                .unwrap_or_default();
            w.env.insert("OPNGW_VERSION_TIMESTAMP".to_owned(), at);
        }
    }
}

/// All builds succeeded: fill in the images, build the workloads, continue with the rollout.
#[allow(clippy::too_many_lines)] // one step after the other, as the deployment API's
async fn built(
    state: &AppState,
    d: &AppDeployment,
    builds: &[crate::store::AppBuild],
) -> Result<(), String> {
    let registries = state
        .hosting_config
        .as_ref()
        .ok_or("builds are not configured")?;
    let mut images = d.images.clone();
    for b in builds {
        let digest = b.digest.as_deref().ok_or("a build has no digest")?;
        images.insert(
            b.component.clone(),
            pulled_image(
                &b.spec.image,
                &registries.build_registry,
                &registries.pull_registry,
                digest,
            ),
        );
    }
    let manifest = opngw_core::manifest::parse(&d.manifest)
        .map_err(|_| "the deployed manifest is not valid for this opngw".to_owned())?;
    let manifest = match cf_config_manifest(&manifest, builds)? {
        Some((text, translated)) => {
            // The components the configuration adds (workflows) run the same image.
            if let Some(image) = images.get(opngw_wrangler::COMPONENT).cloned() {
                for c in &translated.components {
                    images
                        .entry(c.name.clone())
                        .or_insert_with(|| image.clone());
                }
            }
            state
                .hosting
                .set_deployment_manifest(d.id, &text)
                .await
                .map_err(|e| e.to_string())?;
            translated
        }
        None => manifest,
    };
    // Classes moved from other applications keep those applications' keys (ADR-0134 §2).
    let mut manifest = manifest;
    crate::provision::resolve_object_transfers(state, d.tenant_id, &d.environment, &mut manifest)
        .await?;
    let subject = format!("application:{}", d.application_id);
    let tenant = d.tenant_id;
    let audit = |action: &'static str| {
        crate::audit::AuditEntry::new(None, action, subject.clone()).tenant(tenant)
    };
    let variables = match prepare(
        state,
        (d.tenant_id, d.application_id),
        &manifest,
        &d.environment,
        &audit,
    )
    .await
    {
        Ok(variables) => variables,
        Err(PrepareError::Missing(missing)) => {
            let names: Vec<&str> = missing.iter().map(|m| m.name.as_str()).collect();
            return Err(format!("missing inputs: {}", names.join(", ")));
        }
        Err(PrepareError::Approval(pending)) => {
            let asked: Vec<&str> = pending.iter().map(|p| p.summary.as_str()).collect();
            return Err(format!(
                "management access needs approval: {}",
                asked.join("; ")
            ));
        }
        Err(PrepareError::NoVault) => return Err("the vault is not configured".into()),
        Err(PrepareError::Internal(e) | PrepareError::Refused(e)) => return Err(e),
    };
    let secrets: BTreeMap<String, OffsetDateTime> = state
        .hosting
        .app_secrets(d.application_id)
        .await
        .map_err(|e| e.to_string())?
        .into_iter()
        .filter(|s| s.environment == d.environment)
        .map(|s| (s.name, s.updated_at))
        .collect();
    let (releases, services) = workloads(
        d.tenant_id,
        d.application_id,
        &manifest,
        &d.environment,
        &images,
        &secrets,
        &variables,
    )
    .map_err(|problems| problems.join("; "))?;
    let mut releases = releases;
    version_metadata(d, &mut releases);
    let mut services = services;
    apply_replicas(state, d.application_id, &d.environment, &mut services).await?;
    crate::provision::postgres_restores(state, d.application_id, &d.environment, &mut services)
        .await?;
    crate::provision::object_restores(state, d.application_id, &d.environment, &mut services)
        .await?;
    crate::provision::object_transfers(
        state,
        (d.tenant_id, d.application_id),
        &d.environment,
        &manifest,
        &mut services,
    )
    .await?;
    // gVisor (ADR-0169 §2): the sandboxed components carry `runsc` to a verified runner.
    let policy = state.hosting_config.as_ref().map_or_default(|h| h.sandbox);
    if !crate::sandbox::sandboxed_components(policy, &manifest).is_empty() {
        let verified = crate::sandbox::verified_runners(state.runners.as_ref())
            .await
            .map_err(|e| e.to_string())?
            .contains(&d.node_id);
        let mut warnings = crate::sandbox::classify(policy, &manifest, verified, &mut releases)?;
        warnings.extend(crate::sandbox::classify(
            policy,
            &manifest,
            verified,
            &mut services,
        )?);
        for warning in warnings {
            tracing::warn!(deployment = %d.id, warning, "sandbox policy \"preferred\"");
        }
    }
    state
        .hosting
        .set_deployment_workloads(d.id, &images, &releases, &services)
        .await
        .map_err(|e| e.to_string())?;
    tracing::info!(deployment = %d.id, "images built");
    Ok(())
}

async fn containers(state: &AppState, d: &AppDeployment) -> Result<Vec<ContainerState>, String> {
    state
        .runners
        .application_containers(d.application_id)
        .await
        .map(|all| all.into_iter().filter(|c| c.node_id == d.node_id).collect())
        .map_err(|e| e.to_string())
}

/// The longest release timeout of the deployed manifest.
fn release_timeout(d: &AppDeployment) -> time::Duration {
    let seconds = opngw_core::manifest::parse(&d.manifest)
        .ok()
        .and_then(|m| {
            m.components
                .iter()
                .filter_map(|c| c.release.as_ref().map(|r| r.timeout_seconds))
                .max()
        })
        .unwrap_or(600);
    time::Duration::seconds(i64::try_from(seconds).unwrap_or(3600))
}

#[cfg(test)]
mod tests {
    use super::*;

    const MANDUO: &str = r"
version: 1
name: manduo
components:
  db:
    kind: worker
    image: postgres:18-alpine@sha256:0115267ab5a509022df9319c77be365cef335adb71556c75f60f5360ee247e71
    port: 5432
    protocol: tcp
    volumes:
      - { name: data, path: /var/lib/postgresql, size: 20Gi }
    secrets:
      POSTGRES_PASSWORD: db-password
  api:
    kind: api
    image: ghcr.io/acme/manduo
    start: manduo serve
    release: { command: manduo migrate }
    port: 8080
    health: { path: /healthz }
    secrets:
      DATABASE_URL: database-url
    routes:
      - host: manduo.example.com
        prefix: /v1
        access: { public: true }
  web:
    kind: application
    preset: nextjs
    routes:
      - host: manduo.example.com
        access: { public: true }
environments:
  production:
    components:
      api: { replicas: 2 }
";

    fn digest(c: char) -> String {
        format!("@sha256:{}", c.to_string().repeat(64))
    }

    /// A budget below 128 MiB is raised to it, with the deployment warning
    /// `isolate_memory_raised`; rejected only from v0.3 (ADR-0086 addendum 2026-12-08).
    #[test]
    fn small_isolate_budgets_are_raised_with_a_warning() {
        let text = |memory: &str| {
            format!(
                "
version: 1
name: edge
components:
  edge:
    kind: isolate
    build: {{ context: ., dockerfile: Dockerfile }}
    isolate: {{ main: dist/index.js, compatibility_date: 2026-11-01 }}
    resources: {{ memory: {memory} }}
    routes:
      - {{ host: edge.example.com, access: {{ public: true }} }}
environments:
  production: {{}}
"
            )
        };
        let images = BTreeMap::from([(
            "edge".to_owned(),
            format!("ghcr.io/acme/edge{}", digest('c')),
        )]);
        for (memory, runs, warned) in [
            ("64Mi", 128, true),
            ("128Mi", 128, false),
            ("300Mi", 300, false),
        ] {
            let manifest = opngw_core::manifest::parse(&text(memory)).unwrap();
            let (_, services) = workloads(
                Uuid::now_v7(),
                Uuid::now_v7(),
                &manifest,
                "production",
                &images,
                &BTreeMap::new(),
                &BTreeMap::new(),
            )
            .unwrap();
            assert_eq!(services[0].memory_bytes, Some(runs << 20), "{memory}");
            let warnings = raised_isolate_budgets(&manifest, "production");
            assert_eq!(!warnings.is_empty(), warned, "{memory}: {warnings:?}");
            if warned {
                assert_eq!(warnings[0].code, "isolate_memory_raised");
                assert_eq!(warnings[0].entries, ["component:edge"]);
                assert!(
                    warnings[0].message.contains("64 MiB"),
                    "{}",
                    warnings[0].message
                );
            }
        }
    }

    /// Isolates become workloads with their settings, no port and the default budget
    /// (ADR-0086).
    #[test]
    fn isolates_become_isolate_workloads() {
        let manifest = opngw_core::manifest::parse(
            r"
version: 1
name: edge
components:
  edge:
    kind: isolate
    build: { context: ., dockerfile: Dockerfile }
    isolate: { main: dist/index.js, compatibility_date: 2026-11-01 }
    env: { GREETING: hi }
    routes:
      - { host: edge.example.com, access: { public: true } }
  web:
    kind: application
    image: ghcr.io/acme/web@sha256:0115267ab5a509022df9319c77be365cef335adb71556c75f60f5360ee247e71
    port: 3000
environments:
  production: {}
",
        )
        .unwrap_or_else(|e| panic!("{e:?}"));
        let images = BTreeMap::from([
            (
                "edge".to_owned(),
                format!("ghcr.io/acme/edge{}", digest('c')),
            ),
            ("web".to_owned(), format!("ghcr.io/acme/web{}", digest('d'))),
        ]);
        let (releases, services) = workloads(
            Uuid::now_v7(),
            Uuid::now_v7(),
            &manifest,
            "production",
            &images,
            &BTreeMap::new(),
            &BTreeMap::new(),
        )
        .unwrap();
        assert_eq!(releases, Vec::new());
        let edge = services.iter().find(|w| w.component == "edge").unwrap();
        let isolate = edge.isolate.as_ref().unwrap();
        assert_eq!(isolate.main, "dist/index.js");
        assert_eq!(edge.port, None);
        assert!(edge.publish);
        assert_eq!(edge.memory_bytes, Some(128 << 20));
        assert_eq!(edge.cpu_millis, Some(100));
        assert_eq!(edge.env["GREETING"], "hi");
        let web = services.iter().find(|w| w.component == "web").unwrap();
        assert_eq!(web.isolate, None);
        // The settings are the workload's last field: older runners rely on it.
        let json = serde_json::to_string(edge).unwrap();
        assert!(
            json.ends_with(
                r#","isolate":{"main":"dist/index.js","compatibility_date":"2026-11-01"}}"#
            ),
            "{json}"
        );
    }

    #[test]
    fn components_a_binding_may_name_are_published_without_a_route() {
        let image = |c: char| format!("ghcr.io/acme/x@sha256:{}", c.to_string().repeat(64));
        let manifest = opngw_core::manifest::parse(&format!(
            "version: 1\nname: billing\ncomponents:\n  payments:\n    kind: api\n    image: {}\n    \
             port: 8080\n    protocol: grpc\n  cache:\n    kind: worker\n    image: {}\n    \
             port: 6379\n    protocol: tcp\n  admin:\n    kind: application\n    image: {}\n    \
             port: 3000\n  hooks:\n    kind: worker\n    image: {}\n    port: 9000\n  queue:\n    \
             kind: worker\n    image: {}\nenvironments:\n  production: {{}}\n",
            image('a'),
            image('b'),
            image('c'),
            image('d'),
            image('e')
        ))
        .unwrap();
        let images = images(&manifest, &BTreeMap::new()).unwrap();
        let (_, services) = workloads(
            Uuid::now_v7(),
            Uuid::now_v7(),
            &manifest,
            "production",
            &images,
            &BTreeMap::new(),
            &BTreeMap::new(),
        )
        .unwrap();
        let by = |name: &str| services.iter().find(|w| w.component == name).unwrap();
        // HTTP ports without a route: an api, an application, an HTTP worker.
        for published in ["payments", "admin", "hooks"] {
            assert!(by(published).publish, "{published}");
        }
        // TCP ports (a database) and workers without a port stay unpublished.
        for unpublished in ["cache", "queue"] {
            assert!(!by(unpublished).publish, "{unpublished}");
        }
    }

    #[test]
    fn images_must_be_pinned_and_known() {
        let manifest = opngw_core::manifest::parse(MANDUO).unwrap();
        let problems = images(&manifest, &BTreeMap::new()).unwrap_err();
        assert_eq!(problems.len(), 2, "{problems:?}");
        assert!(problems[0].contains("api") && problems[0].contains("pinned"));
        assert!(problems[1].contains("web") && problems[1].contains("required"));
        let requested = BTreeMap::from([
            (
                "api".to_owned(),
                format!("ghcr.io/acme/manduo{}", digest('a')),
            ),
            (
                "web".to_owned(),
                format!("ghcr.io/acme/manduo-web{}", digest('b')),
            ),
            ("nope".to_owned(), format!("x{}", digest('c'))),
        ]);
        assert!(images(&manifest, &requested).unwrap_err()[0].contains("nope"));
    }

    #[test]
    fn manifests_become_workloads() {
        let manifest = opngw_core::manifest::parse(MANDUO).unwrap();
        let requested = BTreeMap::from([
            (
                "api".to_owned(),
                format!("ghcr.io/acme/manduo{}", digest('a')),
            ),
            (
                "web".to_owned(),
                format!("ghcr.io/acme/manduo-web{}", digest('b')),
            ),
        ]);
        let images = images(&manifest, &requested).unwrap();
        let (tenant, app) = (Uuid::now_v7(), Uuid::now_v7());
        let missing = workloads(
            tenant,
            app,
            &manifest,
            "production",
            &images,
            &BTreeMap::new(),
            &BTreeMap::new(),
        )
        .unwrap_err();
        assert_eq!(missing.len(), 2, "{missing:?}");
        let now = crate::clock::now();
        let secrets = BTreeMap::from([
            ("db-password".to_owned(), now),
            ("database-url".to_owned(), now),
        ]);
        let (releases, services) = workloads(
            tenant,
            app,
            &manifest,
            "production",
            &images,
            &secrets,
            &BTreeMap::new(),
        )
        .unwrap();
        assert_eq!(releases.len(), 1);
        assert_eq!(releases[0].command, ["manduo", "migrate"]);
        assert_eq!(releases[0].kind, WorkloadKind::Release);
        let by = |name: &str| services.iter().find(|w| w.component == name).unwrap();
        let (db, api, web) = (by("db"), by("api"), by("web"));
        assert!(!db.publish && db.health.is_none());
        assert_eq!(
            db.volumes[0].name,
            format!("{}-production-data", short(app))
        );
        assert_eq!(api.replicas, 2);
        assert_eq!(api.command, ["manduo", "serve"]);
        assert!(api.publish);
        assert_eq!(api.health.as_ref().unwrap().path, "/healthz");
        assert_eq!(web.port, Some(3000));
        assert!(api.network == web.network && db.network == web.network);
        assert_ne!(api.secret_revision, "");
        // A changed secret replaces the containers that use it.
        let later = BTreeMap::from([
            ("db-password".to_owned(), now),
            ("database-url".to_owned(), now + time::Duration::seconds(1)),
        ]);
        let (_, changed) = workloads(
            tenant,
            app,
            &manifest,
            "production",
            &images,
            &later,
            &BTreeMap::new(),
        )
        .unwrap();
        let api2 = changed.iter().find(|w| w.component == "api").unwrap();
        assert_ne!(api.fingerprint(), api2.fingerprint());
        assert_eq!(
            db.fingerprint(),
            changed
                .iter()
                .find(|w| w.component == "db")
                .unwrap()
                .fingerprint()
        );
        assert!(
            workloads(
                tenant,
                app,
                &manifest,
                "staging",
                &images,
                &secrets,
                &BTreeMap::new()
            )
            .unwrap_err()[0]
                .contains("staging")
        );
    }

    fn state(w: &Workload, replica: u32, state: &str) -> ContainerState {
        ContainerState {
            node_id: Uuid::nil(),
            workload_id: w.id.clone(),
            replica,
            state: state.into(),
            fingerprint: w.fingerprint(),
            address: None,
            exit_code: (state == "failed").then_some(1),
            message: None,
            restart: None,
            isolate_host: None,
            heap: None,
            updated_at: crate::clock::now(),
        }
    }

    /// A live deployment of MANDUO on the nil runner, with its workloads.
    fn manduo_deployment() -> (AppDeployment, Vec<Workload>) {
        let manifest = opngw_core::manifest::parse(MANDUO).unwrap();
        let requested = BTreeMap::from([
            (
                "api".to_owned(),
                format!("ghcr.io/acme/manduo{}", digest('a')),
            ),
            (
                "web".to_owned(),
                format!("ghcr.io/acme/manduo-web{}", digest('b')),
            ),
        ]);
        let images = images(&manifest, &requested).unwrap();
        let (tenant, app) = (Uuid::now_v7(), Uuid::now_v7());
        let now = crate::clock::now();
        let secrets = BTreeMap::from([
            ("db-password".to_owned(), now),
            ("database-url".to_owned(), now),
        ]);
        let (releases, services) = workloads(
            tenant,
            app,
            &manifest,
            "production",
            &images,
            &secrets,
            &BTreeMap::new(),
        )
        .unwrap();
        let deployment = AppDeployment {
            id: Uuid::now_v7(),
            tenant_id: tenant,
            application_id: app,
            environment: "production".into(),
            manifest: MANDUO.into(),
            commit_sha: None,
            images,
            releases,
            services: services.clone(),
            node_id: Uuid::nil(),
            status: DeploymentStatus::Succeeded,
            message: None,
            created_by: None,
            created_at: now,
            updated_at: now,
        };
        (deployment, services)
    }

    #[test]
    fn routing_points_at_ready_containers_only() {
        let (deployment, services) = manduo_deployment();
        let now = crate::clock::now();
        let tenant = deployment.tenant_id;
        let api = services.iter().find(|w| w.component == "api").unwrap();
        let at = |replica: u32, s: &str, port: u16| ContainerState {
            address: Some(format!("10.0.0.5:{port}")),
            ..state(api, replica, s)
        };
        let containers = [at(0, "healthy", 32768), at(1, "starting", 32769)];
        let routing = routing(&deployment, &containers, &[], None, &BTreeSet::new()).unwrap();
        // web has no ready container: left out; db is never routed.
        assert_eq!(routing.pools.len(), 1);
        assert_eq!(routing.pools[0].targets, ["10.0.0.5:32768"]);
        assert_eq!(routing.routes.len(), 1);
        assert_eq!(routing.routes[0].prefix, "/v1");
        assert_eq!(routing.routes[0].tenant, Some(tenant.to_string()));

        // web's host stopped and starts again (ADR-0086 addendum 2026-12-08): its routes stay,
        // without targets, so the gateway answers 503 with Retry-After instead of 404.
        let web = services.iter().find(|w| w.component == "web").unwrap();
        let restarted = ContainerState {
            restart: Some(crate::store::Restart {
                at: now,
                reason: "memory".into(),
                count: 1,
                exit_code: None,
            }),
            ..state(web, 0, "starting")
        };
        let containers = [at(0, "healthy", 32768), restarted];
        let mut grace = RestartGrace::default();
        let held = grace.held(
            deployment.id,
            &super::routed(&deployment, &containers, None, false),
        );
        assert_eq!(held, BTreeSet::from([web.id.clone()]));
        let mut routing = super::routing(&deployment, &containers, &[], None, &held).unwrap();
        let pool = routing
            .pools
            .iter()
            .find(|p| p.name.ends_with("web"))
            .unwrap();
        assert!(pool.restarting && pool.targets.is_empty() && !pool.wake);
        assert_eq!(pool.isolate_host, None, "no host while it restarts");
        assert!(routing.routes.iter().any(|r| r.pool == pool.name));
        opngw_core::config::validate_routing(&routing.pools, &mut routing.routes).unwrap();
    }

    #[test]
    fn isolates_out_of_heap_name_the_next_memory_class() {
        let (mut deployment, services) = manduo_deployment();
        let web = services.iter().find(|w| w.component == "web").unwrap();
        let api = services.iter().find(|w| w.component == "api").unwrap();
        let restarted = |w: &Workload, reason: &str| ContainerState {
            restart: Some(crate::store::Restart {
                at: crate::clock::now(),
                reason: reason.into(),
                count: 1,
                exit_code: None,
            }),
            ..state(w, 0, "healthy")
        };
        // A container (web is no isolate yet), or killed for its memory limit: no heap diagnosis.
        let none = [restarted(web, "memory"), restarted(api, "heap")];
        assert_eq!(heap_exhausted(&deployment, &none), []);
        let heap = [restarted(web, "heap")];
        for (memory, advice, suggested) in [
            (None, "set resources.memory: 256Mi", Some("256Mi")),
            (
                Some(256 << 20),
                "set resources.memory: 512Mi",
                Some("512Mi"),
            ),
            (Some(512 << 20), "it already has the largest budget", None),
        ] {
            for w in &mut deployment.services {
                if w.component == "web" {
                    w.memory_bytes = memory;
                    w.isolate = Some(opngw_core::manifest::Isolate {
                        main: opngw_core::manifest::ISOLATE_MAIN.into(),
                        compatibility_date: "2026-12-01".into(),
                        compatibility_flags: Vec::new(),
                    });
                }
            }
            let list = heap_exhausted(&deployment, &heap);
            assert_eq!(list.len(), 1);
            assert_eq!(
                (list[0].code, list[0].reason, list[0].entries.as_slice()),
                (
                    "isolate_heap_oom",
                    "heap_exhausted",
                    ["component:web".to_owned()].as_slice()
                )
            );
            assert!(list[0].message.contains(advice), "{}", list[0].message);
            assert_eq!(list[0].suggested_memory.as_deref(), suggested);
            // Absent, not null, at the largest budget.
            let json = serde_json::to_value(&list[0]).unwrap();
            assert_eq!(
                json.get("suggested_memory").and_then(|v| v.as_str()),
                suggested
            );
        }
    }

    /// A ready isolate names its host on its runner, for the gateways' limit of requests in
    /// flight per host (ADR-0086 addendum 2026-12-08); a container names none.
    #[test]
    fn pools_of_isolates_name_their_isolate_host() {
        let (deployment, services) = manduo_deployment();
        let (api, web) = (
            services.iter().find(|w| w.component == "api").unwrap(),
            services.iter().find(|w| w.component == "web").unwrap(),
        );
        let at = |replica: u32, s: &str, port: u16| ContainerState {
            address: Some(format!("10.0.0.5:{port}")),
            ..state(api, replica, s)
        };
        let hosted = ContainerState {
            address: Some("10.0.0.5:40000".into()),
            isolate_host: Some("t1~512".into()),
            ..state(web, 0, "healthy")
        };
        let routing = super::routing(
            &deployment,
            &[at(0, "healthy", 32768), hosted],
            &[],
            None,
            &BTreeSet::new(),
        )
        .unwrap();
        let host = |suffix: &str| {
            routing
                .pools
                .iter()
                .find(|p| p.name.ends_with(suffix))
                .unwrap()
                .isolate_host
                .clone()
        };
        assert_eq!(host("web"), Some(format!("{}/t1~512", Uuid::nil())));
        assert_eq!(host("api"), None);
    }

    const EDGE: &str = r"
version: 1
name: edge
components:
  edge:
    kind: isolate
    build: { context: ., dockerfile: Dockerfile }
    isolate: { main: dist/index.js, compatibility_date: 2026-11-01 }
    routes:
      - { host: edge.example.com, access: { public: true } }
environments:
  production: {}
";

    /// A live deployment of [`EDGE`] and its isolate's workload.
    fn edge() -> (AppDeployment, Workload) {
        let manifest = opngw_core::manifest::parse(EDGE).unwrap();
        let images = BTreeMap::from([(
            "edge".to_owned(),
            format!("ghcr.io/acme/edge{}", digest('c')),
        )]);
        let (tenant, app) = (Uuid::now_v7(), Uuid::now_v7());
        let (releases, services) = workloads(
            tenant,
            app,
            &manifest,
            "production",
            &images,
            &BTreeMap::new(),
            &BTreeMap::new(),
        )
        .unwrap();
        let now = crate::clock::now();
        let deployment = AppDeployment {
            id: Uuid::now_v7(),
            tenant_id: tenant,
            application_id: app,
            environment: "production".into(),
            manifest: EDGE.into(),
            commit_sha: None,
            images,
            releases,
            services: services.clone(),
            node_id: Uuid::nil(),
            status: DeploymentStatus::Succeeded,
            message: None,
            created_by: None,
            created_at: now,
            updated_at: now,
        };
        (deployment, services[0].clone())
    }

    /// The edge isolate's container in `state`, with a restart at `restart` when given.
    fn edge_at(w: &Workload, state_: &str, restart: Option<i64>) -> ContainerState {
        ContainerState {
            address: (state_ == "healthy").then(|| "10.0.0.5:32768".to_owned()),
            restart: restart.map(|at| crate::store::Restart {
                at: OffsetDateTime::from_unix_timestamp(at).unwrap(),
                reason: "memory".into(),
                count: 1,
                exit_code: None,
            }),
            ..state(w, 0, state_)
        }
    }

    /// One routing pass of `d` as `sync_routing` does it: whether its routes are published.
    fn published(
        grace: &mut RestartGrace,
        d: &AppDeployment,
        containers: &[ContainerState],
        scale: Option<&crate::store::EnvironmentScale>,
        suspended: bool,
    ) -> bool {
        let held = grace.held(d.id, &super::routed(d, containers, scale, suspended));
        grace.finish();
        routing(d, containers, &[], scale, &held).is_some_and(|r| !r.routes.is_empty())
    }

    /// An isolate that served keeps its routes from the moment its host is not ready, before the
    /// runner reports a restart (the kernel's OOM kill comes before docker's `die`): live run 3
    /// on TST answered 404 in that window (ADR-0086 addendum 2026-12-08).
    #[tokio::test(start_paused = true)]
    async fn no_404_between_the_oom_kill_and_the_restart() {
        let (d, w) = edge();
        let mut grace = RestartGrace::default();
        assert!(published(
            &mut grace,
            &d,
            &[edge_at(&w, "healthy", None)],
            None,
            false
        ));
        // oom: the host still runs, its check fails; then die; then started again; then back.
        for (after_ms, state_, restart) in [
            (50, "unhealthy", None),
            (330, "exited", None),
            (220, "starting", Some(100)),
            (400, "healthy", Some(100)),
        ] {
            tokio::time::advance(Duration::from_millis(after_ms)).await;
            let containers = [edge_at(&w, state_, restart)];
            assert!(
                published(&mut grace, &d, &containers, None, false),
                "routes gone while {state_}"
            );
        }
    }

    /// A host gone for good is routed as usual after 60 s (left out: 404), logged once; a later
    /// restart is held anew. Never held: a first start.
    #[tokio::test(start_paused = true)]
    async fn a_lost_isolate_keeps_its_routes_for_a_minute() {
        let (d, w) = edge();
        let mut grace = RestartGrace::default();
        // First start: nothing to keep.
        assert!(!published(
            &mut grace,
            &d,
            &[edge_at(&w, "starting", None)],
            None,
            false
        ));
        assert!(published(
            &mut grace,
            &d,
            &[edge_at(&w, "healthy", None)],
            None,
            false
        ));
        let gone = [edge_at(&w, "exited", None)];
        assert!(published(&mut grace, &d, &gone, None, false));
        tokio::time::advance(Duration::from_secs(59)).await;
        assert!(published(&mut grace, &d, &gone, None, false));
        tokio::time::advance(Duration::from_secs(2)).await;
        assert!(!published(&mut grace, &d, &gone, None, false));
        assert!(!published(&mut grace, &d, &gone, None, false));
        // The runner starts it again: a restart counts anew.
        let again = [edge_at(&w, "starting", Some(200))];
        assert!(published(&mut grace, &d, &again, None, false));
        tokio::time::advance(Duration::from_secs(61)).await;
        assert!(!published(&mut grace, &d, &again, None, false));
        // Back: ready again, nothing remembered as lost.
        assert!(published(
            &mut grace,
            &d,
            &[edge_at(&w, "healthy", Some(200))],
            None,
            false
        ));
        assert!(grace.lost.is_empty());
    }

    /// Undeployed or deleted (also with its tenant): the deployment is no longer live, so it is
    /// not routed and forgotten; deployed again, its isolate starts first.
    #[tokio::test(start_paused = true)]
    async fn an_undeployed_isolate_is_forgotten_at_once() {
        let (d, w) = edge();
        let mut grace = RestartGrace::default();
        assert!(published(
            &mut grace,
            &d,
            &[edge_at(&w, "healthy", None)],
            None,
            false
        ));
        // A pass without the deployment (undeployed, application or tenant deleted).
        grace.finish();
        assert!(grace.ready.is_empty() && grace.lost.is_empty());
        assert!(!published(
            &mut grace,
            &d,
            &[edge_at(&w, "starting", None)],
            None,
            false
        ));
    }

    /// A suspended tenant (billing, or waiting for its deletion) loses its routes at once.
    #[tokio::test(start_paused = true)]
    async fn a_suspended_tenant_loses_its_routes_at_once() {
        let (d, w) = edge();
        let mut grace = RestartGrace::default();
        assert!(published(
            &mut grace,
            &d,
            &[edge_at(&w, "healthy", None)],
            None,
            false
        ));
        assert!(!published(
            &mut grace,
            &d,
            &[edge_at(&w, "exited", None)],
            None,
            true
        ));
        // Also with a restart reported.
        assert!(!published(
            &mut grace,
            &d,
            &[edge_at(&w, "starting", Some(1))],
            None,
            true
        ));
        assert!(grace.lost.is_empty());
    }

    /// A sleeping environment keeps the wake path (ADR-0085): an empty pool marked wake, never
    /// restarting, and nothing remembered as lost.
    #[tokio::test(start_paused = true)]
    async fn a_sleeping_environment_keeps_the_wake_path() {
        let (d, w) = edge();
        let scale = crate::store::EnvironmentScale {
            config: crate::store::ScaleConfig {
                application: d.application_id,
                environment: d.environment.clone(),
                tenant: d.tenant_id,
                node: d.node_id,
                participants: vec!["edge".into()],
                idle_seconds: 300,
            },
            state: crate::store::ScaleState::Idle,
            last_activity_at: None,
            changed_at: crate::clock::now(),
            woken_at: None,
            cold_starts: 0,
            last_cold_start_ms: None,
            woken_for: None,
            invocations: 0,
            invoked_at: None,
        };
        let mut grace = RestartGrace::default();
        assert!(published(
            &mut grace,
            &d,
            &[edge_at(&w, "healthy", None)],
            None,
            false
        ));
        let asleep: [ContainerState; 0] = [];
        let held = grace.held(d.id, &super::routed(&d, &asleep, Some(&scale), false));
        grace.finish();
        assert!(held.is_empty() && grace.lost.is_empty());
        let routing = routing(&d, &asleep, &[], Some(&scale), &held).unwrap();
        assert!(routing.pools[0].wake && !routing.pools[0].restarting);
    }

    #[test]
    fn route_options_and_openapi_reach_the_gateway() {
        let text = MANDUO
            .replace(
                "        prefix: /v1\n        access: { public: true }\n",
                "        prefix: /v1\n        access: { public: true }\n        timeout: 90s\n        retries: 3\n        max_body: 1Mi\n        websocket: true\n        cors: { origins: [\"https://manduo.example.com\"] }\n",
            )
            .replace(
                "    health: { path: /healthz }\n",
                "    health: { path: /healthz }\n    openapi: { path: openapi.yaml, validation: monitor }\n",
            );
        let manifest = opngw_core::manifest::parse(&text).unwrap();
        let requested = BTreeMap::from([
            (
                "api".to_owned(),
                format!("ghcr.io/acme/manduo{}", digest('a')),
            ),
            (
                "web".to_owned(),
                format!("ghcr.io/acme/manduo-web{}", digest('b')),
            ),
        ]);
        let images = images(&manifest, &requested).unwrap();
        let (tenant, app) = (Uuid::now_v7(), Uuid::now_v7());
        let now = crate::clock::now();
        let secrets = BTreeMap::from([
            ("db-password".to_owned(), now),
            ("database-url".to_owned(), now),
        ]);
        let (releases, services) = workloads(
            tenant,
            app,
            &manifest,
            "production",
            &images,
            &secrets,
            &BTreeMap::new(),
        )
        .unwrap();
        let api = services.iter().find(|w| w.component == "api").unwrap();
        let containers = [ContainerState {
            address: Some("10.0.0.5:32768".into()),
            ..state(api, 0, "healthy")
        }];
        let deployment = AppDeployment {
            id: Uuid::now_v7(),
            tenant_id: tenant,
            application_id: app,
            environment: "production".into(),
            manifest: text,
            commit_sha: None,
            images,
            releases,
            services: services.clone(),
            node_id: Uuid::nil(),
            status: DeploymentStatus::Succeeded,
            message: None,
            created_by: None,
            created_at: now,
            updated_at: now,
        };
        let mut routing = routing(&deployment, &containers, &[], None, &BTreeSet::new()).unwrap();
        let route = &routing.routes[0];
        assert_eq!(route.timeout_ms, Some(90_000));
        assert_eq!(route.retries.as_ref().map(|r| r.attempts), Some(3));
        assert_eq!(route.max_body_bytes, Some(1 << 20));
        assert!(route.websockets);
        assert!(route.cors.is_some());
        let document = r#"{"openapi":"3.0.3","info":{"title":"x","version":"1"},"paths":{"/v1/a":{"get":{"responses":{"200":{"description":"ok"}}}}}}"#;
        with_openapi(
            &mut routing,
            &deployment,
            &BTreeMap::from([("api".to_owned(), document.to_owned())]),
        );
        let pool = pool_name(app, "production", "api");
        assert_eq!(routing.routes[0].schema.as_deref(), Some(pool.as_str()));
        assert_eq!(routing.schemas.len(), 1);
        assert_eq!(
            routing.schemas[0].mode,
            opngw_core::firewall::WafMode::Monitor
        );
        // The whole routing still passes the gateway's checks.
        opngw_core::config::validate_routing(&routing.pools, &mut routing.routes).unwrap();
    }

    #[test]
    fn presets_build_with_a_generated_dockerfile() {
        let manifest = opngw_core::manifest::parse(MANDUO).unwrap();
        let web = manifest
            .components
            .iter()
            .find(|c| c.name == "web")
            .unwrap();
        let source = crate::store::AppSource {
            application_id: Uuid::nil(),
            repository: "https://github.com/acme/manduo".into(),
            branch: "main".into(),
            path: "apps".into(),
            sealed_token: None,
            installation_id: None,
            auto_deploy: false,
            updated_at: crate::clock::now(),
        };
        let spec = build_spec(web, &source, "registry/x:1".into()).unwrap();
        assert_eq!(spec.dockerfile, "");
        assert!(spec.dockerfile_text.starts_with("FROM node:22-alpine"));
        assert_eq!(spec.context, "apps");
        assert!(version_at_least(Some("0.1.6"), PRESET_RUNNER));
        assert!(version_at_least(Some("v0.2.0-rc.1"), PRESET_RUNNER));
        assert!(!version_at_least(Some("0.1.5"), PRESET_RUNNER));
        assert!(!version_at_least(None, PRESET_RUNNER));
    }

    #[test]
    fn previews_route_their_own_hosts() {
        let text = format!("{MANDUO}  preview:\n    pull_requests: true\n");
        let manifest = opngw_core::manifest::parse(&text).unwrap();
        let requested = BTreeMap::from([
            (
                "api".to_owned(),
                format!("ghcr.io/acme/manduo{}", digest('a')),
            ),
            (
                "web".to_owned(),
                format!("ghcr.io/acme/manduo-web{}", digest('b')),
            ),
        ]);
        let images = images(&manifest, &requested).unwrap();
        let (tenant, app) = (Uuid::now_v7(), Uuid::now_v7());
        let now = crate::clock::now();
        let secrets = BTreeMap::from([
            ("db-password".to_owned(), now),
            ("database-url".to_owned(), now),
        ]);
        let environment = opngw_core::manifest::preview_environment("preview", 7);
        let (releases, services) = workloads(
            tenant,
            app,
            &manifest,
            &environment,
            &images,
            &secrets,
            &BTreeMap::new(),
        )
        .unwrap();
        assert!(services.iter().all(|w| w.environment == environment));
        let api = services.iter().find(|w| w.component == "api").unwrap();
        // The preview environment has no override: one replica, not production's two.
        assert_eq!(api.replicas, 1);
        let containers = [ContainerState {
            address: Some("10.0.0.5:32768".into()),
            ..state(api, 0, "healthy")
        }];
        let deployment = AppDeployment {
            id: Uuid::now_v7(),
            tenant_id: tenant,
            application_id: app,
            environment,
            manifest: text,
            commit_sha: None,
            images,
            releases,
            services: services.clone(),
            node_id: Uuid::nil(),
            status: DeploymentStatus::Succeeded,
            message: None,
            created_by: None,
            created_at: now,
            updated_at: now,
        };
        let routing = routing(&deployment, &containers, &[], None, &BTreeSet::new()).unwrap();
        assert_eq!(
            routing.routes[0].host.as_deref(),
            Some("pr-7-manduo.example.com")
        );
    }

    #[test]
    fn withheld_routes_name_unverified_and_missing_directories() {
        let manifest = opngw_core::manifest::parse(concat!(
            "version: 1\nname: shop\ncomponents:\n  web:\n    kind: application\n",
            "    image: ghcr.io/acme/web:1\n    port: 3000\n    routes:\n",
            "      - { host: shop.example.com, access: { public: true } }\n",
            "      - { host: shop.example.com, prefix: /account, access: { oauth: { directory: auth } } }\n",
            "      - { host: staff.example.com, access: { oauth: { directory: staff } } }\n",
        ))
        .unwrap();
        let directory = |name: &str, served| KnownDirectory {
            id: Uuid::now_v7(),
            name: name.into(),
            served,
        };
        // Everything known and verified: nothing withheld.
        let all = [directory("auth", true), directory("staff", true)];
        assert_eq!(
            withheld_routes(&manifest, "production", &all),
            Vec::<DeploymentWarning>::new()
        );

        // The sign-in directory's domain is not verified: its routes are served closed, the
        // public one is not affected.
        let unverified = [directory("auth", false), directory("staff", true)];
        let warnings = withheld_routes(&manifest, "production", &unverified);
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert_eq!(
            (
                warnings[0].code,
                warnings[0].reason,
                warnings[0].directory.as_str()
            ),
            ("routes_withheld", "directory_unverified", "auth")
        );
        assert_eq!(warnings[0].hosts, ["shop.example.com"]);
        assert_eq!(warnings[0].routes, ["shop.example.com/account"]);

        // An unknown directory: only its routes are left out.
        let warnings = withheld_routes(&manifest, "production", &all[..1]);
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert_eq!(
            (warnings[0].reason, warnings[0].directory.as_str()),
            ("directory_missing", "staff")
        );
        assert_eq!(warnings[0].hosts, ["staff.example.com"]);
        assert_eq!(warnings[0].routes, ["staff.example.com"]);
    }

    #[test]
    fn route_directories_become_ids() {
        let now = crate::clock::now();
        let directory = |name: &str| crate::gateway::Directory {
            id: Uuid::now_v7(),
            tenant_id: Uuid::nil(),
            name: name.into(),
            issuer: "https://id.example.com".into(),
            jwks_uri: "https://id.example.com/oauth2/jwks".into(),
            audiences: vec![],
            algorithms: vec!["ES256".into()],
            introspection: None,
            updated_at: now,
        };
        let directories = [directory("Staff"), directory("Manduo")];
        let mut access: opngw_core::auth::RouteAccess = serde_json::from_value(
            serde_json::json!({ "oauth": { "directory": "Manduo", "scopes": ["a:b"] } }),
        )
        .unwrap();
        directory_ids(&mut access, &directories).unwrap();
        let id = directories[1].id.to_string();
        assert_eq!(access.oauth.as_ref().unwrap().directory, id);
        // Already an id: stays.
        directory_ids(&mut access, &directories).unwrap();
        assert_eq!(access.oauth.as_ref().unwrap().directory, id);
        access.oauth.as_mut().unwrap().directory = "Unknown".into();
        assert_eq!(
            directory_ids(&mut access, &directories).unwrap_err(),
            "Unknown"
        );
    }

    #[test]
    fn variables_fill_component_values() {
        let manifest = opngw_core::manifest::parse(&format!(
            "version: 1\nname: s\nvariables:\n  HOST: {{}}\ncomponents:\n  api:\n    kind: worker\n    image: x{}\n    env:\n      URL: \"https://${{HOST}}/v1\"\n      AUD: \"${{OPNGW_IDENTITY_AUDIENCE}}\"\n",
            digest('a')
        ))
        .unwrap();
        let images = images(&manifest, &BTreeMap::new()).unwrap();
        let variables = BTreeMap::from([("HOST".to_owned(), "api.example.com".to_owned())]);
        let app = Uuid::now_v7();
        let (_, services) = workloads(
            Uuid::now_v7(),
            app,
            &manifest,
            "production",
            &images,
            &BTreeMap::new(),
            &variables,
        )
        .unwrap();
        assert_eq!(services[0].env["URL"], "https://api.example.com/v1");
        assert_eq!(services[0].env["AUD"], pool_name(app, "production", "api"));
        let missing = workloads(
            Uuid::now_v7(),
            Uuid::now_v7(),
            &manifest,
            "production",
            &images,
            &BTreeMap::new(),
            &BTreeMap::new(),
        )
        .unwrap_err();
        assert!(missing[0].contains("HOST"), "{missing:?}");
    }

    #[test]
    fn build_only_workers_give_their_image_to_other_components() {
        // A Workers project's container class built from a Dockerfile (ADR-0136 §2 addendum).
        let manifest = opngw_core::manifest::parse(&format!(
            "version: 1\nname: s\ncomponents:\n  api:\n    kind: worker\n    image: x{}\n    env:\n      C: '{{\"A\":{{\"image\":\"${{OPNGW_IMAGE_container-a}}\"}}}}'\n  container-a:\n    kind: worker\n    replicas: 0\n    build: {{ context: ., dockerfile: Dockerfile }}\n",
            digest('a')
        ))
        .unwrap();
        let (ready, unbuilt) = plan_images(&manifest, &BTreeMap::new()).unwrap();
        assert_eq!(unbuilt, ["container-a"]);
        let mut images = ready;
        let built = format!("registry.example/b{}", digest('b'));
        images.insert("container-a".to_owned(), built.clone());
        let (_, services) = workloads(
            Uuid::now_v7(),
            Uuid::now_v7(),
            &manifest,
            "production",
            &images,
            &BTreeMap::new(),
            &BTreeMap::new(),
        )
        .unwrap();
        assert_eq!(services.len(), 1, "the build-only worker is not started");
        assert_eq!(
            services[0].env["C"],
            format!("{{\"A\":{{\"image\":\"{built}\"}}}}")
        );
    }

    #[test]
    fn components_learn_their_siblings() {
        let d = digest('a');
        let manifest = opngw_core::manifest::parse(&format!(
            "version: 1\nname: s\nresources:\n  db: {{ kind: postgres }}\ncomponents:\n  api:\n    kind: api\n    image: x{d}\n    port: 8080\n  rpc:\n    kind: worker\n    image: x{d}\n    port: 9000\n    protocol: grpc\n  cache:\n    kind: worker\n    image: x{d}\n    port: 6379\n    protocol: tcp\n  jobs:\n    kind: worker\n    image: x{d}\n  box:\n    kind: worker\n    replicas: 0\n    image: x{d}\n    port: 80\n  flow:\n    kind: workflow\n    image: x{d}\n    port: 8000\n    workflow: {{ api: true }}\n"
        ))
        .unwrap();
        let images = images(
            &manifest,
            &BTreeMap::from([("db".to_owned(), format!("postgres{d}"))]),
        )
        .unwrap();
        let now = crate::clock::now();
        let secrets: BTreeMap<String, OffsetDateTime> = [
            "db-password",
            "db-owner-password",
            "db-superuser-password",
            "opngw-invocation-token",
        ]
        .into_iter()
        .map(|s| (s.to_owned(), now))
        .collect();
        let (_, services) = workloads(
            Uuid::now_v7(),
            Uuid::now_v7(),
            &manifest,
            "production",
            &images,
            &secrets,
            &BTreeMap::new(),
        )
        .unwrap();
        let described = |name: &str| -> Option<serde_json::Value> {
            let w = services.iter().find(|w| w.component == name).unwrap();
            w.env
                .get(COMPONENTS_VARIABLE)
                .map(|v| serde_json::from_str(v).unwrap())
        };
        let jobs = described("jobs").unwrap();
        assert_eq!(
            jobs,
            serde_json::json!({ "version": 1, "components": {
                "api": { "host": "api", "port": 8080, "protocol": "http", "url": "http://api:8080" },
                "rpc": { "host": "rpc", "port": 9000, "protocol": "grpc", "url": "http://rpc:9000" },
                "cache": { "host": "cache", "port": 6379, "protocol": "tcp" },
            }})
        );
        let api = described("api").unwrap();
        assert!(api["components"].get("api").is_none(), "{api}");
        assert!(
            described("flow").unwrap()["components"]
                .get("rpc")
                .is_some()
        );
        assert!(
            described("db").is_none(),
            "the database gets no description"
        );
    }

    #[test]
    fn mtls_components_serve_tls_to_siblings_and_gateways() {
        let d = digest('a');
        let text = format!(
            "version: 1\nname: shop\ncomponents:\n  api:\n    kind: api\n    image: x{d}\n    port: 8080\n    mtls: required\n    routes:\n      - host: shop.example.com\n        access: {{ public: true }}\n  web:\n    kind: api\n    image: x{d}\n    port: 3000\n"
        );
        let manifest = opngw_core::manifest::parse(&text).unwrap();
        let images = images(&manifest, &BTreeMap::new()).unwrap();
        let (tenant, app) = (Uuid::now_v7(), Uuid::now_v7());
        let (releases, services) = workloads(
            tenant,
            app,
            &manifest,
            "production",
            &images,
            &BTreeMap::new(),
            &BTreeMap::new(),
        )
        .unwrap();
        let service = |name: &str| services.iter().find(|w| w.component == name).unwrap();
        assert_eq!(service("api").env[MTLS_VARIABLE], "required");
        assert!(!service("web").env.contains_key(MTLS_VARIABLE));
        // Siblings learn to call it over TLS.
        let siblings: serde_json::Value =
            serde_json::from_str(&service("web").env[COMPONENTS_VARIABLE]).unwrap();
        assert_eq!(
            siblings["components"]["api"],
            serde_json::json!({"host": "api", "port": 8080, "protocol": "http", "url": "https://api:8080", "tls": true})
        );
        let siblings: serde_json::Value =
            serde_json::from_str(&service("api").env[COMPONENTS_VARIABLE]).unwrap();
        assert_eq!(siblings["components"]["web"]["url"], "http://web:3000");
        assert!(siblings["components"]["web"].get("tls").is_none());
        // The gateways speak TLS to it and check the component's name, not the address.
        let now = crate::clock::now();
        let deployment = AppDeployment {
            id: Uuid::now_v7(),
            tenant_id: tenant,
            application_id: app,
            environment: "production".into(),
            manifest: text,
            commit_sha: None,
            images,
            releases,
            services: services.clone(),
            node_id: Uuid::nil(),
            status: DeploymentStatus::Succeeded,
            message: None,
            created_by: None,
            created_at: now,
            updated_at: now,
        };
        let containers = [ContainerState {
            address: Some("10.0.0.5:32768".into()),
            ..state(service("api"), 0, "running")
        }];
        let routing = routing(&deployment, &containers, &[], None, &BTreeSet::new()).unwrap();
        assert_eq!(routing.pools.len(), 1);
        assert!(routing.pools[0].tls);
        assert_eq!(routing.pools[0].tls_name.as_deref(), Some("api"));
    }

    #[test]
    fn callers_become_identity_patterns_in_the_receivers_environment() {
        let d = digest('a');
        let manifest = opngw_core::manifest::parse(&format!(
            "version: 1\nname: shop\ncomponents:\n  api:\n    kind: api\n    image: x{d}\n    port: 8080\n  pay:\n    kind: api\n    image: x{d}\n    port: 8080\n    callers: [shop/api, billing, ghost]\n  admin:\n    kind: api\n    image: x{d}\n    port: 8080\n    callers: [billing/ui]\nenvironments:\n  production: {{}}\n  staging: {{ branch: staging }}\n"
        ))
        .unwrap();
        let images = images(&manifest, &BTreeMap::new()).unwrap();
        let (application, billing) = (Uuid::now_v7(), Uuid::now_v7());
        let variables = BTreeMap::from([(
            format!("{APPLICATION_ID_VARIABLE_PREFIX}billing"),
            billing.to_string(),
        )]);
        let (_, services) = workloads(
            Uuid::now_v7(),
            application,
            &manifest,
            "staging",
            &images,
            &BTreeMap::new(),
            &variables,
        )
        .unwrap();
        let callers = |name: &str| -> serde_json::Value {
            let w = services.iter().find(|w| w.component == name).unwrap();
            serde_json::from_str(&w.env[CALLERS_VARIABLE]).unwrap()
        };
        let prefix = opngw_core::snapshot::COMPONENT_IDENTITY;
        // Without callers: only the siblings in the same environment.
        assert_eq!(
            callers("api"),
            serde_json::json!({ "version": 1, "callers": [format!("{prefix}{application}/staging/")] })
        );
        // Own application by component, another application as a whole; unknown ones are left
        // out; every pattern stays in the receiver's environment.
        assert_eq!(
            callers("pay"),
            serde_json::json!({ "version": 1, "callers": [
                format!("{prefix}{application}/staging/api"),
                format!("{prefix}{billing}/staging/"),
            ]})
        );
        // Siblings are not admitted unless listed.
        assert_eq!(
            callers("admin"),
            serde_json::json!({ "version": 1, "callers": [format!("{prefix}{billing}/staging/ui")] })
        );
    }

    #[test]
    fn bindings_are_described_for_the_sdk() {
        let manifest = opngw_core::manifest::parse(&format!(
            "version: 1\nname: s\nresources:\n  files: {{ kind: bucket }}\n  main-db: {{ kind: postgres, database: shop }}\ncomponents:\n  api:\n    kind: worker\n    image: x{}\n",
            digest('a')
        ))
        .unwrap();
        let images = images(&manifest, &BTreeMap::new()).unwrap();
        let variables = BTreeMap::from([
            ("main-db-host".to_owned(), "main-db".to_owned()),
            ("main-db-port".to_owned(), "5432".to_owned()),
            ("main-db-database".to_owned(), "shop".to_owned()),
            ("main-db-user".to_owned(), "shop_app".to_owned()),
        ]);
        let secrets = BTreeMap::from([("main-db-password".to_owned(), crate::clock::now())]);
        let (_, services) = workloads(
            Uuid::now_v7(),
            Uuid::now_v7(),
            &manifest,
            "production",
            &images,
            &secrets,
            &variables,
        )
        .unwrap();
        let env = &services[0].env;
        assert_eq!(env["OPNGW_BINDINGS_URL"], "http://opngw-bindings");
        let described: serde_json::Value = serde_json::from_str(&env["OPNGW_BINDINGS"]).unwrap();
        assert_eq!(
            described,
            serde_json::json!({
                "files": { "kind": "bucket" },
                "main-db": {
                    "kind": "postgres",
                    "host": "main-db",
                    "port": 5432,
                    "database": "shop",
                    "user": "shop_app",
                },
            })
        );
        assert_eq!(
            services[0].secrets["OPNGW_BINDING_MAIN_DB_PASSWORD"],
            "main-db-password"
        );
    }

    #[test]
    fn generated_values_have_the_requested_shape() {
        assert_eq!(generate_value(Generate::Hex, 16).len(), 32);
        let password = generate_value(Generate::Password, 40);
        assert_eq!(password.len(), 40);
        assert!(password.bytes().all(|b| b.is_ascii_alphanumeric()));
        assert_ne!(password, generate_value(Generate::Password, 40));
        assert_eq!(generate_value(Generate::Base64, 30).len(), 40);
    }

    #[test]
    fn release_steps_wait_for_what_they_depend_on() {
        let manifest = opngw_core::manifest::parse(MANDUO).unwrap();
        let requested = BTreeMap::from([
            (
                "api".to_owned(),
                format!("ghcr.io/acme/manduo{}", digest('a')),
            ),
            (
                "web".to_owned(),
                format!("ghcr.io/acme/manduo-web{}", digest('b')),
            ),
        ]);
        let images = images(&manifest, &requested).unwrap();
        let now = crate::clock::now();
        let secrets = BTreeMap::from([
            ("db-password".to_owned(), now),
            ("database-url".to_owned(), now),
        ]);
        let (tenant, app) = (Uuid::now_v7(), Uuid::now_v7());
        let (releases, services) = workloads(
            tenant,
            app,
            &manifest,
            "production",
            &images,
            &secrets,
            &BTreeMap::new(),
        )
        .unwrap();
        let text = MANDUO.replace(
            "    release: { command: manduo migrate }",
            "    release: { command: manduo migrate }\n    depends_on: [db]",
        );
        let deployment = AppDeployment {
            id: Uuid::now_v7(),
            tenant_id: tenant,
            application_id: app,
            environment: "production".into(),
            manifest: text,
            commit_sha: None,
            images: BTreeMap::new(),
            releases,
            services: services.clone(),
            node_id: Uuid::now_v7(),
            status: DeploymentStatus::Pending,
            message: None,
            created_by: None,
            created_at: now,
            updated_at: now,
        };
        // First deployment: the database starts before the migrations.
        let needed = release_dependencies(&deployment, &[]);
        assert_eq!(
            needed
                .iter()
                .map(|w| w.component.as_str())
                .collect::<Vec<_>>(),
            ["db"]
        );
        // Later deployments: the running database is used.
        assert_eq!(
            release_dependencies(&deployment, &services),
            Vec::<Workload>::new()
        );
    }

    #[test]
    fn repositories_become_git_sources() {
        assert_eq!(
            git_url("https://github.com/acme/shop"),
            "https://github.com/acme/shop.git"
        );
        assert_eq!(
            git_url("https://github.com/acme/shop/"),
            "https://github.com/acme/shop.git"
        );
        assert_eq!(
            git_url("https://github.com/acme/shop.git"),
            "https://github.com/acme/shop.git"
        );
        assert_eq!(
            git_url("git@github.com:acme/shop.git"),
            "git@github.com:acme/shop.git"
        );
    }

    #[test]
    fn wildcards_cover_one_label() {
        let hosts = vec!["*.manduo.app".to_owned()];
        assert!(certificate_covers(&hosts, "acme.manduo.app"));
        assert!(!certificate_covers(&hosts, "manduo.app"));
        assert!(!certificate_covers(&hosts, "a.b.manduo.app"));
        assert!(certificate_covers(&["manduo.app".to_owned()], "manduo.app"));
    }

    #[test]
    fn a_failed_wildcard_does_not_cover_a_host() {
        let cert = |hosts: &[&str], status: &str| crate::store::PublicCert {
            id: Uuid::now_v7(),
            tenant_id: None,
            hosts: hosts.iter().map(|h| (*h).to_owned()).collect(),
            status: status.into(),
            chain_pem: None,
            sealed_key: None,
            not_before: None,
            not_after: None,
            last_error: None,
            attempted_at: None,
            created_at: crate::clock::now(),
            challenge: crate::store::Challenge::Dns01,
            dns_provider_id: None,
        };
        assert!(counts_for(
            &cert(&["*.manduo.app"], "pending"),
            "id.manduo.app"
        ));
        assert!(counts_for(
            &cert(&["*.manduo.app"], "valid"),
            "id.manduo.app"
        ));
        assert!(!counts_for(
            &cert(&["*.manduo.app"], "failed"),
            "id.manduo.app"
        ));
        // A certificate that names the host retries by itself.
        assert!(counts_for(
            &cert(&["id.manduo.app"], "failed"),
            "id.manduo.app"
        ));
    }

    #[test]
    fn progress_follows_reported_containers() {
        let release = Workload {
            id: "r".into(),
            kind: WorkloadKind::Release,
            replicas: 1,
            ..Workload::default()
        };
        let web = Workload {
            id: "w".into(),
            replicas: 2,
            health: Some(Health::default()),
            ..Workload::default()
        };
        let releases = std::slice::from_ref(&release);
        assert_eq!(release_progress(releases, &[]), Progress::Waiting);
        assert_eq!(
            release_progress(releases, &[state(&release, 0, "exited")]),
            Progress::Done
        );
        assert!(matches!(
            release_progress(releases, &[state(&release, 0, "failed")]),
            Progress::Failed(m) if m.contains("exit code 1")
        ));
        let services = std::slice::from_ref(&web);
        let one = [state(&web, 0, "healthy"), state(&web, 1, "running")];
        assert_eq!(service_progress(services, &one), Progress::Waiting);
        let both = [state(&web, 0, "healthy"), state(&web, 1, "healthy")];
        assert_eq!(service_progress(services, &both), Progress::Done);
        let old = ContainerState {
            fingerprint: "old".into(),
            ..state(&web, 1, "healthy")
        };
        assert_eq!(
            service_progress(services, &[state(&web, 0, "healthy"), old]),
            Progress::Waiting
        );
        assert!(
            last_problem(services, &[state(&web, 1, "unhealthy")])
                .unwrap()
                .contains("replica 1: unhealthy")
        );
    }
}
