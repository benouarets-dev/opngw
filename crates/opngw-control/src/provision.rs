//! Resources of hosted applications (M19, ADR-0063, ADR-0066): before a deployment the buckets
//! and SQLite databases an environment declares are created on first use, with credentials that
//! reach only them, and their values are handed to the components. External resources (ADR-0073)
//! are not created; their connection details are asked for and handed on under the same names.
//! Sign-in resources (ADR-0076) get an OpenID Connect client in a user directory of the tenant.

use std::collections::{BTreeMap, BTreeSet};

use opngw_core::manifest::{BranchMode, Generate, Manifest, ResourceKind, ResourceProvider};
use uuid::Uuid;

use crate::api::AppState;
use crate::hosting::PrepareError;

/// The variables of every resource of `manifest` in one environment; creates what is missing.
///
/// # Errors
///
/// No endpoint or vault configured, or a store failure.
pub(crate) async fn resources(
    state: &AppState,
    scope: (Uuid, Uuid, &str),
    manifest: &Manifest,
    present: &BTreeSet<String>,
    audit: &(dyn Fn(&'static str) -> crate::audit::AuditEntry + Sync),
) -> Result<BTreeMap<String, String>, PrepareError> {
    let mut bindings = Vec::new();
    let mut variables = buckets(state, scope, manifest, present, audit, &mut bindings).await?;
    variables.extend(databases(state, scope, manifest, present, audit, &mut bindings).await?);
    kv_and_queues(state, scope, manifest, present, audit, &mut bindings).await?;
    workflows(state, scope, manifest, present, audit, &mut bindings).await?;
    email_bindings(state, scope, manifest, present, audit, &mut bindings).await?;
    realtime_bindings(state, scope, manifest, present, audit, &mut bindings).await?;
    analytics_engine(state, scope, manifest, present, audit, &mut bindings).await?;
    vector_indexes(manifest, &mut bindings);
    browsers(manifest, &mut bindings);
    image_bindings(state, manifest, &mut bindings)?;
    stream_bindings(state, scope, manifest, present, audit, &mut bindings).await?;
    object_namespaces(scope, manifest, &mut bindings);
    variables.extend(postgres(state, scope, manifest, present, audit).await?);
    variables.extend(standalone(state, scope, manifest, present, audit, &mut bindings).await?);
    variables.extend(external(state, scope, manifest, present, audit).await?);
    variables.extend(sign_in(state, scope, manifest, present, audit).await?);
    // After sign-in: management access is limited to a sign-in resource's directory (ADR-0138).
    let management =
        crate::management_access::provision(state, scope, manifest, present, &variables).await?;
    variables.extend(management);
    variables.extend(services(state, scope, manifest, &mut bindings).await?);
    variables.extend(caller_applications(state, scope.0, manifest).await?);
    variables.extend(acme_key(state, scope, manifest, present, audit).await?);
    if bindings_config(state).is_some() {
        state
            .databases
            .set_environment_bindings(scope, &bindings)
            .await
            .map_err(|e| PrepareError::Internal(e.to_string()))?;
        // The gateways learn the bindings with the next published configuration.
        state.runner_hub.notify();
    }
    Ok(variables)
}

/// Where bindings lead, when the installation uses them (ADR-0083).
fn bindings_config(state: &AppState) -> Option<&crate::config::BindingsConfig> {
    state
        .hosting_config
        .as_ref()
        .and_then(|h| h.bindings.as_ref())
}

/// Name of an application resource's bucket or database: `<app>-<environment>-<resource>`,
/// shortened to fit, with `suffix` appended when the plain name is taken.
fn resource_name(parts: [&str; 3], suffix: Option<&str>) -> String {
    let mut name = String::new();
    for c in parts.join("-").chars() {
        let c = c.to_ascii_lowercase();
        let c = if c.is_ascii_lowercase() || c.is_ascii_digit() {
            c
        } else {
            '-'
        };
        if !(c == '-' && (name.is_empty() || name.ends_with('-'))) {
            name.push(c);
        }
    }
    name.truncate(if suffix.is_some() { 48 } else { 63 });
    let mut name = name.trim_end_matches('-').to_owned();
    if let Some(suffix) = suffix {
        name = format!("{name}-{suffix}");
    }
    if crate::storage::valid_bucket_name(&name) {
        name
    } else {
        format!("app-{}", suffix.unwrap_or("bucket"))
    }
}

/// Provides the buckets of the manifest's resources in one environment: on first use (or after
/// the bucket or its key was removed) a bucket and an access key that reaches only it are created;
/// the key's secret is stored like an application secret. Returns the variables they provide.
async fn buckets(
    state: &AppState,
    (tenant, application, environment): (Uuid, Uuid, &str),
    manifest: &Manifest,
    present: &BTreeSet<String>,
    audit: &(dyn Fn(&'static str) -> crate::audit::AuditEntry + Sync),
    bindings: &mut Vec<crate::store::EnvironmentBinding>,
) -> Result<BTreeMap<String, String>, PrepareError> {
    let internal = |e: &dyn std::fmt::Display| PrepareError::Internal(e.to_string());
    let mut variables = BTreeMap::new();
    let resources: Vec<&String> = manifest
        .resources
        .iter()
        .filter(|(_, spec)| {
            spec.kind == ResourceKind::Bucket && spec.provider == ResourceProvider::Opngw
        })
        .map(|(name, _)| name)
        .collect();
    if resources.is_empty() {
        return Ok(variables);
    }
    let config = bindings_config(state);
    let endpoint = match config {
        Some(_) => None,
        None => Some(
            state
                .hosting_config
                .as_ref()
                .and_then(|h| h.storage_endpoint.clone())
                .ok_or_else(|| {
                    PrepareError::Internal(
                        "the object storage is not configured ([hosting] storage_endpoint)".into(),
                    )
                })?,
        ),
    };
    let vault = state.vault.as_ref().ok_or(PrepareError::NoVault)?;
    for resource in resources {
        let secret_name = format!("{resource}-{}", opngw_core::manifest::BUCKET_SECRET);
        let existing = state
            .storage
            .app_bucket(application, environment, resource)
            .await
            .map_err(|e| internal(&e))?;
        let (bucket, key_id) = match existing {
            Some(crate::store::AppBucket {
                bucket,
                key_id: Some(key_id),
                ..
            }) if present.contains(&secret_name) => (bucket, key_id),
            existing => {
                let (bucket, key_id, secret) = bind_bucket(
                    state,
                    vault,
                    (tenant, application, environment, resource),
                    &manifest.name,
                    existing,
                    audit,
                )
                .await?;
                crate::hosting::store_secret(
                    state,
                    vault,
                    (application, environment, &secret_name),
                    &secret,
                    audit("application.secret.generate"),
                )
                .await?;
                state.storage_hub.notify();
                (bucket, key_id)
            }
        };
        if let Some(config) = config {
            bindings.push(crate::store::EnvironmentBinding {
                name: resource.clone(),
                kind: "bucket".into(),
                target: bucket.clone(),
                address: Some(config.storage.clone()),
                workload: None,
            });
        }
        variables.insert(format!("{resource}-bucket"), bucket);
        // Through the binding in the environment's network (ADR-0083), else the public endpoint.
        variables.insert(
            format!("{resource}-endpoint"),
            endpoint
                .clone()
                .unwrap_or_else(|| format!("http://{resource}")),
        );
        variables.insert(format!("{resource}-region"), "auto".to_owned());
        variables.insert(format!("{resource}-access-key-id"), key_id);
    }
    Ok(variables)
}

/// Creates a new access key for a resource's bucket (and the bucket, if it has none yet).
/// Returns the bucket name, the key id and its secret.
async fn bind_bucket(
    state: &AppState,
    vault: &opngw_pki::vault::Vault,
    (tenant, application, environment, resource): (Uuid, Uuid, &str, &str),
    app_name: &str,
    existing: Option<crate::store::AppBucket>,
    audit: &(dyn Fn(&'static str) -> crate::audit::AuditEntry + Sync),
) -> Result<(String, String, String), PrepareError> {
    let internal = |e: &dyn std::fmt::Display| PrepareError::Internal(e.to_string());
    // A taken name gets a random suffix; a few attempts are plenty.
    for attempt in 0..4 {
        let (new_bucket, bucket_id, bucket) = if let Some(b) = &existing {
            (None, b.bucket_id, b.bucket.clone())
        } else {
            let suffix = (attempt > 0).then(|| crate::hosting::generate_value(Generate::Hex, 3));
            let name = resource_name([app_name, environment, resource], suffix.as_deref());
            let id = Uuid::new_v4();
            let bucket = crate::store::StorageBucket {
                id,
                tenant_id: tenant,
                name: name.clone(),
                sealed_key: crate::storage::new_data_key(vault, id).map_err(|e| internal(&e))?,
                created_at: crate::clock::now(),
            };
            (Some(bucket), id, name)
        };
        let (key_id, secret, sealed_secret) =
            crate::storage::new_access_key(vault).map_err(|e| internal(&e))?;
        let key = crate::store::StorageKey {
            id: key_id.clone(),
            tenant_id: tenant,
            name: format!("{app_name}/{environment}/{resource}"),
            sealed_secret,
            write: true,
            all_buckets: false,
            buckets: vec![bucket.clone()],
            created_at: crate::clock::now(),
        };
        let entry = audit("application.bucket.bind").after(serde_json::json!({
            "environment": environment,
            "resource": resource,
            "bucket": bucket,
            "key": key_id,
        }));
        match state
            .storage
            .bind_app_bucket(
                (application, environment, resource),
                new_bucket.as_ref(),
                bucket_id,
                &key,
                entry,
            )
            .await
        {
            Ok(()) => return Ok((bucket, key_id, secret)),
            Err(crate::store::StoreError::Conflict) if new_bucket.is_some() => {}
            Err(e) => return Err(internal(&e)),
        }
    }
    Err(PrepareError::Internal(
        "no free bucket name for the resource".into(),
    ))
}

/// Provides the SQLite databases of the manifest's resources in one environment: on first use
/// (or after the database or its token was removed) a database and a token for it are created;
/// the token is stored like an application secret. Returns the variables they provide.
async fn databases(
    state: &AppState,
    (tenant, application, environment): (Uuid, Uuid, &str),
    manifest: &Manifest,
    present: &BTreeSet<String>,
    audit: &(dyn Fn(&'static str) -> crate::audit::AuditEntry + Sync),
    bindings: &mut Vec<crate::store::EnvironmentBinding>,
) -> Result<BTreeMap<String, String>, PrepareError> {
    let internal = |e: &dyn std::fmt::Display| PrepareError::Internal(e.to_string());
    let mut variables = BTreeMap::new();
    let resources: Vec<&String> = manifest
        .resources
        .iter()
        .filter(|(_, spec)| spec.kind == ResourceKind::Sqlite)
        .map(|(name, _)| name)
        .collect();
    if resources.is_empty() {
        return Ok(variables);
    }
    let config = bindings_config(state);
    let endpoint = match config {
        Some(_) => None,
        None => Some(
            state
                .hosting_config
                .as_ref()
                .and_then(|h| h.database_endpoint.clone())
                .ok_or_else(|| {
                    PrepareError::Internal(
                        "SQLite databases are not configured ([hosting] database_endpoint)".into(),
                    )
                })?,
        ),
    };
    let vault = state.vault.as_ref().ok_or(PrepareError::NoVault)?;
    for resource in resources {
        let secret_name = format!("{resource}-{}", opngw_core::manifest::SQLITE_SECRET);
        let existing = state
            .databases
            .app_database(application, environment, resource)
            .await
            .map_err(|e| internal(&e))?;
        let database_id = match existing {
            Some(d) if d.token_exists && present.contains(&secret_name) => d.database_id,
            existing => {
                let (id, secret) = bind_database(
                    state,
                    (tenant, application, environment, resource),
                    (&manifest.name, resource, "sqlite"),
                    existing.map(|d| d.database_id),
                    audit,
                )
                .await?;
                crate::hosting::store_secret(
                    state,
                    vault,
                    (application, environment, &secret_name),
                    &secret,
                    audit("application.secret.generate"),
                )
                .await?;
                state.database_hub.notify();
                id
            }
        };
        if let Some(config) = config {
            bindings.push(crate::store::EnvironmentBinding {
                name: resource.clone(),
                kind: "sqlite".into(),
                target: database_id.to_string(),
                address: Some(config.database.clone()),
                workload: None,
            });
        }
        let endpoint = endpoint.as_deref().map_or_else(
            || format!("http://{resource}"),
            |e| e.trim_end_matches('/').to_owned(),
        );
        variables.insert(
            format!("{resource}-url"),
            format!("{endpoint}/v1/databases/{database_id}/query"),
        );
        variables.insert(format!("{resource}-database-id"), database_id.to_string());
    }
    Ok(variables)
}

/// The link of an environment's KV namespace `<r>` (ADR-0090) in `application_databases`, and
/// the secret of its token; the prefix keeps both apart from SQLite resources.
#[must_use]
pub fn kv_link(resource: &str) -> (String, String) {
    (
        format!("opngw-kv-{resource}"),
        format!("opngw-kv-{resource}-token"),
    )
}

/// The link of an environment's queue database (ADR-0090) and the secret of its token.
pub const QUEUES_LINK: &str = "opngw-queues";
pub const QUEUES_SECRET: &str = "opngw-queues-token";

/// A database `kv_and_queues` provides: link, secret, name label, database kind, and the
/// bindings that lead to it with their kind.
type Wanted = (
    String,
    String,
    String,
    &'static str,
    Vec<(String, &'static str)>,
);

/// Provides the KV namespaces (one database each) and the queue database of the environment
/// (one for all its queues) of the manifest (ADR-0090): created on first use like SQLite
/// resources, their tokens kept as secrets that no component receives; only the bindings proxy
/// uses them.
async fn kv_and_queues(
    state: &AppState,
    (tenant, application, environment): (Uuid, Uuid, &str),
    manifest: &Manifest,
    present: &BTreeSet<String>,
    audit: &(dyn Fn(&'static str) -> crate::audit::AuditEntry + Sync),
    bindings: &mut Vec<crate::store::EnvironmentBinding>,
) -> Result<(), PrepareError> {
    let mut wanted: Vec<Wanted> = Vec::new();
    for (name, spec) in &manifest.resources {
        if spec.kind == ResourceKind::Kv {
            let (link, secret) = kv_link(name);
            wanted.push((link, secret, name.clone(), "kv", vec![(name.clone(), "kv")]));
        }
    }
    let queues: Vec<(String, &'static str)> = manifest
        .resources
        .iter()
        .filter(|(_, spec)| spec.kind == ResourceKind::Queue)
        .map(|(name, _)| (name.clone(), "queue"))
        .collect();
    if !queues.is_empty() {
        wanted.push((
            QUEUES_LINK.to_owned(),
            QUEUES_SECRET.to_owned(),
            "queues".to_owned(),
            "queues",
            queues,
        ));
    }
    if wanted.is_empty() {
        return Ok(());
    }
    let config = bindings_config(state).ok_or_else(|| {
        PrepareError::Refused(
            "KV namespaces and queues are reached through the bindings proxy; this installation has none ([hosting.bindings])".into(),
        )
    })?;
    let vault = state.vault.as_ref().ok_or(PrepareError::NoVault)?;
    for (link, secret_name, label, kind, names) in wanted {
        let existing = state
            .databases
            .app_database(application, environment, &link)
            .await
            .map_err(|e| PrepareError::Internal(e.to_string()))?;
        let database_id = match existing {
            Some(d) if d.token_exists && present.contains(&secret_name) => d.database_id,
            existing => {
                let (id, secret) = bind_database(
                    state,
                    (tenant, application, environment, &link),
                    (&manifest.name, &label, kind),
                    existing.map(|d| d.database_id),
                    audit,
                )
                .await?;
                crate::hosting::store_secret(
                    state,
                    vault,
                    (application, environment, &secret_name),
                    &secret,
                    audit("application.secret.generate"),
                )
                .await?;
                state.database_hub.notify();
                id
            }
        };
        for (name, kind) in names {
            bindings.push(crate::store::EnvironmentBinding {
                name,
                kind: kind.into(),
                target: database_id.to_string(),
                address: Some(config.database.clone()),
                workload: None,
            });
        }
    }
    Ok(())
}

/// The link of an environment to its tenant's analytics database (ADR-0140 §2) and the secret
/// of its token, which only the bindings proxy receives.
pub const ANALYTICS_LINK: &str = "opngw-analytics-engine";
pub const ANALYTICS_SECRET: &str = "opngw-analytics-engine-token";

/// The Analytics Engine datasets of the manifest (ADR-0140 §2): the tenant's analytics database
/// (created on first use), linked to the environment with a token of its own, the datasets
/// registered, and one binding per resource whose target is its dataset.
async fn analytics_engine(
    state: &AppState,
    (tenant, application, environment): (Uuid, Uuid, &str),
    manifest: &Manifest,
    present: &BTreeSet<String>,
    audit: &(dyn Fn(&'static str) -> crate::audit::AuditEntry + Sync),
    bindings: &mut Vec<crate::store::EnvironmentBinding>,
) -> Result<(), PrepareError> {
    let wanted: Vec<(String, String)> = manifest
        .resources
        .iter()
        .filter(|(_, spec)| spec.kind == ResourceKind::AnalyticsEngine)
        .map(|(name, spec)| {
            (
                name.clone(),
                spec.dataset.clone().unwrap_or_else(|| name.clone()),
            )
        })
        .collect();
    if wanted.is_empty() {
        return Ok(());
    }
    let config = bindings_config(state).ok_or_else(|| {
        PrepareError::Refused(
            "Analytics Engine datasets are written through the bindings proxy; this installation has none ([hosting.bindings])".into(),
        )
    })?;
    let vault = state.vault.as_ref().ok_or(PrepareError::NoVault)?;
    let database = crate::analytics_engine::ensure_database(state, tenant)
        .await
        .map_err(|e| PrepareError::Internal(e.to_string()))?;
    let linked = state
        .databases
        .app_database(application, environment, ANALYTICS_LINK)
        .await
        .map_err(|e| PrepareError::Internal(e.to_string()))?;
    let current = linked
        .as_ref()
        .is_some_and(|d| d.database_id == database && d.token_exists)
        && present.contains(ANALYTICS_SECRET);
    if !current {
        let (_, secret) = bind_database(
            state,
            (tenant, application, environment, ANALYTICS_LINK),
            (&manifest.name, "analytics-engine", "sqlite"),
            Some(database),
            audit,
        )
        .await?;
        crate::hosting::store_secret(
            state,
            vault,
            (application, environment, ANALYTICS_SECRET),
            &secret,
            audit("application.secret.generate"),
        )
        .await?;
        state.database_hub.notify();
    }
    let datasets: Vec<String> = wanted.iter().map(|(_, d)| d.clone()).collect();
    state
        .databases
        .register_analytics_datasets(tenant, &datasets)
        .await
        .map_err(|e| PrepareError::Internal(e.to_string()))?;
    for (name, dataset) in wanted {
        bindings.push(crate::store::EnvironmentBinding {
            name,
            kind: "analytics_engine".into(),
            target: dataset,
            address: Some(config.database.clone()),
            workload: None,
        });
    }
    Ok(())
}

/// The realtime bindings of the manifest (ADR-0156 §4): routes to the control plane's bindings
/// API and the environment's realtime token, generated on first use. The environment's TURN key
/// and SFU app are created by the bindings API on first use.
async fn realtime_bindings(
    state: &AppState,
    (_, application, environment): (Uuid, Uuid, &str),
    manifest: &Manifest,
    present: &BTreeSet<String>,
    audit: &(dyn Fn(&'static str) -> crate::audit::AuditEntry + Sync),
    bindings: &mut Vec<crate::store::EnvironmentBinding>,
) -> Result<(), PrepareError> {
    let wanted: Vec<&String> = manifest
        .resources
        .iter()
        .filter(|(_, spec)| spec.kind == ResourceKind::Realtime)
        .map(|(name, _)| name)
        .collect();
    if wanted.is_empty() {
        return Ok(());
    }
    let control = bindings_config(state)
        .and_then(|c| c.control.clone())
        .ok_or_else(|| {
            PrepareError::Refused(
                "realtime bindings reach the control plane through the gateways; this installation has no bindings API ([hosting.bindings] control)".into(),
            )
        })?;
    let secret = crate::api::realtime_bindings::REALTIME_SECRET;
    if !present.contains(secret) {
        let vault = state.vault.as_ref().ok_or(PrepareError::NoVault)?;
        crate::hosting::store_secret(
            state,
            vault,
            (application, environment, secret),
            &crate::hosting::generate_value(Generate::Hex, 32),
            audit("application.secret.generate"),
        )
        .await?;
    }
    for name in wanted {
        bindings.push(crate::store::EnvironmentBinding {
            name: name.clone(),
            kind: "realtime".into(),
            target: name.clone(),
            address: Some(control.clone()),
            workload: None,
        });
    }
    Ok(())
}

/// The email bindings of the manifest (ADR-0108 §8): routes to the control plane's bindings API,
/// and the environment's email token, generated on first use.
async fn email_bindings(
    state: &AppState,
    (_, application, environment): (Uuid, Uuid, &str),
    manifest: &Manifest,
    present: &BTreeSet<String>,
    audit: &(dyn Fn(&'static str) -> crate::audit::AuditEntry + Sync),
    bindings: &mut Vec<crate::store::EnvironmentBinding>,
) -> Result<(), PrepareError> {
    let wanted: Vec<&String> = manifest
        .resources
        .iter()
        .filter(|(_, spec)| spec.kind == ResourceKind::Email)
        .map(|(name, _)| name)
        .collect();
    if wanted.is_empty() {
        return Ok(());
    }
    if state.email.is_none() {
        return Err(PrepareError::Refused(
            "email bindings send through opngw's email service; this installation has no [email]"
                .into(),
        ));
    }
    let control = bindings_config(state)
        .and_then(|c| c.control.clone())
        .ok_or_else(|| {
            PrepareError::Refused(
                "email bindings reach the control plane through the gateways; this installation has no bindings API ([hosting.bindings] control)".into(),
            )
        })?;
    let secret = crate::api::email_bindings::EMAIL_SECRET;
    if !present.contains(secret) {
        let vault = state.vault.as_ref().ok_or(PrepareError::NoVault)?;
        crate::hosting::store_secret(
            state,
            vault,
            (application, environment, secret),
            &crate::hosting::generate_value(Generate::Hex, 32),
            audit("application.secret.generate"),
        )
        .await?;
    }
    for name in wanted {
        bindings.push(crate::store::EnvironmentBinding {
            name: name.clone(),
            kind: "email".into(),
            target: name.clone(),
            address: Some(control.clone()),
            workload: None,
        });
    }
    Ok(())
}

/// The image bindings of the manifest (ADR-0131 §2): routes to the control plane's bindings API,
/// which runs the transformations; no token, as the calls reach no tenant data.
fn image_bindings(
    state: &AppState,
    manifest: &Manifest,
    bindings: &mut Vec<crate::store::EnvironmentBinding>,
) -> Result<(), PrepareError> {
    let wanted: Vec<&String> = manifest
        .resources
        .iter()
        .filter(|(_, spec)| spec.kind == ResourceKind::Images)
        .map(|(name, _)| name)
        .collect();
    if wanted.is_empty() {
        return Ok(());
    }
    let control = bindings_config(state)
        .and_then(|c| c.control.clone())
        .ok_or_else(|| {
            PrepareError::Refused(
                "images bindings reach the control plane through the gateways; this installation has no bindings API ([hosting.bindings] control)".into(),
            )
        })?;
    for name in wanted {
        bindings.push(crate::store::EnvironmentBinding {
            name: name.clone(),
            kind: "images".into(),
            target: name.clone(),
            address: Some(control.clone()),
            workload: None,
        });
    }
    Ok(())
}

/// The `stream` and `media` bindings of the manifest (ADR-0131 §7): routes to the control plane's
/// bindings API. `stream` reaches the tenant's videos, so the proxy proves the environment with
/// its Stream token (generated on first use); `media` reaches no stored data.
async fn stream_bindings(
    state: &AppState,
    (_, application, environment): (Uuid, Uuid, &str),
    manifest: &Manifest,
    present: &BTreeSet<String>,
    audit: &(dyn Fn(&'static str) -> crate::audit::AuditEntry + Sync),
    bindings: &mut Vec<crate::store::EnvironmentBinding>,
) -> Result<(), PrepareError> {
    let wanted: Vec<(&String, &'static str)> = manifest
        .resources
        .iter()
        .filter_map(|(name, spec)| match spec.kind {
            ResourceKind::Stream => Some((name, "stream")),
            ResourceKind::Media => Some((name, "media")),
            _ => None,
        })
        .collect();
    if wanted.is_empty() {
        return Ok(());
    }
    let control = bindings_config(state)
        .and_then(|c| c.control.clone())
        .ok_or_else(|| {
            PrepareError::Refused(
                "stream and media bindings reach the control plane through the gateways; this installation has no bindings API ([hosting.bindings] control)".into(),
            )
        })?;
    let secret = crate::api::stream_bindings::STREAM_SECRET;
    if wanted.iter().any(|(_, kind)| *kind == "stream") && !present.contains(secret) {
        let vault = state.vault.as_ref().ok_or(PrepareError::NoVault)?;
        crate::hosting::store_secret(
            state,
            vault,
            (application, environment, secret),
            &crate::hosting::generate_value(Generate::Hex, 32),
            audit("application.secret.generate"),
        )
        .await?;
    }
    for (name, kind) in wanted {
        bindings.push(crate::store::EnvironmentBinding {
            name: name.clone(),
            kind: kind.into(),
            target: name.clone(),
            address: Some(control.clone()),
            workload: None,
        });
    }
    Ok(())
}

/// The vector indexes of the manifest (ADR-0126 §4): the bindings proxy keeps each in its store,
/// the environment's own PostgreSQL instance. The target carries what the proxy needs besides the
/// owner's password ([`vector_target`]).
fn vector_indexes(manifest: &Manifest, bindings: &mut Vec<crate::store::EnvironmentBinding>) {
    for (name, spec) in &manifest.resources {
        let Some(index) = spec
            .vectorize
            .as_ref()
            .filter(|_| spec.kind == ResourceKind::Vectorize)
        else {
            continue;
        };
        bindings.push(crate::store::EnvironmentBinding {
            name: name.clone(),
            kind: "vectorize".into(),
            target: vector_target(&manifest.name, index),
            address: None,
            workload: None,
        });
    }
}

/// The browsers of the manifest (ADR-0130 §1): nothing to create; the runners' agents start a
/// container per session.
fn browsers(manifest: &Manifest, bindings: &mut Vec<crate::store::EnvironmentBinding>) {
    for (name, spec) in &manifest.resources {
        if spec.kind == ResourceKind::Browser {
            bindings.push(crate::store::EnvironmentBinding {
                name: name.clone(),
                kind: "browser".into(),
                target: name.clone(),
                address: None,
                workload: None,
            });
        }
    }
}

/// A vector index's binding target: `{"store", "database", "owner", "dimensions", "metric",
/// "metadata_indexes"}` as JSON.
#[must_use]
pub fn vector_target(application: &str, index: &opngw_core::manifest::VectorizeIndex) -> String {
    let (database, owner, _) = opngw_core::manifest::postgres_names(application);
    serde_json::json!({
        "store": index.store,
        "database": database,
        "owner": owner,
        "dimensions": index.dimensions,
        "metric": index.metric.as_str(),
        "metadata_indexes": index.metadata_indexes,
    })
    .to_string()
}

/// The secret holding an environment's ACME binding key (ADR-0162 §3), base64url as ACME
/// clients take it; it reaches only components with `acme: true`, as `OPNGW_ACME_EAB_HMAC`.
pub const ACME_SECRET: &str = "opngw-acme-eab-hmac";
/// Variables of [`acme_key`]: the internal ACME server's directory and the key's id.
pub const ACME_DIRECTORY: &str = "opngw-acme-directory";
pub const ACME_KID: &str = "opngw-acme-eab-kid";

/// The environment's ACME binding key (ADR-0162 §3): created when a component has `acme: true`
/// and none exists (or its secret is gone), removed when no component asks any more. The key
/// is generated here, sealed twice (for the ACME server and as the environment's secret) and
/// never shown.
async fn acme_key(
    state: &AppState,
    (tenant, application, environment): (Uuid, Uuid, &str),
    manifest: &Manifest,
    present: &BTreeSet<String>,
    audit: &(dyn Fn(&'static str) -> crate::audit::AuditEntry + Sync),
) -> Result<BTreeMap<String, String>, PrepareError> {
    let internal = |e: crate::store::StoreError| PrepareError::Internal(e.to_string());
    if !manifest.components.iter().any(|c| c.acme) {
        let removed = audit("acme_eab_key.delete").after(serde_json::json!({
            "environment": environment,
            "reason": "no component has acme: true",
        }));
        state
            .acme_server
            .delete_environment_eab_keys(application, environment, Some(removed))
            .await
            .map_err(internal)?;
        return Ok(BTreeMap::new());
    }
    let directory = state
        .pki_public_url
        .as_ref()
        .map(|base| format!("{base}/acme/{tenant}/directory"))
        .ok_or_else(|| {
            PrepareError::Refused(
                "acme: true needs the internal ACME server ([pki] public_url in control.toml)"
                    .into(),
            )
        })?;
    let vault = state.vault.as_ref().ok_or(PrepareError::NoVault)?;
    let current = state
        .acme_server
        .environment_eab_keys(application, environment)
        .await
        .map_err(internal)?
        .into_iter()
        .find(|k| k.retire_at.is_none());
    let id = match current {
        Some(key) if present.contains(ACME_SECRET) => key.id,
        // None yet, or its secret is gone: a new key replaces every key of the environment.
        _ => {
            let (key, hmac) = new_environment_key(vault, tenant, (application, environment), None)?;
            store_acme_secret(state, vault, (application, environment), &hmac, audit).await?;
            state
                .acme_server
                .replace_environment_eab_key(
                    &key,
                    None,
                    audit("acme_eab_key.create")
                        .after(serde_json::json!({ "environment": environment, "id": key.id })),
                )
                .await
                .map_err(internal)?;
            key.id
        }
    };
    Ok(BTreeMap::from([
        (ACME_DIRECTORY.to_owned(), directory),
        (ACME_KID.to_owned(), id.to_string()),
    ]))
}

/// A new key of an application environment and its HMAC (base64url).
pub(crate) fn new_environment_key(
    vault: &opngw_pki::vault::Vault,
    tenant: Uuid,
    (application, environment): (Uuid, &str),
    created_by: Option<Uuid>,
) -> Result<(crate::store::EabKey, String), PrepareError> {
    use base64::Engine as _;
    let mut secret = [0u8; 32];
    ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut secret)
        .map_err(|_| PrepareError::Internal("no randomness".into()))?;
    let id = Uuid::now_v7();
    let sealed_key = vault
        .seal(&format!("acme-eab:{id}"), &secret)
        .map_err(|e| PrepareError::Internal(e.to_string()))?;
    let key = crate::store::EabKey {
        id,
        tenant_id: tenant,
        name: format!("environment {environment}")
            .chars()
            .take(64)
            .collect(),
        sealed_key,
        created_at: crate::clock::now(),
        created_by,
        environment: Some((application, environment.to_owned())),
        retire_at: None,
    };
    Ok((
        key,
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(secret),
    ))
}

/// Stores an environment key's HMAC as the environment's secret [`ACME_SECRET`].
pub(crate) async fn store_acme_secret(
    state: &AppState,
    vault: &opngw_pki::vault::Vault,
    (application, environment): (Uuid, &str),
    hmac: &str,
    audit: &(dyn Fn(&'static str) -> crate::audit::AuditEntry + Sync),
) -> Result<(), PrepareError> {
    crate::hosting::store_secret(
        state,
        vault,
        (application, environment, ACME_SECRET),
        hmac,
        audit("application.secret.generate"),
    )
    .await
}

/// The secret of an environment's workflows token (ADR-0091): the bindings proxy sends it to the
/// control plane's bindings API; no component receives it.
pub const WORKFLOWS_SECRET: &str = "opngw-workflows-token";

/// The workflow bindings of the manifest (ADR-0091): routes to the control plane's bindings API,
/// and the environment's workflows token, generated on first use.
async fn workflows(
    state: &AppState,
    (_, application, environment): (Uuid, Uuid, &str),
    manifest: &Manifest,
    present: &BTreeSet<String>,
    audit: &(dyn Fn(&'static str) -> crate::audit::AuditEntry + Sync),
    bindings: &mut Vec<crate::store::EnvironmentBinding>,
) -> Result<(), PrepareError> {
    let wanted: Vec<(&String, &String)> = manifest
        .resources
        .iter()
        .filter(|(_, spec)| spec.kind == ResourceKind::Workflow)
        .filter_map(|(name, spec)| Some((name, spec.workflow.as_ref()?)))
        .collect();
    if wanted.is_empty() {
        return Ok(());
    }
    let control = bindings_config(state)
        .and_then(|c| c.control.clone())
        .ok_or_else(|| {
            PrepareError::Refused(
                "workflow bindings reach the control plane through the gateways; this installation has no bindings API ([hosting.bindings] control)".into(),
            )
        })?;
    if !present.contains(WORKFLOWS_SECRET) {
        let vault = state.vault.as_ref().ok_or(PrepareError::NoVault)?;
        crate::hosting::store_secret(
            state,
            vault,
            (application, environment, WORKFLOWS_SECRET),
            &crate::hosting::generate_value(Generate::Hex, 32),
            audit("application.secret.generate"),
        )
        .await?;
    }
    for (name, workflow) in wanted {
        bindings.push(crate::store::EnvironmentBinding {
            name: name.clone(),
            kind: "workflow".into(),
            target: workflow.clone(),
            address: Some(control.clone()),
            workload: None,
        });
    }
    Ok(())
}

/// Durable Object namespaces as bindings of the proxy (ADR-0121 §3): the target is
/// `<component>/<class>/<runtime>`; a namespace of an isolate class names the isolate's workload,
/// to which the gateways pass the calls of containers.
fn object_namespaces(
    (_, application, environment): (Uuid, Uuid, &str),
    manifest: &Manifest,
    bindings: &mut Vec<crate::store::EnvironmentBinding>,
) {
    for (name, spec) in &manifest.resources {
        let (Some(object), Some(runtime)) =
            (spec.durable_object.as_ref(), manifest.object_runtime(spec))
        else {
            continue;
        };
        bindings.push(crate::store::EnvironmentBinding {
            name: name.clone(),
            kind: OBJECT_BINDING.into(),
            // A renamed class adds the class its storage keeps (ADR-0122); a class moved from
            // another application its whole unique key after `=` (ADR-0134 §2).
            target: match (&object.storage_key, &object.storage_class) {
                (Some(key), _) => format!(
                    "{}/{}/{}/={key}",
                    object.component,
                    object.class_name,
                    runtime.as_str()
                ),
                (None, Some(storage)) => format!(
                    "{}/{}/{}/{storage}",
                    object.component,
                    object.class_name,
                    runtime.as_str()
                ),
                (None, None) => format!(
                    "{}/{}/{}",
                    object.component,
                    object.class_name,
                    runtime.as_str()
                ),
            },
            address: None,
            workload: (runtime == opngw_core::manifest::ObjectRuntime::Isolate)
                .then(|| crate::hosting::workload_id(application, environment, &object.component)),
        });
    }
}

/// The binding kind of Durable Object namespaces (ADR-0121).
pub const OBJECT_BINDING: &str = "durable_object";

/// Creates a new token for a resource's database (and the database, if it has none yet): named
/// `<application>-<environment>-<label>`, of `kind`, linked under `resource`. Returns the
/// database id and the token.
pub(crate) async fn bind_database(
    state: &AppState,
    (tenant, application, environment, resource): (Uuid, Uuid, &str, &str),
    (app_name, label, kind): (&str, &str, &str),
    existing: Option<Uuid>,
    audit: &(dyn Fn(&'static str) -> crate::audit::AuditEntry + Sync),
) -> Result<(Uuid, String), PrepareError> {
    // A taken name gets a random suffix; a few attempts are plenty.
    for attempt in 0..4 {
        let new_database = existing.is_none().then(|| {
            let suffix = (attempt > 0).then(|| crate::hosting::generate_value(Generate::Hex, 3));
            crate::store::HostedDatabase {
                id: Uuid::new_v4(),
                tenant_id: tenant,
                name: resource_name([app_name, environment, label], suffix.as_deref()),
                max_bytes: crate::databases::DEFAULT_MAX_BYTES,
                created_at: crate::clock::now(),
                restore: None,
                kind: kind.to_owned(),
                read_replication: "disabled".into(),
                primary_region: None,
                replica_regions: Vec::new(),
            }
        });
        let database_id = existing
            .or(new_database.as_ref().map(|d| d.id))
            .unwrap_or_default();
        let secret = crate::auth::Token::generate();
        let token = crate::store::DatabaseToken {
            id: Uuid::new_v4(),
            database_id,
            name: format!("{app_name}/{environment}/{label}"),
            created_at: crate::clock::now(),
        };
        let entry = audit("application.database.bind").after(serde_json::json!({
            "environment": environment,
            "resource": resource,
            "database": database_id,
            "token": token.id,
        }));
        match state
            .databases
            .bind_app_database(
                (application, environment, resource),
                new_database.as_ref(),
                &token,
                &secret.hash,
                entry,
            )
            .await
        {
            Ok(()) => return Ok((database_id, secret.secret)),
            Err(crate::store::StoreError::Conflict) if new_database.is_some() => {}
            Err(e) => return Err(PrepareError::Internal(e.to_string())),
        }
    }
    Err(PrepareError::Internal(
        "no free database name for the resource".into(),
    ))
}

/// Provides the PostgreSQL resources of the manifest in one environment (ADR-0068): their
/// passwords are generated once, the connection URLs computed at every deployment; the instance
/// itself is the generated worker component of the manifest.
async fn postgres(
    state: &AppState,
    (_, application, environment): (Uuid, Uuid, &str),
    manifest: &Manifest,
    present: &BTreeSet<String>,
    audit: &(dyn Fn(&'static str) -> crate::audit::AuditEntry + Sync),
) -> Result<BTreeMap<String, String>, PrepareError> {
    let mut variables = BTreeMap::new();
    let resources: Vec<&String> = manifest
        .resources
        .iter()
        .filter(|(_, spec)| spec.runs_postgres())
        .map(|(name, _)| name)
        .collect();
    if resources.is_empty() {
        return Ok(variables);
    }
    let vault = state.vault.as_ref().ok_or(PrepareError::NoVault)?;
    let (database, owner, app) = opngw_core::manifest::postgres_names(&manifest.name);
    for resource in resources {
        let mut passwords = BTreeMap::new();
        for suffix in ["password", "owner-password", "superuser-password"] {
            let name = format!("{resource}-{suffix}");
            let value = if present.contains(&name) {
                crate::hosting::open_stored(state, vault, application, environment, &name).await?
            } else {
                // Letters and digits only: safe in connection URLs.
                let value = crate::hosting::generate_value(Generate::Password, 32);
                crate::hosting::store_secret(
                    state,
                    vault,
                    (application, environment, &name),
                    &value,
                    audit("application.secret.generate"),
                )
                .await?;
                value
            };
            passwords.insert(suffix, value);
        }
        for (suffix, role, password) in [
            ("url", &app, &passwords["password"]),
            ("owner-url", &owner, &passwords["owner-password"]),
        ] {
            let name = format!("{resource}-{suffix}");
            // Inside the application's private network; no TLS between its containers.
            let url =
                format!("postgres://{role}:{password}@{resource}:5432/{database}?sslmode=disable");
            let current = if present.contains(&name) {
                crate::hosting::open_stored(state, vault, application, environment, &name)
                    .await
                    .ok()
            } else {
                None
            };
            if current.as_deref() != Some(url.as_str()) {
                crate::hosting::store_secret(
                    state,
                    vault,
                    (application, environment, &name),
                    &url,
                    audit("application.secret.compute"),
                )
                .await?;
            }
        }
        variables.insert(format!("{resource}-host"), resource.clone());
        variables.insert(format!("{resource}-port"), "5432".to_owned());
        variables.insert(format!("{resource}-database"), database.clone());
        variables.insert(format!("{resource}-user"), app.clone());
        variables.insert(format!("{resource}-owner-user"), owner.clone());
    }
    Ok(variables)
}

/// Provides the standalone PostgreSQL databases the manifest binds (ADR-0083): the values of an
/// own instance (ADR-0068), pointing at the binding's name in the environment's network; the
/// passwords are copied from the database into the environment's secrets.
async fn standalone(
    state: &AppState,
    (tenant, application, environment): (Uuid, Uuid, &str),
    manifest: &Manifest,
    present: &BTreeSet<String>,
    audit: &(dyn Fn(&'static str) -> crate::audit::AuditEntry + Sync),
    bindings: &mut Vec<crate::store::EnvironmentBinding>,
) -> Result<BTreeMap<String, String>, PrepareError> {
    let mut variables = BTreeMap::new();
    let resources: Vec<(&String, &str)> = manifest
        .resources
        .iter()
        .filter_map(|(name, spec)| spec.database.as_deref().map(|d| (name, d)))
        .collect();
    if resources.is_empty() {
        return Ok(variables);
    }
    if bindings_config(state).is_none() {
        return Err(PrepareError::Refused(
            "standalone PostgreSQL databases are reached through bindings, which this \
             installation does not have yet ([hosting.bindings])"
                .into(),
        ));
    }
    let vault = state.vault.as_ref().ok_or(PrepareError::NoVault)?;
    let instances = state
        .databases
        .postgres_instances(tenant)
        .await
        .map_err(|e| PrepareError::Internal(e.to_string()))?;
    for (resource, name) in resources {
        let instance = instances.iter().find(|i| i.name == name).ok_or_else(|| {
            PrepareError::Refused(format!(
                "resources.{resource}: the tenant has no PostgreSQL database {name:?}"
            ))
        })?;
        let passwords =
            crate::postgres::open_passwords(vault, instance).map_err(PrepareError::Internal)?;
        let (database, owner, app) = opngw_core::manifest::postgres_names(&instance.name);
        let password = |variable: &str| {
            passwords
                .get(variable)
                .cloned()
                .ok_or_else(|| PrepareError::Internal(format!("database {name} has no {variable}")))
        };
        let (app_password, owner_password) =
            (password("PG_APP_PASSWORD")?, password("PG_OWNER_PASSWORD")?);
        let url = |role: &str, password: &str| {
            format!("postgres://{role}:{password}@{resource}:5432/{database}?sslmode=disable")
        };
        for (suffix, value) in [
            ("password", app_password.clone()),
            ("owner-password", owner_password.clone()),
            ("url", url(&app, &app_password)),
            ("owner-url", url(&owner, &owner_password)),
        ] {
            let secret = format!("{resource}-{suffix}");
            let current = if present.contains(&secret) {
                crate::hosting::open_stored(state, vault, application, environment, &secret)
                    .await
                    .ok()
            } else {
                None
            };
            if current.as_deref() != Some(value.as_str()) {
                crate::hosting::store_secret(
                    state,
                    vault,
                    (application, environment, &secret),
                    &value,
                    audit("application.secret.compute"),
                )
                .await?;
            }
        }
        bindings.push(crate::store::EnvironmentBinding {
            name: resource.clone(),
            kind: "postgres".into(),
            target: instance.id.to_string(),
            address: None,
            workload: None,
        });
        variables.insert(format!("{resource}-host"), resource.clone());
        variables.insert(format!("{resource}-port"), "5432".to_owned());
        variables.insert(format!("{resource}-database"), database);
        variables.insert(format!("{resource}-user"), app);
        variables.insert(format!("{resource}-owner-user"), owner);
    }
    Ok(variables)
}

/// Connection details of an external database, taken from its URL.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Connection {
    pub host: String,
    pub port: u16,
    pub database: String,
    pub user: String,
    pub password: String,
}

/// Reads the connection URL of an external database of `kind`.
///
/// # Errors
///
/// A message for the person who entered it.
pub(crate) fn connection(kind: ResourceKind, text: &str) -> Result<Connection, String> {
    let (schemes, port, example): (&[&str], u16, &str) = match kind {
        ResourceKind::Mysql => (&["mysql"], 3306, "mysql://user:password@host:3306/database"),
        _ => (
            &["postgres", "postgresql"],
            5432,
            "postgres://user:password@host:5432/database",
        ),
    };
    let wrong = || format!("expected a URL like {example}");
    let url = url::Url::parse(text.trim()).map_err(|_| wrong())?;
    if !schemes.contains(&url.scheme()) {
        return Err(wrong());
    }
    let decode = |part: &str| {
        percent_encoding::percent_decode_str(part)
            .decode_utf8()
            .map(std::borrow::Cow::into_owned)
            .map_err(|_| wrong())
    };
    let host = url.host_str().filter(|h| !h.is_empty()).ok_or_else(wrong)?;
    let database = decode(url.path().trim_start_matches('/'))?;
    let user = decode(url.username())?;
    if database.is_empty() || database.contains('/') || user.is_empty() {
        return Err(format!(
            "{}; the user and the database are required",
            wrong()
        ));
    }
    Ok(Connection {
        host: host
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_owned(),
        port: url.port().unwrap_or(port),
        database,
        user,
        password: decode(url.password().unwrap_or_default())?,
    })
}

/// The values of external databases, from their connection URLs (ADR-0073): host, port, database
/// and user as variables, the password as a secret; an external PostgreSQL database's owner is the
/// same role. Resources whose URL is not set yet are skipped (it is asked for as an input).
async fn external(
    state: &AppState,
    (_, application, environment): (Uuid, Uuid, &str),
    manifest: &Manifest,
    present: &BTreeSet<String>,
    audit: &(dyn Fn(&'static str) -> crate::audit::AuditEntry + Sync),
) -> Result<BTreeMap<String, String>, PrepareError> {
    let mut variables = BTreeMap::new();
    for (resource, spec) in &manifest.resources {
        let url_name = format!("{resource}-url");
        if spec.provider != ResourceProvider::External
            || !matches!(spec.kind, ResourceKind::Postgres | ResourceKind::Mysql)
            || !present.contains(&url_name)
        {
            continue;
        }
        let vault = state.vault.as_ref().ok_or(PrepareError::NoVault)?;
        let url =
            crate::hosting::open_stored(state, vault, application, environment, &url_name).await?;
        let c = connection(spec.kind, &url).map_err(|e| {
            PrepareError::Missing(vec![crate::hosting::MissingInput {
                kind: "secret",
                name: url_name.clone(),
                description: Some(e),
            }])
        })?;
        let mut secrets = vec!["password"];
        if spec.kind == ResourceKind::Postgres {
            secrets.push("owner-password");
            variables.insert(format!("{resource}-owner-user"), c.user.clone());
        }
        for suffix in secrets {
            let name = format!("{resource}-{suffix}");
            let current = if present.contains(&name) {
                crate::hosting::open_stored(state, vault, application, environment, &name)
                    .await
                    .ok()
            } else {
                None
            };
            if current.as_deref() != Some(c.password.as_str()) {
                crate::hosting::store_secret(
                    state,
                    vault,
                    (application, environment, &name),
                    &c.password,
                    audit("application.secret.compute"),
                )
                .await?;
            }
        }
        variables.insert(format!("{resource}-host"), c.host);
        variables.insert(format!("{resource}-port"), c.port.to_string());
        variables.insert(format!("{resource}-database"), c.database);
        variables.insert(format!("{resource}-user"), c.user);
    }
    Ok(variables)
}

/// The binding of a sign-in resource in an environment, kept as variables of the application:
/// `<resource>-directory-id` and `<resource>-client-id`.
fn binding_names(resource: &str) -> (String, String) {
    (
        format!("{resource}-directory-id"),
        format!("{resource}-client-id"),
    )
}

/// Redirect, sign-out and home addresses of a sign-in resource: the component's route hosts
/// (wildcard hosts cannot be exact redirect URIs); in the preview of pull request `preview`, its
/// preview hosts (ADR-0100).
fn sign_in_addresses(
    manifest: &Manifest,
    sign_in: &opngw_core::manifest::SignIn,
    preview: Option<u64>,
) -> (Vec<String>, Vec<String>) {
    let mut hosts: Vec<String> = manifest
        .components
        .iter()
        .filter(|c| c.name == sign_in.component)
        .flat_map(|c| c.routes.iter())
        .map(|r| r.host.as_str())
        .filter(|h| !h.starts_with("*."))
        .filter_map(|h| match preview {
            Some(number) => opngw_core::manifest::preview_host(h, number),
            None => Some(h.to_owned()),
        })
        .collect();
    hosts.sort_unstable();
    hosts.dedup();
    (
        hosts
            .iter()
            .map(|h| format!("https://{h}{}", sign_in.redirect))
            .collect(),
        hosts.iter().map(|h| format!("https://{h}/")).collect(),
    )
}

/// Provides the sign-in resources of an environment (ADR-0076): the bound user directory, else
/// the one named in the manifest, else a new one on the manifest's `domain`; the bound client,
/// else a new web client whose redirect URIs are the component's hosts. The client's secret is
/// stored like an application secret (a bound client without it gets a new one). Returns the
/// issuer, the `client_id` and the directory's id.
///
/// A preview (ADR-0120 addendum) gets its own empty user directory (`branch: empty`, the
/// default) or its own client of the base's directory (`branch: shared`), with the preview's
/// hosts as redirect URIs; what it got is recorded for its removal.
///
/// The roles, groups and profile fields the resource defines are applied to the directory
/// (ADR-0076 addendum "directory schema"), except by a preview that shares the base's directory;
/// what could not be applied is recorded as the environment's deployment warnings.
#[allow(clippy::too_many_lines)] // directory, client, secret and variables, in that order
async fn sign_in(
    state: &AppState,
    (tenant, application, environment): (Uuid, Uuid, &str),
    manifest: &Manifest,
    present: &BTreeSet<String>,
    audit: &(dyn Fn(&'static str) -> crate::audit::AuditEntry + Sync),
) -> Result<BTreeMap<String, String>, PrepareError> {
    let internal = |e: &dyn std::fmt::Display| PrepareError::Internal(e.to_string());
    let mut variables = BTreeMap::new();
    let resources: Vec<(&String, &opngw_core::manifest::SignIn)> = manifest
        .resources
        .iter()
        .filter_map(|(name, spec)| spec.sign_in.as_ref().map(|s| (name, s)))
        .collect();
    let mut schema_warnings = Vec::new();
    if resources.is_empty() {
        crate::directory_schema::record(state, application, environment, &schema_warnings).await?;
        return Ok(variables);
    }
    let vault = state.vault.as_ref().ok_or(PrepareError::NoVault)?;
    let stored: BTreeMap<String, String> = state
        .hosting
        .app_variables(application)
        .await
        .map_err(|e| internal(&e))?
        .into_iter()
        .filter(|(env, ..)| env == environment)
        .map(|(_, name, value)| (name, value))
        .collect();
    let preview = opngw_core::manifest::preview_of(environment).map(|(_, number)| number);
    for (resource, spec) in resources {
        let (directory_var, client_var) = binding_names(resource);
        let bound = |name: &str| stored.get(name).and_then(|v| Uuid::parse_str(v).ok());
        let mode = manifest
            .resources
            .get(resource)
            .and_then(opngw_core::manifest::ResourceSpec::branch_mode)
            .unwrap_or(BranchMode::Empty);
        let realm = match bound(&directory_var) {
            Some(id) => state
                .realms
                .realm(id)
                .await
                .map_err(|e| internal(&e))?
                .filter(|r| r.tenant_id == tenant),
            None => None,
        };
        let realm = match (realm, preview) {
            (Some(realm), _) => realm,
            (None, Some(number)) if mode == BranchMode::Empty => {
                own_directory(
                    state,
                    (tenant, application, environment),
                    (&manifest.name, resource),
                    spec,
                    number,
                    audit,
                )
                .await?
            }
            (None, _) => directory(state, tenant, resource, spec, audit).await?,
        };
        // A preview sharing the base's directory leaves its schema to the base's deployments.
        if !(preview.is_some() && mode == BranchMode::Shared) {
            schema_warnings.extend(
                crate::directory_schema::apply(state, application, (resource, spec), &realm, audit)
                    .await?,
            );
        }
        let (redirect_uris, logout_uris) = sign_in_addresses(manifest, spec, preview);
        let client = match bound(&client_var) {
            Some(id) => state
                .realms
                .realm_client(realm.id, id)
                .await
                .map_err(|e| internal(&e))?,
            None => None,
        };
        let secret_name = format!("{resource}-{}", opngw_core::manifest::OIDC_SECRET);
        let (client, secret) = if let Some(client) = client {
            let fresh = !present.contains(&secret_name);
            update_client(
                state,
                client,
                spec,
                (&redirect_uris, &logout_uris),
                fresh,
                audit,
            )
            .await?
        } else {
            let shared = (preview.is_some() && mode == BranchMode::Shared).then_some((
                tenant,
                application,
                environment,
            ));
            let name = match preview {
                Some(number) => format!("{} #{number}", manifest.name),
                None => manifest.name.clone(),
            };
            let input = client_input(&name, resource, spec, redirect_uris, logout_uris)?;
            new_client(state, &realm, input, (shared, resource), audit).await?
        };
        if let Some(secret) = secret {
            crate::hosting::store_secret(
                state,
                vault,
                (application, environment, &secret_name),
                &secret,
                audit("application.secret.generate"),
            )
            .await?;
        }
        for (name, value) in [
            (&directory_var, realm.id.to_string()),
            (&client_var, client.id.to_string()),
        ] {
            if stored.get(name) != Some(&value) {
                state
                    .hosting
                    .set_app_variable(
                        application,
                        environment,
                        name,
                        &value,
                        audit("application.variable.set"),
                    )
                    .await
                    .map_err(|e| internal(&e))?;
            }
        }
        variables.insert(format!("{resource}-issuer"), realm.issuer.clone());
        variables.insert(client_var, client.id.to_string());
        variables.insert(directory_var, realm.id.to_string());
    }
    crate::directory_schema::record(state, application, environment, &schema_warnings).await?;
    Ok(variables)
}

/// Registers the client of a sign-in resource; a preview's own client of the base directory
/// (`shared`, given its tenant, application and environment) is recorded for its removal
/// (ADR-0120 addendum).
async fn new_client(
    state: &AppState,
    realm: &crate::realm::Realm,
    input: crate::realm::ClientInput,
    (shared, resource): (Option<(Uuid, Uuid, &str)>, &str),
    audit: &(dyn Fn(&'static str) -> crate::audit::AuditEntry + Sync),
) -> Result<(crate::realm::Client, Option<String>), PrepareError> {
    let (client, secret) = crate::api::realms::new_client(state, realm, input, audit).await?;
    if let Some((tenant, application, environment)) = shared {
        crate::branches::record_sign_in(
            state,
            (tenant, application),
            (environment, resource),
            (BranchMode::Shared, Some(realm.id), client.id),
        )
        .await
        .map_err(|e| PrepareError::Internal(e.to_string()))?;
    }
    Ok((client, secret))
}

/// A bound client: the component's hosts and the manifest's scopes are added (nothing is
/// removed); a new secret when the application has none for it.
async fn update_client(
    state: &AppState,
    mut client: crate::realm::Client,
    spec: &opngw_core::manifest::SignIn,
    (redirect_uris, logout_uris): (&[String], &[String]),
    new_secret: bool,
    audit: &(dyn Fn(&'static str) -> crate::audit::AuditEntry + Sync),
) -> Result<(crate::realm::Client, Option<String>), PrepareError> {
    let mut changed = false;
    for (list, wanted) in [
        (&mut client.redirect_uris, redirect_uris),
        (&mut client.logout_uris, logout_uris),
        (&mut client.scopes, spec.scopes.as_slice()),
    ] {
        for value in wanted {
            if !list.contains(value) {
                list.push(value.clone());
                changed = true;
            }
        }
    }
    // Only a mode the manifest names is enforced; without one, a setting made in the console stays.
    if let Some(mode) = spec.organizations.map(organization_mode)
        && client.organizations != mode
    {
        client.organizations = mode;
        changed = true;
    }
    if changed {
        let entry = audit("realm.client_update").after(serde_json::json!({
            "client": client.id, "redirect_uris": client.redirect_uris, "scopes": client.scopes,
            "organizations": client.organizations }));
        state
            .realms
            .save_realm_client(&client, entry)
            .await
            .map_err(|e| PrepareError::Internal(e.to_string()))?;
    }
    let secret = if new_secret {
        Some(crate::api::realms::issue_secret(state, &client, audit("realm.client_secret")).await?)
    } else {
        None
    };
    Ok((client, secret))
}

/// The web client opngw registers for a sign-in resource.
fn client_input(
    application: &str,
    resource: &str,
    spec: &opngw_core::manifest::SignIn,
    redirect_uris: Vec<String>,
    logout_uris: Vec<String>,
) -> Result<crate::realm::ClientInput, PrepareError> {
    if redirect_uris.is_empty() {
        return Err(PrepareError::Refused(format!(
            "resources.{resource}: component {} has no route on a host",
            spec.component
        )));
    }
    Ok(crate::realm::ClientInput {
        name: application.to_owned(),
        kind: crate::realm::ClientKind::Web,
        home_url: logout_uris.first().cloned(),
        redirect_uris,
        logout_uris,
        scopes: spec.scopes.clone(),
        organizations: spec.organizations.map_or_else(
            crate::realm::org::OrganizationMode::default,
            organization_mode,
        ),
    })
}

/// The client setting for a manifest's `organizations`.
fn organization_mode(
    mode: opngw_core::manifest::SignInOrganizations,
) -> crate::realm::org::OrganizationMode {
    use crate::realm::org::OrganizationMode;
    use opngw_core::manifest::SignInOrganizations;
    match mode {
        SignInOrganizations::None => OrganizationMode::None,
        SignInOrganizations::Optional => OrganizationMode::Optional,
        SignInOrganizations::Required => OrganizationMode::Required,
    }
}

/// The user directory a sign-in resource names: the tenant's of that name, else a new one on the
/// manifest's domain.
async fn directory(
    state: &AppState,
    tenant: Uuid,
    resource: &str,
    spec: &opngw_core::manifest::SignIn,
    audit: &(dyn Fn(&'static str) -> crate::audit::AuditEntry + Sync),
) -> Result<crate::realm::Realm, PrepareError> {
    let existing = state
        .realms
        .realms(tenant)
        .await
        .map_err(|e| PrepareError::Internal(e.to_string()))?
        .into_iter()
        .find(|r| r.name == spec.directory);
    if let Some(realm) = existing {
        return Ok(realm);
    }
    let Some(domain) = &spec.domain else {
        return Err(PrepareError::Refused(format!(
            "resources.{resource}: the tenant has no user directory “{}”; create it, choose \
             another in the application's settings, or set `domain` so opngw creates it",
            spec.directory
        )));
    };
    let input = crate::api::realms::RealmInput {
        name: spec.directory.clone(),
        domain: Some(domain.clone()),
        audience: None,
        sign_up: false,
        passwords: true,
        require_mfa: None,
    };
    Ok(crate::api::realms::new_realm(state, tenant, input, |_| audit("realm.create")).await?)
}

/// The host of a preview's own user directory (ADR-0120 addendum): `pr-<n>-<app>-` before the
/// first label of the base directory's domain, shortened to a 63-character label, so the
/// wildcard record that serves the preview's routes usually serves it too.
fn preview_directory_host(base: &str, application: &str, number: u64) -> Option<String> {
    let (first, rest) = base.split_once('.')?;
    let raw = format!("pr-{number}-{application}-{first}");
    let mut label = String::new();
    for c in raw.chars() {
        let c = c.to_ascii_lowercase();
        let c = if c.is_ascii_lowercase() || c.is_ascii_digit() {
            c
        } else {
            '-'
        };
        if !(c == '-' && label.ends_with('-')) {
            label.push(c);
        }
    }
    label.truncate(63);
    let label = label.trim_end_matches('-');
    (!label.is_empty()).then(|| format!("{label}.{rest}"))
}

/// A preview's own user directory, made and recorded for its removal (ADR-0120 addendum).
async fn own_directory(
    state: &AppState,
    (tenant, application, environment): (Uuid, Uuid, &str),
    (app_name, resource): (&str, &str),
    spec: &opngw_core::manifest::SignIn,
    number: u64,
    audit: &(dyn Fn(&'static str) -> crate::audit::AuditEntry + Sync),
) -> Result<crate::realm::Realm, PrepareError> {
    let (base, realm) =
        preview_directory(state, tenant, (app_name, resource), spec, number, audit).await?;
    crate::branches::record_sign_in(
        state,
        (tenant, application),
        (environment, resource),
        (BranchMode::Empty, base, realm.id),
    )
    .await
    .map_err(|e| PrepareError::Internal(e.to_string()))?;
    Ok(realm)
}

/// Creates a preview's own user directory (ADR-0120 addendum) next to the base directory the
/// manifest names: `<directory>-<app>-pr-<n>` on [`preview_directory_host`] of the base's domain
/// (else of the manifest's `domain`), with the base's sign-up, password and MFA settings and its
/// domain verification. Returns the base directory's id (if it exists) and the new directory.
async fn preview_directory(
    state: &AppState,
    tenant: Uuid,
    (application, resource): (&str, &str),
    spec: &opngw_core::manifest::SignIn,
    number: u64,
    audit: &(dyn Fn(&'static str) -> crate::audit::AuditEntry + Sync),
) -> Result<(Option<Uuid>, crate::realm::Realm), PrepareError> {
    let base = state
        .realms
        .realms(tenant)
        .await
        .map_err(|e| PrepareError::Internal(e.to_string()))?
        .into_iter()
        .find(|r| r.name == spec.directory);
    let Some(base_domain) = base
        .as_ref()
        .map(|r| r.domain.clone())
        .or_else(|| spec.domain.clone())
    else {
        return Err(PrepareError::Refused(format!(
            "resources.{resource}: a preview's own user directory takes its host from the \
             directory “{}”, which does not exist yet, or from `domain`; deploy the base \
             environment first or set `domain`",
            spec.directory
        )));
    };
    let domain = preview_directory_host(&base_domain, application, number).ok_or_else(|| {
        PrepareError::Refused(format!(
            "resources.{resource}: no preview host can be made from {base_domain}"
        ))
    })?;
    let mut name = format!("{}-{application}-pr-{number}", spec.directory);
    if name.chars().count() > 100 {
        name = name
            .chars()
            .rev()
            .take(100)
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect();
    }
    let input = crate::api::realms::RealmInput {
        name,
        domain: Some(domain),
        audience: None,
        sign_up: base.as_ref().is_some_and(|b| b.sign_up),
        passwords: base.as_ref().is_none_or(|b| b.passwords),
        require_mfa: base.as_ref().map(|b| b.require_mfa),
    };
    let verified = base
        .as_ref()
        .is_some_and(|b| b.domain_verified_at.is_some());
    let realm = crate::api::realms::new_preview_realm(state, tenant, input, verified, |_| {
        audit("realm.create")
    })
    .await?;
    Ok((base.map(|b| b.id), realm))
}

/// Hands requested PostgreSQL restores of an environment to its instances' workloads (ADR-0070).
///
/// # Errors
///
/// A store failure.
pub(crate) async fn postgres_restores(
    state: &AppState,
    application: Uuid,
    environment: &str,
    services: &mut [opngw_core::workload::Workload],
) -> Result<(), String> {
    if !services.iter().any(|w| w.postgres_backup) {
        return Ok(());
    }
    let restores = state
        .databases
        .postgres_restores(application)
        .await
        .map_err(|e| e.to_string())?;
    for workload in services.iter_mut().filter(|w| w.postgres_backup) {
        workload.postgres_restore = restores
            .iter()
            .find(|(env, resource, ..)| env == environment && *resource == workload.component)
            .map(|(_, _, id, at)| opngw_core::workload::PostgresRestore {
                id: id.to_string(),
                at_ms: u64::try_from(at.unix_timestamp_nanos() / 1_000_000).unwrap_or(0),
            });
    }
    Ok(())
}

/// The variable that carries a requested restore of an environment's Durable Objects to the
/// isolates of its object host (ADR-0092): `{"id", "backup"}`. The runner passes no `OPNGW_`
/// variable of its own into isolates, so it changes their fingerprint and nothing else.
pub const OBJECTS_RESTORE_VARIABLE: &str = "OPNGW_OBJECTS_RESTORE";

/// Whether a workload runs in an object host of its environment: an isolate whose bindings
/// describe Durable Object namespaces (ADR-0091), or a container component that defines classes
/// of some (its class host, ADR-0121).
fn in_object_host(workload: &opngw_core::workload::Workload) -> bool {
    let Some(described) = workload
        .env
        .get("OPNGW_BINDINGS")
        .and_then(|b| serde_json::from_str::<BTreeMap<String, serde_json::Value>>(b).ok())
    else {
        return false;
    };
    let objects = described
        .values()
        .filter(|v| v.get("kind").and_then(serde_json::Value::as_str) == Some(OBJECT_BINDING));
    if workload.isolate.is_some() {
        return objects.count() > 0;
    }
    objects.into_iter().any(|v| {
        v.get("runtime").and_then(serde_json::Value::as_str) == Some("container")
            && v.get("component").and_then(serde_json::Value::as_str)
                == Some(workload.component.as_str())
    })
}

/// Whether a container workload hosts Durable Object classes of its environment (its class host,
/// ADR-0121 §2): it stays assigned, asleep, while its environment sleeps.
#[must_use]
pub(crate) fn hosts_classes(workload: &opngw_core::workload::Workload) -> bool {
    workload.isolate.is_none() && in_object_host(workload)
}

/// Hands a requested restore of an environment's Durable Objects to the isolates of its object
/// host (ADR-0092); every later deployment carries it while it is pending, the runner applies it
/// once. An applied or failed one is not handed on (ADR-0092 addendum): a runner that lost its
/// marker must not go back to an old backup.
///
/// # Errors
///
/// A store failure.
pub(crate) async fn object_restores(
    state: &AppState,
    application: Uuid,
    environment: &str,
    services: &mut [opngw_core::workload::Workload],
) -> Result<(), String> {
    if !services.iter().any(in_object_host) {
        return Ok(());
    }
    let restore = state
        .runners
        .object_storage_info(application, environment)
        .await
        .map_err(|e| e.to_string())?
        .and_then(|storage| storage.restore)
        .filter(|r| r.state == crate::store::ObjectRestoreState::Pending);
    let Some(restore) = restore else {
        return Ok(());
    };
    let value = serde_json::json!({
        "id": restore.id.to_string(),
        "backup": restore.backup.to_string(),
    })
    .to_string();
    for workload in services.iter_mut().filter(|w| in_object_host(w)) {
        workload
            .env
            .insert(OBJECTS_RESTORE_VARIABLE.to_owned(), value.clone());
    }
    Ok(())
}

/// The variable that carries the Durable Object namespaces an environment takes over from other
/// applications to the isolates of its object host (ADR-0134 §2): `[{"id", "source", "backup",
/// "key"}]`, `source` the source environment's directory (`<tenant>/<application>/<environment>`).
pub const OBJECTS_IMPORT_VARIABLE: &str = "OPNGW_OBJECTS_IMPORT";

/// Resolves the unique keys of Durable Object classes that took over another application's
/// storage (`resources.<r>.application`, ADR-0134 §2): `<its id>-<environment>-<storage class>`.
///
/// # Errors
///
/// The tenant has no application of that name, or a store failure.
pub(crate) async fn resolve_object_transfers(
    state: &AppState,
    tenant: Uuid,
    environment: &str,
    manifest: &mut Manifest,
) -> Result<(), String> {
    for (name, spec) in &mut manifest.resources {
        let Some(object) = spec.durable_object.as_mut() else {
            continue;
        };
        let Some(source) = object.application.clone() else {
            continue;
        };
        let found = state
            .applications
            .applications(tenant, &source, 0, 200)
            .await
            .map_err(|e| e.to_string())?
            .0
            .into_iter()
            .find(|a| a.name == source)
            .ok_or_else(|| {
                format!("resources.{name}.application: the tenant has no application {source:?}")
            })?;
        object.storage_key = Some(crate::hosting::object_unique_key(
            found.id,
            environment,
            object.key_class(),
        ));
    }
    Ok(())
}

/// Hands the Durable Object namespaces an environment takes over from other applications to the
/// isolates of its object host (ADR-0134 §2), once each: a pending transfer is carried by every
/// deployment until the runner reports it; a new one is recorded with the source environment's
/// newest backup taken after the source's live deployment, which must no longer define the
/// class. Without such a backup one is requested and the deployment fails until it exists.
///
/// # Errors
///
/// The source still runs the class, no backup yet, or a store failure.
#[allow(clippy::too_many_lines)] // one decision per namespace, in order
pub(crate) async fn object_transfers(
    state: &AppState,
    (tenant, application): (Uuid, Uuid),
    environment: &str,
    manifest: &Manifest,
    services: &mut [opngw_core::workload::Workload],
) -> Result<(), String> {
    use crate::store::{ObjectRestoreState, ObjectTransfer};
    if !services.iter().any(in_object_host) {
        return Ok(());
    }
    let existing = state
        .runners
        .object_transfers(application, environment)
        .await
        .map_err(|e| e.to_string())?;
    let mut carried: Vec<ObjectTransfer> = Vec::new();
    for (name, spec) in &manifest.resources {
        let Some(object) = &spec.durable_object else {
            continue;
        };
        let (Some(source_name), Some(key)) = (&object.application, &object.storage_key) else {
            continue;
        };
        let Some(source) = key.get(..36).and_then(|id| id.parse::<Uuid>().ok()) else {
            continue;
        };
        if source == application {
            // Its own storage: nothing moves.
            continue;
        }
        match existing.iter().find(|t| &t.unique_key == key) {
            Some(t) if t.state == ObjectRestoreState::Applied => continue,
            Some(t) if t.state == ObjectRestoreState::Pending => {
                carried.push(t.clone());
                continue;
            }
            _ => {}
        }
        let live = state
            .hosting
            .live_app_deployment(source, environment)
            .await
            .map_err(|e| e.to_string())?;
        if let Some(live) = &live {
            let runs = opngw_core::manifest::parse(&live.manifest).is_ok_and(|m| {
                m.resources.values().any(|r| {
                    r.durable_object.as_ref().is_some_and(|o| {
                        o.application.is_none()
                            && crate::hosting::object_unique_key(source, environment, o.key_class())
                                == *key
                    })
                })
            });
            if runs {
                return Err(format!(
                    "resources.{name}: {source_name} still runs class {} in {environment}; deploy it                      without the class first, then deploy this application again",
                    object.key_class()
                ));
            }
        }
        let now = crate::clock::now();
        let storage = state
            .runners
            .object_storage_info(source, environment)
            .await
            .map_err(|e| e.to_string())?;
        if storage.is_none() {
            // The source never had Durable Objects there: nothing to copy.
            let transfer = ObjectTransfer {
                id: Uuid::now_v7(),
                unique_key: key.clone(),
                source,
                backup: 0,
                state: ObjectRestoreState::Applied,
                error: None,
            };
            state
                .runners
                .request_object_transfer((application, environment), &transfer, now)
                .await
                .map_err(|e| e.to_string())?;
            continue;
        }
        let after_ms = live.as_ref().map_or(0, |l| {
            i64::try_from(l.created_at.unix_timestamp_nanos() / 1_000_000).unwrap_or(0)
        });
        let backup = state
            .runners
            .object_backups((source, environment), None, 1)
            .await
            .map_err(|e| e.to_string())?
            .into_iter()
            .find(|b| b.id > after_ms);
        let Some(backup) = backup else {
            let request = Uuid::now_v7();
            let entry = crate::audit::AuditEntry::new(
                None,
                "application.objects.backup",
                format!("application:{source}"),
            )
            .tenant(tenant)
            .after(serde_json::json!({ "environment": environment, "request": request, "for": format!("application:{application}") }));
            state
                .runners
                .request_object_backup((source, environment), (request, now), entry)
                .await
                .map_err(|e| e.to_string())?;
            return Err(format!(
                "resources.{name}: waiting for a backup of the Durable Objects of {source_name} in                  {environment} (requested; it is taken within a minute): deploy again then"
            ));
        };
        let transfer = ObjectTransfer {
            id: Uuid::now_v7(),
            unique_key: key.clone(),
            source,
            backup: backup.id,
            state: ObjectRestoreState::Pending,
            error: None,
        };
        state
            .runners
            .request_object_transfer((application, environment), &transfer, now)
            .await
            .map_err(|e| e.to_string())?;
        carried.push(transfer);
    }
    if carried.is_empty() {
        return Ok(());
    }
    let value = serde_json::Value::from(
        carried
            .iter()
            .map(|t| {
                serde_json::json!({
                    "id": t.id.to_string(),
                    "source": format!("{tenant}/{}/{environment}", t.source),
                    "backup": t.backup.to_string(),
                    "key": t.unique_key,
                })
            })
            .collect::<Vec<_>>(),
    )
    .to_string();
    for workload in services.iter_mut().filter(|w| in_object_host(w)) {
        workload
            .env
            .insert(OBJECTS_IMPORT_VARIABLE.to_owned(), value.clone());
    }
    Ok(())
}

/// The ids of the other applications the components' `callers` name, as
/// `opngw-application-id:<name>` variables for `OPNGW_CALLERS` (ADR-0162 addendum 2026-12-08).
/// Applications that do not exist (yet) are left out.
async fn caller_applications(
    state: &AppState,
    tenant: Uuid,
    manifest: &Manifest,
) -> Result<BTreeMap<String, String>, PrepareError> {
    let mut names: BTreeSet<&str> = manifest
        .components
        .iter()
        .filter_map(|c| c.callers.as_ref())
        .flatten()
        .filter_map(|c| c.split('/').next())
        .collect();
    names.remove(manifest.name.as_str());
    let mut variables = BTreeMap::new();
    for name in names {
        let (found, _) = state
            .applications
            .applications(tenant, name, 0, 200)
            .await
            .map_err(|e| PrepareError::Internal(e.to_string()))?;
        if let Some(other) = found.into_iter().find(|a| a.name == name) {
            variables.insert(
                format!("{}{name}", crate::hosting::APPLICATION_ID_VARIABLE_PREFIX),
                other.id.to_string(),
            );
        }
    }
    Ok(variables)
}

/// Service bindings (ADR-0087): each names a component with an HTTP port of an application of
/// the same tenant, which may limit its callers. Provides `${<resource>-url}` = `http://<resource>`.
async fn services(
    state: &AppState,
    (tenant, _, environment): (Uuid, Uuid, &str),
    manifest: &Manifest,
    bindings: &mut Vec<crate::store::EnvironmentBinding>,
) -> Result<BTreeMap<String, String>, PrepareError> {
    let mut variables = BTreeMap::new();
    let services: Vec<(&String, &opngw_core::manifest::ServiceTarget)> = manifest
        .resources
        .iter()
        .filter_map(|(name, spec)| spec.service.as_ref().map(|t| (name, t)))
        .collect();
    if services.is_empty() {
        return Ok(variables);
    }
    if bindings_config(state).is_none() {
        return Err(PrepareError::Refused(
            "service bindings go through the bindings proxy, which this installation does not \
             have yet ([hosting.bindings])"
                .into(),
        ));
    }
    for (resource, target) in services {
        let (found, _) = state
            .applications
            .applications(tenant, &target.application, 0, 200)
            .await
            .map_err(|e| PrepareError::Internal(e.to_string()))?;
        // Only applications of this tenant are found: bindings never cross tenants.
        let other = found
            .into_iter()
            .find(|a| a.name == target.application)
            .ok_or_else(|| {
                PrepareError::Refused(format!(
                    "resources.{resource}: the tenant has no application {:?}",
                    target.application
                ))
            })?;
        let other_manifest = opngw_core::manifest::parse(&other.manifest).map_err(|_| {
            PrepareError::Refused(format!(
                "resources.{resource}: the manifest of {} is not valid",
                other.name
            ))
        })?;
        let environment_name = target.environment.as_deref().unwrap_or(environment);
        let component = other_manifest
            .components
            .iter()
            .find(|c| c.name == target.component)
            .filter(|c| {
                c.kind != opngw_core::manifest::ComponentKind::Workflow
                    && (c.isolate.is_some()
                        || (c.port.is_some() && c.protocol != opngw_core::manifest::Protocol::Tcp))
            })
            .ok_or_else(|| {
                PrepareError::Refused(format!(
                    "resources.{resource}: {} has no component {:?} with an HTTP port",
                    other.name, target.component
                ))
            })?;
        if other_manifest.environment(environment_name).is_none() {
            return Err(PrepareError::Refused(format!(
                "resources.{resource}: {} has no environment {environment_name:?}",
                other.name
            )));
        }
        if let Some(callers) = &component.callers
            && !callers
                .iter()
                .any(|c| c.split('/').next() == Some(manifest.name.as_str()))
        {
            return Err(PrepareError::Refused(format!(
                "resources.{resource}: {}.{} does not list {} among its callers",
                other.name, component.name, manifest.name
            )));
        }
        bindings.push(crate::store::EnvironmentBinding {
            name: resource.clone(),
            kind: "service".into(),
            // A named entrypoint follows a `#` (ADR-0122).
            target: match &target.entrypoint {
                Some(entrypoint) => {
                    format!(
                        "{}/{environment_name}/{}#{entrypoint}",
                        other.id, component.name
                    )
                }
                None => format!("{}/{environment_name}/{}", other.id, component.name),
            },
            address: None,
            workload: Some(crate::hosting::workload_id(
                other.id,
                environment_name,
                &component.name,
            )),
        });
        variables.insert(format!("{resource}-url"), format!("http://{resource}"));
    }
    Ok(variables)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A restore goes to workerd's object host and to class hosts, not to other containers
    /// (ADR-0121).
    #[test]
    fn object_hosts_carry_restores() {
        let bindings = serde_json::json!({
            "rooms": { "kind": "durable_object", "class_name": "Room", "component": "chat",
                "runtime": "isolate" },
            "counters": { "kind": "durable_object", "class_name": "Counter", "component": "api",
                "runtime": "container" },
        })
        .to_string();
        let workload = |component: &str, isolate: bool| opngw_core::workload::Workload {
            component: component.into(),
            env: BTreeMap::from([("OPNGW_BINDINGS".to_owned(), bindings.clone())]),
            isolate: isolate.then(|| opngw_core::manifest::Isolate {
                main: "index.js".into(),
                compatibility_date: "2026-11-01".into(),
                compatibility_flags: Vec::new(),
            }),
            ..opngw_core::workload::Workload::default()
        };
        assert!(in_object_host(&workload("chat", true)));
        assert!(in_object_host(&workload("api", false)));
        assert!(!in_object_host(&workload("web", false)));
        assert!(!in_object_host(&opngw_core::workload::Workload::default()));
    }

    #[test]
    fn connection_urls_of_external_databases() {
        assert_eq!(
            connection(
                ResourceKind::Postgres,
                "postgresql://app%40shop:p%2Fw@db.example.com/shop?sslmode=require"
            ),
            Ok(Connection {
                host: "db.example.com".into(),
                port: 5432,
                database: "shop".into(),
                user: "app@shop".into(),
                password: "p/w".into(),
            })
        );
        let mysql = connection(ResourceKind::Mysql, "mysql://root@[::1]:3307/legacy").unwrap();
        assert_eq!((mysql.host.as_str(), mysql.port), ("::1", 3307));
        assert_eq!(mysql.password, "");
        for broken in [
            "mysql://root:pw@host/db",
            "postgres://host/db",
            "postgres://user:pw@host/",
            "not a url",
        ] {
            assert!(
                connection(ResourceKind::Postgres, broken).is_err(),
                "{broken}"
            );
        }
    }

    #[test]
    fn names_of_resources() {
        assert_eq!(
            resource_name(["shop", "production", "files"], None),
            "shop-production-files"
        );
        assert_eq!(
            resource_name(["Shop", "PR_12", "files"], None),
            "shop-pr-12-files"
        );
        let long = resource_name([&"a".repeat(63), "production", "files"], None);
        assert_eq!(long, "a".repeat(63));
        let suffixed = resource_name([&"a".repeat(63), "production", "files"], Some("1f2e3d"));
        assert_eq!(suffixed, format!("{}-1f2e3d", "a".repeat(48)));
        assert!(crate::storage::valid_bucket_name(&suffixed));
    }

    /// ADR-0126: a vector index's binding carries its store and settings to the runner.
    #[test]
    fn vector_index_bindings() {
        let manifest = opngw_core::manifest::parse(
            "version: 1\nname: my-shop\ncomponents:\n  api: { kind: api, image: api, port: 8080 }\nresources:\n  db: { kind: postgres }\n  embeddings: { kind: vectorize, dimensions: 4, metric: euclidean, metadata_indexes: { genre: string } }\n",
        )
        .unwrap_or_else(|e| panic!("{e:?}"));
        let mut bindings = Vec::new();
        vector_indexes(&manifest, &mut bindings);
        assert_eq!(bindings.len(), 1);
        assert_eq!(bindings[0].kind, "vectorize");
        assert!(bindings[0].address.is_none() && bindings[0].workload.is_none());
        let target: serde_json::Value =
            serde_json::from_str(&bindings[0].target).unwrap_or_default();
        assert_eq!(
            target,
            serde_json::json!({
                "store": "db",
                "database": "my_shop",
                "owner": "my_shop_owner",
                "dimensions": 4,
                "metric": "euclidean",
                "metadata_indexes": { "genre": "string" },
            })
        );
    }

    /// ADR-0130: a browser is a binding without anything to create.
    #[test]
    fn browser_bindings() {
        let manifest = opngw_core::manifest::parse(
            "version: 1\nname: shop\ncomponents:\n  api: { kind: api, image: api, port: 8080 }\nresources:\n  chrome: { kind: browser }\n",
        )
        .unwrap_or_else(|e| panic!("{e:?}"));
        let mut bindings = Vec::new();
        browsers(&manifest, &mut bindings);
        assert_eq!(bindings.len(), 1);
        assert_eq!(
            (bindings[0].name.as_str(), bindings[0].kind.as_str()),
            ("chrome", "browser")
        );
    }
}
