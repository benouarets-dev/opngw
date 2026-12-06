//! Node provisioning (ADR-0119): provisioning jobs create gateways, edges and runners through an
//! infrastructure provider with a single-use setup key, follow them until the node enrolled and
//! clean up after failures. Every provider call is audited.

use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::json;
use tokio::sync::watch;
use uuid::Uuid;

use crate::api::AppState;
use crate::audit::AuditEntry;
use crate::clock;
use crate::gateway::SetupKey;
use crate::providers::{
    BootstrapFile, InfrastructureProvider, Machine, MachineSpec, NodeBootstrap, ProviderError,
    ProviderKind, ProviderRecord,
};
use crate::store::{JobState, ProvisioningJob};
use opngw_core::NodeRole;

pub mod cloud_init;

/// Pause between two passes of the worker.
pub const INTERVAL: Duration = Duration::from_secs(10);
/// A machine whose node has not reported by then fails.
const ENROLL_TIMEOUT: time::Duration = time::Duration::minutes(15);
/// Validity of a job's setup key.
const SETUP_KEY_TTL: time::Duration = time::Duration::hours(1);
/// Prefix of setup-key secrets (as `api::nodes`).
const SETUP_KEY_PREFIX: &str = "opngw_setup_";
/// Labels with the opngw resource ID, per adapter.
const RESOURCE_LABELS: [&str; 3] = [
    crate::providers::docker::RESOURCE_LABEL,
    "opngw.com/resource-id",
    "opngw.io/resource-id",
];

/// Opens provider adapters; tests substitute fakes.
#[async_trait::async_trait]
pub trait Providers: Send + Sync {
    /// The adapter for `record`.
    async fn open(
        &self,
        state: &AppState,
        record: &ProviderRecord,
    ) -> Result<Arc<dyn InfrastructureProvider>, ProviderError>;
}

/// The real adapters.
#[derive(Debug, Default)]
pub struct LiveProviders;

#[async_trait::async_trait]
impl Providers for LiveProviders {
    async fn open(
        &self,
        state: &AppState,
        record: &ProviderRecord,
    ) -> Result<Arc<dyn InfrastructureProvider>, ProviderError> {
        match record.kind {
            ProviderKind::Docker => Ok(Arc::new(
                crate::providers::docker::DockerProvider::from_record(record)?,
            )),
            ProviderKind::HetznerCloud => {
                let secret_id = record
                    .credentials_secret_id
                    .ok_or_else(|| ProviderError::safe("provider has no credentials"))?;
                let secret = state
                    .secrets
                    .platform_secret(secret_id)
                    .await
                    .map_err(|_| ProviderError::safe("cannot read provider credentials"))?
                    .ok_or_else(|| ProviderError::safe("provider credentials are gone"))?;
                let vault = state
                    .vault
                    .as_ref()
                    .ok_or_else(|| ProviderError::safe("platform secret vault is unavailable"))?;
                Ok(Arc::new(
                    crate::providers::hetzner::HetznerCloudProvider::from_record(
                        record, &secret, vault,
                    )?,
                ))
            }
            ProviderKind::Proxmox => Err(ProviderError::safe(
                "Proxmox VE machine provisioning is not available yet",
            )),
        }
    }
}

/// The opngw resource ID a machine is labelled with.
#[must_use]
pub fn resource_id(machine: &Machine) -> Option<Uuid> {
    RESOURCE_LABELS
        .iter()
        .find_map(|label| machine.labels.get(*label))
        .and_then(|id| id.parse().ok())
}

/// Runs the worker until `stop` changes.
pub async fn run(state: Arc<AppState>, mut stop: watch::Receiver<bool>) {
    let mut tick = tokio::time::interval(INTERVAL);
    loop {
        tokio::select! {
            _ = tick.tick() => {}
            _ = stop.changed() => return,
        }
        if let Err(error) = pass(&state, &LiveProviders).await {
            tracing::error!(%error, "provisioning pass failed");
        }
    }
}

/// One pass: reconciles pools and machines, then advances every open job by one step.
///
/// # Errors
///
/// The jobs cannot be read.
pub async fn pass(state: &AppState, providers: &dyn Providers) -> Result<(), String> {
    if let Err(error) = reconcile(state, providers).await {
        tracing::warn!(%error, "provisioning reconciliation failed");
    }
    let jobs = state
        .infrastructure
        .open_provisioning_jobs()
        .await
        .map_err(|e| e.to_string())?;
    for job in jobs {
        let id = job.id;
        if let Err(error) = step(state, providers, job).await {
            tracing::warn!(job = %id, %error, "provisioning step failed");
        }
    }
    Ok(())
}

/// Calls the provider and writes the call to the audit log as `operation`, e.g.
/// `provider.create_machine` (ADR-0119 §6).
///
/// # Errors
///
/// The provider's error, unchanged.
pub async fn audited<T>(
    state: &AppState,
    record: &ProviderRecord,
    target: String,
    operation: &'static str,
    machine: Option<&str>,
    call: impl Future<Output = Result<T, ProviderError>>,
) -> Result<T, ProviderError> {
    let started = Instant::now();
    let result = call.await;
    let entry = AuditEntry::new(None, operation, target).after(json!({
        "provider": record.id,
        "kind": record.kind,
        "machine": machine,
        "outcome": if result.is_ok() { "ok" } else { "error" },
        "error": result.as_ref().err().map(ToString::to_string),
        "duration_ms": u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
    }));
    if let Err(error) = state.store.record_audit(entry).await {
        tracing::error!(%error, "cannot audit a provider call");
    }
    result
}

/// Saves `job` (moved on from `from`), audited as `provisioning_job.<state>` on a state change.
async fn save(state: &AppState, job: &mut ProvisioningJob, from: JobState) -> Result<bool, String> {
    job.updated_at = clock::now();
    let audit = (job.state != from).then(|| {
        AuditEntry::new(
            None,
            job.state.action(),
            format!("provisioning_job:{}", job.id),
        )
        .after(json!({
            "from": from.as_str(),
            "machine": job.machine_id,
            "node": job.node_id,
            "error": job.error,
        }))
    });
    state
        .infrastructure
        .save_provisioning_job(job, from, audit)
        .await
        .map_err(|e| e.to_string())
}

/// Marks a job failed with `reason`; cleanup follows on the next pass.
async fn fail(state: &AppState, mut job: ProvisioningJob, reason: String) -> Result<(), String> {
    let from = job.state;
    job.state = JobState::Failed;
    job.error = Some(reason);
    save(state, &mut job, from).await.map(drop)
}

async fn step(
    state: &AppState,
    providers: &dyn Providers,
    job: ProvisioningJob,
) -> Result<(), String> {
    let record = state
        .infrastructure
        .infrastructure_provider(job.provider_id)
        .await
        .map_err(|e| e.to_string())?;
    match job.state {
        JobState::Requested => {
            let Some(record) = record else {
                return fail(state, job, "the provider was deleted".into()).await;
            };
            create(state, providers, &record, job).await
        }
        JobState::Creating => {
            let Some(record) = record else {
                return fail(state, job, "the provider was deleted".into()).await;
            };
            recover(state, providers, &record, job).await
        }
        JobState::Enrolling => enrolling(state, job).await,
        JobState::Failed | JobState::Draining => {
            if job.state == JobState::Draining
                && job.drain_until.is_some_and(|until| until > clock::now())
            {
                return Ok(());
            }
            cleanup(state, providers, record.as_ref(), job).await
        }
        JobState::Ready | JobState::Cleaned => Ok(()),
    }
}

/// requested → creating → enrolling: setup key, bootstrap, machine.
async fn create(
    state: &AppState,
    providers: &dyn Providers,
    record: &ProviderRecord,
    mut job: ProvisioningJob,
) -> Result<(), String> {
    let provider = match providers.open(state, record).await {
        Ok(provider) => provider,
        Err(error) => return fail(state, job, error.to_string()).await,
    };
    let ca = match sync_ca(state, record).await {
        Ok(ca) => ca,
        Err(error) => return fail(state, job, error).await,
    };
    let now = clock::now();
    let key = SetupKey {
        id: Uuid::now_v7(),
        name: format!("provisioning {}", job.name),
        role: job.role,
        region: job.region.clone(),
        expires_at: now + SETUP_KEY_TTL,
        max_uses: 1,
        uses: 0,
        requires_approval: false,
        revoked_at: None,
        created_at: now,
    };
    let secret = format!(
        "{SETUP_KEY_PREFIX}{}",
        crate::auth::Token::generate().secret
    );
    let entry = AuditEntry::new(None, "setup_key.create", format!("setup_key:{}", key.id))
        .after(json!({ "key": &key, "provisioning_job": job.id }));
    state
        .config
        .create_setup_key(&key, &crate::auth::hash_token(&secret), entry)
        .await
        .map_err(|e| e.to_string())?;
    job.setup_key_id = Some(key.id);
    job.state = JobState::Creating;
    if !save(state, &mut job, JobState::Requested).await? {
        // Changed meanwhile (cancelled): the unused key expires; revoke it anyway.
        revoke_key(state, key.id).await;
        return Ok(());
    }
    let bootstrap = match bootstrap(record, &job, &secret, &ca) {
        Ok(bootstrap) => bootstrap,
        Err(error) => return fail(state, job, error).await,
    };
    let settings = &record.settings;
    let spec = MachineSpec {
        name: job.name.clone(),
        location: job.location.clone(),
        size: job.size.clone(),
        image: settings["image"].as_str().unwrap_or_default().to_owned(),
        network_id: settings["network_id"].as_str().map(str::to_owned),
        firewall_id: settings["firewall_id"].as_str().map(str::to_owned),
        placement_group_id: None,
        user_data: (record.kind != ProviderKind::Docker).then(|| cloud_init::render(&bootstrap)),
        bootstrap: Some(bootstrap),
    };
    let target = format!("provisioning_job:{}", job.id);
    match audited(
        state,
        record,
        target,
        "provider.create_machine",
        None,
        provider.create_machine(job.id, &spec),
    )
    .await
    {
        Ok(machine) => {
            job.machine_id = Some(machine.id);
            job.state = JobState::Enrolling;
            save(state, &mut job, JobState::Creating).await.map(drop)
        }
        Err(error) => fail(state, job, error.to_string()).await,
    }
}

/// A job left in `creating` (the control plane stopped during the call): find its machine.
async fn recover(
    state: &AppState,
    providers: &dyn Providers,
    record: &ProviderRecord,
    mut job: ProvisioningJob,
) -> Result<(), String> {
    let provider = match providers.open(state, record).await {
        Ok(provider) => provider,
        Err(error) => return fail(state, job, error.to_string()).await,
    };
    let machines = audited(
        state,
        record,
        format!("provisioning_job:{}", job.id),
        "provider.list_machines",
        None,
        provider.list_machines(),
    )
    .await
    .map_err(|e| e.to_string())?;
    match machines
        .into_iter()
        .find(|machine| resource_id(machine) == Some(job.id))
    {
        Some(machine) => {
            job.machine_id = Some(machine.id);
            job.state = JobState::Enrolling;
            save(state, &mut job, JobState::Creating).await.map(drop)
        }
        None => fail(state, job, "interrupted while creating the machine".into()).await,
    }
}

/// enrolling → ready once the node joined with the job's key and reported.
async fn enrolling(state: &AppState, mut job: ProvisioningJob) -> Result<(), String> {
    let joined = match job.setup_key_id {
        Some(key) => state
            .infrastructure
            .node_joined_with(key)
            .await
            .map_err(|e| e.to_string())?,
        None => None,
    };
    match joined {
        Some((node, seen)) => {
            let known = job.node_id == Some(node);
            job.node_id = Some(node);
            if seen {
                job.state = JobState::Ready;
            } else if known {
                return check_timeout(state, job).await;
            }
            save(state, &mut job, JobState::Enrolling).await.map(drop)
        }
        None => check_timeout(state, job).await,
    }
}

async fn check_timeout(state: &AppState, job: ProvisioningJob) -> Result<(), String> {
    if clock::now() - job.updated_at > ENROLL_TIMEOUT {
        return fail(
            state,
            job,
            "the node did not enroll within 15 minutes".into(),
        )
        .await;
    }
    Ok(())
}

async fn revoke_key(state: &AppState, key: Uuid) {
    let entry = AuditEntry::new(None, "setup_key.revoke", format!("setup_key:{key}"));
    if let Err(error) = state.config.revoke_setup_key(key, entry).await {
        tracing::warn!(%error, %key, "cannot revoke a provisioning setup key");
    }
}

/// failed/draining → cleaned: setup key, machine, node. A failing call keeps the job for the
/// next pass with the error and one more attempt.
async fn cleanup(
    state: &AppState,
    providers: &dyn Providers,
    record: Option<&ProviderRecord>,
    mut job: ProvisioningJob,
) -> Result<(), String> {
    let from = job.state;
    if let Some(key) = job.setup_key_id {
        revoke_key(state, key).await;
    }
    let removed = match record {
        Some(record) => remove_machine(state, providers, record, &job).await,
        // Without its provider record nothing can reach the machine any more.
        None => Ok(()),
    };
    if let Err(error) = removed {
        job.attempts += 1;
        job.error = Some(format!("cleanup: {error}"));
        return save(state, &mut job, from).await.map(drop);
    }
    if let Some(node) = job.node_id {
        let entry = AuditEntry::new(None, "node.delete", format!("node:{node}"))
            .after(json!({ "provisioning_job": job.id }));
        match state.config.delete_node(node, entry).await {
            Ok(()) | Err(crate::store::StoreError::NotFound) => {}
            Err(error) => return Err(error.to_string()),
        }
    }
    job.state = JobState::Cleaned;
    save(state, &mut job, from).await.map(drop)
}

/// Deletes the job's machine, or every machine labelled with its ID when none was recorded.
async fn remove_machine(
    state: &AppState,
    providers: &dyn Providers,
    record: &ProviderRecord,
    job: &ProvisioningJob,
) -> Result<(), ProviderError> {
    let provider = providers.open(state, record).await?;
    let target = format!("provisioning_job:{}", job.id);
    let machines = match &job.machine_id {
        Some(machine) => vec![machine.clone()],
        None => audited(
            state,
            record,
            target.clone(),
            "provider.list_machines",
            None,
            provider.list_machines(),
        )
        .await?
        .into_iter()
        .filter(|machine| resource_id(machine) == Some(job.id))
        .map(|machine| machine.id)
        .collect(),
    };
    for machine in machines {
        audited(
            state,
            record,
            target.clone(),
            "provider.delete_machine",
            Some(&machine),
            provider.delete_machine(job.id, &machine),
        )
        .await?;
    }
    Ok(())
}

/// The CA the nodes pin for the sync API: `settings.sync_ca_pem`, else the infrastructure CA.
async fn sync_ca(state: &AppState, record: &ProviderRecord) -> Result<String, String> {
    if let Some(pem) = record.settings["sync_ca_pem"].as_str() {
        return Ok(pem.to_owned());
    }
    let ca = crate::ca::load(state.pki.as_ref(), state.vault.as_deref(), "infra")
        .await
        .map_err(|e| format!("no sync CA for the node: {e}"))?;
    Ok(opngw_pki::export::pem(&ca.cert))
}

/// Default image of the node software of `role`.
fn default_image(role: NodeRole) -> &'static str {
    match role {
        NodeRole::Gateway => "gateway",
        NodeRole::Edge => "edge",
        _ => "agent",
    }
}

/// The node's bootstrap from the provider settings (ADR-0119 §2).
///
/// # Errors
///
/// Settings that cannot describe the node.
pub fn bootstrap(
    record: &ProviderRecord,
    job: &ProvisioningJob,
    setup_key: &str,
    ca_pem: &str,
) -> Result<NodeBootstrap, String> {
    let settings = &record.settings;
    let endpoint = settings["sync_endpoint"]
        .as_str()
        .unwrap_or("https://control:8444");
    if !endpoint.starts_with("https://") || endpoint.contains(['"', '\n', '\\']) {
        return Err("sync_endpoint must be an https URL".into());
    }
    let server_name = settings["sync_server_name"].as_str();
    if server_name.is_some_and(|name| !valid_host(name)) {
        return Err("sync_server_name is invalid".into());
    }
    let image = settings["images"][job.role.as_str()].as_str().map_or_else(
        || {
            format!(
                "ghcr.io/benouarets-dev/opngw/{}:{}",
                default_image(job.role),
                opngw_core::VERSION
            )
        },
        str::to_owned,
    );
    if image.is_empty() || image.contains(char::is_whitespace) {
        return Err("node image is invalid".into());
    }
    let ca = BootstrapFile {
        path: "sync-ca.pem".into(),
        content: ca_pem.to_owned(),
    };
    let mut env = std::collections::BTreeMap::new();
    match job.role {
        NodeRole::Gateway | NodeRole::Edge => {
            let state_dir = "/var/lib/opngw";
            let listener = if job.role == NodeRole::Gateway {
                "[listener]\naddress = \"0.0.0.0:8443\"\nhttp_address = \"0.0.0.0:8080\"\n\
                 edge_address = \"0.0.0.0:8445\"\n\n[admin]\naddress = \"0.0.0.0:9090\"\n"
            } else {
                "[listener]\naddress = \"0.0.0.0:8443\"\n\n[admin]\naddress = \"0.0.0.0:9091\"\n"
            };
            let server_name =
                server_name.map_or_else(String::new, |name| format!("server_name = \"{name}\"\n"));
            let config = format!(
                "# Generated by opngw provisioning job {id}\n{listener}\n[sync]\n\
                 endpoint = \"{endpoint}\"\nca = \"{state_dir}/sync-ca.pem\"\n{server_name}\
                 node_name = \"{name}\"\nstate_dir = \"{state_dir}\"\n",
                id = job.id,
                name = job.name,
            );
            env.insert("OPNGW_SETUP_KEY".to_owned(), setup_key.to_owned());
            Ok(NodeBootstrap {
                role: job.role,
                image,
                state_dir: state_dir.into(),
                env,
                command: vec!["--config".into(), format!("{state_dir}/node.toml")],
                files: vec![
                    BootstrapFile {
                        path: "node.toml".into(),
                        content: config,
                    },
                    ca,
                ],
            })
        }
        NodeRole::Runner => {
            let state_dir = "/var/lib/opngw-agent";
            env.insert("OPNGW_ENDPOINT".to_owned(), endpoint.to_owned());
            env.insert("OPNGW_CA".to_owned(), format!("{state_dir}/sync-ca.pem"));
            env.insert("OPNGW_SETUP_KEY".to_owned(), setup_key.to_owned());
            env.insert("OPNGW_NODE_NAME".to_owned(), job.name.clone());
            if let Some(name) = server_name {
                env.insert("OPNGW_SERVER_NAME".to_owned(), name.to_owned());
            }
            Ok(NodeBootstrap {
                role: job.role,
                image,
                state_dir: state_dir.into(),
                env,
                command: Vec::new(),
                files: vec![ca],
            })
        }
        _ => Err("provisioning creates gateways, edges and runners".into()),
    }
}

/// A DNS name or IP address for the sync certificate check.
fn valid_host(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 253
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-.:".contains(&b))
}

/// A machine and node name: `<role>[-<region>]-<8 hex>`, valid for Docker and cloud hosts.
#[must_use]
pub fn job_name(role: NodeRole, region: Option<&str>, id: Uuid) -> String {
    let hex = id.simple().to_string();
    let tail = &hex[hex.len() - 8..];
    match region {
        Some(region) => format!("{}-{region}-{tail}", role.as_str()),
        None => format!("{}-{tail}", role.as_str()),
    }
}

/// Removes a job's node: a ready node is unapproved (edges stop sending it traffic with the next
/// published configuration) and drains for `drain_seconds`; any other active job fails and is
/// cleaned up on the next pass.
///
/// # Errors
///
/// The job is already being removed or changed meanwhile.
pub async fn decommission(
    state: &AppState,
    mut job: ProvisioningJob,
    actor: Option<Uuid>,
    drain_seconds: i64,
) -> Result<ProvisioningJob, String> {
    let from = job.state;
    match from {
        JobState::Ready => {
            if let Some(node) = job.node_id {
                let entry = AuditEntry::new(actor, "node.drain", format!("node:{node}"))
                    .after(json!({ "provisioning_job": job.id, "drain_seconds": drain_seconds }));
                match state
                    .infrastructure
                    .set_node_approval(node, false, entry)
                    .await
                {
                    Ok(()) | Err(crate::store::StoreError::NotFound) => {}
                    Err(error) => return Err(error.to_string()),
                }
                if let Err(error) = crate::api::republish(state, None).await {
                    tracing::warn!(error = %error.message(), "drain: cannot publish the configuration");
                }
            }
            job.state = JobState::Draining;
            job.drain_until = Some(clock::now() + time::Duration::seconds(drain_seconds));
        }
        JobState::Requested | JobState::Creating | JobState::Enrolling => {
            job.state = JobState::Failed;
            job.error = Some("cancelled".into());
        }
        JobState::Draining | JobState::Failed | JobState::Cleaned => {
            return Err("the job's node is already being removed".into());
        }
    }
    job.updated_at = clock::now();
    let entry = AuditEntry::new(
        actor,
        job.state.action(),
        format!("provisioning_job:{}", job.id),
    )
    .after(json!({ "from": from.as_str(), "node": job.node_id, "drain_until": job.drain_until.map(clock::format) }));
    if state
        .infrastructure
        .save_provisioning_job(&job, from, Some(entry))
        .await
        .map_err(|e| e.to_string())?
    {
        Ok(job)
    } else {
        Err("the job changed meanwhile; try again".into())
    }
}

/// Desired vs. actual (ADR-0119 §5): pools get jobs up to their size and drain the newest nodes
/// beyond it; each provider's machines are compared with the jobs.
///
/// # Errors
///
/// Pools or jobs cannot be read.
pub async fn reconcile(state: &AppState, providers: &dyn Providers) -> Result<(), String> {
    let pools = state
        .infrastructure
        .node_pools()
        .await
        .map_err(|e| e.to_string())?;
    let jobs = state
        .infrastructure
        .open_provisioning_jobs()
        .await
        .map_err(|e| e.to_string())?;
    for pool in &pools {
        if let Err(error) = scale(state, pool, &jobs).await {
            tracing::warn!(pool = %pool.name, %error, "node pool reconciliation failed");
        }
    }
    let mut provider_ids: Vec<Uuid> = jobs
        .iter()
        .map(|job| job.provider_id)
        .chain(pools.iter().map(|pool| pool.provider_id))
        .collect();
    provider_ids.sort_unstable();
    provider_ids.dedup();
    for id in provider_ids {
        let Some(record) = state
            .infrastructure
            .infrastructure_provider(id)
            .await
            .map_err(|e| e.to_string())?
        else {
            continue;
        };
        if record.kind == ProviderKind::Proxmox {
            continue;
        }
        if let Err(error) = compare(state, providers, &record, &jobs).await {
            tracing::warn!(provider = %record.name, %error, "machine reconciliation failed");
        }
    }
    Ok(())
}

/// Brings one pool to its desired count.
async fn scale(
    state: &AppState,
    pool: &crate::store::NodePool,
    jobs: &[ProvisioningJob],
) -> Result<(), String> {
    let mut active: Vec<&ProvisioningJob> = jobs
        .iter()
        .filter(|job| job.pool_id == Some(pool.id) && job.state.active())
        .collect();
    let desired = usize::try_from(pool.desired_count).unwrap_or(0);
    if active.len() < desired {
        let missing = u32::try_from(desired - active.len()).unwrap_or(0);
        let new = crate::api::new_provisioning_jobs(
            pool.provider_id,
            Some(pool.id),
            pool.role,
            pool.region.as_deref(),
            &pool.location,
            &pool.size,
            missing,
        );
        let entry = AuditEntry::new(None, "node_pool.scale_up", format!("node_pool:{}", pool.id))
            .after(json!({
                "desired": pool.desired_count,
                "active": active.len(),
                "jobs": new.iter().map(|job| job.id).collect::<Vec<_>>(),
            }));
        return state
            .infrastructure
            .create_provisioning_jobs(&new, entry)
            .await
            .map_err(|e| e.to_string());
    }
    if active.len() > desired {
        let excess = active.len() - desired;
        // Nodes that are not serving yet go first, then the newest ready ones.
        active.sort_by_key(|job| {
            (
                job.state == JobState::Ready,
                std::cmp::Reverse(job.created_at),
            )
        });
        for job in active.into_iter().take(excess) {
            decommission(state, job.clone(), None, pool.drain_seconds).await?;
        }
    }
    Ok(())
}

/// Compares a provider's machines with the jobs: leftovers of cleaned jobs are deleted, unknown
/// machines only reported, ready jobs without their machine fail.
async fn compare(
    state: &AppState,
    providers: &dyn Providers,
    record: &ProviderRecord,
    jobs: &[ProvisioningJob],
) -> Result<(), String> {
    let provider = providers
        .open(state, record)
        .await
        .map_err(|e| e.to_string())?;
    let target = format!("infrastructure_provider:{}", record.id);
    let machines = audited(
        state,
        record,
        target.clone(),
        "provider.list_machines",
        None,
        provider.list_machines(),
    )
    .await
    .map_err(|e| e.to_string())?;
    for machine in &machines {
        let Some(owner) = resource_id(machine) else {
            continue;
        };
        if jobs.iter().any(|job| job.id == owner) {
            continue;
        }
        let known = state
            .infrastructure
            .provisioning_job(owner)
            .await
            .map_err(|e| e.to_string())?;
        match known {
            Some(job) if job.state == JobState::Cleaned && job.provider_id == record.id => {
                let _ = audited(
                    state,
                    record,
                    format!("provisioning_job:{owner}"),
                    "provider.delete_machine",
                    Some(&machine.id),
                    provider.delete_machine(owner, &machine.id),
                )
                .await;
            }
            Some(_) => {}
            None => {
                let entry = AuditEntry::new(None, "provider.orphan", target.clone()).after(json!({
                    "provider": record.id,
                    "machine": machine.id,
                    "name": machine.name,
                    "resource": owner,
                }));
                if let Err(error) = state.store.record_audit(entry).await {
                    tracing::error!(%error, "cannot audit an unknown machine");
                }
            }
        }
    }
    for job in jobs
        .iter()
        .filter(|job| job.provider_id == record.id && job.state == JobState::Ready)
    {
        if !machines
            .iter()
            .any(|machine| resource_id(machine) == Some(job.id))
        {
            fail(
                state,
                job.clone(),
                "machine_missing: the provider no longer has the machine".into(),
            )
            .await?;
        }
    }
    Ok(())
}
