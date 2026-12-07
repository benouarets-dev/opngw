//! The deployment DNS binding (ADR-0165 §3): an application environment names a DNS provider of
//! its tenant and a zone, and after every successful deployment the control plane publishes the
//! environment's route hosts there.
//!
//! - **Binding.** `environments.<env>.dns: {provider, zone}` in `opngw.yaml` (applied at every
//!   deployment of the environment; removed when the manifest drops it) or `PATCH
//!   /tenants/{tenant}/applications/{id}/environments/{environment}` with `{"dns": {…}}`, `null`
//!   removes it. A provider of another tenant is not found (`404`); without `[hosting]
//!   dns_target` or `dns_addresses` a binding is refused (`422`).
//! - **Records.** Each route host of the environment (after its host mapping, ADR-0137) that lies
//!   in the zone and that the tenant owns (ADR-0115 claims) gets a CNAME to `dns_target`, or A
//!   and AAAA records of `dns_addresses` (always at the zone's apex, where no CNAME may sit).
//!   Other hosts are reported as `conflict` and never written; wildcard hosts are `skipped`.
//! - **Sync.** The wanted records are compared with the provider's records and the ownership
//!   table (`managed_dns_records`, purpose `application:<id>:<environment>`) first: only
//!   differences are written, so a redeploy with unchanged hosts makes no write call. Records the
//!   environment no longer wants are deleted only while opngw owns them and they still hold the
//!   value opngw wrote. Pending intents of an earlier, interrupted sync are finished the way the
//!   managed records' reconcile finishes them.
//! - **Status.** Provider failures never fail a deployment: each one carries a DNS status
//!   (`synced`, `pending`, `conflict` or `error`, with `{name, type, action, detail}` per record;
//!   details name no secret). The next deployment tries again, as does `POST
//!   …/deployments/{deployment}/dns-sync`.
//! - **Audit.** Every write is audited as `dns.record.write`, every delete as `dns.record.delete`,
//!   with the provider, zone, name and type.

use std::collections::{BTreeSet, HashMap};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::routing::{patch, post};
use axum::{Json, Router};
use serde::{Deserialize, Deserializer, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use super::config::{audit, tenant_scope};
use super::{ApiError, ApiResult, AppState, AppStateRef, Authed};
use crate::audit::AuditEntry;
use crate::clock;
use crate::config::HostingConfig;
use crate::dns::{self, DeploymentDnsAction, ExternalRecord, ManagedMutationError, RecordProvider};
use crate::domain::Permission;
use crate::store::{
    AcmeStore, AppDeployment, DeploymentDnsStatus, DeploymentStatus, DnsBinding, DnsRecordStatus,
    ManagedDnsRecord, StoreError,
};

/// Prefix of the purpose of the managed records an application environment owns.
pub(crate) const PURPOSE_PREFIX: &str = "application:";

pub(super) fn routes() -> Router<AppStateRef> {
    Router::new()
        .route(
            "/tenants/{tenant}/applications/{id}/environments/{environment}",
            patch(update_environment),
        )
        .route(
            "/tenants/{tenant}/applications/{id}/deployments/{deployment}/dns-sync",
            post(dns_sync),
        )
}

/// Purpose of the managed records of one application environment (ADR-0115 ownership table).
#[must_use]
pub(crate) fn purpose(application: Uuid, environment: &str) -> String {
    format!("{PURPOSE_PREFIX}{application}:{environment}")
}

// ------------------------------------------------------------------------------- planning

/// Where application hosts point (`[hosting] dns_target` / `dns_addresses`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Target {
    pub cname: Option<String>,
    pub v4: Option<Ipv4Addr>,
    pub v6: Option<Ipv6Addr>,
}

impl Target {
    /// The operator's target; `None` when neither a host name nor addresses are configured.
    pub(crate) fn of(config: Option<&HostingConfig>) -> Option<Self> {
        let config = config.filter(|c| c.publishes_dns())?;
        let mut target = Self {
            cname: config.dns_target.clone(),
            ..Self::default()
        };
        for address in &config.dns_addresses {
            match address {
                IpAddr::V4(v4) => target.v4 = target.v4.or(Some(*v4)),
                IpAddr::V6(v6) => target.v6 = target.v6.or(Some(*v6)),
            }
        }
        Some(target)
    }

    fn addresses(&self) -> Vec<(&'static str, String)> {
        let mut out = Vec::new();
        if let Some(v4) = self.v4 {
            out.push(("A", v4.to_string()));
        }
        if let Some(v6) = self.v6 {
            out.push(("AAAA", v6.to_string()));
        }
        out
    }
}

/// One record an environment wants.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Want {
    pub name: String,
    pub kind: &'static str,
    pub content: String,
}

fn status(name: &str, kind: &str, action: &str, detail: Option<String>) -> DnsRecordStatus {
    DnsRecordStatus {
        name: name.to_owned(),
        kind: kind.to_owned(),
        action: action.to_owned(),
        detail,
    }
}

/// The records `hosts` want in `zone`, and the hosts that get none (`conflict` or `skipped`).
/// `owns` decides whether the tenant owns a host (ADR-0115 claims).
pub(crate) fn plan(
    hosts: &[String],
    zone: &str,
    target: &Target,
    owns: &dyn Fn(&str) -> Result<(), String>,
) -> (Vec<Want>, Vec<DnsRecordStatus>) {
    let names: BTreeSet<String> = hosts
        .iter()
        .map(|h| h.trim().trim_end_matches('.').to_ascii_lowercase())
        .filter(|h| !h.is_empty())
        .collect();
    let mut wanted = Vec::new();
    let mut others = Vec::new();
    for host in names {
        if host.starts_with("*.") {
            others.push(status(
                &host,
                "",
                "skipped",
                Some("wildcard hosts are not published".into()),
            ));
            continue;
        }
        if host != zone && !host.ends_with(&format!(".{zone}")) {
            others.push(status(
                &host,
                "",
                "conflict",
                Some(format!("{host} is not in the zone {zone}")),
            ));
            continue;
        }
        if let Err(why) = owns(&host) {
            others.push(status(&host, "", "conflict", Some(why)));
            continue;
        }
        let apex = host == zone;
        match &target.cname {
            Some(cname) if !apex => wanted.push(Want {
                name: host,
                kind: "CNAME",
                content: cname.clone(),
            }),
            _ => {
                let addresses = target.addresses();
                if addresses.is_empty() {
                    others.push(status(
                        &host,
                        "CNAME",
                        "conflict",
                        Some(
                            "a CNAME record cannot sit at the zone apex; the operator has to set \
                             [hosting] dns_addresses"
                                .into(),
                        ),
                    ));
                }
                for (kind, content) in addresses {
                    wanted.push(Want {
                        name: host.clone(),
                        kind,
                        content,
                    });
                }
            }
        }
    }
    (wanted, others)
}

/// The state of a sync from its records: `error` before `conflict` before `pending`.
#[must_use]
pub(crate) fn overall(records: &[DnsRecordStatus]) -> &'static str {
    let any = |action: &str| records.iter().any(|r| r.action == action);
    if any("error") {
        "error"
    } else if any("conflict") {
        "conflict"
    } else if any("pending") {
        "pending"
    } else {
        "synced"
    }
}

// ------------------------------------------------------------------------------ execution

/// An opened DNS provider: its name (for audit entries) and its record adapter.
pub(crate) struct Opened<'a> {
    pub name: String,
    pub api: Box<dyn RecordProvider + 'a>,
}

/// Opened providers by id, or why one cannot be used (no secret).
pub(crate) type Providers<'a> = HashMap<Uuid, Result<Opened<'a>, String>>;

/// Who syncs, and for which environment.
pub(crate) struct Ctx<'a> {
    pub acme: &'a dyn AcmeStore,
    pub org: Uuid,
    pub tenant: Uuid,
    pub actor: Option<Uuid>,
    /// [`purpose`] of the environment.
    pub purpose: String,
    /// The bound zone, for audit entries.
    pub zone: Option<String>,
}

impl Ctx<'_> {
    fn audit(
        &self,
        action: &'static str,
        provider: (Uuid, &str),
        name: &str,
        kind: &str,
    ) -> AuditEntry {
        let details = serde_json::json!({
            "provider_id": provider.0,
            "provider": provider.1,
            "zone": self.zone,
            "name": name,
            "type": kind,
            "purpose": self.purpose,
        });
        let entry = AuditEntry::new(self.actor, action, format!("dns:{name}:{kind}"))
            .org(self.org)
            .tenant(self.tenant);
        if action == "dns.record.delete" || action == "managed_dns.delete_begin" {
            entry.before(details)
        } else {
            entry.after(details)
        }
    }
}

const UNREADABLE: &str = "the DNS provider could not be read; the next sync tries again";
const UNREACHABLE: &str = "the DNS provider could not be reached; the next sync tries again";
const DRIFTED: &str = "the record at the provider changed outside opngw; it is left as it is";
const CONCURRENT: &str = "the record changed concurrently; the next sync tries again";

/// Brings the provider in line with `wanted` for the environment of `ctx`: deletes the records
/// it owns that are no longer wanted (first, so a CNAME can replace A records), then creates or
/// updates the wanted ones. `bound` is the binding's provider; `managed` all managed records of
/// the tenant.
///
/// # Errors
///
/// Only store failures; provider failures are reported per record.
pub(crate) async fn reconcile(
    ctx: &Ctx<'_>,
    bound: Option<Uuid>,
    wanted: &[Want],
    providers: &Providers<'_>,
    managed: &[ManagedDnsRecord],
) -> ApiResult<Vec<DnsRecordStatus>> {
    let mine: Vec<&ManagedDnsRecord> = managed
        .iter()
        .filter(|r| r.purpose.as_deref() == Some(ctx.purpose.as_str()))
        .collect();
    let wanted_key = |r: &ManagedDnsRecord| {
        bound == Some(r.dns_provider_id)
            && wanted.iter().any(|w| w.name == r.name && w.kind == r.kind)
    };
    let mut out = Vec::new();
    for record in mine.iter().copied().filter(|r| !wanted_key(*r)) {
        out.push(remove(ctx, providers, record).await?);
    }
    let Some(bound) = bound else {
        return Ok(out);
    };
    for want in wanted {
        let entry = match providers.get(&bound) {
            Some(Ok(opened)) => {
                let owned = mine.iter().copied().find(|r| {
                    r.dns_provider_id == bound && r.name == want.name && r.kind == want.kind
                });
                let foreign = managed.iter().any(|r| {
                    r.dns_provider_id == bound
                        && r.name == want.name
                        && r.kind == want.kind
                        && r.purpose.as_deref() != Some(ctx.purpose.as_str())
                });
                if foreign {
                    status(
                        &want.name,
                        want.kind,
                        "conflict",
                        Some("another opngw resource manages this record".into()),
                    )
                } else {
                    publish(ctx, (bound, opened), want, owned).await?
                }
            }
            Some(Err(why)) => status(&want.name, want.kind, "error", Some(why.clone())),
            None => status(
                &want.name,
                want.kind,
                "error",
                Some("the DNS provider is not available".into()),
            ),
        };
        out.push(entry);
    }
    Ok(out)
}

/// Creates or updates one wanted record.
#[allow(clippy::too_many_lines)]
async fn publish(
    ctx: &Ctx<'_>,
    (provider_id, opened): (Uuid, &Opened<'_>),
    want: &Want,
    owned: Option<&ManagedDnsRecord>,
) -> ApiResult<DnsRecordStatus> {
    let entry = |action: &str, detail: Option<&str>| {
        status(&want.name, want.kind, action, detail.map(str::to_owned))
    };
    if let Some(record) = owned {
        // An interrupted sync left an intent: finish it the way the reconcile does.
        if record.state == "pending" {
            return create(ctx, (provider_id, opened), want, Some(record)).await;
        }
        if let Some(action) = record.pending_action.as_deref() {
            let desired = (action == "update")
                .then_some(record.pending_content.as_deref())
                .flatten();
            return Ok(
                match mutate(ctx, (provider_id, opened), record, desired).await? {
                    Ok(()) => entry(
                        "pending",
                        Some("an interrupted change was finished; the next sync continues"),
                    ),
                    Err((action, detail)) => entry(action, Some(detail)),
                },
            );
        }
    }
    let Ok(live) = opened.api.records_at(&want.name).await else {
        return Ok(entry("error", Some(UNREADABLE)));
    };
    let action = dns::deployment_dns_action(
        want.kind,
        &want.content,
        &live,
        owned.map(super::acme::plan_ownership),
    );
    Ok(match action {
        DeploymentDnsAction::Create => create(ctx, (provider_id, opened), want, None).await?,
        DeploymentDnsAction::Unchanged => entry("unchanged", None),
        DeploymentDnsAction::Update => {
            let Some(record) = owned else {
                return Ok(entry("conflict", Some(DRIFTED)));
            };
            match mutate(ctx, (provider_id, opened), record, Some(&want.content)).await? {
                Ok(()) => entry("update", None),
                Err((action, detail)) => entry(action, Some(detail)),
            }
        }
        DeploymentDnsAction::Pending => entry("pending", Some(CONCURRENT)),
        DeploymentDnsAction::Conflict
        | DeploymentDnsAction::Delete
        | DeploymentDnsAction::Unmanaged => entry(
            "conflict",
            Some(if owned.is_some() {
                DRIFTED
            } else if live.iter().any(|r| is_marked(r)) {
                "a record opngw manages for another purpose is in the way"
            } else {
                "a record opngw does not own is in the way; it is never changed"
            }),
        ),
    })
}

fn is_marked(record: &ExternalRecord) -> bool {
    record
        .comment
        .as_deref()
        .is_some_and(|c| c.starts_with("opngw-managed:"))
}

/// Reserves the intent (or resumes `pending`), writes the record and activates it.
async fn create(
    ctx: &Ctx<'_>,
    (provider_id, opened): (Uuid, &Opened<'_>),
    want: &Want,
    pending: Option<&ManagedDnsRecord>,
) -> ApiResult<DnsRecordStatus> {
    let entry = |action: &str, detail: Option<&str>| {
        status(&want.name, want.kind, action, detail.map(str::to_owned))
    };
    let provider = (provider_id, opened.name.as_str());
    let reserved = if let Some(record) = pending {
        if record.content != want.content {
            // The intent was for another value: leave it to the next sync after recovery.
            return Ok(entry("pending", Some(CONCURRENT)));
        }
        record.clone()
    } else {
        let draft = ManagedDnsRecord {
            id: Uuid::now_v7(),
            tenant_id: ctx.tenant,
            dns_provider_id: provider_id,
            name: want.name.clone(),
            kind: want.kind.to_owned(),
            content: want.content.clone(),
            state: "pending".into(),
            remote_zone_id: None,
            remote_record_id: None,
            pending_action: None,
            pending_content: None,
            created_at: clock::now(),
            purpose: Some(ctx.purpose.clone()),
        };
        let audit = ctx.audit("managed_dns.reserve", provider, &want.name, want.kind);
        match ctx.acme.reserve_managed_dns_record(&draft, audit).await {
            Ok(record) => record,
            Err(StoreError::Conflict) => return Ok(entry("conflict", Some(CONCURRENT))),
            Err(err) => return Err(err.into()),
        }
    };
    if reserved.state == "active" {
        return Ok(if reserved.content == want.content {
            entry("unchanged", None)
        } else {
            entry("conflict", Some(CONCURRENT))
        });
    }
    let Ok((zone_id, record_id)) = opened
        .api
        .ensure_managed_record(
            &want.name,
            want.kind,
            &want.content,
            None,
            reserved.id,
            false,
        )
        .await
    else {
        return Ok(entry("error", Some(UNREACHABLE)));
    };
    let audit = ctx.audit("dns.record.write", provider, &want.name, want.kind);
    match ctx
        .acme
        .activate_managed_dns_record(reserved.id, &zone_id, &record_id, audit)
        .await
    {
        Ok(()) => Ok(entry("create", None)),
        Err(StoreError::Conflict) => Ok(entry("pending", Some(CONCURRENT))),
        Err(err) => Err(err.into()),
    }
}

/// What a mutation did: done, or the action and detail to report.
type Outcome = Result<(), (&'static str, &'static str)>;

/// Updates (`desired`) or deletes (`None`) an owned record: intent, provider call, finish.
/// The inner error is the action and detail to report.
async fn mutate(
    ctx: &Ctx<'_>,
    (provider_id, opened): (Uuid, &Opened<'_>),
    record: &ManagedDnsRecord,
    desired: Option<&str>,
) -> ApiResult<Outcome> {
    let provider = (provider_id, opened.name.as_str());
    let (action, begin) = match desired {
        Some(_) => ("update", "managed_dns.update_begin"),
        None => ("delete", "managed_dns.delete_begin"),
    };
    let audit = ctx.audit(begin, provider, &record.name, &record.kind);
    let record = match ctx
        .acme
        .begin_managed_dns_mutation(ctx.tenant, record.id, action, desired, audit)
        .await
    {
        Ok(record) => record,
        Err(StoreError::Conflict | StoreError::NotFound) => {
            return Ok(Err(("pending", CONCURRENT)));
        }
        Err(err) => return Err(err.into()),
    };
    let (Some(zone_id), Some(record_id)) = (
        record.remote_zone_id.as_deref(),
        record.remote_record_id.as_deref(),
    ) else {
        return Ok(Err(("conflict", DRIFTED)));
    };
    if let Err(err) = opened
        .api
        .mutate_managed_record(
            &record.name,
            &record.kind,
            &record.content,
            desired,
            record.id,
            zone_id,
            record_id,
            false,
        )
        .await
    {
        return Ok(Err(match err {
            ManagedMutationError::Conflict => ("conflict", DRIFTED),
            ManagedMutationError::Unavailable => ("error", UNREACHABLE),
        }));
    }
    let finished = match desired {
        Some(content) => {
            let audit = ctx.audit("dns.record.write", provider, &record.name, &record.kind);
            ctx.acme
                .finish_managed_dns_update(ctx.tenant, record.id, content, audit)
                .await
        }
        None => {
            let audit = ctx.audit("dns.record.delete", provider, &record.name, &record.kind);
            ctx.acme
                .finish_managed_dns_delete(ctx.tenant, record.id, audit)
                .await
        }
    };
    match finished {
        Ok(()) => Ok(Ok(())),
        Err(StoreError::Conflict | StoreError::NotFound) => Ok(Err(("pending", CONCURRENT))),
        Err(err) => Err(err.into()),
    }
}

/// Deletes one owned record the environment no longer wants, if it still holds opngw's value.
#[allow(clippy::too_many_lines)]
async fn remove(
    ctx: &Ctx<'_>,
    providers: &Providers<'_>,
    record: &ManagedDnsRecord,
) -> ApiResult<DnsRecordStatus> {
    let entry = |action: &str, detail: Option<&str>| {
        status(
            &record.name,
            &record.kind,
            action,
            detail.map(str::to_owned),
        )
    };
    let opened = match providers.get(&record.dns_provider_id) {
        Some(Ok(opened)) => opened,
        Some(Err(why)) => return Ok(entry("error", Some(why))),
        None => return Ok(entry("error", Some("the DNS provider is not available"))),
    };
    let provider = (record.dns_provider_id, opened);
    let mut record = record.clone();
    // An intent that never reached the provider's answer: confirm it first, then delete.
    if record.state == "pending" {
        let Ok((zone_id, record_id)) = opened
            .api
            .ensure_managed_record(
                &record.name,
                &record.kind,
                &record.content,
                None,
                record.id,
                false,
            )
            .await
        else {
            return Ok(entry("error", Some(UNREACHABLE)));
        };
        let audit = ctx.audit(
            "dns.record.write",
            (record.dns_provider_id, opened.name.as_str()),
            &record.name,
            &record.kind,
        );
        match ctx
            .acme
            .activate_managed_dns_record(record.id, &zone_id, &record_id, audit)
            .await
        {
            Ok(()) => {}
            Err(StoreError::Conflict) => return Ok(entry("pending", Some(CONCURRENT))),
            Err(err) => return Err(err.into()),
        }
        record.state = "active".into();
        record.remote_zone_id = Some(zone_id);
        record.remote_record_id = Some(record_id);
    }
    if let Some(action) = record.pending_action.clone() {
        let desired = (action == "update")
            .then(|| record.pending_content.clone())
            .flatten();
        if let Err((action, detail)) = mutate(ctx, provider, &record, desired.as_deref()).await? {
            return Ok(entry(action, Some(detail)));
        }
        if action == "delete" {
            return Ok(entry("delete", None));
        }
        return Ok(entry(
            "pending",
            Some("an interrupted change was finished; the next sync continues"),
        ));
    }
    let Ok(live) = opened.api.records_at(&record.name).await else {
        return Ok(entry("error", Some(UNREADABLE)));
    };
    let action = dns::deployment_dns_removal_action(
        &record.kind,
        &record.content,
        &live,
        Some(super::acme::plan_ownership(&record)),
    );
    Ok(match action {
        DeploymentDnsAction::Delete => match mutate(ctx, provider, &record, None).await? {
            Ok(()) => entry("delete", None),
            Err((action, detail)) => entry(action, Some(detail)),
        },
        DeploymentDnsAction::Pending => entry("pending", Some(CONCURRENT)),
        _ => entry("conflict", Some(DRIFTED)),
    })
}

// --------------------------------------------------------------------- running a sync

/// The route hosts of `environment` in a deployed manifest, after its host mapping (ADR-0137).
fn route_hosts(manifest: &opngw_core::manifest::Manifest, environment: &str) -> Vec<String> {
    manifest
        .components
        .iter()
        .flat_map(|c| &c.routes)
        .map(|r| manifest.environment_host(environment, &r.host))
        .collect()
}

/// Opens the providers with the given ids for one sync; failures become details.
async fn open_providers(
    state: &AppState,
    tenant: Uuid,
    ids: BTreeSet<Uuid>,
) -> Vec<(Uuid, Result<dns::Provider, String>)> {
    let mut out = Vec::with_capacity(ids.len());
    for id in ids {
        let opened = super::acme::record_provider(state, tenant, id)
            .await
            .map_err(|e| format!("the DNS provider cannot be used: {}", e.message()));
        out.push((id, opened));
    }
    out
}

/// Syncs one environment: `binding` and its `hosts`, or (without binding) only the removal of
/// what the environment owns. `None` when there is nothing to do.
#[allow(clippy::too_many_lines)]
async fn run(
    state: &AppState,
    (org, tenant, actor): (Uuid, Uuid, Option<Uuid>),
    purpose: String,
    binding: Option<&DnsBinding>,
    hosts: &[String],
) -> ApiResult<Option<Vec<DnsRecordStatus>>> {
    let managed = state.acme.managed_dns_records(tenant).await?;
    let owns_any = managed
        .iter()
        .any(|r| r.purpose.as_deref() == Some(purpose.as_str()));
    if binding.is_none() && !owns_any {
        return Ok(None);
    }
    let mut records = Vec::new();
    let mut wanted = Vec::new();
    if let Some(binding) = binding {
        let Some(target) = Target::of(state.hosting_config.as_ref()) else {
            // Never treat a missing target as "no records wanted": nothing is deleted.
            records.push(status(
                "",
                "",
                "error",
                Some("the operator has set no [hosting] dns_target or dns_addresses".into()),
            ));
            return Ok(Some(records));
        };
        let claims = super::dns_records::name_claims(state).await?;
        let owns = |host: &str| dns::ownership::check(tenant, org, host, &claims).map(|_| ());
        let (planned, others) = plan(hosts, &binding.zone, &target, &owns);
        wanted = planned;
        records.extend(others);
    }
    let names: HashMap<Uuid, String> = state
        .acme
        .dns_providers(tenant)
        .await?
        .into_iter()
        .map(|p| (p.id, p.name))
        .collect();
    let mut ids: BTreeSet<Uuid> = managed
        .iter()
        .filter(|r| r.purpose.as_deref() == Some(purpose.as_str()))
        .map(|r| r.dns_provider_id)
        .collect();
    if let Some(binding) = binding {
        ids.insert(binding.dns_provider_id);
    }
    let opened = open_providers(state, tenant, ids).await;
    let client = dns::Client::default();
    let providers: Providers<'_> = opened
        .iter()
        .map(|(id, provider)| {
            let entry = provider.as_ref().map_err(Clone::clone).map(|p| Opened {
                name: names.get(id).cloned().unwrap_or_default(),
                api: p.records(&client),
            });
            (*id, entry)
        })
        .collect();
    let ctx = Ctx {
        acme: state.acme.as_ref(),
        org,
        tenant,
        actor,
        purpose,
        zone: binding.map(|b| b.zone.clone()),
    };
    records.extend(
        reconcile(
            &ctx,
            binding.map(|b| b.dns_provider_id),
            &wanted,
            &providers,
            &managed,
        )
        .await?,
    );
    Ok(Some(records))
}

/// Applies `environments.<env>.dns` of the deployed manifest to the binding table: set when
/// declared, removed when the manifest dropped a binding it had set. A provider name the tenant
/// does not have is reported and changes nothing.
async fn apply_declared(
    state: &AppState,
    (org, tenant, actor): (Uuid, Uuid, Option<Uuid>),
    deployment: &AppDeployment,
    declared: Option<&opngw_core::manifest::EnvironmentDns>,
    records: &mut Vec<DnsRecordStatus>,
) -> ApiResult<()> {
    let (app, env) = (deployment.application_id, deployment.environment.as_str());
    let entry = |action: &'static str, details: serde_json::Value| {
        AuditEntry::new(actor, action, format!("application:{app}"))
            .org(org)
            .tenant(tenant)
            .after(details)
    };
    match declared {
        Some(declared) => {
            let provider = state
                .acme
                .dns_providers(tenant)
                .await?
                .into_iter()
                .find(|p| p.name == declared.provider);
            let Some(provider) = provider else {
                records.push(status(
                    "",
                    "",
                    "conflict",
                    Some(format!(
                        "environments.{env}.dns.provider: this tenant has no DNS provider named {}",
                        declared.provider
                    )),
                ));
                return Ok(());
            };
            state
                .hosting
                .set_dns_binding(
                    app,
                    env,
                    Some((provider.id, declared.zone.as_str(), "manifest")),
                    entry(
                        "application.dns_binding.set",
                        serde_json::json!({"environment": env, "provider_id": provider.id,
                            "zone": declared.zone, "source": "manifest"}),
                    ),
                )
                .await?;
        }
        None => {
            let current = state.hosting.dns_binding(app, env).await?;
            if current.is_some_and(|b| b.source == "manifest") {
                state
                    .hosting
                    .set_dns_binding(
                        app,
                        env,
                        None,
                        entry(
                            "application.dns_binding.delete",
                            serde_json::json!({"environment": env, "source": "manifest"}),
                        ),
                    )
                    .await?;
            }
        }
    }
    Ok(())
}

/// Publishes the hosts of a live deployment through its environment's binding and stores the
/// deployment's DNS status (ADR-0165 §3). Environments the deployed manifest no longer has lose
/// their binding and records. `None` for deployments without a binding and records (previews
/// included).
///
/// # Errors
///
/// Store failures only; provider failures are part of the status.
#[allow(clippy::too_many_lines)]
pub(crate) async fn sync_deployment(
    state: &AppState,
    deployment: &AppDeployment,
    actor: Option<Uuid>,
) -> ApiResult<Option<DeploymentDnsStatus>> {
    let tenant = deployment.tenant_id;
    let org = state
        .store
        .tenant(tenant)
        .await?
        .ok_or_else(ApiError::not_found)?
        .organization_id;
    let Ok(manifest) = opngw_core::manifest::parse(&deployment.manifest) else {
        return Ok(None);
    };
    let env = deployment.environment.as_str();
    // Previews (`<base>-pr-<n>`) are not environments of the manifest: never published.
    let Some(environment) = manifest.environments.iter().find(|e| e.name == env) else {
        return Ok(None);
    };
    let who = (org, tenant, actor);
    let mut records = Vec::new();
    apply_declared(
        state,
        who,
        deployment,
        environment.dns.as_ref(),
        &mut records,
    )
    .await?;
    let binding = state
        .hosting
        .dns_binding(deployment.application_id, env)
        .await?;
    let hosts = route_hosts(&manifest, env);
    let synced = run(
        state,
        who,
        purpose(deployment.application_id, env),
        binding.as_ref(),
        &hosts,
    )
    .await?;
    let names: Vec<&str> = manifest
        .environments
        .iter()
        .map(|e| e.name.as_str())
        .collect();
    if let Err(err) = withdraw_removed(state, who, deployment.application_id, &names).await {
        tracing::warn!(application = %deployment.application_id, error = err.message(),
            "DNS records of removed environments not withdrawn");
    }
    if synced.is_none() && records.is_empty() {
        return Ok(None);
    }
    records.extend(synced.unwrap_or_default());
    let status = DeploymentDnsStatus {
        state: overall(&records).to_owned(),
        records,
        synced_at: clock::format(clock::now()),
    };
    state
        .hosting
        .set_deployment_dns_status(deployment.id, &status)
        .await?;
    Ok(Some(status))
}

/// Removes the bindings and records of environments of `application` that are not in
/// `environments` (deleted from the manifest), or of every environment when it is empty.
async fn withdraw_removed(
    state: &AppState,
    (org, tenant, actor): (Uuid, Uuid, Option<Uuid>),
    application: Uuid,
    environments: &[&str],
) -> ApiResult<()> {
    let prefix = purpose(application, "");
    let mut gone: BTreeSet<String> = state
        .acme
        .managed_dns_records(tenant)
        .await?
        .into_iter()
        .filter_map(|r| r.purpose?.strip_prefix(&prefix).map(str::to_owned))
        .collect();
    let bindings = state.hosting.dns_bindings(application).await?;
    gone.extend(bindings.iter().map(|b| b.environment.clone()));
    gone.retain(|env| !environments.contains(&env.as_str()));
    for env in gone {
        if bindings.iter().any(|b| b.environment == env) {
            let entry = AuditEntry::new(
                actor,
                "application.dns_binding.delete",
                format!("application:{application}"),
            )
            .org(org)
            .tenant(tenant)
            .after(serde_json::json!({"environment": env, "reason": "environment removed"}));
            state
                .hosting
                .set_dns_binding(application, &env, None, entry)
                .await?;
        }
        if let Some(records) = run(
            state,
            (org, tenant, actor),
            purpose(application, &env),
            None,
            &[],
        )
        .await?
        {
            tracing::info!(%application, environment = %env, state = overall(&records),
                "DNS records of a removed environment withdrawn");
        }
    }
    Ok(())
}

/// Runs [`sync_deployment`] off the request path, after a deployment went live; a failure is
/// logged and never touches the deployment.
pub(crate) fn spawn_sync(state: Arc<AppState>, deployment: AppDeployment) {
    tokio::spawn(async move {
        match sync_deployment(&state, &deployment, None).await {
            Ok(Some(status)) => {
                tracing::info!(deployment = %deployment.id, state = %status.state, "DNS synced");
            }
            Ok(None) => {}
            Err(err) => tracing::warn!(deployment = %deployment.id, error = err.message(),
                "DNS sync failed"),
        }
    });
}

/// After a binding changed through the API: syncs the environment's live deployment, or without
/// one withdraws what the environment still owns. Off the request path.
fn spawn_environment_sync(
    state: Arc<AppState>,
    who: (Uuid, Uuid, Option<Uuid>),
    application: Uuid,
    environment: String,
) {
    tokio::spawn(async move {
        let result = match state
            .hosting
            .live_app_deployment(application, &environment)
            .await
        {
            Ok(Some(live)) => sync_deployment(&state, &live, who.2).await.map(|_| ()),
            Ok(None) => run(&state, who, purpose(application, &environment), None, &[])
                .await
                .map(|_| ()),
            Err(err) => Err(err.into()),
        };
        if let Err(err) = result {
            tracing::warn!(%application, environment = %environment, error = err.message(),
                "DNS sync failed");
        }
    });
}

/// After an application was deleted: withdraws the records of all its environments, off the
/// request path.
pub(crate) fn spawn_withdraw_application(
    state: Arc<AppState>,
    who: (Uuid, Uuid, Option<Uuid>),
    application: Uuid,
) {
    tokio::spawn(async move {
        if let Err(err) = withdraw_removed(&state, who, application, &[]).await {
            tracing::warn!(%application, error = err.message(),
                "DNS records of a deleted application not withdrawn");
        }
    });
}

// ---------------------------------------------------------------------------------- API

/// `Some(value)` for a present field, `null` included (`Some(None)`); absent stays `None`.
#[allow(clippy::option_option)]
fn present<'de, D, T>(deserializer: D) -> Result<Option<Option<T>>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(deserializer).map(Some)
}

/// The DNS binding of an environment (ADR-0165 §3).
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct DnsBindingInput {
    /// Name (or id) of a DNS provider of the tenant that manages records.
    pub provider: String,
    /// The zone the environment's hosts lie in, e.g. `example.com`.
    pub zone: String,
}

/// Settings of an application environment.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct EnvironmentPatch {
    /// The deployment DNS binding: an object sets it, `null` removes it, leaving it out keeps it.
    /// Refused (`409`) while `opngw.yaml` declares `environments.<env>.dns`.
    #[allow(clippy::option_option)]
    #[serde(default, deserialize_with = "present")]
    #[schema(value_type = Option<DnsBindingInput>)]
    pub dns: Option<Option<DnsBindingInput>>,
}

/// The DNS binding of an environment.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct DnsBindingView {
    pub provider_id: Uuid,
    /// The provider's name.
    pub provider: String,
    pub zone: String,
    /// `manifest` (`environments.<env>.dns` in opngw.yaml) or `api`.
    pub source: String,
}

/// An environment's settings.
#[derive(Debug, Serialize, ToSchema)]
pub struct EnvironmentSettingsView {
    pub name: String,
    pub dns: Option<DnsBindingView>,
}

/// Checks the `environments.<env>.dns` of a manifest before it is stored: the operator publishes
/// DNS at all, and each named provider is one of the tenant's that manages records.
///
/// # Errors
///
/// `422` with the manifest path for a missing target or an unknown provider.
pub(super) async fn check_manifest(
    state: &AppState,
    tenant: Uuid,
    manifest: &opngw_core::manifest::Manifest,
) -> ApiResult<()> {
    let declared: Vec<_> = manifest
        .environments
        .iter()
        .filter_map(|e| e.dns.as_ref().map(|dns| (e.name.as_str(), dns)))
        .collect();
    if declared.is_empty() {
        return Ok(());
    }
    let unprocessable = |message: String| {
        ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_dns_binding",
            message,
        )
    };
    if Target::of(state.hosting_config.as_ref()).is_none() {
        return Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "dns_target_missing",
            "environments.*.dns: the operator has set no [hosting] dns_target or dns_addresses, \
             so there is nothing to publish",
        ));
    }
    let providers = state.acme.dns_providers(tenant).await?;
    for (env, dns) in declared {
        match providers.iter().find(|p| p.name == dns.provider) {
            None => {
                return Err(unprocessable(format!(
                    "environments.{env}.dns.provider: this tenant has no DNS provider named {}",
                    dns.provider
                )));
            }
            Some(p) if !dns::manages_records(&p.kind) => {
                return Err(unprocessable(format!(
                    "environments.{env}.dns.provider: {} cannot manage records",
                    dns.provider
                )));
            }
            Some(_) => {}
        }
    }
    Ok(())
}

/// The DNS bindings of an application by environment, with their providers' names.
pub(super) async fn binding_views(
    state: &AppState,
    tenant: Uuid,
    application: Uuid,
) -> ApiResult<HashMap<String, DnsBindingView>> {
    let bindings = state.hosting.dns_bindings(application).await?;
    if bindings.is_empty() {
        return Ok(HashMap::new());
    }
    let names: HashMap<Uuid, String> = state
        .acme
        .dns_providers(tenant)
        .await?
        .into_iter()
        .map(|p| (p.id, p.name))
        .collect();
    Ok(bindings
        .into_iter()
        .map(|b| {
            let view = DnsBindingView {
                provider_id: b.dns_provider_id,
                provider: names.get(&b.dns_provider_id).cloned().unwrap_or_default(),
                zone: b.zone,
                source: b.source,
            };
            (b.environment, view)
        })
        .collect())
}

/// Changes an environment's settings: its deployment DNS binding (ADR-0165 §3). Setting one
/// publishes the live deployment's hosts, removing one withdraws the records opngw wrote for it;
/// both run in the background and show in the deployment's DNS status.
#[utoipa::path(patch, path = "/api/v1/tenants/{tenant}/applications/{id}/environments/{environment}",
    tag = "applications", request_body = EnvironmentPatch,
    params(("tenant" = Uuid, Path), ("id" = Uuid, Path), ("environment" = String, Path)),
    responses((status = 200, body = EnvironmentSettingsView)))]
#[allow(clippy::too_many_lines)]
pub async fn update_environment(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id, environment)): Path<(Uuid, Uuid, String)>,
    Json(input): Json<EnvironmentPatch>,
) -> ApiResult<Json<EnvironmentSettingsView>> {
    let (org, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigWrite, scope)?;
    let app = super::environments::application(&state, tenant, id).await?;
    let manifest = super::environments::parsed(&app)?;
    let env = manifest
        .environments
        .iter()
        .find(|e| e.name == environment)
        .ok_or_else(ApiError::not_found)?;
    if let Some(dns) = input.dns {
        if env.dns.is_some() {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                "dns_in_manifest",
                format!(
                    "environments.{environment}.dns in opngw.yaml sets this binding; change it there"
                ),
            ));
        }
        let changed = match dns {
            Some(binding) => {
                let unprocessable = |message: &str| {
                    ApiError::new(
                        StatusCode::UNPROCESSABLE_ENTITY,
                        "invalid_dns_binding",
                        message,
                    )
                };
                if env.pull_requests {
                    return Err(unprocessable(
                        "pull request previews are not published in DNS; bind another environment",
                    ));
                }
                if Target::of(state.hosting_config.as_ref()).is_none() {
                    return Err(ApiError::new(
                        StatusCode::UNPROCESSABLE_ENTITY,
                        "dns_target_missing",
                        "the operator has set no [hosting] dns_target or dns_addresses, so there \
                         is nothing to publish",
                    ));
                }
                // Only the tenant's own providers: another tenant's is not found (404).
                let wanted = binding.provider.trim();
                let provider = state
                    .acme
                    .dns_providers(tenant)
                    .await?
                    .into_iter()
                    .find(|p| p.name == wanted || p.id.to_string() == wanted)
                    .ok_or_else(ApiError::not_found)?;
                if !dns::manages_records(&provider.kind) {
                    return Err(unprocessable("this DNS provider cannot manage records"));
                }
                let zone = crate::domains::normalize(&binding.zone)
                    .ok_or_else(|| unprocessable("the zone must be a domain like example.com"))?;
                let entry = audit(
                    &authed,
                    org,
                    tenant,
                    "application.dns_binding.set",
                    format!("application:{id}"),
                )
                .after(serde_json::json!({"environment": environment,
                    "provider_id": provider.id, "zone": zone, "source": "api"}));
                state
                    .hosting
                    .set_dns_binding(
                        id,
                        &environment,
                        Some((provider.id, zone.as_str(), "api")),
                        entry,
                    )
                    .await?
            }
            None => {
                let entry = audit(
                    &authed,
                    org,
                    tenant,
                    "application.dns_binding.delete",
                    format!("application:{id}"),
                )
                .before(serde_json::json!({"environment": environment}));
                state
                    .hosting
                    .set_dns_binding(id, &environment, None, entry)
                    .await?
            }
        };
        if changed {
            spawn_environment_sync(
                Arc::clone(&state),
                (org, tenant, Some(authed.actor.user.id)),
                id,
                environment.clone(),
            );
        }
    }
    let dns = binding_views(&state, tenant, id)
        .await?
        .remove(&environment);
    Ok(Json(EnvironmentSettingsView {
        name: environment,
        dns,
    }))
}

/// Publishes a deployment's hosts in DNS again (ADR-0165 §3) and answers its DNS status: only
/// the environment's live deployment, and only with a DNS binding (or records left to withdraw).
#[utoipa::path(post,
    path = "/api/v1/tenants/{tenant}/applications/{id}/deployments/{deployment}/dns-sync",
    tag = "applications",
    params(("tenant" = Uuid, Path), ("id" = Uuid, Path), ("deployment" = Uuid, Path)),
    responses((status = 200, body = DeploymentDnsStatus)))]
pub async fn dns_sync(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id, deployment)): Path<(Uuid, Uuid, Uuid)>,
) -> ApiResult<Json<DeploymentDnsStatus>> {
    let (_, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigWrite, scope)?;
    super::environments::application(&state, tenant, id).await?;
    let d = state
        .hosting
        .app_deployment(id, deployment)
        .await?
        .ok_or_else(ApiError::not_found)?;
    if d.status != DeploymentStatus::Succeeded {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "not_live",
            "only the environment's live deployment is published in DNS",
        ));
    }
    sync_deployment(&state, &d, Some(authed.actor.user.id))
        .await?
        .map(Json)
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::CONFLICT,
                "no_dns_binding",
                "the environment has no DNS binding",
            )
        })
}

#[cfg(test)]
mod tests;
