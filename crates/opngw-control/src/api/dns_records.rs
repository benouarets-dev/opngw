//! Records of every type through a tenant's DNS provider, and domain verification records opngw
//! publishes itself (ADR-0115).
//!
//! The records API (`…/dns-providers/{id}/records`, `…/managed-dns-records`) takes A, AAAA,
//! CNAME, TXT, MX, SRV, CAA and NS (`dns::rdata`) at names the tenant owns (`dns::ownership`).
//! Verification records (`_opngw-verification.<host>` TXT) of user directory domains,
//! organization domains and bucket custom domains go through the same path: when one of the
//! tenant's providers serves the zone, opngw creates the record when the claim is added or
//! verified, and [`run`] verifies the claim once the record resolves.

use std::sync::Arc;

use axum::http::StatusCode;
use time::Duration;
use tokio::sync::watch;
use uuid::Uuid;

use super::acme::{DnsRecordPreviewRequest, ManagedDnsRecordView, record_provider};
use super::{ApiError, ApiResult, AppState};
use crate::audit::AuditEntry;
use crate::clock;
use crate::dns::{self, ownership, rdata};
use crate::store::ManagedDnsRecord;

/// How long [`run`] keeps checking a verification record opngw published.
const VERIFY_WINDOW: Duration = Duration::hours(24);
/// Pause between two passes of [`run`].
const PASS: std::time::Duration = std::time::Duration::from_secs(30);

/// Every claim that can own DNS names, applications expanded to their hosts.
pub(super) async fn name_claims(state: &AppState) -> ApiResult<Vec<ownership::Claim>> {
    let mut claims = Vec::new();
    for (claim, verified) in state.store.dns_name_claims().await? {
        let hosts = if claim.kind == "application" {
            opngw_core::manifest::parse(&claim.host)
                .map_or_else(|_| Vec::new(), |m| super::reserved::manifest_hosts(&m))
        } else {
            vec![claim.host.clone()]
        };
        for host in hosts {
            let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
            if host.is_empty() {
                continue;
            }
            claims.push(ownership::Claim {
                kind: claim.kind,
                organization_id: claim.organization_id,
                tenant_id: claim.tenant_id,
                host,
                verified,
            });
        }
    }
    Ok(claims)
}

/// A verification record opngw asks the tenant for and has not found yet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Pending {
    /// The claimed host.
    pub host: String,
    /// `_opngw-verification.<host>`.
    pub name: String,
    /// `opngw-verification=<token>`.
    pub value: String,
    /// `verification:<claim>` (ADR-0115), stored with the managed record.
    pub purpose: String,
}

impl Pending {
    pub(crate) fn realm(realm: &crate::realm::Realm) -> Self {
        Self {
            host: realm.domain.clone(),
            name: realm.record_name.clone(),
            value: realm.record_value.clone(),
            purpose: format!("verification:realm:{}", realm.id),
        }
    }

    pub(crate) fn org_domain(org: Uuid, domain: &str, token: &str) -> Self {
        Self {
            host: domain.to_owned(),
            name: crate::domains::record_name(domain),
            value: crate::domains::record_value(token),
            purpose: format!("verification:org_domain:{org}/{domain}"),
        }
    }

    pub(crate) fn bucket_domain(domain: &crate::store::BucketDomain) -> Self {
        Self {
            host: domain.host.clone(),
            name: crate::domains::record_name(&domain.host),
            value: crate::domains::record_value(&domain.token),
            purpose: format!(
                "verification:bucket_domain:{}/{}",
                domain.bucket_id, domain.host
            ),
        }
    }
}

/// The tenant's (and its organization's) pending verification records.
async fn pending_verifications(
    state: &AppState,
    tenant: Uuid,
    org: Uuid,
) -> ApiResult<Vec<Pending>> {
    let mut pending: Vec<Pending> = state
        .realms
        .realms(tenant)
        .await?
        .iter()
        .filter(|realm| realm.domain_verified_at.is_none())
        .map(Pending::realm)
        .collect();
    for domain in state.store.org_domains(org).await? {
        if domain.verified_at.is_none() {
            let token = state.store.domain_token(org, &domain.domain).await?;
            pending.push(Pending::org_domain(org, &domain.domain, &token));
        }
    }
    let (buckets, _) = state.storage.storage_buckets(tenant, "", 0, 1000).await?;
    for bucket in buckets {
        for domain in state.storage.bucket_domains(bucket.id).await? {
            if domain.verified_at.is_none() {
                pending.push(Pending::bucket_domain(&domain));
            }
        }
    }
    Ok(pending)
}

/// A checked record: its name, value and why opngw owns it.
pub(super) struct Checked {
    pub name: String,
    pub value: rdata::Value,
    pub purpose: String,
}

/// Checks a record of the records API: the name and content per type, and that the tenant owns
/// the name (`dns::ownership`), or that it is the tenant's own pending verification record.
pub(super) async fn check_record(
    state: &AppState,
    tenant: Uuid,
    org: Uuid,
    input: &DnsRecordPreviewRequest,
) -> ApiResult<Checked> {
    let kind = input.kind.trim().to_ascii_uppercase();
    let name = rdata::normalize_name(&input.name).map_err(ApiError::bad_request)?;
    rdata::check_name(&kind, &name).map_err(ApiError::bad_request)?;
    let value = rdata::parse(&kind, &input.content).map_err(ApiError::bad_request)?;
    let claims = name_claims(state).await?;
    let owned = ownership::check(tenant, org, &name, &claims);
    if owned.is_ok() {
        return Ok(Checked {
            name,
            value,
            purpose: "record".into(),
        });
    }
    if let rdata::Value::Txt(text) = &value
        && let Some(pending) = pending_verifications(state, tenant, org)
            .await?
            .into_iter()
            .find(|p| p.name == name && p.value == *text)
    {
        ownership::check_verification(tenant, org, &pending.host, &claims)
            .map_err(|e| ApiError::new(StatusCode::FORBIDDEN, "dns_name_not_owned", e))?;
        return Ok(Checked {
            name,
            value,
            purpose: pending.purpose,
        });
    }
    Err(ApiError::new(
        StatusCode::FORBIDDEN,
        "dns_name_not_owned",
        owned.err().unwrap_or_default(),
    ))
}

/// Refuses records the provider cannot take: a name outside its zones, NS at a zone's apex.
pub(super) async fn check_zone(
    provider: &dns::Provider,
    client: &dns::Client,
    name: &str,
    kind: &str,
) -> ApiResult<String> {
    let zone = provider.zone_for_name(client, name).await.map_err(|_| {
        ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "dns_zone_not_found",
            format!("the DNS provider serves no zone for {name}"),
        )
    })?;
    // Technitium's zone ID is the zone name; Cloudflare's an opaque ID, its apex check is the
    // provider's own (it refuses apex NS records).
    if kind == "NS" && zone.eq_ignore_ascii_case(name) {
        return Err(ApiError::bad_request(
            "the NS records of a zone's apex belong to the DNS provider",
        ));
    }
    Ok(zone)
}

/// Creates one managed record (a pending intent first, then the provider write with opngw's
/// marker), or returns the existing one with the same value.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub(super) async fn create_record(
    state: &AppState,
    tenant: Uuid,
    org: Uuid,
    actor: Option<Uuid>,
    provider_id: Uuid,
    provider: &dns::Provider,
    checked: &Checked,
) -> ApiResult<(StatusCode, ManagedDnsRecordView)> {
    let client = dns::Client::default();
    let (name, kind, content) = (
        checked.name.as_str(),
        checked.value.kind(),
        checked.value.canonical(),
    );
    let set = rdata::is_set_kind(kind);
    let existing = state
        .acme
        .managed_dns_records(tenant)
        .await?
        .into_iter()
        .find(|record| {
            record.dns_provider_id == provider_id
                && record.name == name
                && record.kind == kind
                && (!set || record.content == content)
        });
    if existing
        .as_ref()
        .is_some_and(|record| record.content != content)
    {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "conflict",
            "the managed DNS value differs",
        ));
    }
    if let Some(record) = existing.as_ref().filter(|record| record.state == "active") {
        return Ok((StatusCode::OK, record.clone().into()));
    }
    check_zone(provider, &client, name, kind).await?;
    let current = provider.records_at(&client, name).await.map_err(|_| {
        ApiError::unavailable("cannot read DNS records; check provider token and zone")
    })?;
    if existing.is_none()
        && dns::preview_action_in(kind, &content, &current, true) != dns::PreviewAction::Create
    {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "conflict",
            "an unowned DNS record already exists",
        ));
    }
    let reserved = state
        .acme
        .reserve_managed_dns_record(
            &ManagedDnsRecord {
                id: Uuid::now_v7(),
                tenant_id: tenant,
                dns_provider_id: provider_id,
                name: name.to_owned(),
                kind: kind.to_owned(),
                content: content.clone(),
                state: "pending".into(),
                remote_zone_id: None,
                remote_record_id: None,
                pending_action: None,
                pending_content: None,
                created_at: clock::now(),
                purpose: Some(checked.purpose.clone()),
            },
            AuditEntry::new(actor, "managed_dns.reserve", format!("dns:{name}:{kind}"))
                .org(org)
                .tenant(tenant)
                .after(serde_json::json!({"provider_id": provider_id, "name": name,
                    "kind": kind, "purpose": checked.purpose})),
        )
        .await?;
    if reserved.state == "active" {
        return Ok((StatusCode::OK, reserved.into()));
    }
    let (zone_id, remote_id) = provider
        .ensure_record(&client, name, &checked.value, reserved.id)
        .await
        .map_err(|_| {
            ApiError::unavailable(
                "could not create or recover the managed DNS record; retry safely",
            )
        })?;
    state
        .acme
        .activate_managed_dns_record(
            reserved.id,
            &zone_id,
            &remote_id,
            AuditEntry::new(
                actor,
                "managed_dns.activate",
                format!("managed_dns:{}", reserved.id),
            )
            .org(org)
            .tenant(tenant)
            .after(serde_json::json!({"provider_id": provider_id, "name": name,
                "kind": kind, "record_id": remote_id})),
        )
        .await?;
    Ok((
        StatusCode::CREATED,
        ManagedDnsRecordView {
            state: "active".into(),
            ..reserved.into()
        },
    ))
}

/// What happened to a verification record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum AutoDns {
    /// The record exists through this provider (created now or before).
    Published { provider: String },
    /// No provider of the tenant serves the zone: the manual path applies.
    NoProvider,
    /// A provider serves the zone, but the record could not be written.
    Failed(String),
}

impl AutoDns {
    /// A sentence for the API answer when the TXT record does not resolve yet.
    pub(crate) fn note(&self) -> String {
        match self {
            Self::Published { provider } => format!(
                "; opngw published it through the DNS provider {provider} and verifies the \
                 domain automatically once it resolves"
            ),
            Self::NoProvider => String::new(),
            Self::Failed(reason) => format!("; publishing it automatically failed: {reason}"),
        }
    }
}

/// Publishes a pending verification record through the first of the tenant's DNS providers that
/// serves its zone (ADR-0115 §3). Never fails the caller: the manual path stays.
pub(crate) async fn publish_verification(
    state: &AppState,
    tenant: Uuid,
    org: Uuid,
    actor: Option<Uuid>,
    pending: &Pending,
) -> AutoDns {
    match publish_inner(state, tenant, org, actor, pending).await {
        Ok(outcome) => outcome,
        Err(error) => {
            tracing::info!(
                name = pending.name,
                error = error.message(),
                "automatic verification record failed"
            );
            AutoDns::Failed(error.message().to_owned())
        }
    }
}

async fn publish_inner(
    state: &AppState,
    tenant: Uuid,
    org: Uuid,
    actor: Option<Uuid>,
    pending: &Pending,
) -> ApiResult<AutoDns> {
    let client = dns::Client::default();
    let mut providers = state
        .acme
        .dns_providers(tenant)
        .await?
        .into_iter()
        .filter(|p| dns::manages_records(&p.kind))
        .collect::<Vec<_>>();
    providers.sort_by_key(|p| p.created_at);
    for record in providers {
        let Ok(provider) = record_provider(state, tenant, record.id).await else {
            continue;
        };
        if provider
            .zone_for_name(&client, &pending.name)
            .await
            .is_err()
        {
            continue;
        }
        let claims = name_claims(state).await?;
        ownership::check_verification(tenant, org, &pending.host, &claims)
            .map_err(|e| ApiError::new(StatusCode::FORBIDDEN, "dns_name_not_owned", e))?;
        let checked = Checked {
            name: pending.name.clone(),
            value: rdata::Value::Txt(pending.value.clone()),
            purpose: pending.purpose.clone(),
        };
        create_record(state, tenant, org, actor, record.id, &provider, &checked).await?;
        return Ok(AutoDns::Published {
            provider: record.name,
        });
    }
    Ok(AutoDns::NoProvider)
}

/// Whether the TXT record `name` = `value` resolves.
///
/// # Errors
///
/// `503` when the lookup itself fails.
pub(crate) async fn txt_found(state: &AppState, name: &str, value: &str) -> ApiResult<bool> {
    let found = state.dns.txt(name).await.map_err(|e| {
        tracing::info!(name, error = e, "domain verification lookup failed");
        ApiError::unavailable(format!("DNS lookup of {name} failed"))
    })?;
    Ok(found.iter().any(|txt| txt.trim() == value))
}

/// Verifies the claims whose verification records opngw published (ADR-0115 §3), every
/// [`PASS`], for [`VERIFY_WINDOW`] after the record was created.
pub async fn run(state: Arc<AppState>, mut stop: watch::Receiver<bool>) {
    loop {
        if let Err(error) = pass(&state).await {
            tracing::warn!(
                error = error.message(),
                "automatic domain verification pass failed"
            );
        }
        tokio::select! {
            () = tokio::time::sleep(PASS) => {}
            _ = stop.changed() => return,
        }
    }
}

/// One pass over the published verification records.
pub(crate) async fn pass(state: &AppState) -> ApiResult<usize> {
    let mut verified = 0;
    for record in state
        .acme
        .verification_dns_records(clock::now() - VERIFY_WINDOW)
        .await?
    {
        let Some(purpose) = record.purpose.as_deref() else {
            continue;
        };
        let Some(tenant) = state.store.tenant(record.tenant_id).await? else {
            continue;
        };
        let org = tenant.organization_id;
        let done = match purpose.strip_prefix("verification:") {
            Some(claim) => verify_claim(state, org, record.tenant_id, claim, &record).await,
            None => Ok(false),
        };
        match done {
            Ok(true) => verified += 1,
            Ok(false) => {}
            Err(error) => {
                tracing::info!(
                    name = record.name,
                    error = error.message(),
                    "automatic domain verification failed"
                );
            }
        }
    }
    Ok(verified)
}

/// Verifies one claim if its record resolves; `Ok(true)` when it became verified now.
#[allow(clippy::too_many_lines)]
async fn verify_claim(
    state: &AppState,
    org: Uuid,
    tenant: Uuid,
    claim: &str,
    record: &ManagedDnsRecord,
) -> ApiResult<bool> {
    let audit = |action: &'static str, target: String| {
        AuditEntry::new(None, action, target)
            .org(org)
            .tenant(tenant)
            .after(serde_json::json!({"automatic": true, "managed_dns_record": record.id}))
    };
    if let Some(id) = claim.strip_prefix("realm:") {
        let Ok(id) = id.parse::<Uuid>() else {
            return Ok(false);
        };
        let Some(realm) = state
            .realms
            .realm(id)
            .await?
            .filter(|r| r.tenant_id == tenant && r.domain_verified_at.is_none())
        else {
            return Ok(false);
        };
        if realm.record_value != record.content
            || !txt_found(state, &realm.record_name, &realm.record_value).await?
        {
            return Ok(false);
        }
        super::realms::confirm_domain(
            state,
            &realm,
            audit("realm.verify_domain", format!("realm:{id}")),
        )
        .await?;
        return Ok(true);
    }
    if let Some(rest) = claim.strip_prefix("org_domain:") {
        let Some((claim_org, domain)) = rest.split_once('/') else {
            return Ok(false);
        };
        if claim_org.parse::<Uuid>().ok() != Some(org) {
            return Ok(false);
        }
        let Some(current) = state
            .store
            .org_domains(org)
            .await?
            .into_iter()
            .find(|d| d.domain == domain && d.verified_at.is_none())
        else {
            return Ok(false);
        };
        if current.record_value != record.content
            || !txt_found(state, &current.record_name, &current.record_value).await?
        {
            return Ok(false);
        }
        super::domains::confirm(
            state,
            org,
            domain,
            AuditEntry::new(None, "domain.verify", format!("domain:{domain}"))
                .org(org)
                .after(serde_json::json!({"automatic": true, "managed_dns_record": record.id})),
        )
        .await?;
        return Ok(true);
    }
    if let Some(rest) = claim.strip_prefix("bucket_domain:") {
        let Some((bucket, host)) = rest.split_once('/') else {
            return Ok(false);
        };
        let Ok(bucket) = bucket.parse::<Uuid>() else {
            return Ok(false);
        };
        let Some(mut domain) = state
            .storage
            .bucket_domains(bucket)
            .await?
            .into_iter()
            .find(|d| d.host == host && d.verified_at.is_none())
        else {
            return Ok(false);
        };
        let pending = Pending::bucket_domain(&domain);
        if pending.value != record.content
            || !txt_found(state, &pending.name, &pending.value).await?
        {
            return Ok(false);
        }
        domain.verified_at = Some(clock::now());
        state
            .storage
            .update_bucket_domain(
                &domain,
                audit(
                    "storage.bucket.domain.verify",
                    format!("bucket_domain:{host}"),
                ),
            )
            .await?;
        state.storage_hub.notify();
        super::config::republish(state, None).await?;
        return Ok(true);
    }
    Ok(false)
}
