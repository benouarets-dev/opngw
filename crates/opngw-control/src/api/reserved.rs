//! Reserved domains (ADR-0113): the installation's own domains (by default the parent domains of
//! its consoles, platform routes and registry) may only be claimed as hosts by organizations a
//! platform administrator marked as platform organizations. Every place a tenant claims a host
//! asks [`check_tenant`] (or [`check_org`] for organization domains); refusals answer
//! `403 reserved_domain`.

use std::collections::BTreeSet;

use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use super::{ApiError, ApiResult, AppState, AppStateRef, Authed};
use crate::audit::AuditEntry;
use crate::domain::{Permission, Scope};

/// Suffixes a list may have at most.
const MAX_SUFFIXES: usize = 50;

/// The registrable-looking parent of a host: the host without its first label when it has three
/// or more (`app.opngw.com` → `opngw.com`), else the host. Loopback names, IP addresses and
/// single labels give nothing.
#[must_use]
pub fn parent_domain(host: &str) -> Option<String> {
    let host = host
        .rsplit_once(':')
        .filter(|(_, port)| !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()))
        .map_or(host, |(h, _)| h)
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if host.parse::<std::net::IpAddr>().is_ok()
        || host.starts_with('[')
        || !host.contains('.')
        || matches!(
            host.rsplit('.').next(),
            Some("localhost" | "local" | "internal" | "test")
        )
    {
        return None;
    }
    let labels: Vec<&str> = host.split('.').collect();
    let keep = if labels.len() >= 3 {
        &labels[1..]
    } else {
        &labels[..]
    };
    let parent = keep.join(".");
    opngw_core::config::normalize_host(&parent).filter(|p| !p.starts_with("*."))
}

/// The default suffixes: the parent domains of the tenant console, the platform routes (the
/// consoles the gateways serve, ADR-0056) and the registry. The same on both surfaces.
#[must_use]
pub fn default_suffixes(state: &AppState) -> Vec<String> {
    let mut hosts: Vec<String> = Vec::new();
    if let Some(host) = url::Url::parse(&state.tenant_origin)
        .ok()
        .and_then(|u| u.host_str().map(str::to_owned))
    {
        hosts.push(host);
    }
    hosts.extend(
        state
            .login
            .upstream
            .platform_routes
            .iter()
            .map(|r| r.host.clone()),
    );
    if let Some(registry) = &state.registry {
        hosts.push(registry.public_host.clone());
    }
    hosts
        .iter()
        .filter_map(|h| parent_domain(h))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

/// The suffixes in force: the stored list, else the defaults.
///
/// # Errors
///
/// Store failure.
pub async fn suffixes(state: &AppState) -> ApiResult<Vec<String>> {
    Ok(match state.store.reserved_suffixes().await? {
        Some(list) => list,
        None => default_suffixes(state),
    })
}

/// The reserved suffix `host` falls under: the suffix itself, a name below it, or a wildcard that
/// covers it (`*.com` covers `opngw.com`).
#[must_use]
pub fn reserved_by<'a>(host: &str, suffixes: &'a [String]) -> Option<&'a str> {
    let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
    let (wildcard, name) = match host.strip_prefix("*.") {
        Some(rest) => (true, rest),
        None => (false, host.as_str()),
    };
    if name.is_empty() {
        return None;
    }
    suffixes
        .iter()
        .find(|suffix| {
            let suffix = suffix.as_str();
            name == suffix
                || name
                    .strip_suffix(suffix)
                    .is_some_and(|rest| rest.ends_with('.'))
                || (wildcard
                    && suffix
                        .strip_suffix(name)
                        .is_some_and(|rest| rest.ends_with('.')))
        })
        .map(String::as_str)
}

/// The error for a reserved host.
#[must_use]
pub fn refusal(host: &str, suffix: &str) -> ApiError {
    ApiError::new(
        StatusCode::FORBIDDEN,
        "reserved_domain",
        format!(
            "{host} is reserved: {suffix} belongs to this installation; only organizations the \
             platform administrators mark as platform organizations may use it"
        ),
    )
}

fn first_reserved<'h>(
    hosts: impl IntoIterator<Item = &'h str>,
    suffixes: &[String],
) -> ApiResult<()> {
    for host in hosts {
        if let Some(suffix) = reserved_by(host, suffixes) {
            return Err(refusal(host.trim(), suffix));
        }
    }
    Ok(())
}

/// Refuses `hosts` that fall under a reserved suffix, unless the tenant's organization is a
/// platform organization.
///
/// # Errors
///
/// `403 reserved_domain`, or a store failure.
pub async fn check_tenant<'h>(
    state: &AppState,
    tenant: Uuid,
    hosts: impl IntoIterator<Item = &'h str>,
) -> ApiResult<()> {
    let hosts: Vec<&str> = hosts.into_iter().filter(|h| !h.trim().is_empty()).collect();
    if hosts.is_empty() {
        return Ok(());
    }
    let suffixes = suffixes(state).await?;
    if suffixes.is_empty() || state.store.tenant_is_platform(tenant).await? {
        return Ok(());
    }
    first_reserved(hosts, &suffixes)
}

/// [`check_tenant`] for hosts of an organization (verified domains).
///
/// # Errors
///
/// `403 reserved_domain`, or a store failure.
pub async fn check_org(state: &AppState, org: Uuid, host: &str) -> ApiResult<()> {
    let suffixes = suffixes(state).await?;
    if suffixes.is_empty() || state.store.org_is_platform(org).await? {
        return Ok(());
    }
    first_reserved([host], &suffixes)
}

/// Every host a manifest claims: its components' route hosts (previews add `pr-<n>-` before
/// them, so they fall under the same suffix) and the sign-in domains of directories it creates.
#[must_use]
pub fn manifest_hosts(manifest: &opngw_core::manifest::Manifest) -> Vec<String> {
    let hosts: Vec<String> = manifest
        .components
        .iter()
        .flat_map(|c| c.routes.iter().map(|r| r.host.clone()))
        .chain(
            manifest
                .resources
                .values()
                .filter_map(|r| r.sign_in.as_ref().and_then(|s| s.domain.clone())),
        )
        .collect();
    // The hosts the environments serve them as (ADR-0137).
    let moved: Vec<String> = manifest
        .environments
        .iter()
        .flat_map(|e| hosts.iter().filter_map(|h| e.host(h)))
        .collect();
    hosts.into_iter().chain(moved).collect()
}

/// [`check_tenant`] for the hosts of a manifest.
///
/// # Errors
///
/// `403 reserved_domain`, or a store failure.
pub async fn check_manifest(
    state: &AppState,
    tenant: Uuid,
    manifest: &opngw_core::manifest::Manifest,
) -> ApiResult<()> {
    let hosts = manifest_hosts(manifest);
    check_tenant(state, tenant, hosts.iter().map(String::as_str)).await
}

// ----------------------------------------------------------------------------- platform API

/// Reserved domains of the installation.
#[derive(Debug, Serialize, ToSchema)]
pub struct ReservedDomains {
    /// Suffixes in force.
    pub suffixes: Vec<String>,
    /// The defaults from the configuration (parent domains of the consoles, platform routes and
    /// registry).
    pub defaults: Vec<String>,
    /// Whether a platform administrator set the list (else the defaults apply).
    pub customized: bool,
    /// Organizations that may use reserved domains.
    pub platform_organizations: Vec<PlatformOrganization>,
    /// Hosts other organizations claim under a reserved suffix (claimed before the suffix was
    /// reserved); nothing is deleted.
    pub violations: Vec<Violation>,
}

/// A platform organization.
#[derive(Debug, Serialize, ToSchema)]
pub struct PlatformOrganization {
    pub organization_id: Uuid,
    /// When it was marked (RFC 3339).
    pub marked_at: String,
}

/// A host claimed under a reserved suffix by an organization that is no platform organization.
#[derive(Debug, Serialize, ToSchema)]
pub struct Violation {
    pub organization_id: Uuid,
    /// `None` for organization domains.
    pub tenant_id: Option<Uuid>,
    /// `route`, `application`, `directory`, `certificate`, `ca_certificate`, `email_domain`,
    /// `dns_zone` or `org_domain`.
    pub kind: &'static str,
    /// The claiming object's id (the domain for `org_domain`).
    pub id: String,
    pub host: String,
    /// The reserved suffix it falls under.
    pub suffix: String,
}

/// New list of reserved suffixes.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ReservedDomainsInput {
    /// Domain suffixes, e.g. `["opngw.com"]`; `null` goes back to the defaults, `[]` reserves
    /// nothing.
    pub suffixes: Option<Vec<String>>,
}

/// Marks or unmarks a platform organization.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct PlatformOrganizationInput {
    /// Whether the organization may use reserved domains.
    pub platform: bool,
}

async fn view(state: &AppState) -> ApiResult<ReservedDomains> {
    let stored = state.store.reserved_suffixes().await?;
    let defaults = default_suffixes(state);
    let suffixes = stored.clone().unwrap_or_else(|| defaults.clone());
    let mut violations = Vec::new();
    for claim in state.store.claimed_hosts().await? {
        let hosts = if claim.kind == "application" {
            opngw_core::manifest::parse(&claim.host)
                .map_or_else(|_| Vec::new(), |m| manifest_hosts(&m))
        } else {
            vec![claim.host.clone()]
        };
        for host in hosts {
            if let Some(suffix) = reserved_by(&host, &suffixes) {
                violations.push(Violation {
                    organization_id: claim.organization_id,
                    tenant_id: claim.tenant_id,
                    kind: claim.kind,
                    id: claim.id.clone(),
                    host,
                    suffix: suffix.to_owned(),
                });
            }
        }
    }
    let platform_organizations = state
        .store
        .platform_organizations()
        .await?
        .into_iter()
        .map(|(organization_id, at)| PlatformOrganization {
            organization_id,
            marked_at: crate::clock::format(at),
        })
        .collect();
    Ok(ReservedDomains {
        suffixes,
        defaults,
        customized: stored.is_some(),
        platform_organizations,
        violations,
    })
}

/// Reserved domain suffixes, the platform organizations and existing violations.
#[utoipa::path(get, path = "/api/v1/platform/reserved-domains", tag = "platform",
    responses((status = 200, body = ReservedDomains)))]
pub async fn get(
    State(state): State<AppStateRef>,
    authed: Authed,
) -> ApiResult<Json<ReservedDomains>> {
    authed.require(Permission::PlatformManage, Scope::Platform)?;
    Ok(Json(view(&state).await?))
}

/// Sets the reserved domain suffixes (`null`: the defaults).
#[utoipa::path(put, path = "/api/v1/platform/reserved-domains", tag = "platform",
    request_body = ReservedDomainsInput,
    responses((status = 200, body = ReservedDomains), (status = 400, body = super::ErrorBody)))]
pub async fn set(
    State(state): State<AppStateRef>,
    authed: Authed,
    Json(input): Json<ReservedDomainsInput>,
) -> ApiResult<Json<ReservedDomains>> {
    authed.require(Permission::PlatformManage, Scope::Platform)?;
    let suffixes = match input.suffixes {
        None => None,
        Some(list) => {
            let mut out = BTreeSet::new();
            for raw in &list {
                let name = raw.trim().trim_end_matches('.').to_ascii_lowercase();
                if name.is_empty() {
                    continue;
                }
                let valid = opngw_core::config::normalize_host(&name)
                    .filter(|n| !n.starts_with("*.") && n.contains('.'));
                let Some(name) = valid else {
                    return Err(ApiError::bad_request(format!(
                        "{raw:?} is no domain (e.g. opngw.com)"
                    )));
                };
                out.insert(name);
            }
            if out.len() > MAX_SUFFIXES {
                return Err(ApiError::bad_request(format!(
                    "at most {MAX_SUFFIXES} reserved domains"
                )));
            }
            Some(out.into_iter().collect::<Vec<_>>())
        }
    };
    let before = state.store.reserved_suffixes().await?;
    let entry = AuditEntry::new(
        Some(authed.actor.user.id),
        "platform.reserved_domains.set",
        "reserved-domains",
    )
    .before(serde_json::json!({ "suffixes": before }))
    .after(serde_json::json!({ "suffixes": suffixes }));
    state
        .store
        .set_reserved_suffixes(suffixes.as_deref(), entry)
        .await?;
    Ok(Json(view(&state).await?))
}

/// Marks an organization as a platform organization (it may use reserved domains), or unmarks it.
#[utoipa::path(put, path = "/api/v1/platform/organizations/{org}/platform", tag = "platform",
    request_body = PlatformOrganizationInput, params(("org" = Uuid, Path)),
    responses((status = 204), (status = 404, body = super::ErrorBody)))]
pub async fn set_platform(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(org): Path<Uuid>,
    Json(input): Json<PlatformOrganizationInput>,
) -> ApiResult<StatusCode> {
    authed.require(Permission::PlatformManage, Scope::Platform)?;
    let before = state.store.org_is_platform(org).await?;
    let entry = AuditEntry::new(
        Some(authed.actor.user.id),
        "organization.platform.set",
        format!("organization:{org}"),
    )
    .org(org)
    .before(serde_json::json!({ "platform": before }))
    .after(serde_json::json!({ "platform": input.platform }));
    state
        .store
        .set_platform_organization(org, input.platform, authed.actor.user.id, entry)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parents_of_installation_hosts() {
        assert_eq!(parent_domain("app.opngw.com").as_deref(), Some("opngw.com"));
        assert_eq!(parent_domain("opngw.com").as_deref(), Some("opngw.com"));
        assert_eq!(
            parent_domain("console.example.co.uk:8443").as_deref(),
            Some("example.co.uk")
        );
        assert_eq!(parent_domain("localhost:3000"), None);
        assert_eq!(parent_domain("127.0.0.1"), None);
        assert_eq!(parent_domain("registry.localhost"), None);
    }

    #[test]
    fn hosts_under_a_suffix_are_reserved() {
        let suffixes = vec!["opngw.com".to_owned()];
        for host in [
            "opngw.com",
            "app.opngw.com",
            "pr-3-shop.opngw.com",
            "*.opngw.com",
            "*.com",
            "OPNGW.COM.",
        ] {
            assert_eq!(reserved_by(host, &suffixes), Some("opngw.com"), "{host}");
        }
        for host in [
            "notopngw.com",
            "opngw.com.evil.example",
            "*.example.com",
            "*.org",
        ] {
            assert_eq!(reserved_by(host, &suffixes), None, "{host}");
        }
    }
}
