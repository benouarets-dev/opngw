//! Which DNS names a tenant may write through its DNS provider (ADR-0115 §2).
//!
//! A provider credential often reaches more than the tenant owns – one LAN DNS server serving
//! `app.lab` for every tenant of an installation, a Cloudflare token for a whole account – so
//! opngw does not let the provider's reach decide. A tenant writes a name only when it owns the
//! name inside opngw:
//!
//! 1. **Anchors.** The tenant's own claims: a route host or a host of one of its applications
//!    (exact, plus service labels `_x.<host>` below it), and – with their whole subtree – a
//!    verified user directory domain, a verified bucket custom domain, a verified email domain, a
//!    hosted DNS zone of the tenant, and a verified domain of its organization.
//! 2. **Closest claim wins.** If another tenant (or, for organization domains, another
//!    organization) holds a claim on the name that is at least as specific as the tenant's best
//!    anchor, the name belongs to that claim and the write is refused: an organization that
//!    verified `example.com` cannot overwrite `shop.example.com` that another tenant verified or
//!    routes.
//! 3. **Verification records.** `_opngw-verification.<host>` TXT is allowed without an anchor when
//!    the value is the tenant's own pending verification token for `<host>` and no foreign claim
//!    covers `<host>` – the record that proves ownership cannot require ownership first.
//!
//! Unverified claims (a pending user directory domain, a bucket domain without its TXT record)
//! own nothing. The provider must also serve the name (its zone), checked by the caller.

use uuid::Uuid;

/// One claim on a host, as the store reports it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Claim {
    /// `route`, `application`, `directory`, `bucket_domain`, `email_domain`, `dns_zone` or
    /// `org_domain`.
    pub kind: &'static str,
    pub organization_id: Uuid,
    /// `None` for organization domains (they belong to the whole organization).
    pub tenant_id: Option<Uuid>,
    /// Lower case, without trailing dot.
    pub host: String,
    /// Whether the claim proves ownership (routes and application hosts always do).
    pub verified: bool,
}

impl Claim {
    /// Whether the claim covers its subtree, not only its host.
    fn subtree(&self) -> bool {
        !matches!(self.kind, "route" | "application")
    }

    fn owned_by(&self, tenant: Uuid, org: Uuid) -> bool {
        match self.tenant_id {
            Some(owner) => owner == tenant,
            None => self.organization_id == org,
        }
    }

    /// Whether the claim covers `name`.
    fn covers(&self, name: &str) -> bool {
        if name == self.host {
            return true;
        }
        let Some(prefix) = name.strip_suffix(&format!(".{}", self.host)) else {
            return false;
        };
        // Exact claims (routes) still own their service labels (`_acme-challenge.<host>`).
        self.subtree() || prefix.split('.').all(|label| label.starts_with('_'))
    }

    /// Specificity: the number of labels of the claimed host.
    fn depth(&self) -> usize {
        self.host.split('.').count()
    }
}

/// Why a name may be written, for the audit log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Grant {
    /// Covered by the tenant's own claim of `kind` on `host`.
    Owned { kind: &'static str, host: String },
    /// The tenant's own pending verification record (rule 3).
    Verification,
}

/// Decides whether `tenant` (in `org`) may write records at `name` (rules 1 and 2).
///
/// # Errors
///
/// Returns the message for the API when the name is not the tenant's.
pub fn check(tenant: Uuid, org: Uuid, name: &str, claims: &[Claim]) -> Result<Grant, String> {
    // A wildcard belongs to whoever owns the name it stands under.
    let name = name.strip_prefix("*.").unwrap_or(name);
    let best = claims
        .iter()
        .filter(|c| c.verified && c.owned_by(tenant, org) && c.covers(name))
        .max_by_key(|c| c.depth())
        .ok_or_else(|| {
            format!(
                "{name} is not a name this tenant owns: use a route or application host, or a \
                 verified domain (organization, user directory, bucket or email domain)"
            )
        })?;
    if let Some(foreign) = claims.iter().find(|c| {
        c.verified && !c.owned_by(tenant, org) && c.covers(name) && c.depth() >= best.depth()
    }) {
        return Err(format!(
            "{name} belongs to another tenant ({} {})",
            foreign.kind.replace('_', " "),
            foreign.host
        ));
    }
    Ok(Grant::Owned {
        kind: best.kind,
        host: best.host.clone(),
    })
}

/// Rule 3: may `tenant` publish its pending verification record for `host`? The caller has
/// checked that the value is the tenant's own token for `host`.
///
/// # Errors
///
/// Returns the message for the API when another tenant's claim covers `host`.
pub fn check_verification(
    tenant: Uuid,
    org: Uuid,
    host: &str,
    claims: &[Claim],
) -> Result<Grant, String> {
    let name = format!("{}.{host}", crate::domains::RECORD_LABEL);
    if let Ok(grant) = check(tenant, org, &name, claims) {
        return Ok(grant);
    }
    if let Some(foreign) = claims
        .iter()
        .find(|c| c.verified && !c.owned_by(tenant, org) && c.covers(host))
    {
        return Err(format!(
            "{host} belongs to another tenant ({} {})",
            foreign.kind.replace('_', " "),
            foreign.host
        ));
    }
    Ok(Grant::Verification)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn claim(kind: &'static str, org: Uuid, tenant: Option<Uuid>, host: &str) -> Claim {
        Claim {
            kind,
            organization_id: org,
            tenant_id: tenant,
            host: host.into(),
            verified: true,
        }
    }

    #[test]
    fn owned_names_and_the_closest_claim() {
        let (org, other_org) = (Uuid::now_v7(), Uuid::now_v7());
        let (t1, t2, t3) = (Uuid::now_v7(), Uuid::now_v7(), Uuid::now_v7());
        let claims = vec![
            claim("org_domain", org, None, "example.com"),
            claim("route", org, Some(t2), "api.example.com"),
            claim("bucket_domain", other_org, Some(t3), "cdn.example.com"),
            claim("route", org, Some(t1), "www.other.net"),
            Claim {
                verified: false,
                ..claim("directory", other_org, Some(t3), "id.example.com")
            },
        ];
        // The organization's verified domain anchors its subtree for each of its tenants.
        assert!(check(t1, org, "example.com", &claims).is_ok());
        assert!(check(t1, org, "_dmarc.example.com", &claims).is_ok());
        assert!(check(t1, org, "*.example.com", &claims).is_ok());
        // An unverified foreign claim owns nothing.
        assert!(check(t1, org, "id.example.com", &claims).is_ok());
        // Another tenant's route, even in the same organization, is closer.
        assert!(check(t1, org, "api.example.com", &claims).is_err());
        assert!(check(t2, org, "api.example.com", &claims).is_ok());
        assert!(check(t2, org, "_acme-challenge.api.example.com", &claims).is_ok());
        assert!(
            check(t2, org, "x.api.example.com", &claims).is_ok(),
            "org domain"
        );
        // Another organization's verified bucket domain.
        assert!(check(t1, org, "cdn.example.com", &claims).is_err());
        assert!(check(t1, org, "a.cdn.example.com", &claims).is_err());
        assert!(check(t3, other_org, "cdn.example.com", &claims).is_ok());
        assert!(check(t3, other_org, "example.com", &claims).is_err());
        // A route anchors its exact host and service labels only.
        assert!(check(t1, org, "www.other.net", &claims).is_ok());
        assert!(check(t1, org, "_x._tcp.www.other.net", &claims).is_ok());
        assert!(check(t1, org, "sub.www.other.net", &claims).is_err());
        assert!(check(t1, org, "other.net", &claims).is_err());
    }

    #[test]
    fn verification_records_need_no_anchor_but_respect_foreign_claims() {
        let (org, other_org) = (Uuid::now_v7(), Uuid::now_v7());
        let (t1, t2) = (Uuid::now_v7(), Uuid::now_v7());
        let claims = vec![
            claim("org_domain", other_org, None, "taken.example"),
            claim("route", org, Some(t1), "app.lab"),
        ];
        assert_eq!(
            check_verification(t1, org, "manduo.app.lab", &claims),
            Ok(Grant::Verification)
        );
        assert!(check_verification(t1, org, "shop.taken.example", &claims).is_err());
        assert!(check_verification(t2, org, "free.example", &claims).is_ok());
        // Another tenant's exact route covers its own host.
        assert!(check_verification(t2, org, "app.lab", &claims).is_err());
    }
}
