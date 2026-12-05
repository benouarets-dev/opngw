//! Public buckets (ADR-0127): managed URLs and custom domains served by the gateways. The
//! snapshot routes the hosts ([`crate::gateway`]), storage nodes receive each public bucket's
//! read key ([`crate::storage::opened`]), gateways fetch its secret through the sync API
//! ([`gateway_secret`]), and this module requests the certificates.

use std::collections::BTreeSet;

use uuid::Uuid;

use crate::api::AppState;
use crate::store::{Challenge, PublicCert};

/// Host of a bucket's managed URL: the bucket id as 32 hex digits under `domain`.
#[must_use]
pub fn managed_host(bucket: Uuid, domain: &str) -> String {
    format!("{}.{domain}", bucket.simple())
}

/// The secret of a public bucket's read key for a gateway, by the secret id of its route
/// ([`crate::storage::public_secret_id`]). `None` unless the bucket is public now.
///
/// # Errors
///
/// The store or the vault failed.
pub async fn gateway_secret(state: &AppState, secret_id: &str) -> Result<Option<String>, String> {
    if secret_id.len() != 32 {
        return Ok(None);
    }
    let Ok(id) = Uuid::try_parse(secret_id) else {
        return Ok(None);
    };
    let Some(vault) = state.vault.as_deref() else {
        return Ok(None);
    };
    if state
        .storage
        .public_bucket(id)
        .await
        .map_err(|e| e.to_string())?
        .is_none()
    {
        return Ok(None);
    }
    crate::storage::public_secret(state.storage.as_ref(), vault, id)
        .await
        .map(Some)
}

/// Every host the gateways serve for public buckets, with its tenant (`None` for managed URLs,
/// which belong to the installation).
async fn public_hosts(state: &AppState) -> Result<BTreeSet<(Option<Uuid>, String)>, String> {
    let mut hosts = BTreeSet::new();
    let Some(config) = state.login.upstream.public_buckets.as_ref() else {
        return Ok(hosts);
    };
    for bucket in state
        .storage
        .public_buckets()
        .await
        .map_err(|e| e.to_string())?
    {
        if bucket.public_url
            && let Some(domain) = &config.domain
        {
            hosts.insert((None, managed_host(bucket.id, domain)));
        }
        for domain in bucket.domains {
            hosts.insert((Some(bucket.tenant_id), domain.host));
        }
    }
    Ok(hosts)
}

/// Requests an HTTP-01 certificate for every public bucket host that none covers (an operator's
/// wildcard certificate for the managed domain covers all managed URLs). `asked` remembers the
/// hosts already handled.
///
/// # Errors
///
/// The store failed.
pub async fn ensure_certificates(
    state: &AppState,
    asked: &mut BTreeSet<(Option<Uuid>, String)>,
) -> Result<(), String> {
    let wanted = public_hosts(state).await?;
    let new: Vec<(Option<Uuid>, String)> = wanted.difference(asked).cloned().collect();
    if new.is_empty() {
        return Ok(());
    }
    let certs = state.acme.public_certs().await.map_err(|e| e.to_string())?;
    let mut requested = false;
    for (tenant, host) in new {
        if certs
            .iter()
            .any(|c| crate::hosting::certificate_covers(&c.hosts, &host))
        {
            asked.insert((tenant, host));
            continue;
        }
        let cert = PublicCert {
            id: Uuid::now_v7(),
            tenant_id: tenant,
            hosts: vec![host.clone()],
            status: "pending".into(),
            chain_pem: None,
            sealed_key: None,
            not_before: None,
            not_after: None,
            last_error: None,
            attempted_at: None,
            created_at: crate::clock::now(),
            challenge: Challenge::Http01,
            dns_provider_id: None,
        };
        let mut entry = crate::audit::AuditEntry::new(
            None,
            "public_certificate.request",
            format!("public_certificate:{}", cert.id),
        )
        .after(serde_json::json!({ "hosts": cert.hosts, "bucket": true }));
        if let Some(tenant) = tenant {
            entry = entry.tenant(tenant);
        }
        match state.acme.create_public_cert(&cert, entry).await {
            Ok(()) => {
                tracing::info!(host, "certificate requested for a public bucket");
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn managed_hosts_are_one_label_per_bucket() {
        let id = Uuid::parse_str("0192f5c4-7a7e-7c4e-9d2b-3f1a2b3c4d5e").unwrap();
        assert_eq!(
            managed_host(id, "pub.example.com"),
            "0192f5c47a7e7c4e9d2b3f1a2b3c4d5e.pub.example.com"
        );
        assert_eq!(crate::storage::public_secret_id(id).len(), 32);
        let key = crate::storage::public_key_id(id);
        assert!(key.starts_with("OGWP") && key.len() == 20, "{key}");
        assert_eq!(key, crate::storage::public_key_id(id));
        assert_ne!(key, crate::storage::public_key_id(Uuid::nil()));
    }
}
