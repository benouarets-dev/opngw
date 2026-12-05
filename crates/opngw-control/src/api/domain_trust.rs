//! Installation trust (ADR-0115 §5): domains at or below `[domains] trusted_suffixes` count as
//! verified without a TXT record. New claims are verified when they are created or verified;
//! [`run`] verifies the ones that were pending before the suffix was configured.

use std::sync::Arc;

use tokio::sync::watch;
use uuid::Uuid;

use super::{ApiResult, AppState};
use crate::audit::AuditEntry;
use crate::domains::{trust_detail, trusted_by};

/// Pause between two passes.
const PASS: std::time::Duration = std::time::Duration::from_secs(60);

/// Verifies pending domains below a trusted suffix, at start and then every [`PASS`].
pub async fn run(state: Arc<AppState>, mut stop: watch::Receiver<bool>) {
    if state.trusted_domains.is_empty() {
        return;
    }
    loop {
        match pass(&state).await {
            Ok(0) => {}
            Ok(n) => tracing::info!(verified = n, "domains verified by installation trust"),
            Err(error) => {
                tracing::warn!(error = error.message(), "installation trust pass failed");
            }
        }
        tokio::select! {
            () = tokio::time::sleep(PASS) => {}
            _ = stop.changed() => return,
        }
    }
}

/// One pass: verifies every pending user directory, organization and bucket custom domain below a
/// trusted suffix and republishes once if anything changed.
pub(crate) async fn pass(state: &AppState) -> ApiResult<usize> {
    if state.trusted_domains.is_empty() {
        return Ok(0);
    }
    let mut verified = 0;
    let mut buckets = false;
    for claim in state.store.pending_domain_claims().await? {
        let Some(suffix) = trusted_by(&claim.host, &state.trusted_domains) else {
            continue;
        };
        let audit = |action: &'static str, target: String| {
            let entry = AuditEntry::new(None, action, target)
                .org(claim.organization_id)
                .after(trust_detail(suffix));
            match claim.tenant_id {
                Some(tenant) => entry.tenant(tenant),
                None => entry,
            }
        };
        let result = match claim.kind {
            "directory" => match claim.id.parse::<Uuid>() {
                Ok(id) => state
                    .realms
                    .verify_realm_domain(id, audit("realm.verify_domain", format!("realm:{id}")))
                    .await
                    .map(|()| true),
                Err(_) => Ok(false),
            },
            "org_domain" => state
                .store
                .verify_org_domain(
                    claim.organization_id,
                    &claim.host,
                    audit("domain.verify", format!("domain:{}", claim.host)),
                )
                .await
                .map(|()| true),
            "bucket_domain" => {
                let bucket = claim
                    .id
                    .split_once('/')
                    .and_then(|(b, _)| b.parse::<Uuid>().ok());
                match bucket {
                    Some(bucket) => {
                        let found = state
                            .storage
                            .bucket_domains(bucket)
                            .await?
                            .into_iter()
                            .find(|d| d.host == claim.host && d.verified_at.is_none());
                        match found {
                            Some(mut domain) => {
                                domain.verified_at = Some(crate::clock::now());
                                buckets = true;
                                state
                                    .storage
                                    .update_bucket_domain(
                                        &domain,
                                        audit(
                                            "storage.bucket.domain.verify",
                                            format!("bucket_domain:{}", claim.host),
                                        ),
                                    )
                                    .await
                                    .map(|()| true)
                            }
                            None => Ok(false),
                        }
                    }
                    None => Ok(false),
                }
            }
            _ => Ok(false),
        };
        match result {
            Ok(true) => verified += 1,
            Ok(false) => {}
            // Another claim verified the same domain first: it stays pending.
            Err(error) => tracing::warn!(
                kind = claim.kind,
                host = claim.host,
                %error,
                "domain below a trusted suffix not verified"
            ),
        }
    }
    if verified > 0 {
        if buckets {
            state.storage_hub.notify();
        }
        super::config::republish(state, None).await?;
    }
    Ok(verified)
}
