//! Audit log entries with a hash chain (PLAN §5.10, basic version for M2).
//!
//! `hash = SHA-256(prev_hash ‖ len-prefixed fields)`. Changing, inserting or deleting an entry breaks
//! the chain from that point on; [`verify_chain`] finds the first broken entry.

use serde::Serialize;
use serde_json::Value;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use utoipa::ToSchema;
use uuid::Uuid;

pub use opngw_core::audit::GENESIS;

/// A change to be recorded together with the change itself (same transaction).
#[derive(Debug, Clone)]
pub struct AuditEntry {
    /// Who made the change; `None` for the system (e.g. setup).
    pub actor: Option<Uuid>,
    /// Organization the change belongs to.
    pub organization_id: Option<Uuid>,
    /// Tenant the change belongs to.
    pub tenant_id: Option<Uuid>,
    /// Machine-readable action, e.g. `tenant.create`.
    pub action: &'static str,
    /// Affected object, e.g. `tenant:<id>`.
    pub subject: String,
    /// State before the change.
    pub before: Option<Value>,
    /// State after the change.
    pub after: Option<Value>,
}

impl AuditEntry {
    /// Entry for a change without before/after state.
    #[must_use]
    pub fn new(actor: Option<Uuid>, action: &'static str, subject: impl Into<String>) -> Self {
        Self {
            actor,
            organization_id: None,
            tenant_id: None,
            action,
            subject: subject.into(),
            before: None,
            after: None,
        }
    }

    /// Sets the organization.
    #[must_use]
    pub const fn org(mut self, id: Uuid) -> Self {
        self.organization_id = Some(id);
        self
    }

    /// Sets the tenant.
    #[must_use]
    pub const fn tenant(mut self, id: Uuid) -> Self {
        self.tenant_id = Some(id);
        self
    }

    /// Sets the state before the change.
    #[must_use]
    pub fn before(mut self, value: impl Serialize) -> Self {
        self.before = serde_json::to_value(value).ok();
        self
    }

    /// Sets the state after the change.
    #[must_use]
    pub fn after(mut self, value: impl Serialize) -> Self {
        self.after = serde_json::to_value(value).ok();
        self
    }
}

/// A stored audit log record.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct AuditRecord {
    /// Position in the log (monotonic).
    pub seq: i64,
    /// UUIDv7.
    pub id: Uuid,
    /// Time of the change (UTC).
    #[serde(with = "time::serde::rfc3339")]
    pub at: OffsetDateTime,
    /// Acting user.
    pub actor_user_id: Option<Uuid>,
    /// Organization.
    pub organization_id: Option<Uuid>,
    /// Tenant.
    pub tenant_id: Option<Uuid>,
    /// Action, e.g. `tenant.create`.
    pub action: String,
    /// Affected object.
    pub subject: String,
    /// State before.
    #[schema(value_type = Option<Object>)]
    pub before: Option<Value>,
    /// State after.
    #[schema(value_type = Option<Object>)]
    pub after: Option<Value>,
    /// Hash of the previous record (hex).
    pub prev_hash: String,
    /// Hash of this record (hex).
    pub hash: String,
}

/// Computes the chained hash of a record (`opngw_core::audit::chain_hash` with the formatted id
/// and time).
#[must_use]
pub fn chain_hash(
    prev: &[u8],
    id: Uuid,
    at: OffsetDateTime,
    entry_fields: [Option<&str>; 7],
) -> [u8; 32] {
    let at = at.format(&Rfc3339).unwrap_or_default();
    opngw_core::audit::chain_hash(prev, &id.to_string(), &at, entry_fields)
}

/// Fields of an entry in hashing order: actor, org, tenant, action, subject, before, after.
#[must_use]
pub fn fields<'a>(
    actor: Option<&'a str>,
    org: Option<&'a str>,
    tenant: Option<&'a str>,
    action: &'a str,
    subject: &'a str,
    before: Option<&'a str>,
    after: Option<&'a str>,
) -> [Option<&'a str>; 7] {
    [
        actor,
        org,
        tenant,
        Some(action),
        Some(subject),
        before,
        after,
    ]
}

pub use opngw_core::audit::hex;

/// Raw stored values of one record, as needed to recompute its hash.
#[derive(Debug)]
pub struct StoredHashInput {
    /// Sequence number.
    pub seq: i64,
    /// Record id.
    pub id: Uuid,
    /// Timestamp.
    pub at: OffsetDateTime,
    /// Fields as stored (JSON text for before/after).
    pub fields: [Option<String>; 7],
    /// Stored previous hash.
    pub prev_hash: Vec<u8>,
    /// Stored hash.
    pub hash: Vec<u8>,
}

/// Verifies the chain; returns the sequence number of the first broken record, if any.
#[must_use]
pub fn verify_chain(records: impl IntoIterator<Item = StoredHashInput>) -> Option<i64> {
    let mut prev = GENESIS.to_vec();
    for r in records {
        let f = r.fields.each_ref().map(Option::as_deref);
        let expected = chain_hash(&prev, r.id, r.at, f);
        if r.prev_hash != prev || r.hash != expected {
            return Some(r.seq);
        }
        prev = r.hash;
    }
    None
}

/// How often the checkpoint task looks for new records.
pub const CHECKPOINT_INTERVAL: std::time::Duration = std::time::Duration::from_secs(600);

/// Signs the newest record if it has no checkpoint yet (ADR-0037); returns its sequence number.
///
/// # Errors
///
/// Returns an error if the store fails.
pub async fn checkpoint(
    store: &dyn crate::store::Store,
    signer: &crate::sync::Signer,
) -> crate::store::StoreResult<Option<i64>> {
    let Some((seq, hash)) = store.audit_head().await? else {
        return Ok(None);
    };
    if store
        .audit_checkpoints()
        .await?
        .last()
        .is_some_and(|c| c.seq >= seq)
    {
        return Ok(None);
    }
    let at = crate::clock::now();
    let message = opngw_core::audit::checkpoint_message(
        seq,
        &hex(&hash),
        &at.format(&Rfc3339).unwrap_or_default(),
    );
    store
        .add_audit_checkpoint(&crate::store::AuditCheckpoint {
            seq,
            hash,
            at,
            signature: signer.sign_message(&message),
            public_key: signer.public_key(),
        })
        .await?;
    Ok(Some(seq))
}

/// Writes a checkpoint every [`CHECKPOINT_INTERVAL`] when the log has grown, until `stop`.
pub async fn run_checkpoints(
    store: std::sync::Arc<dyn crate::store::Store>,
    signer: std::sync::Arc<crate::sync::Signer>,
    mut stop: tokio::sync::watch::Receiver<bool>,
) {
    let mut tick = tokio::time::interval(CHECKPOINT_INTERVAL);
    loop {
        tokio::select! {
            _ = tick.tick() => {}
            _ = stop.changed() => return,
        }
        match checkpoint(store.as_ref(), &signer).await {
            Ok(Some(seq)) => tracing::debug!(seq, "audit checkpoint signed"),
            Ok(None) => {}
            Err(err) => tracing::error!(error = %err, "audit checkpoint failed"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(seq: i64, prev: &[u8], action: &str) -> StoredHashInput {
        let (id, at) = (Uuid::now_v7(), OffsetDateTime::now_utc());
        let f = fields(None, None, None, action, "x", None, Some("{}"));
        let hash = chain_hash(prev, id, at, f);
        StoredHashInput {
            seq,
            id,
            at,
            fields: f.map(|v| v.map(str::to_owned)),
            prev_hash: prev.to_vec(),
            hash: hash.to_vec(),
        }
    }

    #[test]
    fn detects_tampering() {
        let a = record(1, &GENESIS, "a");
        let b = record(2, &a.hash.clone(), "b");
        let c = record(3, &b.hash.clone(), "c");
        let ok = vec![record_copy(&a), record_copy(&b), record_copy(&c)];
        assert_eq!(verify_chain(ok), None);

        let mut tampered = record_copy(&b);
        tampered.fields[3] = Some("forged".into());
        assert_eq!(
            verify_chain(vec![record_copy(&a), tampered, record_copy(&c)]),
            Some(2)
        );

        assert_eq!(
            verify_chain(vec![record_copy(&a), record_copy(&c)]),
            Some(3),
            "deletion"
        );
    }

    fn record_copy(r: &StoredHashInput) -> StoredHashInput {
        StoredHashInput {
            seq: r.seq,
            id: r.id,
            at: r.at,
            fields: r.fields.clone(),
            prev_hash: r.prev_hash.clone(),
            hash: r.hash.clone(),
        }
    }
}
