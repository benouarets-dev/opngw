//! Audit log hash chain, signed checkpoints and the export format (PLAN §5.10, ADR-0037), shared by
//! the control plane (writing) and the command line tool (verifying exports offline).
//!
//! `hash = SHA-256(prev_hash ‖ len-prefixed fields)`. A checkpoint is the control plane's Ed25519
//! signature over the sequence number and hash of the newest record at a point in time.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use ring::digest::{Context, SHA256};
use ring::signature::{ED25519, UnparsedPublicKey};
use serde::{Deserialize, Serialize};

/// Hash of the (virtual) record before the first one.
pub const GENESIS: [u8; 32] = [0; 32];

/// Chained hash of a record: id and time (RFC 3339) first, then actor, organization, tenant,
/// action, subject, before and after (JSON text as stored).
#[must_use]
pub fn chain_hash(prev: &[u8], id: &str, at: &str, fields: [Option<&str>; 7]) -> [u8; 32] {
    let mut ctx = Context::new(&SHA256);
    ctx.update(prev);
    for field in [Some(id), Some(at)].into_iter().chain(fields) {
        match field {
            Some(value) => {
                ctx.update(&[1]);
                ctx.update(&(value.len() as u64).to_be_bytes());
                ctx.update(value.as_bytes());
            }
            None => ctx.update(&[0]),
        }
    }
    let mut out = [0; 32];
    out.copy_from_slice(ctx.finish().as_ref());
    out
}

/// Lower-case hex.
#[must_use]
pub fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        })
}

/// The bytes a checkpoint signature covers.
#[must_use]
pub fn checkpoint_message(seq: i64, hash_hex: &str, at: &str) -> Vec<u8> {
    format!("opngw-audit-checkpoint/1\n{seq}\n{hash_hex}\n{at}\n").into_bytes()
}

/// Whether `signature` (base64) is the Ed25519 signature of `message` by `public_key` (base64).
#[must_use]
pub fn signature_valid(public_key: &str, message: &[u8], signature: &str) -> bool {
    let (Ok(key), Ok(signature)) = (STANDARD.decode(public_key), STANDARD.decode(signature)) else {
        return false;
    };
    UnparsedPublicKey::new(&ED25519, key)
        .verify(message, &signature)
        .is_ok()
}

/// One line of an audit export (JSON Lines): a header, then the records in order, then the
/// checkpoints.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum ExportLine {
    /// First line.
    Header(ExportHeader),
    /// One record, fields as stored.
    Record(ExportRecord),
    /// A signed checkpoint.
    Checkpoint(ExportCheckpoint),
}

/// What an export covers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ExportScope {
    /// The whole log: the chain and the checkpoints can be verified completely.
    Platform,
    /// One organization's records: each record's hash can be verified, not the chain.
    Organization,
    /// One tenant's records: each record's hash can be verified, not the chain.
    Tenant,
}

/// Header of an export.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportHeader {
    /// Format version (1).
    pub format: u32,
    /// What the export covers.
    pub scope: ExportScope,
    /// Public key (Ed25519, base64) of the control plane that signed the checkpoints.
    pub public_key: String,
    /// Time of the export (RFC 3339).
    pub exported_at: String,
}

/// A record as stored.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportRecord {
    /// Sequence number.
    pub seq: i64,
    /// Record id.
    pub id: String,
    /// Time (RFC 3339, as hashed).
    pub at: String,
    /// Acting user.
    pub actor_user_id: Option<String>,
    /// Organization.
    pub organization_id: Option<String>,
    /// Tenant.
    pub tenant_id: Option<String>,
    /// Action, e.g. `tenant.create`.
    pub action: String,
    /// Affected object.
    pub subject: String,
    /// State before, JSON text exactly as hashed.
    pub before: Option<String>,
    /// State after, JSON text exactly as hashed.
    pub after: Option<String>,
    /// Hash of the previous record (hex).
    pub prev_hash: String,
    /// Hash of this record (hex).
    pub hash: String,
}

impl ExportRecord {
    /// The hash recomputed from the record's own fields and `prev_hash`.
    #[must_use]
    pub fn computed_hash(&self, prev: &[u8]) -> [u8; 32] {
        chain_hash(
            prev,
            &self.id,
            &self.at,
            [
                self.actor_user_id.as_deref(),
                self.organization_id.as_deref(),
                self.tenant_id.as_deref(),
                Some(&self.action),
                Some(&self.subject),
                self.before.as_deref(),
                self.after.as_deref(),
            ],
        )
    }
}

/// A signed checkpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportCheckpoint {
    /// Sequence number of the newest record covered.
    pub seq: i64,
    /// Its hash (hex).
    pub hash: String,
    /// Time of the checkpoint (RFC 3339).
    pub at: String,
    /// Ed25519 signature (base64) over [`checkpoint_message`].
    pub signature: String,
}

/// Result of verifying an export.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verification {
    /// What the export covers.
    pub scope: ExportScope,
    /// Records read.
    pub records: usize,
    /// Checkpoints whose signature and hash match.
    pub checkpoints: usize,
    /// First problem found, if any.
    pub problem: Option<String>,
}

/// Verifies an export. `public_key` overrides the key in the header (pin the key you trust; the
/// header's key comes from the same file).
///
/// # Errors
///
/// Returns a message if a line cannot be parsed or the header is missing.
pub fn verify_export<'a>(
    lines: impl IntoIterator<Item = &'a str>,
    public_key: Option<&str>,
) -> Result<Verification, String> {
    let mut lines = lines.into_iter().filter(|l| !l.trim().is_empty());
    let header = match lines.next().map(serde_json::from_str::<ExportLine>) {
        Some(Ok(ExportLine::Header(h))) if h.format == 1 => h,
        Some(Ok(ExportLine::Header(h))) => {
            return Err(format!("unsupported export format {}", h.format));
        }
        _ => return Err("the first line must be the export header".into()),
    };
    let key = public_key.unwrap_or(&header.public_key);
    let mut result = Verification {
        scope: header.scope,
        records: 0,
        checkpoints: 0,
        problem: None,
    };
    let mut prev = GENESIS.to_vec();
    let mut hashes = std::collections::HashMap::new();
    for (index, line) in lines.enumerate() {
        let line: ExportLine =
            serde_json::from_str(line).map_err(|e| format!("line {}: {e}", index + 2))?;
        let problem = match line {
            ExportLine::Header(_) => Some("a second header".to_owned()),
            ExportLine::Record(r) => {
                result.records += 1;
                let stored_prev = decode_hex(&r.prev_hash);
                let base = if header.scope == ExportScope::Platform {
                    &prev
                } else {
                    &stored_prev
                };
                let hash = r.computed_hash(base);
                let problem = (stored_prev != *base || hex(&hash) != r.hash)
                    .then(|| format!("record {} does not match the chain", r.seq));
                prev = hash.to_vec();
                hashes.insert(r.seq, r.hash);
                problem
            }
            ExportLine::Checkpoint(c) => {
                let message = checkpoint_message(c.seq, &c.hash, &c.at);
                if !signature_valid(key, &message, &c.signature) {
                    Some(format!("checkpoint {}: invalid signature", c.seq))
                } else if hashes.get(&c.seq).is_some_and(|h| *h != c.hash)
                    || (header.scope == ExportScope::Platform && !hashes.contains_key(&c.seq))
                {
                    Some(format!("checkpoint {}: record hash differs", c.seq))
                } else {
                    result.checkpoints += 1;
                    None
                }
            }
        };
        if result.problem.is_none() {
            result.problem = problem;
        }
    }
    Ok(result)
}

fn decode_hex(text: &str) -> Vec<u8> {
    (0..text.len() / 2)
        .filter_map(|i| u8::from_str_radix(text.get(2 * i..2 * i + 2)?, 16).ok())
        .collect()
}

#[cfg(test)]
mod tests {
    use ring::rand::SystemRandom;
    use ring::signature::{Ed25519KeyPair, KeyPair};

    use super::*;

    fn record(seq: i64, prev: &[u8], action: &str) -> ExportRecord {
        let mut r = ExportRecord {
            seq,
            id: format!("id-{seq}"),
            at: "2026-11-24T10:00:00Z".into(),
            actor_user_id: None,
            organization_id: Some("org".into()),
            tenant_id: None,
            action: action.into(),
            subject: "tenant:t".into(),
            before: None,
            after: Some(r#"{"name":"a"}"#.into()),
            prev_hash: hex(prev),
            hash: String::new(),
        };
        r.hash = hex(&r.computed_hash(prev));
        r
    }

    fn export(key: &Ed25519KeyPair, tamper: bool) -> Vec<String> {
        let one = record(1, &GENESIS, "tenant.create");
        let mut two = record(2, &decode_hex(&one.hash), "tenant.rename");
        let at = "2026-11-24T10:10:00Z";
        let signature = STANDARD.encode(key.sign(&checkpoint_message(2, &two.hash, at)));
        if tamper {
            two.action = "tenant.delete".into();
        }
        let header = ExportHeader {
            format: 1,
            scope: ExportScope::Platform,
            public_key: STANDARD.encode(key.public_key()),
            exported_at: at.into(),
        };
        [
            ExportLine::Header(header),
            ExportLine::Record(one),
            ExportLine::Record(two.clone()),
            ExportLine::Checkpoint(ExportCheckpoint {
                seq: 2,
                hash: two.hash,
                at: at.into(),
                signature,
            }),
        ]
        .iter()
        .map(|l| serde_json::to_string(l).unwrap())
        .collect()
    }

    #[test]
    fn exports_verify_and_detect_changes() {
        let doc = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        let key = Ed25519KeyPair::from_pkcs8(doc.as_ref()).unwrap();
        let good = export(&key, false);
        let result = verify_export(good.iter().map(String::as_str), None).unwrap();
        assert_eq!((result.records, result.checkpoints), (2, 1));
        assert_eq!(result.problem, None);

        let changed = export(&key, true);
        let result = verify_export(changed.iter().map(String::as_str), None).unwrap();
        assert_eq!(
            result.problem.as_deref(),
            Some("record 2 does not match the chain")
        );

        // A key other than the pinned one does not verify the checkpoint.
        let other = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        let other = Ed25519KeyPair::from_pkcs8(other.as_ref()).unwrap();
        let pinned = STANDARD.encode(other.public_key());
        let result = verify_export(good.iter().map(String::as_str), Some(&pinned)).unwrap();
        assert_eq!(
            result.problem.as_deref(),
            Some("checkpoint 2: invalid signature")
        );
    }
}
