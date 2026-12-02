# ADR-0037: Signed audit checkpoints and export

- **Status:** accepted
- **Date:** 2026-11-24
- **Context:** PLAN §5.10 (audit log: tamper-evident, exportable), §8.3 (evidence), M8

## Context

Since M2 every change is recorded with a hash chain (`hash = SHA-256(prev_hash ‖ fields)`), and
`GET /api/v1/audit/verify` finds the first broken record. A chain alone only detects careless
changes: whoever can write the database can rewrite a record and recompute every following hash.
Auditors also need the log outside the installation, in a form they can verify themselves.

## Decision

- **Signed checkpoints.** Every 10 minutes, when the log has grown, and before every whole-log
  export, the control plane signs `opngw-audit-checkpoint/1\n<seq>\n<hash>\n<time>\n` for the
  newest record with its Ed25519 signing key (the key that signs configuration snapshots). The key
  is a file outside the database, so a rewritten chain no longer matches the signed hashes.
  Checkpoints are stored in `audit_checkpoints` with the public key that signed them.
- **Verification.** `GET /api/v1/audit/verify` checks the chain and every checkpoint (signature
  with the current key, hash of the record at that sequence number) and reports the number of
  records and checkpoints, the first problem, the newest checkpoint and the public key.
- **Export** as JSON Lines: a header (format 1, scope, public key, time), the records with their
  fields exactly as hashed (`before`/`after` as the stored JSON text), then the checkpoints.
  - `GET /api/v1/audit/export` (platform administrators): the whole log; chain and checkpoints
    can be verified completely.
  - `GET /api/v1/tenants/{tenant}/audit/export` (`audit:read`): the tenant's records. Each record's
    hash can be checked against its own fields and `prev_hash`; the chain itself links records of
    all tenants and is checked with the whole-log export.
- **Offline verification** with `opngw audit verify -f export.jsonl [--public-key <base64>]`; it
  needs no server. The hash function and the verifier live in `opngw-core` and are shared by the
  control plane and the command line tool. Without `--public-key` the key from the file is used
  and the tool says so – pin the key shown in the platform console.
- **Console.** The tenant's audit page and the platform console's new audit page offer the export
  as a download; the platform page shows the integrity, checkpoints and the public key.

## Consequences

- Rewriting history now needs the signing key in addition to database access; records after the
  newest checkpoint are covered by the chain only until the next checkpoint (at most 10 minutes).
- Rotating the signing key would invalidate older checkpoints for verification with the new key;
  each checkpoint keeps the public key that signed it, so a later rotation can verify per key.
- Whole-log exports are built in memory; very large logs need a streaming export later.
