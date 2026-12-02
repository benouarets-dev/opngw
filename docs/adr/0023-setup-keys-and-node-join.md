# ADR-0023: Setup keys, node join and credential rotation

- **Status:** accepted
- **Date:** 2026-11-23
- **Context:** PLAN §6.5, ADR-0010 (sync API), ADR-0012 (node identities), M6

## Context

Until now an administrator registered every node in the console and copied two values into the
node's configuration: the token and the signing key. Clusters that scale with
`docker compose up --scale` or provisioning jobs need nodes that register themselves, without
weakening what a node token protects.

## Decision

- **Setup keys** are created in the platform console (`POST /api/v1/setup-keys`). Each key is
  limited to:
  - one role (`gateway` or `edge`),
  - an optional region,
  - a lifetime of 1 to 720 hours,
  - a number of uses (1 to 1000).

  A key can require manual approval of every node that joins with it (four-eyes principle).
  - The secret `opngw_setup_<256 bit>` is shown once and stored as a SHA-256 hash.
  - Revoking a key stops further joins; nodes that already joined stay.
  - Creating and revoking keys, every join, approvals and rotation requests are written to the
    audit log.
- **Join** is a new sync RPC, authenticated with `authorization: Bearer <setup key>`.
  - A node without a token reads its setup key from `sync.setup_key_file` or `OPNGW_SETUP_KEY`
    and calls `Join` with a suggested name: `sync.node_name`, otherwise the host name. The control
    plane turns that into a valid name and appends six characters of the node id if the name is
    taken, which happens with replicas.
  - Checking the key, counting the use and creating the node happen in one transaction.
  - The answer carries the node token and the snapshot signing key. The node stores the token
    with mode 0600 and the key in its state directory.
  - The connection is TLS against the pinned CA (`sync.ca`). A configured `sync.signing_key`
    must match the received one, otherwise the join is aborted.
  - An unknown, expired, used-up or revoked key ends the attempt for good. Connection errors are
    retried with backoff.
- **Approval.** A node waiting for approval gets `FAILED_PRECONDITION` on every RPC and retries
  with backoff. It is not part of the snapshot's node membership, so peers reject it in mTLS
  (ADR-0012).
  - `POST /api/v1/nodes/{id}/approve` approves it and publishes a new version.
  - The subscribe stream checks the node by id before every version, so a removed node stops
    receiving configuration.
- **Rotation:**
  - Node identities and target client certificates are already renewed with fresh keys when a
    third of their lifetime is left (ADR-0012).
  - In addition, every node calls `Rotate` once a minute and gets a new token when the current
    one is 30 days old, or right away after `POST /api/v1/nodes/{id}/rotate`. That second call
    also tells the node to renew both certificates immediately.
  - The rotated token is kept as `next_token_hash`, and the old token stays valid until the new
    one is first used. A node that loses the answer, or fails to write it, keeps working with the
    old token and gets another one on its next call. There is no gap.
- **Manual registration** (`POST /api/v1/nodes`) stays available for nodes without a setup key.
  `sync.token_file` and `sync.signing_key` are optional; the token defaults to
  `<state_dir>/node.token`.

## Consequences

- A leaked setup key lets an attacker register nodes of that role until the key expires, is used
  up or is revoked. Short lifetimes, few uses and approval keep this small; joined nodes show in
  the console and can be removed.
- A rotation request does not revoke the node's previous certificates before they expire, which
  takes at most 14 days for node identities. To shut a compromised node out immediately, remove
  it: peers reject it with the next version.
- Pinning the CA by its fingerprint instead of a file (useful for containers) is left for the
  packaging work.
