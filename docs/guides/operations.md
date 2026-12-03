# Operations guide

Production deployment, hardening, monitoring, backup, restore, upgrade, and incident recovery for
opngw.

## 1. Architecture and network boundaries

An opngw installation has up to six components:

| Component | Port(s) (default) | Exposure |
|---|---|---|
| `opngw-edge` (optional) | `:8443` HTTPS, `:9091` admin | Public internet on `:8443`; `:9091` private only |
| `opngw-gateway` | `:8443` HTTPS, `:80` HTTP-01 (optional), `:8444` edge/gossip mTLS, `:9090` admin | Public (or behind `opngw-edge` / external LB); `:9090` private only |
| `opngw-control` | `:8080` tenant API, `:8081` platform API, `:8082` login API, `:8444` gRPC sync | `:8080`/`:8081`/`:8082` loopback or TLS private network; `:8444` reachable by nodes (TLS 1.3) |
| console ([opngw-console](https://github.com/benouarets-dev/opngw-console)) | `:3000` | Tenant administrators over HTTPS |
| platform ([opngw-platform](https://github.com/benouarets-dev/opngw-platform)) | `:3001` | **Private network / VPN only** (e.g. WireGuard, Netbird) |
| login ([opngw-login](https://github.com/benouarets-dev/opngw-login)) | `:3002` | Reached through `opngw-gateway` only (never exposed directly) |

Never expose the admin endpoints (`:9090`, `:9091`) or the platform console/API (`:3001`, `:8081`)
to the public internet.

## 2. Deployment options

### One server for production (`install.sh`)

On Ubuntu or Debian (amd64 or arm64) with Docker, the installer in the repository root sets up
the control plane, both consoles, the sign-in pages and a gateway on one host:

```bash
./install.sh --domain example.com --acme-email ops@example.com
```

The gateway owns ports 80 and 443 and serves the tenant console on `app.<domain>` and the platform
console on `admin.<domain>` with certificates from opngw's ACME client (platform routes, ADR-0056); no
other reverse proxy runs. `--no-console-letsencrypt` / `--no-platform-letsencrypt` keep a console
off the gateway and bound to a local address (for example behind NetBird). The installer prints
the one-time setup token and keeps generated keys in `.env` (mode 0600); re-running it is safe.

The same host also gets everything for hosted applications (ADR-0057): a runner that joins by
itself, an internal image registry (TLS and login, `127.0.0.1:5000` and the internal network
only) and rootless BuildKit (mTLS, internal network only). Application ports are published on
the bridge address `10.233.0.1` only. `--install-docker` installs Docker Engine on Ubuntu/Debian
first; `--allow-registries` sets the image repositories the runner may pull from. On Ubuntu
23.10+ the installer loads the AppArmor profile `opngw-buildkit` so rootless BuildKit can create
its user namespace.

### Single node for development (Docker Compose)

See [deploy/compose/single/compose.yaml](../../deploy/compose/single/compose.yaml):

```bash
export OPNGW_SETUP_KEY=$(openssl rand -hex 32)
docker compose -f deploy/compose/single/compose.yaml up -d
docker compose -f deploy/compose/single/compose.yaml logs control | grep setup_token
```

### Multi-region cluster (Docker Compose)

See [deploy/compose/cluster/compose.yaml](../../deploy/compose/cluster/compose.yaml):

```bash
export OPNGW_SETUP_KEY_EU=$(openssl rand -hex 32)
export OPNGW_SETUP_KEY_US=$(openssl rand -hex 32)
export OPNGW_SETUP_KEY_EDGE=$(openssl rand -hex 32)
docker compose -f deploy/compose/cluster/compose.yaml up -d \
  --scale gateway-eu=2 --scale gateway-us=2 --scale edge=3
```

### Linux hosts (systemd packages or tarballs)

Install the `.deb` or `.rpm` built by `scripts/release.sh` (or unpack the tarball into `/usr/bin`
and `/usr/lib/systemd/system`):

1. Copy example configs from `/usr/share/doc/opngw/examples/` into `/etc/opngw/` (`mode 0640`,
   group `opngw`).
2. Validate before starting:
   ```bash
   opngw-control --check --config /etc/opngw/control.toml
   opngw-gateway --check --config /etc/opngw/gateway.toml
   ```
3. Enable and start the hardened systemd units:
   ```bash
   systemctl enable --now opngw-control
   systemctl enable --now opngw-gateway
   ```

### Behind an external load balancer

`opngw-edge` is optional. When terminating TCP at an external load balancer (such as Hetzner LB or
HAProxy), enable `proxy_protocol = true` and restrict `trusted_proxies` to the load balancer's
source CIDRs in `gateway.toml`.

## 3. Initial bootstrap and hardening checklist

1. **First admin setup:** Read the one-time `setup_token` from `opngw-control` logs and complete
   setup on the **platform console** (`/setup`) with a hardware or platform passkey. Store the
   generated recovery codes in an offline password manager.
2. **Initialize the PKI:** In the platform console under **Cluster → Nodes**, initialize the root,
   infrastructure, and tenant CAs.
3. **Move the root CA offline:** Export the root CA as a password-protected PKCS#12 bundle from the
   platform console and store it offline (two separate encrypted media). This deletes the root
   private key from the control plane database and publishes a 1-year root CRL. Bring the root
   online before `crl_next_update` to sign a fresh CRL (see [certificates.md](certificates.md)).
4. **TLS everywhere:** Serve the console, platform console and sign-in pages behind HTTPS so `__Host-`
   cookies, WebAuthn, and HSTS work in every browser. Set `public_origin` and
   `platform.public_origin` to exact `https://` origins.
5. **Lock down files:** Verify `signing_key` (`0600`), `pki.master_key` (`0600`), and `control.db`
   (`0600`) are owned by the `opngw` service user and stored on an encrypted filesystem.

## 4. Node lifecycle and staged rollouts

- **Joining nodes:** Create time-bounded, role- and region-scoped setup keys in the platform
  console (or declarative `[bootstrap]` setup keys for unattended starts). Nodes automatically
  enroll, receive SPIFFE node certificates via CSR, and rotate tokens and certificates before
  expiry.
- **Runners** (role `runner`) run hosted applications with `opngw-agent run` and the Docker
  Engine; they receive signed assignments instead of routing snapshots ([guide](runners.md),
  ADR-0053).
- **Storage nodes** (role `storage`) serve object storage with `opngw-agent storage`; they receive
  buckets and access keys over the storage API, never routing configuration
  ([guide](storage.md), ADR-0061).
- **Database nodes** (role `database`) serve SQLite databases with `opngw-agent database`; they
  receive databases and token hashes over the database API ([guide](databases.md), ADR-0065).
- **Staged canary rollouts:** Configure `[rollout]` in `control.toml`:
  ```toml
  [rollout]
  canary_regions = ["eu"]
  bake_seconds = 60
  ```
  Deployments roll out to canary regions first, wait for every connected canary node to ACK and
  bake cleanly, and halt automatically if any node reports a NACK.

## 5. Monitoring and health probes

Every gateway (`:9090`) and edge (`:9091`) serves plain HTTP admin endpoints on its internal
interface:

- `GET /healthz` – process liveness (`200 OK`).
- `GET /readyz` – readiness (`503` until a verified signed configuration is active; on edges, also
  requires at least one healthy gateway).
- `GET /metrics` – Prometheus exposition format (`opngw_requests_total`,
  `opngw_request_duration_seconds`, `opngw_target_healthy`, `opngw_connections`,
  `opngw_rejected_connections_total`, `opngw_rejected_connections_per_ip_total`,
  `opngw_auth_failures_total`, `opngw_tls_handshake_failures_total`).

For centralized SIEM ingestion, configure per-tenant log exports (HMAC-signed webhooks, RFC 5424
syslog over TLS, or OTLP/HTTPS) — see [log-export.md](log-export.md).

## 6. Backup and restore

### What must be backed up

Three files form the complete state of `opngw-control`:

| File | Config key | Why it is required |
|---|---|---|
| `control.db` | `[database] url` | All tenants, routes, deployments, users, CAs (sealed), audit chain |
| `sync-signing.pk8` | `signing_key` | Ed25519 key pinned by all gateways/edges and used to sign audit checkpoints |
| `pki-master.key` | `[pki] master_key` | AES-256-GCM master key that unseals CA keys, webhook/OTLP secrets, and OIDC secrets |

**Never copy `control.db` with `cp` while `opngw-control` is running** — SQLite runs in WAL mode
and a raw file copy can miss uncommitted frames or tear pages.

### Taking a consistent online backup

Use `opngw-control --backup`, which executes SQLite `VACUUM INTO`, sets mode `0600`, and runs
`PRAGMA integrity_check` and `PRAGMA foreign_key_check` on the resulting file:

```bash
STAMP=$(date -u +%Y%m%dT%H%M%SZ)
DIR="/var/backups/opngw/$STAMP"
mkdir -p -m 0700 "$DIR"

opngw-control --config /etc/opngw/control.toml --backup "$DIR/control.db"
install -m 0600 /var/lib/opngw/sync-signing.pk8 "$DIR/sync-signing.pk8"
install -m 0600 /var/lib/opngw/pki-master.key   "$DIR/pki-master.key"
```

Encrypt the backup directory before transferring it off-host (for example with `age`, `restic`, or
`borg`). Store `pki-master.key` and `sync-signing.pk8` with access controls separate from raw
database dumps wherever your policy requires split knowledge.

### Verifying backups and audit integrity

Periodically test restores on an isolated host:

1. Restore `control.db`, `sync-signing.pk8`, and `pki-master.key` (`0600`).
2. Start `opngw-control` against the restored files (pointing at loopback ports) and confirm it
   starts without errors.
3. Export and verify the audit log offline against the pinned public key:
   ```bash
   opngw audit export -o audit.jsonl
   opngw audit verify -f audit.jsonl --public-key "<base64-signing-public-key>"
   ```

### Restoring onto a replacement host

1. Stop `opngw-control` on the target host and remove any stale `control.db-wal` and
   `control.db-shm` files.
2. Place `control.db`, `sync-signing.pk8`, and `pki-master.key` at the paths configured in
   `/etc/opngw/control.toml` with mode `0600` owned by `opngw:opngw`.
3. Start `opngw-control`. Gateways and edges reconnect automatically over the Sync API because the
   pinned `signing_key` public key and node tokens are preserved.

## 7. Upgrades and rollback

### Single-host installation

An installation made with `install.sh` updates with the same script: it fetches the latest release,
keeps every setting, key and certificate of the last run and the pinned PostgreSQL images, pulls
the release's images (or builds them, if the installation was made with `--build`) and restarts
the changed containers. Releases are made with `scripts/publish.sh` (ADR-0075).

```bash
curl -fsSL https://raw.githubusercontent.com/benouarets-dev/opngw/main/install.sh | bash -s -- --update
# or, in the checkout:
./install.sh --update
```

Back up first (Section 6). Flags given together with `--update` (for example a new
`--acme-email`) replace the stored setting.

`--update` installs the newest release of the installation's **channel**: `final` (default) offers
final releases (`vX.Y.Z`) only, `beta` prereleases (`vX.Y.Z-beta.N`) as well. `--channel beta` or
`--channel final` changes it and is kept for later runs; `--version v0.1.11` installs exactly that
release:

```bash
./install.sh --update --channel beta          # newest release including betas
./install.sh --update --version v0.1.11       # exactly this release
```

#### From the platform console

The installation also runs an **updater** container (ADR-0079). Platform administrators see the
running version, the channel and the releases of the channel with their notes in the platform
console, change the channel, and start an update to a newer release; the updater runs
`install.sh --update --version …` on the host's Docker Engine and reports progress and the
installer's log back. Updates never start on their own, and downgrades are not offered. The API is
`GET`/`POST /api/v1/platform/updates` and `PUT /api/v1/platform/updates/channel` on the platform
surface; `control.toml` enables it with `[updates]` (install.sh writes it).

The updater leaves host-level parts alone (the `opngw-firewall` service, the AppArmor profile of
BuildKit, a changed `opngw` network subnet); when a release changes them, its notes say so: run
`./install.sh --update` on the host once. A job interrupted by a restart of the updater is
reported as failed unless the requested version runs.

### Standard upgrade order

1. **Verify the release artifacts** (SHA-256 sums, signature, and SBOM) before deploying:
   ```bash
   scripts/release.sh --verify <version>
   ```
2. **Back up the control plane** using Section 6.
3. **Upgrade `opngw-control` and the web apps (console, platform, login):**
   - Stop `opngw-control`, replace the binary/image, and start it.
   - Embedded SQLite migrations run automatically inside transactions on startup.
   - Verify the service logs show `opngw-control started` and check `/api/v1/audit/verify`.
4. **Rolling upgrade of `opngw-gateway` and `opngw-edge` nodes:**
   - Upgrade one node at a time (or one region at a time).
   - Graceful shutdown (`SIGTERM`) drains in-flight requests for up to 30 seconds.
   - Wait for `/readyz` to return `200 OK` on the upgraded node before moving to the next.

### Rollback

- **Configuration mistake:** Roll back to any previous tenant revision from the console
  (**Deployments → Rollback**) or re-apply the previous Git commit with `opngw config apply --deploy`.
- **Binary/image regression on gateways or edges:** Roll back the container image tag or package
  version; gateways restore their persisted signed snapshot from `state_dir`.
- **Control plane regression after a schema migration:** Stop `opngw-control`, restore the
  pre-upgrade binary/image **and** the pre-upgrade backup from Section 6, then start `opngw-control`.
  Do not downgrade `opngw-control` against a newer schema without restoring the matching backup.

## 8. Failure scenarios and incident recovery

### Gateway node failure

- `opngw-edge` (or an external load balancer polling `/readyz`) removes the failed gateway after
  active health check failures and routes traffic to remaining healthy gateways in the same region.
- If every gateway in a region fails, non-pinned traffic fails over to healthy gateways in another
  region. Region-pinned tenants return `503` instead of leaking data outside their pinned region
  (ADR-0042).

### Control plane outage (static stability)

- Existing gateways and edges keep serving traffic indefinitely from their last verified signed
  snapshot in memory and survive restarts by loading the persisted snapshot from `state_dir`.
- Configuration changes, ACME renewals, new node joins, and hosted directory logins pause until
  `opngw-control` returns. Queued traffic/security events remain bounded in memory and resume
  flushing on reconnect.

### Compromised credential or node

- **API key:** Revoke immediately in **Access → API keys** (republishes live without a tenant
  deploy). Optionally erase its recorded traffic/usage data under GDPR controls.
- **Management token (`opngw_pat_*`):** Revoke under **Settings → Security**.
- **Gateway/edge node:** Delete the node in the platform console (**Cluster → Nodes**) and revoke
  its certificate in the PKI if compromised; republishing drops the node from the cluster
  membership list so edges stop forwarding to it.
- **Admin account:** Revoke all active sessions in **Settings → Sessions** (or via platform admin)
  and deactivate in the IdP / SCIM.

## 9. Building and verifying reproducible signed releases

See `scripts/release.sh` (D11):

```bash
# Build deterministic tarballs, deb, rpm, SHA256SUMS, and SBOM into dist/
OPNGW_VERSION=1.0.0 COSIGN_KEY=release.key scripts/release.sh

# Verify checksums and signatures offline
scripts/release.sh --verify 1.0.0
```
