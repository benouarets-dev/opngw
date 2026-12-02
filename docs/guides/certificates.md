# Certificates: how they are requested, issued, distributed and renewed

This guide describes every certificate flow in opngw step by step: who asks, what is checked, where
keys are created and stored, how certificates reach the gateways and when they are renewed.
Background and reasoning: ADR-0012 (PKI), ADR-0013 (ACME client), ADR-0014 (internal ACME server).

## Overview

| # | Certificate | Used for | Issued by | Requested by | Lifetime | Renewal |
|---|---|---|---|---|---|---|
| 1 | Root and intermediate CAs | trust anchors, signing | opngw itself | platform admin (CA setup) | 10 y / 3 y | manual (new setup) |
| 2 | Target and client certificates | targets of mTLS pools, API consumers | tenant CA | tenant admin (console/API) | ≤ 397 d (default 90) | manual |
| 3 | Gateway client certificate | gateway → target mTLS | tenant CA | gateway (sync API, automatic) | 30 d | automatic at ⅓ left |
| 4 | Public listener certificates | HTTPS for clients (SNI) | public ACME CA (e.g. Let's Encrypt) | tenant admin; control plane orders | CA's choice (90 d) | automatic at ⅓ left |
| 5 | Target certificates via ACME | targets of mTLS pools | tenant CA | ACME client on the target | 30 d | the client (≈ ⅓ left) |

Rules that hold for every flow:

- **Names always come from opngw, never from a CSR.** From a CSR only the public key is used; its
  signature is checked (proof of possession).
- **Private keys of leaf certificates are never stored by the control plane**, with one exception:
  public listener certificates (4), whose keys must reach every gateway – they are kept sealed.
- **Everything is audited** (`certificate.issue`, `certificate.revoke`, `public_certificate.*`,
  `acme_account.create`, `acme_eab_key.*`, `pki.setup`, `pki.root_offline`, `pki.root_online`).
- Sealed storage: AES-256-GCM with the master key from `[pki] master_key` (file, mode 0600); the
  record id is bound as associated data, so a sealed value cannot be moved to another record.

## Prerequisites in `control.toml`

```toml
[pki]
master_key = "data/pki-master.key"              # created on first start, mode 0600
public_url = "https://control.example.com"      # CRL distribution point, ACME server base URL

[acme]                                           # only for public listener certificates (4)
directory = "https://acme-v02.api.letsencrypt.org/directory"
contact = ["mailto:ops@example.com"]
accept_terms = true
```

Gateways that serve public certificates need `listener.http_address = "0.0.0.0:80"` in
`gateway.toml` (ACME HTTP-01 and redirect to HTTPS).

## 1. CA setup (once)

1. A **platform administrator** clicks *Set up certificate authority* (console → Nodes), API
   `POST /api/v1/pki/setup`. Only possible once.
2. The control plane generates:
   - **root CA** – ECDSA P-384, 10 years, may only sign CAs (path length 1);
   - **infrastructure CA** – ECDSA P-256, 3 years (node identities, M6);
   - **tenant mTLS CA** – ECDSA P-256, 3 years (flows 2, 3, 5).
3. All three keys are sealed and stored; certificates are public at `GET /api/v1/pki/ca/{id}`.
4. From the next snapshot on, gateways trust the **root** for target certificates
   (`upstream_trust`).

### Taking the root key offline (recommended after setup)

The root key is only needed to sign intermediates and the root CRL, so it should not live in the
control plane.

1. Console → Nodes → *Take the root key offline*: enter a password (≥ 12 characters) twice and
   confirm safe storage. API: `POST /api/v1/pki/ca/root/offline` `{ "password": "…" }`.
2. The control plane
   1. signs a **root CRL valid for one year** with the current revocations,
   2. exports root certificate + key as **PKCS#12** (PBES2/AES-256, HMAC-SHA256),
   3. deletes the sealed root key and stores the CRL (one transaction, audited).
3. The browser offers `opngw-root-ca.p12` **once**. Store file and password separately (offline
   medium, password manager). Without both, the root key is lost: existing certificates keep working,
   but the root CRL cannot be renewed and no new intermediate can be signed.
4. While offline, `GET /api/v1/pki/crl/root` serves the stored CRL; the console shows its expiry
   (*root CRL valid until …*). Issuance (flows 2, 3, 5) continues unchanged.
5. **Before that date** (or to revoke/sign an intermediate) bring the key online: console → Nodes →
   *Bring the root key online* with file and password, API `POST /api/v1/pki/ca/root/online`
   `{ "pkcs12_base64": "…", "password": "…" }`. The control plane only accepts it if the certificate
   equals the stored root and the key belongs to it. Afterwards the root CRL is signed on request
   again (24 h validity); take the key offline again when done – this produces a new file.

The exported file can be inspected with OpenSSL:
`openssl pkcs12 -in opngw-root-ca.p12 -nokeys`.

## 2. Target and client certificates from the console

For targets of pools with mTLS, or for API consumers (client certificates, M11).

1. A user with **config write** permission on the tenant opens *Certificates* (or
   `POST /api/v1/tenants/{tenant}/certificates`):

   ```json
   { "profile": "server", "common_name": "orders", "names": ["orders.internal", "10.0.0.7"],
     "validity_days": 90, "csr": null, "pkcs12_password": null }
   ```

   - `profile`: `server` (serverAuth) or `client` (clientAuth); `node` is reserved for nodes.
   - `names`: DNS names and IP addresses (SAN); `validity_days`: 1–397, default 90.
   - **With `csr`** (PEM): the key stays with the requester; only the public key is used.
   - **Without `csr`**: a key pair (ECDSA P-256 by default) is generated and returned **once**;
     with `pkcs12_password` (≥ 8 characters) additionally as PKCS#12.
2. The tenant CA signs; validity starts 5 minutes in the past (clock skew); serial: 128 random bits;
   the CRL distribution point is `{public_url}/api/v1/pki/crl/tenant`.
3. Response: certificate, chain (leaf + tenant CA), root, key/PKCS#12 if generated. The control plane
   stores the certificate (not the key) and audits the issuance.
4. Install the chain and key on the target; trust the **root** for incoming client certificates if
   the target authenticates the gateway (recommended).
5. Later: download again without key via `GET …/certificates/{serial}/pem`; revoke via *Revoke*
   (`POST …/certificates/{serial}/revoke`) – it appears in the next tenant CRL.

**Renewal:** manual (issue a new certificate). For automatic renewal use flow 5.

## 3. Gateway client certificate (mTLS gateway → target)

Fully automatic; nothing to do besides marking the pool as mTLS (`tls`, console → Targets).

1. After subscribing to the sync API, and then every hour, the gateway checks
   `state_dir/upstream-client.pem`: missing, or **less than a third of its lifetime left** → renew.
2. The gateway **generates an ECDSA P-256 key locally**, creates a CSR and calls the sync RPC
   `Certify` (TLS 1.3, authenticated with its node token).
3. The control plane issues a **client** certificate from the tenant CA:
   `CN=opngw gateway <node name>`, 30 days, no SANs; it records and audits it.
4. The gateway stores key (mode 0600) and chain in its state directory and switches its upstream TLS
   client atomically; open connections finish with the old certificate.
5. Requests to pools with `tls` use TLS 1.3, verify the target against the opngw root and present
   this client certificate. If issuance fails (PKI not set up), traffic to plain pools is unaffected
   and the gateway retries hourly.

Static setups without control plane: `[upstream_tls] ca/cert/key` in `gateway.toml`.

## 4. Public listener certificates (ACME client)

For host names that clients reach over the internet.

```mermaid
sequenceDiagram
    actor Admin
    participant CP as Control plane
    participant CA as ACME CA (Let's Encrypt)
    participant GW as Gateways (all)
    Admin->>CP: POST /tenants/{t}/public-certificates {hosts}
    CP->>CP: hosts = hosts of the tenant's routes? → store "pending"
    CP->>CA: new order (account sealed in DB)
    CA-->>CP: HTTP-01 challenges (token, key authorization)
    CP->>GW: signed snapshot with challenges
    GW-->>CP: report version applied
    CP->>CA: challenges ready
    CA->>GW: GET http://host/.well-known/acme-challenge/{token}
    GW-->>CA: key authorization
    CP->>CA: finalize (CSR, key generated in CP)
    CA-->>CP: certificate chain
    CP->>CP: store chain + sealed key → "valid"
    CP->>GW: signed snapshot with chain (no key)
    GW->>CP: sync RPC ListenerKey(id)
    CP-->>GW: private key (TLS, node token)
    GW->>GW: key → state_dir/listener (0600), SNI table swapped
```

1. **Request** – console → Certificates → *Public certificates* or
   `POST /api/v1/tenants/{tenant}/public-certificates` `{ "hosts": ["api.example.com"] }`
   (config write permission). Checks:
   - `[acme]` is configured;
   - 1–20 fully qualified names; wildcards (`*.example.com`) only with `dns-01`;
   - **every name is the host of one of the tenant's own routes** – all tenants' DNS points at the
     same gateways, so a passed HTTP-01 check alone does not prove which tenant owns a name;
     `*.example.com` needs a route host directly below `example.com`;
   - the validation method: `"challenge": "http-01"` (default), `"tls-alpn-01"` or `"dns-01"` with
     `"dns_provider_id"` (see below);
   - no name is already part of another certificate.
   The certificate is stored as `pending`; the issuer is woken up (response `202 Accepted`).
2. **Order** – the control plane's issuer (runs on wake-up and every 5 minutes) uses one ACME
   account per directory (created on first use with the configured contacts; credentials sealed) and
   creates an order for the names.
3. **Challenges** – for each pending authorization it takes the HTTP-01 token and key authorization
   (not secret), stores them and publishes a new snapshot. Every gateway answers
   `GET /.well-known/acme-challenge/<token>` on its HTTP listener; other plain HTTP requests get
   `308` to `https://<host><path>`.
4. **Propagation** – the CA is told to validate only after every gateway seen within the last
   90 seconds reports the new snapshot version (at most 30 seconds of waiting).
5. **Validation and finalize** – the CA fetches the token from any gateway; the control plane waits
   for `ready` (≤ 2 minutes), generates a fresh key, sends the CSR and downloads the chain.
6. **Distribution** – chain and validity are stored (`valid`), the key sealed; challenges are
   removed; a new snapshot carries the chain. Each gateway fetches the key once via `ListenerKey`
   (only for certificates in the snapshot) and stores it as
   `state_dir/listener/<id>-<chain hash>.key` (0600). Keys of removed certificates are deleted.
7. **Serving** – per TLS handshake the gateway picks by SNI: exact host → `*.parent` wildcard → the
   default certificate from `gateway.toml`. Swapped atomically, no restart.
8. **Renewal** – when two thirds of the lifetime have passed, steps 2–7 repeat with a new key (new
   key file name, so gateways fetch it). **Failures** are stored as `last_error` (shown in the
   console); a valid certificate stays in use and the next attempt follows after 15 minutes.
9. **Removal** – *Delete* (`DELETE …/public-certificates/{id}`) republishes without it; its hosts
   fall back to the default certificate.

### Validation methods (ADR-0018)

| Method | Needs | Wildcards | How |
|---|---|---|---|
| `http-01` | port 80 on the gateways (`listener.http_address`) | no | steps 3–5 above |
| `tls-alpn-01` | port 443 (the TLS listener) | no | host + key authorization in the snapshot; every gateway answers handshakes with ALPN `acme-tls/1` for that host with a self-signed certificate carrying the `acmeIdentifier` extension |
| `dns-01` | a DNS provider of the tenant | yes | the control plane writes `_acme-challenge.<name>` TXT records, waits the propagation time, lets the CA validate and removes the records |

**DNS providers** – console → Certificates → *Public (ACME)* → *New DNS provider*, or
`POST /api/v1/tenants/{tenant}/dns-providers`:

```json
{ "name": "cloudflare-prod", "kind": "cloudflare", "secret": "<API token>", "propagation_seconds": 30 }
{ "name": "own-dns", "kind": "webhook", "url": "https://dns-hook.example.com/acme", "secret": "<bearer token>" }
```

- `cloudflare`: API token with "Zone → DNS → Edit" for the zones; the zone is found by walking up
  the name.
- `webhook`: the control plane calls `POST {url}/present` and `POST {url}/cleanup` with
  `{"fqdn": "_acme-challenge.example.com.", "value": "<TXT value>"}` and `Authorization: Bearer
  <secret>` (if set); any 2xx is success. The URL must start with a prefix the operator lists in
  `[acme] dns_webhooks` – tenants choose the URL, so only list services meant for them.
- Credentials are sealed (`dns-provider:<id>`) and never returned; a provider used by a certificate
  cannot be deleted.

## 5. Target certificates via the internal ACME server

For targets that should renew their own certificates with standard tooling (certbot, lego, Caddy,
cert-manager). Step-by-step client commands: [internal-acme.md](internal-acme.md).

```mermaid
sequenceDiagram
    actor Admin
    participant CP as Control plane (ACME server)
    participant T as Target (ACME client)
    Admin->>CP: create binding key (console)
    CP-->>Admin: directory URL, kid, HMAC key (once)
    Admin->>T: configure client with these values
    T->>CP: newAccount (JWS + external account binding)
    CP->>CP: HMAC valid, key of this tenant → account
    T->>CP: newOrder {identifiers}
    CP->>CP: every identifier a target of the tenant's pools? → order "ready"
    T->>CP: finalize (CSR)
    CP->>CP: tenant CA signs (30 d, names from the order)
    T->>CP: download certificate chain
```

1. **Binding key** – a user with config write permission creates one (console → Certificates →
   *Internal ACME server*, API `POST /api/v1/tenants/{tenant}/acme-server/eab-keys`
   `{ "name": "orders team" }`). The response shows **once**: directory URL
   `{public_url}/acme/{tenant}/directory`, key id and HMAC key (256 bit, stored sealed).
2. **Account** – the ACME client sends `newAccount` signed with its account key (ES256, ES384, EdDSA
   or RS256) plus the external account binding (HS256 over its public key with the HMAC key). Each
   request must carry a fresh nonce and the exact URL in its protected header. The account belongs to
   the binding key's tenant; one key per account, an existing key returns the existing account.
3. **Order** – `newOrder` with DNS names and/or IP addresses. Every identifier must be a **target in
   one of the tenant's pools** (`host:port`, the host part counts); otherwise
   `rejectedIdentifier`. Wildcards are rejected.
4. **Authorization by policy** – the order is `ready` at once; its authorizations are `valid`. No
   challenge server is contacted: internal targets are usually not reachable from the control plane,
   and the binding key plus the pool configuration already decide what may be issued (the same trust
   as issuing in the console).
5. **Finalize** – the client sends its CSR; the tenant CA issues a **server** certificate for
   30 days with exactly the order's names (CN = first name). Recorded and audited like flow 2; the
   order can only be finalized once.
6. **Download** – `application/pem-certificate-chain` (leaf + tenant CA).
7. **Renewal** – the client's own timer (e.g. `certbot renew`) repeats steps 3–6.
8. **Ending access** – delete the binding key: its accounts are deleted, further orders fail.
   Already issued certificates stay valid until revoked on the certificates page.

## 6. Node identities (edge ↔ gateway)

Nodes authenticate each other with certificates of the infrastructure CA; no operator action is
needed.

1. After subscribing, every node creates a key pair, sends a CSR with
   `Certify { purpose: "node" }` and gets `spiffe://opngw/<edge|gateway>/<node id>` for 14 days
   (stored in `state_dir/node-identity.pem/.key`, key 0600). Renewal starts when a third is left.
2. The snapshot lists the infrastructure CA and the ids of all registered edge and gateway nodes
   (`node_trust`); registering or removing a node publishes a new version.
3. A gateway with `listener.edge_address` accepts TLS 1.3 connections there only from edge nodes in
   that list; edges accept only gateways in the list. A removed node is rejected with the next
   version even though its certificate has not expired.

Together with the gateway's client certificate towards targets (section 3) and ACME for the public
listener (section 4) the path client → edge → gateway → target is encrypted end to end, and every
certificate on it is renewed automatically.

## Revocation and CRLs

- Revoke tenant certificates in the console or via `POST …/certificates/{serial}/revoke`.
- CRLs are public: `GET /api/v1/pki/crl/{root|infra|tenant}` (DER, `Cache-Control: max-age=300`),
  signed on request with 24 h validity and an increasing CRL number; the root CRL is the stored one
  while the root key is offline (one year).
- Issued certificates point to `{public_url}/api/v1/pki/crl/tenant` (CRL distribution point) and to
  the OCSP responder `{public_url}/api/v1/pki/ocsp/tenant` (authority information access).

### OCSP

The control plane answers OCSP requests (RFC 6960) for the CAs whose key is online:

- `POST /api/v1/pki/ocsp/{infra|tenant}` with an `application/ocsp-request` body, or
  `GET /api/v1/pki/ocsp/{infra|tenant}/{base64 request}` (cacheable for 5 minutes).
- Answers are signed by the issuing CA itself and valid for 4 hours; a nonce in the request is
  echoed. `good` = issued by this CA and not revoked, `revoked` = with the revocation time,
  `unknown` = not issued by this CA. The root (offline) answers `unauthorized`; use its CRL.
- A revocation is visible in OCSP immediately (no deployment, no cache in the control plane).

Check a certificate by hand:

```sh
curl -so tenant.pem https://control.example/api/v1/pki/ca/tenant
curl -so root.pem https://control.example/api/v1/pki/ca/root
openssl ocsp -issuer tenant.pem -cert orders.pem \
  -url https://control.example/api/v1/pki/ocsp/tenant \
  -CAfile root.pem -verify_other tenant.pem
# Response verify OK
# orders.pem: good
```
- Public listener certificates are revoked at the public CA's side (not implemented; delete them
  and let them expire).

## Where things are stored

| Item | Location | Protection |
|---|---|---|
| CA keys | control plane DB `certificate_authorities` | sealed (master key) |
| Root key while offline | your PKCS#12 file | your password |
| Issued certificates (no keys) | DB `certificates` | – (public data) |
| Public listener keys, ACME account | DB `public_certificates`, `acme_account` | sealed |
| EAB HMAC keys | DB `acme_eab_keys` | sealed |
| Gateway client key | `state_dir/upstream-client.key` on the node | file mode 0600 |
| Public listener keys on gateways | `state_dir/listener/*.key` | file mode 0600 |
