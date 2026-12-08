# ADR-0162: Component identities, internal mTLS and component discovery

- **Status:** accepted, implemented (§1–§4)
- **Date:** 2026-12-07
- **Context:** v0.2.0, ROADMAP M18 ("Private network per application and environment …":
  "Scoped service identities per component, optional mTLS from the internal ACME server, stable
  service discovery/configuration for SDKs"); ADR-0011 (identity header), ADR-0012 (PKI),
  ADR-0014 (internal ACME server), ADR-0053 (runner nodes), ADR-0072 (tenant network isolation),
  ADR-0083 (bindings, environment identity), ADR-0087 (service bindings), ADR-0118 (internal DNS),
  ADR-0137 (containers trust the installation root)

## Context

Each application environment has its own bridge network on the runner. Components reach each
other by component name and by `<component>[.<environment>].<application>.internal` (ADR-0053,
ADR-0118), and the host firewall keeps other environments, applications and tenants out
(ADR-0072). Data services are reached only through bindings, and the bindings proxy holds the
environment's SPIFFE certificate `spiffe://opngw/environment/<app>/<env>` for mTLS to the gateways
(ADR-0083).

Three things are missing:

- **Identity.** Inside an environment every call is anonymous HTTP. There is no identity per
  component, and the `x-opngw-caller` header of service bindings (ADR-0087 §5) is unsigned and
  names only the calling environment.
- **Certificates for internal names.** The internal ACME server issues only for pool targets,
  server profile only, and needs a hand-made EAB key (ADR-0014). Nothing issues certificates for
  `.internal` names.
- **Discovery.** `OPNGW_BINDINGS` describes resources, not the sibling components. Their ports
  and protocols are known only to whoever wrote the manifest.

## Decision

### 1. Discovery: `OPNGW_COMPONENTS` (implemented)

Every container component (not isolates, not the databases of `kind: postgres` resources) gets
`OPNGW_COMPONENTS`, a versioned JSON description of the other components it reaches by name:

```json
{"version": 1, "components": {
  "api":   {"host": "api",   "port": 8080, "protocol": "http", "url": "http://api:8080"},
  "rpc":   {"host": "rpc",   "port": 9000, "protocol": "grpc", "url": "http://rpc:9000"},
  "cache": {"host": "cache", "port": 6379, "protocol": "tcp"}
}}
```

- **Which components are listed.** Components with a `port` that run as containers.
  Left out: workflows (they run per invocation), isolates, workers that are only built
  (`replicas: 0`, ADR-0136 addendum 2026-12-07), and the databases (reached through bindings,
  ADR-0083).
- **Entries.** `url` is cleartext `http://<host>:<port>` for `http`, `http2` and `grpc` inside
  the network; `tcp` has none. The host is the bare component name, which always resolves; the
  `.internal` names depend on internal DNS being on (ADR-0118).
- **Stability.** `version` rises only for a change that breaks readers. Readers ignore unknown
  fields and refuse a higher version.
- **Runner.** Passes the variable to containers (it is in the runner's list of `OPNGW_`
  variables containers get), from opngw-agent with this change; older runners drop it.
- **SDKs.** Every SDK reads it: `components()`, `component(name)` with `host`, `port`,
  `protocol`, `url` and `address` (`host:port`, the gRPC target).
- **Browsers.** The names resolve only inside the environment's network, never in a browser:
  browser code uses a public route or a same-origin proxy.

### 2. Component identities

- **Identity.** Each component has the SPIFFE ID `spiffe://opngw/component/<app>/<env>/<component>`.
- **Keys and certificates.**
  - The runner generates each component's key pair on the node and sends a CSR with the runner
    RPC `Identities` (one per workload, only for workloads assigned to that runner). The control
    plane signs it with a new **workload intermediate** (`workload`), created under the
    installation root on first use (the root key must be online then; ADR-0012).
  - The certificate carries the URI SAN above and the DNS SANs `<component>` and
    `<component>.<environment>.<application>.internal`. It serves as both server and client, is
    valid for 7 days; the runner renews it with a new key pair when less than 2 days are left.
  - The control plane never sees a component's private key.
- **Delivery.**
  - The runner copies `/etc/opngw-identity/{tls.crt,tls.key,ca.pem}` into the component's
    containers before they start and again into the running ones on renewal, the same way as the
    installation's root CA (ADR-0137). It sets `OPNGW_IDENTITY_DIR=/etc/opngw-identity`.
    `tls.crt` holds the certificate and the workload CA; `ca.pem` is the installation root.
  - Not a tmpfs mount: Docker's archive copy does not reach into tmpfs mounts, and a host bind
    mount would break the rule that containers get no host paths. Components with a read-only root
    file system therefore get no identity; today only the generated PostgreSQL has one, and it
    is reached through bindings.
  - A control plane without the RPC or without a PKI is not an error: containers start without
    an identity and the runner asks again after 10 minutes.
- **Tokens for HTTP.**
  - The bindings proxy mints a token at
    `GET http://opngw-bindings/v1/identity/token?aud=<component | app/env/component>`.
  - The token is a JWT valid for 5 minutes and scoped to that audience. Its `sub` is the caller's
    SPIFFE ID, and it is bound to the source address the proxy saw and the calling container's
    identity.
  - It is signed with the component's key and carries the certificate chain (`x5c`), so a
    receiver verifies it against the workload intermediate.
- **Callers.**
  - `components.<c>.callers: [<component> | <app>/<env>/<component>]` lists who may call a
    component.
  - **It is enforced by the receiver's SDK** (`verifyCaller`), **not by the network.** Traffic
    inside the environment stays open (Docker ICC), so `callers` is no firewall. Per-container
    firewalling is out of scope.
  - Service bindings across applications (ADR-0087) carry the caller's token in place of relying
    on the unsigned `x-opngw-caller`.

### 3. Optional mTLS, and the internal ACME server for `.internal` names

- **mTLS.** `components.<c>.mtls: optional | required` makes the SDK's server helpers present §2's
  certificate and ask for (`optional`) or require (`required`) a client certificate from the
  workload intermediate. The SDK's HTTP and gRPC clients present the caller's certificate.
- **ACME.**
  - The internal ACME server (ADR-0014) also issues for the tenant's `.internal` component names,
    for software that brings its own ACME client and keys (Caddy, Traefik, certbot).
  - opngw creates an environment-bound EAB key itself and passes `OPNGW_ACME_DIRECTORY`,
    `OPNGW_ACME_EAB_KID` and `OPNGW_ACME_EAB_HMAC` (as a secret).
  - Orders are allowed only for names of that environment.

### 4. HTTP/2 and gRPC over service bindings

Caller to bindings proxy is h2c with prior knowledge, and proxy to gateway uses ALPN `h2`, so
targets with `protocol: http2 | grpc` can be called across applications. Today that path is
HTTP/1.1 only.

## Alternatives considered

- **The control plane generates component keys and pushes them, as it does for the environment
  certificate.** Rejected: it would see every component's private key, and the CSR path costs one
  more round of the bindings sync it already runs.
- **The internal ACME server as the only path, with no pushed certificates.** Rejected as the only
  path: every container would need an ACME client and its own renewal. It stays the second path
  (§3) for software that wants its own keys.
- **A network policy for `callers`** (per-container firewall rules on the bridge): out of scope
  for v0.2.0. The runner's firewall works per bridge (ADR-0072), and per-container rules would
  have to follow every restart and every address change.

## Consequences

- SDKs find their siblings without configuration; ports and protocols stay defined only in the
  manifest.
- Once §2 is in place, a component can prove who it is to another component and across
  applications without shared secrets, and the control plane never holds those keys.
- `callers` and `mtls` are application-level guarantees. The docs say plainly that the
  environment's network itself stays open between its components.

## Addendum 2026-12-08: tokens are signed by the SDK, `callers` extends ADR-0087

### Why not the bindings proxy

§2 had the bindings proxy mint caller tokens. The proxy is a separate process (ADR-0083) that holds
the environments' identities, not the components' keys, and it attributes a connection to an
environment, not to a container. Minting per component would mean pushing every component's key
into the proxy and keeping a container-address → component map current across every restart and
address change. Binding the token to the source address adds little inside an environment network
that is open between its components (§2, Callers).

### Tokens

- **Signer.** The calling component's SDK signs the token itself with its own key from §2. Only the
  holder of that key can produce it; the key never leaves the component.
- **Format.** A compact JWS (`typ: JWT`, `alg: ES256`) with `x5c` = the component certificate and
  the workload CA (DER, base64), and the claims:
  - `iss` = `sub` = the caller's SPIFFE ID;
  - `aud` (required) = the target's SPIFFE ID `spiffe://opngw/component/<app>/<env>/<component>`;
  - `iat`, `exp` = `iat` + at most 300 s, and `jti` (128 random bits, base64url).
- **Verification** (`verifyCaller`):
  - The chain must lead from `x5c` to the installation root in `ca.pem`, through an intermediate
    named `opngw workload CA`, and the leaf must be valid now.
  - `sub` must equal the leaf's URI SAN.
  - `aud` must equal the receiver's own SPIFFE ID. A token for another component is refused, so
    it cannot be passed on.
  - `exp - iat` ≤ 300 s, and `iat`/`exp` are checked with ±60 s of clock skew.
  - `jti` is remembered until `exp` and refused a second time (per receiving process).
  - Finally `callers` (below) decides.
- **Rotation.** The SDK reads `tls.key` and `tls.crt` again when their modification time changes
  (at least on every signature after a change), and never keeps a key past its certificate's
  `notAfter`. Verification reads `ca.pem` the same way.
- **Transport.** `Authorization: Opngw-Identity <token>` on HTTP and gRPC metadata
  `opngw-identity`; service bindings across applications pass the header through unchanged.
- **Test vectors.** One fixed key, chain and clock in `sdk/testdata/identity/` (in the SDK
  repository): every SDK verifies the vectors (valid, wrong `aud`, expired, skewed, replayed,
  foreign chain, caller not listed), and a token signed by each SDK is verified by every other
  in its parity test.

### Isolates (workers in workerd)

Isolates have no file system for `/etc/opngw-identity`. The runner generates and renews their key
pair the same way and gives each isolate worker its identity as three workerd `text` bindings
(`OPNGW_IDENTITY_CERT`, `OPNGW_IDENTITY_KEY`, `OPNGW_IDENTITY_CA`), visible only to that worker,
and reloads the isolate host's configuration on renewal. The TypeScript SDK signs with WebCrypto
from these bindings when the files do not exist. The key is as exposed to the component's own code
as a container's key file is. It never appears in logs, deployment events, `opngw translate` output,
the assignment's diagnostics or the console (tested).

### `callers`

`components.<c>.callers` already lists the applications that may reach a component through a
service binding (ADR-0087 §5, checked when the caller's plan is made). It is extended, not
replaced:

- `<application>`: any component of that application (as before);
- `<application>/<component>`: only that component;
- the component's own application name (with or without `/<component>`) admits its siblings.

Every pattern is limited to the receiver's own environment name: a caller in
`preview-pr-3` never matches a receiver in `production`, so previews never reach production.

The control plane resolves the names to SPIFFE ID patterns and always passes `OPNGW_CALLERS`
(`{"version": 1, "callers": ["spiffe://opngw/component/<app id>/<env>/", "spiffe://opngw/component/<app id>/<env>/<component>"]}`;
a pattern ending in `/` is a prefix). **Without a `callers` field** the list holds only the
component's own application and environment: `verifyCaller` admits siblings and nobody else.
(For service bindings, ADR-0087's plan-time check keeps its own default, every application of the
tenant.) Applications that do not exist yet are left out until they do (the plan is made again
when an application is created). `verifyCaller` admits a caller whose `sub` matches a pattern;
without `OPNGW_CALLERS` (an older control plane) it refuses every token.

## Addendum 2026-12-08: §3 in detail (mTLS, environment-bound ACME keys)

### mTLS

- `components.<c>.mtls: optional | required` (no default: plain HTTP as today). The control plane
  passes `OPNGW_MTLS=optional|required` to that component, and its entry in the siblings'
  `OPNGW_COMPONENTS` gains `"tls": true` with an `https://` URL, so clients know to use TLS.
- Every SDK offers a server helper and a client helper, built from the files of §2 and re-read
  when they change (as the caller tokens are):
  - the server presents `tls.crt`; with `optional` it asks for a client certificate, with
    `required` it refuses a handshake without one;
  - a client certificate is accepted only if its chain ends at `ca.pem` through the
    `opngw workload CA` (a component) or through the tenant mTLS intermediate (the tenant's
    gateways, ADR-0012, which reach public routes and readiness checks);
  - `peerCaller(connection)` returns the component (as `verifyCaller` does, `OPNGW_CALLERS`
    applied) or `gateway` for a gateway certificate, or nothing without a certificate;
  - the client presents the caller's `tls.crt` and checks the server's chain to `ca.pem` and the
    component's name (a SAN of §2).
- The gateways speak TLS to a component with `mtls` (public routes, readiness checks, service
  bindings), check its certificate's SAN against the component name and present the tenant's
  target client certificate, as they do for TLS targets today.
- Shared test vectors (certificates and handshake cases) in the SDK repo, as for the caller
  tokens; every language runs them.

### ACME keys bound to an environment

- `components.<c>.acme: true` asks for an EAB key. The first such component of an environment
  makes the control plane create one key for the application environment (`acme_eab_keys`
  gains `application_id` and `environment`; a key without them stays a tenant key of ADR-0014).
- The HMAC is generated by the control plane, sealed in the vault and **write-only**: no API,
  console page, event, log or snapshot shows it, not even once. It reaches only the components
  with `acme: true`, through the runner's secret path, as `OPNGW_ACME_EAB_HMAC`, next to
  `OPNGW_ACME_DIRECTORY` and `OPNGW_ACME_EAB_KID`.
- Every environment has its own key, previews included; a key never serves two environments.
- An order with an environment-bound key may name only
  `<component>.<environment>.<application>.internal` of that environment's components (the
  explicit form; neither bare component names nor the production short form
  `<component>.<application>.internal`). So a preview's key can never obtain a certificate for a
  production name. Certificates come from the workload CA, server profile, 30 days.
- **Rotation**: `POST …/environments/{env}/acme-key/rotate` makes a new key; the next
  deployment (or the restart the call triggers with `restart: true`) passes it; the old key stays
  valid for 24 hours, then it and its accounts are removed. **Revocation**:
  `DELETE …/environments/{env}/acme-key` removes the key, its accounts and the environment's
  secret at once; certificates already issued stay valid until revoked under certificates. The
  next deployment makes a new key if a component still asks. Deleting the environment removes
  its key.
- Audit: creation, rotation, revocation and every issuance (with the key's application and
  environment) are audit events; the HMAC is never part of one.

### Delivered (2026-12-08)

- **Gateways.** Pools of components with `mtls` have `tls` and `tls_name` (the component's
  name): the gateway checks that name in the certificate instead of the published address and
  sends it as SNI, with the existing target TLS client (one cached client per name). Service
  bindings to such a component get `tls_name` in the bindings snapshot, and the bindings
  listener opens TLS to the target with the same client certificate. The gateways' target client
  certificates (tenant mTLS CA) now carry `spiffe://opngw/<role>/<node id>`; the console never
  issues `spiffe://` names, so components tell a gateway from other client certificates of that
  CA. Gateways that have not renewed their client certificate yet are refused by `required`
  components until they do.
- **Readiness.** The runner checks a component with `mtls` over TLS with the component's own
  identity (it holds the key it generated); without an identity yet the component is not ready.
- **Manifest.** `mtls` and `acme` need a container with a port: isolates, workflows, workers
  with no replicas and components without a port are refused with a message saying why.
- **ACME keys.** Migration 0213 adds `application_id`, `environment` and `retire_at` to
  `acme_eab_keys`. The allowed names come from the environment's two newest deployments, so a
  component that is still rolling out can order. A sweeper removes rotated keys after their grace
  every 10 minutes; orders check the grace themselves.
- **SDKs.** Server and client helpers in all six languages with shared handshake vectors,
  including a rotation case (new handshakes see the renewed certificate, established connections
  stay open). Node.js and Python close a connection with a client certificate of neither kind
  right after the handshake, before any data, as their TLS stacks have no verification hook.

## Delivered 2026-12-08: §4 HTTP/2 and gRPC over service bindings

- The runner's bindings proxy serves HTTP/2 with prior knowledge on the environment's bindings
  address: a request whose authority is a service binding's name (`http://payments`, a gRPC
  channel to `payments:80`) goes on as HTTP/2; the SDK endpoint (`opngw-bindings`) keeps its
  bindings RPC. HTTP/1.1 requests and the bindings RPC's `/v1/service/` (isolates) stay
  HTTP/1.1 to the target, as before.
- The proxy offers ALPN `h2` to the gateways' bindings listener, which now advertises `h2` and
  `http/1.1`; data bindings offer nothing and are unchanged. To a component with `mtls` the
  gateway offers the protocol the client negotiated, so the component's TLS server speaks
  HTTP/2; to other components the bytes pass unchanged (HTTP/2 with prior knowledge).
- `te: trailers` is kept for HTTP/2 (the only value RFC 9113 allows, needed by gRPC), the
  component is the `:authority`, and trailers flow both ways; hop-by-hop headers are still
  dropped and `x-opngw-caller`/`x-opngw-entrypoint` set as for HTTP/1.1.
- HTTP/2 connections through the gateways are reused per binding (opngw-agent, 2026-12-08):
  the least busy one takes the next call, another opens past 100 calls in flight, at most 8 per
  binding, dropped after 60 s unused or when closed; a call a closing connection did not take
  goes on a new one. Each gateway connection reaches one instance, so a busy binding spreads
  over up to 8. HTTP/1.1 calls keep their own connection each.

