# ADR-0154: TURN and STUN on edge nodes with short-lived credentials per key

- **Status:** accepted
- **Date:** 2026-12-05
- **Context:** M27 item "TURN/STUN on edge nodes (UDP, TCP, TLS on 443) with short-lived
  credentials per application and usage metering"; ADR-0024 (edge tier), ADR-0010 (sync API),
  ADR-0083 (bindings), ADR-0110 (usage metering); RFC 8489 (STUN), RFC 8656 (TURN), RFC 6544 §3
  (framing over TCP), draft-uberti-behave-turn-rest (time-limited credentials); Cloudflare's TURN
  service as the model: `developers.cloudflare.com/realtime/turn`, TURN keys
  (`/accounts/{id}/calls/turn_keys`) and the credentials API
  (`rtc.live.cloudflare.com/v1/turn/keys/{key}/credentials/generate-ice-servers`)

## Context

WebRTC peers behind symmetric NATs or strict firewalls only connect through a relay. Applications
on opngw use a third-party TURN service today (Cloudflare, Twilio, Xirsys) or run coturn
themselves. The edges (ADR-0024) are opngw's public entry tier: they already have public
addresses, the listener certificates and a sync stream to the control plane, so they are where a
relay belongs. Cloudflare's model is small and widely used:

- a **TURN key** per account (a name, a key id and a secret API token shown once);
- a **credentials API**: `POST /v1/turn/keys/{key_id}/credentials/generate-ice-servers` with
  `Authorization: Bearer <api token>` and `{"ttl": <seconds>}` answers `201 {"iceServers": [{"urls":
  ["stun:…"]}, {"urls": ["turn:…?transport=udp", "turn:…?transport=tcp", "turns:…:443?transport=
  tcp"], "username", "credential"}]}`; `…/credentials/generate` answers the older single-object
  form; `…/credentials/{username}/revoke` ends a credential before its TTL;
- relayed bytes billed per key (egress), STUN free.

## Decision

### 1. The relay runs inside `opngw-edge`

- A new optional `[turn]` section in `edge.toml` turns the relay on; an edge without it is
  unchanged.
- **Own protocol implementation** in `opngw-proxy` (`turn` module): the STUN/TURN codec (message
  integrity with HMAC-SHA1, FINGERPRINT, the long-term credential mechanism with NONCE and REALM),
  Binding, Allocate, Refresh, CreatePermission, ChannelBind, Send/Data indications and ChannelData
  (UDP relays only; TCP relaying of RFC 6062 is not offered, as at Cloudflare). webrtc-rs' `turn`
  crate was considered and left out: it relays to any address (no peer filter, so a credential
  would reach the edge's private network), it has no TCP or TLS client transport, and its byte
  counters exist only when an allocation closes; adding all three would mean a fork. The codec is
  small, fuzzable and tested against RFC 5769's test vectors.
- **Transports** (all optional, defaults in brackets):
  - `udp` [`0.0.0.0:3478`]: STUN and TURN over UDP;
  - `tcp` [`0.0.0.0:3478`]: STUN/TURN over TCP with RFC 6544 framing;
  - `tls` [off]: TURN over TLS on its own port (5349) with the listener certificates;
  - `on_https` [true]: **TURN over TLS on the HTTPS listener (443).** After the TLS handshake the
    edge reads the first byte: a fresh TURN connection starts with a STUN message (Binding or
    Allocate), whose first byte is below 0x40, while HTTP/1 starts with an uppercase method letter
    and HTTP/2 with `PRI` (both 0x41 or above). A negotiated ALPN of `h2` or `http/1.1` skips the check.
    Clients that only reach 443/TCP therefore still connect, the case Cloudflare covers with
    `turns:…:443`.
- **Relay sockets:** UDP ports from `relay_ports` [`49152-65535`] on `relay_bind`
  [the unspecified address]; the address announced in XOR-RELAYED-ADDRESS is `relay_address`
  (the edge's public address; required when the edge is behind NAT, otherwise the bound address).
- **Peer filter:** a permission, channel or Send indication toward a loopback, private (RFC 1918,
  ULA), link-local, CGNAT, multicast, documentation, unspecified or IPv4-mapped address is refused
  with 403, unless the address is in `allowed_peers` (CIDRs from the edge's configuration), is one
  of the edge's own relay addresses (relay to relay, the common case for two relayed peers) or is
  a media node's media address from the snapshot (ADR-0155). This is the coturn
  `denied-peer-ip` default and closes the edge's network to credentials.
- **Limits:** allocation lifetime 600 s by default and at most 3600 s (Refresh), 10 permissions
  and channels per allocation each up to 300 s, `max_allocations_per_key` [1000] per edge,
  `max_allocations` [10 000] per edge; per client address the edge's connection limits apply on
  TCP and at most 10 allocations per UDP source address.

### 2. Keys and credentials

- **TURN keys** belong to a tenant and optionally to one application (the ROADMAP's "per
  application"; Cloudflare's are per account). `POST /tenants/{t}/realtime/turn/keys {name,
  application_id?}` answers `201 {uid, key, name, application_id, created, modified}` with the API
  token `key` shown once (stored as SHA-256); `GET` lists, `GET|PATCH|DELETE …/keys/{uid}` read,
  rename and delete (`config:write`, audited `realtime.turn_key.create|update|delete`). Deleting a
  key ends every credential issued under it at the next snapshot.
- **The credentials API** is served on the management API under `/realtime/v1`, so a client
  swaps the base URL `https://rtc.live.cloudflare.com/v1` for `https://<api host>/realtime/v1`:
  - `POST /realtime/v1/turn/keys/{uid}/credentials/generate-ice-servers` with the key's token,
    body `{"ttl"}` (seconds, default 86 400, at most 172 800 like Cloudflare; ≤0 is 400), answers
    `201 {"iceServers": [{"urls": [stun…]}, {"urls": [turn…, turns…], "username",
    "credential"}]}`;
  - `POST …/credentials/generate` answers `201 {"iceServers": {"urls", "username",
    "credential"}}`;
  - `POST …/credentials/{username}/revoke` answers 204; the username stays revoked until it
    expires.
- **Credential format** (TURN REST): `username = "<expiry unix seconds>:<key uid>:<8 random
  base64url chars>"`, `credential = base64(HMAC-SHA1(key secret, username))`, with `key secret =
  HMAC-SHA256(turn master, "opngw-turn-key:" + uid)`. The 32-byte **turn master** is created once
  per installation and sealed in the vault; nothing per credential is stored, so issuing scales
  without writes.
- **URLs** come from `[realtime.turn]` in `control.toml`: `hosts` (the public names or addresses
  of the edges, e.g. `turn.example.com`; empty turns the API off with 503 `turn_not_configured`),
  `udp_port` [3478], `tcp_port` [3478], `tls_port` [443] and `stun_only` [false]. The answer lists
  `stun:<host>:<udp_port>`, `turn:<host>:<udp_port>?transport=udp`,
  `turn:<host>:<tcp_port>?transport=tcp` and `turns:<host>:<tls_port>?transport=tcp` per host.

### 3. What the edges receive

- The snapshot gets `turn: {realm, keys: [{uid, tenant}], revoked: [{username, expires}],
  media_peers: ["ip:port"]}`, left out while no key exists so older edges accept it. Revoked
  usernames leave it when they expire. Gateways ignore the section.
- The master reaches the edges through the existing sync method `IntrospectionSecret` with the
  snapshot's `secret_id` (answered to edges only; gateways get 403), so no new method is needed;
  the edge keeps it with its other secrets (state directory, mode 0600) and derives each key's
  secret itself. A key that is not in the snapshot, an expired username or a revoked one is
  answered 401 like a wrong password.

### 4. Metering

- Each edge counts per key and UTC day: allocations created, relayed bytes from clients to peers
  (`bytes_in`) and from peers to clients (`bytes_out`, Cloudflare's billed egress), and STUN
  Binding answers are not counted. Counts ride on the existing `Usage` report as
  `UsageReport.turn` (`TurnUsage {key, tenant, day, allocations, bytes_in, bytes_out}`, field 4);
  a failed report puts them back.
- The control plane adds them to `realtime_usage (tenant_id, day, kind, subject)` (migration
  0180, kind `turn` with the key uid as subject; ADR-0155 adds the SFU's kinds), skipping unknown
  tenants. `GET /tenants/{t}/realtime/usage?days=1..90` answers daily totals per kind and key.
  Billing plans may price them later (ADR-0110); for now they are shown, not billed.

### 5. The `realtime` binding (TURN part)

- `kind: realtime` in `opngw.yaml` (no further keys) gives components the binding; provisioning
  creates an environment-owned TURN key named `<app>/<env>` (application set) once and keeps it.
- `env.REALTIME.turn.generateIceServers({ttl?})` answers the same `{iceServers}` as the credentials
  API, through the bindings API `POST /v1/environments/{app}/{env}/realtime/{name}/turn/ice-servers`
  with the environment's realtime token (`opngw-realtime-token`, which only the runner's bindings
  proxy holds), so components never see a TURN key. ADR-0155 and ADR-0156 add SFU and meetings
  calls to the same binding. Every SDK language gets it at once.

### 6. Console

`Realtime → TURN keys` (create with the token shown once, rename, delete) and `Realtime → Usage`
(daily relayed bytes and allocations per key) in the tenant console.

## Consequences

- The edges' public addresses relay media; operators open UDP 3478, TCP 3478 and the relay port
  range on edges that run `[turn]`. Behind NAT `relay_address` must name the public address.
- Every edge in the snapshot accepts every key; DNS round robin over edges (ADR-0024) balances
  allocations. An allocation lives on one edge; a dead edge ends it and ICE restarts.
- A leaked turn master on an edge lets an attacker mint credentials for every key; edges already
  hold TLS listener keys, so this is the same trust level.
- Without public addresses (DEV, LAN) the relay works between hosts of the LAN when the LAN is in
  `allowed_peers`.
