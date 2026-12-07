# ADR-0155: A WebRTC SFU on media nodes, compatible with Cloudflare Realtime SFU

- **Status:** accepted
- **Date:** 2026-12-05
- **Context:** M27 item "WebRTC SFU on media nodes: sessions, tracks, simulcast, recording into
  buckets"; ADR-0154 (TURN on edges, `realtime` binding, `realtime_usage`), ADR-0053 (runner
  nodes, `opngw-agent`), ADR-0061 (storage nodes and buckets), ADR-0010 (sync API, setup keys);
  Cloudflare Realtime SFU as the model: `developers.cloudflare.com/realtime/sfu`, its HTTPS API
  (`rtc.live.cloudflare.com/v1/apps/{appId}/sessions/new`, `…/tracks/new`, `…/renegotiate`,
  `…/tracks/close`, `…/datachannels/new`, `GET …/sessions/{id}`); str0m (sans-I/O WebRTC in Rust)

## Context

Group calls need a selective forwarding unit: every participant sends its tracks once and
receives the tracks it asks for. Cloudflare's SFU has no rooms or participants; it has **apps**
(id and secret), **sessions** (one PeerConnection each) and **tracks** (a local track is pushed by
the session's client, a remote track pulls a track of another session by session id and track
name). The application's backend makes every call with the app secret and passes SDP between its
clients and the API; RealtimeKit (ADR-0156) is built on top. A compatible API lets existing
applications move by changing the base URL and lets ADR-0156 reuse it.

Where the SFU runs: runners host tenant code inside private networks and publish ports only on
private addresses (ADR-0053); an SFU needs a public UDP port per node, steady CPU and no tenant
code next to it. Edges are public but must stay stateless (ADR-0024). A separate role keeps
media off both, scales on its own and can still share a host with a runner.

## Decision

### 1. Node role `media`, served by `opngw-agent media`

- `NodeRole::Media` next to edge, gateway, runner, storage and database; nodes join with a setup
  key of that role (`opngw-agent enroll`) and cannot call the data-plane or runner methods.
- `opngw-agent media --public-address <ip> --udp <addr:port>` runs the SFU (str0m with its pure
  Rust crypto, `rust-crypto` feature) on **one UDP socket** (default port 3480): ICE-lite host
  candidate `public-address:port`, packets demultiplexed by ICE ufrag and then by the remote
  address, as in str0m's `chat` example. Clients that cannot reach it use the edges' TURN
  (ADR-0154), whose peer filter admits media nodes' addresses.
- **Control stream:** a new service `opngw.media.v1.Media` on the sync listener with one method,
  `Attach(stream MediaUp) returns (stream MediaDown)`. The node opens it and sends `Hello
  {public_address, software_version}`; the control plane sends **calls** `{id, app, tenant, op,
  session, body (JSON)}` and the node answers each with `{id, status, body}`. Every 10 s and on
  session close the node sends **reports**: open sessions per app and `MediaUsage {app, tenant,
  day, sessions, bytes_in, bytes_out, track_seconds}`. Answers time out after 10 s (504).

### 2. Apps and the API

- **Realtime apps:** `POST /tenants/{t}/realtime/apps {name}` → `201 {uid, name, secret, created,
  modified}` (secret once, stored as SHA-256), `GET`, `PATCH`, `DELETE` (`config:write`, audited
  `realtime.app.*`), like Cloudflare's `/accounts/{id}/calls/apps`. Stored in `realtime_apps`
  (migration 0181).
- **The SFU API** on the management API, `https://<api host>/realtime/v1/apps/{appId}/…` with
  `Authorization: Bearer <app secret>`, bodies and answers as Cloudflare's:
  - `POST sessions/new` (optional `{sessionDescription}`; `?thirdparty=true` accepted) → `201
    {sessionId, sessionDescription?}`;
  - `POST sessions/{id}/tracks/new` `{sessionDescription?, tracks: [{location: "local", mid,
    trackName} | {location: "remote", sessionId, trackName, mid?, simulcast?}], autoDiscover?}` →
    `{requiresImmediateRenegotiation, sessionDescription?, tracks: [{trackName, mid, sessionId,
    errorCode?, errorDescription?}]}`;
  - `PUT sessions/{id}/renegotiate {sessionDescription}` → `{sessionDescription?}`;
  - `PUT sessions/{id}/tracks/close {tracks: [{mid}], sessionDescription?, force}` →
    `{requiresImmediateRenegotiation, sessionDescription?, tracks}`;
  - `PUT sessions/{id}/tracks/update {tracks: [{mid, simulcast}]}` (preferred layer);
  - `POST sessions/{id}/datachannels/new {dataChannels: [{location, sessionId?, dataChannelName}]}`
    → `{dataChannels: [{id, dataChannelName, location, sessionId}]}`;
  - `GET sessions/{id}` → `{tracks: [{location, mid, trackName, status}], dataChannels}`.
  Errors use Cloudflare's `{errorCode, errorDescription}`.
- **Placement:** all sessions of an app live on one media node, chosen by rendezvous hashing of
  the app uid over the connected media nodes (of the tenant's data region first, ADR-0042). A
  session id encodes its node (`<node short id>.<random>`), so later calls go straight there; a
  node that disconnects ends its sessions (`410 session_gone`). Pulling a track of another node
  is out of scope (single node per app); cascading follows with demand.

### 3. Forwarding, simulcast, data channels

- A pushed track (`location: local`) is received by its session's `Rtc`; a pull creates a sender
  in the pulling session's `Rtc` with the pushed track's codec, and every media packet is written
  to all pullers (payload type rewritten per receiver, str0m's packetizer untouched: RTP mode).
  Keyframe requests (PLI/FIR) from a puller go to the pusher, at most one per second per track.
- **Simulcast:** pushed tracks with RIDs keep each layer; a pull's `simulcast: {preferredRid,
  priorityOrdering: "none"|"asciibetical", ridNotAvailable: "none"|"asciibetical"}` picks the
  layer, switching on the next keyframe; `tracks/update` changes it.
- **Data channels:** `location: local` creates a channel the session's client writes; `remote`
  subscribes to another session's channel and receives its messages (one-to-many), as Cloudflare.

### 4. Recording into buckets

- `POST /realtime/v1/apps/{appId}/sessions/{id}/recordings {tracks: [trackName…], bucket,
  prefix?}` (opngw's; Cloudflare records only in RealtimeKit) starts recording pushed tracks;
  `DELETE …/recordings/{rid}` stops. Audio is written as Ogg/Opus, video as IVF (VP8/VP9/AV1),
  one object per track, `<prefix><session>/<trackName>-<start>.ogg|ivf`, uploaded in parts to the
  tenant's bucket through the storage node's S3 API with a key the control plane issues for the
  recording. Muxing into WebM/MP4 is a later job (Stream, ADR-0131).

### 5. Metering, binding, console

- Usage per app and day in `realtime_usage` (kind `sfu`, subject the app uid): sessions,
  bytes in and out, track-seconds; `GET /tenants/{t}/realtime/usage` includes it.
- The `realtime` binding gets `env.REALTIME.sfu` with the same calls for an environment-owned
  app created at provisioning (`<app>/<env>`), so components never hold the app secret.
- Console: `Realtime → Apps` (create with the secret shown once) and `Realtime → Sessions` (open
  sessions per app with tracks, from the media nodes' reports, paged).

## Consequences

- Media nodes need a public UDP port; without one, clients reach them over the edges' TURN.
- An app is bounded by one media node's capacity (some hundred participants) until cascading.
- Signaling passes through the control plane; it carries SDP only, never media.

## Addendum 2026-12-06: as built

- The media node's SFU uses str0m in frame mode (`rtp_mode` off): pushed frames are written to
  every puller with the puller's payload type (`Writer::match_params`); keyframe requests are
  throttled to one per second and track.
- Session ids are `<first 8 hex digits of the node id><uuid>`; the control plane routes later
  calls by that prefix. Placement: the tenant's region first, rendezvous hashing over the app id.
- Data channels through the SFU: see the addendum "data channels" below (until then
  `datachannels/new` answered `501 not_implemented`).
- Recording: `POST /realtime/v1/apps/{app}/sessions/{session}/recordings {bucket, prefix?,
  tracks?}` (default prefix `recordings/`) and `DELETE …/recordings/{id}`. The node writes Ogg/Opus
  for audio, IVF for VP8/VP9/AV1 and an Annex B stream for H.264 and sends the bytes as
  `RecordingChunk`s (`MediaUp` field 4); the control plane uploads them in 8 MiB parts with the
  tenant's console key, one object per track, `<prefix><session>/<trackName>-<start>.<ext>`.
  Needs `[hosting] backup_endpoint` like the bucket browser.
- The TURN snapshot's `media_peers` stays empty for now: operators add the media nodes' networks
  to the edges' `allowed_peers` when they are private.

## Addendum 2026-12-06: the public realtime API through the gateways

The credentials API (ADR-0154), the SFU API and the meeting join WebSocket (ADR-0156) live under
`/realtime/v1` of the API host. On an installation the API host is the console's host: its
platform route sends every path to the console, which forwards only `/api/v1` with a bearer token,
and the management API listens on loopback. `/realtime/v1` therefore did not reach the control
plane (found on the lab installation; the DEV e2e had called the control plane directly).

- **Its own listener.** `[realtime] listen` (e.g. `0.0.0.0:8090`) serves the three public routers
  (each call carries its own credential: the key's token, the app secret, the participant token)
  plus `/readyz`, with a 1 MiB body limit, and nothing else of the management API, like the
  registry's and the Stream host's listeners. The management API stays on loopback.
- **Platform routes with a prefix.** `[[platform_route]]` takes `prefix` (whole segments, `/` by
  default); a platform host may carry several platform routes, one per prefix, and still no
  tenant route. The gateways pick the longest prefix, so `/realtime/v1` of the console's host goes
  to the realtime listener while every other path stays with the console. Platform routes allow
  WebSockets, so the join WebSocket passes.
- **`[realtime] hosts` and `upstream`.** The control plane adds the route `<host>/realtime/v1` →
  `upstream` for every host (as it adds the Stream host's route); `hosts` requires `listen` and
  `upstream`. install.sh writes `listen = "0.0.0.0:8090"`, `hosts = [<console domain>]` and
  `upstream = ["control:8090"]`; the single-host compose file publishes the listener on
  `localhost:8090`. Installations from before add the same `[realtime]` section to
  `control.toml` and restart the control plane.
- **Settings reach running nodes.** Nodes resume from the snapshot version they know, and
  `control.toml` changes (platform routes, `[realtime]`, the sign-in upstream) did not create a
  version: a restarted control plane kept serving the stored snapshot. At start the control
  plane now builds the snapshot from its settings at the stored version and publishes a new
  version when the bytes differ (found on DEV, where the new `/realtime/v1` route never reached
  the gateway). With several instances (ADR-0153) every instance reports the fingerprint of its
  settings with its heartbeat (`control_instances.settings_sha`, migration 0184 with its
  PostgreSQL mirror); an instance republishes only when every other live instance reports its
  fingerprint, so the last instance of a rolling change publishes, and instances with differing
  settings log a warning instead of taking turns.

## Addendum 2026-12-06: data channels

`POST /realtime/v1/apps/{app}/sessions/{session}/datachannels/new` works like Cloudflare's:

- `{dataChannels: [{location: "local", dataChannelName}]}` publishes a channel of the session;
  `{location: "remote", sessionId, dataChannelName}` subscribes to another session's channel (same
  app). Each entry of the answer's `dataChannels` carries the `id` the client opens its channel
  with: `pc.createDataChannel(name, {negotiated: true, id})`; a failed entry carries `errorCode`
  and `errorDescription` instead (`not_found` for an unknown channel). The session's peer
  connection needs an SCTP transport: the client offers a data channel of its own (as Cloudflare's
  examples do) with `sessions/new` or a later offer.
- The media node opens a negotiated channel per entry on the session's peer connection (stream
  ids from 512 up, away from the ids browsers give their own in-band channels; 256 channels per
  session, names up to 128 characters). Every message of a published channel goes to all
  subscribers' channels as text or binary, as sent. Subscribers get the publisher's delivery:
  `ordered` (default true), `maxPacketLifeTime` or `maxRetransmits` given at publish time.
- Backpressure never blocks the media path: a message a subscriber's SCTP buffer cannot take is
  dropped for that subscriber; messages over 64 KiB (the SCTP default of browser peers) are
  dropped. Forwarded and dropped messages are counted per app (the node's usage, beside bytes).
- When the publisher closes its channel or its session ends, the subscribers' channels close.
- The `realtime` binding passes `sfu/sessions/{id}/datachannels/new`; every SDK has
  `newDataChannels` (`new_data_channels`, `NewDataChannels(Async)`).
