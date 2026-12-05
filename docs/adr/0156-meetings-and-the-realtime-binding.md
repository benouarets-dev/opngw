# ADR-0156: Meetings like RealtimeKit and the `realtime` binding

- **Status:** accepted
- **Date:** 2026-12-05
- **Context:** M27 item "Meetings like RealtimeKit: rooms, participants, roles, web and mobile UI
  kits, tokens through the `realtime` binding" and the outcome "video, voice and data channels in
  an application without a third-party provider"; ADR-0154 (TURN, the binding), ADR-0155 (SFU);
  Cloudflare RealtimeKit as the model: `developers.cloudflare.com/realtime/realtimekit`, its REST
  API (`/accounts/{id}/realtime/kit/{app_id}/meetings`, `…/meetings/{id}/participants`,
  `…/presets`), `@cloudflare/realtimekit` and the UI kits

## Context

The SFU API (ADR-0155) is low level: the application has to run signaling, keep room state and
decide who may publish. RealtimeKit adds that layer: **meetings** (rooms), **participants** added
by the backend, each with a **preset** (role) and a **token** the client joins with, and UI kits
that render a whole meeting from that token.

## Decision

### 1. Meetings, presets and participants

- Scoped to a realtime app (ADR-0155). Tables `realtime_meetings`, `realtime_presets`,
  `realtime_participants` (migration 0182).
- Tenant API under `/tenants/{t}/realtime/kit/{app}/…` with RealtimeKit's names and shapes:
  - `POST|GET meetings`, `GET|PATCH meetings/{id}` (`title`, `status: ACTIVE|INACTIVE`,
    `record_on_start`, `preferred_region`);
  - `POST|GET presets`, `GET|PATCH|DELETE presets/{id}`: `{name, permissions: {can_produce_audio,
    can_produce_video, can_produce_screenshare, can_send_chat, can_kick, can_record,
    can_end_meeting, waiting_room: "skip"|"wait"}}`. Every app starts with `group_call_host`,
    `group_call_participant` and `webinar_viewer` (no producing);
  - `POST meetings/{id}/participants {name, picture?, preset_name, custom_participant_id}` →
    `201 {id, name, preset_name, custom_participant_id, token}`; `GET|DELETE …/participants/{pid}`,
    `POST …/participants/{pid}/token` (a new token).
- **Tokens:** a JWT (EdDSA, the control plane's key) `{iss, aud: "realtime-kit", app, meeting,
  participant, preset, exp}`, valid 24 h by default; deleting the participant or deactivating the
  meeting refuses it at join.

### 2. Joining: one WebSocket per participant

- `GET /realtime/v1/kit/join` with the token (`Authorization` or the `token` query parameter,
  since browsers cannot set WebSocket headers) upgrades to a WebSocket on the control plane. JSON
  frames:
  - client → server: `{"type": "offer"|"answer", sdp}`, `{"type": "publish", tracks: [{mid,
    kind, source: "mic"|"camera"|"screen"}]}`, `{"type": "unpublish", mids}`, `{"type":
    "subscribe", tracks: [{participant, trackName, rid?}]}`, `{"type": "chat", text}`,
    `{"type": "kick", participant}`, `{"type": "leave"}`;
  - server → client: `{"type": "joined", self, participants, tracks, iceServers}` (TURN through
    ADR-0154 for the app's tenant), `{"type": "participant_joined"|"participant_left", …}`,
    `{"type": "track_published"|"track_unpublished", …}`, `{"type": "offer"|"answer", sdp}`,
    `{"type": "chat", from, text, at}`, `{"type": "error", code, message}`.
- The server holds one SFU session per participant (ADR-0155, same node for the meeting's app),
  checks every publish and kick against the preset, and fans out room events. Participants with
  `waiting_room: "wait"` see `waiting` until a host with `can_kick` admits them.
- Recording (`can_record`, or `record_on_start`) records the meeting's tracks into the bucket of
  the app's recording settings through ADR-0155 §4.

### 3. Client kits

- **`@opngw/realtime-kit`** (TypeScript, browser and React Native through `react-native-webrtc`):
  `RealtimeKit.init({authToken, baseURI})` → a meeting object with `self` (enable/disable audio,
  video, screen share), `participants` (joined, active speaker by audio level), `chat` and events,
  close to `@cloudflare/realtimekit`'s surface.
- **Web UI kit** `@opngw/realtime-kit-ui`: Web Components (`<opngw-meeting>`,
  `<opngw-participant-tile>`, `<opngw-controlbar>`, `<opngw-chat>`) that render a meeting from a
  token; framework-neutral, usable from React, Vue or plain HTML.
- **Mobile UI kit** `@opngw/realtime-kit-react-native`: the same components for React Native/Expo.
- The kits live in `opngw-sdk/js` and are published with the SDK.

### 4. The `realtime` binding in every SDK language

`env.REALTIME` (TS) and `Realtime(name)` (Go, Python, Rust, Java, .NET) offer:

- `turn.generateIceServers({ttl?})` (ADR-0154);
- `sfu.newSession(…)`, `sfu.newTracks(…)`, `sfu.renegotiate(…)`, `sfu.closeTracks(…)`,
  `sfu.getSession(…)` for the environment's app (ADR-0155);
- `meetings.create({title})`, `meetings.get(id)`, `meetings.addParticipant(id, {name,
  presetName, customParticipantId})` → `{id, token}`, `meetings.refreshToken(id, pid)`.

All go through the bindings API with the environment's realtime token under
`/v1/environments/{app}/{env}/realtime/{name}/…`.

### 5. Console

`Realtime → Meetings` (meetings of an app, participants and presets, paged) next to the pages of
ADR-0154 and ADR-0155.

## Consequences

- Room state lives in the control plane's memory per meeting; a control plane restart drops the
  WebSockets and clients rejoin with the same token (the kits reconnect).
- With several control plane replicas a meeting's WebSockets must reach the same replica; until
  sticky routing follows with HA (M16), one replica serves the realtime API.
