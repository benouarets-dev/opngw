# ADR-0131: Images and Stream

- **Status:** accepted
- **Date:** 2026-12-05
- **Context:** M30 item "Images (resizing, formats, caching), Stream (upload, transcoding, HLS)";
  ADR-0083 (bindings, bindings RPC, bindings listener), ADR-0091 (control plane bindings API),
  ADR-0108 §8 (email bindings: the forwarding pattern reused here), ADR-0122 (Workers projects:
  `images` passed through, `media` refused), object storage (buckets), the gateway's HTTP cache;
  Cloudflare Images (Workers `images` binding, `/cdn-cgi/image/` URL transformations), Cloudflare
  Stream (API, direct creator uploads, tus, signed URLs, the `stream` Workers binding) and Media
  Transformations (the `media` Workers binding) as the models

## Context

Applications on opngw store images and video in buckets and serve them as they are. Cloudflare
customers resize images with `/cdn-cgi/image/<options>/<source>` or the `images` binding and
upload video to Stream, which transcodes it to HLS and DASH and signs playback URLs. Workers
projects with an `images` binding are passed through today (`OPNGW_IMAGES_BINDING`, warning
`images_passthrough`) and `media` is refused (ADR-0122), so these projects either lose features or
do not deploy.

## Decision

### 1. One image engine, `opngw-images`

- A new library crate `crates/opngw-images` holds everything about images: Cloudflare's options
  (parsed from the URL form and from the binding's JSON), decoding, the transformation pipeline,
  encoding, `info` and Cloudflare's error codes (9401 … 9529). The gateway (URL transformations)
  and the control plane (the binding) both link it; nothing else decodes images.
- Pure Rust on the `image` crate: decoders JPEG, PNG, GIF, WebP (lossy and lossless), BMP, TIFF,
  ICO; encoders JPEG (also `baseline-jpeg`), PNG, GIF, WebP (lossless, see below) and AVIF
  (`ravif`/rav1e without assembly, speed 8). AVIF and HEIC **input** are refused with 9520 (no
  pure-Rust AV1 decoder; a later change may add dav1d). SVG input is passed through unchanged (as
  Cloudflare does) and `info` answers `{format: "image/svg+xml"}` only.
- Lossy WebP needs libwebp (C); the release builds stay pure Rust, so `format: webp` encodes
  lossless WebP and, when a `quality` below 100 was asked for, adds
  `Warning: cf-images 299 "webp encoded lossless"`. Lossy WebP through libwebp is a follow-up.
  (Superseded: lossy WebP in pure Rust, addendum 2026-12-07 below.)
- Animated GIF/WebP: the first frame is used for every transformation (as `anim=false`); an
  animation without any transformation and in its own format is passed through unchanged.
- Metadata is always stripped (Cloudflare's `metadata=none`); `copyright` and `keep` are accepted
  and behave the same. EXIF orientation is applied before anything else.
- Supported options (both forms, Cloudflare's names, ranges and defaults): `width`/`w` (also
  `auto` = the `Width`/`Sec-CH-Width` hint or the source), `height`/`h`, `dpr` (1–2… accepted up
  to 10 as Cloudflare does), `fit` (`scale-down` default, `contain`, `cover`, `crop`,
  `aspect-crop`, `pad`, `squeeze`, `scale-up`), `gravity`/`g` (`auto` and `face` = centre,
  `left`, `right`, `top`, `bottom`, `XxY` / `{x, y}` 0–1), `quality`/`q` (1–100 or `high` 90,
  `medium-high` 75, `medium-low` 55, `low` 35; default 85), `format`/`f` (`auto`, `avif`, `webp`,
  `jpeg`, `baseline-jpeg`, `png`, `gif`, `json`), `anim`, `background`, `blur` (0–250),
  `sharpen` (0–10), `brightness`, `contrast`, `gamma`, `saturation`, `rotate` (90, 180, 270),
  `flip` (`h`, `v`, `hv`), `trim` (rectangle: `top`, `right`, `bottom`, `left`, `width`,
  `height`), `border` (`color`, `width`, `top`, `right`, `bottom`, `left`), `compression=fast`,
  `metadata`, `onerror=redirect` (URL form only). `segment`, `upscale=generate` and `zoom` need
  models opngw does not run: they are refused with 9401 and a message naming the option, never
  silently ignored.
- Limits (Cloudflare's): 100 MB input, 100 megapixels (9413), 50 megapixels summed over the frames
  of an animation, 12 000 px per output side, 1 000 characters of URL options.
- `format=json` answers `{"width", "height", "original": {"file_size", "width", "height",
  "format"}}`.
- `format=auto` picks AVIF when the `Accept` header names `image/avif`; otherwise WebP (lossless)
  for sources with transparency when it names `image/webp`, else the source's format (PNG for
  images with transparency, JPEG otherwise); such answers carry `Vary: Accept`.

### 2. The `images` binding

- Manifest: a resource `kind: images` (no settings); a component binds it like any other resource.
  `OPNGW_BINDINGS` lists it as `{"kind": "images"}`.
- Bindings RPC (ADR-0083 v1 addition), forwarded by the runner's bindings proxy over the binding's
  mutual-TLS connection through the gateways' bindings listener to the control plane's bindings
  API, as email bindings are (ADR-0108 §8); the environment is named in the path; the call needs
  no token because it reads and writes no tenant data, and the control plane checks that the
  environment's live deployment has an `images` resource of that name:
  - `POST /v1/images/{name}/info`, body: the image → `{"format": "image/png", "fileSize",
    "width", "height"}` (SVG: `{"format": "image/svg+xml"}`).
  - `POST /v1/images/{name}/transform`, `multipart/form-data`: part `options` (JSON
    `{"transforms": [{…}], "draws": [{"image": <part index>, "transforms": [{…}], "opacity",
    "repeat", "top", "left", "bottom", "right"}], "output": {"format", "quality", "anim",
    "background"}}`), part `image` (the input) and parts `draw-<n>` (overlays) → the image with
    `content-type`, `x-opngw-images-width` and `x-opngw-images-height`.
  - Errors: the RPC's `{"error": {"code", "message"}}` with `x-opngw-error`; `code` is
    `images_<cloudflare code>` (for example `images_9401`), the status 400 (options), 413 (size),
    415 (format), 422 (decode), 500. The SDKs throw Cloudflare's shape: an error with the numeric
    `code` and the message `IMAGES_TRANSFORM_ERROR <code>: <message>`.
- SDKs (TypeScript, Go, Python, Rust, together): Cloudflare's chain `input(stream)
  .transform(…).draw(…).output({format, quality, anim, background})` with `response()`,
  `image()` and `contentType()`, and `info(stream)`; `text()` throws 9432 ("text overlays are not
  supported"). The isolates' bindings module (opngw-bindings.js, built from the SDK) exposes the
  same object as `env.<NAME>`. Dev runtimes call the same engine contract against a mock that
  answers `info` and passes images through (documented as low fidelity, like `wrangler dev`).

### 3. URL transformations on the gateway

- `/cdn-cgi/image/<options>/<source>` on every host of an application with at least one
  `kind: images` resource (Cloudflare's zone switch). Other hosts pass the path to the upstream
  unchanged.
- Sources: a path (`/img/a.jpg`, or relative without the slash) is fetched through the same
  host's route by the gateway itself with `x-opngw-image-fetch: 1` (a request that already
  carries it answers 9403: loop); absolute `https://` URLs only for origins listed in the
  resource's `origins` (exact host or `*.example.com`; nothing by default); `http://` sources
  answer 9406. Redirects are followed up to 5 times within the same rules (9420, 9421).
- The origin's errors map to Cloudflare's codes (404 → 9404, other 4xx → 9408, 5xx → 9509,
  unreachable → 9504, non-image → 9412). Every error answers with `Cf-Resized: err=<code>` and a
  short text body; with `onerror=redirect` the gateway answers `307` to the source instead.
  Successful answers carry `Cf-Resized: internal=ok/- q=<quality> n=<ms>` (opngw's short form).
- **Caching:** transformed answers go into the gateway's HTTP cache under the full URL plus the
  chosen format (`format=auto`); the source's `Cache-Control` and `ETag` bound the entry's
  lifetime (no `Cache-Control` → 1 hour; `no-store`/`private` sources are transformed every time
  with `Warning: cf-images 299 "cache-control is too restrictive"`). Results bigger than the
  source in the same format answer the source instead (`Warning: … "original is smaller"`).
  Purging the host (or the prefix `/cdn-cgi/image/`) purges its transformations; otherwise they
  expire with the source's freshness. The cache key adds the chosen format (`format=auto`) and
  the width hint (`width=auto`).
- The source fetch through the host's route runs the whole gateway pipeline (firewall, access,
  rate limits) for the gateway itself, without the client's credentials: sources behind sign-in
  are not transformable by URL (use the binding).
- Transformations run on a bounded blocking pool (one task per core, a queue of 64; a full queue
  answers 9422 with 503 and `Retry-After: 1`), each limited to 30 s (9529). Errors answer with
  the HTTP status of their kind (400 options, 403 loop or origin 4xx, 404 source not found, 413
  too large, 415 not an image or unsupported, 502 origin 5xx or unreachable, 504 timeout).

### 4. Stream: storage and API

- Videos live in a system bucket per tenant (`opngw-stream`, created on first use, not listed
  with the tenant's own buckets): `videos/<uid>/original`, `videos/<uid>/hls/…`,
  `videos/<uid>/dash/…`, `videos/<uid>/thumbnail.jpg`, `videos/<uid>/captions/<lang>.vtt`,
  `watermarks/<id>`.
- Control plane tables (migrations 0145–0149): `stream_videos` (uid, tenant, status, meta, sizes,
  duration, input dimensions, `require_signed_urls`, `allowed_origins`, `creator`, thumbnail
  percentage, scheduled deletion, upload expiry, max duration, clipped-from, timestamps),
  `stream_uploads` (tus state: offset, length, metadata, expiry), `stream_signing_keys` (id, the
  public JWK, the sealed private key), `stream_jobs` (transcoding jobs) and
  `stream_watermarks`.
- REST in Cloudflare's paths and envelope (`{"result", "success", "errors", "messages"}`), under
  `/client/v4/accounts/{tenant}/stream` as an alias of `/tenants/{tenant}/stream` so Cloudflare's
  SDKs and `curl` examples work with a base URL change: list (`GET`, `before`/`after`, `limit`,
  `status`, `search`, `creator`), upload by URL (`POST …/stream/copy`), basic upload (`POST
  …/stream`, multipart `file`, 200 MB), tus (`POST …/stream` with `Tus-Resumable` and
  `Upload-Length`/`Upload-Metadata`, `?direct_user=true` for creator uploads; `PATCH`/`HEAD` at
  the returned `Location`; `stream-media-id` header; chunks a multiple of 256 KiB except the last;
  30 GB), direct creator uploads (`POST …/stream/direct_upload` → `{uploadURL, uid,
  scheduledDeletion, watermark}`; the URL is a one-time, unauthenticated upload URL valid until
  `expiry`, default 30 min, max 6 h), details/update/delete (`GET|POST|DELETE …/stream/{uid}`),
  clips (`POST …/stream/clip`), tokens (`POST …/stream/{uid}/token`), signing keys (`GET|POST|DELETE
  …/stream/keys`), downloads, captions and watermarks. Errors use Cloudflare's numeric codes
  where it documents them (10000 auth, 10005 not found, 10006 bad request, 10011 quota, 10014
  too large).
- Scopes `stream:read` and `stream:write` for API tokens; mutations are audited.

### 5. Stream: transcoding

- A finished upload queues a job. Jobs run as **one-off containers on runners**
  (`<registry>/opngw-transcoder:<release>`: ffmpeg + a small driver) the same way PostgreSQL
  upgrades run one-off containers; no container runs while no job is queued (scale to zero).
  At most `[stream] concurrent_jobs` (default 2 per installation) run at once.
- The driver reads the original over a presigned URL, probes it (ffprobe), and writes an H.264
  /AAC ladder (240p, 360p, 480p, 720p, 1080p; never above the input), 6-second CMAF segments
  shared by an HLS master playlist (`manifest/video.m3u8`) and a DASH MPD
  (`manifest/video.mpd`), a thumbnail at `thumbnailTimestampPct` and a 1-fps storyboard, then
  reports progress (`pctComplete`) and the result to the control plane. Failures map to
  Cloudflare's `errorReasonCode`s (`ERR_NON_VIDEO`, `ERR_DURATION_EXCEED_CONSTRAINT`,
  `ERR_FETCH_ORIGIN_ERROR`, `ERR_MALFORMED_VIDEO`, `ERR_DURATION_TOO_SHORT`, `ERR_UNKNOWN`).
- States as Cloudflare's: `pendingupload`, `downloading`, `queued`, `inprogress`, `ready`,
  `error`; `readyToStream` becomes true once the first rendition is complete.

### 6. Stream: delivery and signed URLs

- Playback on the installation's Stream host (`stream.<installation domain>`, configurable as
  `[stream] host`): `/<uid>/manifest/video.m3u8`, `/<uid>/manifest/video.mpd`,
  `/<uid>/thumbnails/thumbnail.jpg` (with `time`, `width`, `height`, `fit`), `/<uid>/downloads/…`
  and `/<uid>/iframe` (a minimal player page with hls.js). Manifests are rewritten so every
  segment URL carries the same id or token; segments are served from the bucket with long-lived
  caching, manifests with `Cache-Control: no-cache` until the video is ready.
- `requireSignedURLs` videos accept only a token in place of the uid: an RS256 JWT with `sub` (the
  uid), `kid`, `exp` (≤ 24 h ahead), optional `nbf`, `downloadable` and up to five `accessRules`
  (`any`, `ip.src`, `ip.geoip.country` with the gateway's GeoIP) evaluated in order. `POST
  …/token` signs with an installation-managed key per tenant (default expiry 1 hour); `…/keys`
  creates tenant keys whose PEM and JWK are returned once, as Cloudflare does.
- `allowedOrigins` is checked against `Origin`/`Referer` for manifests and the player.

### 7. Stream and Media Transformations bindings

- `kind: stream` (Cloudflare's `stream` binding): the SDK object with `upload(url)`,
  `createDirectUpload`, `clip`, `videos.list`, `video(id).details/update/delete/generateToken`,
  `downloads`, `captions`, `watermarks` and Cloudflare's error classes (`StreamError` with
  `code` and `statusCode`; `NotFoundError`, `BadRequestError`, …); RPC `…/v1/stream/{name}/…`
  forwarded like `images`, authenticated with the environment's binding token because it reaches
  tenant data.
- `kind: media` (Cloudflare's `media` binding, Media Transformations): `input(stream)
  .transform({width, height, fit}).output({mode: video | frame | spritesheet | audio, time,
  duration, imageCount, format, audio})` with `response()`, `media()` and `contentType()`; runs
  ffmpeg in the transcoder container synchronously (100 MB, 60 s input, 10–2000 px), errors as
  `MediaError` with Cloudflare's `code`.

### 8. Wrangler translation (ADR-0122)

`images: {binding}` becomes `kind: images` (the pass-through and its warning go away),
`media: {binding}` becomes `kind: media`, `stream: {binding}` becomes `kind: stream`.

## Consequences

- Image transformations cost CPU on the gateways (URL form) and the control plane (binding); both
  are bounded by the pools above. A separate images service can take them later without changing
  the RPC.
- AVIF/HEIC input and lossy WebP output wait for native codecs; the differences are documented
  and visible (9520, a `Warning` header), never silent.
- Stream adds a container image (`opngw-transcoder`) to every release.
- Live inputs (RTMP/SRT/WebRTC), AI captions and the Stream player's analytics are out of scope.

## Addendum (2026-12-05): Stream as built

- **Storage.** Bucket names are unique in the installation, so the Stream bucket of a tenant is
  `opngw-stream-<tenant id without dashes>` (created on first use, a bucket of the tenant that
  its listings leave out, like every `opngw-` name). The control plane reaches it with the
  tenant's console key. Tables 0145–0149: `stream_videos`, `stream_uploads`,
  `stream_signing_keys`, `stream_jobs`, `stream_watermarks` and `stream_webhooks` (one per tenant;
  the secret is sealed). The tenant transfer leaves them out for now.
- **Upload URLs.** tus `Location`s and direct creator `uploadURL`s are
  `<upload base>/<64 hex secret>` (the Stream host's `/upload/…`, else
  `/api/v1/stream/upload/…` on the console origin), open to every origin (CORS), with only the
  secret's SHA-256 stored. tus `PATCH` chunks become parts of a multipart upload of the object
  storage (Cloudflare's chunk rules make them valid parts); a single-chunk upload is one `PUT`.
  Uploads by URL are downloaded by the control plane (public addresses only, five redirects,
  `[hosting.stream] allow_private_addresses` for labs).
- **Configuration.** `[hosting.stream]`: `host` (+ `upstream`, the management API as the gateways
  reach it) adds a platform route with caching for playback, upload URLs and the job API;
  `transcoder_image`, `concurrent_jobs` (default 2), `job_url`. Without `host`, playback is under
  `/api/v1/stream/play/` of the console origin; without `transcoder_image`, videos wait in
  `queued`.
- **Transcoding.** Runners take one-off containers through the new runner RPCs `ContainerJobs` /
  `ContainerJobResult` (generic: image, environment, limits, timeout). The container gets only its
  job URL and a job token (`OPNGW_JOB_URL`, `OPNGW_JOB_TOKEN`, `OPNGW_JOB_KIND`,
  `OPNGW_JOB_INPUT`) and talks to the job API: `GET input`, `GET watermark`,
  `PUT files/<path>` (streamed into the bucket; only the paths of its kind), `POST progress`,
  `POST result`. The driver (`deploy/transcoder/driver.sh`) runs one ffmpeg pass with ffmpeg's
  DASH muxer and `hls_playlist`, so `manifest/video.mpd`, `manifest/video.m3u8` and the rendition
  playlists share fMP4 segments in `manifest/`; playback serves that directory, so relative URIs
  keep the uid or token. `readyToStream` becomes true when the whole ladder is done (not after the
  first rendition). Jobs whose runner disappears are queued again (three attempts).
- **Tokens.** The tenant's managed key is created on first use and never listed. `pem` and `jwk`
  are returned base64-encoded like Cloudflare's (PKCS#8 PEM; PKCS#1 PEMs are accepted as well).
  `ip.geoip.country` rules use a `cf-ipcountry` header when one reaches the control plane; the
  gateways do not set it yet, so such rules do not match.
- **Bindings.** `stream` calls carry the environment's `opngw-stream-token`; `media` runs as a
  `media` job (inputs up to 100 MB in `media/<job>/` of the Stream bucket, removed afterwards; 90 s
  for the answer). Captions are uploaded WebVTT only (`generate` answers 400). Watermarks are
  uploaded images (2 MiB), not URLs.
- **Not yet:** `/cdn-cgi/media/` URL transformations on the gateways (the binding only),
  thumbnails at another `time` than the stored one, live inputs, audio tracks, signed thumbnails
  without a token through the `thumbnail` field.

## Addendum (2026-12-06): Stream on a single-host installation

The lab installations (install.sh) showed two gaps between the configuration above and a real
installation:

- **The Stream host needs its own listener.** The management API listens on loopback only (the
  consoles share the control plane's network namespace); `control:3000` is the tenant console,
  whose `/api/v1` proxy passes bearer requests of at most 1 MiB and nothing else, so neither
  playback nor upload URLs nor the job API work through it. `[hosting.stream] listen` (e.g.
  `0.0.0.0:8448`) makes the control plane serve the Stream host's paths (`/<id>/…`, `/upload/…`,
  `/jobs/…`) on a plain HTTP listener inside the installation, like the bindings API
  (`control_listen`); `upstream` names it (`control:8448`). That listener serves nothing else.
- **Transcoders must trust a private CA.** The transcoder containers reach the job API through
  the gateways over HTTPS. An installation whose certificates come from its own ACME directory
  (ADR-0114) or another private CA sets `[hosting.stream] job_ca` (a PEM file the control plane
  reads, e.g. `/shared/sync-ca.pem`); the control plane passes it to each container as
  `OPNGW_JOB_CA`, and the driver adds it to the system roots for its requests.
- **install.sh** writes `[hosting.stream]` with `--stream-host <fqdn>` (kept across updates in
  `.env`): `host`, `listen = "0.0.0.0:8448"`, `upstream = ["control:8448"]`, `transcoder_image =
  <registry>/opngw-transcoder:<tag>` of the installed release, and `job_ca` when the ACME client
  trusts a private root. The host needs a DNS record pointing at the gateways (a wildcard record
  of the base domain covers it).

## Addendum (2026-12-07): AVIF input

AVIF input is decoded in safe Rust by `zenavif` on `rav1d-safe`, a fork of rav1d (the Rust
port of dav1d) whose SIMD paths are checked safe Rust and that has a native Rust API. Our crates
keep `unsafe_code = "forbid"`, and nothing has to be assembled or linked from C. The first frame
is used, as for the other formats. The container's dimensions are checked against the 100
megapixel limit before any pixel is decoded, and the decoder runs single-threaded inside the
existing pools. `info` reads the dimensions from the container without decoding. AVIF without
changes in its own format is passed through unchanged. Both crates are AGPL-3.0-only (or
commercial), and `to_method` (CC0-1.0) is allowed for that crate only.

HEIC input stays 9520: no HEVC decoder exists in Rust, and the C ones (libde265 through
libheif) bring HEVC's patent pool. Lossy WebP output waits for a decision on vendored C
(libwebp).

## Addendum (2026-12-07): lossy WebP output

`format: webp` with a quality below 100 now encodes lossy WebP (VP8, with an alpha plane only when
the image has transparency), as Cloudflare does; quality 100 stays lossless. The warning
`webp encoded lossless` is gone. The encoder is `zenwebp`, the WebP codec of the same family as
`zenavif`: pure Rust with `#![forbid(unsafe_code)]`, AGPL-3.0-only (or commercial), method 4
(method 0 for `compression=fast`). The release builds stay pure Rust, so no license exception and
no cross toolchain are needed.

The user had approved vendored libwebp (C, linked statically through `cc`) as the one exception to
pure-Rust release builds, on the assumption that no Rust encoder existed. `zenwebp` makes the
exception unnecessary, so it is not used. Before relying on the young encoder, we compared it with
libwebp 1.6.0 (`cwebp -m 4`) on three photos scaled to 1600 px wide. The table gives file size in
bytes and SSIM against the source:

| Photo | q | libwebp | SSIM | zenwebp | SSIM |
|---|---|---|---|---|---|
| storm | 50 | 22,876 | 0.9457 | 24,062 | 0.9441 |
| storm | 75 | 32,684 | 0.9527 | 34,332 | 0.9526 |
| storm | 90 | 97,334 | 0.9682 | 99,900 | 0.9681 |
| lake | 50 | 31,064 | 0.9287 | 32,324 | 0.9277 |
| lake | 75 | 46,392 | 0.9430 | 48,006 | 0.9434 |
| lake | 90 | 130,162 | 0.9709 | 134,530 | 0.9724 |
| train | 50 | 48,920 | 0.9181 | 52,410 | 0.9174 |
| train | 75 | 62,348 | 0.9282 | 66,366 | 0.9282 |
| train | 90 | 111,080 | 0.9428 | 117,126 | 0.9432 |

`zenwebp`'s files are 3–7 % larger at the same SSIM (within ±0.002), and it encodes in about the
same time (90–185 ms against 95–210 ms per image). That is far below the gap to lossless WebP or
JPEG, so it is good enough to ship. If libwebp ever pulls ahead by much more, switching
the encoder only touches `opngw-images`.
