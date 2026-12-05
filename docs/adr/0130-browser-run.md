# ADR-0130: Browser Run, headless Chromium on runners behind a Cloudflare-compatible binding

- **Status:** accepted
- **Date:** 2026-12-05
- **Context:** M28 items "A pool of headless Chromium on runners, a container per session, scale
  to zero", "The `browser` binding: CDP WebSocket for Puppeteer and Playwright, REST quick
  actions, limits per tenant" and the outcome "rendering, PDFs and automation from an application
  without its own browser fleet"; ADR-0083 (bindings, bindings RPC), ADR-0090/0091 (bindings of
  kind KV, queue, workflow), ADR-0121 (isolates, wrapped bindings), ADR-0122 (Workers projects,
  `unsupported_binding` `browser`), ADR-0126 (a binding whose work runs inside the proxy);
  Cloudflare Browser Run (formerly Browser Rendering) as the model:
  `developers.cloudflare.com/browser-run`, `@cloudflare/puppeteer`, `@cloudflare/playwright`

## Context

Applications that render pages, print PDFs or automate a site need a browser. In a container they
can ship Chromium themselves (hundreds of MiB per image, a browser per replica, idle most of the
time); in an isolate they cannot at all. Cloudflare answers this with Browser Run: a `browser`
binding whose object `@cloudflare/puppeteer` and `@cloudflare/playwright` turn into a remote
browser (`launch(env.BROWSER)`), plus "quick actions" that render a URL or HTML into content,
a screenshot, a PDF, Markdown, links or scraped elements in one call. Workers projects that use
it are refused today (ADR-0122: `unsupported_binding`, ROADMAP M28).

What the libraries need from the binding (`@cloudflare/puppeteer` 1.x, `PuppeteerWorkers.ts`;
`@cloudflare/playwright` the same calls):

- **RPC form (current):** when the binding has `acquire` and `connectSession`, `launch(binding,
  options)` calls `binding.acquire(options)` → `{sessionId}`, then
  `binding.connectSession(sessionId)` → `{sessionId, webSocket}`, where `webSocket` is a Fetcher
  pinned to the session; the transport does `webSocket.fetch(url, {headers: {Upgrade:
  "websocket"}})` and speaks CDP over `response.webSocket`.
- **HTTP form (older releases and every library without RPC):** `binding.fetch` on the host
  `https://fake.host`: `POST /v1/devtools/browser?keep_alive=<ms>` → `{"sessionId"}`; a WebSocket
  upgrade of `GET /v1/devtools/browser/<sessionId>`; `GET /v1/sessions` → `{"sessions":
  [{sessionId, startTime, connectionId?, connectionStartTime?}]}`; `GET /v1/history` →
  `{"history": [{sessionId, startTime, endTime, closeReason, closeReasonText}]}`; `GET
  /v1/limits` → `{activeSessions: [{id}], maxConcurrentSessions, allowedBrowserAcquisitions,
  timeUntilNextAllowedBrowserAcquisition}`.
- **Quick actions:** `env.BROWSER.quickAction(action, body)` answers the `Response` the REST API
  (`POST /accounts/{id}/browser-run/<action>`) answers, with the same bodies and errors.

## Decision

### 1. The resource and the binding

- **`kind: browser`** in `opngw.yaml`, no further keys, always opngw's (`provider: external` is
  refused like for KV or queues). Every component of the environment that lists it gets the
  binding under the resource's name: isolates in `env`, containers through the SDK (`browser(
  "<name>")`), described in `OPNGW_BINDINGS` as `{"kind": "browser"}`.
- **Provisioning creates nothing.** The binding (`kind: "browser"`) names the tenant and carries
  the tenant's limits (§4) in `Binding.settings` (runner.proto field 19, ADR-0126) as JSON
  `{"tenant", "max_concurrent_sessions", "new_sessions_per_minute", "max_keep_alive_ms",
  "quick_actions_per_minute"}`, so a change of the limits reaches the runners as a new binding
  set.
- **Wrangler** (ADR-0122): `browser = { binding = "X" }` translates to `X: { kind: browser }`
  instead of `unsupported_binding`; `remote` is ignored.

### 2. The pool: a container per session, scale to zero

- The **runner's agent** (`opngw-agent run`, which holds the Docker socket) owns the browsers;
  the bindings proxy (`opngw-agent bindings`, in its container without Docker) forwards every
  `/v1/browser/…` request, WebSocket upgrades included, over a Unix socket in the directory it
  shares with the runner (`browser.sock`), adding the environment, the tenant and its limits
  from the binding. The runner reaches the browsers on their bridge from the host. A session is one container from the browser image
  (default `chromedp/headless-shell` at a pinned version, `--browser-image` /
  `OPNGW_BROWSER_IMAGE` to override, pulled on first use), started with
  `--remote-debugging-address=0.0.0.0 --remote-debugging-port=9222 --no-sandbox` (the
  container is the sandbox), and removed when the session ends. **Nothing runs while no session
  is open**: no warm browsers, the image stays cached.
- **Limits of a container:** 1 CPU, 1 GiB memory, 2 GiB `/dev/shm`-backed tmpfs, 512 pids, all
  capabilities dropped, `no-new-privileges`, read-only root file system with a tmpfs `/tmp`,
  labels `com.opngw.managed=true` and `com.opngw.browser=<tenant>/<session>`.
- **Network:** `opngw-browsers`, an isolated bridge (no traffic between its containers, ICC off):
  a browser reaches the internet like a container of the host, never the environments' private
  networks, other browsers or the bindings proxy; only the runner talks to its port 9222. Filtering private addresses (cloud metadata
  services, the runner's LAN) is not done in this step; operators with such networks block them
  for the bridge (documented), an egress proxy in the agent is a follow-up.
- **Session end** (Cloudflare's close reasons): the client closes the browser (`Browser.close`,
  `DELETE`, `closeSession`: 1 `NormalClosure`); no CDP connection for `keep_alive` (default 60
  s, 10 s to the tenant's maximum, at most 20 min: 2 `BrowserIdle`); Chromium exits (3
  `BrowserCrashed`); the agent restarts or the binding disappears (4 `SessionEvicted`). A
  session reconnects any number of times while it lives; several connections at once are
  allowed (`@cloudflare/playwright` 1.3+).
- **History:** the agent keeps the last 100 closed sessions per tenant in memory (Cloudflare
  keeps a short history too); the control plane keeps no session records.
- **Orphans:** at start the agent removes every container labelled `com.opngw.browser`.

### 3. The binding's protocol

The bindings RPC (ADR-0083) gets `/v1/browser/<name>/…`, which mirrors Cloudflare's paths
behind the binding:

| Request | Answer |
|---|---|
| `POST …/v1/devtools/browser?keep_alive=<ms>` | `{"sessionId"}` (201 is not used: 200) |
| `GET …/v1/devtools/browser/<id>` with `Upgrade: websocket` | the browser's CDP WebSocket |
| `GET …/v1/devtools/browser?keep_alive=<ms>` with `Upgrade: websocket` | acquire and connect in one, `cf-browser-session-id` names the session |
| `DELETE …/v1/devtools/browser/<id>` | `{"status": "closing"}` or `{"status": "closed"}` |
| `GET …/v1/devtools/browser/<id>` | `{sessionId, startTime, connectionId?, …}` or 404 |
| `GET …/v1/sessions`, `…/v1/history`, `…/v1/limits` | Cloudflare's shapes above |
| `POST …/quick/<action>` | the quick action (§5) |

- The CDP traffic is relayed message by message between the caller's WebSocket and the
  container's `ws://<ip>:9222/devtools/browser/<id>`; frames up to 64 MiB (screenshots).
- **Errors** of acquire use Cloudflare's: 429 `Rate limit exceeded` when the tenant's new
  sessions per minute are used up, 429 with `maxConcurrentSessions` reached, 400 for a
  `keep_alive` outside its range, 404 for an unknown session, 503 when the browser does not
  start within 30 s; the body is `{"error": {"code", "message"}}` like every bindings RPC answer,
  the libraries show the text ("Unable to create new browser: code: 429: message: …").
- **Isolates** get the binding as a wrapped binding (`browser` entrypoint of
  `opngw-cloudflare.js`): an object with `fetch` (the HTTP form on `fake.host`, so every library
  version works), `acquire`, `launch`, `connectSession` (whose `webSocket` is a session-pinned
  object with `fetch`), `listSessions`, `getSession`, `closeSession`, `history`, `limits` and
  `quickAction`. Live View, `script`, `devtools.*`, `recording`, `guardrails` and
  `outboundByHost` throw `unsupported_in_opngw`.
- **The SDK** (TypeScript, Go, Python, Rust) has `browser(name)` with `acquire`, `sessions`,
  `history`, `limits`, `close`, the CDP WebSocket URL of a session (for `puppeteer.connect({
  browserWSEndpoint })`, `playwright.chromium.connectOverCDP`, chromedp, pyppeteer) and the
  quick actions as typed calls returning bytes or JSON; its dev runtimes answer with
  `unsupported_in_dev` (501): a local Chromium is the developer's own business.

### 4. Limits per tenant

- Stored per tenant (`tenant_browser_limits`, migration 0140), read by members with the
  configuration permission, set by the installation's operators (platform admins: the browsers
  run on their runners, so a tenant cannot raise its own share), within ceilings that are
  Cloudflare's paid plan: `GET/PUT /api/v1/tenants/{t}/browser/limits`, audited
  `tenant.browser_limits.update`.
- **Defaults** (a self-hosted runner is no data centre, so below Cloudflare's paid plan):
  `max_concurrent_sessions` 10 (ceiling 200, Cloudflare's), `new_sessions_per_minute` 60
  (ceiling 180, Cloudflare's 3 per second), `max_keep_alive_ms` 600 000 (ceiling 1 200 000),
  `quick_actions_per_minute` 600 (ceiling 1 800, Cloudflare's 30 per second).
- The agent enforces them per tenant on its runner; a tenant whose environments span several
  runners gets them per runner until M29 brings a shared counter. Sessions count as Cloudflare
  counts them: open sessions, whether connected or not.
- **Metering:** browser time per session (start to end, milliseconds) goes into the answer
  header `X-Browser-Ms-Used` of quick actions; usage records for billing follow with M29.

### 5. Quick actions

`POST …/quick/<action>` with Cloudflare's body; the agent runs it in a short-lived session of
the tenant (counted against the concurrent sessions, not against new sessions per minute) and
removes it after the answer.

- **Common fields:** exactly one of `url` or `html`; `gotoOptions` (`waitUntil` `load`,
  `domcontentloaded`, `networkidle0`, `networkidle2`, `timeout` ≤ 60 000), `waitForSelector`
  (`selector`, `visible`, `hidden`, `timeout` ≤ 120 000), `waitForTimeout` ≤ 120 000,
  `actionTimeout` ≤ 120 000, `viewport`, `userAgent`, `setExtraHTTPHeaders`,
  `setJavaScriptEnabled`, `emulateMediaType`, `cookies`, `authenticate`, `rejectResourceTypes`,
  `allowResourceTypes`, `rejectRequestPattern`, `allowRequestPattern`, `addScriptTag`,
  `addStyleTag`, `bestAttempt`. Unknown fields are refused with 400 like Cloudflare's schema.
- **Actions:** `content` (HTML), `screenshot` (`screenshotOptions`, `selector`, `scrollPage`;
  `image/png` or `image/jpeg` bytes), `pdf` (`pdfOptions`; `application/pdf` bytes), `markdown`,
  `links` (`visibleLinksOnly`, `excludeExternalLinks`), `scrape` (`elements[].selector` →
  `{selector, results: [{text, html, attributes, height, width, top, left}]}`), `snapshot`
  (`formats`, base64 for binary formats) and `accessibilityTree`.
- **`json`** needs a model: Workers AI comes with M30, so it answers 501 with code 2003
  `json needs Workers AI (opngw ROADMAP M30)`; `custom_ai` is not taken either (it would send the
  page to a third party on opngw's behalf).
- **Answers** are Cloudflare's envelope `{"success": true, "result", "meta": {"status", "title",
  "finalUrl"}, "errors": []}` for JSON results and raw bytes for `screenshot`/`pdf`; failures
  `{"success": false, "errors": [{"code", "message"}]}` with 400 (code 2000, invalid body), 413
  (2000, body over 32 MiB), 429 (2001 `Rate limit exceeded`, `Retry-After`), 422 (2002, the page
  failed to load), 504 (2002, `actionTimeout`); header `X-Browser-Ms-Used`.
- `crawl` is REST-only at Cloudflare and stays out; the account-level REST API
  (`/accounts/{id}/browser-run/<action>`) is a follow-up on the control plane, the binding
  covers applications.

### 6. Console and documentation

The console shows the tenant's browser limits (Browser Run, read-only: operators set them
through the API) and lists `kind: browser` resources like other bindings. Docs: a guide "Browser Run", the binding in
the SDK reference and the Wrangler table.

## Consequences

- `launch(env.BROWSER)` of `@cloudflare/puppeteer` and `@cloudflare/playwright` works unchanged
  in an isolate, and plain Puppeteer, Playwright, chromedp or pyppeteer work from containers over
  the SDK's WebSocket URL.
- A browser costs nothing while unused; the first session pays the container start (about a
  second with a cached image).
- Limits hold per runner, not per installation, until M29.
- Not covered: Live View, recordings, `json` (M30), `crawl`, guardrails, the account-level REST
  API, egress filtering of private addresses (§2), other browsers than Chromium.
