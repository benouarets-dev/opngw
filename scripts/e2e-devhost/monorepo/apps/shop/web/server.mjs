// The shop's UI (kind: application, the public route): a page and a same-origin JSON API under
// /api that calls the shop's api over the private network (its URL from OPNGW_COMPONENTS, the
// SDK's mTLS agent, a caller token for `api`). The browser never sees an internal name: answers
// of the api are passed on as data, failures as a generic message (details go to the log).
import http from "node:http"
import https from "node:https"
import { callerAuthorization, callerToken, component, mtlsAgent } from "@opngw/sdk"

const VERSION = "web-v1"
let agent

function api(method, path, body) {
  const target = component("api")
  if (!target?.url) throw new Error("api is not in OPNGW_COMPONENTS")
  const url = new URL(path, target.url)
  const options = {
    method,
    headers: {
      authorization: callerAuthorization(callerToken("api")),
      "content-type": "application/json",
    },
    timeout: 30_000,
  }
  if (target.tls) {
    agent ??= mtlsAgent("api")
    options.agent = agent
  }
  return new Promise((resolve, reject) => {
    const req = (target.tls ? https : http).request(url, options, (res) => {
      const chunks = []
      res.on("data", (c) => chunks.push(c))
      res.on("end", () => {
        const text = Buffer.concat(chunks).toString()
        let json
        try {
          json = JSON.parse(text)
        } catch {
          json = { text }
        }
        resolve({ status: res.statusCode, json })
      })
    })
    req.on("timeout", () => req.destroy(new Error("timeout")))
    req.on("error", reject)
    if (body !== undefined) req.write(JSON.stringify(body))
    req.end()
  })
}

function send(res, status, value) {
  const text = JSON.stringify(value)
  res.writeHead(status, { "content-type": "application/json", "cache-control": "no-store" })
  res.end(text)
}

async function readJson(req) {
  const chunks = []
  for await (const c of req) chunks.push(c)
  if (chunks.length === 0) return {}
  return JSON.parse(Buffer.concat(chunks).toString())
}

const page = `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Shop</title></head>
<body>
<h1>Shop</h1>
<form id="order"><input name="item" value="book"><button>Order</button></form>
<pre id="out"></pre>
<script>
document.getElementById("order").addEventListener("submit", async (e) => {
  e.preventDefault()
  const item = new FormData(e.target).get("item")
  const res = await fetch("/api/orders", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ item }) })
  document.getElementById("out").textContent = JSON.stringify(await res.json(), null, 2)
})
</script>
</body></html>
`

async function route(req, res) {
  const url = new URL(req.url, "http://web")
  if (req.method === "GET" && url.pathname === "/healthz") return send(res, 200, { ok: true })
  if (req.method === "GET" && url.pathname === "/") {
    res.writeHead(200, { "content-type": "text/html; charset=utf-8" })
    return res.end(page)
  }
  let upstream
  if (req.method === "POST" && url.pathname === "/api/orders") {
    upstream = await api("POST", "/orders", await readJson(req))
  } else if (req.method === "GET" && /^\/api\/orders\/[A-Za-z0-9-]+$/.test(url.pathname)) {
    upstream = await api("GET", "/orders/" + url.pathname.split("/").pop())
  } else if (req.method === "GET" && url.pathname === "/api/version") {
    upstream = await api("GET", "/version")
    upstream.json = { web: VERSION, api: upstream.json.version }
  } else if (req.method === "GET" && url.pathname === "/api/probe/foreign") {
    upstream = await api("GET", "/probe/foreign")
  } else {
    return send(res, 404, { error: "not found" })
  }
  return send(res, upstream.status, upstream.json)
}

http
  .createServer((req, res) => {
    route(req, res).catch((err) => {
      console.error(`${req.method} ${req.url}: ${err?.stack ?? err}`)
      if (!res.headersSent) send(res, 502, { error: "the shop's api did not answer" })
    })
  })
  .listen(8080, () => console.log(`web ${VERSION} on :8080`))
