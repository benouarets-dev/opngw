// Matrix application in TypeScript on Node (JavaScript modules, no build step) of
// scripts/e2e-devhost.sh (opngw ADR-0121): the routes and the class of matrix/go/main.go, as
// TsCounter.
import { createServer } from "node:http"
import { durableObject, opngwMiddleware } from "@opngw/sdk"
import { DurableObject, forwardWebSocket } from "@opngw/sdk/objects"

const language = "typescript"

export class TsCounter extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env)
    ctx.blockConcurrencyWhile(async () => {
      ctx.storage.sql.exec("CREATE TABLE IF NOT EXISTS log (n INTEGER)")
    })
  }

  async increment(by) {
    const n = ((await this.ctx.storage.get("count")) ?? 0) + by
    await this.ctx.storage.put("count", n)
    this.ctx.storage.sql.exec("INSERT INTO log VALUES (?)", n)
    return n
  }

  async count() {
    const kv = (await this.ctx.storage.get("count")) ?? 0
    const rows = this.ctx.storage.sql.exec("SELECT count(*) AS rows FROM log").one().rows
    return { kv, rows }
  }

  async arm(ms) {
    const at = Date.now() + ms
    await this.ctx.storage.setAlarm(at)
    return at
  }

  async alarms() {
    return (await this.ctx.storage.get("alarms")) ?? 0
  }

  async alarm() {
    await this.ctx.storage.put("alarms", (await this.alarms()) + 1)
  }

  async relay(ns, name) {
    return durableObject(ns).getByName(name).increment(1)
  }

  whoami() {
    return { language, name: this.ctx.id.name }
  }

  async fetch(request) {
    if ((request.headers.get("upgrade") ?? "").toLowerCase() === "websocket") {
      this.ctx.acceptWebSocket(request, ["chat"])
      return new Response(null)
    }
    return new Response(`${language}:${this.ctx.id.name}`)
  }

  async webSocketMessage(ws, message) {
    ws.send(`${language}:${message}`)
  }
}

const middleware = opngwMiddleware({ objects: { TsCounter } })

function json(res, status, value) {
  res.writeHead(status, { "content-type": "application/json" })
  res.end(JSON.stringify(value))
}

async function route(req, res) {
  const url = new URL(req.url ?? "/", "http://app")
  const parts = url.pathname.split("/").filter(Boolean).map(decodeURIComponent)
  if (url.pathname === "/healthz") return res.end("ok")
  if (parts[0] === "call" && parts.length === 4) {
    const args = JSON.parse(url.searchParams.get("args") ?? "[]")
    try {
      const result = await durableObject(parts[1]).getByName(parts[2])[parts[3]](...args)
      return json(res, 200, { result: result === undefined ? null : result })
    } catch (error) {
      return json(res, 500, { error: { name: error?.name, message: String(error?.message ?? error) } })
    }
  }
  if (parts[0] === "fetch" && parts.length === 3) {
    const answer = await durableObject(parts[1]).getByName(parts[2]).fetch("http://object/hello")
    res.writeHead(answer.status)
    return res.end(await answer.text())
  }
  res.statusCode = 404
  res.end()
}

const server = createServer((req, res) => {
  middleware(req, res, () => {
    route(req, res).catch((error) => json(res, 500, { error: String(error) }))
  })
})
server.on("upgrade", (req, socket, head) => {
  const parts = (req.url ?? "/").split("?")[0].split("/").filter(Boolean).map(decodeURIComponent)
  if (parts[0] !== "ws" || parts.length !== 3) return socket.end("HTTP/1.1 404 Not Found\r\n\r\n")
  forwardWebSocket(durableObject(parts[1]).getByName(parts[2]), req, socket, head)
})
server.listen(8080)
