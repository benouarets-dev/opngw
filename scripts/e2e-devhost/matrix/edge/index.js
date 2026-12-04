// Matrix isolate of scripts/e2e-devhost.sh (opngw ADR-0121): the routes and the class of
// matrix/go/main.go in workerd, as JsCounter, plus GET /pg: a query with the `postgres` driver over
// env.db's Hyperdrive-like connection string (workerd's sockets, the proxy's pool).
import { DurableObject } from "cloudflare:workers";
import postgres from "postgres";

const language = "javascript";

export class JsCounter extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);
    ctx.blockConcurrencyWhile(async () => {
      ctx.storage.sql.exec("CREATE TABLE IF NOT EXISTS log (n INTEGER)");
    });
  }

  async increment(by) {
    const n = ((await this.ctx.storage.get("count")) ?? 0) + by;
    await this.ctx.storage.put("count", n);
    this.ctx.storage.sql.exec("INSERT INTO log VALUES (?)", n);
    return n;
  }

  async count() {
    const kv = (await this.ctx.storage.get("count")) ?? 0;
    const rows = this.ctx.storage.sql.exec("SELECT count(*) AS rows FROM log").one().rows;
    return { kv, rows };
  }

  async arm(ms) {
    const at = Date.now() + ms;
    await this.ctx.storage.setAlarm(at);
    return at;
  }

  async alarms() {
    return (await this.ctx.storage.get("alarms")) ?? 0;
  }

  async alarm() {
    await this.ctx.storage.put("alarms", (await this.alarms()) + 1);
  }

  async relay(ns, name) {
    return this.env[ns].getByName(name).increment(1);
  }

  whoami() {
    return { language, name: this.ctx.id.name };
  }

  async fetch(request) {
    if ((request.headers.get("upgrade") ?? "").toLowerCase() === "websocket") {
      const [client, server] = Object.values(new WebSocketPair());
      this.ctx.acceptWebSocket(server, ["chat"]);
      return new Response(null, { status: 101, webSocket: client });
    }
    return new Response(`${language}:${this.ctx.id.name}`);
  }

  async webSocketMessage(ws, message) {
    ws.send(`${language}:${message}`);
  }
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const parts = url.pathname.split("/").filter(Boolean).map(decodeURIComponent);
    if (url.pathname === "/healthz") return new Response("ok");
    if (url.pathname === "/pg") {
      const sql = postgres(env.db.connectionString, { max: 1, prepare: false });
      try {
        const [row] = await sql`SELECT 41 + 1 AS answer`;
        return Response.json({ answer: Number(row.answer) });
      } catch (error) {
        return Response.json({ error: String(error?.message ?? error) }, { status: 500 });
      } finally {
        await sql.end({ timeout: 1 });
      }
    }
    if (parts[0] === "call" && parts.length === 4) {
      const args = JSON.parse(url.searchParams.get("args") ?? "[]");
      try {
        const result = await env[parts[1]].getByName(parts[2])[parts[3]](...args);
        return Response.json({ result: result === undefined ? null : result });
      } catch (error) {
        return Response.json({ error: { name: error?.name, message: String(error?.message ?? error) } },
          { status: 500 });
      }
    }
    if (parts[0] === "fetch" && parts.length === 3) {
      const answer = await env[parts[1]].getByName(parts[2]).fetch("http://object/hello");
      return new Response(await answer.text(), { status: answer.status });
    }
    if (parts[0] === "ws" && parts.length === 3) {
      return env[parts[1]].getByName(parts[2]).fetch(request);
    }
    return new Response("not found", { status: 404 });
  },
};
