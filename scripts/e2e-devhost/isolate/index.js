// Isolate of scripts/e2e-devhost.sh (kind: isolate, ADR-0086): a Workers-style module.
//   GET /     -> {"boot": <time this isolate's module was evaluated>}   (hello, cold starts)
//   GET /sdk  -> env.db (D1-like) and env.files (R2-like) through the bindings proxy's socket
//   GET /kv   -> env.config (Workers KV-like, ADR-0090): put, get with metadata, list, delete
//   POST /send?run=<id>&n=<count> -> env.jobs.send() (Cloudflare Queues-like, ADR-0090)
//   queue(batch) -> the consumer of `jobs`: records each message in env.config as
//                   delivered/<run>/<n> and acknowledges it
// Durable Objects and workflows from code (ADR-0091, app `rooms`):
//   GET /do/inc?name=<n>          -> env.counters.getByName(n).increment() (SQLite storage)
//   GET /do/arm?name=<n>&ms=<ms>  -> the object's alarm in <ms>
//   GET /do/state?name=<n>        -> {n, alarms, last_alarm, boot}
//   GET /wf/<create|status|event|pause|resume>?id=<id>&by=<who> -> env.flow (workflow binding)
// Email (ADR-0108, ADR-0111, ADR-0157, app `mailer`):
//   GET /mail/send?from=<a>&to=<b>&subject=<s> -> env.mail.send() (Cloudflare's send_email binding)
//   GET /mail/inbox?key=<k>      -> what email() recorded under inbox/<k> in env.config
//   email(message)               -> records from, to, subject and Authentication-Results in
//                                   env.config as inbox/<subject>, rejects subjects starting
//                                   with "reject", replies to the others
//   workflow(body) -> the `checkout` workflow on the engine's protocol: reserve, wait for
//                     `approved`, complete with who approved
import { DurableObject } from "cloudflare:workers";

const boot = Date.now();

export class Counter extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);
    ctx.storage.sql.exec("CREATE TABLE IF NOT EXISTS n (k TEXT PRIMARY KEY, v INTEGER)");
  }

  async increment() {
    this.ctx.storage.sql.exec(
      "INSERT INTO n VALUES ('n', 1) ON CONFLICT (k) DO UPDATE SET v = v + 1");
    return this.ctx.storage.sql.exec("SELECT v FROM n WHERE k = 'n'").one().v;
  }

  async arm(ms) {
    await this.ctx.storage.setAlarm(Date.now() + ms);
    return { at: await this.ctx.storage.getAlarm() };
  }

  async alarm() {
    await this.ctx.storage.put("alarms", ((await this.ctx.storage.get("alarms")) ?? 0) + 1);
    await this.ctx.storage.put("last_alarm", Date.now());
  }

  async state() {
    const row = this.ctx.storage.sql.exec("SELECT v FROM n WHERE k = 'n'").toArray()[0];
    return { n: row?.v ?? 0, alarms: (await this.ctx.storage.get("alarms")) ?? 0,
             last_alarm: (await this.ctx.storage.get("last_alarm")) ?? null, boot };
  }
}

async function objects(url, env) {
  const room = env.counters.getByName(url.searchParams.get("name") ?? "lobby");
  if (url.pathname === "/do/inc") return { n: await room.increment() };
  if (url.pathname === "/do/arm") return await room.arm(Number(url.searchParams.get("ms") ?? "1000"));
  return await room.state();
}

async function workflows(url, env) {
  const id = url.searchParams.get("id");
  try {
    if (url.pathname === "/wf/create") {
      const instance = await env.flow.create({ id, params: { order: id } });
      return { id: instance.id, ...(await instance.status()) };
    }
    const instance = await env.flow.get(id);
    if (url.pathname === "/wf/event") {
      await instance.sendEvent({ type: "approved", payload: { by: url.searchParams.get("by") } });
    } else if (url.pathname === "/wf/pause") {
      await instance.pause();
    } else if (url.pathname === "/wf/resume") {
      await instance.resume();
    }
    return { id: instance.id, ...(await instance.status()) };
  } catch (err) {
    return { error: err?.name ?? "Error", code: err?.code ?? null, message: String(err?.message ?? err) };
  }
}

async function sdk(env) {
  const checks = {};
  try {
    const [, inserted, counted] = await env.db.batch([
      env.db.prepare("CREATE TABLE IF NOT EXISTS hits (id INTEGER PRIMARY KEY, at INTEGER)"),
      env.db.prepare("INSERT INTO hits (at) VALUES (?)").bind(Date.now()),
      env.db.prepare("SELECT count(*) AS n FROM hits"),
    ]);
    const first = await env.db.prepare("SELECT max(id) AS id FROM hits").first("id");
    checks.db = { ok: counted.results[0].n >= 1 && first >= 1, n: counted.results[0].n,
                  last_row_id: inserted.meta.last_row_id };
  } catch (err) {
    checks.db = { ok: false, error: String(err) };
  }
  try {
    const key = "isolate/hello.txt";
    const put = await env.files.put(key, "hello from an isolate", {
      httpMetadata: { contentType: "text/plain" }, customMetadata: { run: "e2e" } });
    const got = await env.files.get(key);
    const text = got ? await got.text() : null;
    const listed = await env.files.list({ prefix: "isolate/" });
    await env.files.delete(key);
    const gone = await env.files.head(key);
    checks.files = { ok: put.size === 21 && text === "hello from an isolate"
                       && listed.objects.some((o) => o.key === key) && gone === null,
                     size: put.size, text, listed: listed.objects.map((o) => o.key) };
  } catch (err) {
    checks.files = { ok: false, error: String(err) };
  }
  return { ok: Object.values(checks).every((c) => c.ok), checks };
}

async function kv(env) {
  try {
    const key = `isolate/${Date.now()}`;
    await env.config.put(key, "on", { metadata: { by: "edge" }, expirationTtl: 3600 });
    const { value, metadata } = await env.config.getWithMetadata(key);
    const listed = await env.config.list({ prefix: "isolate/" });
    await env.config.delete(key);
    const gone = await env.config.get(key);
    return { ok: value === "on" && metadata?.by === "edge" && listed.keys.some((k) => k.name === key)
               && gone === null, value, metadata, listed: listed.keys.length };
  } catch (err) {
    return { ok: false, error: String(err) };
  }
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.pathname === "/sdk") return Response.json(await sdk(env));
    if (url.pathname === "/kv") return Response.json(await kv(env));
    if (url.pathname.startsWith("/do/")) return Response.json(await objects(url, env));
    if (url.pathname.startsWith("/wf/")) return Response.json(await workflows(url, env));
    if (url.pathname === "/mail/send") {
      const q = url.searchParams;
      try {
        const sent = await env.mail.send({
          from: { email: q.get("from"), name: "opngw e2e" },
          to: q.get("to"),
          subject: q.get("subject"),
          text: `Sent by the isolate mailer at ${new Date().toISOString()}.`,
          html: "<p>Sent by the isolate <b>mailer</b>.</p>",
        });
        return Response.json({ ok: true, messageId: sent.messageId });
      } catch (error) {
        return Response.json({ ok: false, code: error.code, error: String(error.message ?? error) }, { status: 502 });
      }
    }
    if (url.pathname === "/mail/inbox") {
      const value = await env.config.get(`inbox/${url.searchParams.get("key")}`);
      return Response.json(value === null ? null : JSON.parse(value));
    }
    if (url.pathname === "/send" && request.method === "POST") {
      const run = url.searchParams.get("run");
      const n = Number(url.searchParams.get("n") ?? "1");
      await env.jobs.sendBatch(Array.from({ length: n }, (_, i) => ({ body: { run, n: i + 1 } })));
      return Response.json({ ok: true, sent: n });
    }
    return Response.json({ boot, kind: "isolate" });
  },
  // The engine's call (ADR-0087): replayed steps in, finished steps and what comes next out.
  async workflow(body) {
    const steps = body.steps ?? {};
    if (!steps.reserve) {
      return { steps: [{ name: "reserve", output: { order: body.instance.params.order } }],
               next: { kind: "wait", name: "approval", event: "approved", timeout_ms: 600000 } };
    }
    if (steps.approval?.output) {
      return { next: { kind: "complete", output: { order: steps.reserve.output.order,
               by: steps.approval.output.by, instance: body.instance.id } } };
    }
    return { next: { kind: "fail", error: steps.approval?.error ?? "no approval" } };
  },
  // Email Workers (ADR-0111 §6): a message routed to this component by a routing rule.
  async email(message, env) {
    const subject = message.headers.get("subject") ?? "";
    const raw = await new Response(message.raw).text();
    await env.config.put(`inbox/${subject}`, JSON.stringify({
      from: message.from,
      to: message.to,
      subject,
      size: message.rawSize,
      raw_bytes: raw.length,
      authentication_results: message.headers.get("authentication-results"),
      boot,
    }));
    if (subject.startsWith("reject")) {
      message.setReject("e2e: rejected by the email() handler");
      return;
    }
    await message.reply({ subject: `Re: ${subject}`, text: "Received by the isolate mailer." });
  },
  async queue(batch, env) {
    for (const message of batch.messages) {
      const { run, n } = message.body;
      await env.config.put(`delivered/${run}/${n}`, JSON.stringify({ attempts: message.attempts,
        boot, queue: batch.queue }));
      message.ack();
    }
  },
};
