// Isolate of scripts/e2e-devhost.sh (kind: isolate, ADR-0086): a Workers-style module.
//   GET /     -> {"boot": <time this isolate's module was evaluated>}   (hello, cold starts)
//   GET /sdk  -> env.db (D1-like) and env.files (R2-like) through the bindings proxy's socket
//   GET /kv   -> env.config (Workers KV-like, ADR-0090): put, get with metadata, list, delete
//   POST /send?run=<id>&n=<count> -> env.jobs.send() (Cloudflare Queues-like, ADR-0090)
//   queue(batch) -> the consumer of `jobs`: records each message in env.config as
//                   delivered/<run>/<n> and acknowledges it
const boot = Date.now();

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
    if (url.pathname === "/send" && request.method === "POST") {
      const run = url.searchParams.get("run");
      const n = Number(url.searchParams.get("n") ?? "1");
      await env.jobs.sendBatch(Array.from({ length: n }, (_, i) => ({ body: { run, n: i + 1 } })));
      return Response.json({ ok: true, sent: n });
    }
    return Response.json({ boot, kind: "isolate" });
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
