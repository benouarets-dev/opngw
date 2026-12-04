// Isolate of scripts/e2e-devhost.sh (kind: isolate, ADR-0086): a Workers-style fetch handler.
//   GET /     -> {"boot": <time this isolate's module was evaluated>}   (hello, cold starts)
//   GET /sdk  -> env.db (D1-like) and env.files (R2-like) through the bindings proxy's socket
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

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const body = url.pathname === "/sdk" ? await sdk(env) : { boot, kind: "isolate" };
    return Response.json(body);
  },
};
