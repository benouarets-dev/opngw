// opngw-pack.mjs (opngw ADR-0122 §4): runs Wrangler's own dry-run deploy and packs its output
// for an opngw isolate: the modules into <out>/worker (main module index.js), the static assets
// and their manifest into <out>/opngw, D1 migrations into <out>/opngw/d1.json, an OpenNext
// cache to populate into <out>/opngw/populate.json and <out>/opngw/populate/ (<out>: /out).
// Inputs (build arguments of the generated Dockerfile): WRANGLER_CONFIG (the file),
// WRANGLER_MAIN, WRANGLER_ASSETS (the `assets` block as JSON), WRANGLER_D1 (JSON list of
// {binding, dir, table}), OPNGW_ENVIRONMENT and WRANGLER_ENVS (comma list).
// A cf CLI project (WRANGLER_CONFIG cloudflare.config.ts) is evaluated by its own build (the
// Cloudflare Vite plugin writes the Wrangler configuration and the redirect to it): the
// configuration Wrangler used goes to <out>/opngw/wrangler.json and, by the next step
// (`--print-config`), in chunks into the build output (`opngw:config i/n <base64>`,
// `opngw:config-sha256 <hex>`), from which the control plane translates the deployment's
// bindings (ADR-0122 addendum 2026-12-05).
import { execFileSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

// The Workers runtime catalog of the shipped workerd (ADR-0166 §2), filled in by opngw.
const RUNTIME = null; // opngw:runtime-catalog

const fail = (code, message) => {
  console.error(`opngw: ${code}: ${message} (https://developers.opngw.com/reference/wrangler#${code})`);
  process.exit(1);
};
const json = (name, fallback) => {
  const text = process.env[name] ?? "";
  if (text === "") return fallback;
  try {
    return JSON.parse(text);
  } catch {
    return fail("invalid_config", `build argument ${name} is not JSON`);
  }
};

// `--print-config` (the Dockerfile's step after the pack, with a build log of its own): prints
// <out>/opngw/wrangler.json, if the pack wrote one, in chunks and exits.
if (process.argv.includes("--print-config")) {
  const file = path.join(process.env.OPNGW_PACK_OUT || "/out", "opngw", "wrangler.json");
  if (fs.existsSync(file)) {
    const text = fs.readFileSync(file, "utf8");
    const encoded = Buffer.from(text, "utf8").toString("base64");
    const CHUNK = 512;
    const count = Math.ceil(encoded.length / CHUNK);
    for (let i = 0; i < count; i++) {
      console.log(`opngw:config ${i + 1}/${count} ${encoded.slice(i * CHUNK, (i + 1) * CHUNK)}`);
    }
    console.log(`opngw:config-sha256 ${crypto.createHash("sha256").update(text).digest("hex")}`);
  }
  process.exit(0);
}

const app = process.cwd();
// OPNGW_PACK_OUT: `opngw dev` packs into its state directory (ADR-0124); the image build into /out.
const OUT = process.env.OPNGW_PACK_OUT || "/out";
const OUT_WORKER = path.join(OUT, "worker");
const OUT_OPNGW = path.join(OUT, "opngw");
fs.mkdirSync(OUT_WORKER, { recursive: true });
fs.mkdirSync(OUT_OPNGW, { recursive: true });

// The configuration Wrangler will use: a framework's redirected one, else the project's.
let redirected = null;
let redirectedDir = app;
const redirect = path.join(app, ".wrangler", "deploy", "config.json");
if (fs.existsSync(redirect)) {
  const pointer = JSON.parse(fs.readFileSync(redirect, "utf8"));
  const file = path.resolve(path.dirname(redirect), String(pointer.configPath ?? ""));
  redirected = JSON.parse(fs.readFileSync(file, "utf8"));
  redirectedDir = path.dirname(file);
  console.log(`opngw: using the redirected configuration ${path.relative(app, file)}`);
}
// WRANGLER_DEFERRED=1: the configuration the build writes is the Worker's (a cf CLI project, or a
// Wrangler file without main and assets that a framework build completes); it is printed for
// the control plane's translation.
const deferred =
  (process.env.WRANGLER_CONFIG ?? "") === "cloudflare.config.ts" || process.env.WRANGLER_DEFERRED === "1";

// The cf CLI's Build Output (v1): what a cloudflare.config.ts project's build writes instead of a
// Wrangler configuration (.cloudflare/output/v1/workers/<worker>/worker.config.json with the
// bundle and the assets next to it). It is read as the Wrangler configuration it stands for;
// the bundle is already built, so Wrangler does not run.
const BINDINGS = {
  // type → [Wrangler key, how one binding of it reads]
  d1: ["d1_databases", (b, c) => ({ binding: b, database_name: c.name ?? c.databaseName ?? b })],
  kv: ["kv_namespaces", (b) => ({ binding: b })],
  r2: ["r2_buckets", (b, c) => ({ binding: b, bucket_name: c.name ?? c.bucketName ?? b })],
  queue: ["queues", (b, c) => ({ binding: b, queue: c.name ?? c.queue ?? b })],
  hyperdrive: ["hyperdrive", (b) => ({ binding: b })],
  durableObject: ["durable_objects", (b, c) => ({ name: b, class_name: c.className ?? c.class_name })],
  workflow: ["workflows", (b, c) => ({ binding: b, name: c.name ?? b, class_name: c.className ?? c.class_name })],
  worker: ["services", (b, c) => ({ binding: b, service: c.name ?? c.service ?? c.worker, ...(c.entrypoint ? { entrypoint: c.entrypoint } : {}) })],
  service: ["services", (b, c) => ({ binding: b, service: c.name ?? c.service ?? c.worker, ...(c.entrypoint ? { entrypoint: c.entrypoint } : {}) })],
  sendEmail: ["send_email", (b, c) => ({ name: b, ...c, type: undefined })],
  analyticsEngine: ["analytics_engine_datasets", (b, c) => ({ binding: b, dataset: c.dataset ?? c.name ?? b })],
  rateLimit: ["ratelimits", (b, c) => ({ name: b, namespace_id: c.namespaceId ?? c.namespace_id, simple: c.simple ?? { limit: c.limit, period: c.period } })],
  secretsStoreSecret: ["secrets_store_secrets", (b, c) => ({ binding: b, store_id: c.storeId, secret_name: c.secretName ?? c.name })],
  mtlsCertificate: ["mtls_certificates", (b, c) => ({ binding: b, certificate_id: c.certificateId ?? c.id })],
  vectorize: ["vectorize", (b, c) => ({ binding: b, index_name: c.name ?? c.indexName })],
};
const SINGLE = { images: "images", versionMetadata: "version_metadata", ai: "ai", browser: "browser", media: "media" };
function fromBuildOutput(dir) {
  const workers = path.join(dir, "workers");
  const names = fs.readdirSync(workers).filter((n) => fs.existsSync(path.join(workers, n, "worker.config.json")));
  const name = names.includes("default") ? "default" : names.length === 1 ? names[0] : null;
  if (!name) fail("cloudflare_config_ts", `the build output has ${names.length} Workers (${names.join(", ")}); opngw runs one per project`);
  const workerDir = path.join(workers, name);
  const c = JSON.parse(fs.readFileSync(path.join(workerDir, "worker.config.json"), "utf8"));
  const config = {
    name: c.name,
    compatibility_date: c.compatibilityDate,
    compatibility_flags: c.compatibilityFlags ?? [],
    main: c.manifest?.mainModule ?? "index.js",
  };
  const vars = {};
  const secrets = [];
  for (const [binding, b] of Object.entries(c.env ?? {})) {
    const type = b?.type;
    if (type === "assets") {
      config.assets = { ...(config.assets ?? {}), binding };
    } else if (type === "text" || type === "json") {
      vars[binding] = b.value;
    } else if (type === "secret") {
      secrets.push(binding);
    } else if (SINGLE[type]) {
      config[SINGLE[type]] = { binding };
    } else if (BINDINGS[type]) {
      const [key, read] = BINDINGS[type];
      const entry = read(binding, b);
      if (key === "queues") {
        config.queues = config.queues ?? { producers: [] };
        config.queues.producers.push(entry);
      } else if (key === "durable_objects") {
        config.durable_objects = config.durable_objects ?? { bindings: [] };
        config.durable_objects.bindings.push(entry);
      } else {
        (config[key] = config[key] ?? []).push(entry);
      }
    } else {
      fail("unsupported_binding", `${binding}: a binding of type ${type} in the build output has no opngw equivalent yet`);
    }
  }
  if (Object.keys(vars).length > 0) config.vars = vars;
  if (secrets.length > 0) config.secrets = { required: secrets };
  const a = c.assets ?? {};
  if (fs.existsSync(path.join(workerDir, "assets"))) {
    config.assets = {
      ...(config.assets ?? {}),
      directory: "assets",
      ...(a.htmlHandling ? { html_handling: a.htmlHandling } : {}),
      ...(a.notFoundHandling ? { not_found_handling: a.notFoundHandling } : {}),
      ...(a.runWorkerFirst !== undefined ? { run_worker_first: a.runWorkerFirst } : {}),
    };
  }
  const crons = [];
  for (const t of c.triggers ?? []) {
    if (t?.type === "scheduled" && t.schedule) crons.push(t.schedule);
    if (t?.type === "queue" && t.queue) {
      config.queues = config.queues ?? { producers: [] };
      (config.queues.consumers = config.queues.consumers ?? []).push({ queue: t.queue });
    }
  }
  if (crons.length > 0) config.triggers = { crons };
  const routes = (c.domains ?? []).map((d) => ({ pattern: typeof d === "string" ? d : d.domain ?? d.pattern, custom_domain: true }));
  if (routes.length > 0) config.routes = routes;
  // The modules as the build wrote them.
  fs.cpSync(path.join(workerDir, "bundle"), OUT_WORKER, { recursive: true });
  console.log(`opngw: using the cf Build Output ${path.relative(app, workerDir)}`);
  return { config, dir: workerDir };
}
let built = false;
const buildOutput = path.join(app, ".cloudflare", "output", "v1");
if (deferred && !redirected && fs.existsSync(path.join(buildOutput, "workers"))) {
  const found = fromBuildOutput(buildOutput);
  redirected = found.config;
  redirectedDir = found.dir;
  built = true;
}
if (deferred && !redirected) {
  fail(
    (process.env.WRANGLER_CONFIG ?? "") === "cloudflare.config.ts" ? "cloudflare_config_ts" : "framework_config",
    "the build wrote no configuration of the Worker: opngw takes it from the project's own build (the Cloudflare Vite plugin writes the cf Build Output, frameworks such as Nitro a Wrangler configuration with .wrangler/deploy/config.json); a project whose build writes neither needs main or assets in a wrangler.jsonc",
  );
}

// Wrangler: the project's own, else a pinned major from npm.
const local = path.join(app, "node_modules", ".bin", "wrangler");
const [command, prefix] = fs.existsSync(local) ? [local, []] : ["npx", ["--yes", "wrangler@4"]];
const args = [...prefix, "deploy", "--dry-run", "--outdir", OUT_WORKER];
// esbuild's metafile names every external import with the module that imports it (ADR-0166 §3);
// Wrangler has `--metafile` since version 3.
const METAFILE = path.join(os.tmpdir(), `opngw-metafile-${process.pid}.json`);
const localMajor = (() => {
  try {
    const pkg = JSON.parse(fs.readFileSync(path.join(app, "node_modules", "wrangler", "package.json"), "utf8"));
    return Number(String(pkg.version).split(".")[0]);
  } catch {
    return null;
  }
})();
if (!fs.existsSync(local) || (localMajor ?? 0) >= 3) args.push("--metafile", METAFILE);
const environment = process.env.OPNGW_ENVIRONMENT ?? "";
const environments = (process.env.WRANGLER_ENVS ?? "").split(",").filter(Boolean);
if (!redirected) {
  const config = process.env.WRANGLER_CONFIG ?? "";
  if (config !== "") args.push("--config", config);
  if (environment !== "" && environments.includes(environment)) args.push("--env", environment);
}
// JSON with comments and trailing commas (wrangler.jsonc) as JSON.
function jsonc(text) {
  let out = "";
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (c === '"') {
      let j = i + 1;
      while (j < text.length && text[j] !== '"') j += text[j] === "\\" ? 2 : 1;
      out += text.slice(i, j + 1);
      i = j;
    } else if (c === "/" && text[i + 1] === "/") {
      while (i < text.length && text[i] !== "\n") i++;
      out += "\n";
    } else if (c === "/" && text[i + 1] === "*") {
      i = text.indexOf("*/", i + 2);
      if (i < 0) break;
      i++;
    } else if (c === ",") {
      // A trailing comma: the next significant character closes an object or an array.
      let j = i + 1;
      while (j < text.length) {
        if (/\s/.test(text[j])) j++;
        else if (text.startsWith("//", j)) while (j < text.length && text[j] !== "\n") j++;
        else if (text.startsWith("/*", j)) j = text.indexOf("*/", j + 2) < 0 ? text.length : text.indexOf("*/", j + 2) + 2;
        else break;
      }
      if (text[j] !== "}" && text[j] !== "]") out += c;
    } else {
      out += c;
    }
  }
  return JSON.parse(out);
}
// OpenNext: esbuild's keepNames (Wrangler's default) wraps functions in `__name(…)`, and a
// library that inlines a function's source into the page (next-themes' theme script) then fails
// in the browser with `ReferenceError: __name is not defined`. As OpenNext advises, opngw bundles
// an OpenNext Worker with keep_names false unless its configuration sets keep_names itself.
if (!redirected && fs.existsSync(path.join(app, ".open-next"))) {
  const at = args.indexOf("--config");
  const file = at >= 0 ? path.resolve(app, args[at + 1]) : ["wrangler.jsonc", "wrangler.json"].map((n) => path.join(app, n)).find((f) => fs.existsSync(f));
  if (file && /\.jsonc?$/.test(file) && fs.existsSync(file)) {
    const parsed = jsonc(fs.readFileSync(file, "utf8"));
    if (!Object.hasOwn(parsed, "keep_names")) {
      const derived = path.join(path.dirname(file), ".opngw-wrangler.json");
      fs.writeFileSync(derived, JSON.stringify({ ...parsed, keep_names: false }));
      if (at >= 0) args[at + 1] = derived;
      else args.push("--config", derived);
      console.log("opngw: bundling the OpenNext Worker with keep_names false");
    }
  }
}
const main = redirected ? redirected.main : process.env.WRANGLER_MAIN;
if (main && !built) {
  execFileSync(command, args, {
    stdio: "inherit",
    // As `npm run deploy` would: the project's own tools (a custom build's esbuild) on PATH.
    env: {
      ...process.env,
      PATH: `${path.join(app, "node_modules", ".bin")}:${process.env.PATH ?? ""}`,
      WRANGLER_SEND_METRICS: "false",
      CI: "1",
    },
  });
}

// Modules: drop source maps and notes, make index.js the main module.
for (const name of fs.readdirSync(OUT_WORKER)) {
  if (name.endsWith(".map") || name === "README.md") fs.rmSync(path.join(OUT_WORKER, name));
}
const index = path.join(OUT_WORKER, "index.js");
const assetsBlock = redirected ? redirected.assets : json("WRANGLER_ASSETS", null);
if (!main) {
  if (!assetsBlock) fail("invalid_config", "the configuration has neither main nor assets");
  fs.writeFileSync(index, "export default { fetch() { return new Response(null, { status: 404 }); } };\n");
} else if (!fs.existsSync(index)) {
  const stem = path.basename(String(main)).replace(/\.[^.]+$/, "");
  const top = fs.readdirSync(OUT_WORKER).filter((n) => /\.m?js$/.test(n));
  const found = [`${stem}.js`, `${stem}.mjs`].find((n) => top.includes(n)) ?? (top.length === 1 ? top[0] : null);
  if (!found) fail("invalid_config", `Wrangler wrote no main module for ${main} (found ${top.join(", ") || "none"})`);
  const spec = JSON.stringify(`./${found}`);
  fs.writeFileSync(index, `export * from ${spec};\nexport { default } from ${spec};\n`);
}
const mainText = fs.readFileSync(index, "utf8");
if (main && !/\bexport\b/.test(mainText) && /addEventListener\(\s*["']fetch["']/.test(mainText)) {
  fail("service_worker_format", "the Worker uses the service-worker format; opngw runs ES modules (export default { fetch })");
}

// Runtime compatibility (ADR-0166 §3): every external import of the bundle against the modules
// of the shipped workerd, with the compatibility flags the Worker runs with.
if (main && RUNTIME) {
  const flags = new Set(redirected ? redirected.compatibility_flags ?? [] : json("WRANGLER_FLAGS", []));
  const imports = new Map();
  const note = (specifier, by) => {
    if (!imports.has(specifier)) imports.set(specifier, by);
  };
  if (fs.existsSync(METAFILE)) {
    const meta = JSON.parse(fs.readFileSync(METAFILE, "utf8"));
    for (const [input, info] of Object.entries(meta.inputs ?? {})) {
      for (const i of info.imports ?? []) if (i.external) note(i.path, input);
    }
    fs.rmSync(METAFILE, { force: true });
  } else {
    // Not bundled by Wrangler here (a framework's build output): the modules' import specifiers.
    const pattern = /(?:\bimport\s*\(\s*|\bimport\s+|\bfrom\s*)["']((?:node|cloudflare):[^"']+)["']/g;
    const walk = (dir) => {
      for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
        const file = path.join(dir, entry.name);
        if (entry.isDirectory()) walk(file);
        else if (/\.m?js$/.test(entry.name)) {
          for (const m of fs.readFileSync(file, "utf8").matchAll(pattern)) note(m[1], path.relative(OUT_WORKER, file));
        }
      }
    };
    walk(OUT_WORKER);
  }
  const modules = new Set(RUNTIME.modules);
  const builtin = (name) => modules.has(`node:${name}`) && !name.startsWith("_");
  const nodeFlag = RUNTIME.node_flags.some((f) => flags.has(f));
  const diagnostics = [];
  const report = (code, specifier, by, message) =>
    diagnostics.push({ level: "error", path: `module:${specifier}`, code, message: `imported by ${by}; ${message}`, docs: `${RUNTIME.docs}#${code}` });
  for (const [specifier, by] of [...imports].sort()) {
    const node = specifier.startsWith("node:") ? specifier : builtin(specifier.split("/")[0]) ? `node:${specifier}` : null;
    if (specifier.startsWith("cloudflare:")) {
      if (RUNTIME.unsupported[specifier]) report("unsupported_runtime_module", specifier, by, RUNTIME.unsupported[specifier]);
      else if (!modules.has(specifier)) {
        report("unsupported_runtime_module", specifier, by, `workerd ${RUNTIME.workerd} has no module ${specifier}; remove the import (the cloudflare: modules opngw runs: ${RUNTIME.modules.filter((m) => m.startsWith("cloudflare:") && !RUNTIME.unsupported[m]).join(", ")})`);
      }
    } else if (node) {
      const als = node === "node:async_hooks" && flags.has(RUNTIME.als_flag);
      if (!modules.has(node)) {
        report("unsupported_node_module", specifier, by, `workerd ${RUNTIME.workerd} has no module ${node}; remove the import or use a package that does not need it`);
      } else if (!nodeFlag && !als) {
        report("node_module_without_compat", specifier, by, `${node} needs Node.js compatibility: set compatibility_flags = ["nodejs_compat"] in the Wrangler configuration`);
      }
    }
  }
  fs.mkdirSync(OUT_OPNGW, { recursive: true });
  fs.writeFileSync(
    path.join(OUT_OPNGW, "runtime.json"),
    JSON.stringify({ workerd: RUNTIME.workerd, imports: Object.fromEntries([...imports].sort()), diagnostics }),
  );
  for (const d of diagnostics) console.error(`opngw: ${d.code}: ${d.path}: ${d.message} (${d.docs})`);
  if (diagnostics.length > 0) process.exit(1);
}

// Static assets with their manifest (Cloudflare's limits: 20 000 files, 25 MiB each).
const TYPES = {
  html: "text/html; charset=utf-8", htm: "text/html; charset=utf-8", css: "text/css; charset=utf-8",
  js: "text/javascript; charset=utf-8", mjs: "text/javascript; charset=utf-8",
  json: "application/json", map: "application/json", txt: "text/plain; charset=utf-8",
  xml: "application/xml", svg: "image/svg+xml", png: "image/png", jpg: "image/jpeg",
  jpeg: "image/jpeg", gif: "image/gif", webp: "image/webp", avif: "image/avif",
  ico: "image/x-icon", woff: "font/woff", woff2: "font/woff2", ttf: "font/ttf", otf: "font/otf",
  wasm: "application/wasm", pdf: "application/pdf", webmanifest: "application/manifest+json",
  mp4: "video/mp4", webm: "video/webm", mp3: "audio/mpeg", wav: "audio/wav", csv: "text/csv",
  md: "text/markdown; charset=utf-8", zip: "application/zip",
};
// OpenNext's incremental cache (ADR-0122 addendum 2026-12-07): what `opennextjs-cloudflare
// populateCache` would write before a deploy. A child process (a timeout, so a project's config
// cannot hang the pack) reads the build's compiled OpenNext configuration and, with the project's
// own OpenNext (its exported computeCacheKey, binding names and cache directory), the cache
// entries of .open-next/cache. The static assets cache is copied into the assets; KV and R2
// entries go to <out>/opngw/populate.json with their values in <out>/opngw/populate/<n>, which the
// entry module writes when missing before the first request; the D1 tag cache gets its table.
const POPULATE_CAP = 25 << 20;
const OPEN_NEXT_PROBE = String.raw`
import fs from "node:fs";
import path from "node:path";
import { pathToFileURL } from "node:url";
const config = (await import(pathToFileURL(process.env.OPNGW_OPEN_NEXT_CONFIG).href)).default ?? {};
const name = async (v) => (typeof v === "function" ? (await v())?.name : v && typeof v === "object" ? v.name : v) ?? null;
const override = config.default?.override ?? {};
const dangerous = config.dangerous ?? {};
const incremental = dangerous.disableIncrementalCache ? null : await name(override.incrementalCache);
const tag = dangerous.disableIncrementalCache || dangerous.disableTagCache ? null : await name(override.tagCache);
const pkg = "@opennextjs/cloudflare/overrides/";
const own = async (module) => import(pkg + module).catch(() => ({}));
const kv = await own("incremental-cache/kv-incremental-cache");
const r2 = await own("incremental-cache/r2-incremental-cache");
const assets = await own("incremental-cache/static-assets-incremental-cache");
const d1 = await own("tag-cache/d1-next-tag-cache");
const out = { incremental, tag, staticDir: incremental === assets.NAME ? assets.CACHE_DIR : null, entries: [] };
if (tag && tag === d1.NAME) out.d1 = d1.BINDING_NAME;
const store = incremental && incremental === kv.NAME ? kv : incremental && incremental === r2.NAME ? r2 : null;
if (store) {
  out.store = store === kv ? "kv" : "r2";
  out.binding = store.BINDING_NAME;
  const { computeCacheKey } = await import(pkg + "internal");
  const prefix = process.env[store.PREFIX_ENV_NAME];
  const base = process.env.OPNGW_OPEN_NEXT_CACHE;
  const walk = (dir) => fs.readdirSync(dir, { withFileTypes: true }).flatMap((e) => (e.isDirectory() ? walk(path.join(dir, e.name)) : e.isFile() ? [path.join(dir, e.name)] : []));
  for (const file of fs.existsSync(base) ? walk(base).sort() : []) {
    const rel = path.relative(base, file).split(path.sep).join("/");
    const fetch = rel.startsWith("__fetch/");
    const [buildId, ...parts] = (fetch ? rel.slice("__fetch/".length) : rel.replace(/\.cache$/, "")).split("/");
    if (!buildId || parts.length === 0 || (!fetch && !rel.endsWith(".cache"))) continue;
    out.entries.push({ file: rel, key: computeCacheKey("/" + parts.join("/"), { prefix, buildId, cacheType: fetch ? "fetch" : "cache" }) });
  }
}
process.stdout.write(JSON.stringify(out));
`;
const openNextConfig = path.join(app, ".open-next", ".build", "open-next.config.edge.mjs");
// `opngw dev` packs into the same directory each time: no entries of an earlier build.
fs.rmSync(path.join(OUT_OPNGW, "populate"), { recursive: true, force: true });
fs.rmSync(path.join(OUT_OPNGW, "populate.json"), { force: true });
if (!redirected && fs.existsSync(openNextConfig)) {
  const cache = path.join(app, ".open-next", "cache");
  let probe = null;
  try {
    probe = JSON.parse(
      execFileSync(process.execPath, ["--input-type=module", "-e", OPEN_NEXT_PROBE], {
        cwd: app,
        timeout: 60_000,
        maxBuffer: 64 << 20,
        stdio: ["ignore", "pipe", "inherit"],
        env: { ...process.env, OPNGW_OPEN_NEXT_CONFIG: openNextConfig, OPNGW_OPEN_NEXT_CACHE: cache },
      }).toString(),
    );
  } catch (error) {
    console.log(`opngw: the OpenNext cache is not populated (${error.message.split("\n")[0]})`);
  }
  const populate = {};
  if (probe?.staticDir && fs.existsSync(cache)) {
    fs.cpSync(cache, path.join(app, ".open-next", "assets", probe.staticDir), { recursive: true });
    console.log(`opngw: OpenNext static assets cache in ${probe.staticDir}`);
  }
  if (probe?.store && probe.entries.length > 0) {
    const dir = path.join(OUT_OPNGW, "populate");
    fs.mkdirSync(dir, { recursive: true });
    const entries = [];
    let total = 0;
    for (const entry of probe.entries) {
      const size = fs.statSync(path.join(cache, entry.file)).size;
      if (total + size > POPULATE_CAP) {
        console.log(`opngw: the OpenNext cache exceeds ${POPULATE_CAP >> 20} MiB; ${probe.entries.length - entries.length} of ${probe.entries.length} entries are left to the first requests`);
        break;
      }
      total += size;
      const file = String(entries.length);
      fs.copyFileSync(path.join(cache, entry.file), path.join(dir, file));
      entries.push({ key: entry.key, file });
    }
    populate[probe.store] = { binding: probe.binding, entries };
    console.log(`opngw: ${entries.length} OpenNext cache entries for ${probe.binding}`);
  }
  // The D1 tag cache's table, as OpenNext 1.x's populateCache creates it.
  if (probe?.d1) {
    populate.d1 = {
      binding: probe.d1,
      sql: "CREATE TABLE IF NOT EXISTS revalidations (tag TEXT NOT NULL, revalidatedAt INTEGER NOT NULL, stale INTEGER, expire INTEGER default NULL, UNIQUE(tag) ON CONFLICT REPLACE)",
    };
  }
  if (Object.keys(populate).length > 0) {
    fs.writeFileSync(path.join(OUT_OPNGW, "populate.json"), JSON.stringify(populate));
  }
}

if (assetsBlock && assetsBlock.directory) {
  const base = redirected ? redirectedDir : app;
  const dir = path.resolve(base, assetsBlock.directory);
  if (!fs.existsSync(dir)) fail("invalid_config", `assets.directory ${assetsBlock.directory} does not exist after the build`);
  const files = {};
  let count = 0;
  const walk = (from, rel) => {
    for (const entry of fs.readdirSync(from, { withFileTypes: true })) {
      const abs = path.join(from, entry.name);
      const key = `${rel}/${entry.name}`;
      if (entry.isDirectory()) walk(abs, key);
      else if (entry.isFile()) {
        if (key === "/.assetsignore" || key === "/_worker.js") continue;
        const bytes = fs.readFileSync(abs);
        if (bytes.length > 25 << 20) fail("too_many", `asset ${key} is larger than 25 MiB`);
        if (++count > 20000) fail("too_many", "more than 20 000 assets");
        const ext = path.extname(entry.name).slice(1).toLowerCase();
        files[key] = {
          etag: crypto.createHash("sha256").update(bytes).digest("hex").slice(0, 32),
          type: TYPES[ext] ?? "application/octet-stream",
          size: bytes.length,
        };
        const target = path.join(OUT_OPNGW, "assets", key);
        fs.mkdirSync(path.dirname(target), { recursive: true });
        fs.copyFileSync(abs, target);
      }
    }
  };
  walk(dir, "");
  const read = (name) => (files[name] ? fs.readFileSync(path.join(dir, name.slice(1)), "utf8") : "");
  fs.writeFileSync(
    path.join(OUT_OPNGW, "assets.json"),
    JSON.stringify({
      binding: assetsBlock.binding ?? null,
      html_handling: assetsBlock.html_handling ?? "auto-trailing-slash",
      not_found_handling: assetsBlock.not_found_handling ?? "none",
      run_worker_first: assetsBlock.run_worker_first ?? false,
      worker: Boolean(main),
      headers: read("/_headers"),
      redirects: read("/_redirects"),
      files,
    }),
  );
  console.log(`opngw: packed ${count} assets`);
}

// D1 migrations, applied by the runner's entry module before the first request (§5). A cf CLI
// project's databases come from the configuration its build wrote.
const d1 = deferred
  ? (redirected.d1_databases ?? []).map((db) => ({ binding: db.binding, dir: db.migrations_dir, table: db.migrations_table }))
  : json("WRANGLER_D1", []);
const migrations = [];
for (const db of d1) {
  const near = deferred ? path.resolve(redirectedDir, db.dir ?? "migrations") : null;
  const dir = near && fs.existsSync(near) ? near : path.resolve(app, db.dir ?? "migrations");
  if (!fs.existsSync(dir)) continue;
  const names = fs.readdirSync(dir).filter((n) => n.endsWith(".sql")).sort();
  migrations.push({
    binding: db.binding,
    table: db.table ?? "d1_migrations",
    migrations: names.map((name) => ({ name, sql: fs.readFileSync(path.join(dir, name), "utf8") })),
  });
}
if (migrations.length > 0) fs.writeFileSync(path.join(OUT_OPNGW, "d1.json"), JSON.stringify(migrations));
// The configuration a cf CLI project's build wrote, for the control plane's translation
// (printed by `--print-config`).
if (deferred) fs.writeFileSync(path.join(OUT_OPNGW, "wrangler.json"), JSON.stringify(redirected));
fs.writeFileSync(path.join(OUT_OPNGW, "packed"), "opngw ADR-0122\n");
