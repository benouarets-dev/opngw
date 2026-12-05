// opngw-pack.mjs (opngw ADR-0122 §4): runs Wrangler's own dry-run deploy and packs its output
// for an opngw isolate: the modules into <out>/worker (main module index.js), the static assets
// and their manifest into <out>/opngw, D1 migrations into <out>/opngw/d1.json (<out>: /out).
// Inputs (build arguments of the generated Dockerfile): WRANGLER_CONFIG (the file),
// WRANGLER_MAIN, WRANGLER_ASSETS (the `assets` block as JSON), WRANGLER_D1 (JSON list of
// {binding, dir, table}), OPNGW_ENVIRONMENT and WRANGLER_ENVS (comma list).
import { execFileSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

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

// Wrangler: the project's own, else a pinned major from npm.
const local = path.join(app, "node_modules", ".bin", "wrangler");
const [command, prefix] = fs.existsSync(local) ? [local, []] : ["npx", ["--yes", "wrangler@4"]];
const args = [...prefix, "deploy", "--dry-run", "--outdir", OUT_WORKER];
const environment = process.env.OPNGW_ENVIRONMENT ?? "";
const environments = (process.env.WRANGLER_ENVS ?? "").split(",").filter(Boolean);
if (!redirected) {
  const config = process.env.WRANGLER_CONFIG ?? "";
  if (config !== "") args.push("--config", config);
  if (environment !== "" && environments.includes(environment)) args.push("--env", environment);
}
const main = redirected ? redirected.main : process.env.WRANGLER_MAIN;
if (main) {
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

// D1 migrations, applied by the runner's entry module before the first request (§5).
const d1 = json("WRANGLER_D1", []);
const migrations = [];
for (const db of d1) {
  const dir = path.resolve(app, db.dir ?? "migrations");
  if (!fs.existsSync(dir)) continue;
  const names = fs.readdirSync(dir).filter((n) => n.endsWith(".sql")).sort();
  migrations.push({
    binding: db.binding,
    table: db.table ?? "d1_migrations",
    migrations: names.map((name) => ({ name, sql: fs.readFileSync(path.join(dir, name), "utf8") })),
  });
}
if (migrations.length > 0) fs.writeFileSync(path.join(OUT_OPNGW, "d1.json"), JSON.stringify(migrations));
fs.writeFileSync(path.join(OUT_OPNGW, "packed"), "opngw ADR-0122\n");
