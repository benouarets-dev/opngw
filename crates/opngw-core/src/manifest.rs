//! Application manifest `opngw.yaml` (PLAN §6.9, ADR-0052): what opngw builds and runs from a
//! repository. One manifest describes one application with one or more components – APIs,
//! applications (server-rendered or static frontends) and workflows – each with its own build
//! context, so a monorepo deploys as one application.
//!
//! [`parse`] reads untrusted repository content: it checks the whole file and reports every
//! problem with its line and column, so a build fails with a clear message instead of the first
//! error only. Secret values never appear in the manifest, only the names of secrets that live
//! sealed in the control plane.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::{Deserialize, Serialize};
use serde_saphyr::{Location, Spanned};

use crate::auth::RouteAccess;
use crate::config::{normalize_host, normalize_prefix};
use crate::firewall::WafMode;
use crate::ratelimit::RateLimit;
use crate::transform::CorsConfig;

mod local;
pub use local::{Dev, LocalSteps, wrangler_pack};

/// Version of the manifest format.
pub const FORMAT: u32 = 1;
/// Largest manifest file.
pub const MAX_BYTES: usize = 256 * 1024;
/// Most components per application.
pub const MAX_COMPONENTS: usize = 32;
/// Most resources of an application.
pub const MAX_RESOURCES: usize = 16;
/// Most replicas of one component.
pub const MAX_REPLICAS: u32 = 100;
/// Longest run of a workflow (one day).
pub const MAX_WORKFLOW_SECONDS: u64 = 86_400;
/// Most retries of a workflow run.
pub const MAX_RETRIES: u32 = 10;
/// Longest route timeout (the gateway's limit, ADR-0029).
pub const MAX_ROUTE_TIMEOUT_SECONDS: u64 = 300;

/// A problem in a manifest, with its position (1-based; `0` when unknown).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Diagnostic {
    /// Line in the file.
    pub line: u64,
    /// Column in the line.
    pub column: u64,
    /// Where in the document, e.g. `components.web.port`; empty for syntax errors.
    pub path: String,
    /// What is wrong.
    pub message: String,
}

impl fmt::Display for Diagnostic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}: ", self.line, self.column)?;
        if !self.path.is_empty() {
            write!(f, "{}: ", self.path)?;
        }
        f.write_str(&self.message)
    }
}

/// What a component is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ComponentKind {
    /// An HTTP or gRPC API.
    Api,
    /// A server-rendered or static frontend.
    Application,
    /// Runs on schedules, events or explicit invocation; no listening port.
    Workflow,
    /// Runs continuously without a public route, e.g. a queue consumer; with a port it serves only
    /// other components (a database, a cache).
    Worker,
    /// JavaScript, TypeScript or WebAssembly in a V8 isolate in workerd, with a Workers-style
    /// `fetch` handler; serves HTTP routes like `api` and `application` (ADR-0086).
    Isolate,
}

impl ComponentKind {
    /// Name as written in the manifest.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Api => "api",
            Self::Application => "application",
            Self::Workflow => "workflow",
            Self::Worker => "worker",
            Self::Isolate => "isolate",
        }
    }
}

/// A framework preset that generates the build and start commands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Preset {
    /// Next.js (application).
    Nextjs,
    /// Astro (application).
    Astro,
    /// vinext (application).
    Vinext,
    /// Angular (application).
    Angular,
    /// Static files served as they are (application).
    Static,
    /// Go (API).
    Go,
    /// Python with `FastAPI` (API).
    Fastapi,
    /// Hono (API).
    Hono,
    /// Express (API).
    Express,
    /// Python (workflow).
    Python,
    /// TypeScript (workflow).
    Typescript,
    /// A Workers project: Wrangler's dry-run deploy packed for an isolate (ADR-0122).
    Wrangler,
}

impl Preset {
    /// Name as written in the manifest.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Nextjs => "nextjs",
            Self::Astro => "astro",
            Self::Vinext => "vinext",
            Self::Angular => "angular",
            Self::Static => "static",
            Self::Go => "go",
            Self::Fastapi => "fastapi",
            Self::Hono => "hono",
            Self::Express => "express",
            Self::Python => "python",
            Self::Typescript => "typescript",
            Self::Wrangler => "wrangler",
        }
    }

    /// The kind of component the preset builds.
    #[must_use]
    pub const fn kind(self) -> ComponentKind {
        match self {
            Self::Nextjs | Self::Astro | Self::Vinext | Self::Angular | Self::Static => {
                ComponentKind::Application
            }
            Self::Go | Self::Fastapi | Self::Hono | Self::Express => ComponentKind::Api,
            Self::Python | Self::Typescript => ComponentKind::Workflow,
            Self::Wrangler => ComponentKind::Isolate,
        }
    }

    /// Whether the preset can build a component of `kind`; workers use the API runtimes.
    #[must_use]
    pub fn fits(self, kind: ComponentKind) -> bool {
        self.kind() == kind
            || (kind == ComponentKind::Worker && self.kind() == ComponentKind::Api)
            || (kind == ComponentKind::Workflow && self == Self::Wrangler)
    }

    /// Port the generated image listens on (`None` for workflows).
    #[must_use]
    pub const fn port(self) -> Option<u16> {
        match self {
            Self::Nextjs | Self::Vinext | Self::Hono | Self::Express => Some(3000),
            Self::Astro => Some(4321),
            Self::Angular => Some(4000),
            Self::Static | Self::Go => Some(8080),
            Self::Fastapi => Some(8000),
            Self::Python | Self::Typescript | Self::Wrangler => None,
        }
    }
}

/// Installs Node.js dependencies with the package manager whose lock file the context has.
const NODE_INSTALL: &str = "RUN corepack enable \\\n    && if [ -f pnpm-lock.yaml ]; then pnpm install --frozen-lockfile; \\\n    elif [ -f yarn.lock ]; then yarn install --frozen-lockfile; \\\n    elif [ -f package-lock.json ]; then npm ci; \\\n    else npm install; fi\n";

/// A `package.json` script run with the package manager of the lock file; absent scripts are
/// skipped.
fn node_script(script: &str) -> String {
    format!(
        "if node -e 'process.exit(require(\"./package.json\").scripts?.{script} ? 0 : 1)'; then \
         if [ -f pnpm-lock.yaml ]; then pnpm run {script}; \
         elif [ -f yarn.lock ]; then yarn run {script}; else npm run {script}; fi; fi"
    )
}

/// `CMD` in exec form running `command` through `sh -c`.
fn shell_cmd(command: &str) -> String {
    format!("[\"sh\", \"-c\", {}]", serde_json::Value::from(command))
}

impl Preset {
    /// The Dockerfile a build of this preset uses (ADR-0101): `build` replaces the build step,
    /// `start` the start command. `None` for the workflow presets (not built as images).
    #[must_use]
    pub fn dockerfile(self, build: Option<&str>, start: Option<&str>) -> Option<String> {
        let node = |port: u16, default_start: &str| {
            let build = build.map_or_else(|| node_script("build"), str::to_owned);
            format!(
                "FROM node:22-alpine\nWORKDIR /app\nCOPY . .\n{NODE_INSTALL}RUN {build}\n\
                 ENV NODE_ENV=production PORT={port} HOST=0.0.0.0 HOSTNAME=0.0.0.0\n\
                 EXPOSE {port}\nCMD {}\n",
                shell_cmd(start.unwrap_or(default_start))
            )
        };
        Some(match self {
            Self::Nextjs | Self::Vinext | Self::Hono | Self::Express => {
                node(3000, local::node_start(self))
            }
            Self::Astro => node(4321, local::node_start(self)),
            Self::Angular => node(4000, local::node_start(self)),
            Self::Static => {
                let build = build.map_or_else(
                    || format!("if [ -f package.json ]; then {}; fi", node_script("build")),
                    str::to_owned,
                );
                format!(
                    "FROM node:22-alpine AS build\nWORKDIR /app\nCOPY . .\n\
                     RUN if [ -f package.json ]; then corepack enable \
                     && (npm ci || npm install); fi\nRUN {build}\n\
                     RUN mkdir /site && for d in dist build out public; do \
                     if [ -d \"$d\" ]; then cp -r \"$d\"/. /site/ && exit 0; fi; done; \
                     cp -r . /site/\n\
                     FROM busybox:1.37\nCOPY --from=build /site /www\nEXPOSE 8080\nCMD {}\n",
                    shell_cmd(start.unwrap_or("httpd -f -v -p 8080 -h /www"))
                )
            }
            Self::Go => format!(
                "FROM golang:1.25-alpine AS build\nWORKDIR /src\nCOPY . .\nRUN {}\n\
                 FROM gcr.io/distroless/static-debian12:nonroot\nCOPY --from=build /out/ /app/\n\
                 ENV PORT=8080\nEXPOSE 8080\nCMD {}\n",
                build.unwrap_or(local::GO_BUILD),
                start.map_or_else(|| "[\"/app/server\"]".to_owned(), shell_cmd)
            ),
            Self::Fastapi => format!(
                "FROM python:3.13-slim\nWORKDIR /app\nCOPY . .\nRUN {}\n\
                 ENV PORT=8000 PYTHONUNBUFFERED=1\nEXPOSE 8000\nCMD {}\n",
                build.unwrap_or(local::FASTAPI_INSTALL),
                shell_cmd(start.unwrap_or(local::FASTAPI_START))
            ),
            Self::Wrangler => wrangler_dockerfile(build),
            Self::Python | Self::Typescript => return None,
        })
    }
}

/// Variables the Wrangler translator sets for the runner (ADR-0122 §5): the `WorkflowEntrypoint`
/// class of a workflow component, the variables that are JSON values, the Images, version
/// metadata, rate limiting, Secrets Store, Analytics Engine and mTLS certificate bindings, and
/// the tail consumers with the Worker's name (ADR-0134) and Worker Loaders (ADR-0135).
pub const TRANSLATED_VARIABLES: [&str; 14] = [
    "OPNGW_WORKFLOW_CLASS",
    "OPNGW_JSON_VARS",
    "OPNGW_IMAGES_BINDING",
    "OPNGW_VERSION_METADATA",
    "OPNGW_RATELIMITS",
    "OPNGW_SECRETS_STORE",
    "OPNGW_ANALYTICS",
    "OPNGW_MTLS",
    "OPNGW_TAIL_CONSUMERS",
    "OPNGW_SCRIPT_NAME",
    "OPNGW_WORKER_LOADERS",
    "OPNGW_DISPATCH",
    "OPNGW_PIPELINES",
    "OPNGW_CONTAINERS",
];

/// Whether `key` is a variable the Wrangler translation sets: one of [`TRANSLATED_VARIABLES`],
/// or the secret certificate and key of an mTLS binding, `OPNGW_MTLS_<BINDING>_CERT` and
/// `OPNGW_MTLS_<BINDING>_KEY` (ADR-0122).
#[must_use]
pub fn translated_variable(key: &str) -> bool {
    TRANSLATED_VARIABLES.contains(&key)
        || key
            .strip_prefix("OPNGW_MTLS_")
            .and_then(|rest| {
                rest.strip_suffix("_CERT")
                    .or_else(|| rest.strip_suffix("_KEY"))
            })
            .is_some_and(|binding| !binding.is_empty())
}

/// Installs a Workers project's dependencies from its lock file (ADR-0122 §4): npm retries with
/// `--legacy-peer-deps` (templates with peer conflicts that npm 10 refuses), Bun lock files use
/// Bun. A frozen install that fails goes on with the next lock file: a template's stale lock file
/// next to the one its creator wrote (`SolidStart`'s `pnpm-lock.yaml` beside the
/// `package-lock.json` of C3 under npm) does not stop the build, as it does not stop the
/// creator's own `npm run deploy`.
const WRANGLER_INSTALL: &str = "RUN corepack enable \\\n    && { { [ -f pnpm-lock.yaml ] && pnpm install --frozen-lockfile; } \\\n    || { [ -f yarn.lock ] && yarn install --frozen-lockfile; } \\\n    || { { [ -f bun.lock ] || [ -f bun.lockb ]; } && npm install -g bun@1 && bun install --frozen-lockfile; } \\\n    || { [ -f package-lock.json ] && { npm ci || npm ci --legacy-peer-deps; }; } \\\n    || npm install || npm install --legacy-peer-deps; }\n";

/// Packs Wrangler's dry-run output for an isolate (ADR-0122 §4).
const WRANGLER_PACK: &str = include_str!("manifest/wrangler-pack.mjs");

/// Build arguments the `wrangler` preset's Dockerfile reads (ADR-0122 §4); the control plane
/// adds `OPNGW_ENVIRONMENT`.
pub const WRANGLER_ARGS: [&str; 8] = [
    "OPNGW_ENVIRONMENT",
    "WRANGLER_CONFIG",
    "WRANGLER_DEFERRED",
    "WRANGLER_MAIN",
    "WRANGLER_FLAGS",
    "WRANGLER_ENVS",
    "WRANGLER_ASSETS",
    "WRANGLER_D1",
];

/// The `wrangler` preset's Dockerfile: install, the framework's build (`build`, else the `build`
/// script unless it deploys with Wrangler itself), Wrangler's dry run and the pack script; the
/// image holds `/worker` and `/opngw` only. Full Debian, not Alpine or slim: framework builds may
/// run workerd (Astro's prerendering through Miniflare), which needs glibc and the system's CA
/// certificates. Node resolves `localhost` to IPv4 first in the build: frameworks that
/// prerender through a local preview server (Waku's static generation through `vite preview`
/// and the Cloudflare Vite plugin) otherwise cannot reach it in a container
/// (`ECONNREFUSED 127.0.0.1:4173`).
fn wrangler_dockerfile(build: Option<&str>) -> String {
    use base64::Engine as _;
    let pack = base64::engine::general_purpose::STANDARD.encode(local::wrangler_pack());
    let args = WRANGLER_ARGS.iter().fold(String::new(), |mut out, a| {
        out.push_str("ARG ");
        out.push_str(a);
        out.push_str("=\"\"\n");
        out
    });
    let build = build.unwrap_or(local::WRANGLER_BUILD);
    format!(
        "FROM node:22-bookworm AS build\nWORKDIR /app\n\
         ENV NODE_OPTIONS=--dns-result-order=ipv4first\nCOPY . .\n{WRANGLER_INSTALL}{args}\
         RUN case \",$WRANGLER_ENVS,\" in *\",$OPNGW_ENVIRONMENT,\"*) \
         if [ -n \"$OPNGW_ENVIRONMENT\" ]; then export CLOUDFLARE_ENV=\"$OPNGW_ENVIRONMENT\"; fi;; esac \
         && {build}\n\
         RUN echo '{pack}' | base64 -d > /opngw-pack.mjs && node /opngw-pack.mjs\n\
         ARG OPNGW_BUILD=\"\"\n\
         RUN node /opngw-pack.mjs --print-config\n\
         FROM scratch\nCOPY --from=build /out/worker /worker\nCOPY --from=build /out/opngw /opngw\n"
    )
}

/// Files [`detect_preset`] looks at, relative to the build context.
pub const DETECT_FILES: [&str; 5] = [
    "package.json",
    "go.mod",
    "requirements.txt",
    "pyproject.toml",
    "index.html",
];

/// The preset a repository directory most likely needs, from the contents of the
/// [`DETECT_FILES`] it has (ADR-0101). Frameworks win over plain runtimes; `None` when nothing
/// fits (a Dockerfile or image is needed then).
#[must_use]
pub fn detect_preset(files: &BTreeMap<String, String>) -> Option<Preset> {
    if let Some(package) = files.get("package.json") {
        let json: serde_json::Value = serde_json::from_str(package).unwrap_or_default();
        let has = |name: &str| {
            ["dependencies", "devDependencies"]
                .iter()
                .any(|section| json[section].get(name).is_some())
        };
        for (dependency, preset) in [
            ("vinext", Preset::Vinext),
            ("next", Preset::Nextjs),
            ("astro", Preset::Astro),
            ("@angular/core", Preset::Angular),
            ("hono", Preset::Hono),
            ("express", Preset::Express),
        ] {
            if has(dependency) {
                return Some(preset);
            }
        }
        if has("vite") || files.contains_key("index.html") {
            return Some(Preset::Static);
        }
    }
    if files.contains_key("go.mod") {
        return Some(Preset::Go);
    }
    let python = ["requirements.txt", "pyproject.toml"]
        .iter()
        .filter_map(|f| files.get(*f))
        .any(|text| text.to_ascii_lowercase().contains("fastapi"));
    if python {
        return Some(Preset::Fastapi);
    }
    files.contains_key("index.html").then_some(Preset::Static)
}

/// Protocol other components use to call a component by its internal name.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Protocol {
    /// HTTP/1.1.
    #[default]
    Http,
    /// HTTP/2 (cleartext inside the private network, or mTLS).
    Http2,
    /// gRPC.
    Grpc,
    /// Plain TCP (databases, caches); never routed through the gateway and without HTTP checks.
    Tcp,
}

/// Mutual TLS of a component (`mtls`, ADR-0162 §3): it serves TLS with its identity and asks for
/// (`optional`) or requires (`required`) a client certificate of a component or a gateway.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Mtls {
    /// A client certificate is asked for but not required.
    Optional,
    /// A handshake without a client certificate fails.
    Required,
}

impl Mtls {
    /// The value of `OPNGW_MTLS`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Optional => "optional",
            Self::Required => "required",
        }
    }
}

/// A validated application manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Manifest {
    /// Name of the application (a DNS label).
    pub name: String,
    /// Components by name.
    pub components: Vec<Component>,
    /// Environments; `production` from the default branch when the file declares none.
    pub environments: Vec<Environment>,
    /// Secrets the application declares (generated, computed or asked for), by name.
    #[serde(default)]
    pub secrets: BTreeMap<String, SecretSpec>,
    /// Settings asked for once per environment, used as `${NAME}` in component variables.
    #[serde(default)]
    pub variables: BTreeMap<String, VariableSpec>,
    /// Resources opngw provides per environment (M19), by name.
    #[serde(default)]
    pub resources: BTreeMap<String, ResourceSpec>,
}

/// What a resource is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ResourceKind {
    /// A bucket of opngw's object storage with an access key that reaches only it.
    Bucket,
    /// A SQLite database of opngw with a token for its query API.
    Sqlite,
    /// A PostgreSQL instance of the environment, run as a worker in its private network, with an
    /// owner role (migrations) and an application role without `BYPASSRLS`.
    Postgres,
    /// A MySQL database elsewhere (`provider: external` only).
    Mysql,
    /// Sign-in through a user directory of the tenant: an OpenID Connect client for the
    /// application, created (with the directory, if needed) at the first deployment (ADR-0076).
    Oidc,
    /// A component of another application of the tenant, reached through the bindings proxy
    /// without a public route (ADR-0087).
    Service,
    /// A KV namespace (like Workers KV), reached through the bindings RPC (ADR-0090).
    Kv,
    /// A queue (like Cloudflare Queues), reached through the bindings RPC; consumers list it under
    /// `triggers.queues` (ADR-0090).
    Queue,
    /// A workflow of this manifest (`kind: workflow` component) started and steered from code
    /// through the bindings RPC (ADR-0091).
    Workflow,
    /// A Durable Object namespace: a class an isolate component exports, run by workerd with
    /// SQLite storage on the runner; every isolate of the environment gets it in `env`
    /// (ADR-0091).
    #[serde(rename = "durable_object")]
    DurableObject,
    /// Sending mail through the tenant's verified domains (ADR-0108 §8), like Cloudflare's
    /// `send_email` binding: unrestricted, or limited to senders and destinations.
    Email,
    /// A vector index like Cloudflare Vectorize, stored with pgvector in a PostgreSQL resource of
    /// the application and reached through the bindings RPC (ADR-0126).
    Vectorize,
    /// Headless Chromium like Cloudflare Browser Run: sessions in containers of the runner, CDP
    /// and quick actions through the bindings RPC (ADR-0130).
    Browser,
    /// Image transformations like Cloudflare Images (ADR-0131): the `images` binding and
    /// `/cdn-cgi/image/` URL transformations on the application's hosts.
    Images,
    /// Videos like Cloudflare Stream (ADR-0131 §7): the `stream` binding reaches the tenant's
    /// Stream library through the bindings RPC.
    Stream,
    /// Media Transformations like Cloudflare's `media` binding (ADR-0131 §7): resize, clip,
    /// frames, spritesheets and audio from video, run by the transcoder.
    Media,
    /// Realtime like Cloudflare's TURN service, Realtime SFU and `RealtimeKit` (ADR-0154–0156): TURN
    /// credentials, SFU calls and meetings of the environment through the bindings RPC.
    Realtime,
    /// Events like Cloudflare Workers Analytics Engine (ADR-0140): `writeDataPoint` into a dataset
    /// of the tenant's analytics database, queried with the SQL API.
    #[serde(rename = "analytics_engine")]
    AnalyticsEngine,
    /// A management API token of the application itself, limited to scopes and to the user
    /// directory of a `kind: oidc` resource, issued after a person approved it (ADR-0138).
    #[serde(rename = "management_access")]
    ManagementAccess,
}

/// Who provides a resource.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ResourceProvider {
    /// opngw creates and runs it.
    #[default]
    Opngw,
    /// It exists elsewhere (Supabase, a self-hosted database, any S3); its connection details are
    /// asked for once per environment and handed to the components under the same names.
    External,
}

impl ResourceProvider {
    #[allow(clippy::trivially_copy_pass_by_ref)] // serde's skip_serializing_if passes a reference
    fn is_opngw(&self) -> bool {
        *self == Self::Opngw
    }
}

impl ResourceKind {
    /// Suffixes of the variables a resource of this kind provides (`${<resource>-<suffix>}`).
    #[must_use]
    pub const fn variables(self) -> &'static [&'static str] {
        match self {
            Self::Bucket => &BUCKET_VARIABLES,
            Self::Sqlite => &SQLITE_VARIABLES,
            Self::Postgres => &POSTGRES_VARIABLES,
            Self::Mysql => &MYSQL_VARIABLES,
            Self::Oidc => &OIDC_VARIABLES,
            Self::Service => &SERVICE_VARIABLES,
            Self::ManagementAccess => &MANAGEMENT_VARIABLES,
            Self::Kv
            | Self::Queue
            | Self::Workflow
            | Self::DurableObject
            | Self::Email
            | Self::Vectorize
            | Self::Browser
            | Self::Images
            | Self::Stream
            | Self::Media
            | Self::Realtime
            | Self::AnalyticsEngine => &[],
        }
    }

    /// Suffixes of the secrets a resource of this kind provides (`<resource>-<suffix>`).
    #[must_use]
    pub const fn secrets(self) -> &'static [&'static str] {
        match self {
            Self::Bucket => &[BUCKET_SECRET],
            Self::Sqlite => &[SQLITE_SECRET],
            Self::Postgres => &POSTGRES_SECRETS,
            Self::Mysql => &MYSQL_SECRETS,
            Self::Oidc => &[OIDC_SECRET],
            Self::ManagementAccess => &[MANAGEMENT_SECRET],
            Self::Service
            | Self::Kv
            | Self::Queue
            | Self::Workflow
            | Self::DurableObject
            | Self::Email
            | Self::Vectorize
            | Self::Browser
            | Self::Images
            | Self::Stream
            | Self::Media
            | Self::Realtime
            | Self::AnalyticsEngine => &[],
        }
    }
}

/// A resource the application declares.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceSpec {
    pub kind: ResourceKind,
    /// Major version (PostgreSQL only; default [`POSTGRES_DEFAULT`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(default, skip_serializing_if = "ResourceProvider::is_opngw")]
    pub provider: ResourceProvider,
    /// Rights of the application role on what the owner creates (PostgreSQL run by opngw).
    #[serde(default, skip_serializing_if = "Grants::is_default")]
    pub grants: Grants,
    /// Whether the owner role is subject to row-level security (PostgreSQL run by opngw).
    #[serde(default, skip_serializing_if = "Owner::is_default")]
    pub owner: Owner,
    /// The client of a `kind: oidc` resource.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sign_in: Option<SignIn>,
    /// A standalone PostgreSQL database of the tenant this resource binds (ADR-0083), by name;
    /// none: an instance of the environment.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub database: Option<String>,
    /// The component a `kind: service` resource binds (ADR-0087).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service: Option<ServiceTarget>,
    /// Settings of a `kind: queue` resource (ADR-0090).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub queue: Option<QueueSettings>,
    /// The workflow component a `kind: workflow` resource binds (ADR-0091).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workflow: Option<String>,
    /// The class of a `kind: durable_object` resource (ADR-0091).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub durable_object: Option<DurableObjectClass>,
    /// What a preview's branch of the resource gets (ADR-0120 and its addendum); none: see
    /// [`ResourceSpec::branch_mode`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch: Option<BranchMode>,
    /// The name isolates see the resource under in `env` (a JavaScript identifier such as `DB`,
    /// ADR-0122); none: the resource's name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binding: Option<String>,
    /// Who a `kind: email` resource may send as and to (ADR-0108 §8); none: unrestricted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<EmailPolicy>,
    /// Extensions of a PostgreSQL resource opngw runs, from [`POSTGRES_EXTENSIONS`] (ADR-0126 §2).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extensions: Vec<String>,
    /// The index of a `kind: vectorize` resource (ADR-0126 §4).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vectorize: Option<VectorizeIndex>,
    /// The change stream of a SQLite resource or a PostgreSQL resource opngw runs (ADR-0128).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub changes: Option<ChangeStream>,
    /// Remote origins the URL transformations of a `kind: images` resource may fetch sources
    /// from (`images.example.com` or `*.example.com`; ADR-0131 §3); none: only the host's own
    /// paths.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub origins: Vec<String>,
    /// The scopes and directory of a `kind: management_access` resource (ADR-0138).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub management: Option<ManagementAccess>,
    /// The dataset of a `kind: analytics_engine` resource (ADR-0140 §2); none: the resource's
    /// name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dataset: Option<String>,
}

/// What a `kind: management_access` resource asks for (ADR-0138).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManagementAccess {
    /// Scopes of the management API, from [`MANAGEMENT_SCOPES`], sorted and without duplicates.
    pub scopes: Vec<String>,
    /// The `kind: oidc` resource whose user directory the token is limited to.
    pub directory: String,
}

/// Scopes a `kind: management_access` resource may ask for (ADR-0138 §1).
pub const MANAGEMENT_SCOPES: [&str; 2] = ["people:read", "people:manage"];
/// Values a management access resource provides as variables: the management API's origin and
/// the tenant's id.
pub const MANAGEMENT_VARIABLES: [&str; 2] = ["url", "tenant-id"];
/// The secret a management access resource provides, `<resource>-token`.
pub const MANAGEMENT_SECRET: &str = "token";

/// The change stream of a database resource (ADR-0128 §1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChangeStream {
    /// Captured tables (SQLite names; PostgreSQL `schema.table`); empty: every table.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tables: Vec<String>,
    /// How long an event stays in the source at most, in seconds.
    pub retention_seconds: u64,
    /// Webhooks that deliver the stream's events (ADR-0128 §6).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub webhooks: Vec<DatabaseWebhook>,
    /// Changes pushed to browsers over `WebSocket` connections (ADR-0170 §6); none: off.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub realtime: Option<RealtimeChanges>,
}

/// `changes.realtime` of a database resource (ADR-0170 §6): which captured tables browsers may
/// subscribe to, and how their rows are checked per subscriber.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RealtimeChanges {
    /// Tables as the stream names them; empty: every captured table.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tables: Vec<String>,
    /// Explicit DELETE delivery per table; a table not listed follows the default (`none` on
    /// tables with row-level security, `keys` without, ADR-0170 §2), resolved where the table's
    /// RLS is known.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub deletes: BTreeMap<String, RealtimeDeletes>,
    /// Whether subscribers without a token (claims `{}`, `auth.role()` = `anon`) are accepted.
    #[serde(default)]
    pub anon: bool,
    /// Who may read a SQLite table's rows (SQLite has no row-level security): one rule per
    /// realtime table, required. PostgreSQL resources have none (their policies decide).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub rules: BTreeMap<String, RealtimeRule>,
}

/// What subscribers get of a deleted row (ADR-0170 §2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RealtimeDeletes {
    /// The event with `old_record` = the primary key, to every subscriber of the table.
    Keys,
    /// No delete events.
    None,
}

impl RealtimeDeletes {
    /// `keys` or `none`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Keys => "keys",
            Self::None => "none",
        }
    }
}

/// Who may read a SQLite table's rows over realtime (ADR-0170 §2), evaluated by the control plane
/// on the row as read.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RealtimeRule {
    /// Every accepted token (`anon` only when the stream allows it).
    All,
    /// The column's text equals the claim `sub`.
    Owner(String),
    /// The scope is among the claim `scopes`.
    Scope(String),
}

impl ChangeStream {
    /// The tables browsers may subscribe to (ADR-0170 §6): none without `realtime`; empty with
    /// `realtime` and neither list set means every captured table.
    #[must_use]
    pub fn realtime_tables(&self) -> Option<&[String]> {
        let realtime = self.realtime.as_ref()?;
        Some(if realtime.tables.is_empty() {
            &self.tables
        } else {
            &realtime.tables
        })
    }
}

/// A database webhook (ADR-0128 §6): the events of some tables and types, delivered to a queue
/// or a workflow of the manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DatabaseWebhook {
    pub name: String,
    /// Tables as the stream names them; empty: every captured table.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tables: Vec<String>,
    /// `insert`, `update`, `delete`, `truncate`; empty: all.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub events: Vec<String>,
    pub target: WebhookTarget,
}

/// Where a database webhook delivers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WebhookTarget {
    /// A `kind: queue` resource: one message per event.
    Queue(String),
    /// A `kind: workflow` component: one instance per event.
    Workflow(String),
}

impl WebhookTarget {
    /// The queue or workflow's name.
    #[must_use]
    pub fn name(&self) -> &str {
        match self {
            Self::Queue(name) | Self::Workflow(name) => name,
        }
    }
}

/// Most webhooks per database resource.
pub const CHANGES_MAX_WEBHOOKS: usize = 10;
/// Event types a webhook filters on.
pub const CHANGE_EVENTS: [&str; 4] = ["insert", "update", "delete", "truncate"];

impl Default for ChangeStream {
    fn default() -> Self {
        Self {
            tables: Vec::new(),
            retention_seconds: CHANGES_RETENTION,
            webhooks: Vec::new(),
            realtime: None,
        }
    }
}

impl ChangeStream {
    /// Whether the stream captures `table` (`schema.table` on PostgreSQL, the name on SQLite).
    #[must_use]
    pub fn captures(&self, table: &str) -> bool {
        self.tables.is_empty() || self.tables.iter().any(|t| t == table)
    }
}

/// Default retention of a change stream's events: 1 day (ADR-0128 §1).
pub const CHANGES_RETENTION: u64 = 86_400;
/// Shortest retention: 1 hour.
pub const CHANGES_MIN_RETENTION: u64 = 3600;
/// Longest retention: 7 days.
pub const CHANGES_MAX_RETENTION: u64 = 7 * 86_400;
/// Most tables a change stream names.
pub const CHANGES_MAX_TABLES: usize = 100;

/// A Vectorize-like index (ADR-0126 §4): a pgvector table in a PostgreSQL resource of the
/// application.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VectorizeIndex {
    /// The PostgreSQL resource (run by opngw) that stores the index.
    pub store: String,
    /// Dimensions of its vectors; none: fixed by the first write.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dimensions: Option<u32>,
    #[serde(default)]
    pub metric: VectorMetric,
    /// Properties with a metadata index and their types (at most
    /// [`VECTORIZE_MAX_METADATA_INDEXES`]).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub metadata_indexes: BTreeMap<String, MetadataIndexType>,
}

/// The distance metric of a Vectorize index (Cloudflare's names).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum VectorMetric {
    #[default]
    Cosine,
    Euclidean,
    DotProduct,
}

impl VectorMetric {
    /// The name in manifests and in the bindings RPC.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Cosine => "cosine",
            Self::Euclidean => "euclidean",
            Self::DotProduct => "dot-product",
        }
    }
}

/// The type of a Vectorize metadata index.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MetadataIndexType {
    String,
    Number,
    Boolean,
}

/// Extensions a PostgreSQL resource opngw runs may list (ADR-0126 §2): `pgvector` and `PostGIS` from
/// opngw's PostgreSQL image, the rest from PostgreSQL's contrib modules. Not listed on purpose:
/// untrusted languages, file and network access, superuser tools and modules that need
/// `shared_preload_libraries`.
pub const POSTGRES_EXTENSIONS: [&str; 24] = [
    "vector",
    "postgis",
    "pg_trgm",
    "btree_gin",
    "btree_gist",
    "citext",
    "cube",
    "earthdistance",
    "fuzzystrmatch",
    "hstore",
    "intarray",
    "isn",
    "lo",
    "ltree",
    "pgcrypto",
    "seg",
    "tablefunc",
    "tcn",
    "tsm_system_rows",
    "tsm_system_time",
    "unaccent",
    "uuid-ossp",
    "bloom",
    "dict_int",
];
/// The extensions only opngw's PostgreSQL image has (the official image lacks them).
pub const IMAGE_EXTENSIONS: [&str; 2] = ["vector", "postgis"];
/// Most dimensions of a Vectorize index (Cloudflare's limit).
pub const VECTORIZE_MAX_DIMENSIONS: u32 = 1536;
/// Most metadata indexes of a Vectorize index.
pub const VECTORIZE_MAX_METADATA_INDEXES: usize = 10;

/// The limits of an email binding (ADR-0108 §8), after Cloudflare's `send_email` binding.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EmailPolicy {
    /// From addresses (or domains: any address there) the binding may send as; empty: any
    /// address on a verified sending domain of the tenant.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_sender_addresses: Vec<String>,
    /// The one recipient every message must go to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub destination_address: Option<String>,
    /// The recipients messages may go to; empty: any.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_destination_addresses: Vec<String>,
}

impl EmailPolicy {
    /// Whether the From address `from` may be used.
    #[must_use]
    pub fn sender_allowed(&self, from: &str) -> bool {
        let domain = from.rsplit_once('@').map_or("", |(_, d)| d);
        self.allowed_sender_addresses.is_empty()
            || self.allowed_sender_addresses.iter().any(|entry| {
                if entry.contains('@') {
                    entry.eq_ignore_ascii_case(from)
                } else {
                    entry.eq_ignore_ascii_case(domain)
                }
            })
    }

    /// Whether a message may go to `recipient`.
    #[must_use]
    pub fn destination_allowed(&self, recipient: &str) -> bool {
        if let Some(fixed) = &self.destination_address {
            return fixed.eq_ignore_ascii_case(recipient);
        }
        self.allowed_destination_addresses.is_empty()
            || self
                .allowed_destination_addresses
                .iter()
                .any(|a| a.eq_ignore_ascii_case(recipient))
    }
}

/// Entries of each list of an email binding.
pub const EMAIL_MAX_ENTRIES: usize = 100;

/// Whether `address` is a plain `local@domain` address (no display name, at most 254 bytes).
#[must_use]
pub fn is_email_address(address: &str) -> bool {
    let Some((local, domain)) = address.rsplit_once('@') else {
        return false;
    };
    address.len() <= 254
        && !local.is_empty()
        && local.len() <= 64
        && local.bytes().all(|b| {
            b.is_ascii_graphic()
                && !matches!(
                    b,
                    b'<' | b'>' | b'(' | b')' | b',' | b';' | b'@' | b'"' | b'[' | b']' | b'\\'
                )
        })
        && is_mail_domain(domain)
}

/// Whether `domain` is a DNS name of at least two labels.
fn is_mail_domain(domain: &str) -> bool {
    domain.len() <= 253
        && domain.split('.').count() >= 2
        && domain.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

/// What a preview's branch of a resource gets from the base environment (ADR-0120 and its
/// addendum).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BranchMode {
    /// Databases: the schema and the rows of migration history tables; no other rows (their
    /// default: data protection by default, GDPR Art. 25(2)).
    #[default]
    Schema,
    /// Databases: every row, consistent at one moment. Buckets: the base's current objects,
    /// copied server side (up to a size limit).
    Copy,
    /// A new empty database, an empty bucket (the default of buckets) or an empty user
    /// directory of the preview's own (the default of sign-in resources).
    Empty,
    /// Sign-in resources: an own client of the base's user directory, with the preview's hosts
    /// as redirect URIs; real accounts sign in to unreviewed code (an explicit choice).
    Shared,
}

impl BranchMode {
    /// The manifest's spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Schema => "schema",
            Self::Copy => "copy",
            Self::Empty => "empty",
            Self::Shared => "shared",
        }
    }

    /// The modes a resource of `kind` may have in a preview, the first being its default; empty
    /// for kinds that are not branched.
    #[must_use]
    pub const fn allowed(kind: ResourceKind) -> &'static [Self] {
        match kind {
            ResourceKind::Sqlite | ResourceKind::Postgres => {
                &[Self::Schema, Self::Copy, Self::Empty]
            }
            ResourceKind::Bucket => &[Self::Empty, Self::Copy],
            ResourceKind::Oidc => &[Self::Empty, Self::Shared],
            _ => &[],
        }
    }
}

/// Tables whose rows a `schema` branch keeps: the migration history of common tools, so a
/// preview's migration run applies only the pull request's new migrations (ADR-0120).
pub const MIGRATION_TABLES: [&str; 15] = [
    "_prisma_migrations",
    "__drizzle_migrations",
    "d1_migrations",
    "_sqlx_migrations",
    "schema_migrations",
    "knex_migrations",
    "knex_migrations_lock",
    "goose_db_version",
    "flyway_schema_history",
    "alembic_version",
    "django_migrations",
    "__EFMigrationsHistory",
    "SequelizeMeta",
    "atlas_schema_revisions",
    "migrations",
];

/// The class behind a Durable Object namespace (ADR-0091, ADR-0121).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DurableObjectClass {
    /// The class as its component exports or registers it (letters, digits, `_` and `$`).
    pub class_name: String,
    /// The component that defines it: an isolate (workerd) or a container component with an
    /// HTTP port (its class host, ADR-0121).
    pub component: String,
    /// The class whose storage the namespace keeps when the class was renamed (ADR-0122,
    /// Wrangler's `renamed_classes`): the namespace's unique key, and with it its objects' ids
    /// and their directory, is made of this name instead of `class_name`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storage_class: Option<String>,
    /// The application of the same tenant whose storage of the class the namespace took over
    /// (ADR-0134 §2, Wrangler's `transferred_classes` from another Worker): the unique key is
    /// made of that application's id instead of this one's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub application: Option<String>,
    /// The unique key the control plane resolved for [`Self::application`] at deployment;
    /// never in a manifest file.
    #[serde(skip)]
    pub storage_key: Option<String>,
}

impl DurableObjectClass {
    /// The class name the namespace's unique key is made of.
    #[must_use]
    pub fn key_class(&self) -> &str {
        self.storage_class.as_deref().unwrap_or(&self.class_name)
    }

    /// The namespace's unique key: the resolved key of a moved class, else `key` of
    /// [`Self::key_class`].
    #[must_use]
    pub fn unique_key(&self, key: &dyn Fn(&str) -> String) -> String {
        self.storage_key
            .clone()
            .unwrap_or_else(|| key(self.key_class()))
    }
}

/// Where the objects of a namespace live (ADR-0121 §1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ObjectRuntime {
    /// workerd's object host (a `kind: isolate` component).
    Isolate,
    /// The class host of a container component (`kind: api`, `application` or `worker`).
    Container,
}

impl ObjectRuntime {
    /// Name as the API and `OPNGW_BINDINGS` write it.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Isolate => "isolate",
            Self::Container => "container",
        }
    }
}

/// Whether a component can define Durable Object classes, and in which runtime: an isolate, or
/// a container component with an HTTP port (ADR-0121 §1). Workflows run on demand and cannot.
#[must_use]
pub fn object_runtime(component: &Component) -> Option<ObjectRuntime> {
    match component.kind {
        ComponentKind::Isolate => Some(ObjectRuntime::Isolate),
        ComponentKind::Api | ComponentKind::Application | ComponentKind::Worker
            if component.isolate.is_none()
                && component.port.is_some()
                && component.protocol != Protocol::Tcp =>
        {
            Some(ObjectRuntime::Container)
        }
        _ => None,
    }
}

/// Longest Durable Object class name.
pub const MAX_CLASS_NAME: usize = 128;

/// Settings of a queue (ADR-0090).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct QueueSettings {
    /// Delay of messages sent without their own, in seconds (`delivery_delay`, 0–12 h).
    pub delivery_delay_seconds: u64,
    /// How long a message is kept, delivered or not (`retention`, 60 s–14 days; default 4 days).
    pub retention_seconds: u64,
}

impl Default for QueueSettings {
    fn default() -> Self {
        Self {
            delivery_delay_seconds: 0,
            retention_seconds: QUEUE_RETENTION,
        }
    }
}

/// Default retention of a queue's messages: 4 days.
pub const QUEUE_RETENTION: u64 = 4 * 86_400;
/// Longest retention: 14 days.
pub const QUEUE_MAX_RETENTION: u64 = 14 * 86_400;
/// Longest delay of a message or a retry: 12 hours.
pub const QUEUE_MAX_DELAY: u64 = 12 * 3600;

/// A component's consumer of a queue of the manifest (`triggers.queues`, ADR-0090).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QueueConsumer {
    /// The queue resource.
    pub queue: String,
    /// Most messages per batch (1–100, default 10).
    pub batch_size: u32,
    /// Longest wait for a full batch, in milliseconds (0–60 s, default 5 s).
    pub max_wait_ms: u64,
    /// Retries after the first delivery (0–100, default 3).
    pub retries: u32,
    /// Delay of a retried message without its own, in seconds (0–12 h, default 0).
    pub retry_delay_seconds: u64,
    /// The queue that takes messages after their last retry; none: they are deleted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dead_letter: Option<String>,
    /// Batches delivered at once (1–10, default 1).
    pub concurrency: u32,
}

impl QueueConsumer {
    /// A consumer of `queue` with the defaults.
    #[must_use]
    pub fn new(queue: &str) -> Self {
        Self {
            queue: queue.to_owned(),
            batch_size: 10,
            max_wait_ms: 5_000,
            retries: 3,
            retry_delay_seconds: 0,
            dead_letter: None,
            concurrency: 1,
        }
    }
}

/// Most queues one component consumes.
pub const MAX_CONSUMERS: usize = 8;

/// The component of another application a service binding reaches (ADR-0087).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceTarget {
    /// Application of the same tenant, by name.
    pub application: String,
    /// Its component with an HTTP port.
    pub component: String,
    /// Its environment; `None`: the caller's environment name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub environment: Option<String>,
    /// A named entrypoint of an isolate component: the `WorkerEntrypoint` class the binding's
    /// requests and RPC calls reach instead of the default export (ADR-0122, Wrangler's
    /// `services[].entrypoint`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entrypoint: Option<String>,
}

/// Values a service binding provides as variables: `${<resource>-url}` = `http://<resource>`.
pub const SERVICE_VARIABLES: [&str; 1] = ["url"];

/// The OpenID Connect client a `kind: oidc` resource asks for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignIn {
    /// Name of the user directory; created when the tenant has none of that name.
    pub directory: String,
    /// Host of the sign-in pages of a directory opngw creates, e.g. `id.example.com`.
    pub domain: Option<String>,
    /// Component people return to: its route hosts with `redirect` are the redirect URIs.
    pub component: String,
    /// Path of the redirect URI.
    pub redirect: String,
    /// API scopes the client may ask for, besides the OpenID Connect ones.
    pub scopes: Vec<String>,
    /// Whether tokens are for an organization of the person (`org_id`, ADR-0050). Set, every
    /// deployment keeps the client at it; left out, a new client gets `none` and an existing one
    /// keeps what the console set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub organizations: Option<SignInOrganizations>,
    /// Roles the manifest defines in the directory (ADR-0076 addendum "directory schema"): every
    /// deployment creates and updates them and deletes those it defined before and dropped.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub roles: Vec<DirectoryRole>,
    /// Groups the manifest defines in the directory, by name.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<String>,
    /// Custom profile fields the manifest defines in the directory.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attributes: Vec<DirectoryAttribute>,
}

/// A role a sign-in resource defines in its directory (the settings of the roles API).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectoryRole {
    /// Name, as in tokens: 1–50 lower-case letters, digits, `-` or `_`.
    pub name: String,
    /// What it is for, at most 200 characters.
    #[serde(default)]
    pub description: String,
    /// Where it is given; `organization` (members of an organization) unless set.
    #[serde(default)]
    pub kind: DirectoryRoleKind,
    /// Permissions such as `invoices:read`, sorted.
    #[serde(default)]
    pub permissions: Vec<String>,
    /// Whether it lets members manage their organization (organization roles only).
    #[serde(default)]
    pub manage_members: bool,
}

/// Where a role is given.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DirectoryRoleKind {
    /// To people everywhere in the directory, by administrators.
    Directory,
    /// To members of an organization.
    #[default]
    Organization,
}

/// A custom profile field a sign-in resource defines in its directory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectoryAttribute {
    /// Stable key, a slug.
    pub key: String,
    /// Name shown to people, 1–80 characters.
    pub label: String,
    /// Value type; `text` unless set.
    #[serde(default)]
    pub kind: DirectoryAttributeKind,
}

/// Value type of a custom profile field.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DirectoryAttributeKind {
    /// Up to 500 characters.
    #[default]
    Text,
    /// An integer.
    Integer,
    /// True or false.
    Boolean,
}

/// Roles a directory has at most.
pub const DIRECTORY_ROLES: usize = 100;
/// Groups a directory has at most.
pub const DIRECTORY_GROUPS: usize = 100;
/// Custom profile fields a directory has at most.
pub const DIRECTORY_ATTRIBUTES: usize = 32;
/// Permissions a role has at most.
pub const ROLE_PERMISSIONS: usize = 50;

/// Whether the tokens of a sign-in client are for an organization of the person.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignInOrganizations {
    /// Never.
    None,
    /// If the person belongs to one (a choice when there are several).
    Optional,
    /// Always; people without an organization cannot sign in.
    Required,
}

/// Values a sign-in resource provides as variables: the issuer (the directory's sign-in pages),
/// the `client_id`, and the directory's id.
pub const OIDC_VARIABLES: [&str; 3] = ["issuer", "client-id", "directory-id"];
/// The secret a sign-in resource provides, `<resource>-client-secret`.
pub const OIDC_SECRET: &str = "client-secret";
/// Redirect path of a sign-in resource without `redirect`.
pub const OIDC_REDIRECT: &str = "/auth/callback";

/// What the application role of a PostgreSQL resource may do with the owner's objects.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Grants {
    /// Read and write every table, use every sequence and run every function the owner creates.
    #[default]
    Default,
    /// Nothing beyond connecting and the schema: the migrations grant each right themselves
    /// (applications with append-only tables or functions that must stay private).
    Explicit,
}

impl Grants {
    #[allow(clippy::trivially_copy_pass_by_ref)] // serde's skip_serializing_if passes a reference
    fn is_default(&self) -> bool {
        *self == Self::Default
    }
}

/// The owner role of a PostgreSQL resource.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Owner {
    /// A plain role: row-level security applies to it as to the application role.
    #[default]
    Default,
    /// The owner bypasses row-level security (migrations and administrative commands that work
    /// across tenants, as with a superuser elsewhere). The application role never does.
    BypassRls,
}

impl Owner {
    #[allow(clippy::trivially_copy_pass_by_ref)] // serde's skip_serializing_if passes a reference
    fn is_default(&self) -> bool {
        *self == Self::Default
    }
}

impl ResourceSpec {
    /// How a preview branches this resource (ADR-0120 and its addendum): SQLite databases and
    /// PostgreSQL instances opngw runs for the environment (default `schema`), opngw's buckets
    /// (default `empty`) and sign-in resources (default `empty`: an own user directory); none for
    /// everything else.
    #[must_use]
    pub fn branch_mode(&self) -> Option<BranchMode> {
        let branched = match self.kind {
            ResourceKind::Sqlite | ResourceKind::Bucket => self.provider == ResourceProvider::Opngw,
            ResourceKind::Postgres => self.runs_postgres(),
            ResourceKind::Oidc => self.sign_in.is_some(),
            _ => false,
        };
        let allowed = BranchMode::allowed(self.kind);
        branched.then(|| self.branch.unwrap_or(allowed[0]))
    }

    /// A PostgreSQL instance opngw runs for the environment.
    #[must_use]
    pub fn runs_postgres(&self) -> bool {
        self.kind == ResourceKind::Postgres
            && self.provider == ResourceProvider::Opngw
            && self.database.is_none()
    }

    /// Reached through the bindings proxy under its name (ADR-0083): an opngw bucket, a SQLite
    /// database, a standalone PostgreSQL database or another application's component (ADR-0087).
    #[must_use]
    pub fn is_binding(&self) -> bool {
        self.provider == ResourceProvider::Opngw
            && match self.kind {
                ResourceKind::Bucket
                | ResourceKind::Sqlite
                | ResourceKind::Service
                | ResourceKind::Kv
                | ResourceKind::Queue
                | ResourceKind::Workflow
                | ResourceKind::Email
                | ResourceKind::Vectorize
                | ResourceKind::Browser
                | ResourceKind::Images
                | ResourceKind::Stream
                | ResourceKind::Media
                | ResourceKind::Realtime
                | ResourceKind::AnalyticsEngine => true,
                ResourceKind::Postgres => self.database.is_some(),
                ResourceKind::Mysql
                | ResourceKind::Oidc
                | ResourceKind::DurableObject
                | ResourceKind::ManagementAccess => false,
            }
    }

    /// Suffixes of the variables the resource provides.
    #[must_use]
    pub fn variables(&self) -> &'static [&'static str] {
        self.kind.variables()
    }

    /// Suffixes of the secrets the resource provides; an external PostgreSQL database and a
    /// standalone one have no superuser password.
    #[must_use]
    pub fn secrets(&self) -> &'static [&'static str] {
        match (self.kind, self.provider) {
            (ResourceKind::Postgres, ResourceProvider::External) => &POSTGRES_SECRETS[..4],
            (ResourceKind::Postgres, _) if self.database.is_some() => &POSTGRES_SECRETS[..4],
            (kind, _) => kind.secrets(),
        }
    }
}

/// Values an external MySQL database provides as variables.
pub const MYSQL_VARIABLES: [&str; 4] = ["host", "port", "database", "user"];
/// Secrets an external MySQL database provides: the password and the connection URL.
pub const MYSQL_SECRETS: [&str; 2] = ["password", "url"];

/// PostgreSQL major versions opngw runs.
pub const POSTGRES_VERSIONS: [&str; 3] = ["16", "17", "18"];
/// The version of a `kind: postgres` resource without `version`.
pub const POSTGRES_DEFAULT: &str = "18";
/// Values a PostgreSQL resource provides as variables: host (its name in the private network),
/// port, database and the two role names.
pub const POSTGRES_VARIABLES: [&str; 5] = ["host", "port", "database", "user", "owner-user"];
/// Secrets a PostgreSQL resource provides: the passwords of the application and owner roles and
/// connection URLs with them, plus the superuser password the instance starts with.
pub const POSTGRES_SECRETS: [&str; 5] = [
    "password",
    "owner-password",
    "url",
    "owner-url",
    "superuser-password",
];

/// The extensions of the PostgreSQL resource `name` (ADR-0126 §2): its own list plus `vector` when a
/// vector index is stored in it.
#[must_use]
pub fn instance_extensions(resources: &BTreeMap<String, ResourceSpec>, name: &str) -> Vec<String> {
    let mut out = resources
        .get(name)
        .map_or_default(|spec| spec.extensions.clone());
    let stores_vectors = resources
        .values()
        .filter_map(|spec| spec.vectorize.as_ref())
        .any(|index| index.store == name);
    if stores_vectors && !out.iter().any(|e| e == "vector") {
        out.insert(0, "vector".to_owned());
    }
    out
}

/// Role and database names of a PostgreSQL resource: `(database, owner role, application role)`,
/// from the application name (`-` becomes `_`).
#[must_use]
pub fn postgres_names(application: &str) -> (String, String, String) {
    let base = application.replace('-', "_");
    (base.clone(), format!("{base}_owner"), format!("{base}_app"))
}

/// The privileges of a PostgreSQL resource's database `database` (ADR-0068): the owner role owns
/// it and `public`, only the application role may connect besides, and (unless `grants: explicit`)
/// the application role gets default privileges on what the owner creates. Run as the superuser
/// in that database, by the init script and before an import fills a new database (ADR-0080).
#[must_use]
pub fn postgres_setup(database: &str, application: &str, grants: Grants) -> String {
    let (_, owner, app) = postgres_names(application);
    let defaults = if grants == Grants::Explicit {
        String::new()
    } else {
        format!(
            "ALTER DEFAULT PRIVILEGES FOR ROLE {owner} IN SCHEMA public \
               GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO {app};\n\
             ALTER DEFAULT PRIVILEGES FOR ROLE {owner} IN SCHEMA public \
               GRANT USAGE, SELECT ON SEQUENCES TO {app};\n\
             ALTER DEFAULT PRIVILEGES FOR ROLE {owner} IN SCHEMA public \
               GRANT EXECUTE ON FUNCTIONS TO {app};\n"
        )
    };
    format!(
        "ALTER DATABASE {database} OWNER TO {owner};\n\
         ALTER SCHEMA public OWNER TO {owner};\n\
         REVOKE ALL ON DATABASE {database} FROM PUBLIC;\n\
         GRANT CONNECT ON DATABASE {database} TO {app};\n\
         GRANT USAGE ON SCHEMA public TO {app};\n\
         {defaults}"
    )
}

/// The start script's part that creates `extensions` in `database` as the superuser (ADR-0126 §2):
/// in the background, retried until the server answers on its socket, `CREATE EXTENSION IF NOT
/// EXISTS … CASCADE` and `ALTER EXTENSION … UPDATE` (a newer image's version after an upgrade).
/// Only names of [`POSTGRES_EXTENSIONS`] reach it, quoted as identifiers.
#[must_use]
pub fn postgres_extension_script(database: &str, extensions: &[String]) -> String {
    let mut statements = String::new();
    for e in extensions
        .iter()
        .filter(|e| POSTGRES_EXTENSIONS.contains(&e.as_str()))
    {
        use std::fmt::Write as _;
        let _ = write!(
            statements,
            "CREATE EXTENSION IF NOT EXISTS \"{e}\" CASCADE; ALTER EXTENSION \"{e}\" UPDATE; "
        );
    }
    if statements.is_empty() {
        return String::new();
    }
    format!(
        "(until psql -q -v ON_ERROR_STOP=1 -U postgres -d {database} -c '{statements}' \
         >/dev/null 2>&1; do sleep 2; done) &\n"
    )
}

/// The role the control plane reads a PostgreSQL resource's change stream as (ADR-0128 §4):
/// `LOGIN REPLICATION` without a password, reached only over the container's loopback.
#[must_use]
pub fn postgres_changes_role(application: &str) -> String {
    format!("{}_changes", postgres_names(application).0)
}

/// The role the runner checks realtime events as (ADR-0170 §2): `LOGIN` over the container's
/// loopback only, `NOINHERIT`, `NOBYPASSRLS`, member of the application role, so it reads
/// nothing before `SET LOCAL ROLE`. Only instances whose stream enables `changes.realtime`
/// have it.
#[must_use]
pub fn postgres_realtime_role(application: &str) -> String {
    format!("{}_realtime", postgres_names(application).0)
}

/// The logical replication slot the realtime tail reads (ADR-0170 §5), next to the change
/// stream's own; it exists only while realtime is on (the control plane creates and drops it).
pub const POSTGRES_REALTIME_SLOT: &str = "opngw_realtime";

/// The start script's part for realtime changes (ADR-0170 §6), appended to
/// [`postgres_start_sql`] only for instances that opted in: the role
/// [`postgres_realtime_role`], `CONNECT` on the database and membership in the application role
/// (and in roles `anon` and `authenticated` where the application created them), so the runner
/// can `SET LOCAL ROLE` to them. `wal_level=logical`, which its slot needs, is already set
/// (ADR-0128).
#[must_use]
pub fn postgres_realtime_sql(application: &str) -> String {
    let (database, _, app) = postgres_names(application);
    let role = postgres_realtime_role(application);
    format!(
        "DO $$ BEGIN\n\
           IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = '{role}') THEN\n\
             CREATE ROLE {role} LOGIN NOINHERIT NOBYPASSRLS;\n\
           END IF;\n\
         END $$;\n\
         ALTER ROLE {role} LOGIN NOINHERIT NOBYPASSRLS NOSUPERUSER NOREPLICATION;\n\
         GRANT CONNECT ON DATABASE {database} TO {role};\n\
         GRANT {app} TO {role};\n\
         DO $$ BEGIN\n\
           IF EXISTS (SELECT FROM pg_roles WHERE rolname = 'anon') THEN\n\
             GRANT anon TO {role};\n\
           END IF;\n\
           IF EXISTS (SELECT FROM pg_roles WHERE rolname = 'authenticated') THEN\n\
             GRANT authenticated TO {role};\n\
           END IF;\n\
         END $$;\n"
    )
}

/// The helpers in schema `auth` that row-level security policies call (ADR-0129 §1): name and
/// definition. They read the transaction's `request.jwt.claims`.
pub const POSTGRES_AUTH_FUNCTIONS: [(&str, &str); 4] = [
    (
        "jwt",
        "CREATE OR REPLACE FUNCTION auth.jwt() RETURNS jsonb LANGUAGE sql STABLE SET search_path = '' AS $f$ SELECT coalesce(nullif(current_setting('request.jwt.claims', true), '')::jsonb, '{}'::jsonb) $f$",
    ),
    (
        "uid",
        "CREATE OR REPLACE FUNCTION auth.uid() RETURNS text LANGUAGE sql STABLE SET search_path = '' AS $f$ SELECT nullif(auth.jwt() ->> 'sub', '') $f$",
    ),
    (
        "role",
        "CREATE OR REPLACE FUNCTION auth.role() RETURNS text LANGUAGE sql STABLE SET search_path = '' AS $f$ SELECT coalesce(nullif(auth.jwt() ->> 'role', ''), CASE WHEN auth.uid() IS NULL THEN 'anon' ELSE 'authenticated' END) $f$",
    ),
    (
        "has_scope",
        "CREATE OR REPLACE FUNCTION auth.has_scope(scope text) RETURNS boolean LANGUAGE sql STABLE SET search_path = '' AS $f$ SELECT coalesce(auth.jwt() -> 'scopes' ? scope, false) $f$",
    ),
];

/// What the superuser sets up in the resource's database at every start, in the background like
/// the extensions: the change stream's role with `CONNECT` on the database (ADR-0128 §4), and
/// schema `auth` with the claims helpers (ADR-0129 §1) for the owner and application roles. A
/// helper another role owns (an application's own schema `auth`) is left alone, and nothing in
/// it fails the script. With `realtime` (ADR-0170 §6) it ends with [`postgres_realtime_sql`];
/// without, it is the script of instances that never opted in, byte for byte.
#[must_use]
pub fn postgres_start_sql(application: &str, realtime: bool) -> String {
    let (database, owner, app) = postgres_names(application);
    let changes_role = postgres_changes_role(application);
    let functions: Vec<String> = POSTGRES_AUTH_FUNCTIONS
        .iter()
        .map(|(name, definition)| format!("    ('{name}', $s${definition}$s$)"))
        .collect();
    format!(
        "DO $$ BEGIN\n\
           IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = '{changes_role}') THEN\n\
             CREATE ROLE {changes_role} LOGIN REPLICATION;\n\
           END IF;\n\
         END $$;\n\
         GRANT CONNECT ON DATABASE {database} TO {changes_role};\n\
         CREATE EXTENSION IF NOT EXISTS pg_stat_statements;\n\
         GRANT pg_read_all_stats TO {owner};\n\
         DO $$ BEGIN\n\
           IF NOT EXISTS (SELECT FROM pg_namespace WHERE nspname = 'auth') THEN\n\
             CREATE SCHEMA auth;\n\
           END IF;\n\
         END $$;\n\
         GRANT USAGE ON SCHEMA auth TO {owner}, {app};\n\
         DO $opngw$\n\
         DECLARE f record;\n\
         BEGIN\n\
           FOR f IN SELECT * FROM (VALUES\n{}\n  ) AS d(name, definition) LOOP\n\
             IF EXISTS (SELECT FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace\n\
                        WHERE n.nspname = 'auth' AND p.proname = f.name\n\
                        AND p.proowner <> (SELECT oid FROM pg_roles WHERE rolname = current_user)) THEN\n\
               RAISE NOTICE 'auth.% belongs to another role; left alone', f.name;\n\
               CONTINUE;\n\
             END IF;\n\
             BEGIN\n\
               EXECUTE f.definition;\n\
             EXCEPTION WHEN others THEN\n\
               RAISE NOTICE 'auth.%: %', f.name, SQLERRM;\n\
             END;\n\
           END LOOP;\n\
         END $opngw$;\n{}",
        functions.join(",\n"),
        if realtime {
            postgres_realtime_sql(application)
        } else {
            String::new()
        }
    )
}

/// The worker component that runs a PostgreSQL resource: the official image of the version
/// (pinned by the control plane at deployment), data in a volume, and an init script that creates
/// the owner and application roles on the first start. Standalone databases (ADR-0081) use it with
/// their own name as `application`. `extensions` (from [`POSTGRES_EXTENSIONS`], ADR-0126 §2) are
/// created and updated by the superuser at every start. `realtime` (ADR-0170 §6) adds the
/// realtime role to the start script; the changed command restarts the instance at the
/// environment's next deployment, never before.
#[must_use]
pub fn postgres_component(
    application: &str,
    name: &str,
    version: &str,
    (grants, owner_role): (Grants, Owner),
    (extensions, realtime): (&[String], bool),
) -> Component {
    let (database, owner, app) = postgres_names(application);
    let setup = postgres_setup(&database, application, grants);
    let extensions = postgres_extension_script(&database, extensions);
    let start_sql = postgres_start_sql(application, realtime);
    // Also for a database created before: retried until the owner role exists (the init script
    // creates it on the first start) and the server answers on its socket.
    let bypass = if owner_role == Owner::BypassRls {
        format!(
            "(until psql -q -U postgres -d {database} -c 'ALTER ROLE {owner} BYPASSRLS' \
             >/dev/null 2>&1; do sleep 2; done) &\n"
        )
    } else {
        String::new()
    };
    let script = format!(
        "set -e\n\
         cat > /docker-entrypoint-initdb.d/10-opngw.sh <<'INIT'\n\
         psql -v ON_ERROR_STOP=1 --username \"$POSTGRES_USER\" --dbname \"$POSTGRES_DB\" \\\n\
           --set owner_password=\"$PG_OWNER_PASSWORD\" --set app_password=\"$PG_APP_PASSWORD\" <<'SQL'\n\
         CREATE ROLE {owner} LOGIN PASSWORD :'owner_password';\n\
         CREATE ROLE {app} LOGIN NOBYPASSRLS PASSWORD :'app_password';\n\
         {setup}\
         SQL\n\
         INIT\n\
         {bypass}\
         {extensions}\
         cat > /tmp/opngw-start.sql <<'SQL'\n\
         {start_sql}\
         SQL\n\
         (until psql -q -v ON_ERROR_STOP=1 -U postgres -d {database} -f /tmp/opngw-start.sql \
         >/dev/null 2>&1; do sleep 2; done) &\n\
         mkdir -p {archive}\n\
         chown postgres:postgres {archive}\n\
         exec docker-entrypoint.sh postgres -c wal_level=logical -c max_slot_wal_keep_size=1GB \
         -c shared_preload_libraries=pg_stat_statements -c pg_stat_statements.track=top \
         -c archive_mode=on -c archive_timeout=300 -c 'archive_command=test ! -f {archive}/%f && \
         cp %p {archive}/%f.tmp && mv {archive}/%f.tmp {archive}/%f'\n",
        archive = crate::workload::POSTGRES_ARCHIVE,
    );
    Component {
        name: name.to_owned(),
        kind: ComponentKind::Worker,
        preset: None,
        source: Source::Image(format!("docker.io/library/postgres:{version}-alpine")),
        start: None,
        command: vec!["sh".into(), "-c".into(), script],
        postgres: true,
        release: None,
        port: Some(5432),
        protocol: Protocol::Tcp,
        replicas: 1,
        resources: Resources::default(),
        isolate: None,
        health: None,
        volumes: vec![Volume {
            name: "data".into(),
            path: "/var/lib/postgresql".into(),
            size_bytes: None,
        }],
        env: BTreeMap::from([
            ("POSTGRES_DB".to_owned(), database),
            ("POSTGRES_USER".to_owned(), "postgres".to_owned()),
            (
                "PGDATA".to_owned(),
                crate::workload::POSTGRES_DATA.to_owned(),
            ),
        ]),
        secrets: BTreeMap::from([
            (
                "POSTGRES_PASSWORD".to_owned(),
                format!("{name}-superuser-password"),
            ),
            (
                "PG_OWNER_PASSWORD".to_owned(),
                format!("{name}-owner-password"),
            ),
            ("PG_APP_PASSWORD".to_owned(), format!("{name}-password")),
        ]),
        depends_on: Vec::new(),
        routes: Vec::new(),
        workflow: None,
        scale_to_zero: None,
        openapi: None,
        cron: Vec::new(),
        callers: None,
        mtls: None,
        acme: false,
        consumers: Vec::new(),
        dev: None,
        isolation: Isolation::Standard,
        email: false,
    }
}

/// Values a bucket provides as variables, `${<resource>-<suffix>}`: the bucket name, the S3
/// endpoint, the region and the access key id.
pub const BUCKET_VARIABLES: [&str; 4] = ["bucket", "endpoint", "region", "access-key-id"];
/// The secret a bucket provides, `<resource>-secret-access-key`.
pub const BUCKET_SECRET: &str = "secret-access-key";
/// Values a SQLite database provides as variables: the query URL and the database id.
pub const SQLITE_VARIABLES: [&str; 2] = ["url", "database-id"];
/// The secret a SQLite database provides, `<resource>-token` (bearer token of the query API).
pub const SQLITE_SECRET: &str = "token";

impl Manifest {
    /// Where the objects of a Durable Object namespace live: the runtime of the component that
    /// defines its class (ADR-0121 §1); `None` for other resources.
    #[must_use]
    pub fn object_runtime(&self, resource: &ResourceSpec) -> Option<ObjectRuntime> {
        let object = resource.durable_object.as_ref()?;
        self.components
            .iter()
            .find(|c| c.name == object.component)
            .and_then(object_runtime)
    }

    /// `{"<name>": {"kind": …}}` of the manifest's bindings and PostgreSQL instances (ADR-0083),
    /// the value of `OPNGW_BINDINGS`: PostgreSQL with `host`, `port`, `database` and `user` of
    /// the application role from `variables` (`<name>-host`, …); none without either. Durable
    /// Object namespaces only with `unique_key` (class name → the namespace's unique key: the
    /// control plane's `<application id>-<environment>-<class>`, `opngw dev`'s own, ADR-0124).
    #[must_use]
    pub fn bindings_description(
        &self,
        variables: &BTreeMap<String, String>,
        unique_key: Option<&dyn Fn(&str) -> String>,
    ) -> Option<String> {
        let map: serde_json::Map<String, serde_json::Value> = self
            .resources
            .iter()
            .filter(|(_, spec)| {
                spec.is_binding()
                    || spec.runs_postgres()
                    || (unique_key.is_some() && spec.kind == ResourceKind::DurableObject)
            })
            .map(|(name, spec)| {
                let mut value = match spec.kind {
                    // The runner builds the namespace in the environment's object host
                    // (ADR-0091) or the component's class host; the SDKs make ids from the
                    // unique key (ADR-0121).
                    ResourceKind::DurableObject => serde_json::json!({
                        "kind": "durable_object",
                        "class_name": spec.durable_object.as_ref().map(|o| &o.class_name),
                        "component": spec.durable_object.as_ref().map(|o| &o.component),
                        "runtime": self.object_runtime(spec).map(ObjectRuntime::as_str),
                        "unique_key": unique_key
                            .zip(spec.durable_object.as_ref())
                            .map(|(key, o)| o.unique_key(key)),
                    }),
                    ResourceKind::Bucket => serde_json::json!({ "kind": "bucket" }),
                    ResourceKind::Sqlite => serde_json::json!({ "kind": "sqlite" }),
                    ResourceKind::Service => serde_json::json!({ "kind": "service" }),
                    ResourceKind::Kv => serde_json::json!({ "kind": "kv" }),
                    ResourceKind::Queue => serde_json::json!({ "kind": "queue" }),
                    ResourceKind::Workflow => {
                        serde_json::json!({ "kind": "workflow", "workflow": spec.workflow })
                    }
                    ResourceKind::Email => serde_json::json!({ "kind": "email" }),
                    // Sessions run on the runner (ADR-0130).
                    ResourceKind::Browser => serde_json::json!({ "kind": "browser" }),
                    ResourceKind::Images => serde_json::json!({ "kind": "images" }),
                    ResourceKind::Stream => serde_json::json!({ "kind": "stream" }),
                    ResourceKind::Media => serde_json::json!({ "kind": "media" }),
                    ResourceKind::Realtime => serde_json::json!({ "kind": "realtime" }),
                    ResourceKind::AnalyticsEngine => serde_json::json!({
                        "kind": "analytics_engine",
                        "dataset": spec.dataset.clone().unwrap_or_else(|| name.clone()),
                    }),
                    // The proxy keeps the index in its store (ADR-0126); the SDKs' dev runtimes
                    // apply dimensions and metric.
                    ResourceKind::Vectorize => {
                        let index = spec.vectorize.as_ref();
                        serde_json::json!({
                            "kind": "vectorize",
                            "dimensions": index.and_then(|i| i.dimensions),
                            "metric": index.map_or("cosine", |i| i.metric.as_str()),
                        })
                    }
                    _ => {
                        let value =
                            |suffix: &str| variables.get(&format!("{name}-{suffix}")).cloned();
                        serde_json::json!({
                            "kind": "postgres",
                            "host": value("host").unwrap_or_else(|| name.clone()),
                            "port": value("port").and_then(|p| p.parse::<u16>().ok()).unwrap_or(5432),
                            "database": value("database"),
                            "user": value("user"),
                        })
                    }
                };
                // The name isolates see it under in `env` (ADR-0122).
                if let (Some(binding), Some(object)) = (&spec.binding, value.as_object_mut()) {
                    object.insert(
                        "binding".to_owned(),
                        serde_json::Value::from(binding.clone()),
                    );
                }
                (name.clone(), value)
            })
            .collect();
        (!map.is_empty()).then(|| serde_json::Value::Object(map).to_string())
    }

    /// The container components that host Durable Object classes (ADR-0121 §2).
    #[must_use]
    pub fn class_host_components(&self) -> BTreeSet<&str> {
        self.resources
            .values()
            .filter(|r| self.object_runtime(r) == Some(ObjectRuntime::Container))
            .filter_map(|r| r.durable_object.as_ref().map(|o| o.component.as_str()))
            .collect()
    }

    /// Names of the variables the resources provide (`files-bucket`, …).
    #[must_use]
    pub fn resource_variables(&self) -> BTreeSet<String> {
        provided_variables(&self.resources)
    }

    /// Names of the secrets the resources provide (`files-secret-access-key`).
    #[must_use]
    pub fn resource_secrets(&self) -> BTreeSet<String> {
        provided_secrets(&self.resources)
    }
}

/// The secrets of external resources asked for once per environment: the bucket's secret key, the
/// database's connection URL (the other values are taken from it); an external PostgreSQL
/// database's owner URL is the same URL.
fn external_secrets(
    resources: &BTreeMap<String, ResourceSpec>,
    secrets: &mut BTreeMap<String, SecretSpec>,
) {
    for (name, spec) in resources {
        if spec.provider != ResourceProvider::External {
            continue;
        }
        let input = |suffix: &str, description: String| {
            (
                format!("{name}-{suffix}"),
                SecretSpec {
                    source: SecretSource::Input,
                    description: Some(description),
                },
            )
        };
        match spec.kind {
            ResourceKind::Bucket => secrets.extend([input(
                BUCKET_SECRET,
                format!("Secret access key of the external bucket {name}"),
            )]),
            ResourceKind::Postgres | ResourceKind::Mysql => {
                let scheme = if spec.kind == ResourceKind::Mysql {
                    "mysql"
                } else {
                    "postgres"
                };
                secrets.extend([input(
                    "url",
                    format!(
                        "Connection URL of the external database {name} \
                         ({scheme}://user:password@host:port/database)"
                    ),
                )]);
                if spec.kind == ResourceKind::Postgres {
                    secrets.insert(
                        format!("{name}-owner-url"),
                        SecretSpec {
                            source: SecretSource::Template(format!("${{{name}-url}}")),
                            description: None,
                        },
                    );
                }
            }
            ResourceKind::Sqlite
            | ResourceKind::Oidc
            | ResourceKind::Service
            | ResourceKind::Kv
            | ResourceKind::Queue
            | ResourceKind::Workflow
            | ResourceKind::DurableObject
            | ResourceKind::Email
            | ResourceKind::Vectorize
            | ResourceKind::Browser
            | ResourceKind::Images
            | ResourceKind::Stream
            | ResourceKind::Media
            | ResourceKind::Realtime
            | ResourceKind::AnalyticsEngine
            | ResourceKind::ManagementAccess => {}
        }
    }
}

/// A dataset name of Analytics Engine (ADR-0140 §2): 1–64 ASCII letters, digits, `_` and `-`.
#[must_use]
pub fn is_dataset_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn provided_variables(resources: &BTreeMap<String, ResourceSpec>) -> BTreeSet<String> {
    resources
        .iter()
        .flat_map(|(r, spec)| spec.variables().iter().map(move |v| format!("{r}-{v}")))
        .collect()
}

fn provided_secrets(resources: &BTreeMap<String, ResourceSpec>) -> BTreeSet<String> {
    resources
        .iter()
        .flat_map(|(r, spec)| spec.secrets().iter().map(move |s| format!("{r}-{s}")))
        .collect()
}

/// How opngw generates a secret.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Generate {
    /// Letters and digits; `length` characters.
    Password,
    /// `length` random bytes as lowercase hex.
    Hex,
    /// `length` random bytes as standard base64.
    Base64,
}

/// Where the value of a declared secret comes from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecretSource {
    /// opngw generates it once per environment.
    Generate { kind: Generate, length: u32 },
    /// Computed at every deployment from other secrets and variables (`${name}`).
    Template(String),
    /// Asked for (console or `opngw app secret set`).
    Input,
}

/// A secret the application declares.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretSpec {
    pub source: SecretSource,
    /// What it is for, shown when it is asked for.
    pub description: Option<String>,
}

/// A setting asked for once per environment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VariableSpec {
    pub description: Option<String>,
    /// Used when no value is set; without one the value is required.
    pub default: Option<String>,
}

/// Values opngw provides to every component's variables (`${NAME}`): the audience of the identity
/// header the gateway signs for the component, and where the component runs.
pub const BUILTIN_VARIABLES: [&str; 4] = [
    "OPNGW_IDENTITY_AUDIENCE",
    "OPNGW_APPLICATION",
    "OPNGW_ENVIRONMENT",
    "OPNGW_COMPONENT",
];

/// `${OPNGW_IMAGE_<component>}`: the image a component of the application runs, as the
/// deployment pulls it (built or given); for a component that starts other containers, such as a
/// Workers project's containers (ADR-0136 §2 addendum 2026-12-07).
pub const IMAGE_VARIABLE_PREFIX: &str = "OPNGW_IMAGE_";

/// Names referenced as `${name}` in `text`; `$${` is a literal `${`.
///
/// # Errors
///
/// Returns a message for an unclosed or empty placeholder or an invalid name.
pub fn placeholders(text: &str) -> Result<Vec<String>, String> {
    let mut names = Vec::new();
    expand_with(text, &mut |name| {
        names.push(name.to_owned());
        Some(String::new())
    })?;
    Ok(names)
}

/// Replaces every `${name}` with `lookup(name)`; `$${` stays a literal `${`.
///
/// # Errors
///
/// Returns a message for a malformed placeholder or a name `lookup` does not know.
pub fn expand(text: &str, lookup: &dyn Fn(&str) -> Option<String>) -> Result<String, String> {
    expand_with(text, &mut |name| lookup(name))
}

fn expand_with(
    text: &str,
    lookup: &mut dyn FnMut(&str) -> Option<String>,
) -> Result<String, String> {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find('$') {
        out.push_str(&rest[..at]);
        let tail = &rest[at..];
        if let Some(after) = tail.strip_prefix("$${") {
            out.push_str("${");
            rest = after;
        } else if let Some(after) = tail.strip_prefix("${") {
            let end = after
                .find('}')
                .ok_or_else(|| "unclosed ${ placeholder".to_owned())?;
            let name = &after[..end];
            if !is_secret_name(name) {
                return Err(format!("invalid placeholder ${{{name}}}"));
            }
            let value = lookup(name).ok_or_else(|| format!("unknown placeholder ${{{name}}}"))?;
            out.push_str(&value);
            rest = &after[end + 1..];
        } else {
            out.push('$');
            rest = &tail[1..];
        }
    }
    out.push_str(rest);
    Ok(out)
}

/// One independently built and deployed part of the application.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Component {
    /// Name; also the internal DNS name inside the application's private network.
    pub name: String,
    /// What the component is.
    pub kind: ComponentKind,
    /// Framework preset, if any.
    pub preset: Option<Preset>,
    /// How the image comes about.
    pub source: Source,
    /// Command that replaces the start command of the image or preset.
    pub start: Option<String>,
    /// Exact command (program and arguments) set by opngw for generated components; wins over
    /// `start`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub command: Vec<String>,
    /// A PostgreSQL instance generated from a resource (its WAL and base backups are kept).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub postgres: bool,
    /// Runs once per rollout in the new image before any new instance starts.
    pub release: Option<Release>,
    /// Listening port (`None` for workflows and workers that serve nobody).
    pub port: Option<u16>,
    /// Protocol for internal calls.
    pub protocol: Protocol,
    /// Instances (`0` for workflows, which run per invocation).
    pub replicas: u32,
    /// Limits per instance or run.
    pub resources: Resources,
    /// Readiness check.
    pub health: Option<HealthCheck>,
    /// Managed volumes.
    pub volumes: Vec<Volume>,
    /// Non-secret environment variables.
    pub env: BTreeMap<String, String>,
    /// Environment variables filled from secrets: variable → secret name.
    pub secrets: BTreeMap<String, String>,
    /// Components that must be ready first.
    pub depends_on: Vec<String>,
    /// Public routes through the gateway.
    pub routes: Vec<Route>,
    /// How a workflow is invoked.
    pub workflow: Option<Workflow>,
    /// Whether the component sleeps when its environment scales to zero (ADR-0085): `None`
    /// decides by the component (routed and stateless), `Some(false)` never, `Some(true)` also
    /// with volumes or without routes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scale_to_zero: Option<bool>,
    /// How an isolate runs (`kind: isolate` only, ADR-0086).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub isolate: Option<Isolate>,
    /// The API's OpenAPI document (`kind: api` only, ADR-0082).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub openapi: Option<OpenApi>,
    /// Cron expressions (five fields, UTC) that call the component on demand (`triggers.cron`,
    /// or `workflow.schedules` of a workflow; ADR-0087).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cron: Vec<String>,
    /// Who may call the component: `<application>` (any of its components) or
    /// `<application>/<component>`, by name. Service bindings (ADR-0087) check the application;
    /// the SDKs' `verifyCaller` checks the caller's identity, in the receiver's environment only
    /// (ADR-0162 addendum 2026-12-08). `None`: every application of the tenant may bind it, and
    /// `verifyCaller` admits only the component's siblings.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub callers: Option<Vec<String>>,
    /// The component serves TLS with its identity (ADR-0162 §3); `None`: plain HTTP.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mtls: Option<Mtls>,
    /// The component gets an ACME key bound to its environment for the internal ACME server
    /// (ADR-0162 §3): `OPNGW_ACME_DIRECTORY`, `OPNGW_ACME_EAB_KID` and `OPNGW_ACME_EAB_HMAC`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub acme: bool,
    /// Queues of the manifest the component consumes (`triggers.queues`, ADR-0090).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub consumers: Vec<QueueConsumer>,
    /// The component has an `email()` handler that routing rules may call (`triggers.email`,
    /// ADR-0111).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub email: bool,
    /// What `opngw dev` runs instead of the preset's local steps (ADR-0124); deployments
    /// ignore it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dev: Option<Dev>,
    /// `sandboxed`: the component's containers run under gVisor (`runsc`) on a runner whose probe
    /// verified it (ADR-0169); `standard` (default): the runner's default runtime.
    #[serde(default, skip_serializing_if = "Isolation::is_standard")]
    pub isolation: Isolation,
}

/// How strongly a component's containers are isolated from the runner's kernel (ADR-0169).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Isolation {
    /// The runner's default OCI runtime (`runc`).
    #[default]
    Standard,
    /// gVisor (`runsc`): a user-space kernel between the workload and the host.
    Sandboxed,
}

impl Isolation {
    /// Whether this is the default.
    #[must_use]
    pub const fn is_standard(&self) -> bool {
        matches!(self, Self::Standard)
    }
}

/// Most cron expressions of one component.
pub const MAX_CRON: usize = 8;
/// Most callers a component lists.
pub const MAX_CALLERS: usize = 32;

/// Settings of an isolate component (ADR-0086).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Isolate {
    /// Main module, relative to `/worker` of the image.
    pub main: String,
    /// workerd compatibility date (`YYYY-MM-DD`).
    pub compatibility_date: String,
    /// workerd compatibility flags.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub compatibility_flags: Vec<String>,
}

/// Default main module of an isolate.
pub const ISOLATE_MAIN: &str = "index.js";
/// Memory limits of an isolate (`resources.memory`) a manifest may give; below
/// [`ISOLATE_MIN_MEMORY`] it is raised to it (rejected from v0.3).
pub const ISOLATE_MEMORY: std::ops::RangeInclusive<u64> = (16 << 20)..=(512 << 20);

/// The smallest budget of an isolate (ADR-0086 addendum 2026-12-08): a manifest's smaller
/// `resources.memory` is raised to it with the deployment warning `isolate_memory_raised`. It is
/// also the default.
pub const ISOLATE_MIN_MEMORY: u64 = 128 << 20;

/// What an isolate host takes on top of its isolates' budgets (the workerd process).
pub const ISOLATE_HOST_BASE_MEMORY: u64 = 64 << 20;

/// What an isolate host takes on top of its base for the requests in flight it serves, up to the
/// gateway's limit per host (about 0.1 MiB each; ADR-0086 addendum 2026-12-08). A host's limit is
/// [`ISOLATE_HOST_BASE_MEMORY`] + this + the budgets of its isolates.
pub const ISOLATE_HOST_NATIVE_MEMORY: u64 = 32 << 20;

/// The budget an isolate runs with: its `resources.memory`, at least [`ISOLATE_MIN_MEMORY`]
/// (also without one).
#[must_use]
pub fn isolate_budget(memory_bytes: Option<u64>) -> u64 {
    memory_bytes.map_or(ISOLATE_MIN_MEMORY, |m| m.max(ISOLATE_MIN_MEMORY))
}

/// The heap class of an isolate budget (ADR-0086 addendum 2026-12-08): the smallest of 128, 256,
/// 512, 1024 MiB and on, doubling, that holds it. The isolates of one tenant and class share a
/// host on a runner, whose V8 heap is [`isolate_heap_mib`] of the class; a runner needs
/// [`ISOLATE_HOST_BASE_MEMORY`] and [`ISOLATE_HOST_NATIVE_MEMORY`] for each such host plus the
/// budgets of its isolates.
#[must_use]
pub fn isolate_heap_class(budget: u64) -> u64 {
    budget.max(ISOLATE_MIN_MEMORY).next_power_of_two()
}

/// The V8 heap (`--max-old-space-size`, MiB) of the hosts of a heap class, which also run with a
/// young generation of 1 MiB (`--max-semi-space-size=1`). Measured on TST at a host's CPU limit
/// (ADR-0086 addendum 2026-12-08), a loaded isolate takes at most 6 times its heap above its idle
/// share of about 8 MiB, so the heap is (class − 8 MiB) / 6, at least 16 MiB: 20 for 128 MiB, 41
/// for 256, 84 for 512, 169 for 1024.
#[must_use]
pub fn isolate_heap_mib(class: u64) -> u64 {
    ((class >> 20).saturating_sub(8) / 6).max(16)
}

/// Most compatibility flags of an isolate.
const MAX_FLAGS: usize = 32;

impl Component {
    /// Whether the component sleeps in an environment with scale to zero (ADR-0085).
    #[must_use]
    pub fn sleeps(&self) -> bool {
        if self.postgres || self.kind == ComponentKind::Workflow {
            return false;
        }
        match self.scale_to_zero {
            Some(choice) => choice,
            None => {
                matches!(
                    self.kind,
                    ComponentKind::Api | ComponentKind::Application | ComponentKind::Isolate
                ) && !self.routes.is_empty()
                    && self.volumes.is_empty()
            }
        }
    }
}

/// A one-off step of a rollout, e.g. database migrations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Release {
    /// Command run in a fresh container of the new image.
    pub command: String,
    /// Longest run in seconds; a failure or timeout stops the rollout.
    pub timeout_seconds: u64,
}

/// How the image of a component comes about.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Source {
    /// Built from the repository.
    Build(Build),
    /// A ready image.
    Image(String),
}

/// A repository path in a container registry: lowercase segments of letters, digits, `.`, `_`
/// and `-`, separated by `/`.
#[must_use]
pub fn valid_repository(path: &str) -> bool {
    (1..=255).contains(&path.len())
        && path.split('/').all(|segment| {
            !segment.is_empty()
                && segment.bytes().all(|b| {
                    b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
                })
                && !segment.starts_with(['.', '_', '-'])
        })
}

/// Build from the repository.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Build {
    /// Directory relative to the repository root.
    pub context: String,
    /// Dockerfile relative to the context; `None` when a preset generates it.
    pub dockerfile: Option<String>,
    /// Command that replaces the preset's build command.
    pub command: Option<String>,
    /// Build arguments.
    pub args: BTreeMap<String, String>,
    /// Name of the tenant's external container registry the image is pushed to (ADR-0167);
    /// `None`: the installation's registry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registry: Option<String>,
    /// Repository in that registry, e.g. `acme/shop-web` (with `registry` only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repository: Option<String>,
}

/// Limits per instance or run.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Resources {
    /// CPU in thousandths of a core.
    pub cpu_millis: Option<u32>,
    /// Memory in bytes.
    pub memory_bytes: Option<u64>,
}

/// Readiness check over HTTP.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthCheck {
    /// Path that answers 2xx when ready.
    pub path: String,
    /// Seconds between checks.
    pub interval_seconds: u64,
    /// Seconds to wait for an answer.
    pub timeout_seconds: u64,
}

/// A managed volume.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Volume {
    /// Name, unique in the component.
    pub name: String,
    /// Mount path in the container.
    pub path: String,
    /// Requested size in bytes.
    pub size_bytes: Option<u64>,
}

/// A public route; the same model as hand-made routes, so WAF, authentication and the identity
/// header apply unchanged.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Route {
    /// Host name.
    pub host: String,
    /// Path prefix.
    pub prefix: String,
    /// Who may call the route.
    pub access: RouteAccess,
    /// Rate limits.
    pub rate_limits: Vec<RateLimit>,
    /// Time to the response head in seconds, retries included; `None`: the gateway's limit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_seconds: Option<u64>,
    /// Additional attempts after a failed one (requests without a body only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retries: Option<u32>,
    /// Cross-origin resource sharing, answered by the gateway.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cors: Option<CorsConfig>,
    /// Largest request body in bytes (never more than the gateway's own limit).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_body_bytes: Option<u64>,
    /// Forward WebSocket upgrades.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub websocket: bool,
}

/// The OpenAPI document of an `api` component (ADR-0082): the gateway validates requests
/// against it and the management API serves it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenApi {
    /// Path of the YAML or JSON document, relative to the build context (for components with an
    /// image: to the directory of `opngw.yaml`).
    pub path: String,
    /// What the gateway does with a request the document does not allow: `block` answers 400,
    /// `monitor` records it, `off` only serves the document.
    pub validation: WafMode,
}

/// Settings of a durable workflow (ADR-0087): the engine in the control plane calls the
/// component for each piece of work.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Workflow {
    /// Entry point relative to the build context (ADR-0052; accepted and not used, ADR-0087).
    pub entry: String,
    /// Cron expressions (five fields, UTC); the old name of the component's `triggers.cron`,
    /// which carries them as well.
    pub schedules: Vec<String>,
    /// Event names that start a run (reserved for Queues, M24).
    pub events: Vec<String>,
    /// Instances can be started through the management API.
    pub api: bool,
    /// Default retry limit of a failed step or call.
    pub retries: u32,
    /// Longest call in seconds.
    pub timeout_seconds: u64,
}

/// Default retry limit of a workflow's steps (ADR-0087).
pub const DEFAULT_WORKFLOW_RETRIES: u32 = 3;

/// A deployment environment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Environment {
    /// Name (a DNS label).
    pub name: String,
    /// Branch that deploys here; `None` with `pull_requests` false means the default branch.
    pub branch: Option<String>,
    /// One preview per pull request.
    pub pull_requests: bool,
    /// Settings that differ in this environment, by component.
    pub overrides: BTreeMap<String, Override>,
    /// Domains served under another domain in this environment (ADR-0137): a route host or
    /// sign-in domain equal to or under a key is served with that suffix replaced by the value,
    /// e.g. `example.com: example.lab` turns `api.example.com` into `api.example.lab`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub hosts: BTreeMap<String, String>,
    /// Stop the sleeping components after an idle period (ADR-0085); `None`: always running.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scale_to_zero: Option<ScaleToZero>,
    /// DNS provider and zone that publish the environment's route hosts after every successful
    /// deployment (ADR-0168 §3); `None`: opngw writes no DNS records for it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns: Option<EnvironmentDns>,
}

/// The deployment DNS binding of an environment (ADR-0168 §3): a DNS provider of the tenant, by
/// name, and the zone the environment's route hosts lie in.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvironmentDns {
    /// Name of a DNS provider of the tenant that manages records.
    pub provider: String,
    /// The zone, lower case without trailing dot, e.g. `example.com`.
    pub zone: String,
}

impl Environment {
    /// The host `host` is served as in this environment (ADR-0137), when [`Environment::hosts`]
    /// moves it: the longest key equal to it or a parent domain of it (`*.` included) is
    /// replaced by its value. A host already under the value stays as it is, so mapping twice
    /// changes nothing (`example.com: staging.example.com`).
    #[must_use]
    pub fn host(&self, host: &str) -> Option<String> {
        let under = |host: &str, domain: &str| {
            host == domain
                || host
                    .strip_suffix(domain)
                    .is_some_and(|rest| rest.ends_with('.'))
        };
        let (from, to) = self
            .hosts
            .iter()
            .filter(|(from, _)| under(host, from))
            .max_by_key(|(from, _)| from.len())?;
        if under(host, to) {
            return None;
        }
        Some(format!("{}{to}", &host[..host.len() - from.len()]))
    }
}

/// Scale to zero of an environment (ADR-0085).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScaleToZero {
    /// Seconds without a request before the sleeping components stop.
    pub idle_seconds: u64,
}

/// Default idle period of `scale_to_zero` (15 minutes).
pub const DEFAULT_IDLE_SECONDS: u64 = 900;

/// Settings of a component that differ in one environment.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Override {
    /// Instances.
    pub replicas: Option<u32>,
    /// Limits.
    pub resources: Option<Resources>,
    /// Additional or changed environment variables.
    pub env: BTreeMap<String, String>,
    /// Additional or changed secret references.
    pub secrets: BTreeMap<String, String>,
}

/// Reads and validates a manifest.
///
/// # Errors
///
/// Returns every problem found, ordered by position.
pub fn parse(text: &str) -> Result<Manifest, Vec<Diagnostic>> {
    if text.len() > MAX_BYTES {
        return Err(vec![Diagnostic {
            line: 0,
            column: 0,
            path: String::new(),
            message: format!("the manifest is larger than {} KiB", MAX_BYTES / 1024),
        }]);
    }
    if let Some(line) = text.lines().position(|l| l.starts_with("format:")) {
        return Err(vec![Diagnostic {
            line: line as u64 + 1,
            column: 1,
            path: "format".into(),
            message: "this is a tenant configuration for `opngw config apply`; an application manifest starts with `version: 1`".into(),
        }]);
    }
    let raw: RawManifest = serde_saphyr::from_str(text).map_err(|e| {
        let location = e.location();
        vec![Diagnostic {
            line: location.map_or(0, |l| l.line()),
            column: location.map_or(0, |l| l.column()),
            path: String::new(),
            message: serde_saphyr::MessageFormatter::format_message(
                &serde_saphyr::DefaultMessageFormatter,
                &e,
            )
            .into_owned(),
        }]
    })?;
    let mut check = Check::default();
    let manifest = check.manifest(raw);
    if check.issues.is_empty() {
        Ok(manifest)
    } else {
        check.issues.sort_by_key(|d| (d.line, d.column));
        Err(check.issues)
    }
}

/// The environment of the preview of pull request `number` (ADR-0100): `<base>-pr-<number>`.
#[must_use]
pub fn preview_environment(base: &str, number: u64) -> String {
    format!("{base}-pr-{number}")
}

/// The base environment and pull request number of a preview environment's name.
#[must_use]
pub fn preview_of(environment: &str) -> Option<(&str, u64)> {
    let (base, number) = environment.rsplit_once("-pr-")?;
    if base.is_empty() || number.is_empty() || !number.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some((base, number.parse().ok()?))
}

/// The host of a route in the preview of pull request `number` (ADR-0100): `pr-<n>-` before the
/// first label (`shop.example.com` → `pr-12-shop.example.com`), so the same wildcard record and
/// certificate pattern cover every preview. Wildcard hosts have no preview host.
#[must_use]
pub fn preview_host(host: &str, number: u64) -> Option<String> {
    if host.starts_with("*.") {
        return None;
    }
    let candidate = format!("pr-{number}-{host}");
    let first = candidate.split('.').next()?;
    (first.len() <= 63).then_some(candidate)
}

/// The manifest as deployed to `environment` (ADR-0137): route hosts and sign-in domains that
/// the environment's `hosts` move are rewritten in place, so the text keeps its comments and
/// layout and every reader of the deployment sees the environment's own hosts. Text without
/// such hosts comes back unchanged; rendering twice changes nothing more.
///
/// # Errors
///
/// The manifest's problems, or a host whose text cannot be found where the parser read it.
pub fn render_environment(text: &str, environment: &str) -> Result<String, Vec<Diagnostic>> {
    let manifest = parse(text)?;
    let Some(env) = manifest
        .environment(environment)
        .filter(|e| !e.hosts.is_empty())
    else {
        return Ok(text.to_owned());
    };
    let problem = |message: String| {
        vec![Diagnostic {
            line: 0,
            column: 0,
            path: format!("environments.{}.hosts", env.name),
            message,
        }]
    };
    let raw: RawManifest = serde_saphyr::from_str(text).map_err(|e| problem(e.to_string()))?;
    let mut hosts: Vec<&Spanned<String>> = raw
        .components
        .value
        .values()
        .flat_map(|c| c.value.routes.iter().map(|r| &r.value.host))
        .collect();
    hosts.extend(
        raw.resources
            .values()
            .filter(|r| r.value.kind.value == ResourceKind::Oidc)
            .filter_map(|r| r.value.domain.as_ref()),
    );
    // Byte ranges of the scalars to rewrite, from the end so earlier offsets stay valid.
    let mut edits = BTreeMap::new();
    for host in hosts {
        let value = host.value.trim();
        let Some(mapped) = normalize_host(value).and_then(|h| env.host(&h)) else {
            continue;
        };
        let span = host.defined.span();
        let (Some(start), Some(len)) = (span.byte_offset(), span.byte_len()) else {
            return Err(problem(format!("no position for host {value}")));
        };
        let start = usize::try_from(start).unwrap_or(usize::MAX);
        let len = usize::try_from(len).unwrap_or(0);
        // The scalar, quotes included; without a usable length, the rest of its line.
        let end = if len >= value.len() {
            start.saturating_add(len)
        } else {
            text.get(start..)
                .and_then(|rest| rest.find('\n'))
                .map_or(text.len(), |n| start + n)
        };
        let found = text
            .get(start..end.min(text.len()))
            .and_then(|scalar| scalar.find(value))
            .map(|at| start + at);
        let Some(at) = found else {
            return Err(problem(format!("host {value} not found at its position")));
        };
        edits.insert(at, (value.len(), mapped));
    }
    let mut out = text.to_owned();
    for (at, (len, mapped)) in edits.into_iter().rev() {
        out.replace_range(at..at + len, &mapped);
    }
    Ok(out)
}

impl Manifest {
    /// The host `host` of the manifest is served as in `environment` (ADR-0137).
    #[must_use]
    pub fn environment_host(&self, environment: &str, host: &str) -> String {
        self.environment(environment)
            .and_then(|e| e.host(host))
            .unwrap_or_else(|| host.to_owned())
    }

    /// An environment by name; a preview environment (`<base>-pr-<n>`) takes the settings of the
    /// environment that has `pull_requests: true`.
    #[must_use]
    pub fn environment(&self, name: &str) -> Option<&Environment> {
        self.environments
            .iter()
            .find(|e| e.name == name)
            .or_else(|| {
                let (base, _) = preview_of(name)?;
                self.environments
                    .iter()
                    .find(|e| e.name == base && e.pull_requests)
            })
    }

    /// The environment that takes pull request previews.
    #[must_use]
    pub fn previews(&self) -> Option<&Environment> {
        self.environments.iter().find(|e| e.pull_requests)
    }

    /// The environment a push to `branch` deploys: the one with that branch, else the default
    /// branch's (no `branch`, no `pull_requests`). A preview's databases branch from the one its
    /// pull request's base branch deploys (ADR-0120).
    #[must_use]
    pub fn environment_for_branch(&self, branch: Option<&str>) -> Option<&Environment> {
        branch
            .and_then(|b| {
                self.environments
                    .iter()
                    .find(|e| e.branch.as_deref() == Some(b))
            })
            .or_else(|| {
                self.environments
                    .iter()
                    .find(|e| e.branch.is_none() && !e.pull_requests)
            })
    }
}

/// Largest OpenAPI document of a component (the gateway's limit).
pub const MAX_OPENAPI_BYTES: usize = 2 * 1024 * 1024;

/// Reads an OpenAPI document written in YAML or JSON as JSON (ADR-0082).
///
/// # Errors
///
/// A message when the document is too large or not YAML/JSON.
pub fn document_json(text: &str) -> Result<serde_json::Value, String> {
    if text.len() > MAX_OPENAPI_BYTES {
        return Err("the document is larger than 2 MiB".to_owned());
    }
    serde_saphyr::from_str::<serde_json::Value>(text).map_err(|e| e.to_string())
}

/// The database a starter manifest declares (PLATFORM.md §3.6: SQLite first).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum StarterDatabase {
    /// A SQLite database `db` (the default): a file on a database node, no process.
    #[default]
    Sqlite,
    /// A PostgreSQL instance `db` of each environment, chosen explicitly.
    Postgres,
    /// No database.
    None,
}

/// Name of the database resource of a starter manifest.
pub const STARTER_DATABASE: &str = "db";

/// A starter manifest for a new application with one component of `kind` and a SQLite database
/// `db`, as the creation wizard offers it. Without a preset, components build from a Dockerfile.
///
/// # Errors
///
/// Returns a message if `name` is not a DNS label or `preset` does not build a `kind`.
pub fn starter(name: &str, kind: ComponentKind, preset: Option<Preset>) -> Result<String, String> {
    starter_with(name, kind, preset, StarterDatabase::default())
}

/// [`starter`] with the database chosen: SQLite (the default), PostgreSQL or none.
///
/// # Errors
///
/// Returns a message if `name` is not a DNS label or `preset` does not build a `kind`.
pub fn starter_with(
    name: &str,
    kind: ComponentKind,
    preset: Option<Preset>,
    database: StarterDatabase,
) -> Result<String, String> {
    let resources = match database {
        StarterDatabase::Sqlite => format!(
            "resources:\n  # SQLite first: a file on a database node, no process. Switch to `kind: postgres`\n  # when the application needs PostgreSQL (https://developers.opngw.com/developers/databases).\n  {STARTER_DATABASE}:\n    kind: sqlite\n"
        ),
        StarterDatabase::Postgres => {
            format!("resources:\n  {STARTER_DATABASE}:\n    kind: postgres\n")
        }
        StarterDatabase::None => String::new(),
    };
    Ok(format!(
        "{}{resources}",
        starter_component(name, kind, preset)?
    ))
}

fn starter_component(
    name: &str,
    kind: ComponentKind,
    preset: Option<Preset>,
) -> Result<String, String> {
    if !is_label(name) {
        return Err(format!("name: {LABEL}"));
    }
    if let Some(preset) = preset
        && !preset.fits(kind)
    {
        return Err(format!(
            "preset {} builds a {}, not a {}",
            preset.as_str(),
            preset.kind().as_str(),
            kind.as_str()
        ));
    }
    let (component, preset) = match kind {
        ComponentKind::Api => ("api", preset),
        ComponentKind::Application => ("web", preset),
        ComponentKind::Workflow => ("jobs", preset),
        ComponentKind::Worker => ("worker", preset),
        ComponentKind::Isolate => ("edge", preset),
    };
    let source = match (preset, kind) {
        (Some(preset), _) => format!(
            "    preset: {}\n    build:\n      context: .\n",
            preset.as_str()
        ),
        (None, ComponentKind::Worker | ComponentKind::Isolate) => {
            "    build:\n      context: .\n      dockerfile: Dockerfile\n".into()
        }
        (None, _) => {
            "    build:\n      context: .\n      dockerfile: Dockerfile\n    port: 8080\n".into()
        }
    };
    let rest = match (kind, preset) {
        // The engine calls a workflow on its port (ADR-0087).
        (ComponentKind::Workflow, preset) => format!(
            "{}    workflow:\n      api: true\n    # triggers:\n    #   cron: [\"0 3 * * *\"]\n",
            if preset.and_then(Preset::port).is_none() && preset.is_some() {
                "    port: 8080\n"
            } else {
                ""
            }
        ),
        (ComponentKind::Api, _) => {
            "    health:\n      path: /healthz\n    # routes:\n    #   - host: api.example.com\n    #     access: { api_key: {} }\n".to_owned()
        }
        (ComponentKind::Application, _) => {
            "    # routes:\n    #   - host: www.example.com\n    #     access: { public: true }\n".to_owned()
        }
        (ComponentKind::Worker, _) => String::new(),
        (ComponentKind::Isolate, _) => {
            let today = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_secs() / 86_400);
            format!(
                "    # The image's /worker holds the bundle (e.g. esbuild output); see ADR-0086.\n    isolate:\n      main: index.js\n      compatibility_date: {}\n    # routes:\n    #   - host: edge.example.com\n    #     access: {{ public: true }}\n",
                civil_date(today)
            )
        }
    };
    Ok(format!(
        "# Application manifest (https://developers.opngw.com/developers/applications/manifest)\nversion: {FORMAT}\nname: {name}\ncomponents:\n  {component}:\n    kind: {}\n{source}{rest}",
        kind.as_str()
    ))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawManifest {
    version: Spanned<u64>,
    name: Spanned<String>,
    components: Spanned<BTreeMap<String, Spanned<RawComponent>>>,
    #[serde(default)]
    environments: BTreeMap<String, Spanned<RawEnvironment>>,
    #[serde(default)]
    secrets: BTreeMap<String, Spanned<RawSecret>>,
    #[serde(default)]
    variables: BTreeMap<String, Spanned<RawVariable>>,
    #[serde(default)]
    resources: BTreeMap<String, Spanned<RawResource>>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawResource {
    kind: Spanned<ResourceKind>,
    version: Option<Spanned<String>>,
    provider: Option<Spanned<ResourceProvider>>,
    grants: Option<Spanned<Grants>>,
    owner: Option<Spanned<Owner>>,
    database: Option<Spanned<String>>,
    directory: Option<Spanned<String>>,
    domain: Option<Spanned<String>>,
    component: Option<Spanned<String>>,
    redirect: Option<Spanned<String>>,
    scopes: Option<Spanned<Vec<String>>>,
    organizations: Option<Spanned<SignInOrganizations>>,
    roles: Option<Spanned<Vec<Spanned<RawRole>>>>,
    groups: Option<Spanned<Vec<Spanned<String>>>>,
    attributes: Option<Spanned<Vec<Spanned<RawAttribute>>>>,
    application: Option<Spanned<String>>,
    environment: Option<Spanned<String>>,
    delivery_delay: Option<Spanned<String>>,
    retention: Option<Spanned<String>>,
    workflow: Option<Spanned<String>>,
    class_name: Option<Spanned<String>>,
    storage_class: Option<Spanned<String>>,
    entrypoint: Option<Spanned<String>>,
    branch: Option<Spanned<BranchMode>>,
    binding: Option<Spanned<String>>,
    destination_address: Option<Spanned<String>>,
    allowed_destination_addresses: Option<Spanned<Vec<String>>>,
    allowed_sender_addresses: Option<Spanned<Vec<String>>>,
    extensions: Option<Spanned<Vec<String>>>,
    dimensions: Option<Spanned<u64>>,
    metric: Option<Spanned<VectorMetric>>,
    store: Option<Spanned<String>>,
    metadata_indexes: Option<Spanned<BTreeMap<String, MetadataIndexType>>>,
    changes: Option<Spanned<RawChanges>>,
    origins: Option<Spanned<Vec<String>>>,
    dataset: Option<Spanned<String>>,
}

/// `changes: true` or `changes: { tables, retention }` (ADR-0128 §1).
#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum RawChanges {
    On(bool),
    Settings(Box<RawChangeSettings>),
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawChangeSettings {
    tables: Option<Vec<Spanned<String>>>,
    retention: Option<Spanned<String>>,
    webhooks: Option<Vec<Spanned<RawWebhook>>>,
    realtime: Option<Spanned<RawRealtime>>,
}

/// `changes.realtime: true` or `{ tables, deletes, anon, rules }` (ADR-0170 §6).
#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum RawRealtime {
    On(bool),
    Settings(RawRealtimeSettings),
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRealtimeSettings {
    tables: Option<Vec<Spanned<String>>>,
    deletes: Option<BTreeMap<String, Spanned<String>>>,
    anon: Option<bool>,
    rules: Option<BTreeMap<String, Spanned<RawRealtimeRule>>>,
}

/// A SQLite table's rule: `all`, `{ owner: <column> }` or `{ scope: <scope> }`.
#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum RawRealtimeRule {
    Word(String),
    Settings(RawRealtimeRuleSettings),
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRealtimeRuleSettings {
    owner: Option<String>,
    scope: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawWebhook {
    name: Spanned<String>,
    tables: Option<Vec<Spanned<String>>>,
    events: Option<Vec<Spanned<String>>>,
    queue: Option<Spanned<String>>,
    workflow: Option<Spanned<String>>,
}

/// The sign-in fields of a resource, taken apart from the rest.
struct RawSignIn {
    directory: Option<Spanned<String>>,
    domain: Option<Spanned<String>>,
    component: Option<Spanned<String>>,
    redirect: Option<Spanned<String>>,
    scopes: Option<Spanned<Vec<String>>>,
    organizations: Option<Spanned<SignInOrganizations>>,
    roles: Option<Spanned<Vec<Spanned<RawRole>>>>,
    groups: Option<Spanned<Vec<Spanned<String>>>>,
    attributes: Option<Spanned<Vec<Spanned<RawAttribute>>>>,
}

/// A role in `resources.<r>.roles`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRole {
    name: Spanned<String>,
    description: Option<Spanned<String>>,
    kind: Option<Spanned<DirectoryRoleKind>>,
    permissions: Option<Spanned<Vec<String>>>,
    manage_members: Option<Spanned<bool>>,
}

/// A profile field in `resources.<r>.attributes`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawAttribute {
    key: Spanned<String>,
    label: Spanned<String>,
    kind: Option<Spanned<DirectoryAttributeKind>>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSecret {
    generate: Option<Spanned<Generate>>,
    length: Option<Spanned<u64>>,
    value: Option<Spanned<String>>,
    description: Option<Spanned<String>>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawVariable {
    description: Option<Spanned<String>>,
    default: Option<Spanned<String>>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawComponent {
    kind: Spanned<ComponentKind>,
    preset: Option<Spanned<Preset>>,
    build: Option<Spanned<RawBuild>>,
    image: Option<Spanned<String>>,
    start: Option<Spanned<String>>,
    release: Option<Spanned<RawRelease>>,
    port: Option<Spanned<u64>>,
    protocol: Option<Spanned<Protocol>>,
    replicas: Option<Spanned<u64>>,
    #[serde(default)]
    resources: RawResources,
    health: Option<Spanned<RawHealth>>,
    #[serde(default)]
    volumes: Vec<Spanned<RawVolume>>,
    #[serde(default)]
    env: BTreeMap<String, Spanned<String>>,
    #[serde(default)]
    secrets: BTreeMap<String, Spanned<String>>,
    #[serde(default)]
    depends_on: Vec<Spanned<String>>,
    #[serde(default)]
    routes: Vec<Spanned<RawRoute>>,
    workflow: Option<Spanned<RawWorkflow>>,
    scale_to_zero: Option<Spanned<bool>>,
    isolate: Option<Spanned<RawIsolate>>,
    openapi: Option<Spanned<RawOpenApi>>,
    triggers: Option<Spanned<RawTriggers>>,
    callers: Option<Spanned<Vec<Spanned<String>>>>,
    mtls: Option<Spanned<Mtls>>,
    acme: Option<Spanned<bool>>,
    dev: Option<Spanned<RawDev>>,
    isolation: Option<Spanned<String>>,
}

/// `dev: <command>` or `dev: { command, watch }` (ADR-0124).
#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum RawDev {
    Command(String),
    Settings(RawDevSettings),
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawDevSettings {
    command: String,
    #[serde(default = "default_true")]
    watch: bool,
}

const fn default_true() -> bool {
    true
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawTriggers {
    #[serde(default)]
    cron: Vec<Spanned<String>>,
    #[serde(default)]
    queues: Vec<Spanned<RawConsumer>>,
    /// An `email()` handler (ADR-0111).
    #[serde(default)]
    email: Option<Spanned<bool>>,
}

/// `queues: [jobs]` or `queues: [{ queue: jobs, batch_size: 10, … }]` (ADR-0090).
#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum RawConsumer {
    Queue(String),
    Settings(Box<RawConsumerSettings>),
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawConsumerSettings {
    queue: String,
    batch_size: Option<u64>,
    max_wait: Option<Spanned<String>>,
    retries: Option<u64>,
    retry_delay: Option<Spanned<String>>,
    dead_letter: Option<String>,
    concurrency: Option<u64>,
}

/// `openapi: ./openapi.yaml` or `openapi: { path: …, validation: monitor }`.
#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum RawOpenApi {
    Path(String),
    Settings(RawOpenApiSettings),
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawOpenApiSettings {
    path: String,
    validation: Option<WafMode>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawIsolate {
    main: Option<Spanned<String>>,
    compatibility_date: Spanned<String>,
    #[serde(default)]
    compatibility_flags: Vec<Spanned<String>>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawBuild {
    context: Option<Spanned<String>>,
    dockerfile: Option<Spanned<String>>,
    command: Option<Spanned<String>>,
    #[serde(default)]
    args: BTreeMap<String, Spanned<String>>,
    registry: Option<Spanned<String>>,
    repository: Option<Spanned<String>>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRelease {
    command: Spanned<String>,
    timeout: Option<Spanned<String>>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawResources {
    cpu: Option<Spanned<String>>,
    memory: Option<Spanned<String>>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawHealth {
    path: Spanned<String>,
    interval: Option<Spanned<String>>,
    timeout: Option<Spanned<String>>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawVolume {
    name: Spanned<String>,
    path: Spanned<String>,
    size: Option<Spanned<String>>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRoute {
    host: Spanned<String>,
    prefix: Option<Spanned<String>>,
    access: Spanned<RouteAccess>,
    rate_limits: Option<Spanned<Vec<RateLimit>>>,
    timeout: Option<Spanned<String>>,
    retries: Option<Spanned<u64>>,
    cors: Option<Spanned<CorsConfig>>,
    max_body: Option<Spanned<String>>,
    #[serde(default)]
    websocket: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawWorkflow {
    entry: Option<Spanned<String>>,
    #[serde(default)]
    schedules: Vec<Spanned<String>>,
    #[serde(default)]
    events: Vec<Spanned<String>>,
    #[serde(default)]
    api: bool,
    retries: Option<Spanned<u64>>,
    timeout: Option<Spanned<String>>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawEnvironment {
    branch: Option<Spanned<String>>,
    #[serde(default)]
    pull_requests: bool,
    #[serde(default)]
    components: BTreeMap<String, Spanned<RawOverride>>,
    scale_to_zero: Option<Spanned<RawScaleToZero>>,
    #[serde(default)]
    hosts: BTreeMap<String, Spanned<String>>,
    dns: Option<Spanned<RawEnvironmentDns>>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawEnvironmentDns {
    provider: Option<Spanned<String>>,
    zone: Option<Spanned<String>>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawScaleToZero {
    idle: Option<Spanned<String>>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawOverride {
    replicas: Option<Spanned<u64>>,
    resources: Option<RawResources>,
    #[serde(default)]
    env: BTreeMap<String, Spanned<String>>,
    #[serde(default)]
    secrets: BTreeMap<String, Spanned<String>>,
}

/// Collects problems while converting the raw document.
#[derive(Debug, Default)]
struct Check {
    issues: Vec<Diagnostic>,
    /// Routed host and prefix → component.
    routes: BTreeMap<(String, String), String>,
    /// `${NAME}` in component variables, checked against the declared variables at the end.
    placeholders: Vec<(String, Location, String)>,
    /// Workflows a `kind: workflow` resource binds: code can start them (ADR-0091).
    bound_workflows: BTreeSet<String>,
}

impl Check {
    fn at(&mut self, location: &Location, path: impl Into<String>, message: impl Into<String>) {
        self.issues.push(Diagnostic {
            line: location.line(),
            column: location.column(),
            path: path.into(),
            message: message.into(),
        });
    }

    #[allow(clippy::too_many_lines)] // one step per part of the manifest
    fn manifest(&mut self, raw: RawManifest) -> Manifest {
        if raw.version.value != u64::from(FORMAT) {
            self.at(
                &raw.version.referenced,
                "version",
                format!(
                    "unsupported version {}; this opngw reads version {FORMAT}",
                    raw.version.value
                ),
            );
        }
        if !is_label(&raw.name.value) {
            self.at(&raw.name.referenced, "name", LABEL);
        }
        let mut resources = self.declared_resources(raw.resources, &raw.name.value);
        let mut names: BTreeSet<String> = raw.components.value.keys().cloned().collect();
        if names.is_empty() {
            self.at(
                &raw.components.referenced,
                "components",
                "declare at least one component",
            );
        }
        if names.len() > MAX_COMPONENTS {
            self.at(
                &raw.components.referenced,
                "components",
                format!("at most {MAX_COMPONENTS} components"),
            );
        }
        // Components may depend on a PostgreSQL resource, which runs as a component of its name.
        names.extend(
            resources
                .iter()
                .filter(|(_, spec)| spec.runs_postgres())
                .map(|(name, _)| name.clone()),
        );
        let components: Vec<Component> = raw
            .components
            .value
            .into_iter()
            .map(|(name, component)| self.component(name, component, &names))
            .collect();
        self.cycles(&components, &raw.components.referenced);
        let environments = self.environments(raw.environments, &components);
        self.sign_in_component(&mut resources, &components, &raw.components.referenced);
        self.queue_consumers(&resources, &components, &raw.components.referenced);
        self.webhook_targets(&resources, &components, &raw.components.referenced);
        self.component_targets(&resources, &components, &raw.components.referenced);
        let mut variables = self.declared_variables(raw.variables);
        self.external_variables(&resources, &mut variables, &raw.components.referenced);
        let mut components = components;
        for (name, spec) in &resources {
            if spec.is_binding() && components.iter().any(|c| &c.name == name) {
                self.at(
                    &raw.components.referenced,
                    format!("resources.{name}"),
                    "a component has the same name (the binding is reachable under it)",
                );
                continue;
            }
            if !spec.runs_postgres() {
                continue;
            }
            if components.iter().any(|c| &c.name == name) {
                self.at(
                    &raw.components.referenced,
                    format!("resources.{name}"),
                    "a component has the same name (the database is reachable under it)",
                );
                continue;
            }
            components.push(postgres_component(
                &raw.name.value,
                name,
                spec.version.as_deref().unwrap_or(POSTGRES_DEFAULT),
                (spec.grants, spec.owner),
                (
                    &instance_extensions(&resources, name),
                    spec.changes.as_ref().is_some_and(|c| c.realtime.is_some()),
                ),
            ));
        }
        let provided = (provided_variables(&resources), provided_secrets(&resources));
        let mut secrets =
            self.declared_secrets(raw.secrets, &variables, (&provided.0, &provided.1));
        external_secrets(&resources, &mut secrets);
        for (name, at, path) in std::mem::take(&mut self.placeholders) {
            if !variables.contains_key(&name)
                && !BUILTIN_VARIABLES.contains(&name.as_str())
                && !provided.0.contains(&name)
                && !name
                    .strip_prefix(IMAGE_VARIABLE_PREFIX)
                    .is_some_and(|c| components.iter().any(|k| k.name == c))
            {
                self.at(
                    &at,
                    path,
                    format!("${{{name}}} is not declared under variables or resources"),
                );
            }
        }
        Manifest {
            name: raw.name.value,
            components,
            environments,
            secrets,
            variables,
            resources,
        }
    }

    #[allow(clippy::too_many_lines)] // one check per field
    fn declared_resources(
        &mut self,
        raw: BTreeMap<String, Spanned<RawResource>>,
        application: &str,
    ) -> BTreeMap<String, ResourceSpec> {
        if raw.len() > MAX_RESOURCES
            && let Some(first) = raw.values().next()
        {
            self.at(
                &first.referenced,
                "resources",
                format!("at most {MAX_RESOURCES} resources"),
            );
        }
        // Vector indexes and their stores, resolved once every resource is known.
        let mut stores: Vec<(String, String, Location)> = Vec::new();
        // Management access resources and the sign-in resources they name (ADR-0138).
        let mut directories: Vec<(String, String, Location)> = Vec::new();
        let resources = raw
            .into_iter()
            .map(|(name, resource)| {
                // Short labels, so that the bucket name built from it stays readable.
                if !is_label(&name) || name.len() > 32 {
                    self.at(
                        &resource.referenced,
                        format!("resources.{name}"),
                        "use lower-case letters, digits and '-' (1–32, starting with a letter)",
                    );
                } else if name.starts_with(RESERVED_PREFIX) {
                    self.at(
                        &resource.referenced,
                        format!("resources.{name}"),
                        "names starting with opngw are reserved",
                    );
                }
                let kind = resource.value.kind.value;
                let provider_at = resource.value.provider.as_ref().map(|p| p.referenced);
                let provider = resource.value.provider.map_or_else(
                    ResourceProvider::default,
                    |p| {
                        let refused = match (kind, p.value) {
                            (ResourceKind::Sqlite, ResourceProvider::External) => Some(
                                "SQLite databases are always opngw's; use postgres or mysql for an \
                             external database",
                            ),
                            (
                                ResourceKind::Kv
                                | ResourceKind::Queue
                                | ResourceKind::Workflow
                                | ResourceKind::DurableObject
                                | ResourceKind::Email
                                | ResourceKind::Vectorize
                                | ResourceKind::Browser
                                | ResourceKind::Images
                                | ResourceKind::Stream
                                | ResourceKind::Media
                                | ResourceKind::Realtime
                                | ResourceKind::AnalyticsEngine
                                | ResourceKind::ManagementAccess,
                                ResourceProvider::External,
                            ) => Some(
                                "KV namespaces, queues, workflows, Durable Objects, email \
                                 bindings, vector indexes, browsers, images, Stream, media, \
                                 Analytics Engine datasets and management access are always \
                                 opngw's",
                            ),
                            _ => None,
                        };
                        if let Some(message) = refused {
                            self.at(&p.referenced, format!("resources.{name}.provider"), message);
                        }
                        p.value
                    },
                );
                if kind == ResourceKind::Mysql && provider == ResourceProvider::Opngw {
                    self.at(
                        &resource.referenced,
                        format!("resources.{name}.provider"),
                        "opngw runs no MySQL; use provider: external",
                    );
                }
                let database = self.standalone_database(
                    &name,
                    kind,
                    provider,
                    resource.value.database,
                    (
                        resource.value.version.as_ref().map(|v| v.referenced),
                        resource.value.grants.as_ref().map(|g| g.referenced),
                        resource.value.owner.as_ref().map(|o| o.referenced),
                    ),
                );
                let version = if database.is_some() {
                    None
                } else {
                    self.resource_version(&name, kind, provider, resource.value.version)
                };
                let grants = resource.value.grants.map_or(Grants::Default, |g| {
                    if kind != ResourceKind::Postgres || provider != ResourceProvider::Opngw {
                        self.at(
                            &g.referenced,
                            format!("resources.{name}.grants"),
                            "only PostgreSQL resources that opngw runs have grants",
                        );
                    }
                    g.value
                });
                let owner = resource.value.owner.map_or(Owner::Default, |o| {
                    if kind != ResourceKind::Postgres || provider != ResourceProvider::Opngw {
                        self.at(
                            &o.referenced,
                            format!("resources.{name}.owner"),
                            "only PostgreSQL resources that opngw runs have an owner role",
                        );
                    }
                    o.value
                });
                let (service_component, object_component, sign_in_component) = match kind {
                    ResourceKind::Service => (resource.value.component, None, None),
                    ResourceKind::DurableObject => (None, resource.value.component, None),
                    _ => (None, None, resource.value.component),
                };
                // A Durable Object namespace names `application` when it took over another
                // application's storage (ADR-0134 §2).
                let (service_application, object_application) = match kind {
                    ResourceKind::DurableObject => (None, resource.value.application),
                    _ => (resource.value.application, None),
                };
                let durable_object = self.durable_object(
                    &name,
                    kind,
                    [
                        resource.value.class_name,
                        object_component,
                        resource.value.storage_class,
                        object_application,
                    ],
                    &resource.referenced,
                );
                let mut service = self.service_target(
                    &name,
                    (kind, provider_at),
                    [
                        service_application,
                        service_component,
                        resource.value.environment,
                    ],
                    &resource.referenced,
                );
                if let Some(entrypoint) = resource.value.entrypoint {
                    let path = format!("resources.{name}.entrypoint");
                    if kind != ResourceKind::Service {
                        self.at(&entrypoint.referenced, path, "only service resources (kind: service) have it");
                    } else if !is_class_name(&entrypoint.value)
                        || entrypoint.value.len() > 128
                        || entrypoint.value == "default"
                    {
                        self.at(
                            &entrypoint.referenced,
                            path,
                            "an entrypoint is the name of an exported class (a JavaScript identifier of at most 128 characters)",
                        );
                    } else if let Some(service) = service.as_mut() {
                        service.entrypoint = Some(entrypoint.value);
                    }
                }
                // A management access resource names its directory and scopes with the fields of
                // a sign-in resource (ADR-0138).
                let (directory, scopes, management) = if kind == ResourceKind::ManagementAccess {
                    let management = self.management_access(
                        &name,
                        resource.value.directory,
                        resource.value.scopes,
                        &resource.referenced,
                    );
                    (None, None, management)
                } else {
                    (resource.value.directory, resource.value.scopes, None)
                };
                let raw = RawSignIn {
                    directory,
                    domain: resource.value.domain,
                    component: sign_in_component,
                    redirect: resource.value.redirect,
                    scopes,
                    organizations: resource.value.organizations,
                    roles: resource.value.roles,
                    groups: resource.value.groups,
                    attributes: resource.value.attributes,
                };
                let sign_in = self.sign_in(&name, kind, (provider, provider_at), raw, application);
                let queue = self.queue_settings(
                    &name,
                    kind,
                    resource.value.delivery_delay.as_ref(),
                    resource.value.retention.as_ref(),
                );
                let workflow = self.workflow_target(
                    &name,
                    kind,
                    resource.value.workflow,
                    &resource.referenced,
                );
                let email = self.email_policy(
                    &name,
                    kind,
                    [
                        resource
                            .value
                            .destination_address
                            .map(|d| Spanned::new(vec![d.value], d.referenced, d.defined)),
                        resource.value.allowed_destination_addresses,
                        resource.value.allowed_sender_addresses,
                    ],
                );
                let branch = resource.value.branch.and_then(|b| {
                    let own = provider == ResourceProvider::Opngw
                        && !(kind == ResourceKind::Postgres && database.is_some());
                    let allowed = BranchMode::allowed(kind);
                    if !own || allowed.is_empty() {
                        self.at(
                            &b.referenced,
                            format!("resources.{name}.branch"),
                            "only SQLite databases, PostgreSQL instances opngw runs for the \
                             environment, buckets and sign-in resources are branched for previews",
                        );
                        return None;
                    }
                    if !allowed.contains(&b.value) {
                        let names: Vec<&str> = allowed.iter().map(|m| m.as_str()).collect();
                        self.at(
                            &b.referenced,
                            format!("resources.{name}.branch"),
                            format!(
                                "a {} resource branches as {} in previews",
                                format!("{kind:?}").to_lowercase(),
                                names.join(" or ")
                            ),
                        );
                        return None;
                    }
                    Some(b.value)
                });
                let binding = resource.value.binding.and_then(|b| {
                    let refused = if matches!(kind, ResourceKind::Oidc | ResourceKind::Mysql)
                        || provider == ResourceProvider::External
                    {
                        Some("only resources isolates reach as bindings have a binding name")
                    } else if !is_class_name(&b.value) || b.value.len() > 128 {
                        Some("a binding name is a JavaScript identifier of at most 128 characters")
                    } else if b.value.starts_with("OPNGW") {
                        Some("binding names starting with OPNGW are reserved")
                    } else {
                        None
                    };
                    if let Some(message) = refused {
                        self.at(&b.referenced, format!("resources.{name}.binding"), message);
                        return None;
                    }
                    Some(b)
                });
                let extensions = self.postgres_extensions(
                    &name,
                    kind == ResourceKind::Postgres
                        && provider == ResourceProvider::Opngw
                        && database.is_none(),
                    resource.value.extensions,
                );
                let vectorize = self.vectorize_index(
                    &name,
                    kind,
                    (resource.value.dimensions, resource.value.metric),
                    resource.value.store,
                    resource.value.metadata_indexes,
                );
                let changes = self.change_stream(
                    &name,
                    kind == ResourceKind::Sqlite
                        || (kind == ResourceKind::Postgres
                            && provider == ResourceProvider::Opngw
                            && database.is_none()),
                    kind,
                    resource.value.changes,
                );
                if let Some(index) = &vectorize {
                    stores.push((name.clone(), index.store.clone(), resource.referenced));
                }
                let origins = self.image_origins(&name, kind, resource.value.origins);
                let dataset = self.analytics_dataset(&name, kind, resource.value.dataset);
                if let Some(m) = &management {
                    directories.push((name.clone(), m.directory.clone(), resource.referenced));
                }
                (
                    name,
                    ResourceSpec {
                        kind,
                        version,
                        provider,
                        grants,
                        owner,
                        sign_in,
                        database,
                        service,
                        queue,
                        workflow,
                        durable_object,
                        branch,
                        binding: None,
                        email,
                        extensions,
                        vectorize,
                        changes,
                        origins,
                        management,
                        dataset,
                    },
                    binding,
                )
            })
            .collect::<Vec<_>>();
        // A binding name is a name in `env`: one resource per name.
        let mut taken: BTreeMap<String, String> = BTreeMap::new();
        let resources = resources
            .into_iter()
            .map(|(name, mut spec, binding)| {
                if let Some(b) = binding {
                    if let Some(other) = taken.get(&b.value) {
                        self.at(
                            &b.referenced,
                            format!("resources.{name}.binding"),
                            format!("binding name {} is taken by resources.{other}", b.value),
                        );
                    } else {
                        taken.insert(b.value.clone(), name.clone());
                        spec.binding = Some(b.value);
                    }
                }
                (name, spec)
            })
            .collect::<BTreeMap<_, _>>();
        // A workflow binding or a database webhook (ADR-0128 §6) starts the workflow.
        self.bound_workflows = resources
            .values()
            .filter_map(|spec| spec.workflow.clone())
            .chain(
                resources
                    .values()
                    .filter_map(|spec| spec.changes.as_ref())
                    .flat_map(|c| &c.webhooks)
                    .filter_map(|w| match &w.target {
                        WebhookTarget::Workflow(name) => Some(name.clone()),
                        WebhookTarget::Queue(_) => None,
                    }),
            )
            .collect();
        for (name, directory, at) in directories {
            if !resources
                .get(&directory)
                .is_some_and(|r| r.kind == ResourceKind::Oidc)
            {
                self.at(
                    &at,
                    format!("resources.{name}.directory"),
                    format!(
                        "{directory} is not a sign-in resource (kind: oidc) of this manifest; \
                         management access is limited to the user directory of one"
                    ),
                );
            }
        }
        self.vector_stores(resources, stores)
    }

    /// The `changes` of a resource (ADR-0128 §1): only on SQLite resources and PostgreSQL
    /// resources opngw runs; `true` takes the defaults, `false` is none.
    fn change_stream(
        &mut self,
        name: &str,
        allowed: bool,
        kind: ResourceKind,
        raw: Option<Spanned<RawChanges>>,
    ) -> Option<ChangeStream> {
        let raw = raw?;
        let path = format!("resources.{name}.changes");
        if !allowed {
            self.at(
                &raw.referenced,
                path,
                "only SQLite resources and PostgreSQL resources that opngw runs for the \
                 environment have change streams",
            );
            return None;
        }
        let settings = match raw.value {
            RawChanges::On(false) => return None,
            RawChanges::On(true) => return Some(ChangeStream::default()),
            RawChanges::Settings(settings) => *settings,
        };
        let retention_seconds = self.duration(
            settings.retention.as_ref(),
            &format!("{path}.retention"),
            CHANGES_RETENTION,
            CHANGES_MIN_RETENTION..=CHANGES_MAX_RETENTION,
        );
        let mut tables: Vec<String> = Vec::new();
        let raw_tables = settings.tables.unwrap_or_default();
        if raw_tables.len() > CHANGES_MAX_TABLES {
            self.at(
                &raw.referenced,
                format!("{path}.tables"),
                format!("at most {CHANGES_MAX_TABLES} tables"),
            );
        }
        for (i, table) in raw_tables.into_iter().enumerate() {
            let Some(qualified) = change_table(kind, &table.value) else {
                self.at(
                    &table.referenced,
                    format!("{path}.tables[{i}]"),
                    if kind == ResourceKind::Postgres {
                        "a table is `table` or `schema.table` (1–63 characters each, no quotes)"
                    } else {
                        "a table name has 1–128 characters and no quotes"
                    },
                );
                continue;
            };
            if tables.contains(&qualified) {
                self.at(
                    &table.referenced,
                    format!("{path}.tables[{i}]"),
                    "the table is listed twice",
                );
                continue;
            }
            tables.push(qualified);
        }
        let webhooks = self.database_webhooks(
            &path,
            kind,
            &tables,
            (&raw.referenced, settings.webhooks.unwrap_or_default()),
        );
        let realtime = settings
            .realtime
            .and_then(|r| self.realtime_changes(&path, kind, &tables, r));
        Some(ChangeStream {
            tables,
            retention_seconds,
            webhooks,
            realtime,
        })
    }

    /// SQLite has no row-level security (ADR-0170 §2): its realtime tables are named and each has
    /// a rule. False when no table is named (realtime is then off).
    fn sqlite_realtime_rules(
        &mut self,
        path: &str,
        at: &Location,
        tables: &[String],
        rules: &BTreeMap<String, RealtimeRule>,
    ) -> bool {
        if tables.is_empty() {
            self.at(
                at,
                path,
                "SQLite has no row-level security: name the realtime tables (realtime.tables \
                 or changes.tables) and give each a rule",
            );
            return false;
        }
        for t in tables.iter().filter(|t| !rules.contains_key(*t)) {
            self.at(
                at,
                format!("{path}.rules"),
                format!(
                    "{t} needs a rule (all, {{ owner: <column> }} or {{ scope: <scope> }}): \
                     SQLite has no row-level security"
                ),
            );
        }
        true
    }

    /// A table named under `realtime.deletes` or `realtime.rules`, as the stream names it; it
    /// must be a realtime table.
    fn realtime_key(
        &mut self,
        kind: ResourceKind,
        (key, at): (&str, &Location),
        table: &str,
        realtime_table: &dyn Fn(&str) -> bool,
    ) -> Option<String> {
        let Some(t) = change_table(kind, table) else {
            self.at(at, key.to_owned(), "not a table name");
            return None;
        };
        if !realtime_table(&t) {
            self.at(at, key.to_owned(), format!("{t} is not a realtime table"));
            return None;
        }
        Some(t)
    }

    /// `changes.realtime` (ADR-0170 §6): its tables are captured tables; SQLite needs a rule per
    /// realtime table (it has no row-level security), PostgreSQL takes none (its policies
    /// decide). `deletes` keeps only explicit overrides; the default follows the table's RLS.
    fn realtime_changes(
        &mut self,
        path: &str,
        kind: ResourceKind,
        captured: &[String],
        raw: Spanned<RawRealtime>,
    ) -> Option<RealtimeChanges> {
        let path = format!("{path}.realtime");
        let at = raw.referenced;
        let settings = match raw.value {
            RawRealtime::On(false) => return None,
            RawRealtime::On(true) => RawRealtimeSettings {
                tables: None,
                deletes: None,
                anon: None,
                rules: None,
            },
            RawRealtime::Settings(settings) => settings,
        };
        let mut tables: Vec<String> = Vec::new();
        for (i, table) in settings.tables.unwrap_or_default().into_iter().enumerate() {
            match change_table(kind, &table.value) {
                Some(t) if !captured.is_empty() && !captured.contains(&t) => self.at(
                    &table.referenced,
                    format!("{path}.tables[{i}]"),
                    format!("{t} is not in changes.tables"),
                ),
                Some(t) if !tables.contains(&t) => tables.push(t),
                Some(_) => self.at(
                    &table.referenced,
                    format!("{path}.tables[{i}]"),
                    "the table is listed twice",
                ),
                None => self.at(
                    &table.referenced,
                    format!("{path}.tables[{i}]"),
                    "not a table name",
                ),
            }
        }
        let effective: &[String] = if tables.is_empty() { captured } else { &tables };
        // A table named under `deletes` or `rules` must be a realtime table.
        let realtime_table = |t: &str| effective.is_empty() || effective.iter().any(|e| e == t);
        let mut deletes = BTreeMap::new();
        for (table, mode) in settings.deletes.unwrap_or_default() {
            let key = format!("{path}.deletes.{table}");
            let Some(t) =
                self.realtime_key(kind, (&key, &mode.referenced), &table, &realtime_table)
            else {
                continue;
            };
            match mode.value.as_str() {
                "keys" => deletes.insert(t, RealtimeDeletes::Keys),
                "none" => deletes.insert(t, RealtimeDeletes::None),
                _ => {
                    self.at(&mode.referenced, key, "keys or none");
                    continue;
                }
            };
        }
        let mut rules = BTreeMap::new();
        let raw_rules = settings.rules.unwrap_or_default();
        if kind == ResourceKind::Postgres && !raw_rules.is_empty() {
            self.at(
                &at,
                format!("{path}.rules"),
                "PostgreSQL tables are checked by their row-level security policies; rules are \
                 for SQLite only",
            );
        } else {
            for (table, rule) in raw_rules {
                let key = format!("{path}.rules.{table}");
                let Some(t) =
                    self.realtime_key(kind, (&key, &rule.referenced), &table, &realtime_table)
                else {
                    continue;
                };
                let parsed = realtime_rule(rule.value);
                match parsed {
                    Some(r) => {
                        rules.insert(t, r);
                    }
                    None => self.at(
                        &rule.referenced,
                        key,
                        "all, { owner: <column> } or { scope: <scope> }",
                    ),
                }
            }
        }
        if kind == ResourceKind::Sqlite
            && !self.sqlite_realtime_rules(&path, &at, effective, &rules)
        {
            return None;
        }
        Some(RealtimeChanges {
            tables,
            deletes,
            anon: settings.anon.unwrap_or(false),
            rules,
        })
    }

    /// The webhooks of a change stream (ADR-0128 §6); their targets are checked against the
    /// manifest's queues and workflows in [`Check::webhook_targets`].
    fn database_webhooks(
        &mut self,
        path: &str,
        kind: ResourceKind,
        captured: &[String],
        (at, raw): (&Location, Vec<Spanned<RawWebhook>>),
    ) -> Vec<DatabaseWebhook> {
        if raw.len() > CHANGES_MAX_WEBHOOKS {
            self.at(
                at,
                format!("{path}.webhooks"),
                format!("at most {CHANGES_MAX_WEBHOOKS} webhooks"),
            );
        }
        let mut out: Vec<DatabaseWebhook> = Vec::new();
        for (i, webhook) in raw.into_iter().enumerate() {
            let path = format!("{path}.webhooks[{i}]");
            let w = webhook.value;
            let name = w.name.value;
            let valid_name = !name.is_empty()
                && name.len() <= 40
                && name.starts_with(|c: char| c.is_ascii_lowercase())
                && name
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-');
            if !valid_name {
                self.at(
                    &w.name.referenced,
                    format!("{path}.name"),
                    "use lower-case letters, digits and '-' (1–40, starting with a letter)",
                );
                continue;
            }
            if out.iter().any(|o| o.name == name) {
                self.at(
                    &w.name.referenced,
                    format!("{path}.name"),
                    "the name is taken",
                );
                continue;
            }
            let mut tables = Vec::new();
            for (j, table) in w.tables.unwrap_or_default().into_iter().enumerate() {
                match change_table(kind, &table.value) {
                    Some(t) if !captured.is_empty() && !captured.contains(&t) => self.at(
                        &table.referenced,
                        format!("{path}.tables[{j}]"),
                        format!("{t} is not in changes.tables"),
                    ),
                    Some(t) if !tables.contains(&t) => tables.push(t),
                    Some(_) => {}
                    None => self.at(
                        &table.referenced,
                        format!("{path}.tables[{j}]"),
                        "not a table name",
                    ),
                }
            }
            let mut events = Vec::new();
            for (j, event) in w.events.unwrap_or_default().into_iter().enumerate() {
                let e = event.value.to_ascii_lowercase();
                if !CHANGE_EVENTS.contains(&e.as_str()) {
                    self.at(
                        &event.referenced,
                        format!("{path}.events[{j}]"),
                        "insert, update, delete or truncate",
                    );
                } else if e == "truncate" && kind != ResourceKind::Postgres {
                    self.at(
                        &event.referenced,
                        format!("{path}.events[{j}]"),
                        "only PostgreSQL streams have truncate events",
                    );
                } else if !events.contains(&e) {
                    events.push(e);
                }
            }
            let target = match (w.queue, w.workflow) {
                (Some(queue), None) => WebhookTarget::Queue(queue.value),
                (None, Some(workflow)) => WebhookTarget::Workflow(workflow.value),
                _ => {
                    self.at(&webhook.referenced, path, "give either queue or workflow");
                    continue;
                }
            };
            out.push(DatabaseWebhook {
                name,
                tables,
                events,
                target,
            });
        }
        out
    }

    /// Webhook targets name a queue resource or a workflow component of the manifest.
    fn webhook_targets(
        &mut self,
        resources: &BTreeMap<String, ResourceSpec>,
        components: &[Component],
        at: &Location,
    ) {
        for (name, spec) in resources {
            let Some(changes) = &spec.changes else {
                continue;
            };
            for (i, webhook) in changes.webhooks.iter().enumerate() {
                let path = format!("resources.{name}.changes.webhooks[{i}]");
                match &webhook.target {
                    WebhookTarget::Queue(queue)
                        if !resources
                            .get(queue)
                            .is_some_and(|s| s.kind == ResourceKind::Queue) =>
                    {
                        self.at(
                            at,
                            format!("{path}.queue"),
                            format!(
                                "{queue} is not a queue resource (kind: queue) of this manifest"
                            ),
                        );
                    }
                    WebhookTarget::Workflow(workflow)
                        if !components
                            .iter()
                            .any(|c| &c.name == workflow && c.kind == ComponentKind::Workflow) =>
                    {
                        self.at(
                            at,
                            format!("{path}.workflow"),
                            format!("{workflow} is not a workflow component (kind: workflow) of this manifest"),
                        );
                    }
                    _ => {}
                }
            }
        }
    }

    /// The `extensions` of a resource (ADR-0126 §2): only on PostgreSQL resources opngw runs,
    /// each from [`POSTGRES_EXTENSIONS`] and at most once.
    /// The remote origins of a `kind: images` resource (ADR-0131 §3): host names, optionally
    /// with a leading `*.`, lower case, without scheme or path.
    /// The scopes and directory of a `kind: management_access` resource (ADR-0138 §1); whether
    /// the directory is a sign-in resource is checked once every resource is known.
    fn management_access(
        &mut self,
        name: &str,
        directory: Option<Spanned<String>>,
        scopes: Option<Spanned<Vec<String>>>,
        at: &Location,
    ) -> Option<ManagementAccess> {
        let path = |field: &str| format!("resources.{name}.{field}");
        let Some(directory) = directory else {
            self.at(
                at,
                path("directory"),
                "management access names the sign-in resource (kind: oidc) whose user directory \
                 it reaches",
            );
            return None;
        };
        let Some(scopes) = scopes else {
            self.at(
                at,
                path("scopes"),
                format!(
                    "management access needs scopes: {}",
                    MANAGEMENT_SCOPES.join(", ")
                ),
            );
            return None;
        };
        let mut out: Vec<String> = Vec::new();
        for scope in &scopes.value {
            if !MANAGEMENT_SCOPES.contains(&scope.as_str()) {
                self.at(
                    &scopes.referenced,
                    path("scopes"),
                    format!(
                        "{scope} is not a scope of management access ({})",
                        MANAGEMENT_SCOPES.join(", ")
                    ),
                );
            } else if !out.contains(scope) {
                out.push(scope.clone());
            }
        }
        if out.is_empty() {
            if scopes.value.is_empty() {
                self.at(&scopes.referenced, path("scopes"), "at least one scope");
            }
            return None;
        }
        out.sort();
        Some(ManagementAccess {
            scopes: out,
            directory: directory.value.trim().to_owned(),
        })
    }

    /// The dataset of a `kind: analytics_engine` resource (ADR-0140 §2).
    fn analytics_dataset(
        &mut self,
        name: &str,
        kind: ResourceKind,
        dataset: Option<Spanned<String>>,
    ) -> Option<String> {
        let path = format!("resources.{name}.dataset");
        // Resource names are slugs, which are dataset names too.
        let dataset = dataset?;
        if kind != ResourceKind::AnalyticsEngine {
            self.at(
                &dataset.referenced,
                path,
                "only Analytics Engine resources (kind: analytics_engine) have a dataset",
            );
            return None;
        }
        if !is_dataset_name(&dataset.value) {
            self.at(
                &dataset.referenced,
                path,
                "a dataset name is 1–64 letters, digits, _ and -",
            );
            return None;
        }
        Some(dataset.value)
    }

    fn image_origins(
        &mut self,
        name: &str,
        kind: ResourceKind,
        origins: Option<Spanned<Vec<String>>>,
    ) -> Vec<String> {
        let Some(origins) = origins else {
            return Vec::new();
        };
        let path = format!("resources.{name}.origins");
        if kind != ResourceKind::Images {
            self.at(
                &origins.referenced,
                path,
                "only images resources have origins",
            );
            return Vec::new();
        }
        let mut out: Vec<String> = Vec::new();
        for origin in origins.value {
            let host = origin.strip_prefix("*.").unwrap_or(&origin);
            let valid = !host.is_empty()
                && host.len() <= 253
                && host.contains('.')
                && host.split('.').all(|label| {
                    !label.is_empty()
                        && label.len() <= 63
                        && label
                            .bytes()
                            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
                });
            if !valid {
                self.at(
                    &origins.referenced,
                    &path,
                    format!(
                        "{origin} is not a host name (lower case, like images.example.com or \
                         *.example.com, without scheme or path)"
                    ),
                );
            } else if !out.contains(&origin) {
                out.push(origin);
            }
        }
        out
    }

    fn postgres_extensions(
        &mut self,
        name: &str,
        runs_postgres: bool,
        extensions: Option<Spanned<Vec<String>>>,
    ) -> Vec<String> {
        let Some(extensions) = extensions else {
            return Vec::new();
        };
        let path = format!("resources.{name}.extensions");
        if !runs_postgres {
            self.at(
                &extensions.referenced,
                path,
                "only PostgreSQL resources that opngw runs for the environment have extensions",
            );
            return Vec::new();
        }
        let mut out: Vec<String> = Vec::new();
        for extension in extensions.value {
            if out.contains(&extension) {
                self.at(
                    &extensions.referenced,
                    &path,
                    format!("{extension} is listed twice"),
                );
            } else if POSTGRES_EXTENSIONS.contains(&extension.as_str()) {
                out.push(extension);
            } else {
                let hint = if extension == "pgvector" {
                    " (pgvector's extension is called vector)"
                } else {
                    ""
                };
                self.at(
                    &extensions.referenced,
                    &path,
                    format!(
                        "{extension} is not an extension opngw installs{hint}; allowed: {}",
                        POSTGRES_EXTENSIONS.join(", ")
                    ),
                );
            }
        }
        out
    }

    /// The index of a `kind: vectorize` resource (ADR-0126 §4); its fields are refused on other
    /// kinds. The store is resolved once every resource is known ([`Check::vector_stores`]).
    fn vectorize_index(
        &mut self,
        name: &str,
        kind: ResourceKind,
        (dimensions, metric): (Option<Spanned<u64>>, Option<Spanned<VectorMetric>>),
        store: Option<Spanned<String>>,
        metadata_indexes: Option<Spanned<BTreeMap<String, MetadataIndexType>>>,
    ) -> Option<VectorizeIndex> {
        let path = |field: &str| format!("resources.{name}.{field}");
        if kind != ResourceKind::Vectorize {
            let fields = [
                ("dimensions", dimensions.map(|d| d.referenced)),
                ("metric", metric.map(|m| m.referenced)),
                ("store", store.map(|s| s.referenced)),
                ("metadata_indexes", metadata_indexes.map(|m| m.referenced)),
            ];
            for (field, at) in fields {
                if let Some(at) = at {
                    self.at(
                        &at,
                        path(field),
                        "only vector indexes (kind: vectorize) have it",
                    );
                }
            }
            return None;
        }
        let dimensions = dimensions.and_then(|d| match u32::try_from(d.value) {
            Ok(n) if (1..=VECTORIZE_MAX_DIMENSIONS).contains(&n) => Some(n),
            _ => {
                self.at(
                    &d.referenced,
                    path("dimensions"),
                    format!("1–{VECTORIZE_MAX_DIMENSIONS} dimensions"),
                );
                None
            }
        });
        let mut indexes = BTreeMap::new();
        if let Some(m) = metadata_indexes {
            if m.value.len() > VECTORIZE_MAX_METADATA_INDEXES {
                self.at(
                    &m.referenced,
                    path("metadata_indexes"),
                    format!("at most {VECTORIZE_MAX_METADATA_INDEXES} metadata indexes"),
                );
            }
            for (property, kind) in m.value {
                if property.is_empty()
                    || property.len() > 512
                    || property.starts_with('$')
                    || property.contains(['"', '|'])
                {
                    self.at(
                        &m.referenced,
                        path("metadata_indexes"),
                        format!(
                            "{property:?}: a property path is 1–512 characters, without \" or | \
                             and not starting with $"
                        ),
                    );
                } else {
                    indexes.insert(property, kind);
                }
            }
        }
        Some(VectorizeIndex {
            store: store.map_or_default(|s| s.value),
            dimensions,
            metric: metric.map_or_default(|m| m.value),
            metadata_indexes: indexes,
        })
    }

    /// Resolves the store of every vector index: the named PostgreSQL resource, or the only one
    /// opngw runs for the application (ADR-0126 §4).
    fn vector_stores(
        &mut self,
        mut resources: BTreeMap<String, ResourceSpec>,
        stores: Vec<(String, String, Location)>,
    ) -> BTreeMap<String, ResourceSpec> {
        let instances: Vec<String> = resources
            .iter()
            .filter(|(_, spec)| spec.runs_postgres())
            .map(|(name, _)| name.clone())
            .collect();
        for (name, store, at) in stores {
            let path = format!("resources.{name}.store");
            let resolved = if store.is_empty() {
                match instances.as_slice() {
                    [only] => Some(only.clone()),
                    [] => {
                        self.at(
                            &at,
                            path,
                            "a vector index is stored in a PostgreSQL resource of the application \
                             (kind: postgres, run by opngw); add one",
                        );
                        None
                    }
                    _ => {
                        self.at(
                            &at,
                            path,
                            format!(
                                "name the PostgreSQL resource that stores the index ({})",
                                instances.join(", ")
                            ),
                        );
                        None
                    }
                }
            } else if instances.contains(&store) {
                Some(store)
            } else {
                self.at(
                    &at,
                    path,
                    format!("{store} is no PostgreSQL resource opngw runs for the application"),
                );
                None
            };
            if let (Some(store), Some(index)) = (
                resolved,
                resources.get_mut(&name).and_then(|s| s.vectorize.as_mut()),
            ) {
                index.store = store;
            }
        }
        resources
    }

    /// The class of a `kind: durable_object` resource (ADR-0091); `class_name` is refused on
    /// other kinds.
    fn durable_object(
        &mut self,
        name: &str,
        kind: ResourceKind,
        [class_name, component, storage_class, application]: [Option<Spanned<String>>; 4],
        at: &Location,
    ) -> Option<DurableObjectClass> {
        let path = |field: &str| format!("resources.{name}.{field}");
        if kind != ResourceKind::DurableObject {
            if let Some(storage_class) = storage_class {
                self.at(
                    &storage_class.referenced,
                    path("storage_class"),
                    "only Durable Object namespaces (kind: durable_object) have it",
                );
            }
            if let Some(class_name) = class_name {
                self.at(
                    &class_name.referenced,
                    path("class_name"),
                    "only Durable Object namespaces (kind: durable_object) have it",
                );
            }
            return None;
        }
        let class_name = match class_name {
            Some(c) if is_class_name(&c.value) => Some(c.value),
            Some(c) => {
                self.at(
                    &c.referenced,
                    path("class_name"),
                    format!("a class name (letters, digits, _ and $, not starting with a digit; at most {MAX_CLASS_NAME})"),
                );
                None
            }
            None => {
                self.at(
                    at,
                    path("class_name"),
                    "required: the class the component exports",
                );
                None
            }
        };
        let component = match component {
            Some(c) if is_label(&c.value) => Some(c.value),
            Some(c) => {
                self.at(&c.referenced, path("component"), LABEL);
                None
            }
            None => {
                self.at(
                    at,
                    path("component"),
                    "required: the component that defines the class (kind: isolate, or api, \
                     application or worker with an HTTP port)",
                );
                None
            }
        };
        let storage_class = match storage_class {
            Some(c) if is_class_name(&c.value) => Some(c.value),
            Some(c) => {
                self.at(
                    &c.referenced,
                    path("storage_class"),
                    format!("a class name (letters, digits, _ and $, not starting with a digit; at most {MAX_CLASS_NAME})"),
                );
                None
            }
            None => None,
        };
        let application = match application {
            Some(a) if is_label(&a.value) => Some(a.value),
            Some(a) => {
                self.at(&a.referenced, path("application"), LABEL);
                None
            }
            None => None,
        };
        Some(DurableObjectClass {
            class_name: class_name?,
            component: component?,
            storage_class,
            application,
            storage_key: None,
        })
    }

    /// The limits of a `kind: email` resource (ADR-0108 §8); the fields are refused on other
    /// kinds. `[destination_address (as a list of one), allowed_destination_addresses,
    /// allowed_sender_addresses]`.
    fn email_policy(
        &mut self,
        name: &str,
        kind: ResourceKind,
        [fixed, destinations, senders]: [Option<Spanned<Vec<String>>>; 3],
    ) -> Option<EmailPolicy> {
        let fields = [
            ("destination_address", fixed),
            ("allowed_destination_addresses", destinations),
            ("allowed_sender_addresses", senders),
        ];
        if kind != ResourceKind::Email {
            for (field, value) in fields {
                if let Some(value) = value {
                    self.at(
                        &value.referenced,
                        format!("resources.{name}.{field}"),
                        "only email bindings (kind: email) have it",
                    );
                }
            }
            return None;
        }
        let mut lists: Vec<(Option<Location>, Vec<String>)> = Vec::new();
        for (field, value) in fields {
            let Some(value) = value else {
                lists.push((None, Vec::new()));
                continue;
            };
            let path = format!("resources.{name}.{field}");
            let senders = field == "allowed_sender_addresses";
            if value.value.is_empty() || value.value.len() > EMAIL_MAX_ENTRIES {
                self.at(
                    &value.referenced,
                    path,
                    format!("list 1–{EMAIL_MAX_ENTRIES} entries"),
                );
                lists.push((Some(value.referenced), Vec::new()));
                continue;
            }
            let mut out: Vec<String> = Vec::new();
            for entry in &value.value {
                let entry = entry.trim().to_ascii_lowercase();
                let ok = is_email_address(&entry) || (senders && is_mail_domain(&entry));
                if !ok {
                    self.at(
                        &value.referenced,
                        path.clone(),
                        if senders {
                            format!("{entry:?} is neither an address (local@domain) nor a domain")
                        } else {
                            format!("{entry:?} is not an address (local@domain)")
                        },
                    );
                } else if !out.contains(&entry) {
                    out.push(entry);
                }
            }
            lists.push((Some(value.referenced), out));
        }
        let mut lists = lists.into_iter();
        let (fixed_at, fixed) = lists.next().unwrap_or_default();
        let (_, destinations) = lists.next().unwrap_or_default();
        let (_, senders) = lists.next().unwrap_or_default();
        if let Some(at) = fixed_at
            && !destinations.is_empty()
        {
            self.at(
                &at,
                format!("resources.{name}.destination_address"),
                "use destination_address or allowed_destination_addresses, not both",
            );
        }
        Some(EmailPolicy {
            allowed_sender_addresses: senders,
            destination_address: fixed.into_iter().next(),
            allowed_destination_addresses: destinations,
        })
    }

    /// The workflow a `kind: workflow` resource binds (ADR-0091); refused on other kinds.
    fn workflow_target(
        &mut self,
        name: &str,
        kind: ResourceKind,
        workflow: Option<Spanned<String>>,
        at: &Location,
    ) -> Option<String> {
        let path = format!("resources.{name}.workflow");
        match (kind, workflow) {
            (ResourceKind::Workflow, Some(w)) if is_label(&w.value) => Some(w.value),
            (ResourceKind::Workflow, Some(w)) => {
                self.at(&w.referenced, path, LABEL);
                None
            }
            (ResourceKind::Workflow, None) => {
                self.at(
                    at,
                    path,
                    "required: the workflow component (kind: workflow) this binding starts",
                );
                None
            }
            (_, Some(w)) => {
                self.at(
                    &w.referenced,
                    path,
                    "only workflow bindings (kind: workflow) have it",
                );
                None
            }
            (_, None) => None,
        }
    }

    /// The settings of a `kind: queue` resource; refused on other kinds.
    fn queue_settings(
        &mut self,
        name: &str,
        kind: ResourceKind,
        delivery_delay: Option<&Spanned<String>>,
        retention: Option<&Spanned<String>>,
    ) -> Option<QueueSettings> {
        if kind != ResourceKind::Queue {
            for (field, value) in [("delivery_delay", delivery_delay), ("retention", retention)] {
                if let Some(value) = value {
                    self.at(
                        &value.referenced,
                        format!("resources.{name}.{field}"),
                        "only queues (kind: queue) have it",
                    );
                }
            }
            return None;
        }
        Some(QueueSettings {
            delivery_delay_seconds: self.duration(
                delivery_delay,
                &format!("resources.{name}.delivery_delay"),
                0,
                0..=QUEUE_MAX_DELAY,
            ),
            retention_seconds: self.duration(
                retention,
                &format!("resources.{name}.retention"),
                QUEUE_RETENTION,
                60..=QUEUE_MAX_RETENTION,
            ),
        })
    }

    /// The target of a `kind: service` resource (ADR-0087): an application of the same tenant
    /// and its component, optionally its environment; the fields are refused on other kinds.
    fn service_target(
        &mut self,
        name: &str,
        (kind, provider_at): (ResourceKind, Option<Location>),
        [application, component, environment]: [Option<Spanned<String>>; 3],
        at: &Location,
    ) -> Option<ServiceTarget> {
        let path = |field: &str| format!("resources.{name}.{field}");
        if kind != ResourceKind::Service {
            for (field, value) in [("application", application), ("environment", environment)] {
                if let Some(value) = value {
                    self.at(
                        &value.referenced,
                        path(field),
                        "only service resources (kind: service) have it",
                    );
                }
            }
            return None;
        }
        if let Some(provider_at) = provider_at {
            self.at(
                &provider_at,
                path("provider"),
                "a service binding reaches an application of this tenant; leave provider out",
            );
        }
        let mut label = |value: Option<Spanned<String>>, field: &str, required: bool| match value {
            Some(v) if is_label(&v.value) => Some(v.value),
            Some(v) => {
                self.at(&v.referenced, path(field), LABEL);
                None
            }
            None => {
                if required {
                    self.at(at, path(field), "required for a service binding");
                }
                None
            }
        };
        let application = label(application, "application", true);
        let component = label(component, "component", true);
        let environment = label(environment, "environment", false);
        Some(ServiceTarget {
            application: application?,
            component: component?,
            environment,
            entrypoint: None,
        })
    }

    /// The standalone database a PostgreSQL resource binds (ADR-0083): PostgreSQL run by opngw
    /// only, without the settings of an own instance (the database has them).
    fn standalone_database(
        &mut self,
        name: &str,
        kind: ResourceKind,
        provider: ResourceProvider,
        database: Option<Spanned<String>>,
        (version, grants, owner): (Option<Location>, Option<Location>, Option<Location>),
    ) -> Option<String> {
        let database = database?;
        let path = format!("resources.{name}.database");
        if kind != ResourceKind::Postgres || provider != ResourceProvider::Opngw {
            self.at(
                &database.referenced,
                path,
                "only PostgreSQL resources of opngw can name a standalone database",
            );
            return None;
        }
        if !is_database_name(&database.value) {
            self.at(
                &database.referenced,
                path,
                "the name of a standalone database: 1–40 lower-case letters, digits and '-'",
            );
        }
        for (at, field) in [(version, "version"), (grants, "grants"), (owner, "owner")] {
            if let Some(at) = at {
                self.at(
                    &at,
                    format!("resources.{name}.{field}"),
                    "a standalone database has its own; leave it out",
                );
            }
        }
        Some(database.value)
    }

    /// The major version of a resource: PostgreSQL run by opngw only.
    fn resource_version(
        &mut self,
        name: &str,
        kind: ResourceKind,
        provider: ResourceProvider,
        version: Option<Spanned<String>>,
    ) -> Option<String> {
        match (kind, version) {
            (ResourceKind::Postgres, Some(v)) if provider == ResourceProvider::External => {
                self.at(
                    &v.referenced,
                    format!("resources.{name}.version"),
                    "an external database has the version it has",
                );
                None
            }
            (ResourceKind::Postgres, None) if provider == ResourceProvider::External => None,
            (ResourceKind::Postgres, Some(v)) => {
                if !POSTGRES_VERSIONS.contains(&v.value.as_str()) {
                    self.at(
                        &v.referenced,
                        format!("resources.{name}.version"),
                        format!("one of {}", POSTGRES_VERSIONS.join(", ")),
                    );
                }
                Some(v.value)
            }
            (ResourceKind::Postgres, None) => Some(POSTGRES_DEFAULT.to_owned()),
            (_, Some(v)) => {
                self.at(
                    &v.referenced,
                    format!("resources.{name}.version"),
                    "only PostgreSQL resources have a version",
                );
                None
            }
            (_, None) => None,
        }
    }

    /// The client of a `kind: oidc` resource; its fields are refused on other kinds. An empty
    /// component is chosen once the components are known (`sign_in_component`).
    fn sign_in(
        &mut self,
        name: &str,
        kind: ResourceKind,
        (provider, provider_at): (ResourceProvider, Option<Location>),
        raw: RawSignIn,
        application: &str,
    ) -> Option<SignIn> {
        let path = |field: &str| format!("resources.{name}.{field}");
        if kind != ResourceKind::Oidc {
            for (field, at) in [
                ("directory", raw.directory.map(|v| v.referenced)),
                ("domain", raw.domain.map(|v| v.referenced)),
                ("component", raw.component.map(|v| v.referenced)),
                ("redirect", raw.redirect.map(|v| v.referenced)),
                ("scopes", raw.scopes.map(|v| v.referenced)),
                ("organizations", raw.organizations.map(|v| v.referenced)),
                ("roles", raw.roles.map(|v| v.referenced)),
                ("groups", raw.groups.map(|v| v.referenced)),
                ("attributes", raw.attributes.map(|v| v.referenced)),
            ] {
                if let Some(at) = at {
                    self.at(
                        &at,
                        path(field),
                        "only sign-in resources (kind: oidc) have it",
                    );
                }
            }
            return None;
        }
        if provider != ResourceProvider::Opngw
            && let Some(at) = &provider_at
        {
            self.at(
                at,
                path("provider"),
                "sign-in uses a user directory of this tenant",
            );
        }
        let directory = raw.directory.map_or_else(
            || application.to_owned(),
            |d| {
                let value = d.value.trim().to_owned();
                if value.is_empty() || value.chars().count() > 100 {
                    self.at(&d.referenced, path("directory"), "1–100 characters");
                }
                value
            },
        );
        let domain = raw.domain.map(|d| {
            let host = crate::config::normalize_host(d.value.trim())
                .filter(|h| !h.starts_with("*.") && h.contains('.'));
            if host.is_none() {
                self.at(
                    &d.referenced,
                    path("domain"),
                    "a host name like id.example.com",
                );
            }
            host.unwrap_or(d.value)
        });
        let redirect = raw.redirect.map_or_else(
            || OIDC_REDIRECT.to_owned(),
            |r| {
                if normalize_prefix(&r.value).is_none() || r.value.contains(['?', '#']) {
                    self.at(&r.referenced, path("redirect"), "a path starting with '/'");
                }
                r.value
            },
        );
        let scopes = raw.scopes.map_or_else(Vec::new, |list| {
            let valid = list.value.len() <= 20
                && list.value.iter().all(|scope| {
                    (1..=100).contains(&scope.len())
                        && scope
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b":._-/".contains(&b))
                });
            if !valid {
                self.at(
                    &list.referenced,
                    path("scopes"),
                    "at most 20 scopes of letters, digits and : . _ - /",
                );
            }
            list.value
        });
        let roles = self.directory_roles(name, raw.roles);
        let groups = self.directory_groups(name, raw.groups);
        let attributes = self.directory_attributes(name, raw.attributes);
        Some(SignIn {
            directory,
            domain,
            component: raw.component.map_or_else(String::new, |c| c.value),
            redirect,
            scopes,
            organizations: raw.organizations.map(|o| o.value),
            roles,
            groups,
            attributes,
        })
    }

    /// The roles of a sign-in resource, checked like the roles API checks them.
    fn directory_roles(
        &mut self,
        name: &str,
        raw: Option<Spanned<Vec<Spanned<RawRole>>>>,
    ) -> Vec<DirectoryRole> {
        let Some(list) = raw else {
            return Vec::new();
        };
        if list.value.len() > DIRECTORY_ROLES {
            self.at(
                &list.referenced,
                format!("resources.{name}.roles"),
                format!("at most {DIRECTORY_ROLES} roles"),
            );
        }
        let mut seen = BTreeSet::new();
        let mut roles = Vec::new();
        for (i, role) in list.value.into_iter().enumerate() {
            let path = |field: &str| format!("resources.{name}.roles[{i}].{field}");
            let role = role.value;
            let role_name = role.name.value.trim().to_owned();
            let name_ok =
                |c: u8| c.is_ascii_lowercase() || c.is_ascii_digit() || b"-_".contains(&c);
            if role_name.is_empty() || role_name.len() > 50 || !role_name.bytes().all(name_ok) {
                self.at(
                    &role.name.referenced,
                    path("name"),
                    "1–50 lower-case letters, digits, - or _",
                );
            } else if !seen.insert(role_name.clone()) {
                self.at(&role.name.referenced, path("name"), "named twice");
            }
            let description = role.description.map_or_else(String::new, |d| {
                let text = d.value.trim().to_owned();
                if text.chars().count() > 200 || text.chars().any(char::is_control) {
                    self.at(&d.referenced, path("description"), "at most 200 characters");
                }
                text
            });
            let kind = role.kind.map_or_default(|k| k.value);
            let mut permissions: Vec<String> = role.permissions.map_or_else(Vec::new, |p| {
                let list: Vec<String> = p.value.iter().map(|v| v.trim().to_owned()).collect();
                if list.len() > ROLE_PERMISSIONS
                    || !list
                        .iter()
                        .all(|v| v.len() <= 100 && crate::auth::valid_scope(v))
                {
                    self.at(
                        &p.referenced,
                        path("permissions"),
                        format!(
                            "at most {ROLE_PERMISSIONS} permissions like invoices:read, without spaces"
                        ),
                    );
                }
                list
            });
            permissions.sort_unstable();
            permissions.dedup();
            let manage_members = role.manage_members.is_some_and(|m| {
                if m.value && kind != DirectoryRoleKind::Organization {
                    self.at(
                        &m.referenced,
                        path("manage_members"),
                        "only roles of organizations manage members",
                    );
                }
                m.value
            });
            roles.push(DirectoryRole {
                name: role_name,
                description,
                kind,
                permissions,
                manage_members,
            });
        }
        roles
    }

    /// The groups of a sign-in resource: slugs, each once.
    fn directory_groups(
        &mut self,
        name: &str,
        raw: Option<Spanned<Vec<Spanned<String>>>>,
    ) -> Vec<String> {
        let Some(list) = raw else {
            return Vec::new();
        };
        if list.value.len() > DIRECTORY_GROUPS {
            self.at(
                &list.referenced,
                format!("resources.{name}.groups"),
                format!("at most {DIRECTORY_GROUPS} groups"),
            );
        }
        let mut groups = Vec::new();
        for (i, group) in list.value.into_iter().enumerate() {
            let path = format!("resources.{name}.groups[{i}]");
            if !is_slug(&group.value) {
                self.at(
                    &group.referenced,
                    path,
                    "a group name is a slug: 1–63 lower-case letters, digits and -",
                );
            } else if groups.contains(&group.value) {
                self.at(&group.referenced, path, "named twice");
            } else {
                groups.push(group.value);
            }
        }
        groups
    }

    /// The custom profile fields of a sign-in resource: slug keys, each once, with a label.
    fn directory_attributes(
        &mut self,
        name: &str,
        raw: Option<Spanned<Vec<Spanned<RawAttribute>>>>,
    ) -> Vec<DirectoryAttribute> {
        let Some(list) = raw else {
            return Vec::new();
        };
        if list.value.len() > DIRECTORY_ATTRIBUTES {
            self.at(
                &list.referenced,
                format!("resources.{name}.attributes"),
                format!("at most {DIRECTORY_ATTRIBUTES} attributes"),
            );
        }
        let mut attributes: Vec<DirectoryAttribute> = Vec::new();
        for (i, attribute) in list.value.into_iter().enumerate() {
            let path = |field: &str| format!("resources.{name}.attributes[{i}].{field}");
            let attribute = attribute.value;
            let key = attribute.key.value;
            if !is_slug(&key) {
                self.at(
                    &attribute.key.referenced,
                    path("key"),
                    "a key is a slug: 1–63 lower-case letters, digits and -",
                );
            } else if attributes.iter().any(|a| a.key == key) {
                self.at(&attribute.key.referenced, path("key"), "named twice");
            }
            let label = attribute.label.value.trim().to_owned();
            if label.is_empty() || label.chars().count() > 80 || label.chars().any(char::is_control)
            {
                self.at(
                    &attribute.label.referenced,
                    path("label"),
                    "1–80 characters",
                );
            }
            attributes.push(DirectoryAttribute {
                key,
                label,
                kind: attribute.kind.map_or_default(|k| k.value),
            });
        }
        attributes
    }

    /// The component people return to after signing in: named, or the only one with routes.
    fn sign_in_component(
        &mut self,
        resources: &mut BTreeMap<String, ResourceSpec>,
        components: &[Component],
        at: &Location,
    ) {
        let routed: Vec<&Component> = components
            .iter()
            .filter(|c| c.routes.iter().any(|r| !r.host.starts_with("*.")))
            .collect();
        for (name, spec) in resources.iter_mut() {
            let Some(sign_in) = spec.sign_in.as_mut() else {
                continue;
            };
            let path = format!("resources.{name}.component");
            if sign_in.component.is_empty() {
                match routed.as_slice() {
                    [only] => sign_in.component.clone_from(&only.name),
                    _ => self.at(
                        at,
                        path,
                        "name the component people return to after signing in",
                    ),
                }
            } else if !routed.iter().any(|c| c.name == sign_in.component) {
                self.at(
                    at,
                    path,
                    "must be a component with a route on a host (not only `*.`)",
                );
            }
        }
    }

    /// The connection details of an external bucket are asked for as variables
    /// (`<resource>-bucket`, …) under the names an opngw bucket provides.
    fn external_variables(
        &mut self,
        resources: &BTreeMap<String, ResourceSpec>,
        variables: &mut BTreeMap<String, VariableSpec>,
        at: &Location,
    ) {
        for (name, spec) in resources {
            if spec.provider != ResourceProvider::External || spec.kind != ResourceKind::Bucket {
                continue;
            }
            for (suffix, what) in [
                ("bucket", "Bucket name"),
                ("endpoint", "S3 endpoint URL"),
                ("region", "Region"),
                ("access-key-id", "Access key id"),
            ] {
                let variable = format!("{name}-{suffix}");
                if variables.contains_key(&variable) {
                    self.at(
                        at,
                        format!("variables.{variable}"),
                        "a resource provides a value of this name",
                    );
                    continue;
                }
                variables.insert(
                    variable,
                    VariableSpec {
                        description: Some(format!("{what} of the external bucket {name}")),
                        default: None,
                    },
                );
            }
        }
    }

    fn description(&mut self, raw: Option<Spanned<String>>, path: &str) -> Option<String> {
        let raw = raw?;
        if raw.value.chars().count() > 200 || raw.value.contains('\0') {
            self.at(&raw.referenced, path, "at most 200 characters");
        }
        Some(raw.value)
    }

    fn declared_variables(
        &mut self,
        raw: BTreeMap<String, Spanned<RawVariable>>,
    ) -> BTreeMap<String, VariableSpec> {
        raw.into_iter()
            .map(|(name, variable)| {
                let path = format!("variables.{name}");
                self.variable_name(&name, &variable.referenced, "variables");
                let description =
                    self.description(variable.value.description, &format!("{path}.description"));
                let default = variable.value.default.map(|d| {
                    if d.value.len() > 4096 || d.value.contains('\0') {
                        self.at(
                            &d.referenced,
                            format!("{path}.default"),
                            "at most 4096 bytes",
                        );
                    }
                    d.value
                });
                (
                    name,
                    VariableSpec {
                        description,
                        default,
                    },
                )
            })
            .collect()
    }

    fn declared_secrets(
        &mut self,
        raw: BTreeMap<String, Spanned<RawSecret>>,
        variables: &BTreeMap<String, VariableSpec>,
        (provided_variables, provided_secrets): (&BTreeSet<String>, &BTreeSet<String>),
    ) -> BTreeMap<String, SecretSpec> {
        let names: BTreeSet<String> = raw.keys().cloned().collect();
        let mut templates: BTreeMap<String, (Vec<String>, Location)> = BTreeMap::new();
        let mut secrets = BTreeMap::new();
        for (name, secret) in raw {
            let path = format!("secrets.{name}");
            let at = secret.referenced;
            if !is_secret_name(&name) {
                self.at(
                    &at,
                    &path,
                    "secret names use letters, digits, '-' and '_' (at most 64)",
                );
            }
            if variables.contains_key(&name) {
                self.at(&at, &path, "a variable has the same name");
            }
            if provided_variables.contains(&name) || provided_secrets.contains(&name) {
                self.at(&at, &path, "a resource provides a value of this name");
            }
            let raw = secret.value;
            let description = self.description(raw.description, &format!("{path}.description"));
            let source = match (raw.generate, raw.value) {
                (Some(_), Some(value)) => {
                    self.at(&value.referenced, &path, "use either generate or value");
                    SecretSource::Input
                }
                (Some(kind), None) => {
                    let length = raw.length.as_ref().map_or(32, |l| {
                        if !(16..=128).contains(&l.value) {
                            self.at(&l.referenced, format!("{path}.length"), "16–128");
                        }
                        u32::try_from(l.value).unwrap_or(32)
                    });
                    SecretSource::Generate {
                        kind: kind.value,
                        length,
                    }
                }
                (None, Some(value)) => {
                    match placeholders(&value.value) {
                        Ok(refs) => {
                            for r in &refs {
                                if !names.contains(r)
                                    && !variables.contains_key(r)
                                    && !provided_variables.contains(r)
                                    && !provided_secrets.contains(r)
                                {
                                    self.at(
                                        &value.referenced,
                                        format!("{path}.value"),
                                        format!(
                                            "${{{r}}} is neither a declared secret nor a variable"
                                        ),
                                    );
                                }
                            }
                            templates.insert(name.clone(), (refs, value.referenced));
                        }
                        Err(message) => {
                            self.at(&value.referenced, format!("{path}.value"), message);
                        }
                    }
                    if value.value.len() > 4096 {
                        self.at(
                            &value.referenced,
                            format!("{path}.value"),
                            "at most 4096 bytes",
                        );
                    }
                    SecretSource::Template(value.value)
                }
                (None, None) => SecretSource::Input,
            };
            if let (Some(length), false) =
                (&raw.length, matches!(source, SecretSource::Generate { .. }))
            {
                self.at(
                    &length.referenced,
                    format!("{path}.length"),
                    "only with generate",
                );
            }
            secrets.insert(
                name,
                SecretSpec {
                    source,
                    description,
                },
            );
        }
        self.template_cycles(&templates);
        secrets
    }

    /// Templates over templates must not go round in a circle.
    fn template_cycles(&mut self, templates: &BTreeMap<String, (Vec<String>, Location)>) {
        for (name, (_, at)) in templates {
            let mut seen = BTreeSet::new();
            let mut stack = vec![name.clone()];
            while let Some(next) = stack.pop() {
                let refs = templates
                    .get(&next)
                    .map_or(&[][..], |(refs, _)| refs.as_slice());
                for r in refs {
                    if r == name {
                        self.at(
                            at,
                            format!("secrets.{name}.value"),
                            "refers to itself through other secrets",
                        );
                        stack.clear();
                        break;
                    }
                    if seen.insert(r.clone()) {
                        stack.push(r.clone());
                    }
                }
            }
        }
    }

    #[allow(clippy::too_many_lines)]
    fn component(
        &mut self,
        name: String,
        raw: Spanned<RawComponent>,
        names: &BTreeSet<String>,
    ) -> Component {
        let at = raw.referenced;
        let mut raw = raw.value;
        let path = format!("components.{name}");
        if !is_label(&name) {
            self.at(&at, &path, LABEL);
        } else if name.starts_with(RESERVED_PREFIX) {
            self.at(&at, &path, "names starting with opngw are reserved");
        }
        let kind = raw.kind.value;
        let workflow = kind == ComponentKind::Workflow;
        // A workflow with isolate settings runs in the tenant's isolate host (ADR-0087).
        let isolate = kind == ComponentKind::Isolate || (workflow && raw.isolate.is_some());
        if isolate {
            self.isolate_rejects(&path, &raw, workflow);
        }
        if let Some(preset) = &raw.preset
            && !isolate
            && !preset.value.fits(kind)
        {
            self.at(
                &preset.referenced,
                format!("{path}.preset"),
                format!(
                    "preset {} builds a {}, not a {}",
                    preset.value.as_str(),
                    preset.value.kind().as_str(),
                    kind.as_str()
                ),
            );
        }
        let preset = raw.preset.as_ref().map(|p| p.value);
        let source = self.source(&path, &at, preset, raw.build, raw.image);
        let start = raw.start.map(|start| {
            self.command(&start, &format!("{path}.start"));
            start.value
        });
        let dev = raw.dev.map(|dev| {
            let (command, watch) = match dev.value {
                RawDev::Command(command) => (command, true),
                RawDev::Settings(s) => (s.command, s.watch),
            };
            let checked = Spanned {
                value: command,
                referenced: dev.referenced,
                defined: dev.defined,
            };
            self.command(&checked, &format!("{path}.dev"));
            if !watch && kind == ComponentKind::Isolate {
                self.at(
                    &checked.referenced,
                    format!("{path}.dev.watch"),
                    "an isolate's dev command builds its bundle once per change; watch: false is for processes",
                );
            }
            Dev {
                command: checked.value,
                watch,
            }
        });
        let worker = kind == ComponentKind::Worker;
        let release = raw.release.map(|release| {
            if workflow {
                self.at(
                    &release.referenced,
                    format!("{path}.release"),
                    "workflows have no release step",
                );
            }
            self.release(release.value, &format!("{path}.release"))
        });

        // A workflow listens for the engine's calls (ADR-0087); deploying one needs a port or
        // isolate settings, parsing does not (manifests from before keep parsing).
        let port = match (raw.port, workflow) {
            (Some(port), _) => {
                if (1..=65_535).contains(&port.value) {
                    u16::try_from(port.value).ok()
                } else {
                    self.at(&port.referenced, format!("{path}.port"), "must be 1–65535");
                    None
                }
            }
            (None, true) => None,
            (None, false) if worker || isolate => None,
            (None, false) => {
                let port = preset.and_then(Preset::port);
                if port.is_none() {
                    self.at(&at, &path, "set port (no preset provides one)");
                }
                port
            }
        };
        let protocol = match raw.protocol {
            Some(protocol) if workflow => {
                self.at(
                    &protocol.referenced,
                    format!("{path}.protocol"),
                    "workflows are not called by internal name",
                );
                Protocol::Http
            }
            Some(protocol) if port.is_none() => {
                self.at(
                    &protocol.referenced,
                    format!("{path}.protocol"),
                    "a protocol needs a port",
                );
                protocol.value
            }
            Some(protocol) => protocol.value,
            None => Protocol::Http,
        };
        let tcp = protocol == Protocol::Tcp;
        let replicas = match raw.replicas {
            Some(replicas) if workflow => {
                self.at(
                    &replicas.referenced,
                    format!("{path}.replicas"),
                    "workflows run per invocation and have no replicas",
                );
                0
            }
            Some(replicas) if isolate && replicas.value != 1 => {
                self.at(
                    &replicas.referenced,
                    format!("{path}.replicas"),
                    "an isolate runs once per runner and serves requests concurrently; replicas must be 1",
                );
                1
            }
            // A worker with no replicas is built but not started: its image is for other
            // components (`${OPNGW_IMAGE_<component>}`, ADR-0136 §2 addendum 2026-12-07).
            Some(replicas) if worker && replicas.value == 0 => 0,
            Some(replicas) => self.replicas(&replicas, &format!("{path}.replicas")),
            None if workflow => 0,
            None => 1,
        };
        let resources = self.resources(&raw.resources, &format!("{path}.resources"));
        if isolate
            && let (Some(memory), Some(bytes)) = (&raw.resources.memory, resources.memory_bytes)
            && !ISOLATE_MEMORY.contains(&bytes)
        {
            self.at(
                &memory.referenced,
                format!("{path}.resources.memory"),
                "an isolate takes 16Mi–512Mi",
            );
        }
        let health = raw.health.map(|health| {
            if (port.is_none() || tcp) && !isolate {
                self.at(
                    &health.referenced,
                    format!("{path}.health"),
                    "an HTTP readiness check needs an HTTP port; without one the process must keep running",
                );
            }
            self.health(health.value, &format!("{path}.health"))
        });
        let volumes = self.volumes(raw.volumes, &format!("{path}.volumes"));
        let env = self.variables(raw.env, &format!("{path}.env"));
        let secrets = self.secrets(raw.secrets, &format!("{path}.secrets"));
        for key in env.keys().filter(|k| secrets.contains_key(*k)) {
            self.at(
                &at,
                format!("{path}.secrets.{key}"),
                "already set in env; a variable comes from env or from a secret",
            );
        }

        let mut depends_on = Vec::new();
        for dependency in raw.depends_on {
            let dependency_path = format!("{path}.depends_on");
            if dependency.value == name {
                self.at(
                    &dependency.referenced,
                    dependency_path,
                    "a component cannot depend on itself",
                );
            } else if !names.contains(&dependency.value) {
                self.at(
                    &dependency.referenced,
                    dependency_path,
                    format!("unknown component {:?}", dependency.value),
                );
            } else if depends_on.contains(&dependency.value) {
                self.at(&dependency.referenced, dependency_path, "listed twice");
            } else {
                depends_on.push(dependency.value);
            }
        }

        let routes = raw
            .routes
            .into_iter()
            .enumerate()
            .filter_map(|(i, route)| {
                let route_path = format!("{path}.routes[{i}]");
                if workflow {
                    self.at(
                        &route.referenced,
                        route_path,
                        "workflows have no public route; start them with workflow.api: true, triggers.cron or an api component in front",
                    );
                    return None;
                }
                if worker || tcp {
                    self.at(
                        &route.referenced,
                        route_path,
                        "only HTTP components of kind api, application or isolate have public routes",
                    );
                    return None;
                }
                self.route(route.value, &name, &route_path)
            })
            .collect();

        let workflow_settings = match (raw.workflow, workflow) {
            (Some(settings), true) => {
                Some(self.workflow(settings.value, &format!("{path}.workflow")))
            }
            (Some(settings), false) => {
                self.at(
                    &settings.referenced,
                    format!("{path}.workflow"),
                    format!(
                        "only workflow components take workflow settings, not a {}",
                        kind.as_str()
                    ),
                );
                None
            }
            (None, _) => None,
        };
        let isolate_settings = match raw.isolate {
            Some(settings) if isolate => {
                Some(self.isolate(settings.value, &format!("{path}.isolate")))
            }
            Some(settings) => {
                self.at(
                    &settings.referenced,
                    format!("{path}.isolate"),
                    format!(
                        "only isolate and workflow components take isolate settings, not a {}",
                        kind.as_str()
                    ),
                );
                None
            }
            None if isolate && !workflow => {
                self.at(
                    &at,
                    &path,
                    "isolate components need isolate settings (at least compatibility_date)",
                );
                None
            }
            None => None,
        };
        let openapi = raw.openapi.and_then(|openapi| {
            let openapi_path = format!("{path}.openapi");
            if kind != ComponentKind::Api {
                self.at(
                    &openapi.referenced,
                    &openapi_path,
                    format!(
                        "only api components have an OpenAPI document, not a {}",
                        kind.as_str()
                    ),
                );
                return None;
            }
            let (file, validation) = match openapi.value {
                RawOpenApi::Path(file) => (file, None),
                RawOpenApi::Settings(settings) => (settings.path, settings.validation),
            };
            let file = file.trim_start_matches("./").to_owned();
            let yaml = std::path::Path::new(&file).extension().is_some_and(|e| {
                ["yaml", "yml", "json"]
                    .iter()
                    .any(|x| e.eq_ignore_ascii_case(x))
            });
            if file.is_empty() || !is_relative_path(&file) || !yaml {
                self.at(
                    &openapi.referenced,
                    &openapi_path,
                    "a relative path to a .yaml, .yml or .json file inside the repository",
                );
                return None;
            }
            Some(OpenApi {
                path: file,
                validation: validation.unwrap_or(WafMode::Block),
            })
        });
        let http = port.is_some() && !tcp || isolate;
        let email = raw
            .triggers
            .as_mut()
            .and_then(|t| t.value.email.take())
            .is_some_and(|flag| {
                if flag.value && (!http || workflow) {
                    self.at(
                        &flag.referenced,
                        format!("{path}.triggers.email"),
                        "email() is called over HTTP: it needs an HTTP port (or isolate settings) and is not a workflow",
                    );
                }
                flag.value
            });
        let (cron, consumers) = self.triggers(
            raw.triggers,
            workflow_settings.as_ref(),
            (&path, &at),
            (kind == ComponentKind::Workflow || http, http && !workflow),
        );
        let bound = self.bound_workflows.contains(&name);
        if let Some(settings) = &workflow_settings
            && cron.is_empty()
            && settings.events.is_empty()
            && !settings.api
            && !bound
        {
            self.at(
                &at,
                format!("{path}.workflow"),
                "declare a trigger: triggers.cron, workflow.api: true or a workflow binding",
            );
        } else if workflow && workflow_settings.is_none() && cron.is_empty() && !bound {
            self.at(
                &at,
                &path,
                "declare a trigger: triggers.cron, workflow.api: true or a workflow binding",
            );
        }
        let callers = raw.callers.map(|list| {
            let callers_path = format!("{path}.callers");
            if !http || workflow {
                self.at(
                    &list.referenced,
                    &callers_path,
                    "only components with an HTTP port (or isolates) are called as a service",
                );
            }
            if list.value.len() > MAX_CALLERS {
                self.at(
                    &list.referenced,
                    &callers_path,
                    format!("at most {MAX_CALLERS} callers"),
                );
            }
            let mut names: Vec<String> = Vec::new();
            for caller in list.value {
                let valid = match caller.value.split_once('/') {
                    Some((application, component)) => is_label(application) && is_label(component),
                    None => is_label(&caller.value),
                };
                if !valid {
                    self.at(
                        &caller.referenced,
                        &callers_path,
                        "<application> or <application>/<component>: lower-case letters, digits \
                         and '-' (1–63, starting with a letter)",
                    );
                } else if names.contains(&caller.value) {
                    self.at(&caller.referenced, &callers_path, "listed twice");
                } else {
                    names.push(caller.value);
                }
            }
            names
        });
        // Identities exist for containers only (ADR-0162 §2); TLS needs a port to serve on.
        let identity = |what: &str| -> Option<&'static str> {
            if isolate {
                Some("isolates have no TLS listener of their own; the runner serves them")
            } else if workflow {
                Some("workflows run per invocation and serve no port")
            } else if port.is_none() {
                Some(if what == "mtls" {
                    "mutual TLS needs a port to serve on"
                } else {
                    "ACME certificates are for a port the component serves"
                })
            } else if replicas == 0 {
                Some("a worker with no replicas is only built and never runs")
            } else {
                None
            }
        };
        let mtls = raw.mtls.and_then(|mtls| match identity("mtls") {
            Some(why) => {
                self.at(&mtls.referenced, format!("{path}.mtls"), why);
                None
            }
            None => Some(mtls.value),
        });
        let acme = raw.acme.is_some_and(|acme| match identity("acme") {
            Some(why) if acme.value => {
                self.at(&acme.referenced, format!("{path}.acme"), why);
                false
            }
            _ => acme.value,
        });
        let isolation = match raw.isolation {
            None => Isolation::Standard,
            Some(choice) => match choice.value.as_str() {
                "standard" => Isolation::Standard,
                "sandboxed" => Isolation::Sandboxed,
                _ => {
                    self.at(
                        &choice.referenced,
                        format!("{path}.isolation"),
                        "standard or sandboxed",
                    );
                    Isolation::Standard
                }
            },
        };
        let scale_to_zero = raw.scale_to_zero.map(|choice| {
            if workflow && choice.value {
                self.at(
                    &choice.referenced,
                    format!("{path}.scale_to_zero"),
                    "workflows run per invocation; they never sleep",
                );
            }
            choice.value
        });

        Component {
            name,
            kind,
            preset,
            source,
            start,
            release,
            port,
            protocol,
            replicas,
            resources,
            health,
            volumes,
            env,
            secrets,
            depends_on,
            routes,
            workflow: workflow_settings,
            command: Vec::new(),
            postgres: false,
            scale_to_zero,
            isolate: isolate_settings,
            openapi,
            cron,
            callers,
            mtls,
            acme,
            consumers,
            email,
            dev,
            isolation,
        }
    }

    /// The cron expressions of a component (`triggers.cron`, or a workflow's `schedules`,
    /// ADR-0087) and the queues it consumes (`triggers.queues`, ADR-0090).
    fn triggers(
        &mut self,
        raw: Option<Spanned<RawTriggers>>,
        workflow: Option<&Workflow>,
        (path, at): (&str, &Location),
        (callable, deliverable): (bool, bool),
    ) -> (Vec<String>, Vec<QueueConsumer>) {
        let schedules = workflow.map_or(&[][..], |w| w.schedules.as_slice());
        let Some(mut raw) = raw else {
            return (schedules.to_vec(), Vec::new());
        };
        let queues = std::mem::take(&mut raw.value.queues);
        let consumers = self.consumers(queues, path, deliverable);
        if raw.value.cron.is_empty() {
            return (schedules.to_vec(), consumers);
        }
        let cron_path = format!("{path}.triggers.cron");
        if !callable {
            self.at(
                &raw.referenced,
                format!("{path}.triggers"),
                "cron calls the component over HTTP: it needs an HTTP port (or isolate settings)",
            );
        }
        if !schedules.is_empty() {
            self.at(
                at,
                format!("{path}.workflow.schedules"),
                "schedules is the old name of triggers.cron; use one of them",
            );
        }
        if raw.value.cron.len() > MAX_CRON {
            self.at(
                &raw.referenced,
                &cron_path,
                format!("at most {MAX_CRON} expressions"),
            );
        }
        let mut cron: Vec<String> = Vec::new();
        for expression in raw.value.cron {
            let value = expression
                .value
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ");
            if !is_cron(&value) {
                self.at(
                    &expression.referenced,
                    &cron_path,
                    "cron expression with five fields (minute hour day month weekday, UTC), e.g. \"0 3 * * *\"",
                );
            } else if cron.contains(&value) {
                self.at(&expression.referenced, &cron_path, "listed twice");
            } else {
                cron.push(value);
            }
        }
        (cron, consumers)
    }

    /// The queues a component consumes (`triggers.queues`, ADR-0090); whether each names a queue
    /// of the manifest is checked once all resources are known.
    fn consumers(
        &mut self,
        raw: Vec<Spanned<RawConsumer>>,
        path: &str,
        callable: bool,
    ) -> Vec<QueueConsumer> {
        let path = format!("{path}.triggers.queues");
        if let Some(first) = raw.first() {
            if !callable {
                self.at(
                    &first.referenced,
                    &path,
                    "queues deliver batches over HTTP: the consumer needs an HTTP port (or isolate settings) and is not a workflow",
                );
            }
            if raw.len() > MAX_CONSUMERS {
                self.at(
                    &first.referenced,
                    &path,
                    format!("at most {MAX_CONSUMERS} queues"),
                );
            }
        }
        let mut out: Vec<QueueConsumer> = Vec::new();
        for (i, entry) in raw.into_iter().enumerate() {
            let at = entry.referenced;
            let item = format!("{path}[{i}]");
            let consumer = match entry.value {
                RawConsumer::Queue(queue) => QueueConsumer::new(&queue),
                RawConsumer::Settings(settings) => {
                    let mut c = QueueConsumer::new(&settings.queue);
                    let mut number = |value: Option<u64>,
                                      field: &str,
                                      range: std::ops::RangeInclusive<u64>,
                                      default: u64| match value
                    {
                        None => default,
                        Some(v) if range.contains(&v) => v,
                        Some(_) => {
                            self.at(
                                &at,
                                format!("{item}.{field}"),
                                format!("{} to {}", range.start(), range.end()),
                            );
                            default
                        }
                    };
                    let to_u32 = |v: u64| u32::try_from(v).unwrap_or(u32::MAX);
                    c.batch_size = to_u32(number(settings.batch_size, "batch_size", 1..=100, 10));
                    c.retries = to_u32(number(settings.retries, "retries", 0..=100, 3));
                    c.concurrency = to_u32(number(settings.concurrency, "concurrency", 1..=10, 1));
                    c.max_wait_ms = self.duration(
                        settings.max_wait.as_ref(),
                        &format!("{item}.max_wait"),
                        5,
                        0..=60,
                    ) * 1000;
                    c.retry_delay_seconds = self.duration(
                        settings.retry_delay.as_ref(),
                        &format!("{item}.retry_delay"),
                        0,
                        0..=QUEUE_MAX_DELAY,
                    );
                    c.dead_letter = settings.dead_letter;
                    c
                }
            };
            if !is_label(&consumer.queue) {
                self.at(&at, format!("{item}.queue"), LABEL);
            } else if out.iter().any(|o| o.queue == consumer.queue) {
                self.at(&at, format!("{item}.queue"), "listed twice");
            } else {
                out.push(consumer);
            }
        }
        out
    }

    /// Each consumer names a queue of the manifest, each queue has at most one consumer, and a
    /// dead-letter queue is another queue of the manifest (ADR-0090).
    fn queue_consumers(
        &mut self,
        resources: &BTreeMap<String, ResourceSpec>,
        components: &[Component],
        at: &Location,
    ) {
        let is_queue = |name: &str| {
            resources
                .get(name)
                .is_some_and(|spec| spec.kind == ResourceKind::Queue)
        };
        let mut consumed: BTreeMap<&str, &str> = BTreeMap::new();
        for component in components {
            for (i, consumer) in component.consumers.iter().enumerate() {
                let path = format!("components.{}.triggers.queues[{i}]", component.name);
                if !is_queue(&consumer.queue) {
                    self.at(
                        at,
                        format!("{path}.queue"),
                        format!(
                            "{} is not a queue resource (kind: queue) of this manifest",
                            consumer.queue
                        ),
                    );
                } else if let Some(other) = consumed.insert(&consumer.queue, &component.name) {
                    self.at(
                        at,
                        format!("{path}.queue"),
                        format!("{} already has a consumer: {other}", consumer.queue),
                    );
                }
                if let Some(dead_letter) = &consumer.dead_letter {
                    if dead_letter == &consumer.queue {
                        self.at(
                            at,
                            format!("{path}.dead_letter"),
                            "another queue than the consumed one",
                        );
                    } else if !is_queue(dead_letter) {
                        self.at(
                            at,
                            format!("{path}.dead_letter"),
                            format!("{dead_letter} is not a queue resource (kind: queue) of this manifest"),
                        );
                    }
                }
            }
        }
    }

    /// Resources that name a component of the manifest: workflow bindings and Durable Object
    /// namespaces (ADR-0091).
    fn component_targets(
        &mut self,
        resources: &BTreeMap<String, ResourceSpec>,
        components: &[Component],
        at: &Location,
    ) {
        self.workflow_bindings(resources, components, at);
        self.object_namespaces(resources, components, at);
    }

    /// Durable Object namespaces name a component of the manifest that can define classes (an
    /// isolate, or a container component with an HTTP port: ADR-0121), one namespace per class.
    fn object_namespaces(
        &mut self,
        resources: &BTreeMap<String, ResourceSpec>,
        components: &[Component],
        at: &Location,
    ) {
        let mut classes: BTreeMap<(&str, &str), &str> = BTreeMap::new();
        // A class name is a namespace's storage key (`<application>-<environment>-<class>`), so
        // two components may not define classes of one name (ADR-0121).
        let mut keys: BTreeMap<&str, &str> = BTreeMap::new();
        for (name, spec) in resources {
            let Some(object) = &spec.durable_object else {
                continue;
            };
            if let Some(other) = keys.insert(object.class_name.as_str(), object.component.as_str())
                && other != object.component
            {
                self.at(
                    at,
                    format!("resources.{name}.class_name"),
                    format!(
                        "{other} defines a class {} as well; class names are the namespaces' \
                         storage keys and unique in a manifest",
                        object.class_name
                    ),
                );
                continue;
            }
            if !components
                .iter()
                .any(|c| c.name == object.component && object_runtime(c).is_some())
            {
                self.at(
                    at,
                    format!("resources.{name}.component"),
                    format!(
                        "{} is not a component of this manifest that can define Durable Object \
                         classes (kind: isolate, or api, application or worker with an HTTP port)",
                        object.component
                    ),
                );
            } else if let Some(other) = classes.insert(
                (object.component.as_str(), object.class_name.as_str()),
                name.as_str(),
            ) {
                self.at(
                    at,
                    format!("resources.{name}.class_name"),
                    format!(
                        "{other} already is the namespace of {}.{}",
                        object.component, object.class_name
                    ),
                );
            }
        }
    }

    /// Workflow bindings name a workflow component of the manifest (ADR-0091).
    fn workflow_bindings(
        &mut self,
        resources: &BTreeMap<String, ResourceSpec>,
        components: &[Component],
        at: &Location,
    ) {
        for (name, spec) in resources {
            let Some(workflow) = &spec.workflow else {
                continue;
            };
            if !components
                .iter()
                .any(|c| &c.name == workflow && c.kind == ComponentKind::Workflow)
            {
                self.at(
                    at,
                    format!("resources.{name}.workflow"),
                    format!(
                        "{workflow} is not a workflow component (kind: workflow) of this manifest"
                    ),
                );
            }
        }
    }

    /// Settings an isolate cannot have: it is not a process with a port, a start command or a
    /// file system (ADR-0086).
    fn isolate_rejects(&mut self, path: &str, raw: &RawComponent, workflow: bool) {
        let reject: [(&str, Option<&Location>, &str); 7] = [
            (
                "port",
                raw.port.as_ref().map(|v| &v.referenced),
                "an isolate gets its socket from the runner; remove port",
            ),
            (
                "protocol",
                raw.protocol.as_ref().map(|v| &v.referenced),
                "an isolate serves HTTP only; remove protocol",
            ),
            (
                "start",
                raw.start.as_ref().map(|v| &v.referenced),
                "an isolate runs isolate.main, not a command",
            ),
            (
                "release",
                raw.release.as_ref().map(|v| &v.referenced),
                "isolates have no release step; run migrations from a container component",
            ),
            (
                "health",
                raw.health.as_ref().map(|v| &v.referenced),
                "the runner checks the isolate host itself; remove health",
            ),
            (
                "preset",
                raw.preset
                    .as_ref()
                    .filter(|p| p.value != Preset::Wrangler)
                    .map(|v| &v.referenced),
                "isolates are built by the wrangler preset or a Dockerfile that bundles into /worker",
            ),
            (
                "workflow",
                raw.workflow
                    .as_ref()
                    .filter(|_| !workflow)
                    .map(|v| &v.referenced),
                "isolates take isolate settings, not workflow settings",
            ),
        ];
        for (field, at, message) in reject {
            if let Some(at) = at {
                self.at(at, format!("{path}.{field}"), message);
            }
        }
        if let Some(volume) = raw.volumes.first() {
            self.at(
                &volume.referenced,
                format!("{path}.volumes"),
                "isolates have no file system; use a bucket or SQLite binding",
            );
        }
    }

    fn isolate(&mut self, raw: RawIsolate, path: &str) -> Isolate {
        let main = match raw.main {
            Some(main) => {
                let value = main.value.trim_start_matches("./").to_owned();
                let valid = !value.is_empty()
                    && !value.starts_with('/')
                    && !value
                        .split('/')
                        .any(|p| p.is_empty() || p == "." || p == "..")
                    && std::path::Path::new(&value)
                        .extension()
                        .is_some_and(|e| e == "js" || e == "mjs")
                    && !value.contains(char::is_whitespace);
                if !valid {
                    self.at(
                        &main.referenced,
                        format!("{path}.main"),
                        "a .js or .mjs module relative to /worker, e.g. index.js",
                    );
                }
                value
            }
            None => ISOLATE_MAIN.to_owned(),
        };
        let date = raw.compatibility_date.value;
        if !compatibility_date(&date) {
            self.at(
                &raw.compatibility_date.referenced,
                format!("{path}.compatibility_date"),
                "a date as YYYY-MM-DD, not in the future (e.g. the day you last tested)",
            );
        }
        let mut flags: Vec<String> = Vec::new();
        for flag in raw.compatibility_flags {
            let valid = !flag.value.is_empty()
                && flag.value.len() <= 64
                && flag
                    .value
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
            if !valid {
                self.at(
                    &flag.referenced,
                    format!("{path}.compatibility_flags"),
                    format!(
                        "{:?} is not a flag name (lowercase letters, digits, _)",
                        flag.value
                    ),
                );
            } else if flags.contains(&flag.value) {
                self.at(
                    &flag.referenced,
                    format!("{path}.compatibility_flags"),
                    "listed twice",
                );
            } else if flags.len() == MAX_FLAGS {
                self.at(
                    &flag.referenced,
                    format!("{path}.compatibility_flags"),
                    format!("at most {MAX_FLAGS} flags"),
                );
            } else {
                flags.push(flag.value);
            }
        }
        Isolate {
            main,
            compatibility_date: date,
            compatibility_flags: flags,
        }
    }

    fn source(
        &mut self,
        path: &str,
        at: &Location,
        preset: Option<Preset>,
        build: Option<Spanned<RawBuild>>,
        image: Option<Spanned<String>>,
    ) -> Source {
        match (build, image) {
            (Some(build), Some(image)) => {
                self.at(
                    &image.referenced,
                    format!("{path}.image"),
                    "set either build or image, not both",
                );
                self.build(build, path, preset)
            }
            (None, Some(image)) => {
                if preset.is_some() {
                    self.at(
                        &image.referenced,
                        format!("{path}.image"),
                        "a ready image needs no preset; remove preset or image",
                    );
                }
                let valid = !image.value.is_empty()
                    && image.value.len() <= 512
                    && !image
                        .value
                        .contains(|c: char| c.is_whitespace() || c.is_control());
                if !valid {
                    self.at(
                        &image.referenced,
                        format!("{path}.image"),
                        "not an image reference",
                    );
                }
                Source::Image(image.value)
            }
            (Some(build), None) => self.build(build, path, preset),
            (None, None) => {
                if preset.is_none() {
                    self.at(at, path, "set build (with a dockerfile), image or preset");
                }
                Source::Build(Build {
                    context: ".".into(),
                    dockerfile: None,
                    command: None,
                    args: BTreeMap::new(),
                    registry: None,
                    repository: None,
                })
            }
        }
    }

    fn build(&mut self, raw: Spanned<RawBuild>, path: &str, preset: Option<Preset>) -> Source {
        let path = format!("{path}.build");
        let at = raw.referenced;
        let raw = raw.value;
        let context = raw.context.map_or_else(
            || ".".to_owned(),
            |context| {
                self.relative(&context, &format!("{path}.context"));
                context.value
            },
        );
        let dockerfile = raw.dockerfile.map(|dockerfile| {
            self.relative(&dockerfile, &format!("{path}.dockerfile"));
            if preset.is_some() {
                self.at(
                    &dockerfile.referenced,
                    format!("{path}.dockerfile"),
                    "a preset generates the Dockerfile; remove preset or dockerfile",
                );
            }
            dockerfile.value
        });
        if dockerfile.is_none() && preset.is_none() {
            self.at(&at, &path, "set dockerfile or a preset");
        }
        let command = raw.command.map(|command| {
            if preset.is_none() {
                self.at(
                    &command.referenced,
                    format!("{path}.command"),
                    "command replaces a preset's build command; with a Dockerfile put it there",
                );
            }
            self.command(&command, &format!("{path}.command"));
            command.value
        });
        let args = self.variables(raw.args, &format!("{path}.args"));
        let (registry, repository) = self.build_registry(&at, raw.registry, raw.repository, &path);
        Source::Build(Build {
            context,
            dockerfile,
            command,
            args,
            registry,
            repository,
        })
    }

    /// `build.registry` names an external registry of the tenant and needs `build.repository`
    /// (ADR-0167).
    fn build_registry(
        &mut self,
        at: &Location,
        registry: Option<Spanned<String>>,
        repository: Option<Spanned<String>>,
        path: &str,
    ) -> (Option<String>, Option<String>) {
        let registry = registry.map(|registry| {
            let valid = (1..=63).contains(&registry.value.len())
                && registry
                    .value
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
            if !valid {
                self.at(
                    &registry.referenced,
                    format!("{path}.registry"),
                    "the name of a container registry of the tenant",
                );
            }
            registry.value
        });
        let repository = repository.map(|repository| {
            if registry.is_none() {
                self.at(
                    &repository.referenced,
                    format!("{path}.repository"),
                    "repository needs registry",
                );
            }
            if !valid_repository(&repository.value) {
                self.at(
                    &repository.referenced,
                    format!("{path}.repository"),
                    "a repository path such as acme/shop-web, lowercase, without tag or digest",
                );
            }
            repository.value
        });
        if registry.is_some() && repository.is_none() {
            self.at(at, path, "registry needs repository");
        }
        (registry, repository)
    }

    fn release(&mut self, raw: RawRelease, path: &str) -> Release {
        self.command(&raw.command, &format!("{path}.command"));
        let timeout_seconds = self.duration(
            raw.timeout.as_ref(),
            &format!("{path}.timeout"),
            600,
            1..=3600,
        );
        Release {
            command: raw.command.value,
            timeout_seconds,
        }
    }

    fn command(&mut self, command: &Spanned<String>, path: &str) {
        let value = command.value.trim();
        if value.is_empty() || command.value.len() > 1024 || command.value.contains('\0') {
            self.at(
                &command.referenced,
                path,
                "must be a non-empty command of at most 1024 bytes",
            );
        }
    }

    fn relative(&mut self, value: &Spanned<String>, path: &str) {
        if !is_relative_path(&value.value) {
            self.at(
                &value.referenced,
                path,
                "must be a relative path inside the repository (no leading '/', no '..')",
            );
        }
    }

    fn replicas(&mut self, replicas: &Spanned<u64>, path: &str) -> u32 {
        match u32::try_from(replicas.value) {
            Ok(n) if (1..=MAX_REPLICAS).contains(&n) => n,
            _ => {
                self.at(
                    &replicas.referenced,
                    path,
                    format!("must be 1–{MAX_REPLICAS}"),
                );
                1
            }
        }
    }

    fn resources(&mut self, raw: &RawResources, path: &str) -> Resources {
        let cpu_millis = raw.cpu.as_ref().and_then(|cpu| {
            let millis = parse_cpu(&cpu.value);
            if millis.is_none() {
                self.at(
                    &cpu.referenced,
                    format!("{path}.cpu"),
                    "cores as \"0.5\", \"2\" or \"500m\" (10m–64 cores)",
                );
            }
            millis
        });
        let memory_bytes = raw.memory.as_ref().and_then(|memory| {
            let bytes = parse_size(&memory.value).filter(|b| (16 << 20..=256 << 30).contains(b));
            if bytes.is_none() {
                self.at(
                    &memory.referenced,
                    format!("{path}.memory"),
                    "size as \"512Mi\" or \"2Gi\" (16Mi–256Gi)",
                );
            }
            bytes
        });
        Resources {
            cpu_millis,
            memory_bytes,
        }
    }

    fn health(&mut self, raw: RawHealth, path: &str) -> HealthCheck {
        if normalize_prefix(&raw.path.value).is_none() {
            self.at(
                &raw.path.referenced,
                format!("{path}.path"),
                "must be a path starting with '/'",
            );
        }
        let interval_seconds = self.duration(
            raw.interval.as_ref(),
            &format!("{path}.interval"),
            10,
            1..=300,
        );
        let timeout_seconds =
            self.duration(raw.timeout.as_ref(), &format!("{path}.timeout"), 2, 1..=60);
        if timeout_seconds >= interval_seconds
            && let Some(timeout) = &raw.timeout
        {
            self.at(
                &timeout.referenced,
                format!("{path}.timeout"),
                "must be shorter than the interval",
            );
        }
        HealthCheck {
            path: raw.path.value,
            interval_seconds,
            timeout_seconds,
        }
    }

    fn duration(
        &mut self,
        value: Option<&Spanned<String>>,
        path: &str,
        default: u64,
        range: std::ops::RangeInclusive<u64>,
    ) -> u64 {
        let Some(value) = value else { return default };
        match parse_duration(&value.value) {
            Some(seconds) if range.contains(&seconds) => seconds,
            _ => {
                self.at(
                    &value.referenced,
                    path,
                    format!(
                        "duration as \"30s\", \"5m\" or \"1h\" ({}s–{}s)",
                        range.start(),
                        range.end()
                    ),
                );
                default
            }
        }
    }

    fn volumes(&mut self, raw: Vec<Spanned<RawVolume>>, path: &str) -> Vec<Volume> {
        let mut names = BTreeSet::new();
        let mut mounts = BTreeSet::new();
        raw.into_iter()
            .enumerate()
            .map(|(i, volume)| {
                let path = format!("{path}[{i}]");
                let volume = volume.value;
                if !is_label(&volume.name.value) {
                    self.at(&volume.name.referenced, format!("{path}.name"), LABEL);
                } else if !names.insert(volume.name.value.clone()) {
                    self.at(
                        &volume.name.referenced,
                        format!("{path}.name"),
                        "used twice",
                    );
                }
                let mount = &volume.path.value;
                let absolute = mount.starts_with('/')
                    && mount != "/"
                    && !mount.split('/').any(|s| s == ".." || s == ".");
                if !absolute {
                    self.at(
                        &volume.path.referenced,
                        format!("{path}.path"),
                        "must be an absolute path other than '/'",
                    );
                } else if !mounts.insert(mount.clone()) {
                    self.at(
                        &volume.path.referenced,
                        format!("{path}.path"),
                        "mounted twice",
                    );
                }
                let size_bytes = volume.size.as_ref().and_then(|size| {
                    let bytes =
                        parse_size(&size.value).filter(|b| (1 << 20..=16 << 40).contains(b));
                    if bytes.is_none() {
                        self.at(
                            &size.referenced,
                            format!("{path}.size"),
                            "size as \"10Gi\" (1Mi–16Ti)",
                        );
                    }
                    bytes
                });
                Volume {
                    name: volume.name.value,
                    path: volume.path.value,
                    size_bytes,
                }
            })
            .collect()
    }

    fn variables(
        &mut self,
        raw: BTreeMap<String, Spanned<String>>,
        path: &str,
    ) -> BTreeMap<String, String> {
        raw.into_iter()
            .map(|(key, value)| {
                self.variable_name(&key, &value.referenced, path);
                if value.value.len() > 4096 || value.value.contains('\0') {
                    self.at(
                        &value.referenced,
                        format!("{path}.{key}"),
                        "at most 4096 bytes",
                    );
                }
                match placeholders(&value.value) {
                    Ok(names) => self.placeholders.extend(
                        names
                            .into_iter()
                            .map(|n| (n, value.referenced, format!("{path}.{key}"))),
                    ),
                    Err(message) => self.at(&value.referenced, format!("{path}.{key}"), message),
                }
                (key, value.value)
            })
            .collect()
    }

    fn secrets(
        &mut self,
        raw: BTreeMap<String, Spanned<String>>,
        path: &str,
    ) -> BTreeMap<String, String> {
        raw.into_iter()
            .map(|(key, secret)| {
                self.variable_name(&key, &secret.referenced, path);
                if !is_secret_name(&secret.value) {
                    self.at(
                        &secret.referenced,
                        format!("{path}.{key}"),
                        "the name of a secret (letters, digits, '-' and '_', at most 64), never its value",
                    );
                }
                (key, secret.value)
            })
            .collect()
    }

    fn variable_name(&mut self, key: &str, at: &Location, path: &str) {
        let valid = key.len() <= 128
            && key.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
            && key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
        if !valid {
            self.at(
                at,
                format!("{path}.{key}"),
                "variable names use letters, digits and '_' and do not start with a digit",
            );
        } else if key.to_ascii_uppercase().starts_with("OPNGW_") && !translated_variable(key) {
            self.at(
                at,
                format!("{path}.{key}"),
                "the OPNGW_ prefix is reserved for variables opngw sets",
            );
        }
    }

    fn route(&mut self, raw: RawRoute, component: &str, path: &str) -> Option<Route> {
        let host = raw.host.value.trim().to_owned();
        // One wildcard level under a registered domain (`*.example.com`) is allowed, e.g. for
        // customer portals; its certificate needs DNS-01.
        let normalized = normalize_host(&host).filter(|h| {
            h.strip_prefix("*.").unwrap_or(h).contains('.') && h.rfind('*').is_none_or(|i| i == 0)
        });
        if normalized.is_none() {
            self.at(
                &raw.host.referenced,
                format!("{path}.host"),
                "must be a fully qualified host name, optionally `*.` + a domain",
            );
        }
        let prefix = raw.prefix.as_ref().map_or_else(
            || Some("/".to_owned()),
            |prefix| {
                let normalized = normalize_prefix(&prefix.value);
                if normalized.is_none() {
                    self.at(
                        &prefix.referenced,
                        format!("{path}.prefix"),
                        "must start with '/' and must not contain '?', '#', '//' or dot segments",
                    );
                }
                normalized
            },
        );
        let access = raw.access.value;
        let authenticated = access.api_key.is_some()
            || access.oauth.is_some()
            || access.mtls.is_some()
            || access.zero_trust.is_some();
        if access.public == authenticated {
            self.at(
                &raw.access.referenced,
                format!("{path}.access"),
                "choose either public: true or api_key/oauth/mtls/zero_trust (routes are denied by default)",
            );
        }
        let rate_limits = raw.rate_limits.map_or_else(Vec::new, |limits| {
            if let Err(message) = crate::ratelimit::validate(&limits.value) {
                self.at(&limits.referenced, format!("{path}.rate_limits"), message);
            }
            limits.value
        });
        let (timeout_seconds, retries, cors, max_body_bytes) =
            self.route_options((raw.timeout, raw.retries, raw.cors, raw.max_body), path);
        if let (Some(host), Some(prefix)) = (&normalized, &prefix)
            && let Some(other) = self
                .routes
                .insert((host.clone(), prefix.clone()), component.to_owned())
        {
            self.at(
                &raw.host.referenced,
                format!("{path}.host"),
                format!("{host}{prefix} is already routed to {other}"),
            );
        }
        Some(Route {
            host: normalized?,
            prefix: prefix?,
            access,
            rate_limits,
            timeout_seconds,
            retries,
            cors,
            max_body_bytes,
            websocket: raw.websocket,
        })
    }

    /// `timeout`, `retries`, `cors` and `max_body` of a route (ADR-0082).
    #[allow(clippy::type_complexity)]
    fn route_options(
        &mut self,
        (timeout, retries, cors, max_body): (
            Option<Spanned<String>>,
            Option<Spanned<u64>>,
            Option<Spanned<CorsConfig>>,
            Option<Spanned<String>>,
        ),
        path: &str,
    ) -> (Option<u64>, Option<u32>, Option<CorsConfig>, Option<u64>) {
        let timeout_seconds = timeout.as_ref().map(|timeout| {
            self.duration(
                Some(timeout),
                &format!("{path}.timeout"),
                30,
                1..=MAX_ROUTE_TIMEOUT_SECONDS,
            )
        });
        let retries = retries.and_then(|retries| {
            if (1..=5).contains(&retries.value) {
                u32::try_from(retries.value).ok()
            } else {
                self.at(
                    &retries.referenced,
                    format!("{path}.retries"),
                    "additional attempts: 1–5",
                );
                None
            }
        });
        let cors = cors.map(|cors| {
            if let Err(message) = crate::transform::validate_cors(&cors.value) {
                self.at(&cors.referenced, format!("{path}.cors"), message);
            }
            cors.value
        });
        let max_body_bytes = max_body.and_then(|size| {
            let bytes = parse_size(&size.value).filter(|b| (1 << 10..=1 << 30).contains(b));
            if bytes.is_none() {
                self.at(
                    &size.referenced,
                    format!("{path}.max_body"),
                    "size as \"512Ki\", \"10Mi\" or \"1Gi\" (1Ki–1Gi)",
                );
            }
            bytes
        });
        (timeout_seconds, retries, cors, max_body_bytes)
    }

    fn workflow(&mut self, raw: RawWorkflow, path: &str) -> Workflow {
        if let Some(entry) = &raw.entry {
            self.relative(entry, &format!("{path}.entry"));
            if entry.value == "." {
                self.at(
                    &entry.referenced,
                    format!("{path}.entry"),
                    "name the entry file",
                );
            }
        }
        for schedule in &raw.schedules {
            if !is_cron(&schedule.value) {
                self.at(
                    &schedule.referenced,
                    format!("{path}.schedules"),
                    "cron expression with five fields (minute hour day month weekday), e.g. \"0 3 * * *\"",
                );
            }
        }
        for event in &raw.events {
            let valid = !event.value.is_empty()
                && event.value.len() <= 64
                && event
                    .value
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-".contains(&b));
            if !valid {
                self.at(
                    &event.referenced,
                    format!("{path}.events"),
                    "event names use lower-case letters, digits, '.', '_' and '-' (at most 64)",
                );
            }
        }
        let retries = raw.retries.map_or(DEFAULT_WORKFLOW_RETRIES, |retries| {
            match u32::try_from(retries.value) {
                Ok(n) if n <= MAX_RETRIES => n,
                _ => {
                    self.at(
                        &retries.referenced,
                        format!("{path}.retries"),
                        format!("must be 0–{MAX_RETRIES}"),
                    );
                    0
                }
            }
        });
        let timeout_seconds = self.duration(
            raw.timeout.as_ref(),
            &format!("{path}.timeout"),
            900,
            1..=MAX_WORKFLOW_SECONDS,
        );
        Workflow {
            entry: raw.entry.map_or_else(String::new, |e| e.value),
            schedules: raw.schedules.into_iter().map(|s| s.value).collect(),
            events: raw.events.into_iter().map(|e| e.value).collect(),
            api: raw.api,
            retries,
            timeout_seconds,
        }
    }

    fn cycles(&mut self, components: &[Component], at: &Location) {
        // Depth-first search; 1 = on the current path, 2 = done.
        fn visit<'a>(
            name: &'a str,
            edges: &BTreeMap<&'a str, &'a [String]>,
            state: &mut BTreeMap<&'a str, u8>,
            stack: &mut Vec<&'a str>,
        ) -> Option<Vec<String>> {
            match state.get(name) {
                Some(2) => return None,
                Some(_) => {
                    let start = stack.iter().position(|n| *n == name).unwrap_or(0);
                    let mut cycle: Vec<String> =
                        stack[start..].iter().map(|n| (*n).to_owned()).collect();
                    cycle.push(name.to_owned());
                    return Some(cycle);
                }
                None => {}
            }
            state.insert(name, 1);
            stack.push(name);
            for next in edges.get(name).copied().unwrap_or_default() {
                if let Some(cycle) = visit(next, edges, state, stack) {
                    return Some(cycle);
                }
            }
            stack.pop();
            state.insert(name, 2);
            None
        }

        let edges: BTreeMap<&str, &[String]> = components
            .iter()
            .map(|c| (c.name.as_str(), c.depends_on.as_slice()))
            .collect();
        let mut state = BTreeMap::new();
        for component in components {
            if let Some(cycle) = visit(&component.name, &edges, &mut state, &mut Vec::new()) {
                self.at(
                    at,
                    "components",
                    format!("dependency cycle: {}", cycle.join(" → ")),
                );
                return;
            }
        }
    }

    #[allow(clippy::too_many_lines)]
    fn environments(
        &mut self,
        raw: BTreeMap<String, Spanned<RawEnvironment>>,
        components: &[Component],
    ) -> Vec<Environment> {
        if raw.is_empty() {
            return vec![Environment {
                name: "production".into(),
                branch: None,
                pull_requests: false,
                overrides: BTreeMap::new(),
                hosts: BTreeMap::new(),
                scale_to_zero: None,
                dns: None,
            }];
        }
        let mut default_branch = None;
        let mut previews = None;
        let mut branches = BTreeSet::new();
        raw.into_iter()
            .map(|(name, environment)| {
                let at = environment.referenced;
                let environment = environment.value;
                let path = format!("environments.{name}");
                if !is_label(&name) {
                    self.at(&at, &path, LABEL);
                }
                match (&environment.branch, environment.pull_requests) {
                    (Some(branch), true) => {
                        self.at(
                            &branch.referenced,
                            format!("{path}.branch"),
                            "previews follow pull requests; remove branch or pull_requests",
                        );
                    }
                    (Some(branch), false) => {
                        if !is_branch(&branch.value) {
                            self.at(
                                &branch.referenced,
                                format!("{path}.branch"),
                                "not a valid branch name",
                            );
                        } else if !branches.insert(branch.value.clone()) {
                            self.at(
                                &branch.referenced,
                                format!("{path}.branch"),
                                "already deploys another environment",
                            );
                        }
                    }
                    (None, true) => {
                        if let Some(other) = previews.replace(name.clone()) {
                            self.at(
                                &at,
                                &path,
                                format!("{other} already takes the pull request previews"),
                            );
                        }
                    }
                    (None, false) => {
                        if let Some(other) = default_branch.replace(name.clone()) {
                            self.at(
                                &at,
                                &path,
                                format!("{other} already deploys the default branch; set branch"),
                            );
                        }
                    }
                }
                let overrides = environment
                    .components
                    .into_iter()
                    .map(|(component, raw)| {
                        let settings = self.override_settings(&path, &component, raw, components);
                        (component, settings)
                    })
                    .collect();
                let scale_to_zero = environment.scale_to_zero.map(|raw| {
                    let scale_path = format!("{path}.scale_to_zero");
                    let idle_seconds = self.duration(
                        raw.value.idle.as_ref(),
                        &format!("{scale_path}.idle"),
                        DEFAULT_IDLE_SECONDS,
                        60..=86_400,
                    );
                    if !components
                        .iter()
                        .any(|c| c.sleeps() && !c.routes.is_empty())
                    {
                        self.at(
                            &raw.referenced,
                            scale_path,
                            "no routed component sleeps, so nothing could wake this environment",
                        );
                    }
                    ScaleToZero { idle_seconds }
                });
                let hosts = self.environment_hosts(&path, environment.hosts);
                let dns = environment
                    .dns
                    .and_then(|raw| self.environment_dns(&path, raw, environment.pull_requests));
                Environment {
                    name,
                    branch: environment.branch.map(|b| b.value),
                    pull_requests: environment.pull_requests,
                    overrides,
                    hosts,
                    scale_to_zero,
                    dns,
                }
            })
            .collect()
    }

    /// `environments.<name>.hosts` (ADR-0137): domains (no wildcards) mapped to other domains.
    fn environment_hosts(
        &mut self,
        path: &str,
        raw: BTreeMap<String, Spanned<String>>,
    ) -> BTreeMap<String, String> {
        let domain = |value: &str| {
            normalize_host(value.trim()).filter(|h| !h.starts_with("*.") && h.contains('.'))
        };
        let mut hosts = BTreeMap::new();
        for (from, to) in raw {
            let at = format!("{path}.hosts.{from}");
            match (domain(&from), domain(&to.value)) {
                (Some(from), Some(to)) if from != to => {
                    hosts.insert(from, to);
                }
                (Some(_), Some(_)) => self.at(&to.referenced, at, "maps a domain to itself"),
                (None, _) => self.at(
                    &to.referenced,
                    at,
                    "the key must be a domain like example.com (no wildcard)",
                ),
                (_, None) => self.at(
                    &to.referenced,
                    at,
                    "the value must be a domain like example.lab (no wildcard)",
                ),
            }
        }
        hosts
    }

    /// `environments.<name>.dns` (ADR-0168 §3): a provider name and a zone (a domain without
    /// wildcard). Previews are not published: their hosts change with every pull request.
    fn environment_dns(
        &mut self,
        path: &str,
        raw: Spanned<RawEnvironmentDns>,
        pull_requests: bool,
    ) -> Option<EnvironmentDns> {
        let at = format!("{path}.dns");
        let location = raw.referenced;
        let raw = raw.value;
        if pull_requests {
            self.at(
                &location,
                &at,
                "pull request previews are not published in DNS; bind another environment",
            );
            return None;
        }
        let provider = match raw.provider {
            Some(p) if !p.value.trim().is_empty() && p.value.trim().len() <= 64 => {
                Some(p.value.trim().to_owned())
            }
            Some(p) => {
                self.at(
                    &p.referenced,
                    format!("{at}.provider"),
                    "the name of a DNS provider of the tenant (1 to 64 characters)",
                );
                None
            }
            None => {
                self.at(
                    &location,
                    format!("{at}.provider"),
                    "required: the name of a DNS provider of the tenant",
                );
                None
            }
        };
        let zone = if let Some(z) = raw.zone {
            let value = z.value.trim().trim_end_matches('.');
            let zone = normalize_host(value).filter(|h| !h.starts_with("*.") && h.contains('.'));
            if zone.is_none() {
                self.at(
                    &z.referenced,
                    format!("{at}.zone"),
                    "the zone must be a domain like example.com (no wildcard)",
                );
            }
            zone
        } else {
            self.at(
                &location,
                format!("{at}.zone"),
                "required: the zone the environment's hosts lie in, e.g. example.com",
            );
            None
        };
        Some(EnvironmentDns {
            provider: provider?,
            zone: zone?,
        })
    }

    fn override_settings(
        &mut self,
        environment: &str,
        component: &str,
        raw: Spanned<RawOverride>,
        components: &[Component],
    ) -> Override {
        let path = format!("{environment}.components.{component}");
        let target = components.iter().find(|c| c.name == component);
        if target.is_none() {
            self.at(
                &raw.referenced,
                &path,
                format!("unknown component {component:?}"),
            );
        }
        let raw = raw.value;
        let replicas = raw.replicas.map(|replicas| {
            if target.is_some_and(|c| c.kind == ComponentKind::Workflow) {
                self.at(
                    &replicas.referenced,
                    format!("{path}.replicas"),
                    "workflows have no replicas",
                );
            }
            self.replicas(&replicas, &format!("{path}.replicas"))
        });
        let resources = raw
            .resources
            .as_ref()
            .map(|r| self.resources(r, &format!("{path}.resources")));
        Override {
            replicas,
            resources,
            env: self.variables(raw.env, &format!("{path}.env")),
            secrets: self.secrets(raw.secrets, &format!("{path}.secrets")),
        }
    }
}

const LABEL: &str = "use lower-case letters, digits and '-' (1–63, starting with a letter)";

/// A DNS label that starts with a letter, so it works as internal name and namespace part.
/// Names of components and resources starting with this are reserved for generated ones
/// (ADR-0083).
pub const RESERVED_PREFIX: &str = "opngw";

/// The name of a standalone PostgreSQL database (ADR-0081): 1–40 lower-case letters, digits and
/// `-`, starting with a letter.
#[must_use]
pub fn is_database_name(name: &str) -> bool {
    (1..=40).contains(&name.len())
        && name.starts_with(|c: char| c.is_ascii_lowercase())
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// Whether `date` is a valid `YYYY-MM-DD` date from 2021-11-03 (workerd's oldest date) up to
/// today (UTC).
#[must_use]
pub fn compatibility_date(date: &str) -> bool {
    let bytes = date.as_bytes();
    if bytes.len() != 10 || bytes[4] != b'-' || bytes[7] != b'-' {
        return false;
    }
    let number = |range: std::ops::Range<usize>| -> Option<u32> {
        let part = &date[range];
        part.bytes()
            .all(|b| b.is_ascii_digit())
            .then(|| part.parse().ok())
            .flatten()
    };
    let (Some(year), Some(month), Some(day)) = (number(0..4), number(5..7), number(8..10)) else {
        return false;
    };
    let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    let days = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return false,
    };
    if day == 0 || day > days || date < "2021-11-03" {
        return false;
    }
    let today = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() / 86_400);
    date <= civil_date(today).as_str()
}

/// `YYYY-MM-DD` of a day number since 1970-01-01 (Howard Hinnant's `civil_from_days`).
#[allow(clippy::cast_possible_wrap, clippy::cast_sign_loss)]
fn civil_date(days: u64) -> String {
    let z = days as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!("{year:04}-{month:02}-{day:02}")
}

/// A JavaScript class name: letters, digits, `_` and `$`, not starting with a digit.
fn is_class_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_CLASS_NAME
        && !name.starts_with(|c: char| c.is_ascii_digit())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'$')
}

fn is_label(name: &str) -> bool {
    (1..=63).contains(&name.len())
        && name.starts_with(|c: char| c.is_ascii_lowercase())
        && !name.ends_with('-')
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// A slug as user directories know it (group names, attribute keys): 1–63 characters `a-z`,
/// `0-9`, `-`, not starting or ending with `-`.
fn is_slug(name: &str) -> bool {
    (1..=63).contains(&name.len())
        && !name.starts_with('-')
        && !name.ends_with('-')
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn is_secret_name(name: &str) -> bool {
    (1..=64).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn is_relative_path(path: &str) -> bool {
    !path.is_empty()
        && path.len() <= 512
        && !path.starts_with('/')
        && !path.contains(['\\', '\0'])
        && !path.split('/').any(|s| s == "..")
}

/// A Git branch name in the subset opngw accepts.
#[allow(clippy::case_sensitive_file_extension_comparisons)] // Git reserves exactly `.lock`.
fn is_branch(name: &str) -> bool {
    (1..=255).contains(&name.len())
        && !name.starts_with(['-', '/', '.'])
        && !name.ends_with(['/', '.'])
        && !name.contains("..")
        && !name.contains("//")
        && !name.contains("@{")
        && !name.ends_with(".lock")
        && name
            .chars()
            .all(|c| !c.is_control() && !c.is_whitespace() && !"~^:?*[\\".contains(c))
}

/// CPU as cores (`"0.5"`, `"2"`) or millicores (`"500m"`), 10m to 64 cores.
fn parse_cpu(value: &str) -> Option<u32> {
    let millis = if let Some(millis) = value.strip_suffix('m') {
        millis.parse::<u32>().ok()?
    } else {
        let (whole, fraction) = value.split_once('.').unwrap_or((value, ""));
        if whole.is_empty() || fraction.len() > 3 || !fraction.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let whole: u32 = whole.parse().ok()?;
        let fraction: u32 = format!("{fraction:0<3}").parse().ok()?;
        whole.checked_mul(1000)?.checked_add(fraction)?
    };
    (10..=64_000).contains(&millis).then_some(millis)
}

/// A size with a binary unit: `Ki`, `Mi`, `Gi` or `Ti`.
fn parse_size(value: &str) -> Option<u64> {
    let digits = value.trim_end_matches(|c: char| c.is_ascii_alphabetic());
    let shift = match &value[digits.len()..] {
        "Ki" => 10,
        "Mi" => 20,
        "Gi" => 30,
        "Ti" => 40,
        _ => return None,
    };
    digits.parse::<u64>().ok()?.checked_mul(1 << shift)
}

/// A table of a change stream as the stream names it (ADR-0128 §1): PostgreSQL's
/// `schema.table` (`public` when left out), SQLite's name; none when it cannot be a table name.
#[must_use]
pub fn change_table(kind: ResourceKind, table: &str) -> Option<String> {
    let plain = |part: &str, max: usize| {
        !part.is_empty()
            && part.len() <= max
            && !part.chars().any(|c| c.is_control() || c == '"' || c == '`')
    };
    if kind == ResourceKind::Postgres {
        let (schema, name) = table.split_once('.').unwrap_or(("public", table));
        (plain(schema, 63) && plain(name, 63) && !name.contains('.'))
            .then(|| format!("{schema}.{name}"))
    } else {
        plain(table, 128).then(|| table.to_owned())
    }
}

/// A SQLite realtime rule (ADR-0170 §2): `all`, `{ owner: <column> }` or `{ scope: <scope> }`,
/// names of 1–128 characters without whitespace or quotes.
fn realtime_rule(raw: RawRealtimeRule) -> Option<RealtimeRule> {
    let plain = |v: &str| {
        !v.is_empty()
            && v.len() <= 128
            && !v
                .chars()
                .any(|c| c.is_control() || c.is_whitespace() || c == '"' || c == '`')
    };
    match raw {
        RawRealtimeRule::Word(w) if w == "all" => Some(RealtimeRule::All),
        RawRealtimeRule::Settings(RawRealtimeRuleSettings {
            owner: Some(column),
            scope: None,
        }) if plain(&column) => Some(RealtimeRule::Owner(column)),
        RawRealtimeRule::Settings(RawRealtimeRuleSettings {
            owner: None,
            scope: Some(scope),
        }) if plain(&scope) => Some(RealtimeRule::Scope(scope)),
        _ => None,
    }
}

/// A duration as `<n>s`, `<n>m` or `<n>h`, in seconds.
fn parse_duration(value: &str) -> Option<u64> {
    let unit = match value.chars().last()? {
        's' => 1,
        'm' => 60,
        'h' => 3600,
        'd' => 86_400,
        _ => return None,
    };
    value[..value.len() - 1]
        .parse::<u64>()
        .ok()?
        .checked_mul(unit)
}

/// A cron expression with five fields: numbers, `*`, ranges, lists and steps.
fn is_cron(expression: &str) -> bool {
    crate::cron::Schedule::parse(expression).is_some()
}

#[cfg(test)]
mod tests;
