//! What `opngw dev` runs for a component on the developer's machine (ADR-0124 §6): the same
//! install, build and start steps the preset's generated Dockerfile runs (ADR-0101), as shell
//! commands, or the component's own `dev` command.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::{Preset, node_script};

/// A component's `dev` key: the command `opngw dev` runs instead of the preset's steps
/// (deployments ignore it).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Dev {
    /// Shell command. Processes get `PORT`; an isolate's command writes its bundle to
    /// `OPNGW_DEV_OUT` and exits.
    pub command: String,
    /// `false`: the command reloads by itself (`next dev`, `air`, `uvicorn --reload`) and is not
    /// restarted when files change. Isolates always rebuild.
    #[serde(default = "yes", skip_serializing_if = "Clone::clone")]
    pub watch: bool,
}

const fn yes() -> bool {
    true
}

/// The local steps of a preset, as shell commands run in the build context (`sh -c`). Build
/// outputs go to `$OPNGW_DEV_OUT`, the component's directory under `.opngw/dev/build/`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LocalSteps {
    /// Installs the dependencies; skipped while [`installed`](Self::installed) exists.
    pub install: Option<String>,
    /// A path in the context that shows the dependencies are installed (`node_modules`);
    /// `None`: `opngw dev` installs once and remembers it in its state directory (the
    /// developer's virtualenv is theirs).
    pub installed: Option<&'static str>,
    /// Builds once before the start, and again after a change.
    pub build: Option<String>,
    /// Starts the server; `None` when `opngw dev` serves [`serve`](Self::serve) itself.
    pub start: Option<String>,
    /// Directories whose first existing one holds the static site (`static`).
    pub serve: Vec<&'static str>,
    /// Variables the Dockerfile sets (`NODE_ENV`, `HOST`, …); `PORT` is `opngw dev`'s.
    pub env: BTreeMap<&'static str, &'static str>,
    /// The Wrangler pack script runs after the build with `OPNGW_PACK_OUT=$OPNGW_DEV_OUT`
    /// (ADR-0122 §4): its output is an isolate bundle.
    pub pack: bool,
}

/// Default start command of the Node presets (the Dockerfile's `CMD`).
pub(super) const fn node_start(preset: Preset) -> &'static str {
    match preset {
        Preset::Astro => "node ./dist/server/entry.mjs",
        Preset::Angular => "node \"$(ls dist/*/server/server.mjs | head -n 1)\"",
        _ => "npm start",
    }
}

/// The Go preset's build into `/out` (the Dockerfile's).
pub(super) const GO_BUILD: &str =
    "mkdir -p /out && CGO_ENABLED=0 go build -trimpath -o /out/server .";

/// The `FastAPI` preset's install step (the Dockerfile's).
pub(super) const FASTAPI_INSTALL: &str = "if [ -f requirements.txt ]; then pip install --no-cache-dir -r requirements.txt; \
     elif [ -f pyproject.toml ]; then pip install --no-cache-dir .; fi \
     && pip install --no-cache-dir 'uvicorn[standard]'";

/// The `FastAPI` preset's start command (the Dockerfile's, on its fixed port).
pub(super) const FASTAPI_START: &str = "uvicorn main:app --host 0.0.0.0 --port 8000";

/// Installs Node.js dependencies with the lock file's package manager, without `corepack
/// enable` (which needs to write next to Node; developers have their package manager).
const NODE_INSTALL_LOCAL: &str = "if [ -f pnpm-lock.yaml ]; then pnpm install --frozen-lockfile; \
     elif [ -f yarn.lock ]; then yarn install --frozen-lockfile; \
     elif [ -f bun.lock ] || [ -f bun.lockb ]; then bun install --frozen-lockfile; \
     elif [ -f package-lock.json ]; then npm ci || npm ci --legacy-peer-deps; \
     else npm install || npm install --legacy-peer-deps; fi";

/// The Wrangler preset's build step (the Dockerfile's): the `build` script unless it deploys
/// with Wrangler itself.
pub(super) const WRANGLER_BUILD: &str = "if node -e 'const s = require(\"./package.json\").scripts?.build; \
     process.exit(s && !/wrangler\\s+deploy/.test(s) ? 0 : 1)'; then \
     if [ -f pnpm-lock.yaml ]; then pnpm run build; \
     elif [ -f yarn.lock ]; then yarn run build; else npm run build; fi; fi";

/// The Wrangler pack script (ADR-0122 §4) with the Workers runtime catalog it checks imports
/// against (ADR-0166 §3); it writes to `OPNGW_PACK_OUT`, default `/out`.
#[must_use]
pub fn wrangler_pack() -> String {
    super::WRANGLER_PACK.replacen(
        "const RUNTIME = null; // opngw:runtime-catalog",
        &format!(
            "const RUNTIME = {};",
            crate::workers_runtime::pack_catalog()
        ),
        1,
    )
}

/// Paths of the Dockerfile's build stage, rewritten to the developer's output directory: Go
/// builds into `/out` and runs from `/app`.
fn local_paths(command: &str) -> String {
    command
        .replace("/out/", "\"$OPNGW_DEV_OUT\"/")
        .replace("/out ", "\"$OPNGW_DEV_OUT\" ")
        .replace("/app/", "\"$OPNGW_DEV_OUT\"/")
}

impl Preset {
    /// The steps `opngw dev` runs for a component of this preset, as its Dockerfile would
    /// (ADR-0101): `build` replaces the build step and `start` the start command, as there.
    /// `None` for the workflow presets, which are not built.
    #[must_use]
    pub fn local(self, build: Option<&str>, start: Option<&str>) -> Option<LocalSteps> {
        let node = |default_start: &str| LocalSteps {
            install: Some(NODE_INSTALL_LOCAL.to_owned()),
            installed: Some("node_modules"),
            build: Some(build.map_or_else(|| node_script("build"), str::to_owned)),
            start: Some(start.unwrap_or(default_start).to_owned()),
            env: BTreeMap::from([
                ("NODE_ENV", "production"),
                ("HOST", "127.0.0.1"),
                ("HOSTNAME", "127.0.0.1"),
            ]),
            ..LocalSteps::default()
        };
        Some(match self {
            Self::Nextjs
            | Self::Vinext
            | Self::Hono
            | Self::Express
            | Self::Astro
            | Self::Angular => node(node_start(self)),
            Self::Static => LocalSteps {
                install: Some(NODE_INSTALL_LOCAL.to_owned()),
                installed: Some("node_modules"),
                build: Some(build.map_or_else(
                    || format!("if [ -f package.json ]; then {}; fi", node_script("build")),
                    str::to_owned,
                )),
                start: start.map(str::to_owned),
                serve: vec!["dist", "build", "out", "public", "."],
                ..LocalSteps::default()
            },
            Self::Go => LocalSteps {
                build: Some(local_paths(build.unwrap_or(GO_BUILD))),
                start: Some(
                    start.map_or_else(|| "exec \"$OPNGW_DEV_OUT/server\"".to_owned(), local_paths),
                ),
                ..LocalSteps::default()
            },
            Self::Fastapi => LocalSteps {
                install: Some(build.unwrap_or(FASTAPI_INSTALL).to_owned()),
                start: Some(start.map_or_else(
                    || {
                        FASTAPI_START.replace(
                            "--host 0.0.0.0 --port 8000",
                            "--host 127.0.0.1 --port \"$PORT\"",
                        )
                    },
                    str::to_owned,
                )),
                env: BTreeMap::from([("PYTHONUNBUFFERED", "1")]),
                ..LocalSteps::default()
            },
            Self::Wrangler => LocalSteps {
                install: Some(NODE_INSTALL_LOCAL.to_owned()),
                installed: Some("node_modules"),
                build: Some(build.unwrap_or(WRANGLER_BUILD).to_owned()),
                pack: true,
                ..LocalSteps::default()
            },
            Self::Python | Self::Typescript => return None,
        })
    }
}
