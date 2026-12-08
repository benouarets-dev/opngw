//! Translates the Wrangler configuration of a Cloudflare Workers project into an `opngw.yaml`
//! and the Dockerfile of its build (ADR-0122). No I/O: the control plane, the CLI and tests pass
//! the files' contents.

use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;
use serde_json::{Map, Value};

mod containers;
mod dispatch;
mod frameworks;
mod jsonc;
mod mapping;
mod pipelines;
mod runtime;

pub use frameworks::{Framework, detect as detect_framework};
pub use mapping::Mapping;

/// Wrangler's configuration files in the order Wrangler looks for them.
pub const CONFIG_FILES: [&str; 3] = ["wrangler.json", "wrangler.jsonc", "wrangler.toml"];
/// Every file the translator reads, relative to the project directory.
pub const READ_FILES: [&str; 6] = [
    "wrangler.json",
    "wrangler.jsonc",
    "wrangler.toml",
    "package.json",
    ".dev.vars.example",
    "cloudflare.config.ts",
];
/// The compatibility date of the workerd release opngw's runners ship (ADR-0166 §2).
pub use opngw_core::workers_runtime::WORKERD_DATE;
/// Where the catalog's codes are explained.
pub const DOCS: &str = "https://developers.opngw.com/reference/wrangler";
/// The component every translated Worker becomes.
pub const COMPONENT: &str = "worker";

/// Compatibility flags of the shipped workerd: `name -` or `name x` (experimental).
const FLAGS: &str = include_str!("flags.txt");

/// How serious a diagnostic is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    Error,
    Warning,
    Info,
}

/// One finding of the translation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Diagnostic {
    pub level: Level,
    /// Key path in Wrangler's notation (`d1_databases[0].binding`); empty for the whole file.
    pub path: String,
    /// The catalog's code (ADR-0122 §8).
    pub code: &'static str,
    pub message: String,
    /// The catalog entry.
    pub docs: String,
}

impl std::fmt::Display for Diagnostic {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.path.is_empty() {
            write!(f, "{} ({})", self.message, self.docs)
        } else {
            write!(f, "{}: {} ({})", self.path, self.message, self.docs)
        }
    }
}

/// What to translate.
#[derive(Debug, Clone, Default)]
pub struct Input {
    /// File contents by path relative to the project directory ([`READ_FILES`]).
    pub files: BTreeMap<String, String>,
    /// The route's host when the configuration has none (the stand-in for `workers.dev`).
    pub host: Option<String>,
}

/// The result: the manifest and Dockerfiles, or the errors.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Translation {
    /// The Wrangler file read; `None` when there is none.
    pub source: Option<String>,
    pub framework: Option<Framework>,
    pub ok: bool,
    /// `opngw.yaml` text (`None` with errors).
    pub manifest: Option<String>,
    /// Dockerfile per built component (`None` with errors).
    pub dockerfiles: Option<BTreeMap<String, String>>,
    pub diagnostics: Vec<Diagnostic>,
    /// The field-by-field preview: per Wrangler key path, the `opngw.yaml` path it became or
    /// why it was not imported (ADR-0122 addendum 2026-12-07).
    pub mapping: Vec<Mapping>,
    /// A cf CLI project (`cloudflare.config.ts` only): the build evaluates the configuration,
    /// and the manifest is provisional (one component that builds) until [`translate_built`]
    /// translates the configuration the build wrote.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub deferred: bool,
}

impl Translation {
    /// The error diagnostics, one per line.
    #[must_use]
    pub fn errors(&self) -> String {
        self.diagnostics
            .iter()
            .filter(|d| d.level == Level::Error)
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join("\n")
    }
}

/// The Wrangler file of a directory listing, in Wrangler's order.
#[must_use]
pub fn config_file<'a>(present: impl Fn(&str) -> bool + 'a) -> Option<&'static str> {
    CONFIG_FILES.into_iter().find(|f| present(f))
}

#[derive(Default)]
struct Out {
    diagnostics: Vec<Diagnostic>,
    mapping: Vec<Mapping>,
}

impl Out {
    fn push(
        &mut self,
        level: Level,
        path: impl Into<String>,
        code: &'static str,
        message: impl Into<String>,
    ) {
        self.diagnostics.push(Diagnostic {
            level,
            path: path.into(),
            code,
            message: message.into(),
            docs: format!("{DOCS}#{code}"),
        });
    }
    fn error(&mut self, path: impl Into<String>, code: &'static str, message: impl Into<String>) {
        self.push(Level::Error, path, code, message);
    }
    fn warn(&mut self, path: impl Into<String>, code: &'static str, message: impl Into<String>) {
        self.push(Level::Warning, path, code, message);
    }
    fn info(&mut self, path: impl Into<String>, code: &'static str, message: impl Into<String>) {
        self.push(Level::Info, path, code, message);
    }
}

/// Keys without an effect on opngw (info `no_effect`).
const NO_EFFECT: [&str; 17] = [
    "observability",
    "logpush",
    "placement",
    "usage_model",
    "account_id",
    "send_metrics",
    "keep_vars",
    "upload_source_maps",
    "dev",
    "$schema",
    "workers_dev",
    "preview_urls",
    "compliance_region",
    "first_party_worker",
    "legacy_env",
    "zone_id",
    "streaming_tail_consumers",
];

/// Keys Wrangler handles while bundling in the build (ADR-0122 §4).
const BUILD_KEYS: [&str; 14] = [
    "main",
    "rules",
    "no_bundle",
    "find_additional_modules",
    "base_dir",
    "preserve_file_names",
    "minify",
    "keep_names",
    "define",
    "alias",
    "tsconfig",
    "jsx_factory",
    "jsx_fragment",
    "build",
];

/// Where opngw's ROADMAP plans what is not there yet (ADR-0122 addendum 2026-12-05).
const ROADMAP: &str = "https://github.com/benouarets-dev/opngw/blob/main/ROADMAP.md";

/// Bindings without an opngw equivalent yet: what is planned (the ROADMAP item, all v0.2.0) and
/// what to use until then.
const UNSUPPORTED: [(&str, &str); 3] = [
    (
        "ai",
        "Workers AI comes as an ai binding with an AI gateway to the tenant's own provider keys (Mistral, OpenAI, Anthropic, …; no own GPU inference): ROADMAP M30, v0.2.3 (#m30--more-platform-products). Until then call the provider's HTTP API with a secret",
    ),
    (
        "vpc_services",
        "VPC services come with opngw's tunnels and backbone: ROADMAP M29, v0.2.2 (#m29--global-network-v022). Until then use a service binding to an opngw application",
    ),
    ("unsafe", "unsafe bindings are Cloudflare internals"),
];

/// Every other top-level key Wrangler knows (handled below), and opngw's own section.
const HANDLED: [&str; 41] = [
    "opngw",
    "containers",
    "pipelines",
    "dispatch_namespaces",
    "worker_loaders",
    "tail_consumers",
    "images",
    "media",
    "stream",
    "vectorize",
    "browser",
    "version_metadata",
    "ratelimits",
    "secrets_store_secrets",
    "analytics_engine_datasets",
    "mtls_certificates",
    "send_email",
    "name",
    "compatibility_date",
    "compatibility_flags",
    "vars",
    "secrets",
    "routes",
    "route",
    "triggers",
    "d1_databases",
    "kv_namespaces",
    "r2_buckets",
    "queues",
    "durable_objects",
    "migrations",
    "workflows",
    "services",
    "hyperdrive",
    "assets",
    "env",
    "limits",
    "site",
    "node_compat",
    "wasm_modules",
    "text_blobs",
];

/// opngw's own section of a Wrangler configuration (ADR-0122 addendum 2026-12-08):
/// `"opngw": { "memory": "256Mi" }` becomes the isolate's `resources.memory`, checked as the
/// manifest checks it (a size, 16Mi–512Mi). Wrangler warns about the unknown top-level field and
/// ignores it, so the configuration still deploys to Cloudflare. Other keys of the section are
/// warned about and ignored.
fn opngw_section(config: &Map<String, Value>, out: &mut Out) -> Option<String> {
    let section = config.get("opngw")?;
    let Some(section) = section.as_object() else {
        out.error(
            "opngw",
            "invalid_config",
            "opngw's section is an object: { \"memory\": \"256Mi\" }",
        );
        return None;
    };
    for key in section.keys().filter(|k| k.as_str() != "memory") {
        out.warn(
            format!("opngw.{key}"),
            "unknown_key",
            "not a key of opngw's section (memory); ignored",
        );
    }
    let memory = section.get("memory")?;
    let bytes = memory
        .as_str()
        .and_then(opngw_core::manifest::parse_size)
        .filter(|b| opngw_core::manifest::ISOLATE_MEMORY.contains(b));
    if bytes.is_none() {
        out.error(
            "opngw.memory",
            "invalid_config",
            "the isolate's memory as \"128Mi\" or \"256Mi\" (16Mi–512Mi; below 128Mi it is raised to 128Mi)",
        );
        return None;
    }
    memory.as_str().map(str::to_owned)
}

/// Whether a value says nothing: null, an empty list, object or text.
fn is_empty(value: &Value) -> bool {
    match value {
        Value::Null => true,
        Value::Array(a) => a.is_empty(),
        Value::Object(o) => o.is_empty(),
        Value::String(s) => s.is_empty(),
        _ => false,
    }
}

/// A message with its `(#anchor)` as a link into the ROADMAP.
fn roadmap_link(message: &str) -> String {
    match message.split_once(" (#") {
        Some((head, rest)) => match rest.split_once(')') {
            Some((anchor, tail)) => format!("{head} ({ROADMAP}#{anchor}){tail}"),
            None => message.to_owned(),
        },
        None => message.to_owned(),
    }
}

/// A DNS label from any name: lower case, `[^a-z0-9-]` → `-`, starting with a letter.
fn label(name: &str) -> String {
    let mut out: String = name
        .to_ascii_lowercase()
        .chars()
        .map(|c| {
            if c.is_ascii_lowercase() || c.is_ascii_digit() {
                c
            } else {
                '-'
            }
        })
        .collect();
    while out.contains("--") {
        out = out.replace("--", "-");
    }
    let mut out = out.trim_matches('-').to_owned();
    if !out.starts_with(|c: char| c.is_ascii_lowercase()) {
        out.insert_str(0, "w-");
    }
    out.truncate(63);
    out.trim_end_matches('-').to_owned()
}

fn is_identifier(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with(|c: char| c.is_ascii_digit())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'$')
}

/// Parses the configuration text by its file name.
fn parse(file: &str, text: &str) -> Result<Value, String> {
    if std::path::Path::new(file)
        .extension()
        .is_some_and(|e| e.eq_ignore_ascii_case("toml"))
    {
        let value: toml::Value = toml::from_str(text).map_err(|e| e.to_string())?;
        serde_json::to_value(value).map_err(|e| e.to_string())
    } else {
        serde_json::from_str(&jsonc::strip(text)).map_err(|e| e.to_string())
    }
}

/// A binding of the Worker, as opngw resources describe it.
#[derive(Debug, Clone)]
struct Binding {
    /// Name in `env`.
    name: String,
    /// The resource's YAML (kind and settings).
    resource: Map<String, Value>,
    /// Preferred resource name.
    resource_name: String,
    /// Where it was declared.
    path: String,
}

/// The application a service binding reaches.
fn service_of(b: &Binding) -> Option<String> {
    (kind_of(b) == "service")
        .then(|| b.resource.get("application").and_then(Value::as_str))
        .flatten()
        .map(str::to_owned)
}

fn kind_of(b: &Binding) -> &str {
    b.resource.get("kind").and_then(Value::as_str).unwrap_or("")
}

/// The PostgreSQL resource that stores the vector indexes (opngw ADR-0126 §4): `vectorize`, added
/// when the project has vector indexes and no PostgreSQL resource; with several, the first stores
/// them (a warning says which).
fn vector_store(
    resources: &mut BTreeMap<String, Value>,
    taken: &mut BTreeSet<String>,
    out: &mut Out,
) {
    let indexes: Vec<String> = resources
        .iter()
        .filter(|(_, r)| r["kind"] == "vectorize")
        .map(|(n, _)| n.clone())
        .collect();
    if indexes.is_empty() {
        return;
    }
    let stores: Vec<String> = resources
        .iter()
        .filter(|(_, r)| r["kind"] == "postgres")
        .map(|(n, _)| n.clone())
        .collect();
    match stores.as_slice() {
        [] => {
            let mut name = "vectorize".to_owned();
            let mut n = 2;
            while taken.contains(&name) || resources.contains_key(&name) {
                name = format!("vectorize-{n}");
                n += 1;
            }
            taken.insert(name.clone());
            resources.insert(name.clone(), serde_json::json!({ "kind": "postgres" }));
            out.info(
                "vectorize",
                "store_added",
                format!(
                    "the vector indexes live in a PostgreSQL instance of the environment, {name} (pgvector)"
                ),
            );
        }
        [_] => {}
        [first, ..] => {
            for index in &indexes {
                if let Some(Value::Object(r)) = resources.get_mut(index) {
                    r.insert("store".into(), Value::from(first.clone()));
                }
            }
            out.warn(
                "vectorize",
                "store_chosen",
                format!(
                    "the vector indexes live in the PostgreSQL resource {first}; set store in opngw.yaml for another"
                ),
            );
        }
    }
}

/// Bindings of one configuration level (top level or an `env.<name>` section).
#[allow(clippy::too_many_lines)]
fn bindings(
    level: &Map<String, Value>,
    at: &str,
    out: &mut Out,
    workflows: &mut Vec<(String, String, String)>,
) -> Vec<Binding> {
    let mut found = Vec::new();
    let list = |key: &str| -> Vec<(usize, Map<String, Value>)> {
        level
            .get(key)
            .and_then(Value::as_array)
            .map_or_else(Vec::new, |a| {
                a.iter()
                    .enumerate()
                    .filter_map(|(i, v)| v.as_object().map(|o| (i, o.clone())))
                    .collect()
            })
    };
    let text =
        |o: &Map<String, Value>, key: &str| o.get(key).and_then(Value::as_str).map(str::to_owned);
    let mut add = |name: Option<String>,
                   path: String,
                   resource: Value,
                   resource_name: String,
                   out: &mut Out| {
        let Some(name) = name.filter(|n| is_identifier(n)) else {
            out.error(
                path,
                "invalid_config",
                "a binding needs a name that is a JavaScript identifier",
            );
            return;
        };
        let Value::Object(resource) = resource else {
            return;
        };
        found.push(Binding {
            name,
            resource,
            resource_name: label(&resource_name),
            path,
        });
    };
    for (i, d) in list("d1_databases") {
        let path = format!("{at}d1_databases[{i}]");
        let name = text(&d, "binding");
        let resource_name = text(&d, "database_name")
            .or_else(|| name.clone())
            .unwrap_or_default();
        add(
            name,
            path,
            serde_json::json!({ "kind": "sqlite" }),
            resource_name,
            out,
        );
    }
    for (i, k) in list("kv_namespaces") {
        let name = text(&k, "binding");
        let resource_name = name.clone().unwrap_or_default();
        add(
            name,
            format!("{at}kv_namespaces[{i}]"),
            serde_json::json!({ "kind": "kv" }),
            resource_name,
            out,
        );
    }
    for (i, r) in list("r2_buckets") {
        let path = format!("{at}r2_buckets[{i}]");
        if r.contains_key("jurisdiction") {
            out.warn(
                format!("{path}.jurisdiction"),
                "not_enforced",
                "opngw stores the bucket on its own storage nodes; the jurisdiction does not apply",
            );
        }
        let name = text(&r, "binding");
        let resource_name = text(&r, "bucket_name")
            .or_else(|| name.clone())
            .unwrap_or_default();
        add(
            name,
            path,
            serde_json::json!({ "kind": "bucket" }),
            resource_name,
            out,
        );
    }
    if let Some(queues) = level.get("queues").and_then(Value::as_object) {
        for (i, p) in queues
            .get("producers")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .enumerate()
        {
            let Some(p) = p.as_object() else { continue };
            let path = format!("{at}queues.producers[{i}]");
            let mut resource = serde_json::json!({ "kind": "queue" });
            if let Some(delay) = p
                .get("delivery_delay")
                .and_then(Value::as_u64)
                .filter(|d| *d > 0)
            {
                resource["delivery_delay"] = Value::from(format!("{delay}s"));
            }
            let queue = text(p, "queue").unwrap_or_default();
            add(text(p, "binding"), path, resource, queue, out);
        }
    }
    // Vectorize (opngw ADR-0126): a vector index named after the index, cosine unless opngw.yaml
    // says otherwise, its dimensions fixed by the first write (Wrangler's configuration does not
    // carry them); the store is added below when the project has no PostgreSQL resource.
    for (i, v) in list("vectorize") {
        let name = text(&v, "binding");
        let resource_name = text(&v, "index_name")
            .or_else(|| name.clone())
            .unwrap_or_default();
        add(
            name,
            format!("{at}vectorize[{i}]"),
            serde_json::json!({ "kind": "vectorize", "metric": "cosine" }),
            resource_name,
            out,
        );
    }
    // Browser Run (opngw ADR-0130): `browser = { binding }` is one headless Chromium binding;
    // `remote` (Wrangler's local development) does not apply.
    if let Some(b) = level.get("browser").and_then(Value::as_object) {
        let name = text(b, "binding");
        let resource_name = name.clone().unwrap_or_default();
        add(
            name,
            format!("{at}browser"),
            serde_json::json!({ "kind": "browser" }),
            resource_name,
            out,
        );
    }
    // Images (opngw ADR-0131 §8): a kind: images resource, which also turns on /cdn-cgi/image/
    // URL transformations on the application's hosts.
    if let Some(images) = level.get("images").and_then(Value::as_object) {
        add(
            text(images, "binding"),
            format!("{at}images"),
            serde_json::json!({ "kind": "images" }),
            "images".to_owned(),
            out,
        );
    }
    // Stream and Media Transformations (opngw ADR-0131 §7, §8): kind: stream reaches the tenant's
    // Stream library, kind: media runs transformations in the transcoder.
    for (key, kind) in [("stream", "stream"), ("media", "media")] {
        if let Some(binding) = level.get(key).and_then(Value::as_object) {
            add(
                text(binding, "binding"),
                format!("{at}{key}"),
                serde_json::json!({ "kind": kind }),
                kind.to_owned(),
                out,
            );
        }
    }
    for (i, d) in list("hyperdrive") {
        let name = text(&d, "binding");
        let resource_name = name.clone().unwrap_or_default();
        add(
            name,
            format!("{at}hyperdrive[{i}]"),
            serde_json::json!({ "kind": "postgres" }),
            resource_name,
            out,
        );
    }
    for (i, s) in list("services") {
        let path = format!("{at}services[{i}]");
        let Some(service) = text(&s, "service") else {
            out.error(path, "invalid_config", "a service binding needs service");
            continue;
        };
        let mut resource = serde_json::json!({ "kind": "service", "application": label(&service), "component": COMPONENT });
        if let Some(env) = text(&s, "environment") {
            resource["environment"] = Value::from(label(&env));
        }
        // A named entrypoint: a WorkerEntrypoint class of the target (requests and RPC).
        match s.get("entrypoint").map(Value::as_str) {
            None => {}
            Some(Some(e)) if is_identifier(e) && !e.contains('$') && e != "default" => {
                resource["entrypoint"] = Value::from(e);
            }
            Some(_) => {
                out.error(
                    format!("{path}.entrypoint"),
                    "invalid_config",
                    "an entrypoint is the name of a class the target exports",
                );
                continue;
            }
        }
        let name = text(&s, "binding");
        let resource_name = name.clone().unwrap_or_default();
        add(name, path, resource, resource_name, out);
    }
    if let Some(objects) = level.get("durable_objects").and_then(Value::as_object) {
        for (i, o) in objects
            .get("bindings")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .enumerate()
        {
            let Some(o) = o.as_object() else { continue };
            let path = format!("{at}durable_objects.bindings[{i}]");
            if o.contains_key("script_name") {
                out.error(format!("{path}.script_name"), "cross_script_object", "a Durable Object class of another Worker cannot be bound; on opngw a namespace belongs to the application that exports its class");
                continue;
            }
            if o.contains_key("environment") {
                out.error(
                    format!("{path}.environment"),
                    "named_entrypoint",
                    "a Durable Object of another environment cannot be bound",
                );
                continue;
            }
            let Some(class) = text(o, "class_name") else {
                out.error(
                    path,
                    "invalid_config",
                    "a Durable Object binding needs class_name",
                );
                continue;
            };
            let name = text(o, "name");
            let resource_name = name.clone().unwrap_or_default();
            add(
                name,
                path,
                serde_json::json!({ "kind": "durable_object", "class_name": class, "component": COMPONENT }),
                resource_name,
                out,
            );
        }
    }
    for (i, w) in list("workflows") {
        let path = format!("{at}workflows[{i}]");
        if w.contains_key("script_name") {
            out.error(format!("{path}.script_name"), "cross_script_object", "a workflow class of another Worker cannot be bound; on opngw a workflow belongs to the application that exports its class");
            continue;
        }
        let (Some(name), Some(class)) = (text(&w, "name"), text(&w, "class_name")) else {
            out.error(
                path,
                "invalid_config",
                "a workflow needs name and class_name",
            );
            continue;
        };
        let component = label(&name);
        workflows.push((component.clone(), class, path.clone()));
        let binding = text(&w, "binding");
        let resource_name = binding.clone().unwrap_or_default();
        add(
            binding,
            path,
            serde_json::json!({ "kind": "workflow", "workflow": component }),
            resource_name,
            out,
        );
    }
    if EMAIL_BINDING {
        found.extend(send_email(level, at, out));
    }
    found
}

/// Whether `send_email` becomes ADR-0108's `kind: email` resource (else `unsupported_binding`).
const EMAIL_BINDING: bool = true;
/// Most addresses in one list of a `send_email` binding.
const MAX_ADDRESSES: usize = opngw_core::manifest::EMAIL_MAX_ENTRIES;

/// An addr-spec (`local@domain`), or with `domain_ok` also a bare domain (any address there).
fn address(value: &str, domain_ok: bool) -> bool {
    opngw_core::manifest::is_email_address(value)
        || (domain_ok
            && !value.contains('@')
            && opngw_core::manifest::is_email_address(&format!("x@{value}")))
}

/// `send_email` bindings as `kind: email` resources (ADR-0108 addendum): Cloudflare's `name` is
/// the binding, the address fields carry over one to one.
fn send_email(level: &Map<String, Value>, at: &str, out: &mut Out) -> Vec<Binding> {
    let mut found = Vec::new();
    for (i, e) in level
        .get("send_email")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .enumerate()
    {
        let path = format!("{at}send_email[{i}]");
        let Some(name) = e
            .get("name")
            .and_then(Value::as_str)
            .filter(|n| is_identifier(n))
        else {
            out.error(
                path,
                "invalid_config",
                "a send_email binding needs a name that is a JavaScript identifier",
            );
            continue;
        };
        let mut resource = Map::new();
        resource.insert("kind".into(), Value::from("email"));
        let mut ok = true;
        if let Some(d) = e.get("destination_address") {
            if let Some(d) = d.as_str().filter(|d| address(d, false)) {
                resource.insert("destination_address".into(), Value::from(d));
            } else {
                out.error(
                    format!("{path}.destination_address"),
                    "invalid_config",
                    "an email address (local@domain)",
                );
                ok = false;
            }
        }
        for (key, domain_ok) in [
            ("allowed_destination_addresses", false),
            ("allowed_sender_addresses", true),
        ] {
            let Some(list) = e.get(key) else { continue };
            let values: Option<Vec<&str>> = list
                .as_array()
                .and_then(|a| a.iter().map(Value::as_str).collect());
            match values {
                Some(v) if v.len() <= MAX_ADDRESSES && v.iter().all(|a| address(a, domain_ok)) => {
                    resource.insert(key.into(), Value::from(v));
                }
                _ => {
                    out.error(
                        format!("{path}.{key}"),
                        "invalid_config",
                        format!(
                            "at most {MAX_ADDRESSES} email addresses{}",
                            if domain_ok { " or domains" } else { "" }
                        ),
                    );
                    ok = false;
                }
            }
        }
        if resource.contains_key("destination_address")
            && resource.contains_key("allowed_destination_addresses")
        {
            out.error(
                path.clone(),
                "binding_conflict",
                "destination_address and allowed_destination_addresses exclude each other",
            );
            ok = false;
        }
        if ok {
            found.push(Binding {
                name: name.to_owned(),
                resource,
                resource_name: label(name),
                path,
            });
        }
    }
    found
}

/// The classes whose storage another class keeps (Wrangler's `migrations`, in order): the new
/// class name → the class its storage was made for and, for a class moved from another Worker
/// (`transferred_classes` with another `from_script`, ADR-0134 §2), that Worker's application. A
/// `transferred_classes` entry from this Worker itself is a rename.
fn storage_classes(
    config: &Map<String, Value>,
    worker: Option<&str>,
    out: &mut Out,
) -> BTreeMap<String, (String, Option<String>)> {
    let mut storage: BTreeMap<String, (String, Option<String>)> = BTreeMap::new();
    for (i, m) in config
        .get("migrations")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .enumerate()
    {
        for key in ["renamed_classes", "transferred_classes"] {
            for (j, r) in m
                .get(key)
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .enumerate()
            {
                let path = format!("migrations[{i}].{key}[{j}]");
                let field = |f: &str| r.get(f).and_then(Value::as_str);
                let (Some(from), Some(to)) = (field("from"), field("to")) else {
                    out.error(path, "invalid_config", "a migration names from and to");
                    continue;
                };
                if !is_identifier(from) || !is_identifier(to) {
                    out.error(path, "invalid_config", "from and to are class names");
                    continue;
                }
                let script = field("from_script").map(label);
                if key == "transferred_classes" && script.as_deref() != worker {
                    let Some(script) = script else {
                        out.error(
                            format!("{path}.from_script"),
                            "invalid_config",
                            "a transfer names the Worker the class comes from",
                        );
                        continue;
                    };
                    // The class's objects come from that application's storage (ADR-0134 §2).
                    storage.insert(to.to_owned(), (from.to_owned(), Some(script)));
                    continue;
                }
                let root = storage
                    .remove(from)
                    .unwrap_or_else(|| (from.to_owned(), None));
                storage.insert(to.to_owned(), root);
            }
        }
    }
    storage.retain(|to, (root, application)| to != root || application.is_some());
    storage
}

/// A route pattern as host and path prefix.
fn route(pattern: &str) -> Result<(String, String), String> {
    let pattern = pattern
        .trim_start_matches("https://")
        .trim_start_matches("http://");
    let (host, path) = pattern
        .split_once('/')
        .map_or((pattern, ""), |(h, p)| (h, p));
    let host_ok = host
        .strip_prefix("*.")
        .unwrap_or(host)
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
        && !host.is_empty();
    if !host_ok {
        return Err(format!("host {host} is not a host name or *.<domain>"));
    }
    let prefix = format!("/{}", path.strip_suffix('*').unwrap_or(path));
    if prefix.contains('*') {
        return Err("a * is allowed only as *.<domain> or at the end of the path".into());
    }
    Ok((host.to_ascii_lowercase(), prefix))
}

/// Checks the compatibility date and flags against the shipped workerd.
fn compatibility(config: &Map<String, Value>, out: &mut Out) -> Option<(String, Vec<String>)> {
    let Some(date) = config.get("compatibility_date").and_then(Value::as_str) else {
        out.error(
            "compatibility_date",
            "missing_compatibility_date",
            "Wrangler requires a compatibility_date (YYYY-MM-DD)",
        );
        return None;
    };
    let valid = date.len() == 10
        && date.bytes().enumerate().all(|(i, b)| {
            if i == 4 || i == 7 {
                b == b'-'
            } else {
                b.is_ascii_digit()
            }
        });
    if !valid {
        out.error(
            "compatibility_date",
            "invalid_config",
            format!("{date} is not a date (YYYY-MM-DD)"),
        );
        return None;
    }
    if date > WORKERD_DATE {
        out.warn("compatibility_date", "compatibility_date_clamped", format!("{date} is newer than opngw's workerd ({WORKERD_DATE}); the Worker runs with workerd's behaviour of {WORKERD_DATE}"));
    }
    let known: BTreeMap<&str, bool> = FLAGS
        .lines()
        .filter_map(|l| l.split_once(' ').map(|(n, x)| (n, x == "x")))
        .collect();
    let mut flags = Vec::new();
    for (i, flag) in config
        .get("compatibility_flags")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .enumerate()
    {
        let path = format!("compatibility_flags[{i}]");
        let Some(flag) = flag.as_str() else {
            out.error(path, "invalid_config", "a flag is a string");
            continue;
        };
        match known.get(flag) {
            None => out.error(path, "unknown_compatibility_flag", format!("{flag} is not a flag of opngw's workerd ({WORKERD_DATE})")),
            Some(true) => out.error(path, "experimental_compatibility_flag", format!("{flag} is experimental; workerd runs it only with --experimental, which opngw does not use")),
            Some(false) => flags.push(flag.to_owned()),
        }
    }
    Some((date.to_owned(), flags))
}

/// Translates a project directory's files (ADR-0122).
#[must_use]
#[allow(clippy::too_many_lines)]
pub fn translate(input: &Input) -> Translation {
    let mut out = Out::default();
    let framework = frameworks::detect(input.files.get("package.json").map(String::as_str));
    let Some(source) = config_file(|f| input.files.contains_key(f)) else {
        if input.files.contains_key("cloudflare.config.ts") {
            out.info(
                CF_CONFIG,
                "cloudflare_config_ts",
                "cloudflare.config.ts is evaluated by the project's build (the Cloudflare Vite plugin writes the cf Build Output or a Wrangler configuration); the bindings are translated from what the build wrote",
            );
            let name = input
                .files
                .get("package.json")
                .and_then(|p| serde_json::from_str::<Value>(p).ok())
                .and_then(|p| p.get("name").and_then(Value::as_str).map(label));
            return deferred(input, framework, out, CF_CONFIG, name);
        }
        out.error(
            "",
            "no_wrangler_config",
            "no opngw.yaml and no wrangler.json, wrangler.jsonc or wrangler.toml",
        );
        return finish(None, framework, out, None);
    };
    let config = match parse(source, &input.files[source]) {
        Ok(Value::Object(config)) => config,
        Ok(_) => {
            out.error("", "invalid_config", format!("{source} is not an object"));
            return finish(Some(source), framework, out, None);
        }
        Err(e) => {
            out.error("", "invalid_config", format!("{source}: {e}"));
            return finish(Some(source), framework, out, None);
        }
    };
    // A Wrangler file without main and assets whose framework build writes the rest (Nitro's
    // deployConfig, SolidStart): Wrangler deploys the redirected configuration the build wrote,
    // so opngw translates that one, as for cloudflare.config.ts.
    let has = |k: &str| config.get(k).is_some_and(|v| !is_empty(v));
    if !has("main") && !has("assets") && framework.as_ref().is_some_and(|f| f.build.is_some()) {
        out.info(
            "main",
            "framework_config",
            format!("{source} has neither main nor assets: the framework's build writes the Worker's configuration, and the bindings are translated from what it wrote"),
        );
        let name = config.get("name").and_then(Value::as_str).map(label);
        return deferred(input, framework, out, source, name);
    }
    let built = translate_config(&config, source, input, framework.as_ref(), &mut out, false);
    finish(Some(source), framework, out, built)
}

/// The configuration file of a cf CLI project.
pub const CF_CONFIG: &str = "cloudflare.config.ts";

/// The provisional translation of a cf CLI project (`cloudflare.config.ts`, ADR-0122 addendum
/// 2026-12-05): TypeScript that only its own build can evaluate (it imports `cf/config`, may be a
/// function of the mode and await helpers). The manifest has the one component that builds
/// (`WRANGLER_CONFIG=cloudflare.config.ts`); the build's Wrangler configuration is translated by
/// [`translate_built`] before the deployment provisions anything.
fn deferred(
    input: &Input,
    framework: Option<Framework>,
    mut out: Out,
    source: &str,
    name: Option<String>,
) -> Translation {
    let name = name.unwrap_or_else(|| COMPONENT.to_owned());
    let config = serde_json::json!({
        "name": name,
        "compatibility_date": WORKERD_DATE,
        "main": "index.js",
    });
    let Value::Object(config) = config else {
        unreachable!("an object")
    };
    let built = translate_config(&config, source, input, framework.as_ref(), &mut out, true);
    // What the provisional configuration made up says nothing about the project.
    out.diagnostics.retain(|d| {
        matches!(d.code, "cloudflare_config_ts" | "framework_config") || d.level == Level::Error
    });
    let mut t = finish(Some(source), framework, out, built);
    t.deferred = true;
    // The configuration is the build's: its mapping comes with the build's translation.
    t.mapping = vec![
        Mapping::to(source, format!("components.{COMPONENT}.build"))
            .note("evaluated by the build; the build's configuration is mapped before deploying"),
    ];
    t
}

/// Translates the Wrangler configuration a cf CLI project's build wrote (`built`, JSON, from the
/// build output's `opngw:config` lines, see [`built_config`]), with the project's other files;
/// `name` keeps the application's name (the provisional translation's).
#[must_use]
pub fn translate_built(input: &Input, built: &str, name: Option<&str>) -> Translation {
    let mut files = input.files.clone();
    files.retain(|k, _| !CONFIG_FILES.contains(&k.as_str()) && k != CF_CONFIG);
    let built = match (name, serde_json::from_str::<Value>(built)) {
        (Some(name), Ok(Value::Object(mut config))) => {
            config.insert("name".into(), Value::from(name));
            Value::Object(config).to_string()
        }
        _ => built.to_owned(),
    };
    files.insert("wrangler.json".to_owned(), built);
    let mut t = translate(&Input {
        files,
        host: input.host.clone(),
    });
    // The build wrote the configuration with every key Wrangler resolves; keys opngw does not
    // know there are Wrangler's, not the project's typos.
    t.diagnostics.retain(|d| d.code != "unknown_key");
    for d in &mut t.diagnostics {
        if !d.path.is_empty() {
            d.path = format!("{CF_CONFIG} (built): {}", d.path);
        }
    }
    t.mapping.retain(|m| m.code != Some("unknown_key"));
    for m in &mut t.mapping {
        m.wrangler = format!("{CF_CONFIG} (built): {}", m.wrangler);
    }
    t.source = Some(CF_CONFIG.to_owned());
    t
}

/// The configuration a cf CLI project's build printed (`opngw:config i/n <base64>` lines and
/// `opngw:config-sha256 <hex>`, in the build's prefixed output), checked against its digest.
///
/// # Errors
///
/// A message when the output has no complete, matching configuration.
pub fn built_config(log: &str) -> Result<String, String> {
    use base64::Engine as _;
    let mut chunks: BTreeMap<usize, String> = BTreeMap::new();
    let mut total = None;
    let mut digest = None;
    for line in log.lines() {
        if let Some(at) = line.find("opngw:config-sha256 ") {
            digest = Some(line[at + "opngw:config-sha256 ".len()..].trim().to_owned());
        } else if let Some(at) = line.find("opngw:config ") {
            let rest = &line[at + "opngw:config ".len()..];
            let Some((position, data)) = rest.split_once(' ') else {
                continue;
            };
            let Some((i, n)) = position.split_once('/') else {
                continue;
            };
            let (Ok(i), Ok(n)) = (i.parse::<usize>(), n.parse::<usize>()) else {
                continue;
            };
            total = Some(n);
            chunks.insert(i, data.trim().to_owned());
        }
    }
    let (Some(total), Some(digest)) = (total, digest) else {
        return Err(
            "the build output has no configuration of cloudflare.config.ts (opngw:config lines)"
                .into(),
        );
    };
    if chunks.len() != total || (1..=total).any(|i| !chunks.contains_key(&i)) {
        return Err(format!(
            "the build output has {} of {total} parts of the configuration",
            chunks.len()
        ));
    }
    let encoded: String = chunks.into_values().collect();
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(encoded)
        .map_err(|e| format!("the configuration in the build output is not base64: {e}"))?;
    let text = String::from_utf8(bytes).map_err(|_| "the configuration is not UTF-8".to_owned())?;
    if sha256_hex(&text) != digest {
        return Err("the configuration in the build output does not match its digest".into());
    }
    Ok(text)
}

/// SHA-256 of `text` in lowercase hex.
fn sha256_hex(text: &str) -> String {
    use std::fmt::Write as _;
    ring::digest::digest(&ring::digest::SHA256, text.as_bytes())
        .as_ref()
        .iter()
        .fold(String::new(), |mut out, b| {
            let _ = write!(out, "{b:02x}");
            out
        })
}

fn finish(
    source: Option<&str>,
    framework: Option<Framework>,
    mut out: Out,
    built: Option<(String, BTreeMap<String, String>)>,
) -> Translation {
    out.diagnostics.sort_by_key(|d| d.level);
    mapping::merge(&mut out.mapping, &out.diagnostics);
    let ok = !out.diagnostics.iter().any(|d| d.level == Level::Error) && built.is_some();
    let (manifest, dockerfiles) = match built {
        Some((m, d)) if ok => (Some(m), Some(d)),
        _ => (None, None),
    };
    Translation {
        source: source.map(str::to_owned),
        framework,
        ok,
        manifest,
        dockerfiles,
        diagnostics: out.diagnostics,
        mapping: out.mapping,
        deferred: false,
    }
}

#[allow(clippy::too_many_lines)]
fn translate_config(
    config: &Map<String, Value>,
    source: &str,
    input: &Input,
    framework: Option<&Framework>,
    out: &mut Out,
    deferred: bool,
) -> Option<(String, BTreeMap<String, String>)> {
    // Keys: classify every top-level key.
    // A key without a value (null, [], {}, "") is as if it were not there: the configurations
    // Wrangler resolves (a framework's redirected one, a cf CLI project's) list every key.
    let config: Map<String, Value> = config
        .iter()
        .filter(|(_, v)| !is_empty(v))
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    let config = &config;
    for key in config.keys() {
        let key = key.as_str();
        if key == "send_email" && !EMAIL_BINDING {
            out.error(
                key,
                "unsupported_binding",
                "the email sending binding is not available",
            );
        } else if let Some((_, instead)) = UNSUPPORTED.iter().find(|(k, _)| *k == key) {
            out.error(key, "unsupported_binding", roadmap_link(instead));
        } else if NO_EFFECT.contains(&key) {
            out.info(key, "no_effect", "has no effect on opngw");
        } else if !HANDLED.contains(&key) && !BUILD_KEYS.contains(&key) {
            out.warn(
                key,
                "unknown_key",
                "not a key opngw knows from Wrangler; ignored",
            );
        }
    }
    if config.contains_key("site") {
        out.error("site", "workers_sites", "Workers Sites is deprecated on Cloudflare too; serve the directory with assets: { directory }");
    }
    if config.get("node_compat").and_then(Value::as_bool) == Some(true) {
        out.error(
            "node_compat",
            "node_compat_legacy",
            "use compatibility_flags: [\"nodejs_compat\"] instead",
        );
    }
    for key in ["wasm_modules", "text_blobs", "data_blobs"] {
        if config.contains_key(key) {
            out.error(key, "service_worker_format", "only service-worker Workers use it; opngw runs ES modules (export default { fetch })");
        }
    }
    if let Some(limits) = config.get("limits").and_then(Value::as_object) {
        if limits.contains_key("cpu_ms") {
            out.warn("limits.cpu_ms", "not_enforced", "workerd has no per-request CPU limit; the runner replaces a host that stops answering for 10 s");
        }
        if limits.contains_key("subrequests") {
            out.info("limits.subrequests", "no_effect", "has no effect on opngw");
        }
    }
    let mut map: Vec<Mapping> = Vec::new();
    let name = config.get("name").and_then(Value::as_str).map(label);
    if let (Some(original), Some(name)) = (config.get("name").and_then(Value::as_str), &name) {
        let m = Mapping::to("name", "name");
        map.push(if original == name {
            m
        } else {
            m.note(format!("{original} as a label: {name}"))
        });
    }
    let storage = storage_classes(config, name.as_deref(), out);
    if name.is_none() {
        out.error("name", "invalid_config", "the Worker needs a name");
    }
    let compat = compatibility(config, out);
    let main = config.get("main").and_then(Value::as_str);
    if main.is_some() {
        map.push(
            Mapping::to(
                "main",
                format!("components.{COMPONENT}.build.args.WRANGLER_MAIN"),
            )
            .note("bundled by Wrangler in the build"),
        );
    }
    let memory = opngw_section(config, out);
    if memory.is_some() {
        map.push(
            Mapping::to(
                "opngw.memory",
                format!("components.{COMPONENT}.resources.memory"),
            )
            .note("the isolate's memory budget; Wrangler warns about the section and ignores it"),
        );
    }
    if config.contains_key("assets") {
        map.push(
            Mapping::to(
                "assets",
                format!("components.{COMPONENT}.build.args.WRANGLER_ASSETS"),
            )
            .note("served by the runner from the build's asset directory"),
        );
    }
    if main.is_some_and(|m| {
        std::path::Path::new(m)
            .extension()
            .is_some_and(|e| e.eq_ignore_ascii_case("py"))
    }) {
        out.error("main", "python_worker", "Python Workers are not supported yet; opngw runs JavaScript and WebAssembly isolates (Python runs as a container: add an opngw.yaml)");
    }
    let assets = config.get("assets").and_then(Value::as_object);
    if main.is_none() && assets.is_none() {
        out.error("main", "invalid_config", "the Worker needs main or assets");
    }
    if let Some(assets) = assets {
        if let Some(b) = assets.get("binding").and_then(Value::as_str)
            && !is_identifier(b)
        {
            out.error(
                "assets.binding",
                "invalid_config",
                "a binding name is a JavaScript identifier",
            );
        }
        for (key, allowed) in [
            (
                "html_handling",
                &[
                    "auto-trailing-slash",
                    "force-trailing-slash",
                    "drop-trailing-slash",
                    "none",
                ][..],
            ),
            (
                "not_found_handling",
                &["none", "404-page", "single-page-application"][..],
            ),
        ] {
            if let Some(v) = assets.get(key).and_then(Value::as_str)
                && !allowed.contains(&v)
            {
                out.error(
                    format!("assets.{key}"),
                    "invalid_config",
                    format!("{v} is not one of {}", allowed.join(", ")),
                );
            }
        }
    }

    // Variables, secrets.
    let mut env: BTreeMap<String, String> = BTreeMap::new();
    let mut json_vars: Vec<String> = Vec::new();
    let vars = |level: &Map<String, Value>,
                at: &str,
                out: &mut Out|
     -> (BTreeMap<String, String>, Vec<String>) {
        let mut found = BTreeMap::new();
        let mut json = Vec::new();
        for (k, v) in level
            .get("vars")
            .and_then(Value::as_object)
            .into_iter()
            .flatten()
        {
            if !is_identifier(k) || k.starts_with("OPNGW") {
                out.error(
                    format!("{at}vars.{k}"),
                    "invalid_config",
                    "a variable name is a JavaScript identifier not starting with OPNGW",
                );
                continue;
            }
            match v {
                Value::String(s) => {
                    found.insert(k.clone(), s.clone());
                }
                other => {
                    found.insert(k.clone(), other.to_string());
                    json.push(k.clone());
                }
            }
        }
        (found, json)
    };
    let (top_vars, top_json) = vars(config, "", out);
    for k in top_vars.keys() {
        let m = Mapping::to(
            format!("vars.{k}"),
            format!("components.{COMPONENT}.env.{k}"),
        );
        map.push(if top_json.contains(k) {
            m.note("a JSON value: the Worker sees the parsed value")
        } else {
            m
        });
    }
    env.extend(top_vars);
    json_vars.extend(top_json);
    let mut secrets: BTreeMap<String, Value> = BTreeMap::new();
    let mut secret_refs: BTreeMap<String, String> = BTreeMap::new();
    for (i, s) in config
        .get("secrets")
        .and_then(|s| s.get("required"))
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .enumerate()
    {
        match s.as_str().filter(|s| is_identifier(s) && s.len() <= 64) {
            Some(s) => {
                map.push(
                    Mapping::to(format!("secrets.required[{i}]"), format!("secrets.{s}"))
                        .note("the name only; set the value with opngw app secret set"),
                );
                secrets.insert(s.to_owned(), serde_json::json!({ "description": format!("{s} of the Worker (secrets.required in {source})") }));
                secret_refs.insert(s.to_owned(), s.to_owned());
            }
            None => out.error(
                format!("secrets.required[{i}]"),
                "invalid_config",
                "a secret name is a JavaScript identifier of at most 64 characters",
            ),
        }
    }
    if let Some(example) = input.files.get(".dev.vars.example") {
        map.push(Mapping {
            wrangler: ".dev.vars.example".into(),
            opngw: None,
            code: None,
            note: Some("secret names only; values are never read or imported".into()),
            application: None,
        });
        let names: Vec<&str> = example
            .lines()
            .filter_map(|l| l.split_once('=').map(|(k, _)| k.trim()))
            .filter(|k| is_identifier(k) && !secret_refs.contains_key(*k) && !env.contains_key(*k))
            .collect();
        if !names.is_empty() {
            out.info(".dev.vars.example", "secret_names", format!("set these with opngw app secret set (or list them in secrets.required to have them asked for): {}", names.join(", ")));
        }
    }

    // Routes and triggers.
    let mut routes = Vec::new();
    let mut patterns: Vec<(String, Value)> = Vec::new();
    if let Some(r) = config.get("route") {
        patterns.push(("route".into(), r.clone()));
    }
    for (i, r) in config
        .get("routes")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .enumerate()
    {
        patterns.push((format!("routes[{i}]"), r.clone()));
    }
    for (path, r) in patterns {
        let mapped_path = path.clone();
        let pattern = r
            .as_str()
            .or_else(|| r.get("pattern").and_then(Value::as_str));
        let Some(pattern) = pattern else {
            out.error(path, "route_pattern", "a route is a pattern or { pattern }");
            continue;
        };
        match route(pattern) {
            Ok((host, prefix)) => {
                let mut route = serde_json::json!({ "host": host, "access": { "public": true }, "websocket": true });
                if prefix != "/" {
                    route["prefix"] = Value::from(prefix);
                }
                map.push(
                    Mapping::to(
                        mapped_path,
                        format!("components.{COMPONENT}.routes[{}]", routes.len()),
                    )
                    .note("no DNS change: point the host at opngw yourself"),
                );
                routes.push(route);
            }
            Err(e) => out.error(path, "route_pattern", e),
        }
    }
    if routes.is_empty() {
        match input.host.as_deref() {
            Some(host) => routes.push(serde_json::json!({ "host": host.to_ascii_lowercase(), "access": { "public": true }, "websocket": true })),
            None => out.warn("routes", "no_route", "no routes and no host: the Worker is reachable only through service bindings until a host is set"),
        }
    }
    let crons: Vec<String> = config
        .get("triggers")
        .and_then(|t| t.get("crons"))
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|c| c.as_str().map(str::to_owned))
        .collect();
    for (i, _) in crons.iter().enumerate() {
        map.push(Mapping::to(
            format!("triggers.crons[{i}]"),
            format!("components.{COMPONENT}.triggers.cron[{i}]"),
        ));
    }
    if crons.len() > opngw_core::manifest::MAX_CRON {
        out.error(
            "triggers.crons",
            "too_many",
            format!("at most {} cron triggers", opngw_core::manifest::MAX_CRON),
        );
    }

    // Bindings: the top level, then every environment's (a union by binding name).
    let mut workflows = Vec::new();
    let mut all = bindings(config, "", out, &mut workflows);
    // Every declaration of a binding (top level and environments), for the mapping.
    let mut declared: Vec<(String, String, Option<String>)> = all
        .iter()
        .map(|b| (b.path.clone(), b.name.clone(), service_of(b)))
        .collect();
    let mut environments: BTreeMap<String, Value> = BTreeMap::new();
    let envs = config.get("env").and_then(Value::as_object);
    for (env_name, section) in envs.into_iter().flatten() {
        let Some(section) = section.as_object() else {
            continue;
        };
        let at = format!("env.{env_name}.");
        mapping::environment_keys(&at, section, out);
        let mut env_workflows = Vec::new();
        for b in bindings(section, &at, out, &mut env_workflows) {
            declared.push((b.path.clone(), b.name.clone(), service_of(&b)));
            let existing = all
                .iter()
                .find(|a| a.name == b.name)
                .map(|a| (kind_of(a).to_owned(), a.path.clone()));
            match existing {
                Some((kind, path)) if kind != kind_of(&b) => out.error(
                    b.path.clone(),
                    "binding_conflict",
                    format!(
                        "{} is a {kind} binding at {path} and a {} binding here",
                        b.name,
                        kind_of(&b)
                    ),
                ),
                Some(_) => {}
                None => all.push(b),
            }
        }
        for w in env_workflows {
            if !workflows.iter().any(|(c, _, _)| *c == w.0) {
                workflows.push(w);
            }
        }
        let (env_vars, env_json) = vars(section, &at, out);
        if !env_json.is_empty() {
            out.warn(format!("{at}vars"), "not_enforced", "JSON values of an environment's vars arrive as JSON text; only the top level's become JSON bindings");
        }
        map.push(
            Mapping::to(
                format!("env.{env_name}"),
                format!("environments.{}", label(env_name)),
            )
            .note(format!("deploys the branch {env_name}")),
        );
        for k in env_vars.keys() {
            map.push(Mapping::to(
                format!("{at}vars.{k}"),
                format!(
                    "environments.{}.components.{COMPONENT}.env.{k}",
                    label(env_name)
                ),
            ));
        }
        let mut entry = serde_json::json!({ "branch": env_name });
        if !env_vars.is_empty() {
            entry["components"] = serde_json::json!({ COMPONENT: { "env": env_vars } });
        }
        environments.insert(label(env_name), entry);
    }
    // A renamed class keeps its storage (Wrangler's renamed_classes, ADR-0122).
    for b in &mut all {
        if kind_of(b) == "durable_object"
            && let Some(class) = b.resource.get("class_name").and_then(Value::as_str)
            && let Some((old, application)) = storage.get(class)
        {
            b.resource
                .insert("storage_class".into(), Value::from(old.clone()));
            if let Some(application) = application {
                b.resource
                    .insert("application".into(), Value::from(application.clone()));
            }
        }
    }
    // Bindings the runner provides itself (version metadata, rate limits, Secrets Store,
    // Analytics Engine, mTLS certificates).
    let mut provided = runtime::runtime_bindings(config, "", out);
    for (env_name, section) in envs.into_iter().flatten() {
        if let Some(section) = section.as_object() {
            provided.union(runtime::runtime_bindings(
                section,
                &format!("env.{env_name}."),
                out,
            ));
        }
    }
    for (name, path) in provided.names() {
        if all.iter().any(|b| b.name == name) || env.contains_key(&name) {
            out.error(
                path,
                "binding_conflict",
                format!("{name} is another binding or a variable as well"),
            );
        }
    }
    // Dispatch namespaces (ADR-0135 §2).
    let dispatches = dispatch::dispatch_namespaces(config, out);
    // Pipelines (ADR-0136 §1).
    let streams = pipelines::pipelines(config, out);
    // Containers of the Worker's Durable Object classes (ADR-0136 §2).
    let object_classes: BTreeSet<String> = all
        .iter()
        .filter(|b| kind_of(b) == "durable_object")
        .filter_map(|b| b.resource.get("class_name").and_then(Value::as_str))
        .map(str::to_owned)
        .collect();
    let component_names: BTreeSet<String> = std::iter::once(COMPONENT.to_owned())
        .chain(workflows.iter().map(|w| w.0.clone()))
        .collect();
    let (container_classes, container_builds) =
        containers::containers(config, &object_classes, &component_names, out);
    let names: Vec<(String, String)> = dispatches
        .iter()
        .map(|d| (d.binding.clone(), d.path.clone()))
        .chain(streams.iter().map(|p| (p.binding.clone(), p.path.clone())))
        .collect();
    for (i, (name, path)) in names.iter().enumerate() {
        if all.iter().any(|b| b.name == *name)
            || env.contains_key(name)
            || provided.names().iter().any(|(n, _)| n == name)
            || names[..i].iter().any(|(n, _)| n == name)
        {
            out.error(
                path.clone(),
                "binding_conflict",
                format!("{name} is another binding or a variable as well"),
            );
        }
    }
    let mut provided_seen = BTreeSet::new();
    for (name, path) in provided.names() {
        if !provided_seen.insert(name.clone()) {
            out.error(
                path,
                "binding_conflict",
                format!("binding name {name} is used twice"),
            );
        }
    }
    // Two bindings of one name.
    let mut seen = BTreeSet::new();
    for b in &all {
        if !seen.insert(b.name.clone()) {
            out.error(
                b.path.clone(),
                "binding_conflict",
                format!("binding name {} is used twice", b.name),
            );
        }
        if env.contains_key(&b.name) {
            out.error(
                b.path.clone(),
                "binding_conflict",
                format!("{} is a variable as well", b.name),
            );
        }
    }
    if all
        .iter()
        .filter(|b| kind_of(b) == "durable_object")
        .count()
        > 16
    {
        out.error(
            "durable_objects",
            "too_many",
            "at most 16 Durable Object namespaces",
        );
    }

    // Queue consumers.
    let mut consumers = Vec::new();
    let mut provided_pipelines = None;
    let mut consumed_queues = Vec::new();
    if let Some(list) = config
        .get("queues")
        .and_then(|q| q.get("consumers"))
        .and_then(Value::as_array)
    {
        for (i, c) in list.iter().enumerate() {
            let path = format!("queues.consumers[{i}]");
            let Some(queue) = c.get("queue").and_then(Value::as_str) else {
                out.error(path, "invalid_config", "a consumer needs queue");
                continue;
            };
            consumed_queues.push(label(queue));
            if c.get("type").and_then(Value::as_str) == Some("http_pull") {
                map.push(
                    Mapping::to(path, format!("resources.{}", label(queue)))
                        .note("a pull consumer: the queue without a push trigger"),
                );
                continue;
            }
            map.push(Mapping::to(
                path,
                format!(
                    "components.{COMPONENT}.triggers.queues[{}]",
                    consumers.len()
                ),
            ));
            let mut consumer = serde_json::json!({ "queue": label(queue) });
            let n = |k: &str| c.get(k).and_then(Value::as_u64);
            if let Some(v) = n("max_batch_size") {
                consumer["batch_size"] = v.into();
            }
            if let Some(v) = n("max_batch_timeout") {
                consumer["max_wait"] = format!("{v}s").into();
            }
            if let Some(v) = n("max_retries") {
                consumer["retries"] = v.into();
            }
            if let Some(v) = n("retry_delay") {
                consumer["retry_delay"] = format!("{v}s").into();
            }
            if let Some(v) = n("max_concurrency") {
                consumer["concurrency"] = v.min(10).into();
            }
            if let Some(dl) = c.get("dead_letter_queue").and_then(Value::as_str) {
                consumer["dead_letter"] = label(dl).into();
                consumed_queues.push(label(dl));
            }
            consumers.push(consumer);
        }
    }

    // Resources: binding names stay Cloudflare's; resource names are labels, unique, and never a
    // component's name.
    let mut components: BTreeMap<String, Value> = BTreeMap::new();
    let mut taken: BTreeSet<String> = std::iter::once(COMPONENT.to_owned())
        .chain(workflows.iter().map(|w| w.0.clone()))
        .chain(container_builds.iter().map(|b| b.component.clone()))
        .collect();
    let mut resources: BTreeMap<String, Value> = BTreeMap::new();
    let mut resource_of: BTreeMap<String, String> = BTreeMap::new();
    for b in &all {
        // Producers of one queue share the resource (a queue is one resource).
        if kind_of(b) == "queue"
            && resources
                .get(&b.resource_name)
                .is_some_and(|r| r["kind"] == "queue" && r.get("binding").is_none())
        {
            resource_of.insert(b.name.clone(), b.resource_name.clone());
            continue;
        }
        let mut name = b.resource_name.clone();
        let mut n = 2;
        while taken.contains(&name) || name.starts_with("opngw") {
            name = format!("{}-{n}", b.resource_name);
            n += 1;
        }
        taken.insert(name.clone());
        resource_of.insert(b.name.clone(), name.clone());
        let mut resource = b.resource.clone();
        resource.insert("binding".into(), Value::from(b.name.clone()));
        resources.insert(name, Value::Object(resource));
    }
    for queue in consumed_queues {
        let produced = resources
            .iter()
            .any(|(n, r)| *n == queue && r["kind"] == "queue");
        if !produced {
            if taken.contains(&queue) {
                out.error(
                    "queues.consumers",
                    "binding_conflict",
                    format!("queue {queue} has the name of another resource"),
                );
                continue;
            }
            taken.insert(queue.clone());
            resources.insert(queue, serde_json::json!({ "kind": "queue" }));
        }
    }

    let tails = tail_consumers(config, name.as_deref(), &mut resources, &mut taken, out);

    vector_store(&mut resources, &mut taken, out);

    for (resource, value) in runtime::analytics_resources(&provided) {
        let mut name = resource.clone();
        let mut n = 2;
        while taken.contains(&name) {
            name = format!("{resource}-{n}");
            n += 1;
        }
        taken.insert(name.clone());
        resources.insert(name, value);
    }

    let dispatch_env = dispatch::dispatch_resources(&dispatches, &mut resources, &mut taken, out);
    if let Some((env, queues)) =
        pipelines::pipeline_resources(&streams, &mut resources, &mut taken, out)
    {
        consumers.extend(queues);
        provided_pipelines = Some(env);
    }

    // Build arguments of the wrangler preset (ADR-0122 §4).
    let mut args: BTreeMap<String, String> = BTreeMap::new();
    args.insert("WRANGLER_CONFIG".into(), source.to_owned());
    if deferred {
        // The build's configuration is translated after the build (ADR-0122 addendum).
        args.insert("WRANGLER_DEFERRED".into(), "1".into());
    }
    if let Some(main) = main {
        args.insert("WRANGLER_MAIN".into(), main.to_owned());
    }
    // The pack checks the bundle's `node:` imports against them (ADR-0166 §3).
    let flags: Vec<&str> = config
        .get("compatibility_flags")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect();
    if !flags.is_empty() {
        args.insert("WRANGLER_FLAGS".into(), Value::from(flags).to_string());
    }
    if let Some(assets) = assets {
        args.insert(
            "WRANGLER_ASSETS".into(),
            Value::Object(assets.clone()).to_string(),
        );
    }
    if let Some(envs) = envs {
        args.insert(
            "WRANGLER_ENVS".into(),
            envs.keys().cloned().collect::<Vec<_>>().join(","),
        );
    }
    let d1: Vec<Value> = config
        .get("d1_databases")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|d| {
            let binding = d.get("binding")?.as_str()?;
            Some(serde_json::json!({
                "binding": binding,
                "dir": d.get("migrations_dir").and_then(Value::as_str).unwrap_or("migrations"),
                "table": d.get("migrations_table").and_then(Value::as_str).unwrap_or("d1_migrations"),
            }))
        })
        .collect();
    if !d1.is_empty() {
        args.insert("WRANGLER_D1".into(), Value::from(d1).to_string());
    }

    for (path, binding, application) in declared {
        let Some(resource) = resource_of.get(&binding) else {
            continue;
        };
        let mut m = Mapping::to(path.clone(), format!("resources.{resource}"));
        if let Some(application) = application {
            m.note = Some(format!(
                "service binding {binding} to the application {application}"
            ));
            m.application = Some(application);
        } else if let Some((component, _, _)) = workflows.iter().find(|w| w.2 == path) {
            m.opngw = Some(format!("components.{component}"));
            m.note = Some(format!(
                "a workflow component; binding {binding} is resources.{resource}"
            ));
        } else {
            m.note = Some(format!("binding {binding}"));
        }
        map.push(m);
    }
    if let Some((date, flags)) = &compat {
        let m = Mapping::to(
            "compatibility_date",
            format!("components.{COMPONENT}.isolate.compatibility_date"),
        );
        map.push(if date.as_str() > WORKERD_DATE {
            m.note(format!("clamped to {WORKERD_DATE}"))
        } else {
            m
        });
        for (i, flag) in config
            .get("compatibility_flags")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .enumerate()
        {
            if let Some(j) = flags.iter().position(|f| Some(f.as_str()) == flag.as_str()) {
                map.push(Mapping::to(
                    format!("compatibility_flags[{i}]"),
                    format!("components.{COMPONENT}.isolate.compatibility_flags[{j}]"),
                ));
            }
        }
    }
    mapping::cover(config, &resources, &out.diagnostics, &mut map);
    out.mapping = map;

    let (date, flags) = compat?;
    let name = name?;
    if out.diagnostics.iter().any(|d| d.level == Level::Error) {
        return None;
    }
    let mut isolate = serde_json::json!({ "main": "index.js", "compatibility_date": date.as_str().min(WORKERD_DATE) });
    if !flags.is_empty() {
        isolate["compatibility_flags"] = flags.clone().into();
    }
    let mut build = serde_json::json!({ "context": ".", "args": args });
    if let Some(command) = framework.and_then(|f| f.build) {
        build["command"] = command.into();
    }
    let (provided_env, provided_secrets) = provided.env();
    for (secret, description) in provided.secrets(source) {
        if secrets.contains_key(&secret) {
            out.error(
                "",
                "binding_conflict",
                format!("secret {secret} is asked for twice"),
            );
            return None;
        }
        secrets.insert(secret, serde_json::json!({ "description": description }));
    }
    secret_refs.extend(provided_secrets);
    let mut worker_env = env.clone();
    worker_env.extend(provided_env.clone());
    if !json_vars.is_empty() {
        worker_env.insert("OPNGW_JSON_VARS".into(), json_vars.join(","));
    }
    if let Some(dispatch) = dispatch_env {
        worker_env.insert("OPNGW_DISPATCH".into(), dispatch);
    }
    if let Some(pipelines) = provided_pipelines {
        worker_env.insert("OPNGW_PIPELINES".into(), pipelines);
    }
    if let Some(containers) = container_classes {
        worker_env.insert("OPNGW_CONTAINERS".into(), containers);
    }
    if !tails.is_empty() {
        worker_env.insert("OPNGW_TAIL_CONSUMERS".into(), tails.join(","));
        worker_env.insert("OPNGW_SCRIPT_NAME".into(), name.clone());
    }
    let mut worker = serde_json::json!({
        "kind": "isolate",
        "preset": "wrangler",
        "build": build.clone(),
        "isolate": isolate.clone(),
    });
    if let Some(memory) = &memory {
        worker["resources"] = serde_json::json!({ "memory": memory });
    }
    if !worker_env.is_empty() {
        worker["env"] = serde_json::to_value(&worker_env).unwrap_or_default();
    }
    if !secret_refs.is_empty() {
        worker["secrets"] = serde_json::to_value(&secret_refs).unwrap_or_default();
    }
    if !routes.is_empty() {
        worker["routes"] = routes.into();
    }
    let mut triggers = Map::new();
    if !crons.is_empty() {
        triggers.insert("cron".into(), crons.into());
    }
    if !consumers.is_empty() {
        triggers.insert("queues".into(), consumers.into());
    }
    if main.is_some() {
        // Cloudflare calls email() of any Worker that routing rules name; opngw asks for the flag.
        triggers.insert("email".into(), Value::Bool(true));
    }
    if !triggers.is_empty() {
        worker["triggers"] = Value::Object(triggers);
    }
    components.insert(COMPONENT.to_owned(), worker);
    for (component, class, _) in &workflows {
        let mut wf_env = env.clone();
        wf_env.extend(provided_env.clone());
        wf_env.insert("OPNGW_WORKFLOW_CLASS".into(), class.clone());
        let mut wf = serde_json::json!({
            "kind": "workflow",
            "preset": "wrangler",
            "build": build.clone(),
            "isolate": isolate.clone(),
            "env": wf_env,
            "workflow": { "api": true },
        });
        if !secret_refs.is_empty() {
            wf["secrets"] = serde_json::to_value(&secret_refs).unwrap_or_default();
        }
        if let Some(memory) = &memory {
            wf["resources"] = serde_json::json!({ "memory": memory });
        }
        components.insert(component.clone(), wf);
    }
    // Container images built from a Dockerfile: built, never started (ADR-0136 §2 addendum).
    for b in &container_builds {
        let mut build = serde_json::json!({ "context": b.context, "dockerfile": b.dockerfile });
        if !b.args.is_empty() {
            build["args"] = Value::Object(b.args.clone());
        }
        components.insert(
            b.component.clone(),
            serde_json::json!({ "kind": "worker", "replicas": 0, "build": build }),
        );
    }
    let mut manifest = serde_json::json!({ "version": 1, "name": name, "components": components });
    if !resources.is_empty() {
        manifest["resources"] = serde_json::to_value(&resources).unwrap_or_default();
    }
    if !secrets.is_empty() {
        manifest["secrets"] = serde_json::to_value(&secrets).unwrap_or_default();
    }
    if !environments.is_empty() {
        environments.insert("production".into(), serde_json::json!({}));
        manifest["environments"] = serde_json::to_value(&environments).unwrap_or_default();
    }
    let yaml = match serde_saphyr::to_string(&manifest) {
        Ok(yaml) => yaml,
        Err(e) => {
            out.error(
                "",
                "translation_failed",
                format!("the manifest could not be written: {e}"),
            );
            return None;
        }
    };
    let text = format!(
        "# Generated from {source} by opngw (ADR-0122) on every deployment; {source} is the \
         source.\n# Add an opngw.yaml to the repository to take over.\n{yaml}"
    );
    if let Err(problems) = opngw_core::manifest::parse(&text) {
        for p in problems {
            out.error(
                "",
                "translation_failed",
                format!("the translated manifest is invalid: {p}"),
            );
        }
        return None;
    }
    let mut dockerfile = opngw_core::manifest::Preset::Wrangler
        .dockerfile(build.get("command").and_then(Value::as_str), None)
        .unwrap_or_default();
    // The build arguments as defaults, so the Dockerfile builds on its own (the CLI, CI); the
    // control plane passes the same values. A value with a single quote stays an argument only.
    for (name, value) in build
        .get("args")
        .and_then(Value::as_object)
        .into_iter()
        .flatten()
    {
        if let Some(value) = value
            .as_str()
            .filter(|v| !v.contains('\'') && !v.contains('\n'))
        {
            dockerfile = dockerfile.replace(
                &format!("ARG {name}=\"\"\n"),
                &format!("ARG {name}='{value}'\n"),
            );
        }
    }
    let dockerfiles = std::iter::once(COMPONENT.to_owned())
        .chain(workflows.iter().map(|w| w.0.clone()))
        .map(|c| (c, dockerfile.clone()))
        .collect();
    Some((text, dockerfiles))
}

/// Most tail consumers of one Worker.
const MAX_TAIL_CONSUMERS: usize = 8;

/// Tail Workers (Wrangler's `tail_consumers`, ADR-0134): each consumer becomes a `kind: service`
/// resource `tail-<service>` of the Worker that the runner keeps out of `env` and calls with the
/// Worker's trace events after each invocation; the top level's and every environment's, once
/// each. Returns the resources' names in order.
fn tail_consumers(
    config: &Map<String, Value>,
    name: Option<&str>,
    resources: &mut BTreeMap<String, Value>,
    taken: &mut BTreeSet<String>,
    out: &mut Out,
) -> Vec<String> {
    let mut levels = vec![(String::new(), config)];
    for (env_name, section) in config
        .get("env")
        .and_then(Value::as_object)
        .into_iter()
        .flatten()
    {
        if let Some(section) = section.as_object() {
            levels.push((format!("env.{env_name}."), section));
        }
    }
    let mut seen = BTreeSet::new();
    let mut tails = Vec::new();
    for (at, level) in levels {
        for (i, t) in level
            .get("tail_consumers")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .enumerate()
        {
            let path = format!("{at}tail_consumers[{i}]");
            let Some(service) = t
                .get("service")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(label)
            else {
                out.error(path, "invalid_config", "a tail consumer needs service");
                continue;
            };
            if name == Some(service.as_str()) {
                out.error(
                    path,
                    "invalid_config",
                    "a Worker cannot be its own tail consumer",
                );
                continue;
            }
            let environment = t.get("environment").and_then(Value::as_str).map(label);
            if !seen.insert((service.clone(), environment.clone())) {
                continue;
            }
            if tails.len() == MAX_TAIL_CONSUMERS {
                out.error(
                    path,
                    "too_many",
                    format!("at most {MAX_TAIL_CONSUMERS} tail consumers"),
                );
                break;
            }
            let base = format!("tail-{service}");
            let mut resource_name = base.clone();
            let mut n = 2;
            while taken.contains(&resource_name) || resources.contains_key(&resource_name) {
                resource_name = format!("{base}-{n}");
                n += 1;
            }
            taken.insert(resource_name.clone());
            let mut resource = serde_json::json!({ "kind": "service", "application": service, "component": COMPONENT });
            if let Some(environment) = environment {
                resource["environment"] = Value::from(environment);
            }
            resources.insert(resource_name.clone(), resource);
            tails.push(resource_name);
        }
    }
    tails
}

#[cfg(test)]
mod tests;
