use super::*;

fn files(pairs: &[(&str, &str)]) -> Input {
    Input {
        files: pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect(),
        host: Some("demo.example.com".into()),
    }
}

fn codes(t: &Translation, level: Level) -> Vec<&'static str> {
    t.diagnostics
        .iter()
        .filter(|d| d.level == level)
        .map(|d| d.code)
        .collect()
}

fn manifest(t: &Translation) -> opngw_core::manifest::Manifest {
    assert!(t.ok, "{}", t.errors());
    opngw_core::manifest::parse(t.manifest.as_deref().unwrap()).unwrap()
}

/// Every binding kind opngw has, as Cloudflare's templates declare them.
const FULL: &str = r#"{
  // A Worker with every binding kind opngw has.
  "$schema": "node_modules/wrangler/config-schema.json",
  "name": "My_Worker",
  "main": "src/index.ts",
  "compatibility_date": "2026-10-01",
  "compatibility_flags": ["nodejs_compat"],
  "observability": { "enabled": true },
  "vars": { "GREETING": "hello", "LIMITS": { "max": 3 } },
  "secrets": { "required": ["API_KEY"] },
  "d1_databases": [{ "binding": "DB", "database_name": "my-db", "database_id": "x", "migrations_dir": "db" }],
  "kv_namespaces": [{ "binding": "CACHE", "id": "y" }],
  "r2_buckets": [{ "binding": "FILES", "bucket_name": "files" }],
  "queues": {
    "producers": [{ "binding": "JOBS", "queue": "jobs" }],
    "consumers": [{ "queue": "jobs", "max_batch_size": 5, "max_batch_timeout": 2, "dead_letter_queue": "jobs-dlq" }],
  },
  "durable_objects": { "bindings": [{ "name": "ROOMS", "class_name": "ChatRoom" }] },
  "migrations": [{ "tag": "v1", "new_sqlite_classes": ["ChatRoom"] }],
  "workflows": [{ "name": "checkout", "binding": "CHECKOUT", "class_name": "Checkout" }],
  "services": [{ "binding": "AUTH", "service": "auth-worker" }],
  "hyperdrive": [{ "binding": "PG", "id": "z" }],
  "assets": { "directory": "./public", "binding": "ASSETS", "not_found_handling": "single-page-application" },
  "triggers": { "crons": ["*/5 * * * *"] },
  "routes": [{ "pattern": "shop.example.com/*", "zone_name": "example.com" }, "api.example.com/v1/*"],
}"#;

#[test]
fn every_binding_kind_translates_with_cloudflare_names() {
    let t = translate(&files(&[("wrangler.jsonc", FULL)]));
    let m = manifest(&t);
    assert_eq!(t.source.as_deref(), Some("wrangler.jsonc"));
    assert_eq!(m.name, "my-worker");
    let binding = |name: &str| m.resources[name].binding.clone();
    assert_eq!(binding("my-db").as_deref(), Some("DB"));
    assert_eq!(binding("cache").as_deref(), Some("CACHE"));
    assert_eq!(binding("files").as_deref(), Some("FILES"));
    assert_eq!(binding("jobs").as_deref(), Some("JOBS"));
    assert!(m.resources.contains_key("jobs-dlq"));
    assert_eq!(binding("rooms").as_deref(), Some("ROOMS"));
    assert_eq!(binding("auth").as_deref(), Some("AUTH"));
    assert_eq!(binding("pg").as_deref(), Some("PG"));
    let worker = m.components.iter().find(|c| c.name == COMPONENT).unwrap();
    assert_eq!(worker.preset, Some(opngw_core::manifest::Preset::Wrangler));
    assert_eq!(worker.env["GREETING"], "hello");
    assert_eq!(worker.env["LIMITS"], r#"{"max":3}"#);
    assert_eq!(worker.env["OPNGW_JSON_VARS"], "LIMITS");
    assert_eq!(worker.secrets["API_KEY"], "API_KEY");
    assert_eq!(worker.cron, vec!["*/5 * * * *"]);
    assert_eq!(worker.consumers.len(), 1);
    assert_eq!(worker.routes.len(), 2);
    assert_eq!(worker.routes[1].prefix, "/v1");
    let isolate = worker.isolate.as_ref().unwrap();
    assert_eq!(isolate.compatibility_flags, vec!["nodejs_compat"]);
    let checkout = m.components.iter().find(|c| c.name == "checkout").unwrap();
    assert_eq!(checkout.env["OPNGW_WORKFLOW_CLASS"], "Checkout");
    let opngw_core::manifest::Source::Build(build) = &worker.source else {
        panic!("built")
    };
    assert_eq!(build.args["WRANGLER_MAIN"], "src/index.ts");
    assert!(build.args["WRANGLER_D1"].contains("\"dir\":\"db\""));
    assert!(build.args["WRANGLER_ASSETS"].contains("single-page-application"));
    let dockerfile = &t.dockerfiles.as_ref().unwrap()[COMPONENT];
    assert!(dockerfile.contains("FROM node:22-bookworm AS build"));
    assert!(dockerfile.contains("COPY --from=build /out/opngw /opngw"));
    assert!(
        dockerfile.contains("ARG WRANGLER_MAIN='src/index.ts'"),
        "{dockerfile}"
    );
    assert!(dockerfile.contains("ARG OPNGW_ENVIRONMENT=\"\""));
    assert_eq!(codes(&t, Level::Info), vec!["no_effect", "no_effect"]);
}

#[test]
fn toml_and_environments() {
    let toml = r#"
name = "api"
main = "src/index.js"
compatibility_date = "2027-03-01"

[vars]
MODE = "prod"

[[kv_namespaces]]
binding = "KV"
id = "a"

[env.staging]
vars = { MODE = "staging" }
kv_namespaces = [{ binding = "KV", id = "b" }]
r2_buckets = [{ binding = "UPLOADS", bucket_name = "uploads-staging" }]
"#;
    let t = translate(&files(&[("wrangler.toml", toml)]));
    let m = manifest(&t);
    assert_eq!(
        codes(&t, Level::Warning),
        vec!["compatibility_date_clamped"]
    );
    let worker = &m.components[0];
    assert_eq!(
        worker.isolate.as_ref().unwrap().compatibility_date,
        WORKERD_DATE
    );
    let staging = m.environment("staging").unwrap();
    assert_eq!(staging.branch.as_deref(), Some("staging"));
    assert_eq!(staging.overrides["worker"].env["MODE"], "staging");
    assert!(m.environment("production").is_some());
    assert_eq!(
        m.resources["uploads-staging"].binding.as_deref(),
        Some("UPLOADS")
    );
}

#[test]
fn unsupported_keys_fail_with_precise_messages() {
    let config = r#"{
      "name": "x", "main": "i.js", "compatibility_date": "2026-01-01",
      "compatibility_flags": ["no_such_flag"],
      "ai": { "binding": "AI" },
      "site": { "bucket": "./public" },
      "durable_objects": { "bindings": [{ "name": "O", "class_name": "C", "script_name": "other" }] },
      "routes": ["example.com/*/x"],
      "services": [{ "binding": "S", "service": "s", "entrypoint": "default" }],
      "kv_namespaces": [{ "binding": "S", "id": "q" }],
      "migrations": [{ "tag": "v2", "transferred_classes": [{ "from": "A", "from_script": "other", "to": "B" }] }]
    }"#;
    let t = translate(&files(&[("wrangler.json", config)]));
    assert!(!t.ok);
    assert!(t.manifest.is_none());
    let errors = codes(&t, Level::Error);
    for code in [
        "unknown_compatibility_flag",
        "unsupported_binding",
        "workers_sites",
        "cross_script_object",
        "route_pattern",
        "invalid_config",
    ] {
        assert!(errors.contains(&code), "{code} missing in {errors:?}");
    }
    let ai = t.diagnostics.iter().find(|d| d.path == "ai").unwrap();
    assert_eq!(ai.docs, format!("{DOCS}#unsupported_binding"));
    assert!(t.errors().contains("ai: Workers AI comes as an ai binding"));
    assert!(
        t.errors()
            .contains(&format!("({ROADMAP}#m30--more-platform-products)"))
    );
}

#[test]
fn assets_only_with_a_framework() {
    let config = r#"{ "name": "site", "compatibility_date": "2025-04-01",
      "assets": { "directory": "./dist", "not_found_handling": "404-page" } }"#;
    let package = r#"{ "scripts": { "build": "vite build" }, "devDependencies": { "vite": "6" } }"#;
    let mut input = files(&[("wrangler.jsonc", config), ("package.json", package)]);
    input.host = None;
    let t = translate(&input);
    let m = manifest(&t);
    assert_eq!(t.framework.as_ref().map(|f| f.id), Some("vite"));
    assert_eq!(codes(&t, Level::Warning), vec!["no_route"]);
    assert_eq!(m.components[0].routes.len(), 0);
    assert!(!m.components[0].email);
}

#[test]
fn missing_config_and_dates_are_errors() {
    let t = translate(&files(&[("package.json", "{}")]));
    assert_eq!(codes(&t, Level::Error), vec!["no_wrangler_config"]);
    assert!(t.source.is_none());
    let t = translate(&files(&[(
        "wrangler.json",
        r#"{"name": "x", "main": "a.js"}"#,
    )]));
    assert_eq!(codes(&t, Level::Error), vec!["missing_compatibility_date"]);
    let t = translate(&files(&[(
        "wrangler.json",
        r#"{"name": "x", "main": "src/entry.py", "compatibility_date": "2026-01-01"}"#,
    )]));
    assert_eq!(codes(&t, Level::Error), vec!["python_worker"]);
    let t = translate(&files(&[("wrangler.json", "{ nope")]));
    assert_eq!(codes(&t, Level::Error), vec!["invalid_config"]);
}

#[test]
fn route_patterns() {
    assert_eq!(
        route("example.com/*").unwrap(),
        ("example.com".into(), "/".into())
    );
    assert_eq!(
        route("*.example.com/*").unwrap(),
        ("*.example.com".into(), "/".into())
    );
    assert_eq!(
        route("Shop.example.com").unwrap(),
        ("shop.example.com".into(), "/".into())
    );
    assert_eq!(route("a.example.com/api/*").unwrap().1, "/api/");
    assert!(route("*example.com/*").is_err());
    assert!(route("a.example.com/*/b").is_err());
}

#[test]
fn labels() {
    assert_eq!(label("My_Worker"), "my-worker");
    assert_eq!(label("123abc"), "w-123abc");
    assert_eq!(label("--a__b--"), "a-b");
}

#[test]
fn send_email_maps_to_email_resources() {
    let config: Value = serde_json::json!({
        "send_email": [
            { "name": "MAIL", "allowed_sender_addresses": ["noreply@example.com", "example.com"] },
            { "name": "OPS", "destination_address": "ops@example.com" },
            { "name": "BAD", "destination_address": "ops@example.com",
              "allowed_destination_addresses": ["a@example.com"] },
            { "name": "WORSE", "allowed_destination_addresses": ["example.com"] },
        ]
    });
    let mut out = Out::default();
    let found = send_email(config.as_object().unwrap(), "", &mut out);
    assert_eq!(found.len(), 2);
    assert_eq!(found[0].name, "MAIL");
    assert_eq!(found[0].resource_name, "mail");
    assert_eq!(found[0].resource["kind"], "email");
    assert_eq!(
        found[0].resource["allowed_sender_addresses"][1],
        "example.com"
    );
    assert_eq!(found[1].resource["destination_address"], "ops@example.com");
    let codes: Vec<(&str, &str)> = out
        .diagnostics
        .iter()
        .map(|d| (d.path.as_str(), d.code))
        .collect();
    assert_eq!(
        codes,
        vec![
            ("send_email[2]", "binding_conflict"),
            (
                "send_email[3].allowed_destination_addresses",
                "invalid_config"
            ),
        ]
    );
    // In a whole translation: a `kind: email` resource named after the binding.
    let t = translate(&files(&[(
        "wrangler.json",
        r#"{"name": "m", "main": "a.js", "compatibility_date": "2026-01-01",
            "send_email": [{"name": "MAIL", "allowed_sender_addresses": ["noreply@example.com"]}]}"#,
    )]));
    let m = manifest(&t);
    let mail = &m.resources["mail"];
    assert_eq!(mail.kind, opngw_core::manifest::ResourceKind::Email);
    assert_eq!(mail.binding.as_deref(), Some("MAIL"));
    assert_eq!(
        mail.email.as_ref().unwrap().allowed_sender_addresses,
        vec!["noreply@example.com"]
    );
    let many: Vec<String> = (0..101).map(|i| format!("a{i}@example.com")).collect();
    let config = serde_json::json!({ "name": "m", "main": "a.js", "compatibility_date": "2026-01-01",
        "send_email": [{ "name": "MAIL", "allowed_destination_addresses": many }] });
    let text = config.to_string();
    let t = translate(&files(&[("wrangler.json", text.as_str())]));
    assert!(!t.ok);
    assert_eq!(
        t.diagnostics[0].path,
        "send_email[0].allowed_destination_addresses"
    );
}

#[test]
fn images_pass_through_and_cf_config_is_refused() {
    let t = translate(&files(&[(
        "wrangler.json",
        r#"{"name": "n", "main": ".open-next/worker.js", "compatibility_date": "2026-01-01",
            "images": {"binding": "IMAGES"}}"#,
    )]));
    let m = manifest(&t);
    let images = &m.resources["images"];
    assert_eq!(images.kind, opngw_core::manifest::ResourceKind::Images);
    assert_eq!(images.binding.as_deref(), Some("IMAGES"));
    assert!(!m.components[0].env.contains_key("OPNGW_IMAGES_BINDING"));
    assert_eq!(codes(&t, Level::Warning), Vec::<&str>::new());
}

#[test]
fn stream_and_media_bindings_become_resources() {
    let t = translate(&files(&[(
        "wrangler.json",
        r#"{"name": "n", "main": "src/index.js", "compatibility_date": "2026-01-01",
            "stream": {"binding": "STREAM"}, "media": {"binding": "MEDIA", "remote": true}}"#,
    )]));
    assert!(t.ok, "{:?}", t.diagnostics);
    let m = manifest(&t);
    assert_eq!(
        m.resources["stream"].kind,
        opngw_core::manifest::ResourceKind::Stream
    );
    assert_eq!(m.resources["stream"].binding.as_deref(), Some("STREAM"));
    assert_eq!(
        m.resources["media"].kind,
        opngw_core::manifest::ResourceKind::Media
    );
    assert_eq!(m.resources["media"].binding.as_deref(), Some("MEDIA"));
    assert_eq!(codes(&t, Level::Warning), Vec::<&str>::new());
}

/// ADR-0122 addendum: a cf CLI project is translated from the configuration its build wrote.
#[test]
fn cloudflare_config_ts_is_translated_after_the_build() {
    use base64::Engine as _;
    let t = translate(&files(&[
        (
            "cloudflare.config.ts",
            "export default defineConfig({ worker: defineWorker({}) })",
        ),
        (
            "package.json",
            r#"{"name": "Next_App", "dependencies": {"vinext": "1"}}"#,
        ),
    ]));
    assert!(t.deferred);
    let m = manifest(&t);
    assert_eq!(m.name, "next-app");
    let opngw_core::manifest::Source::Build(build) = &m.components[0].source else {
        panic!("built");
    };
    assert_eq!(build.args["WRANGLER_CONFIG"], CF_CONFIG);
    assert_eq!(build.args["WRANGLER_DEFERRED"], "1");
    assert_eq!(codes(&t, Level::Info), vec!["cloudflare_config_ts"]);
    let dockerfile = &t.dockerfiles.as_ref().unwrap()[COMPONENT];
    assert!(dockerfile.contains("--print-config"), "{dockerfile}");

    // What the build printed (BuildKit's prefixes, chunks out of order) …
    let config = r#"{"name":"next-app","main":"index.js","compatibility_date":"2026-12-01","compatibility_flags":["nodejs_compat"],"assets":{"directory":"../client","binding":"ASSETS"},"images":{"binding":"IMAGES"},"version_metadata":{"binding":"CF_VERSION_METADATA"}}"#;
    let encoded = base64::engine::general_purpose::STANDARD.encode(config);
    let (a, b) = encoded.split_at(40);
    let digest = sha256_hex(config);
    let log = format!(
        "#14 0.312 opngw:config 2/2 {b}\n#14 0.311 opngw:config 1/2 {a}\n#14 0.313 opngw:config-sha256 {digest}\n#15 DONE\n"
    );
    let printed = built_config(&log).unwrap();
    assert_eq!(printed, config);
    assert!(built_config(&log.replace("1/2", "1/3")).is_err());
    assert!(built_config(&log.replace(&digest, "00")).is_err());
    assert!(built_config("#1 done").is_err());
    // … is the deployment's configuration, under the application's name.
    let t = translate_built(&files(&[]), &printed, Some("my-app"));
    let m = manifest(&t);
    assert_eq!(m.name, "my-app");
    assert_eq!(
        m.components[0].env["OPNGW_VERSION_METADATA"],
        "CF_VERSION_METADATA"
    );
    assert_eq!(m.resources["images"].binding.as_deref(), Some("IMAGES"));
}

/// ADR-0122 addendum: bindings the runner provides, named entrypoints and renamed classes.
#[test]
fn runtime_bindings_entrypoints_and_renamed_classes() {
    let config = r#"{
      "name": "shop", "main": "i.js", "compatibility_date": "2026-01-01",
      "version_metadata": { "binding": "CF_VERSION_METADATA" },
      "ratelimits": [{ "name": "LIMITER", "namespace_id": "1001", "simple": { "limit": 100, "period": 60 } }],
      "secrets_store_secrets": [{ "binding": "API", "store_id": "s", "secret_name": "stripe-key" }],
      "analytics_engine_datasets": [{ "binding": "EVENTS", "dataset": "events" }],
      "mtls_certificates": [{ "binding": "CERT", "certificate_id": "c-1" }],
      "services": [{ "binding": "ADMIN", "service": "billing", "entrypoint": "AdminApi" }],
      "durable_objects": { "bindings": [{ "name": "ROOMS", "class_name": "Room" }] },
      "migrations": [
        { "tag": "v1", "new_sqlite_classes": ["ChatRoom"] },
        { "tag": "v2", "renamed_classes": [{ "from": "ChatRoom", "to": "Lobby" }] },
        { "tag": "v3", "transferred_classes": [{ "from": "Lobby", "from_script": "shop", "to": "Room" }] }
      ]
    }"#;
    let t = translate(&files(&[("wrangler.json", config)]));
    let m = manifest(&t);
    let worker = &m.components[0];
    assert_eq!(worker.env["OPNGW_VERSION_METADATA"], "CF_VERSION_METADATA");
    assert_eq!(
        serde_json::from_str::<Value>(&worker.env["OPNGW_RATELIMITS"]).unwrap(),
        serde_json::json!({ "LIMITER": { "limit": 100, "period": 60, "namespace": "1001" } })
    );
    assert_eq!(worker.env["OPNGW_SECRETS_STORE"], "API");
    assert_eq!(worker.env["OPNGW_MTLS"], "CERT");
    let secret = |name: &str| worker.secrets.get(name).cloned();
    assert_eq!(secret("API").as_deref(), Some("stripe-key"));
    assert_eq!(
        secret("OPNGW_MTLS_CERT_CERT").as_deref(),
        Some("CERT_MTLS_CERT")
    );
    assert_eq!(
        secret("OPNGW_MTLS_CERT_KEY").as_deref(),
        Some("CERT_MTLS_KEY")
    );
    assert!(m.secrets.contains_key("stripe-key"));
    let events = &m.resources["events"];
    assert_eq!(
        events.kind,
        opngw_core::manifest::ResourceKind::AnalyticsEngine
    );
    assert_eq!(events.binding.as_deref(), Some("EVENTS"));
    assert_eq!(events.dataset.as_deref(), Some("events"));
    assert!(!worker.env.contains_key("OPNGW_ANALYTICS"));
    let admin = m.resources["admin"].service.as_ref().unwrap();
    assert_eq!(admin.entrypoint.as_deref(), Some("AdminApi"));
    let rooms = m.resources["rooms"].durable_object.as_ref().unwrap();
    assert_eq!(
        (rooms.class_name.as_str(), rooms.key_class()),
        ("Room", "ChatRoom")
    );

    for (config, path) in [
        (
            r#""ratelimits": [{ "name": "L", "simple": { "limit": 1, "period": 30 } }]"#,
            "ratelimits[0].simple.period",
        ),
        (
            r#""secrets_store_secrets": [{ "binding": "S", "secret_name": "a b" }]"#,
            "secrets_store_secrets[0].secret_name",
        ),
        (
            r#""version_metadata": { "binding": "OPNGW_V" }"#,
            "version_metadata.binding",
        ),
        (
            r#""vars": { "V": "x" }, "version_metadata": { "binding": "V" }"#,
            "version_metadata",
        ),
    ] {
        let text = format!(
            r#"{{ "name": "n", "main": "i.js", "compatibility_date": "2026-01-01", {config} }}"#
        );
        let t = translate(&files(&[("wrangler.json", &text)]));
        assert!(!t.ok, "{config}");
        assert!(
            t.diagnostics.iter().any(|d| d.path == path),
            "{config}: {:?}",
            t.diagnostics
        );
    }
}

/// A configuration Wrangler resolved (a framework's redirected one) lists every key; empty
/// ones are as if they were not there.
#[test]
fn resolved_configurations_with_empty_keys() {
    let config = r#"{"name": "app", "main": "index.js", "compatibility_date": "2026-01-01",
        "dispatch_namespaces": [], "vectorize": [], "ai": null, "unsafe": {}, "wasm_modules": {},
        "site": null, "tail_consumers": [], "configPath": "/app/wrangler.jsonc", "kv_namespaces": []}"#;
    let t = translate(&files(&[("wrangler.json", config)]));
    assert!(t.ok, "{}", t.errors());
    assert_eq!(codes(&t, Level::Warning), vec!["unknown_key"]);
    let t = translate_built(&files(&[]), config, None);
    assert!(t.ok, "{}", t.errors());
    assert!(codes(&t, Level::Warning).is_empty(), "{:?}", t.diagnostics);
}

/// opngw ADR-0126: Wrangler's `vectorize` bindings are vector indexes named after the index,
/// stored in the project's PostgreSQL resource, or in `vectorize` added for them.
#[test]
fn vectorize_maps_to_vector_indexes() {
    let t = translate(&files(&[(
        "wrangler.json",
        r#"{"name": "m", "main": "a.js", "compatibility_date": "2026-01-01",
            "vectorize": [{"binding": "VECTORIZE", "index_name": "docs-index"},
                          {"binding": "OTHER", "index_name": "other"}]}"#,
    )]));
    let m = manifest(&t);
    let docs = &m.resources["docs-index"];
    assert_eq!(docs.kind, opngw_core::manifest::ResourceKind::Vectorize);
    assert_eq!(docs.binding.as_deref(), Some("VECTORIZE"));
    let index = docs.vectorize.clone().unwrap();
    assert_eq!(index.store, "vectorize");
    assert_eq!(index.metric, opngw_core::manifest::VectorMetric::Cosine);
    assert_eq!(index.dimensions, None);
    assert_eq!(
        m.resources["other"].vectorize.clone().unwrap().store,
        "vectorize"
    );
    assert!(m.resources["vectorize"].runs_postgres());
    assert!(
        !t.diagnostics
            .iter()
            .any(|d| d.code == "unsupported_binding"),
        "{:?}",
        t.diagnostics
    );
    // With a Hyperdrive binding the index lives in that instance; with two, in the first.
    let t = translate(&files(&[(
        "wrangler.json",
        r#"{"name": "m", "main": "a.js", "compatibility_date": "2026-01-01",
            "hyperdrive": [{"binding": "DB", "id": "x"}],
            "vectorize": [{"binding": "VECTORIZE", "index_name": "docs"}]}"#,
    )]));
    let m = manifest(&t);
    assert_eq!(m.resources["docs"].vectorize.clone().unwrap().store, "db");
    assert!(!m.resources.contains_key("vectorize"));
    let t = translate(&files(&[(
        "wrangler.json",
        r#"{"name": "m", "main": "a.js", "compatibility_date": "2026-01-01",
            "hyperdrive": [{"binding": "B", "id": "x"}, {"binding": "A", "id": "y"}],
            "vectorize": [{"binding": "VECTORIZE", "index_name": "docs"}]}"#,
    )]));
    let m = manifest(&t);
    assert_eq!(m.resources["docs"].vectorize.clone().unwrap().store, "a");
    assert!(t.diagnostics.iter().any(|d| d.code == "store_chosen"));
}

/// opngw ADR-0130: Wrangler's `browser` binding is a `kind: browser` resource.
#[test]
fn browser_maps_to_browser_run() {
    let t = translate(&files(&[(
        "wrangler.json",
        r#"{"name": "m", "main": "a.js", "compatibility_date": "2026-03-24",
            "browser": {"binding": "MYBROWSER", "remote": true}}"#,
    )]));
    assert!(t.ok, "{:?}", t.diagnostics);
    let m = manifest(&t);
    let (_, browser) = m
        .resources
        .iter()
        .find(|(_, r)| r.kind == opngw_core::manifest::ResourceKind::Browser)
        .unwrap();
    assert_eq!(browser.binding.as_deref(), Some("MYBROWSER"));
    assert!(
        !t.diagnostics
            .iter()
            .any(|d| d.code == "unsupported_binding" || d.path.starts_with("browser")),
        "{:?}",
        t.diagnostics
    );
}

/// A Wrangler file without main and assets that the framework's build completes (`SolidStart`,
/// Nitro's deployConfig) is translated after the build too; without a build it stays an error.
#[test]
fn framework_builds_complete_the_configuration() {
    let config = r#"{ "name": "Solid_App", "compatibility_date": "2026-01-01", "observability": { "enabled": true } }"#;
    let package = r#"{ "dependencies": { "@solidjs/start": "2" } }"#;
    let t = translate(&files(&[
        ("wrangler.jsonc", config),
        ("package.json", package),
    ]));
    assert!(t.deferred);
    let m = manifest(&t);
    assert_eq!(m.name, "solid-app");
    let opngw_core::manifest::Source::Build(build) = &m.components[0].source else {
        panic!("built");
    };
    assert_eq!(build.args["WRANGLER_CONFIG"], "wrangler.jsonc");
    assert_eq!(build.args["WRANGLER_DEFERRED"], "1");
    assert_eq!(codes(&t, Level::Info), vec!["framework_config"]);
    let t = translate(&files(&[("wrangler.jsonc", config)]));
    assert_eq!(codes(&t, Level::Error), vec!["invalid_config"]);
}

#[test]
fn tail_consumers_become_service_resources_kept_out_of_env() {
    let config = r#"{
      "name": "shop", "main": "src/index.ts", "compatibility_date": "2026-01-01",
      "tail_consumers": [{ "service": "Log_Sink" }, { "service": "audit", "environment": "staging" }],
      "services": [{ "binding": "TAIL", "service": "other" }],
      "env": { "staging": { "tail_consumers": [{ "service": "log_sink" }, { "service": "metrics" }] } }
    }"#;
    let t = translate(&files(&[("wrangler.jsonc", config)]));
    let m = manifest(&t);
    let target = |name: &str| m.resources[name].service.clone().unwrap();
    assert_eq!(target("tail-log-sink").application, "log-sink");
    assert_eq!(target("tail-log-sink").component, COMPONENT);
    assert_eq!(target("tail-audit").environment.as_deref(), Some("staging"));
    assert_eq!(target("tail-metrics").application, "metrics");
    assert!(m.resources["tail-log-sink"].binding.is_none());
    let worker = m.components.iter().find(|c| c.name == COMPONENT).unwrap();
    assert_eq!(
        worker.env["OPNGW_TAIL_CONSUMERS"],
        "tail-log-sink,tail-audit,tail-metrics"
    );
    assert_eq!(worker.env["OPNGW_SCRIPT_NAME"], "shop");
    assert!(!t.diagnostics.iter().any(|d| d.path.contains("tail")));

    let own = r#"{ "name": "shop", "main": "i.js", "compatibility_date": "2026-01-01",
      "tail_consumers": [{ "service": "shop" }, {}] }"#;
    let t = translate(&files(&[("wrangler.json", own)]));
    assert!(!t.ok);
    assert_eq!(
        codes(&t, Level::Error),
        vec!["invalid_config", "invalid_config"]
    );
}

#[test]
fn worker_loaders_are_runtime_bindings() {
    let config = r#"{
      "name": "sandbox", "main": "src/index.ts", "compatibility_date": "2026-01-01",
      "worker_loaders": [{ "binding": "LOADER" }],
      "env": { "staging": { "worker_loaders": [{ "binding": "LOADER" }, { "binding": "OTHER" }] } }
    }"#;
    let t = translate(&files(&[("wrangler.jsonc", config)]));
    let m = manifest(&t);
    let worker = m.components.iter().find(|c| c.name == COMPONENT).unwrap();
    assert_eq!(worker.env["OPNGW_WORKER_LOADERS"], "LOADER,OTHER");
    assert!(m.resources.is_empty());

    let clash = r#"{ "name": "x", "main": "i.js", "compatibility_date": "2026-01-01",
      "worker_loaders": [{ "binding": "KV" }, {}], "kv_namespaces": [{ "binding": "KV", "id": "a" }] }"#;
    let t = translate(&files(&[("wrangler.json", clash)]));
    assert!(!t.ok);
    assert_eq!(
        codes(&t, Level::Error),
        vec!["invalid_config", "binding_conflict"]
    );
}

#[test]
fn classes_moved_from_another_worker_take_its_storage() {
    let config = r#"{
      "name": "chat", "main": "src/index.ts", "compatibility_date": "2026-01-01",
      "durable_objects": { "bindings": [{ "name": "ROOMS", "class_name": "Room" }, { "name": "OWN", "class_name": "Own" }] },
      "migrations": [
        { "tag": "v1", "transferred_classes": [{ "from": "ChatRoom", "from_script": "Old_Chat", "to": "Lobby" }] },
        { "tag": "v2", "renamed_classes": [{ "from": "Lobby", "to": "Room" }] },
        { "tag": "v3", "transferred_classes": [{ "from": "Mine", "from_script": "chat", "to": "Own" }] }
      ]
    }"#;
    let t = translate(&files(&[("wrangler.jsonc", config)]));
    let m = manifest(&t);
    let rooms = m.resources["rooms"].durable_object.as_ref().unwrap();
    assert_eq!(rooms.class_name, "Room");
    assert_eq!(rooms.storage_class.as_deref(), Some("ChatRoom"));
    assert_eq!(rooms.application.as_deref(), Some("old-chat"));
    let own = m.resources["own"].durable_object.as_ref().unwrap();
    assert_eq!(own.storage_class.as_deref(), Some("Mine"));
    assert!(own.application.is_none());

    let missing = r#"{ "name": "x", "main": "i.js", "compatibility_date": "2026-01-01",
      "migrations": [{ "tag": "v1", "transferred_classes": [{ "from": "A", "to": "B" }] }] }"#;
    let t = translate(&files(&[("wrangler.json", missing)]));
    assert_eq!(codes(&t, Level::Error), vec!["invalid_config"]);
}

#[test]
fn dispatch_namespaces_become_hidden_kv_and_outbound_resources() {
    let config = r#"{
      "name": "platform", "main": "src/index.ts", "compatibility_date": "2026-01-01",
      "dispatch_namespaces": [
        { "binding": "DISPATCHER", "namespace": "Customers", "outbound": { "service": "egress", "parameters": ["customer", "plan", "customer"] } },
        { "binding": "STAGING", "namespace": "customers" }
      ],
      "env": { "staging": { "dispatch_namespaces": [{ "binding": "DISPATCHER", "namespace": "other" }, { "binding": "TRIAL", "namespace": "trial", "outbound": { "service": "egress" } }] } }
    }"#;
    let t = translate(&files(&[("wrangler.jsonc", config)]));
    let m = manifest(&t);
    let customers = &m.resources["dispatch-customers"];
    assert_eq!(customers.kind, opngw_core::manifest::ResourceKind::Kv);
    assert_eq!(customers.binding.as_deref(), Some("__dispatch_DISPATCHER"));
    assert_eq!(
        m.resources["dispatch-trial"].binding.as_deref(),
        Some("__dispatch_TRIAL")
    );
    assert!(!m.resources.contains_key("dispatch-other"));
    let egress = m.resources["dispatch-outbound-egress"]
        .service
        .clone()
        .unwrap();
    assert_eq!(egress.application, "egress");
    assert_eq!(egress.component, COMPONENT);
    assert!(m.resources["dispatch-outbound-egress"].binding.is_none());
    let worker = m.components.iter().find(|c| c.name == COMPONENT).unwrap();
    let dispatch: Value = serde_json::from_str(&worker.env["OPNGW_DISPATCH"]).unwrap();
    assert_eq!(
        dispatch,
        serde_json::json!({
            "DISPATCHER": { "kv": "__dispatch_DISPATCHER", "namespace": "customers", "outbound": "dispatch-outbound-egress", "parameters": ["customer", "plan"] },
            "STAGING": { "kv": "__dispatch_DISPATCHER", "namespace": "customers" },
            "TRIAL": { "kv": "__dispatch_TRIAL", "namespace": "trial", "outbound": "dispatch-outbound-egress" },
        })
    );
    assert!(!t.diagnostics.iter().any(|d| d.path.contains("dispatch")));

    let bad = r#"{ "name": "x", "main": "i.js", "compatibility_date": "2026-01-01",
      "kv_namespaces": [{ "binding": "KV", "id": "a" }],
      "dispatch_namespaces": [{ "binding": "KV", "namespace": "a" }, { "binding": "B" }, { "binding": "C", "namespace": "c", "outbound": {} }, { "binding": "D", "namespace": "d", "outbound": "egress" }] }"#;
    let t = translate(&files(&[("wrangler.json", bad)]));
    assert!(!t.ok);
    assert_eq!(
        codes(&t, Level::Error),
        vec![
            "invalid_config",
            "invalid_config",
            "invalid_config",
            "binding_conflict"
        ]
    );
}

#[test]
fn pipelines_become_hidden_queues_consumed_into_a_bucket() {
    let config = r#"{
      "name": "shop", "main": "src/index.ts", "compatibility_date": "2026-01-01",
      "r2_buckets": [{ "binding": "FILES", "bucket_name": "pipelines" }],
      "pipelines": [{ "binding": "CLICKS", "pipeline": "Clicks" }, { "binding": "ALSO", "pipeline": "clicks" }],
      "env": { "staging": { "pipelines": [{ "binding": "CLICKS", "pipeline": "other" }, { "binding": "ORDERS", "pipeline": "orders-stream" }] } }
    }"#;
    let t = translate(&files(&[("wrangler.jsonc", config)]));
    let m = manifest(&t);
    let clicks = &m.resources["pipeline-clicks"];
    assert_eq!(clicks.kind, opngw_core::manifest::ResourceKind::Queue);
    assert_eq!(clicks.binding.as_deref(), Some("__pipeline_CLICKS"));
    assert_eq!(
        m.resources["pipeline-orders-stream"].binding.as_deref(),
        Some("__pipeline_ORDERS")
    );
    assert!(!m.resources.contains_key("pipeline-other"));
    // The user's bucket keeps its name; the files go to the next free one.
    assert_eq!(m.resources["pipelines"].binding.as_deref(), Some("FILES"));
    let sink = &m.resources["pipelines-2"];
    assert_eq!(sink.kind, opngw_core::manifest::ResourceKind::Bucket);
    assert_eq!(sink.binding.as_deref(), Some("__pipelines"));
    let worker = m.components.iter().find(|c| c.name == COMPONENT).unwrap();
    let pipelines: Value = serde_json::from_str(&worker.env["OPNGW_PIPELINES"]).unwrap();
    assert_eq!(
        pipelines["CLICKS"],
        serde_json::json!({ "queue": "__pipeline_CLICKS", "resource": "pipeline-clicks", "pipeline": "clicks", "bucket": "__pipelines" })
    );
    assert_eq!(pipelines["ALSO"]["queue"], "__pipeline_CLICKS");
    assert_eq!(pipelines["ORDERS"]["resource"], "pipeline-orders-stream");
    let yaml = t.manifest.as_deref().unwrap();
    assert!(yaml.contains("queue: pipeline-clicks"), "{yaml}");
    assert!(yaml.contains("queue: pipeline-orders-stream"), "{yaml}");
    assert!(!t.diagnostics.iter().any(|d| d.path.contains("pipelines")));

    let bad = r#"{ "name": "x", "main": "i.js", "compatibility_date": "2026-01-01",
      "kv_namespaces": [{ "binding": "KV", "id": "a" }],
      "dispatch_namespaces": [{ "binding": "P", "namespace": "n" }],
      "pipelines": [{ "binding": "KV", "pipeline": "a" }, { "binding": "B" }, { "pipeline": "c" }, { "binding": "P", "pipeline": "p" }] }"#;
    let t = translate(&files(&[("wrangler.json", bad)]));
    assert!(!t.ok);
    assert_eq!(
        codes(&t, Level::Error),
        vec![
            "invalid_config",
            "invalid_config",
            "binding_conflict",
            "binding_conflict"
        ]
    );
}

#[test]
fn containers_give_object_classes_their_image_and_limits() {
    let config = r#"{
      "name": "sandbox", "main": "src/index.ts", "compatibility_date": "2026-01-01",
      "durable_objects": { "bindings": [{ "name": "APP", "class_name": "AppContainer" }, { "name": "BIG", "class_name": "Big" }] },
      "migrations": [{ "tag": "v1", "new_sqlite_classes": ["AppContainer", "Big"] }],
      "containers": [
        { "class_name": "AppContainer", "image": "ghcr.io/acme/app:1.2", "max_instances": 3 },
        { "class_name": "Big", "image": "docker.io/library/nginx@sha256:abc", "instance_type": "standard-2", "rollout_step_percentage": 50 }
      ],
      "env": { "staging": { "containers": [{ "class_name": "AppContainer", "image": "other:1" }] } }
    }"#;
    let t = translate(&files(&[("wrangler.jsonc", config)]));
    let m = manifest(&t);
    let worker = m.components.iter().find(|c| c.name == COMPONENT).unwrap();
    let containers: Value = serde_json::from_str(&worker.env["OPNGW_CONTAINERS"]).unwrap();
    assert_eq!(
        containers,
        serde_json::json!({
            "AppContainer": { "image": "ghcr.io/acme/app:1.2", "instance_type": "lite", "memory_mib": 256, "cpu_millis": 62, "max_instances": 3 },
            "Big": { "image": "docker.io/library/nginx@sha256:abc", "instance_type": "standard-2", "memory_mib": 6144, "cpu_millis": 1000, "max_instances": 10 },
        })
    );
    assert!(!t.diagnostics.iter().any(|d| d.path.contains("containers")));

    let bad = r#"{ "name": "x", "main": "i.js", "compatibility_date": "2026-01-01",
      "durable_objects": { "bindings": [{ "name": "C", "class_name": "C" }] },
      "containers": [
        { "class_name": "Missing", "image": "a:1" },
        { "class_name": "C", "image": "../Dockerfile" },
        { "class_name": "C", "image": "Upper:1" },
        { "class_name": "C", "image": "a:1", "instance_type": "huge" },
        { "class_name": "C", "image": "a:1", "max_instances": 50 }
      ] }"#;
    let t = translate(&files(&[("wrangler.json", bad)]));
    assert!(!t.ok);
    assert_eq!(
        codes(&t, Level::Error),
        vec![
            "invalid_config",
            "invalid_config",
            "invalid_config",
            "invalid_config",
            "invalid_config"
        ]
    );
}

#[test]
fn container_images_from_a_dockerfile_become_build_only_components() {
    let config = r#"{
      "name": "sandbox", "main": "src/index.ts", "compatibility_date": "2026-01-01",
      "durable_objects": { "bindings": [
        { "name": "A", "class_name": "AppContainer" }, { "name": "B", "class_name": "Builder" },
        { "name": "C", "class_name": "Dir" }, { "name": "D", "class_name": "Pulled" } ] },
      "containers": [
        { "class_name": "AppContainer", "image": "./Dockerfile", "max_instances": 2 },
        { "class_name": "Builder", "image": "./container/build.Dockerfile", "image_build_context": ".", "image_vars": { "VERSION": "1.2", "DEBUG": false } },
        { "class_name": "Dir", "image": "./container/" },
        { "class_name": "Pulled", "image": "ghcr.io/acme/app:1" }
      ] }"#;
    let t = translate(&files(&[("wrangler.json", config)]));
    let m = manifest(&t);
    let worker = m.components.iter().find(|c| c.name == COMPONENT).unwrap();
    let containers: Value = serde_json::from_str(&worker.env["OPNGW_CONTAINERS"]).unwrap();
    assert_eq!(
        containers["AppContainer"]["image"],
        "${OPNGW_IMAGE_container-appcontainer}"
    );
    assert_eq!(
        containers["Builder"]["image"],
        "${OPNGW_IMAGE_container-builder}"
    );
    assert_eq!(containers["Dir"]["image"], "${OPNGW_IMAGE_container-dir}");
    assert_eq!(containers["Pulled"]["image"], "ghcr.io/acme/app:1");
    let build = |name: &str| {
        let c = m.components.iter().find(|c| c.name == name).unwrap();
        assert_eq!(c.kind, opngw_core::manifest::ComponentKind::Worker);
        assert_eq!(c.replicas, 0);
        match &c.source {
            opngw_core::manifest::Source::Build(b) => b.clone(),
            opngw_core::manifest::Source::Image(i) => panic!("{name}: image {i}"),
        }
    };
    let app = build("container-appcontainer");
    assert_eq!(
        (app.context.as_str(), app.dockerfile.as_deref()),
        (".", Some("Dockerfile"))
    );
    let builder = build("container-builder");
    assert_eq!(
        (builder.context.as_str(), builder.dockerfile.as_deref()),
        (".", Some("container/build.Dockerfile"))
    );
    assert_eq!(builder.args["VERSION"], "1.2");
    assert_eq!(builder.args["DEBUG"], "false");
    let dir = build("container-dir");
    assert_eq!(
        (dir.context.as_str(), dir.dockerfile.as_deref()),
        ("container", Some("Dockerfile"))
    );
    // Only the Worker and its workflows get a generated Dockerfile.
    assert_eq!(
        t.dockerfiles.unwrap().keys().collect::<Vec<_>>(),
        vec![COMPONENT]
    );

    let bad = r#"{ "name": "x", "main": "i.js", "compatibility_date": "2026-01-01",
      "durable_objects": { "bindings": [{ "name": "C", "class_name": "C" }] },
      "containers": [
        { "class_name": "C", "image": "/abs/Dockerfile" },
        { "class_name": "C", "image": "./a/Dockerfile", "image_build_context": "./b" },
        { "class_name": "C", "image": "./Dockerfile", "image_vars": { "X": [1] } },
        { "class_name": "C", "image": "a:1", "image_vars": { "X": "1" } }
      ] }"#;
    let t = translate(&files(&[("wrangler.json", bad)]));
    assert!(!t.ok);
    assert_eq!(
        codes(&t, Level::Error),
        vec![
            "invalid_config",
            "invalid_config",
            "invalid_config",
            "invalid_config"
        ]
    );
}

#[test]
fn the_opngw_section_sets_the_isolate_memory() {
    let config = |section: &str| {
        format!(
            r#"{{ "name": "site", "main": "src/index.js", "compatibility_date": "2026-11-01"{section} }}"#
        )
    };
    let t = translate(&files(&[(
        "wrangler.jsonc",
        &config(r#", "opngw": { "memory": "256Mi" }"#),
    )]));
    let m = manifest(&t);
    assert_eq!(m.components[0].resources.memory_bytes, Some(256 << 20));
    assert!(
        t.mapping.iter().any(|m| m.wrangler == "opngw.memory"),
        "{:?}",
        t.mapping
    );
    assert!(!codes(&t, Level::Warning).contains(&"unknown_key"));

    // Without the section the isolate keeps the default budget.
    let m = manifest(&translate(&files(&[("wrangler.jsonc", &config(""))])));
    assert_eq!(m.components[0].resources.memory_bytes, None);

    // The manifest's checks: a size, 16Mi–512Mi.
    for bad in [r#""1Gi""#, r#""8Mi""#, r#""lots""#, "256"] {
        let t = translate(&files(&[(
            "wrangler.jsonc",
            &config(&format!(r#", "opngw": {{ "memory": {bad} }}"#)),
        )]));
        assert!(!t.ok, "{bad}");
        assert!(
            t.diagnostics
                .iter()
                .any(|d| d.path == "opngw.memory" && d.code == "invalid_config"),
            "{bad}: {:?}",
            t.diagnostics
        );
    }
    let t = translate(&files(&[(
        "wrangler.jsonc",
        &config(r#", "opngw": "256Mi""#),
    )]));
    assert!(!t.ok);

    // TOML has the same section; an environment cannot change the budget.
    let toml = "name = \"site\"\nmain = \"src/index.js\"\ncompatibility_date = \"2026-11-01\"\n\n[opngw]\nmemory = \"512Mi\"\n\n[env.staging.opngw]\nmemory = \"64Mi\"\n";
    let t = translate(&files(&[("wrangler.toml", toml)]));
    let m = manifest(&t);
    assert_eq!(m.components[0].resources.memory_bytes, Some(512 << 20));
    assert!(
        t.diagnostics
            .iter()
            .any(|d| d.path == "env.staging.opngw" && d.code == "env_key_ignored"),
        "{:?}",
        t.diagnostics
    );

    // Other keys of the section are warned about, not fatal.
    let t = translate(&files(&[(
        "wrangler.jsonc",
        &config(r#", "opngw": { "memory": "128Mi", "cpu": "1" }"#),
    )]));
    let m = manifest(&t);
    assert_eq!(m.components[0].resources.memory_bytes, Some(128 << 20));
    assert!(
        t.diagnostics
            .iter()
            .any(|d| d.path == "opngw.cpu" && d.code == "unknown_key"),
        "{:?}",
        t.diagnostics
    );
}
