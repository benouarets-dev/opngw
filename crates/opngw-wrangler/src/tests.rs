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
    assert!(dockerfile.contains("FROM node:22-bookworm-slim AS build"));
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
      "services": [{ "binding": "S", "service": "s", "entrypoint": "Admin" }],
      "kv_namespaces": [{ "binding": "S", "id": "q" }]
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
        "named_entrypoint",
    ] {
        assert!(errors.contains(&code), "{code} missing in {errors:?}");
    }
    let ai = t.diagnostics.iter().find(|d| d.path == "ai").unwrap();
    assert_eq!(ai.docs, format!("{DOCS}#unsupported_binding"));
    assert!(t.errors().contains("ai: opngw has no Workers AI"));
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
    let mut out = Out {
        diagnostics: Vec::new(),
    };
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
    assert_eq!(m.components[0].env["OPNGW_IMAGES_BINDING"], "IMAGES");
    assert_eq!(codes(&t, Level::Warning), vec!["images_passthrough"]);
    let t = translate(&files(&[("cloudflare.config.ts", "export default {}")]));
    assert_eq!(codes(&t, Level::Error), vec!["cloudflare_config_ts"]);
}
