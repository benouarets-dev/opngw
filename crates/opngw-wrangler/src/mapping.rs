//! The field-by-field mapping of a translation (ADR-0122 addendum 2026-12-07): per Wrangler key
//! path, the `opngw.yaml` path it became, or the diagnostic code that says why it was not
//! imported. The import preview shows it before anything is written or deployed.

use std::collections::BTreeMap;

use serde::Serialize;
use serde_json::{Map, Value};

use crate::{BUILD_KEYS, COMPONENT, Diagnostic, Level, NO_EFFECT, UNSUPPORTED, label};

/// One Wrangler key path and what it became.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Mapping {
    /// Key path in Wrangler's notation (`d1_databases[0]`, `vars.API_URL`, `env.staging`), or a
    /// file the translator read (`.dev.vars.example`).
    pub wrangler: String,
    /// The `opngw.yaml` path it became (`resources.db`, `components.worker.env.API_URL`);
    /// `None` when it was not imported.
    pub opngw: Option<String>,
    /// The diagnostic (ADR-0122 §8) on this path: why it was not imported, or a note on how.
    pub code: Option<&'static str>,
    /// How it was imported, in a few words.
    pub note: Option<String>,
    /// The application a service binding or tail consumer reaches (its Worker's name as a label).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub application: Option<String>,
}

impl Mapping {
    pub(crate) fn to(wrangler: impl Into<String>, opngw: impl Into<String>) -> Self {
        Self {
            wrangler: wrangler.into(),
            opngw: Some(opngw.into()),
            code: None,
            note: None,
            application: None,
        }
    }
    pub(crate) fn note(mut self, note: impl Into<String>) -> Self {
        self.note = Some(note.into());
        self
    }
}

/// Keys an environment section may carry that the translation reads (bindings, variables).
pub(crate) const ENV_KEYS: [&str; 25] = [
    "vars",
    "d1_databases",
    "kv_namespaces",
    "r2_buckets",
    "queues",
    "vectorize",
    "browser",
    "images",
    "stream",
    "media",
    "hyperdrive",
    "services",
    "durable_objects",
    "workflows",
    "send_email",
    "version_metadata",
    "ratelimits",
    "secrets_store_secrets",
    "analytics_engine_datasets",
    "mtls_certificates",
    "worker_loaders",
    "tail_consumers",
    "dispatch_namespaces",
    "pipelines",
    "containers",
];

/// Diagnoses an environment's keys the translation does not read (ADR-0122 addendum
/// 2026-12-07): opngw environments differ by branch, variables and bindings only, so an
/// environment's own routes, triggers, name or build settings are reported, never dropped
/// silently; unsupported bindings fail as they do at the top level.
pub(crate) fn environment_keys(at: &str, section: &Map<String, Value>, out: &mut crate::Out) {
    for (key, value) in section {
        if crate::is_empty(value) {
            continue;
        }
        let path = format!("{at}{key}");
        if let Some((_, instead)) = UNSUPPORTED.iter().find(|(k, _)| *k == key) {
            out.error(path, "unsupported_binding", crate::roadmap_link(instead));
        } else if NO_EFFECT.contains(&key.as_str()) {
            out.info(path, "no_effect", "has no effect on opngw");
        } else if key == "queues" {
            if value.get("consumers").is_some_and(|c| !crate::is_empty(c)) {
                out.warn(
                    format!("{path}.consumers"),
                    "env_key_ignored",
                    "queue consumers are the top level's in every environment; this environment's are not imported",
                );
            }
        } else if !ENV_KEYS.contains(&key.as_str()) {
            out.warn(
                path,
                "env_key_ignored",
                format!("an opngw environment differs by branch, variables and bindings only; this environment's {key} is not imported (the top level's applies)"),
            );
        }
    }
}

/// Keys the runner implements from one variable of the Worker.
const RUNNER_ENV: [(&str, &str); 4] = [
    ("containers", "OPNGW_CONTAINERS"),
    ("dispatch_namespaces", "OPNGW_DISPATCH"),
    ("pipelines", "OPNGW_PIPELINES"),
    ("tail_consumers", "OPNGW_TAIL_CONSUMERS"),
];

/// Completes the mapping of a translated configuration: every top-level key (and every element
/// of a list, every environment) without an entry gets one, from the resources it became or the
/// diagnostic on it.
pub(crate) fn cover(
    config: &Map<String, Value>,
    resources: &BTreeMap<String, Value>,
    diagnostics: &[Diagnostic],
    map: &mut Vec<Mapping>,
) {
    let covered = |map: &[Mapping], path: &str| {
        map.iter()
            .map(|m| m.wrangler.as_str())
            .chain(diagnostics.iter().map(|d| d.path.as_str()))
            .any(|p| under(p, path))
    };
    // The resource a binding element became: by its binding name, or a tail consumer's service.
    let resource_of = |key: &str, element: &Value| -> Option<(String, Option<String>)> {
        let binding = element
            .get("binding")
            .or_else(|| element.get("name"))
            .and_then(Value::as_str);
        if let Some(binding) = binding
            && let Some((name, r)) = resources
                .iter()
                .find(|(_, r)| r.get("binding").and_then(Value::as_str) == Some(binding))
        {
            let application = r
                .get("application")
                .and_then(Value::as_str)
                .map(str::to_owned);
            return Some((format!("resources.{name}"), application));
        }
        if key == "tail_consumers"
            && let Some(service) = element.get("service").and_then(Value::as_str)
        {
            let service = label(service);
            return resources
                .iter()
                .find(|(n, r)| {
                    n.starts_with("tail-")
                        && r.get("application").and_then(Value::as_str) == Some(&service)
                })
                .map(|(n, _)| (format!("resources.{n}"), Some(service.clone())));
        }
        None
    };
    for (key, value) in config {
        if covered(map, key) {
            continue;
        }
        if BUILD_KEYS.contains(&key.as_str()) {
            map.push(
                Mapping::to(key.clone(), format!("components.{COMPONENT}.build"))
                    .note("applied by Wrangler while it bundles in the build"),
            );
            continue;
        }
        let elements: Vec<(String, &Value)> = match value {
            Value::Array(list) => list
                .iter()
                .enumerate()
                .map(|(i, v)| (format!("{key}[{i}]"), v))
                .collect(),
            other => vec![(key.clone(), other)],
        };
        for (path, element) in elements {
            if covered(map, &path) {
                continue;
            }
            let mut m = match resource_of(key, element) {
                Some((to, application)) => {
                    let mut m = Mapping::to(path, to);
                    m.application = application;
                    m
                }
                None => match RUNNER_ENV.iter().find(|(k, _)| k == key) {
                    Some((_, var)) => {
                        Mapping::to(path, format!("components.{COMPONENT}.env.{var}"))
                            .note("provided by the runner")
                    }
                    None => Mapping::to(path, format!("components.{COMPONENT}"))
                        .note("provided by the runner"),
                },
            };
            if key == "migrations" {
                m = Mapping::to(m.wrangler, "resources")
                    .note("Durable Object class history; renamed classes keep their storage");
            }
            map.push(m);
        }
    }
}

/// Merges the diagnostics into the mapping: an error on a mapped path means it was not imported;
/// a path only a diagnostic names becomes an entry with that code.
pub(crate) fn merge(map: &mut Vec<Mapping>, diagnostics: &[Diagnostic]) {
    for d in diagnostics.iter().filter(|d| !d.path.is_empty()) {
        if let Some(m) = map.iter_mut().find(|m| m.wrangler == d.path) {
            if d.level == Level::Error {
                m.opngw = None;
                m.code = Some(d.code);
            } else if m.code.is_none() {
                m.code = Some(d.code);
            }
        } else if !map.iter().any(|m| under(&m.wrangler, &d.path)) {
            map.push(Mapping {
                wrangler: d.path.clone(),
                opngw: None,
                code: Some(d.code),
                note: None,
                application: None,
            });
        }
    }
    map.sort_by_cached_key(|m| natural(&m.wrangler));
}

/// Whether `path` is `parent` or a key path below it.
fn under(path: &str, parent: &str) -> bool {
    path.strip_prefix(parent)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('.') || rest.starts_with('['))
}

/// A sort key that orders `routes[2]` before `routes[10]`.
fn natural(path: &str) -> Vec<(String, u64)> {
    let mut key = Vec::new();
    let mut text = String::new();
    let mut digits = String::new();
    for c in path.chars() {
        if c.is_ascii_digit() {
            digits.push(c);
        } else {
            if !digits.is_empty() {
                key.push((
                    std::mem::take(&mut text),
                    digits.parse().unwrap_or(u64::MAX),
                ));
                digits.clear();
            }
            text.push(c);
        }
    }
    key.push((text, digits.parse().unwrap_or(0)));
    key
}

#[cfg(test)]
mod tests {
    use crate::{Input, Level, Translation, translate};

    fn run(file: &str, text: &str, extra: &[(&str, &str)]) -> Translation {
        let mut files: std::collections::BTreeMap<String, String> = extra
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        files.insert(file.to_owned(), text.to_owned());
        translate(&Input {
            files,
            host: Some("demo.example.com".into()),
        })
    }

    fn to<'a>(t: &'a Translation, wrangler: &str) -> &'a super::Mapping {
        t.mapping
            .iter()
            .find(|m| m.wrangler == wrangler)
            .unwrap_or_else(|| panic!("no mapping for {wrangler}: {:#?}", t.mapping))
    }

    fn target(t: &Translation, wrangler: &str) -> Option<String> {
        to(t, wrangler).opngw.clone()
    }

    const FULL: &str = r#"{
      "$schema": "node_modules/wrangler/config-schema.json",
      "name": "My_Worker",
      "main": "src/index.ts",
      "compatibility_date": "2026-10-01",
      "compatibility_flags": ["nodejs_compat"],
      "observability": { "enabled": true },
      "minify": true,
      "vars": { "API_URL": "https://api.example.com", "LIMITS": { "max": 3 } },
      "secrets": { "required": ["API_KEY"] },
      "d1_databases": [{ "binding": "DB", "database_name": "my-db", "database_id": "x" }],
      "kv_namespaces": [{ "binding": "CACHE", "id": "y" }],
      "queues": {
        "producers": [{ "binding": "JOBS", "queue": "jobs" }],
        "consumers": [{ "queue": "jobs", "max_batch_size": 5 }],
      },
      "durable_objects": { "bindings": [{ "name": "ROOMS", "class_name": "ChatRoom" }] },
      "migrations": [{ "tag": "v1", "new_sqlite_classes": ["ChatRoom"] }],
      "workflows": [{ "name": "checkout", "binding": "CHECKOUT", "class_name": "Checkout" }],
      "services": [{ "binding": "AUTH", "service": "Auth_Worker" }],
      "version_metadata": { "binding": "VERSION" },
      "assets": { "directory": "./public", "binding": "ASSETS" },
      "triggers": { "crons": ["*/5 * * * *", "0 3 * * *"] },
      "routes": ["shop.example.com/*", { "pattern": "api.example.com/v1/*", "zone_name": "example.com" }],
      "env": {
        "staging": {
          "vars": { "API_URL": "https://staging.example.com" },
          "kv_namespaces": [{ "binding": "CACHE", "id": "s" }],
          "routes": ["staging.example.com/*"],
          "triggers": { "crons": ["* * * * *"] },
        },
      },
    }"#;

    #[test]
    fn every_key_is_previewed_with_its_opngw_path() {
        let t = run("wrangler.jsonc", FULL, &[]);
        assert!(t.ok, "{}", t.errors());
        let w = "components.worker";
        for (from, into) in [
            ("name", "name".to_owned()),
            ("main", format!("{w}.build.args.WRANGLER_MAIN")),
            ("assets", format!("{w}.build.args.WRANGLER_ASSETS")),
            ("minify", format!("{w}.build")),
            (
                "compatibility_date",
                format!("{w}.isolate.compatibility_date"),
            ),
            (
                "compatibility_flags[0]",
                format!("{w}.isolate.compatibility_flags[0]"),
            ),
            ("vars.API_URL", format!("{w}.env.API_URL")),
            ("vars.LIMITS", format!("{w}.env.LIMITS")),
            ("secrets.required[0]", "secrets.API_KEY".to_owned()),
            ("d1_databases[0]", "resources.my-db".to_owned()),
            ("kv_namespaces[0]", "resources.cache".to_owned()),
            ("queues.producers[0]", "resources.jobs".to_owned()),
            ("queues.consumers[0]", format!("{w}.triggers.queues[0]")),
            ("durable_objects.bindings[0]", "resources.rooms".to_owned()),
            ("migrations[0]", "resources".to_owned()),
            ("workflows[0]", "components.checkout".to_owned()),
            ("services[0]", "resources.auth".to_owned()),
            ("version_metadata", w.to_owned()),
            ("triggers.crons[0]", format!("{w}.triggers.cron[0]")),
            ("triggers.crons[1]", format!("{w}.triggers.cron[1]")),
            ("routes[0]", format!("{w}.routes[0]")),
            ("routes[1]", format!("{w}.routes[1]")),
            ("env.staging", "environments.staging".to_owned()),
            (
                "env.staging.vars.API_URL",
                format!("environments.staging.{w}.env.API_URL"),
            ),
            ("env.staging.kv_namespaces[0]", "resources.cache".to_owned()),
        ] {
            assert_eq!(target(&t, from).as_deref(), Some(into.as_str()), "{from}");
        }
        assert_eq!(
            to(&t, "name").note.as_deref(),
            Some("My_Worker as a label: my-worker")
        );
        // A service binding names the application it reaches.
        assert_eq!(
            to(&t, "services[0]").application.as_deref(),
            Some("auth-worker")
        );
        // Not imported, with the reason.
        for (from, code) in [
            ("$schema", "no_effect"),
            ("observability", "no_effect"),
            ("env.staging.routes", "env_key_ignored"),
            ("env.staging.triggers", "env_key_ignored"),
        ] {
            let m = to(&t, from);
            assert_eq!((m.opngw.as_deref(), m.code), (None, Some(code)), "{from}");
        }
        // Every top-level key has an entry at or below it.
        let Ok(serde_json::Value::Object(config)) = crate::parse("wrangler.jsonc", FULL) else {
            panic!("FULL parses")
        };
        for key in config.keys() {
            assert!(
                t.mapping.iter().any(|m| super::under(&m.wrangler, key)),
                "{key} is not previewed"
            );
        }
        // Ordered as the paths read, routes[2] before routes[10].
        assert!(
            t.mapping
                .windows(2)
                .all(|w| super::natural(&w[0].wrangler) <= super::natural(&w[1].wrangler))
        );
    }

    #[test]
    fn unsupported_bindings_and_flags_are_reported_never_dropped() {
        let config = r#"{ "name": "x", "main": "i.js", "compatibility_date": "2026-01-01",
          "compatibility_flags": ["nodejs_compat", "no_such_flag", "cache_reload_disabled"],
          "ai": { "binding": "AI" }, "vpc_services": [{ "binding": "V" }], "frobnicate": 1,
          "env": { "prod": { "ai": { "binding": "AI" }, "name": "x-prod" } } }"#;
        let t = run("wrangler.json", config, &[]);
        assert!(!t.ok);
        assert!(t.manifest.is_none());
        for (path, code, level) in [
            ("ai", "unsupported_binding", Level::Error),
            ("vpc_services", "unsupported_binding", Level::Error),
            (
                "compatibility_flags[1]",
                "unknown_compatibility_flag",
                Level::Error,
            ),
            (
                "compatibility_flags[2]",
                "experimental_compatibility_flag",
                Level::Error,
            ),
            ("env.prod.ai", "unsupported_binding", Level::Error),
            ("env.prod.name", "env_key_ignored", Level::Warning),
            ("frobnicate", "unknown_key", Level::Warning),
        ] {
            assert!(
                t.diagnostics
                    .iter()
                    .any(|d| d.path == path && d.code == code && d.level == level),
                "{path}: {:#?}",
                t.diagnostics
            );
            let m = to(&t, path);
            assert_eq!((m.opngw.as_deref(), m.code), (None, Some(code)), "{path}");
        }
        // The supported flag still maps.
        assert_eq!(
            target(&t, "compatibility_flags[0]").as_deref(),
            Some("components.worker.isolate.compatibility_flags[0]")
        );
    }

    #[test]
    fn secret_values_are_never_imported() {
        let config = r#"{ "name": "x", "main": "i.js", "compatibility_date": "2026-01-01",
          "vars": { "PUBLIC": "visible" }, "secrets": { "required": ["API_KEY"] } }"#;
        let t = run(
            "wrangler.json",
            config,
            &[
                (
                    ".dev.vars.example",
                    "API_KEY=sk-live-example-value\nSTRIPE_KEY=whsec-example-value\n",
                ),
                // Wrangler's real secrets file is never among the files the translator reads.
                (".dev.vars", "STRIPE_KEY=whsec-real-value\n"),
            ],
        );
        assert!(t.ok, "{}", t.errors());
        let all = serde_json::to_string(&t).unwrap();
        for value in [
            "sk-live-example-value",
            "whsec-example-value",
            "whsec-real-value",
        ] {
            assert!(!all.contains(value), "{value} leaked: {all}");
        }
        let manifest = t.manifest.as_deref().unwrap();
        assert!(manifest.contains("API_KEY"));
        assert!(
            !manifest.contains("STRIPE_KEY"),
            "only listed names become secrets"
        );
        let example = to(&t, ".dev.vars.example");
        assert_eq!(example.opngw, None);
        assert_eq!(example.code, Some("secret_names"));
        assert!(
            t.diagnostics
                .iter()
                .any(|d| d.code == "secret_names" && d.message.ends_with("STRIPE_KEY"))
        );
        assert_eq!(
            target(&t, "secrets.required[0]").as_deref(),
            Some("secrets.API_KEY")
        );
        assert!(!crate::READ_FILES.contains(&".dev.vars"));
    }

    #[test]
    fn routes_import_hosts_without_dns_changes() {
        let config = r#"{ "name": "x", "main": "i.js", "compatibility_date": "2026-01-01",
          "routes": [{ "pattern": "shop.example.com/*", "zone_name": "example.com", "custom_domain": true }] }"#;
        let t = run("wrangler.json", config, &[]);
        assert!(t.ok, "{}", t.errors());
        let manifest = t.manifest.as_deref().unwrap().to_ascii_lowercase();
        for word in ["dns", "zone", "custom_domain", "nameserver"] {
            assert!(!manifest.contains(word), "{word} in {manifest}");
        }
        let route = to(&t, "routes[0]");
        assert_eq!(route.opngw.as_deref(), Some("components.worker.routes[0]"));
        assert!(route.note.as_deref().unwrap().contains("no DNS change"));
    }
}
