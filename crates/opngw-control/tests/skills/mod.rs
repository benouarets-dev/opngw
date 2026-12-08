//! Keeps the agent skills (the `opngw-skills` repository, ADR-0044) in step with the code: examples are applied to a
//! control plane, endpoints looked up, and references compared with the types they describe. A
//! failure means the skill has to be updated together with the code. The `opngw` commands the
//! skills show are parsed by the command line tool's own repository (benouarets-dev/opngw-cli,
//! `tests/skills.rs`), which holds the command tree.
//!
//! `OPNGW_UPDATE_SKILLS=1 OPNGW_SKILLS_DIR=<worktree> cargo test -p opngw-control --test api skills`
//! rewrites the generated reference, only in an opngw-skills worktree on a branch of its own. The skills are read from `OPNGW_SKILLS_DIR`, else from a checkout of `opngw-skills`
//! next to this repository; without one the tests skip (`scripts/check.sh` requires it).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use opngw_core::config::{
    CacheConfig, CircuitBreakerConfig, GatewayConfig, HealthCheckConfig, RetryConfig,
    WaitingRoomConfig,
};
use opngw_core::firewall::{
    DdosConfig, LeakedCredentialsConfig, ResponseInspectionConfig, ScriptMonitoringConfig,
    SpamConfig,
};
use opngw_core::transform::CorsConfig;
use serde::Serialize;
use serde::de::DeserializeOwned;

use super::*;

fn root() -> PathBuf {
    std::env::var_os("OPNGW_SKILLS_DIR").map_or_else(
        || Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../opngw-skills"),
        PathBuf::from,
    )
}

/// Update mode writes only into a skills checkout named explicitly with `OPNGW_SKILLS_DIR` that is
/// on a branch of its own (not `main`, not detached), after resolving links. A sibling checkout
/// or a link to the shared checkout under ~/Projects is never written to (2026-12-08: a stale
/// reference was written through a copied link into the shared opngw-skills checkout).
fn update_allowed(file: &Path) {
    assert!(
        std::env::var_os("OPNGW_SKILLS_DIR").is_some(),
        "OPNGW_UPDATE_SKILLS writes only into a skills worktree named with OPNGW_SKILLS_DIR (an absolute path to a worktree on your own branch), never into the sibling checkout"
    );
    let real = std::fs::canonicalize(file.parent().unwrap())
        .unwrap_or_else(|e| panic!("{}: {e}", file.display()));
    let branch = std::process::Command::new("git")
        .arg("-C")
        .arg(&real)
        .args(["symbolic-ref", "-q", "--short", "HEAD"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map_or_else(String::new, |o| {
            String::from_utf8_lossy(&o.stdout).trim().to_owned()
        });
    assert!(
        !branch.is_empty() && branch != "main",
        "OPNGW_UPDATE_SKILLS refuses to write into {} (branch {:?}): use a worktree of opngw-skills on your own branch",
        real.display(),
        if branch.is_empty() {
            "detached"
        } else {
            branch.as_str()
        }
    );
}

/// Whether the skills are checked out; tests skip without them.
fn present() -> bool {
    let found = root().join("opngw/SKILL.md").is_file();
    // A set but wrong directory (a relative path resolves from this crate) is a mistake, not a
    // reason to skip.
    assert!(
        found || std::env::var_os("OPNGW_SKILLS_DIR").is_none(),
        "OPNGW_SKILLS_DIR has no skills: {} (use an absolute path)",
        root().display()
    );
    if !found {
        eprintln!("skipped: no opngw-skills checkout (set OPNGW_SKILLS_DIR)");
    }
    found
}

fn repository(path: &str) -> String {
    std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .join(path),
    )
    .unwrap()
}

/// Names of the skills (directories with a `SKILL.md`).
fn names() -> BTreeSet<String> {
    std::fs::read_dir(root())
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.join("SKILL.md").is_file())
        .map(|p| p.file_name().unwrap().to_str().unwrap().to_owned())
        .collect()
}

fn skill(path: &str) -> String {
    std::fs::read_to_string(root().join(path)).unwrap()
}

/// Every Markdown file of the skills: path below `skills/` and text.
fn documents() -> Vec<(String, String)> {
    let mut found = Vec::new();
    for name in names() {
        found.push(format!("{name}/SKILL.md"));
        if let Ok(references) = std::fs::read_dir(root().join(&name).join("references")) {
            found.extend(references.map(|e| {
                let file = e.unwrap().file_name();
                format!("{name}/references/{}", file.to_str().unwrap())
            }));
        }
    }
    found.sort();
    found
        .into_iter()
        .map(|path| (path.clone(), skill(&path)))
        .collect()
}

/// Fenced code blocks of a language, without their indentation.
fn blocks(text: &str, language: &str) -> Vec<String> {
    let mut found = Vec::new();
    let mut open: Option<(usize, bool, String)> = None;
    for line in text.lines() {
        let trimmed = line.trim_start();
        let indent = line.len() - trimmed.len();
        match (&mut open, trimmed.strip_prefix("```")) {
            (None, Some(info)) => open = Some((indent, info == language, String::new())),
            (Some(_), Some(_)) => {
                let (_, wanted, block) = open.take().unwrap();
                if wanted {
                    found.push(block);
                }
            }
            (Some((indent, _, block)), None) => {
                block.push_str(line.get(*indent..).unwrap_or_default());
                block.push('\n');
            }
            (None, None) => {}
        }
    }
    assert!(open.is_none(), "unclosed code block");
    found
}

#[test]
fn skills_are_well_formed() {
    if !present() {
        return;
    }
    let names = names();
    assert!(names.contains("opngw"), "{names:?}");
    let entry = skill("opngw/SKILL.md");
    for name in &names {
        let text = skill(&format!("{name}/SKILL.md"));
        let (front, body) = text
            .strip_prefix("---\n")
            .and_then(|t| t.split_once("\n---\n"))
            .unwrap_or_else(|| panic!("{name}: no frontmatter"));
        // Installers read real YAML: an unquoted ": " makes the skill unreadable.
        let front: serde_json::Value = serde_saphyr::from_str_with_options(
            front,
            serde_saphyr::options! { strict_booleans: true },
        )
        .unwrap_or_else(|e| panic!("{name}: {e}"));
        let text_of = |node: Option<&serde_json::Value>| match node {
            Some(serde_json::Value::String(text)) => text.clone(),
            other => panic!("{name}: {other:?}"),
        };
        assert_eq!(&text_of(front.get("name")), name);
        let description = text_of(front.get("description"));
        // Limits of the agent skills format.
        assert!(
            (50..=1024).contains(&description.len()),
            "{name}: {}",
            description.len()
        );
        assert!(
            description.contains("Use ") || name == "opngw",
            "{name}: when to use it?"
        );
        assert!(text_of(front.get("license")).contains("MIT (code examples and starters)"));
        assert_eq!(
            text_of(front.get("metadata").and_then(|m| m.get("version"))),
            opngw_core::VERSION,
            "{name}: update metadata.version with the workspace version"
        );
        assert!(
            body.lines().count() < 500,
            "{name}: move details to references/"
        );
        assert!(
            name == "opngw" || entry.contains(&format!("`{name}`")),
            "opngw/SKILL.md does not list {name}"
        );
    }
    let package = skill("pyproject.toml");
    assert!(package.contains(&format!("\nversion = \"{}\"\n", opngw_core::VERSION)));
    for (path, text) in documents() {
        let directory = root().join(path.split('/').next().unwrap());
        // Named skills exist (binaries and crates share the prefix).
        for code in text.split('`').skip(1).step_by(2) {
            if code.starts_with("opngw-")
                && code.bytes().all(|b| b.is_ascii_lowercase() || b == b'-')
            {
                let other = [
                    "opngw-gateway",
                    "opngw-control",
                    "opngw-identity",
                    "opngw-skills",
                    // The SDK's crate and package (Rust, Python).
                    "opngw-sdk",
                ];
                assert!(
                    names.contains(code) || other.contains(&code),
                    "{path}: unknown skill {code}"
                );
            }
            for prefix in ["assets/", "scripts/", "references/"] {
                if code.starts_with(prefix) {
                    let owner = if path.starts_with("opngw-identity") {
                        root().join("opngw-app")
                    } else {
                        directory.clone()
                    };
                    assert!(owner.join(code).exists(), "{path}: {code} does not exist");
                }
            }
        }
        for target in text
            .split("](")
            .skip(1)
            .map(|t| t.split(')').next().unwrap())
        {
            assert!(
                target.starts_with("https://") || directory.join(target).exists(),
                "{path}: dead link {target}"
            );
        }
    }
}

#[tokio::test]
async fn skills_configuration_examples_apply() {
    if !present() {
        return;
    }
    let h = harness(true).await;
    let admin = h.store.user_by_email("admin@example.com").await.unwrap();
    let session = tenant_session(&h.store, admin.unwrap().id).await;
    let (status, token) = call(
        &h.tenant_app,
        "POST",
        "/api/v1/me/tokens",
        Some(&session),
        Some(
            json!({ "name": "skills", "tenant_id": h.tenant, "expires_in_days": 1,
            "scopes": ["config:read", "config:write", "config:deploy"] }),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{token}");
    let token = token["secret"].as_str().unwrap().to_owned();
    let base = format!("/api/v1/tenants/{}", h.tenant);

    // The documented requests of `opngw-auth` work with a token of scope `config:write`.
    let bodies: Vec<Value> = blocks(&skill("opngw-auth/SKILL.md"), "sh")
        .iter()
        .filter_map(|b| b.split_once("-d '")?.1.split_once('\'')?.0.parse().ok())
        .collect();
    let [key, directory] = &bodies[..] else {
        panic!("{bodies:?}")
    };
    for (endpoint, body) in [("api-keys", key), ("directories", directory)] {
        let (status, created) = bearer(
            &h.tenant_app,
            "POST",
            &format!("{base}/{endpoint}"),
            &token,
            Some(body.clone()),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{endpoint}: {created}");
    }

    // The configuration examples go through the command line tool, as people apply them.
    let Some(bin) = super::cli::binary() else {
        return;
    };
    let bin = bin.as_path();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(axum::serve(listener, h.tenant_app.clone()).into_future());
    let mut examples = vec![(
        "opngw-app/assets/opngw.yaml".to_owned(),
        skill("opngw-app/assets/opngw.yaml"),
    )];
    for (path, text) in documents() {
        for block in blocks(&text, "yaml") {
            assert!(block.starts_with("format: 1\n"), "{path}: {block}");
            examples.push((path.clone(), block));
        }
    }
    assert!(examples.len() > 5, "{}", examples.len());
    let file = std::env::temp_dir().join(format!("opngw-skills-{}.yaml", Uuid::now_v7()));
    let file = file.to_str().unwrap();
    for (path, example) in examples {
        std::fs::write(file, &example).unwrap();
        let applied = opngw(
            bin,
            &url,
            &token,
            &["config", "apply", "-f", file, "--deploy"],
        )
        .await;
        // Examples name everything they use, so each one stands for itself.
        assert!(applied.ok, "{path}: {}\n{example}", applied.stderr);
        std::fs::write(
            file,
            "format: 1\npools: []\napis: []\nroutes: []\nrules: []\nlists: []\n",
        )
        .unwrap();
        opngw(bin, &url, &token, &["config", "apply", "-f", file])
            .await
            .unwrap();
    }
    std::fs::remove_file(file).unwrap();
}

#[test]
fn skills_node_configurations_load() {
    if !present() {
        return;
    }
    let mut checked = 0;
    for (path, text) in documents() {
        for block in blocks(&text, "toml") {
            let loaded = match block.lines().next() {
                Some("# gateway.toml") => GatewayConfig::from_toml(&block)
                    .map(drop)
                    .map_err(|e| e.to_string()),
                Some("# control.toml") => opngw_control::config::ControlConfig::from_toml(&block)
                    .map(drop)
                    .map_err(|e| e.to_string()),
                other => Err(format!("starts with {other:?}")),
            };
            assert_eq!(loaded, Ok(()), "{path}: {block}");
            checked += 1;
        }
    }
    assert!(checked >= 3, "{checked}");
}

/// Files copied into applications carry their permissive license (ADR-0044).
#[test]
fn skills_starters_are_mit() {
    if !present() {
        return;
    }
    let mut directories = vec![
        root().join("opngw-app/assets"),
        root().join("opngw-auth/assets"),
    ];
    let mut checked = 0;
    while let Some(directory) = directories.pop() {
        for entry in std::fs::read_dir(directory).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                directories.push(path);
                continue;
            }
            let text = std::fs::read_to_string(&path).unwrap();
            // JSON, checksums and generated lockfiles have no comments.
            let marked = text.contains("SPDX-License-Identifier: MIT\n")
                || path.extension().is_some_and(|e| e == "json" || e == "sum")
                || path
                    .file_name()
                    .is_some_and(|n| n == "uv.lock" || n == "pnpm-lock.yaml")
                || text.starts_with("MIT License\n");
            assert!(marked, "{}", path.display());
            checked += 1;
        }
    }
    assert!(checked >= 25, "{checked}");
}

/// `/api/v1/tenants/$TENANT/apis/{id}` → `/api/v1/tenants/{}/apis/{}`.
fn shape(path: &str) -> String {
    path.trim_end_matches(['/', '.'])
        .split('/')
        .map(|s| {
            if s.starts_with(['$', '{', '<']) {
                "{}"
            } else {
                s
            }
        })
        .collect::<Vec<_>>()
        .join("/")
}

async fn openapi() -> Value {
    let h = harness(true).await;
    call(&h.tenant_app, "GET", "/api/v1/openapi.json", None, None)
        .await
        .1
}

/// Whether a management token reaches the path (ADR-0034).
fn reachable(path: &str) -> bool {
    path == "/api/v1/token"
        || path
            .strip_prefix("/api/v1/tenants/{tenant}/")
            .is_some_and(|rest| !rest.starts_with("members") && !rest.starts_with("idp"))
}

#[tokio::test]
async fn skills_name_existing_endpoints() {
    if !present() {
        return;
    }
    let doc = openapi().await;
    let known: BTreeMap<String, &Value> = doc["paths"]
        .as_object()
        .unwrap()
        .iter()
        .map(|(path, operations)| (shape(path), operations))
        .collect();
    let mut checked = 0;
    for (document, text) in documents() {
        for (at, _) in text.match_indices("/api/") {
            let path: &str = text[at..]
                .split(|c: char| c.is_whitespace() || "\"'`)?,;|…".contains(c))
                .next()
                .unwrap();
            let after = &text[at + path.len()..];
            // `/api/v1/tenants/{tenant}/…` stands for all of them.
            if after.starts_with('…') {
                continue;
            }
            // The canonical form `/api/…?api-version=1` names the same operation.
            let path = if path.starts_with("/api/v1/") {
                path.to_owned()
            } else if after.starts_with("?api-version=") {
                format!("/api/v1/{}", &path["/api/".len()..])
            } else {
                continue;
            };
            let path = path.as_str();
            if shape(path) == "/api/v1/openapi.json" {
                continue;
            }
            let operations = known
                .get(&shape(path))
                .unwrap_or_else(|| panic!("{document}: unknown endpoint {path}"));
            let before = text[..at].trim_end_matches('`').trim_end();
            let method = before.rsplit([' ', '`', '\n', '|']).next().unwrap();
            if ["GET", "POST", "PUT", "DELETE"].contains(&method) {
                assert!(
                    operations[method.to_ascii_lowercase()].is_object(),
                    "{document}: {method} {path}"
                );
            }
            checked += 1;
        }
    }
    assert!(checked > 20, "{checked}");
}

/// Reference of the endpoints a token reaches, generated from the OpenAPI document.
fn endpoints(doc: &Value) -> String {
    let mut by_tag: BTreeMap<&str, Vec<String>> = BTreeMap::new();
    let mut bodies = BTreeSet::new();
    for (path, operations) in doc["paths"].as_object().unwrap() {
        if !reachable(path) {
            continue;
        }
        for (method, operation) in operations.as_object().unwrap() {
            let body = operation["requestBody"]["content"]["application/json"]["schema"]["$ref"]
                .as_str()
                .map(|r| r.rsplit('/').next().unwrap());
            bodies.extend(body);
            let summary = operation["summary"]
                .as_str()
                .unwrap_or_default()
                .replace('\n', " ");
            by_tag
                .entry(operation["tags"][0].as_str().unwrap_or("other"))
                .or_default()
                .push(format!(
                    "| `{} {}` | {} | {} |",
                    method.to_ascii_uppercase(),
                    path.strip_prefix("/api/v1").unwrap(),
                    summary.replace('|', "\\|"),
                    body.map_or_else(String::new, |b| format!("`{b}`")),
                ));
        }
    }
    let mut out = String::from(
        "# Endpoints\n\nGenerated from the code; do not edit. Paths are below `/api/v1`. Roles and token scopes still\napply: reading needs `config:read` or `audit:read`, changing `config:write`, deploying\n`config:deploy`; a few endpoints need a tenant admin in the console.\n",
    );
    for (tag, lines) in by_tag {
        let _ = write!(
            out,
            "\n## {tag}\n\n| Endpoint | Purpose | Body |\n|---|---|---|\n{}\n",
            lines.join("\n")
        );
    }
    out.push_str("\n# Request bodies\n\nFields marked * are required.\n");
    for name in bodies {
        let schema = &doc["components"]["schemas"][name];
        let required: Vec<&str> = schema["required"]
            .as_array()
            .map_or_else(Vec::new, |r| r.iter().filter_map(Value::as_str).collect());
        let _ = write!(out, "\n## {name}\n\n");
        for (field, property) in schema["properties"].as_object().into_iter().flatten() {
            let star = if required.contains(&field.as_str()) {
                "*"
            } else {
                ""
            };
            let text = property["description"].as_str().unwrap_or_default();
            let line = format!("- `{field}`{star}: {}", text.replace('\n', " "));
            let _ = writeln!(out, "{}", line.trim_end_matches([':', ' ']));
        }
    }
    out
}

#[tokio::test]
async fn skills_endpoint_reference_is_current() {
    if !present() {
        return;
    }
    let generated = endpoints(&openapi().await);
    let file = root().join("opngw-api/references/endpoints.md");
    if std::env::var_os("OPNGW_UPDATE_SKILLS").is_some() {
        update_allowed(&file);
        std::fs::write(&file, &generated).unwrap();
    }
    let current = std::fs::read_to_string(&file).unwrap_or_default();
    if current == generated {
        return;
    }
    let hint = "outdated: OPNGW_UPDATE_SKILLS=1 OPNGW_SKILLS_DIR=<opngw-skills worktree on your branch> cargo test -p opngw-control --test api skills";
    // The merge gates (OPNGW_GATE_FAST=1) fail only when the code has an endpoint the skills do
    // not name (code without documentation). The skills repository merges on its own, so it may
    // name endpoints whose code is still on its way to main, or word one differently: there that
    // is a warning, and the nightly full gate insists on the exact reference (it runs the gate
    // with OPNGW_SKILLS_REFERENCE=lenient, so the rest of the gate still runs, and checks the exact
    // reference on its own afterwards).
    let lenient = std::env::var("OPNGW_GATE_FAST").as_deref() == Ok("1")
        || std::env::var("OPNGW_SKILLS_REFERENCE").as_deref() == Ok("lenient");
    if lenient {
        let named: BTreeSet<&str> = current.lines().filter_map(endpoint_key).collect();
        let missing: Vec<&str> = generated
            .lines()
            .filter_map(endpoint_key)
            .filter(|key| !named.contains(key))
            .collect();
        assert!(
            missing.is_empty(),
            "endpoints missing from opngw-api/references/endpoints.md: {missing:?}; {hint}"
        );
        eprintln!(
            "warning: the skills' endpoint reference differs from the code (skills ahead or reworded); {hint}"
        );
        return;
    }
    panic!("{hint}");
}

/// The `GET /path` key of a row of the reference table.
fn endpoint_key(line: &str) -> Option<&str> {
    line.strip_prefix("| `")?.split('`').next()
}

/// Field names of a configuration object, read from `json` and written again with its defaults.
fn fields<T: Serialize + DeserializeOwned>(json: Value) -> Vec<String> {
    let value = serde_json::to_value(serde_json::from_value::<T>(json).unwrap()).unwrap();
    value.as_object().unwrap().keys().cloned().collect()
}

fn assert_documents<'a>(path: &str, items: impl IntoIterator<Item = &'a str>) {
    let text = skill(path);
    for item in items {
        assert!(
            text.contains(&format!("`{item}`")) || text.contains(&format!("`{item}[")),
            "{path} does not document `{item}`"
        );
    }
}

/// String literals at the start of `"…" =>` arms or after `=> "…"`, from a source file.
fn literals<'a>(source: &'a str, start: &str, end: &str, separator: &str) -> Vec<&'a str> {
    let body = source
        .split_once(start)
        .unwrap()
        .1
        .split_once(end)
        .unwrap()
        .0;
    body.lines()
        .filter(|l| l.contains(separator))
        .filter_map(|l| l.split('"').nth(1))
        .collect()
}

#[tokio::test]
async fn skills_references_are_complete() {
    if !present() {
        return;
    }
    let doc = openapi().await;
    let reference = "opngw-config/references/fields.md";
    for spec in [
        "ConfigDocument",
        "PoolSpec",
        "ApiSpec",
        "VersionSpec",
        "RouteSpec",
        "RuleSpec",
        "ListSpec",
        "WafSpec",
    ] {
        let properties = doc["components"]["schemas"][spec]["properties"]
            .as_object()
            .unwrap();
        assert_documents(reference, properties.keys().map(String::as_str));
    }
    for names in [
        fields::<HealthCheckConfig>(json!({})),
        fields::<CircuitBreakerConfig>(json!({})),
        fields::<RetryConfig>(json!({})),
        fields::<CorsConfig>(json!({ "origins": ["https://a.example"], "headers": ["x"],
            "expose_headers": ["x"], "credentials": true })),
        fields::<SpamConfig>(json!({})),
        fields::<ResponseInspectionConfig>(json!({})),
        fields::<LeakedCredentialsConfig>(json!({})),
        fields::<ScriptMonitoringConfig>(json!({})),
        fields::<DdosConfig>(json!({
            "mode": "mitigate",
            "sensitivity": 3,
            "trigger_requests": 50,
            "client_burst_limit": 20,
            "action": "challenge"
        })),
        fields::<WaitingRoomConfig>(json!({
            "max_active_users": 100,
            "new_users_per_minute": 50,
            "title": "Queue",
            "message": "Wait"
        })),
        fields::<CacheConfig>(json!({
            "vary": ["accept-encoding"]
        })),
    ] {
        assert_documents(reference, names.iter().map(String::as_str));
    }
    assert_documents(reference, opngw_waf::managed::CATEGORIES);
    assert_documents(reference, opngw_waf::response::DETECTORS);
    assert_documents("opngw-protection/SKILL.md", opngw_waf::managed::CATEGORIES);

    // Rule actions, gateway error codes and expression fields, from their definitions.
    let source = repository("crates/opngw-core/src/firewall.rs");
    let actions = literals(&source, "pub const fn name(&self)", "\n    }\n}", "=> \"");
    assert!(actions.len() >= 6, "{actions:?}");
    for action in actions {
        assert!(
            skill(reference).contains(&format!("`type: {action}`")),
            "{reference}: action {action}"
        );
    }
    let source = repository("crates/opngw-proxy/src/proxy.rs");
    let codes = literals(&source, "const fn code(self)", "\n    }\n", "=> \"");
    assert!(codes.len() >= 10, "{codes:?}");
    assert_documents("opngw-operations/SKILL.md", codes);
    let source = repository("crates/opngw-waf/src/expr/mod.rs");
    let expression_fields: Vec<&str> = source
        .lines()
        .filter_map(|l| l.trim().strip_prefix('"')?.split_once("\" =>"))
        .map(|(name, _)| name)
        .filter(|name| name.contains('.'))
        .collect();
    assert!(expression_fields.len() >= 20, "{expression_fields:?}");
    assert_documents(
        "opngw-protection/references/expressions.md",
        expression_fields,
    );

    let scopes = doc["components"]["schemas"]["TokenScope"]["enum"]
        .as_array()
        .unwrap();
    assert_documents(
        "opngw-config/SKILL.md",
        scopes.iter().filter_map(Value::as_str),
    );
    let claims = [
        "iss",
        "aud",
        "sub",
        "tenant",
        "auth_method",
        "key_id",
        "client_id",
        "scopes",
        "iat",
        "exp",
        "jti",
        "request_id",
    ];
    assert_documents("opngw-identity/SKILL.md", claims);
}
