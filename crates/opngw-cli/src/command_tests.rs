//! `link`, `deploy`, `logs` and `env` against a fake management API.

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use serde_json::json;

use crate::testing::{Fake, Seen, logged_in, temp};
use crate::{Error, run};

const MANIFEST: &str = "version: 1\nname: shop\ncomponents:\n  web:\n    kind: application\n    preset: nextjs\nenvironments:\n  staging: { branch: develop }\n  production: {}\n";

fn application(manifest: &str) -> String {
    json!({
        "id": "a1",
        "name": "shop",
        "components": [{ "name": "web" }, { "name": "jobs" }],
        "environments": ["staging", "production"],
        "manifest": manifest,
    })
    .to_string()
}

fn me() -> String {
    json!({
        "user": { "email": "dev@example.com" },
        "organizations": [{
            "organization": { "id": "o1", "name": "Acme", "slug": "acme" },
            "tenants": [{ "tenant": { "id": "t1", "name": "Default", "slug": "default" } }],
        }],
    })
    .to_string()
}

/// The fake API of one application `shop` (`a1`) in tenant `t1`; a deployment `d1` builds, rolls
/// out and ends with `outcome`.
fn api(outcome: &'static str) -> Fake {
    let polls = Arc::new(AtomicUsize::new(0));
    Fake::start(move |seen: &Seen| {
        let ok = |body: String| (200, body);
        match (seen.method.as_str(), seen.path.as_str()) {
            ("GET", "/me") => ok(me()),
            ("GET", "/tenants/t1/applications?q=shop&limit=200") => {
                ok(json!({ "applications": [{ "id": "a1", "name": "shop" }], "total": 1 }).to_string())
            }
            ("GET", "/tenants/t1/applications/a1") => ok(application("version: 1\nname: shop\n")),
            ("PUT", "/tenants/t1/applications/a1") => ok(application(MANIFEST)),
            ("GET", "/tenants/t1/applications/a1/source") => (
                404,
                json!({ "error": "not_found", "message": "not found" }).to_string(),
            ),
            ("POST", "/tenants/t1/applications/a1/deployments") => (
                201,
                json!({ "id": "d1", "environment": "production", "status": "building" })
                    .to_string(),
            ),
            ("GET", "/tenants/t1/applications/a1/deployments/d1") => {
                let n = polls.fetch_add(1, Ordering::SeqCst);
                let (status, log, build) = match n {
                    0 => ("building", "step 1\n", "running"),
                    1 => ("rolling_out", "step 1\nstep 2\n", "succeeded"),
                    _ => (outcome, "step 1\nstep 2\n", "succeeded"),
                };
                ok(json!({
                    "id": "d1",
                    "environment": "production",
                    "status": status,
                    "message": if outcome == "failed" { Some("health check failed") } else { None },
                    "builds": [{ "component": "web", "status": build, "log": log }],
                    "containers": [{ "component": "web", "replica": 0, "state": "healthy", "current": n > 0 }],
                })
                .to_string())
            }
            ("GET", "/tenants/t1/applications/a1/deployments?limit=50") => ok(json!({
                "deployments": [{ "id": "d1", "environment": "production", "status": "succeeded" }],
                "total": 1,
            })
            .to_string()),
            ("GET", "/tenants/t1/managed-routes") => ok(json!([
                { "application_id": "a1", "environment": "production", "host": "shop.example.com", "prefix": "/" },
                { "application_id": "a1", "environment": "staging", "host": "staging.example.com", "prefix": "/" },
                { "application_id": "zz", "environment": "production", "host": "other.example.com", "prefix": "/" },
            ])
            .to_string()),
            ("GET", "/tenants/t1/applications/a1/logs?environment=production&component=web&tail=200") => {
                ok(json!({ "environment": "production", "component": "web", "lines": [
                    { "replica": 0, "stream": "stdout", "time": "2026-12-03T10:00:02Z", "text": "ready" },
                    { "replica": 0, "stream": "stdout", "time": "2026-12-03T10:00:01Z", "text": "starting" },
                ]})
                .to_string())
            }
            ("GET", "/tenants/t1/applications/a1/logs?environment=production&component=jobs&tail=200") => (
                400,
                json!({ "error": "bad_request", "message": "no component \"jobs\"" }).to_string(),
            ),
            ("GET", "/tenants/t1/applications/a1/inputs?environment=production") => ok(json!({
                "environment": "production",
                "secrets": [{ "name": "smtp-password", "source": "input", "set": false }],
                "variables": [{ "name": "PUBLIC_URL", "default": "https://shop.example.com", "value": null }],
                "missing": [],
                "sign_in": [],
            })
            .to_string()),
            ("PUT", "/tenants/t1/applications/a1/secrets/production/smtp-password") => {
                (204, String::new())
            }
            _ => (
                404,
                json!({ "error": "not_found", "message": format!("unexpected {} {}", seen.method, seen.path) })
                    .to_string(),
            ),
        }
    })
}

async fn opngw(config: &Path, cwd: &Path, args: &[&str]) -> (Result<(), Error>, String) {
    let mut line = vec![
        "opngw",
        "--config-dir",
        config.to_str().unwrap(),
        "--cwd",
        cwd.to_str().unwrap(),
    ];
    line.extend_from_slice(args);
    let mut out = Vec::new();
    let result = run(line, &mut out).await;
    (result, String::from_utf8(out).unwrap())
}

#[tokio::test]
#[allow(clippy::too_many_lines)] // one story: link, deploy, logs, env, unlink
async fn link_deploy_logs_env_and_unlink() {
    let fake = api("succeeded");
    let dir = temp("project");
    let config = logged_in(&dir, &fake.url);
    let project = dir.join("shop");
    std::fs::create_dir_all(project.join(".git")).unwrap();
    std::fs::create_dir_all(project.join("web")).unwrap();
    std::fs::write(project.join("opngw.yaml"), MANIFEST).unwrap();

    let (result, text) = opngw(&config, &project, &["link", "--app", "shop"]).await;
    result.unwrap();
    assert!(text.contains("Linked"), "{text}");
    assert!(text.contains("Added .opngw/ to .gitignore."), "{text}");
    let link: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(project.join(".opngw/project.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(link["application_id"], "a1");
    assert_eq!(link["tenant_id"], "t1");
    assert_eq!(link["server"], fake.url.as_str());

    // From a subdirectory: the link is found, the manifest stored, the deployment followed.
    let (result, text) = opngw(
        &config,
        &project.join("web"),
        &["deploy", "--prod", "--wait"],
    )
    .await;
    result.unwrap();
    assert!(
        text.contains("Stored ./opngw.yaml as the manifest of shop."),
        "{text}"
    );
    assert!(text.contains("  [web] step 1\n"), "{text}");
    assert_eq!(text.matches("[web] step 1").count(), 1, "{text}");
    assert!(text.contains("  [web] step 2\n"), "{text}");
    assert!(text.contains("  [web#0] healthy\n"), "{text}");
    assert!(
        text.contains("Ready.\n  https://shop.example.com/\n"),
        "{text}"
    );
    assert!(!text.contains("staging.example.com"), "{text}");
    let manifest: serde_json::Value =
        serde_json::from_str(&fake.body("PUT /tenants/t1/applications/a1").unwrap()).unwrap();
    assert_eq!(manifest["manifest"], MANIFEST);
    let started: serde_json::Value = serde_json::from_str(
        &fake
            .body("POST /tenants/t1/applications/a1/deployments")
            .unwrap(),
    )
    .unwrap();
    assert_eq!(started["environment"], "production");

    // Logs of every component, oldest first; a component without containers is left out.
    let (result, text) = opngw(&config, &project, &["logs", "--env", "production"]).await;
    result.unwrap();
    assert_eq!(
        text,
        "2026-12-03T10:00:01Z web#0 starting\n2026-12-03T10:00:02Z web#0 ready\n"
    );
    let (result, text) = opngw(
        &config,
        &project,
        &["logs", "-e", "production", "-c", "web", "--json"],
    )
    .await;
    result.unwrap();
    let first: serde_json::Value = serde_json::from_str(text.lines().next().unwrap()).unwrap();
    assert_eq!(first["text"], "starting");
    assert_eq!(first["component"], "web");
    let (result, text) = opngw(
        &config,
        &project,
        &["logs", "--build", "--env", "production"],
    )
    .await;
    result.unwrap();
    assert!(text.contains("[web] step 2"), "{text}");

    // Variables into .env.local; secrets only by name.
    let (result, text) = opngw(&config, &project, &["env", "ls", "--env", "production"]).await;
    result.unwrap();
    assert!(text.contains("smtp-password  secret    missing"), "{text}");
    let (result, text) = opngw(&config, &project, &["env", "pull", "--env", "production"]).await;
    result.unwrap();
    assert!(text.contains("Wrote 1 variable"), "{text}");
    assert!(text.contains("1 secret is not included"), "{text}");
    let dotenv = std::fs::read_to_string(project.join(".env.local")).unwrap();
    assert!(
        dotenv.contains("PUBLIC_URL=https://shop.example.com\n"),
        "{dotenv}"
    );
    assert!(dotenv.contains("# smtp-password=\n"), "{dotenv}");
    let (result, _) = opngw(&config, &project, &["env", "pull", "--env", "production"]).await;
    // Standard input of the tests may be a terminal; without one the file is not replaced.
    if !std::io::IsTerminal::is_terminal(&std::io::stdin()) {
        assert!(matches!(result, Err(Error::Usage(m)) if m.contains("--yes")));
    }

    // A secret's value never comes from an argument.
    let target = crate::project::target(
        &crate::login::Options::default(),
        &config,
        &project,
        Some("shop"),
    )
    .await
    .unwrap();
    let mut out = Vec::new();
    crate::env::add(
        &target,
        ("smtp-password", Some("production")),
        || Ok("s3cret".into()),
        &mut out,
    )
    .await
    .unwrap();
    let body = fake
        .body("PUT /tenants/t1/applications/a1/secrets/production/smtp-password")
        .unwrap();
    assert_eq!(body, r#"{"value":"s3cret"}"#);
    let result = crate::env::add(
        &target,
        ("NOPE", Some("production")),
        || panic!("asked for a value of an unknown name"),
        &mut out,
    )
    .await;
    assert!(matches!(result, Err(Error::Usage(m)) if m.contains("env ls")));
    assert!(
        crate::command()
            .try_get_matches_from(["opngw", "env", "add", "smtp-password", "s3cret"])
            .is_err()
    );

    let (result, text) = opngw(&config, &project.join("web"), &["unlink"]).await;
    result.unwrap();
    assert!(text.starts_with("Unlinked"), "{text}");
    let (result, _) = opngw(&config, &project, &["deploy"]).await;
    assert!(matches!(result, Err(Error::Usage(m)) if m.contains("run `opngw link`")));
    assert!(
        fake.requests().iter().all(|r| !r.contains("unexpected")),
        "{:?}",
        fake.requests()
    );
    std::fs::remove_dir_all(&dir).unwrap();
}

#[tokio::test]
async fn a_failed_deployment_exits_non_zero() {
    let fake = api("failed");
    let dir = temp("failed");
    let config = logged_in(&dir, &fake.url);
    let (result, text) = opngw(
        &config,
        &dir,
        &[
            "deploy",
            "--app",
            "shop",
            "--env",
            "production",
            "--wait",
            "--json",
        ],
    )
    .await;
    assert!(
        matches!(&result, Err(Error::Invalid(m)) if m.contains("d1 failed: health check failed")),
        "{result:?}"
    );
    let answer: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert_eq!(answer["status"], "failed");
    assert_eq!(answer["urls"], json!([]));
    // No opngw.yaml in the directory: nothing stored.
    assert!(!fake.requests().iter().any(|r| r.starts_with("PUT")));
    std::fs::remove_dir_all(&dir).unwrap();
}

#[tokio::test]
async fn errors_name_the_next_step() {
    let dir = temp("next-step");
    let config = dir.join("config");
    let (result, _) = opngw(&config, &dir, &["deploy", "--app", "shop"]).await;
    assert!(matches!(result, Err(Error::Usage(m)) if m.contains("run `opngw login")));
    let (result, _) = opngw(&config, &dir, &["env", "ls"]).await;
    assert!(matches!(result, Err(Error::Usage(m)) if m.contains("run `opngw link`")));
    let (result, text) = opngw(&config, &dir, &["unlink"]).await;
    result.unwrap();
    assert_eq!(text, "This directory is not linked.\n");
    let parsed = crate::command().try_get_matches_from(["opngw", "deploy", "--prod", "--env", "x"]);
    assert!(parsed.is_err(), "--prod and --env exclude each other");
    std::fs::remove_dir_all(&dir).unwrap();
}
