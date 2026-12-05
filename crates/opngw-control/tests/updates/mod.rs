//! In-dashboard updates (ADR-0079) against a fake GitHub releases API: releases per channel, the
//! channel, update requests written for the updater, rejections, and the job read back.

use std::sync::atomic::{AtomicUsize, Ordering};

use opngw_control::config::UpdatesConfig;

use super::*;

/// A fake `GET /repos/…/releases`: newest first, like GitHub; counts the calls.
async fn fake_releases(status: StatusCode) -> (String, Arc<AtomicUsize>) {
    let calls = Arc::new(AtomicUsize::new(0));
    let counter = calls.clone();
    let release = |tag: &str, prerelease: bool, draft: bool| {
        json!({
            "tag_name": tag, "name": format!("opngw {}", tag.trim_start_matches('v')),
            "body": format!("## Changes in {tag}"), "draft": draft, "prerelease": prerelease,
            "published_at": "2026-12-03T09:00:00Z",
            "html_url": format!("https://github.com/benouarets-dev/opngw/releases/tag/{tag}"),
        })
    };
    let body = json!([
        release("v0.3.0", false, true),
        release("v0.2.0-beta.2", true, false),
        release("v0.2.0-beta.1", true, false),
        release("v0.1.11", false, false),
        release("v0.1.10", false, false),
        release("v0.1.9", false, false),
    ]);
    let app = Router::new().route(
        "/repos/benouarets-dev/opngw/releases",
        axum::routing::get(move || {
            counter.fetch_add(1, Ordering::SeqCst);
            let body = body.clone();
            async move {
                if status.is_success() {
                    (status, axum::Json(body))
                } else {
                    (
                        status,
                        axum::Json(json!({ "message": "API rate limit exceeded" })),
                    )
                }
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (
        format!("http://{address}/repos/benouarets-dev/opngw/releases"),
        calls,
    )
}

fn temp_dir() -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("opngw-updates-{}", Uuid::now_v7()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

async fn updates_harness(status: StatusCode) -> (Harness, std::path::PathBuf, Arc<AtomicUsize>) {
    let (url, calls) = fake_releases(status).await;
    let dir = temp_dir();
    let h = harness_updates(
        UpdatesConfig {
            dir: dir.clone(),
            releases_url: Url::parse(&url).unwrap(),
            channel: None,
            auto: false,
            auto_interval_secs: 900,
        },
        "0.1.10",
    )
    .await;
    (h, dir, calls)
}

/// Audit records with this action.
async fn actions(h: &Harness, action: &str) -> usize {
    h.store
        .audit_export(None)
        .await
        .unwrap()
        .iter()
        .filter(|r| r.action == action)
        .count()
}

fn versions(value: &Value) -> Vec<&str> {
    value["releases"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["version"].as_str().unwrap())
        .collect()
}

#[tokio::test]
async fn releases_are_listed_per_channel() {
    let (h, dir, calls) = updates_harness(StatusCode::OK).await;
    let admin = Some(h.admin.as_str());

    let (status, body) = call(&h.app, "GET", "/api/v1/platform/updates", admin, None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["available"], true);
    assert_eq!(body["current"], "0.1.10");
    assert_eq!(body["channel"], "final");
    assert_eq!(versions(&body), ["0.1.11", "0.1.10", "0.1.9"]);
    assert_eq!(body["update_available"], true);
    assert_eq!(body["latest"]["version"], "0.1.11");
    assert_eq!(body["latest"]["name"], "opngw 0.1.11");
    assert_eq!(body["latest"]["notes"], "## Changes in v0.1.11");
    assert_eq!(body["latest"]["prerelease"], false);
    assert_eq!(body["latest"]["published_at"], "2026-12-03T09:00:00Z");
    assert_eq!(
        body["latest"]["url"],
        "https://github.com/benouarets-dev/opngw/releases/tag/v0.1.11"
    );
    assert!(body["job"].is_null());
    assert!(body["error"].is_null());
    assert!(body["checked_at"].is_string());

    let (status, _) = call(
        &h.app,
        "PUT",
        "/api/v1/platform/updates/channel",
        admin,
        Some(json!({ "channel": "beta" })),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (_, body) = call(&h.app, "GET", "/api/v1/platform/updates", admin, None).await;
    assert_eq!(body["channel"], "beta");
    assert_eq!(
        versions(&body),
        ["0.2.0-beta.2", "0.2.0-beta.1", "0.1.11", "0.1.10", "0.1.9"]
    );
    assert_eq!(body["latest"]["version"], "0.2.0-beta.2");
    assert_eq!(body["latest"]["prerelease"], true);
    // The list is cached: GitHub was asked once.
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    // "Check now" answers like the status, but a list younger than 30 seconds is kept.
    let (status, body) = call(
        &h.app,
        "POST",
        "/api/v1/platform/updates/check",
        admin,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["latest"]["version"], "0.2.0-beta.2");
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    let (status, _) = call(
        &h.app,
        "PUT",
        "/api/v1/platform/updates/channel",
        admin,
        Some(json!({ "channel": "nightly" })),
    )
    .await;
    assert!(status.is_client_error(), "{status}");

    assert_eq!(actions(&h, "platform.update.channel").await, 1);
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn an_update_request_is_written_for_the_updater() {
    let (h, dir, _) = updates_harness(StatusCode::OK).await;
    let admin = Some(h.admin.as_str());

    // Rejections: not a version, not in the channel, a downgrade, the running version.
    for (version, status, code) in [
        ("main", StatusCode::UNPROCESSABLE_ENTITY, "invalid_version"),
        (
            "0.2.0-beta.2",
            StatusCode::UNPROCESSABLE_ENTITY,
            "unknown_version",
        ),
        ("0.3.0", StatusCode::UNPROCESSABLE_ENTITY, "unknown_version"),
        ("0.1.9", StatusCode::UNPROCESSABLE_ENTITY, "downgrade"),
        ("v0.1.10", StatusCode::CONFLICT, "already_installed"),
    ] {
        let (got, body) = call(
            &h.app,
            "POST",
            "/api/v1/platform/updates",
            admin,
            Some(json!({ "version": version })),
        )
        .await;
        assert_eq!(
            (got, body["error"].as_str()),
            (status, Some(code)),
            "{version}: {body}"
        );
    }
    assert!(!dir.join("request.json").exists());

    let (status, job) = call(
        &h.app,
        "POST",
        "/api/v1/platform/updates",
        admin,
        Some(json!({ "version": "v0.1.11" })),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{job}");
    assert_eq!(job["version"], "0.1.11");
    assert_eq!(job["state"], "pending");
    assert_eq!(job["channel"], "final");
    assert_eq!(job["requested_by"], "admin@example.com");
    let request: Value =
        serde_json::from_slice(&std::fs::read(dir.join("request.json")).unwrap()).unwrap();
    assert_eq!(request["id"], job["id"]);
    assert_eq!(request["version"], "0.1.11");
    assert_eq!(request["channel"], "final");
    assert_eq!(request["requested_by"], "admin@example.com");
    assert!(request["requested_at"].is_string());
    assert_eq!(actions(&h, "platform.update.request").await, 1);

    // Pending: a second request waits for the first.
    let (_, body) = call(&h.app, "GET", "/api/v1/platform/updates", admin, None).await;
    assert_eq!(body["job"]["state"], "pending");
    let (status, body) = call(
        &h.app,
        "POST",
        "/api/v1/platform/updates",
        admin,
        Some(json!({ "version": "0.1.11" })),
    )
    .await;
    assert_eq!(
        (status, body["error"].as_str()),
        (StatusCode::CONFLICT, Some("update_running"))
    );

    // The updater picks it up: running, with its log.
    std::fs::remove_file(dir.join("request.json")).unwrap();
    let id = job["id"].as_str().unwrap();
    std::fs::write(
        dir.join("status.json"),
        json!({ "id": id, "version": "0.1.11", "channel": "final",
            "requested_by": "admin@example.com", "requested_at": request["requested_at"],
            "state": "running", "started_at": "2026-12-03T10:00:00Z", "finished_at": null,
            "message": "" })
        .to_string(),
    )
    .unwrap();
    let log = (1..=300)
        .map(|n| format!("step {n}"))
        .collect::<Vec<_>>()
        .join("\n");
    std::fs::write(dir.join("log.txt"), log).unwrap();
    let (_, body) = call(&h.app, "GET", "/api/v1/platform/updates", admin, None).await;
    let running = &body["job"];
    assert_eq!(running["id"], id);
    assert_eq!(running["state"], "running");
    assert_eq!(running["started_at"], "2026-12-03T10:00:00Z");
    assert!(running["message"].is_null());
    let lines: Vec<&str> = running["log"].as_str().unwrap().lines().collect();
    assert_eq!(lines.len(), 200);
    assert_eq!(lines.first(), Some(&"step 101"));
    assert_eq!(lines.last(), Some(&"step 300"));
    let (status, body) = call(
        &h.app,
        "POST",
        "/api/v1/platform/updates",
        admin,
        Some(json!({ "version": "0.1.11" })),
    )
    .await;
    assert_eq!(
        (status, body["error"].as_str()),
        (StatusCode::CONFLICT, Some("update_running"))
    );

    // Failed: a new request is possible again.
    std::fs::write(
        dir.join("status.json"),
        json!({ "id": id, "version": "0.1.11", "state": "failed",
            "started_at": "2026-12-03T10:00:00Z", "finished_at": "2026-12-03T10:02:00Z",
            "message": "the installer failed (exit code 1)" })
        .to_string(),
    )
    .unwrap();
    let (_, body) = call(&h.app, "GET", "/api/v1/platform/updates", admin, None).await;
    assert_eq!(body["job"]["state"], "failed");
    assert_eq!(body["job"]["finished_at"], "2026-12-03T10:02:00Z");
    assert_eq!(body["job"]["message"], "the installer failed (exit code 1)");
    let (status, again) = call(
        &h.app,
        "POST",
        "/api/v1/platform/updates",
        admin,
        Some(json!({ "version": "0.1.11" })),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{again}");
    assert_ne!(again["id"], job["id"]);
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn the_beta_channel_offers_prereleases() {
    let (h, dir, _) = updates_harness(StatusCode::OK).await;
    let admin = Some(h.admin.as_str());
    let (status, _) = call(
        &h.app,
        "PUT",
        "/api/v1/platform/updates/channel",
        admin,
        Some(json!({ "channel": "beta" })),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, job) = call(
        &h.app,
        "POST",
        "/api/v1/platform/updates",
        admin,
        Some(json!({ "version": "0.2.0-beta.1" })),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{job}");
    assert_eq!(job["channel"], "beta");
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn automatic_updates_history_and_bad_releases() {
    let (h, dir, _) = updates_harness(StatusCode::OK).await;
    let admin = Some(h.admin.as_str());
    // Readiness for the updater's health gate, without a credential, on both surfaces.
    for app in [&h.app, &h.tenant_app] {
        let (status, body) = call(app, "GET", "/readyz", None, None).await;
        assert_eq!(
            (status, body["ready"].as_bool()),
            (StatusCode::OK, Some(true))
        );
    }
    let (_, body) = call(&h.app, "GET", "/api/v1/platform/updates", admin, None).await;
    assert_eq!(body["auto"], false);
    assert_eq!(body["auto_interval_secs"], 900);
    assert_eq!(body["history"], json!([]));
    assert_eq!(body["bad"], json!([]));

    let (status, _) = call(
        &h.app,
        "PUT",
        "/api/v1/platform/updates/auto",
        admin,
        Some(json!({ "enabled": true })),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert_eq!(actions(&h, "platform.update.auto").await, 1);
    let (status, _) = call(
        &h.app,
        "PUT",
        "/api/v1/platform/updates/channel",
        admin,
        Some(json!({ "channel": "dev" })),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    // What the updater reports: a rolled-back release and the finished jobs.
    std::fs::write(dir.join("bad.json"), r#"["0.1.11"]"#).unwrap();
    std::fs::write(
        dir.join("history.json"),
        json!([{
            "id": "j2", "version": "0.1.11", "channel": "dev", "state": "rolled_back",
            "requested_by": "auto", "requested_at": "2026-12-05T10:00:00Z",
            "started_at": "2026-12-05T10:00:05Z", "finished_at": "2026-12-05T10:06:00Z",
            "message": "the health gate failed (route): console answered 502; 0.1.10 runs again",
            "auto": true, "previous": "0.1.10", "gate": "route",
        }, {
            "id": "j1", "version": "0.1.10", "channel": "final", "state": "succeeded",
            "requested_by": "ops@example.com", "auto": false, "previous": "0.1.9",
        }])
        .to_string(),
    )
    .unwrap();
    let (_, body) = call(&h.app, "GET", "/api/v1/platform/updates", admin, None).await;
    assert_eq!(body["auto"], true);
    assert_eq!(body["channel"], "dev");
    assert_eq!(body["bad"], json!(["0.1.11"]));
    let history = body["history"].as_array().unwrap();
    assert_eq!(history.len(), 2);
    assert_eq!(history[0]["state"], "rolled_back");
    assert_eq!(history[0]["gate"], "route");
    assert_eq!(history[0]["previous"], "0.1.10");
    assert_eq!(history[0]["auto"], true);
    assert_eq!(history[1]["state"], "succeeded");
    let release = body["releases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["version"] == "0.1.11")
        .unwrap();
    assert_eq!(release["bad"], true);

    // Turned off again; members cannot switch it.
    let (_, member) = member(&h, "dev@example.com").await;
    let (status, _) = call(
        &h.app,
        "PUT",
        "/api/v1/platform/updates/auto",
        Some(&member),
        Some(json!({ "enabled": false })),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    call(
        &h.app,
        "PUT",
        "/api/v1/platform/updates/auto",
        admin,
        Some(json!({ "enabled": false })),
    )
    .await;
    let (_, body) = call(&h.app, "GET", "/api/v1/platform/updates", admin, None).await;
    assert_eq!(body["auto"], false);
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn github_failures_are_reported() {
    let (h, dir, calls) = updates_harness(StatusCode::FORBIDDEN).await;
    let admin = Some(h.admin.as_str());
    let (status, body) = call(&h.app, "GET", "/api/v1/platform/updates", admin, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["available"], true);
    assert!(body["latest"].is_null());
    assert_eq!(body["update_available"], false);
    assert_eq!(
        body["error"],
        "GitHub answered HTTP 403: API rate limit exceeded"
    );
    // A failed attempt is never kept back from "Check now".
    let asked = calls.load(Ordering::SeqCst);
    let (status, body) = call(
        &h.app,
        "POST",
        "/api/v1/platform/updates/check",
        admin,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(body["error"].is_string());
    assert_eq!(calls.load(Ordering::SeqCst), asked + 1);
    let (status, body) = call(
        &h.app,
        "POST",
        "/api/v1/platform/updates",
        admin,
        Some(json!({ "version": "0.1.11" })),
    )
    .await;
    assert_eq!(
        (status, body["error"].as_str()),
        (StatusCode::BAD_GATEWAY, Some("releases_unavailable"))
    );
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn updates_need_the_updater_and_platform_rights() {
    // Without `[updates]`: not available, no request.
    let h = harness(true).await;
    let admin = Some(h.admin.as_str());
    let (status, body) = call(&h.app, "GET", "/api/v1/platform/updates", admin, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["available"], false);
    assert_eq!(body["current"], opngw_core::VERSION);
    assert_eq!(body["releases"], json!([]));
    let (status, body) = call(
        &h.app,
        "POST",
        "/api/v1/platform/updates",
        admin,
        Some(json!({ "version": "9.9.9" })),
    )
    .await;
    assert_eq!(
        (status, body["error"].as_str()),
        (StatusCode::SERVICE_UNAVAILABLE, Some("updates_unavailable"))
    );

    // Members without platform rights, and the tenant surface.
    let (h, dir, _) = updates_harness(StatusCode::OK).await;
    let (_, member) = member(&h, "dev@example.com").await;
    for (method, path, body) in [
        ("GET", "/api/v1/platform/updates", None),
        (
            "PUT",
            "/api/v1/platform/updates/channel",
            Some(json!({ "channel": "beta" })),
        ),
        (
            "POST",
            "/api/v1/platform/updates",
            Some(json!({ "version": "0.1.11" })),
        ),
        ("POST", "/api/v1/platform/updates/check", None),
    ] {
        let (status, _) = call(&h.app, method, path, Some(&member), body).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{method} {path}");
    }
    let (status, _) = call(
        &h.tenant_app,
        "GET",
        "/api/v1/platform/updates",
        Some(&h.admin),
        None,
    )
    .await;
    assert!(status.is_client_error(), "{status}");
    assert!(!dir.join("request.json").exists());
    std::fs::remove_dir_all(dir).unwrap();
}
