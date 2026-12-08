//! Placement by memory budget (M18): runners report their memory, deployments that would take a
//! runner over its budget are refused with `409 no_runner_capacity`, a redeploy that needs no
//! more is only warned about, and `GET /api/v1/nodes` shows each runner's budget.

use opngw_control::audit::AuditEntry;
use opngw_control::store::{RunnerMemory, RunnerStore};

use super::*;

const MIB: u64 = 1 << 20;
const GIB: u64 = 1 << 30;

/// An approved runner.
async fn runner(h: &Harness, name: &str) -> Uuid {
    let (_, runner) = call(
        &h.app,
        "POST",
        "/api/v1/nodes",
        Some(&h.admin),
        Some(json!({ "name": name, "role": "runner" })),
    )
    .await;
    let node = Uuid::parse_str(runner["node"]["id"].as_str().unwrap()).unwrap();
    h.store
        .approve_node(node, AuditEntry::new(None, "test", "t"))
        .await
        .unwrap();
    node
}

/// The runner reports `total` bytes of memory now.
async fn report(h: &Harness, node: Uuid, total: u64) {
    let now = time::OffsetDateTime::now_utc();
    h.store
        .report_memory(&RunnerMemory {
            node_id: node,
            total_bytes: total,
            available_bytes: total / 2,
            measured_at: now,
            updated_at: now,
        })
        .await
        .unwrap();
}

fn manifest(name: &str, memory: &str, replicas: u32) -> String {
    let digest = "a".repeat(64);
    format!(
        "version: 1\nname: {name}\ncomponents:\n  web:\n    kind: worker\n    image: ghcr.io/acme/{name}@sha256:{digest}\n    replicas: {replicas}\n    resources: {{ memory: {memory} }}\n"
    )
}

async fn application(h: &Harness, name: &str, memory: &str, replicas: u32) -> String {
    let base = format!("/api/v1/tenants/{}/applications", h.tenant);
    let (status, app) = call(
        &h.app,
        "POST",
        &base,
        Some(&h.admin),
        Some(json!({ "manifest": manifest(name, memory, replicas) })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{app}");
    app["id"].as_str().unwrap().to_owned()
}

async fn deploy(h: &Harness, app: &str) -> (StatusCode, Value) {
    call(
        &h.app,
        "POST",
        &format!(
            "/api/v1/tenants/{}/applications/{app}/deployments",
            h.tenant
        ),
        Some(&h.admin),
        Some(json!({ "environment": "production" })),
    )
    .await
}

/// Changes the manifest of `app`.
async fn update(h: &Harness, app: &str, name: &str, memory: &str, replicas: u32) {
    let (status, body) = call(
        &h.app,
        "PUT",
        &format!("/api/v1/tenants/{}/applications/{app}", h.tenant),
        Some(&h.admin),
        Some(json!({ "manifest": manifest(name, memory, replicas) })),
    )
    .await;
    assert!(status.is_success(), "{status} {body}");
}

async fn memory_of(h: &Harness, node: Uuid) -> Value {
    let (_, nodes) = call(&h.app, "GET", "/api/v1/nodes", Some(&h.admin), None).await;
    nodes
        .as_array()
        .unwrap()
        .iter()
        .find(|n| n["id"] == node.to_string())
        .unwrap()["memory"]
        .clone()
}

#[tokio::test]
async fn deployments_fit_the_runners_memory_budget() {
    let h = harness(true).await;
    let node = runner(&h, "runner-1").await;
    // Without a report the runner's memory is unknown: placed, with a warning.
    let shop = application(&h, "shop", "1Gi", 2).await;
    let (status, deployment) = deploy(&h, &shop).await;
    assert_eq!(status, StatusCode::CREATED, "{deployment}");
    assert_eq!(
        deployment["warnings"][0]["code"], "runner_memory",
        "{deployment}"
    );
    assert_eq!(deployment["warnings"][0]["reason"], "memory_unknown");
    let memory = memory_of(&h, node).await;
    assert_eq!(memory["stale"], true, "{memory}");
    assert_eq!(memory["total_bytes"], Value::Null);
    assert_eq!(memory["assigned_bytes"], 2 * GIB);

    // 4 GiB minus a 512 MiB reserve: 3.5 GiB, 2 GiB taken.
    report(&h, node, 4 * GIB).await;
    let memory = memory_of(&h, node).await;
    assert_eq!(memory["stale"], false, "{memory}");
    assert_eq!(memory["total_bytes"], 4 * GIB);
    assert_eq!(memory["reserve_bytes"], 512 * MIB);
    assert_eq!(memory["budget_bytes"], 3584 * MIB);
    assert_eq!(memory["free_bytes"], 1536 * MIB);
    assert_eq!(memory["over"], false);

    // 2 GiB more do not fit: refused, saying what is needed, what is free and what to do.
    let blog = application(&h, "blog", "2Gi", 1).await;
    let (status, error) = deploy(&h, &blog).await;
    assert_eq!(status, StatusCode::CONFLICT, "{error}");
    assert_eq!(error["error"], "no_runner_capacity");
    let message = error["message"].as_str().unwrap();
    assert!(message.contains("runner runner-1"), "{message}");
    assert!(
        message.contains("needs 2 GiB and 1.5 GiB is free"),
        "{message}"
    );
    assert!(
        message.contains("reduce replicas, or add a runner"),
        "{message}"
    );
    assert_eq!(error["diagnostics"]["needed_bytes"], 2 * GIB);
    assert_eq!(error["diagnostics"]["free_bytes"], 1536 * MIB);
    assert_eq!(error["diagnostics"]["components"]["web"], 2 * GIB);
    // 1 GiB fits.
    let docs = application(&h, "docs", "1Gi", 1).await;
    let (status, deployment) = deploy(&h, &docs).await;
    assert_eq!(status, StatusCode::CREATED, "{deployment}");
    assert_eq!(deployment["warnings"], json!([]), "{deployment}");

    // The runner now reports less: a redeploy that needs no more is not refused, only warned
    // about, so a hotfix always goes out.
    report(&h, node, 2 * GIB).await;
    let (status, deployment) = deploy(&h, &shop).await;
    assert_eq!(status, StatusCode::CREATED, "{deployment}");
    assert_eq!(
        deployment["warnings"][0]["reason"], "over_budget",
        "{deployment}"
    );
    assert_eq!(memory_of(&h, node).await["over"], true);
    // Needing more is refused.
    update(&h, &shop, "shop", "1Gi", 3).await;
    let (status, error) = deploy(&h, &shop).await;
    assert_eq!(status, StatusCode::CONFLICT, "{error}");
    assert_eq!(error["error"], "no_runner_capacity");

    // Replicas without a commit: more are refused, fewer never.
    let replicas = format!("/api/v1/tenants/{}/applications/{docs}/replicas", h.tenant);
    let (status, error) = call(
        &h.app,
        "PUT",
        &replicas,
        Some(&h.admin),
        Some(json!({ "environment": "production", "component": "web", "replicas": 4 })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{error}");
    assert_eq!(error["error"], "no_runner_capacity");
    let (status, body) = call(
        &h.app,
        "PUT",
        &replicas,
        Some(&h.admin),
        Some(json!({ "environment": "production", "component": "web", "replicas": 0 })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

#[tokio::test]
async fn new_environments_go_to_the_runner_with_the_most_memory_left() {
    let h = harness(true).await;
    let small = runner(&h, "small").await;
    let large = runner(&h, "large").await;
    report(&h, small, 4 * GIB).await;
    report(&h, large, 16 * GIB).await;
    let shop = application(&h, "shop", "1Gi", 1).await;
    let (status, deployment) = deploy(&h, &shop).await;
    assert_eq!(status, StatusCode::CREATED, "{deployment}");
    assert_eq!(deployment["node_id"], large.to_string());
    // Too much for either: refused for the runner with the most left.
    let huge = application(&h, "huge", "32Gi", 1).await;
    let (status, error) = deploy(&h, &huge).await;
    assert_eq!(status, StatusCode::CONFLICT, "{error}");
    assert_eq!(error["diagnostics"]["runner_name"], "large");
}
