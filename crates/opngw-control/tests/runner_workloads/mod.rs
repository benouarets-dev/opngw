//! Placement by the kinds of workload a runner runs (`RuntimeInfo.workloads`): a deployment goes
//! only to a runner that runs every kind it needs; none is `409 no_runner_capacity` with the
//! reason `missing_feature: <kind>`; a runner that reported no list runs everything.

use opngw_control::audit::AuditEntry;
use opngw_control::store::{RunnerRuntime, RunnerStore};

use super::*;

/// An approved runner of an agent that hosts isolates.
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
    h.store.node_seen(node, "0.2.0").await.unwrap();
    node
}

/// The runner reports its engine and the kinds of workload it runs.
async fn reports(h: &Harness, node: Uuid, engine: &str, workloads: &[&str]) {
    h.store
        .report_runtime(&RunnerRuntime {
            node_id: node,
            engine: engine.into(),
            sandboxes: vec!["runc".into()],
            workloads: workloads.iter().map(|w| (*w).to_owned()).collect(),
            runsc_version: None,
            probed_at: Some(clock::now()),
            verified_at: None,
            probe_error: None,
            updated_at: clock::now(),
        })
        .await
        .unwrap();
}

const DOCKER: [&str; 8] = [
    "applications",
    "class-hosts",
    "container-jobs",
    "postgres",
    "isolates",
    "browser",
    "durable-containers",
    "builds",
];

fn container(name: &str) -> String {
    let digest = "a".repeat(64);
    format!(
        "version: 1\nname: {name}\ncomponents:\n  web:\n    kind: worker\n    image: ghcr.io/acme/{name}@sha256:{digest}\n"
    )
}

fn with_postgres(name: &str) -> String {
    let digest = "a".repeat(64);
    format!(
        "version: 1\nname: {name}\nresources:\n  db: {{ kind: postgres, version: \"18\" }}\ncomponents:\n  web:\n    kind: worker\n    image: ghcr.io/acme/{name}@sha256:{digest}\n    depends_on: [db]\n"
    )
}

fn isolate(name: &str) -> String {
    let digest = "a".repeat(64);
    format!(
        "version: 1\nname: {name}\ncomponents:\n  edge:\n    kind: isolate\n    image: ghcr.io/acme/{name}@sha256:{digest}\n    isolate: {{ main: index.js, compatibility_date: 2026-11-01 }}\n"
    )
}

/// Creates an application and deploys its production environment.
async fn deploy(h: &Harness, manifest: &str) -> (StatusCode, Value) {
    let base = format!("/api/v1/tenants/{}/applications", h.tenant);
    let (status, app) = call(
        &h.app,
        "POST",
        &base,
        Some(&h.admin),
        Some(json!({ "manifest": manifest })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{app}");
    call(
        &h.app,
        "POST",
        &format!("{base}/{}/deployments", app["id"].as_str().unwrap()),
        Some(&h.admin),
        Some(json!({ "environment": "production" })),
    )
    .await
}

#[tokio::test]
async fn a_mixed_pool_places_each_deployment_on_a_runner_that_runs_it() {
    let h = harness_full(true, None, Some("http://127.0.0.1:1".into())).await;
    let docker = runner(&h, "docker-1").await;
    reports(&h, docker, "docker", &DOCKER).await;
    let containerd = runner(&h, "containerd-1").await;
    reports(&h, containerd, "containerd", &["applications"]).await;

    // PostgreSQL and isolates only on the Docker runner, every time.
    for i in 0..3 {
        let (status, d) = deploy(&h, &with_postgres(&format!("shop{i}"))).await;
        assert_eq!(status, StatusCode::CREATED, "{d}");
        assert_eq!(d["node_id"], docker.to_string(), "{d}");
        let (status, d) = deploy(&h, &isolate(&format!("edge{i}"))).await;
        assert_eq!(status, StatusCode::CREATED, "{d}");
        assert_eq!(d["node_id"], docker.to_string(), "{d}");
    }
    // Plain containers go to the less loaded one: the containerd runner.
    let (status, d) = deploy(&h, &container("blog")).await;
    assert_eq!(status, StatusCode::CREATED, "{d}");
    assert_eq!(d["node_id"], containerd.to_string(), "{d}");
}

#[tokio::test]
async fn a_containerd_pool_refuses_what_it_does_not_run() {
    let h = harness_full(true, None, Some("http://127.0.0.1:1".into())).await;
    for name in ["containerd-1", "containerd-2"] {
        let node = runner(&h, name).await;
        reports(&h, node, "containerd", &["applications"]).await;
    }
    let (status, error) = deploy(&h, &with_postgres("shop")).await;
    assert_eq!(status, StatusCode::CONFLICT, "{error}");
    assert_eq!(error["error"], "no_runner_capacity");
    assert_eq!(
        error["diagnostics"]["reason"], "missing_feature: postgres",
        "{error}"
    );
    let message = error["message"].as_str().unwrap();
    assert!(
        message.starts_with("missing_feature: postgres"),
        "{message}"
    );
    let runners = error["diagnostics"]["runners"].as_array().unwrap();
    assert_eq!(runners.len(), 2, "{error}");
    assert_eq!(runners[0]["missing"], json!(["postgres"]));

    let (status, error) = deploy(&h, &isolate("edge")).await;
    assert_eq!(status, StatusCode::CONFLICT, "{error}");
    assert_eq!(
        error["diagnostics"]["reason"], "missing_feature: isolates",
        "{error}"
    );

    // Standalone databases too.
    let (status, error) = call(
        &h.app,
        "POST",
        &format!("/api/v1/tenants/{}/postgres", h.tenant),
        Some(&h.admin),
        Some(json!({ "name": "reports" })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{error}");
    assert_eq!(
        error["diagnostics"]["reason"], "missing_feature: postgres",
        "{error}"
    );

    // Applications run.
    let (status, d) = deploy(&h, &container("blog")).await;
    assert_eq!(status, StatusCode::CREATED, "{d}");
}

#[tokio::test]
async fn a_runner_without_a_list_runs_everything() {
    let h = harness_full(true, None, Some("http://127.0.0.1:1".into())).await;
    // An agent from before the list: never reported one, or reported an empty one.
    let silent = runner(&h, "old-1").await;
    let (status, d) = deploy(&h, &with_postgres("shop")).await;
    assert_eq!(status, StatusCode::CREATED, "{d}");
    assert_eq!(d["node_id"], silent.to_string(), "{d}");
    reports(&h, silent, "docker", &[]).await;
    let (status, d) = deploy(&h, &isolate("edge")).await;
    assert_eq!(status, StatusCode::CREATED, "{d}");
    assert_eq!(d["node_id"], silent.to_string(), "{d}");
}
