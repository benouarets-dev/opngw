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

/// A live deployment of `app` on `node` whose components `a` and `b` are isolates sharing one
/// host (ADR-0086 addendum 2026-12-08), with containers that restarted for `heap` at `at`.
async fn isolates_out_of_heap(
    h: &Harness,
    (app, node): (Uuid, Uuid),
    at: time::OffsetDateTime,
) -> (
    opngw_control::store::AppDeployment,
    Vec<opngw_control::store::ContainerState>,
) {
    use opngw_control::store::{AppDeployment, ContainerState, DeploymentStatus, HostingStore};
    let isolate = |component: &str| opngw_core::workload::Workload {
        id: format!("w-{component}"),
        tenant: h.tenant.to_string(),
        application: app.to_string(),
        environment: "production".into(),
        component: component.into(),
        isolate: Some(opngw_core::manifest::Isolate {
            main: opngw_core::manifest::ISOLATE_MAIN.into(),
            compatibility_date: "2026-12-01".into(),
            compatibility_flags: Vec::new(),
        }),
        ..opngw_core::workload::Workload::default()
    };
    let services = vec![isolate("a"), isolate("b")];
    if h.store
        .live_app_deployment(app, "production")
        .await
        .unwrap()
        .is_none()
    {
        let now = clock::now();
        let d = AppDeployment {
            id: Uuid::now_v7(),
            tenant_id: h.tenant,
            application_id: app,
            environment: "production".into(),
            manifest: manifest("heapy", "128Mi", 1),
            commit_sha: None,
            images: std::collections::BTreeMap::new(),
            releases: Vec::new(),
            services: services.clone(),
            node_id: node,
            status: DeploymentStatus::Pending,
            message: None,
            created_by: None,
            created_at: now,
            updated_at: now,
        };
        h.store
            .create_app_deployment(&d, &[], AuditEntry::new(None, "test", "t"))
            .await
            .unwrap();
        h.store
            .set_app_deployment_status(d.id, DeploymentStatus::Succeeded, None)
            .await
            .unwrap();
        h.store
            .assign(node, h.tenant, app, "production", &services)
            .await
            .unwrap();
    }
    let live = h
        .store
        .live_app_deployment(app, "production")
        .await
        .unwrap()
        .unwrap();
    let containers = live
        .services
        .iter()
        .map(|w| ContainerState {
            node_id: node,
            workload_id: w.id.clone(),
            replica: 0,
            state: "healthy".into(),
            fingerprint: w.fingerprint(),
            address: None,
            exit_code: None,
            message: None,
            restart: Some(opngw_control::store::Restart {
                at,
                reason: "heap".into(),
                count: 1,
                exit_code: None,
            }),
            isolate_host: Some(format!("{}~256", h.tenant)),
            heap: None,
            updated_at: clock::now(),
        })
        .collect();
    (live, containers)
}

/// The effective budget of `component` on the runner, in MiB (128 when the manifest's).
async fn assigned_mib(h: &Harness, node: Uuid, component: &str) -> u64 {
    let (_, workloads) = h.store.assignment(node).await.unwrap();
    let w = workloads.iter().find(|w| w.component == component).unwrap();
    opngw_core::manifest::isolate_budget(w.memory_bytes) / MIB
}

async fn raise_audit(h: &Harness, action: &str) -> usize {
    h.store
        .audit_records(
            opngw_control::store::AuditScope::Tenant(h.tenant),
            0,
            1000,
            &opngw_control::store::AuditFilter {
                action: Some(action.into()),
                ..opngw_control::store::AuditFilter::default()
            },
        )
        .await
        .unwrap()
        .len()
}

/// Option A of the ADR-0086 addendum 2026-12-08: an isolate whose V8 heap ran out starts at 128
/// MiB, dies once and runs at 256 MiB, without a loop. workerd's abort names no isolate, so both
/// isolates of the host are raised, once for the abort, with one mail to the owners.
#[tokio::test]
async fn isolates_out_of_heap_are_raised_one_class_once() {
    use opngw_control::store::HostingStore;
    let h = harness(true).await;
    let node = runner(&h, "r-heap").await;
    report(&h, node, 8 * GIB).await;
    let app = Uuid::parse_str(&application(&h, "heapy", "128Mi", 1).await).unwrap();
    h.mails.take();
    let abort = time::OffsetDateTime::now_utc();
    let (live, containers) = isolates_out_of_heap(&h, (app, node), abort).await;
    assert_eq!(assigned_mib(&h, node, "a").await, 128);
    opngw_control::isolate_raise::check(&h.state, &live, &containers)
        .await
        .unwrap();
    for component in ["a", "b"] {
        assert_eq!(assigned_mib(&h, node, component).await, 256, "{component}");
    }
    assert_eq!(
        raise_audit(&h, "application.isolate.memory_raised").await,
        2,
        "one audit record per component"
    );
    // One mail for the abort, naming both components.
    let mut mails = Vec::new();
    for _ in 0..100 {
        mails.extend(
            h.mails
                .take()
                .into_iter()
                .filter(|m| m.kind == "application.isolate.memory_raised"),
        );
        if !mails.is_empty() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    let mut recipients: Vec<&str> = mails.iter().map(|m| m.to.as_str()).collect();
    recipients.dedup();
    assert_eq!(mails.len(), recipients.len(), "one mail per owner");
    assert!(mails[0].text.contains("components.a") && mails[0].text.contains("components.b"));
    // The same abort again, and another one soon after: no second raise (the host's new
    // generation runs stably at 256 MiB).
    for at in [abort, abort + time::Duration::minutes(1)] {
        let (live, containers) = isolates_out_of_heap(&h, (app, node), at).await;
        opngw_control::isolate_raise::check(&h.state, &live, &containers)
            .await
            .unwrap();
        assert_eq!(assigned_mib(&h, node, "a").await, 256);
    }
    assert_eq!(
        raise_audit(&h, "application.isolate.memory_raised").await,
        2
    );
    // The deployment tells the effective budget.
    let raises = h.store.isolate_raises(app).await.unwrap();
    let warnings = opngw_control::isolate_raise::warnings(&raises, "production");
    assert_eq!(warnings.len(), 2);
    assert!(warnings.iter().all(|w| w.code == "isolate_memory_raised"));
}

/// Without the memory for the raise the old generation keeps running (the runner restarts it
/// with its backoff): the warning `isolate_memory_raise_failed`, and no storm of attempts.
#[tokio::test]
async fn an_isolate_raise_without_capacity_warns_once() {
    use opngw_control::store::HostingStore;
    let h = harness(true).await;
    let node = runner(&h, "r-full").await;
    report(&h, node, 400 * MIB).await;
    let app = Uuid::parse_str(&application(&h, "heapy", "128Mi", 1).await).unwrap();
    let abort = time::OffsetDateTime::now_utc();
    for _ in 0..3 {
        let (live, containers) = isolates_out_of_heap(&h, (app, node), abort).await;
        opngw_control::isolate_raise::check(&h.state, &live, &containers)
            .await
            .unwrap();
    }
    assert_eq!(assigned_mib(&h, node, "a").await, 128, "not raised");
    assert_eq!(
        raise_audit(&h, "application.isolate.memory_raise_failed").await,
        2,
        "once per component for the abort"
    );
    let raises = h.store.isolate_raises(app).await.unwrap();
    let warnings = opngw_control::isolate_raise::warnings(&raises, "production");
    assert!(
        warnings
            .iter()
            .all(|w| (w.code, w.reason) == ("isolate_memory_raise_failed", "no_capacity")),
        "{warnings:?}"
    );
}
