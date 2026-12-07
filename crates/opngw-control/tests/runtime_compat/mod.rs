//! The preflight of new deployments (ADR-0166 §4): what the resources need from the
//! installation, refused before anything is provisioned; running deployments are never touched.

use opngw_control::store::{AppDeployment, DeploymentStatus, HostingStore as _};

use super::*;

#[tokio::test]
async fn a_deployment_the_installation_cannot_serve_is_refused_and_the_running_one_stays() {
    let h = harness_bindings("database:9100".into()).await;
    let base = format!("/api/v1/tenants/{}/applications", h.tenant);
    let digest = format!("@sha256:{}", "a".repeat(64));
    let manifest = format!(
        "version: 1\nname: shop\ncomponents:\n  api:\n    kind: api\n    image: ghcr.io/acme/api{digest}\n    port: 8080\nresources:\n  files:\n    kind: bucket\n"
    );
    let (status, app) = call(
        &h.app,
        "POST",
        &base,
        Some(&h.admin),
        Some(json!({ "manifest": manifest })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{app}");
    let app_id = Uuid::parse_str(app["id"].as_str().unwrap()).unwrap();
    let (status, runner) = call(
        &h.app,
        "POST",
        "/api/v1/nodes",
        Some(&h.admin),
        Some(json!({ "name": "runner-1", "role": "runner" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{runner}");
    let node = Uuid::parse_str(runner["node"]["id"].as_str().unwrap()).unwrap();

    // A deployment that runs (from when the installation had a storage node).
    let now = clock::now();
    let running = AppDeployment {
        id: Uuid::now_v7(),
        tenant_id: h.tenant,
        application_id: app_id,
        environment: "production".into(),
        manifest: manifest.clone(),
        images: std::collections::BTreeMap::new(),
        releases: Vec::new(),
        services: Vec::new(),
        node_id: node,
        status: DeploymentStatus::Pending,
        message: None,
        created_by: None,
        created_at: now,
        updated_at: now,
    };
    h.store
        .create_app_deployment(&running, &[], AuditEntry::new(None, "test", "t"))
        .await
        .unwrap();
    assert!(
        h.store
            .set_app_deployment_status(running.id, DeploymentStatus::Succeeded, None)
            .await
            .unwrap()
    );

    // No storage node: the new deployment is refused with the bucket and the fix.
    let deploy = format!("{base}/{app_id}/deployments");
    let (status, error) = call(
        &h.app,
        "POST",
        &deploy,
        Some(&h.admin),
        Some(json!({ "environment": "production" })),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{error}");
    assert_eq!(error["error"], "runtime_incompatible");
    let diagnostics = error["diagnostics"].as_array().unwrap();
    assert_eq!(diagnostics.len(), 1, "{error}");
    assert_eq!(diagnostics[0]["code"], "binding_unavailable");
    assert_eq!(diagnostics[0]["path"], "resources.files");
    let message = diagnostics[0]["message"].as_str().unwrap();
    assert!(
        message.contains(
            "resources.files (bucket): this installation has no approved storage node; add one"
        ),
        "{message}"
    );

    // The running deployment is untouched: still the live one, still succeeded.
    let live = h
        .store
        .live_app_deployment(app_id, "production")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        (live.id, live.status),
        (running.id, DeploymentStatus::Succeeded)
    );
    let (_, total) = h.store.app_deployments(app_id, 0, 10).await.unwrap();
    assert_eq!(total, 1, "no deployment was stored");

    // With a storage node the preflight passes (what follows is the usual deployment).
    let (status, _) = call(
        &h.app,
        "POST",
        "/api/v1/nodes",
        Some(&h.admin),
        Some(json!({ "name": "storage-1", "role": "storage" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let (_, answer) = call(
        &h.app,
        "POST",
        &deploy,
        Some(&h.admin),
        Some(json!({ "environment": "production" })),
    )
    .await;
    assert_ne!(answer["error"], "runtime_incompatible", "{answer}");
}
