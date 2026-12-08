//! Filtering an application's deployments by environment and status, with pagination.

use opngw_control::store::{AppDeployment, DeploymentStatus, HostingStore as _};

use super::*;

const MANIFEST: &str = "version: 1\nname: shop\ncomponents:\n  web:\n    kind: application\n    \
    image: ghcr.io/acme/web@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\n    \
    port: 3000\n    routes:\n      - { host: shop.example.com, access: { public: true } }\n\
    environments:\n  staging: { branch: develop }\n  production: {}\n";

/// A deployment of `environment` that ends in `status`.
async fn deployment(
    h: &Harness,
    (app, node): (Uuid, Uuid),
    environment: &str,
    status: DeploymentStatus,
) -> Uuid {
    // Times are stored in milliseconds: one deployment after the other.
    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    let now = clock::now();
    let d = AppDeployment {
        id: Uuid::now_v7(),
        tenant_id: h.tenant,
        application_id: app,
        environment: environment.into(),
        manifest: MANIFEST.into(),
        commit_sha: None,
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
        .create_app_deployment(&d, &[], AuditEntry::new(None, "test", "t"))
        .await
        .unwrap();
    if status != DeploymentStatus::Pending {
        assert!(
            h.store
                .set_app_deployment_status(d.id, status, None)
                .await
                .unwrap()
        );
    }
    d.id
}

fn ids(page: &Value) -> Vec<String> {
    page["deployments"]
        .as_array()
        .unwrap()
        .iter()
        .map(|d| d["id"].as_str().unwrap().to_owned())
        .collect()
}

#[tokio::test]
#[allow(clippy::too_many_lines)] // one scenario
async fn deployments_filter_by_environment_and_status_with_pagination() {
    let h = harness(true).await;
    let base = format!("/api/v1/tenants/{}/applications", h.tenant);
    let (status, app) = call(
        &h.app,
        "POST",
        &base,
        Some(&h.admin),
        Some(json!({ "manifest": MANIFEST })),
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
    let pair = (app_id, node);

    // Oldest first: production succeeded, failed, succeeded, succeeded (the store supersedes
    // the earlier successes); staging pending.
    let p1 = deployment(&h, pair, "production", DeploymentStatus::Succeeded).await;
    let p2 = deployment(&h, pair, "production", DeploymentStatus::Failed).await;
    let p3 = deployment(&h, pair, "production", DeploymentStatus::Succeeded).await;
    let p4 = deployment(&h, pair, "production", DeploymentStatus::Succeeded).await;
    let s1 = deployment(&h, pair, "staging", DeploymentStatus::Pending).await;
    let list = format!("{base}/{app_id}/deployments");
    let get = |query: &str| {
        let url = format!("{list}{query}");
        let (app, admin) = (h.app.clone(), h.admin.clone());
        async move { call(&app, "GET", &url, Some(&admin), None).await }
    };

    // No filter: everything, newest first.
    let (status, page) = get("").await;
    assert_eq!(status, StatusCode::OK, "{page}");
    assert_eq!(page["total"], 5);

    // One environment.
    let (status, page) = get("?environment=staging").await;
    assert_eq!(status, StatusCode::OK, "{page}");
    assert_eq!(page["total"], 1);
    assert_eq!(ids(&page), [s1.to_string()]);

    // One status.
    let (status, page) = get("?status=failed").await;
    assert_eq!(status, StatusCode::OK, "{page}");
    assert_eq!(page["total"], 1);
    assert_eq!(ids(&page), [p2.to_string()]);

    // A newer success supersedes the earlier ones of the environment.
    let (status, page) = get("?environment=production&status=succeeded").await;
    assert_eq!(status, StatusCode::OK, "{page}");
    assert_eq!(ids(&page), [p4.to_string()]);

    // One environment, paged: total counts the matches, pages do not overlap.
    let (status, first) = get("?environment=production&limit=3").await;
    assert_eq!(status, StatusCode::OK, "{first}");
    assert_eq!(first["total"], 4);
    assert_eq!(
        ids(&first),
        [p4.to_string(), p3.to_string(), p2.to_string()]
    );
    let (status, second) = get("?environment=production&limit=3&offset=3").await;
    assert_eq!(status, StatusCode::OK, "{second}");
    assert_eq!(second["total"], 4);
    assert_eq!(ids(&second), [p1.to_string()]);

    // Both filters, paged.
    let (status, first) = get("?environment=production&status=superseded&limit=1").await;
    assert_eq!(status, StatusCode::OK, "{first}");
    assert_eq!(first["total"], 2);
    assert_eq!(ids(&first), [p3.to_string()]);
    let (status, second) = get("?environment=production&status=superseded&limit=1&offset=1").await;
    assert_eq!(status, StatusCode::OK, "{second}");
    assert_eq!(second["total"], 2);
    assert_eq!(ids(&second), [p1.to_string()]);

    // A known environment without matches is an empty page, not an error.
    let (status, page) = get("?environment=staging&status=succeeded").await;
    assert_eq!(status, StatusCode::OK, "{page}");
    assert_eq!(page["total"], 0);

    // Unknown values are refused with their own codes.
    let (status, body) = get("?status=done").await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert_eq!(body["error"], "invalid_status");
    assert!(
        body["message"].as_str().unwrap().contains("rolling_out"),
        "{body}"
    );
    let (status, body) = get("?environment=qa").await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert_eq!(body["error"], "unknown_environment");

    // An environment no longer in the manifest still lists its earlier deployments.
    let gone = deployment(&h, pair, "preview", DeploymentStatus::Superseded).await;
    let (status, page) = get("?environment=preview").await;
    assert_eq!(status, StatusCode::OK, "{page}");
    assert_eq!(ids(&page), [gone.to_string()]);
}
