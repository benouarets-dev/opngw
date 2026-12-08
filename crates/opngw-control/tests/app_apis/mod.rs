//! The developer-portal listing and API versions of `api` components (ADR-0082 addendum
//! 2026-12-06) and the request metrics of an application (ADR-0158), on SQLite and PostgreSQL.

use opngw_control::store::{
    ApiVersionStore as _, AppDeployment, AppRequestCount, AppRequestStore as _, DeploymentStatus,
    HostingStore as _,
};
use opngw_core::app_metrics::LATENCY_BUCKETS;

use super::*;

const MANIFEST: &str = "version: 1\nname: shop\ncomponents:\n  api:\n    kind: api\n    \
    image: ghcr.io/acme/api@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n    \
    port: 8080\n    openapi: { path: openapi.yaml, validation: monitor }\n    routes:\n      \
    - { host: api.example.com, prefix: /v1, access: { public: true } }\n  web:\n    \
    kind: application\n    \
    image: ghcr.io/acme/web@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\n    \
    port: 3000\n    routes:\n      - { host: shop.example.com, access: { public: true } }\n\
    environments:\n  staging: { branch: develop }\n  production: {}\n";

fn document(version: &str, paths: &[&str]) -> String {
    let paths: serde_json::Map<String, Value> = paths
        .iter()
        .map(|p| {
            (
                (*p).to_owned(),
                json!({ "get": { "responses": { "200": { "description": "ok" } } } }),
            )
        })
        .collect();
    json!({
        "openapi": "3.1.0",
        "info": { "title": "Shop API", "version": version, "description": "Orders and items." },
        "paths": paths,
    })
    .to_string()
}

/// A deployment of `environment` that went live with `doc` as the `api` component's document.
async fn live(h: &Harness, (app, node): (Uuid, Uuid), environment: &str, doc: &str) -> Uuid {
    // Times are stored in milliseconds: one deployment after the other.
    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    let now = clock::now();
    let deployment = AppDeployment {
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
        .create_app_deployment(&deployment, &[], AuditEntry::new(None, "test", "t"))
        .await
        .unwrap();
    let docs = std::collections::BTreeMap::from([("api".to_owned(), doc.to_owned())]);
    h.store
        .set_deployment_openapi(deployment.id, &docs)
        .await
        .unwrap();
    assert!(
        h.store
            .set_app_deployment_status(deployment.id, DeploymentStatus::Succeeded, None)
            .await
            .unwrap()
    );
    deployment.id
}

#[tokio::test]
#[allow(clippy::too_many_lines)] // one scenario
async fn api_components_list_their_versions_per_environment() {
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
    let apis = format!("{base}/{app_id}/apis");

    // Nothing deployed: the component is listed with its environments, without versions.
    let (status, listing) = call(&h.app, "GET", &apis, Some(&h.admin), None).await;
    assert_eq!(status, StatusCode::OK, "{listing}");
    assert_eq!(listing["apis"].as_array().unwrap().len(), 1, "{listing}");
    let api = &listing["apis"][0];
    assert_eq!(api["component"], "api");
    assert_eq!(api["title"], "api");
    assert_eq!(api["path"], "openapi.yaml");
    assert_eq!(api["validation"], "monitor");
    assert_eq!(api["environments"].as_array().unwrap().len(), 2);
    assert!(api["environments"][0]["version"].is_null());
    assert_eq!(api["versions"].as_array().unwrap().len(), 0);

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
    let ids = (app_id, node);

    // Production runs 1.0.0, staging 1.1.0; then production goes to 1.1.0, and 1.1.0 changes in
    // staging without a new version.
    let first = live(&h, ids, "production", &document("1.0.0", &["/v1/items"])).await;
    assert_eq!(
        h.store
            .record_api_versions(first, clock::now())
            .await
            .unwrap(),
        1
    );
    // Recording again changes nothing.
    assert_eq!(
        h.store
            .record_api_versions(first, clock::now())
            .await
            .unwrap(),
        0
    );
    // Not recorded by the driver here: the listing records live deployments on first sight.
    live(
        &h,
        ids,
        "staging",
        &document("1.1.0", &["/v1/items", "/v1/orders"]),
    )
    .await;
    let (status, listing) = call(&h.app, "GET", &apis, Some(&h.admin), None).await;
    assert_eq!(status, StatusCode::OK, "{listing}");
    let api = &listing["apis"][0];
    assert_eq!(api["title"], "Shop API");
    assert_eq!(api["description"], "Orders and items.");
    let env = |name: &str| {
        api["environments"]
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["environment"] == name)
            .cloned()
            .unwrap()
    };
    assert_eq!(env("production")["version"], "1.0.0");
    assert_eq!(env("production")["operations"], 1);
    assert_eq!(env("staging")["version"], "1.1.0");
    assert_eq!(env("staging")["operations"], 2);
    assert_eq!(
        env("staging")["openapi_path"],
        format!("{base}/{app_id}/environments/staging/openapi/api")
    );
    assert_eq!(api["versions"].as_array().unwrap().len(), 2, "{api}");

    for (environment, paths) in [
        ("production", &["/v1/items", "/v1/orders"][..]),
        ("staging", &["/v1/items", "/v1/orders", "/v1/x"][..]),
    ] {
        let id = live(&h, ids, environment, &document("1.1.0", paths)).await;
        h.store.record_api_versions(id, clock::now()).await.unwrap();
    }
    let (status, page) = call(
        &h.app,
        "GET",
        &format!("{base}/{app_id}/apis/versions?component=api&limit=2"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{page}");
    assert_eq!(page["total"], 3, "{page}");
    assert_eq!(page["versions"].as_array().unwrap().len(), 2);
    let (_, all) = call(
        &h.app,
        "GET",
        &format!("{base}/{app_id}/apis/versions?environment=production"),
        Some(&h.admin),
        None,
    )
    .await;
    let versions = all["versions"].as_array().unwrap();
    assert_eq!(all["total"], 2);
    let of = |v: &str| {
        versions
            .iter()
            .find(|x| x["version"] == v)
            .cloned()
            .unwrap()
    };
    assert_eq!(of("1.1.0")["live"], true);
    assert_eq!(of("1.0.0")["live"], false);
    assert_eq!(of("1.0.0")["revisions"], 1);
    let (_, staging) = call(
        &h.app,
        "GET",
        &format!("{base}/{app_id}/apis/versions?environment=staging"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(staging["versions"][0]["revisions"], 2, "{staging}");

    // The listing: 1.1.0 runs in both environments now.
    let (_, listing) = call(&h.app, "GET", &apis, Some(&h.admin), None).await;
    let versions = listing["apis"][0]["versions"].as_array().unwrap();
    assert_eq!(versions[0]["version"], "1.1.0", "{versions:?}");
    assert_eq!(versions[0]["live_in"], json!(["production", "staging"]));
    assert_eq!(versions[1]["version"], "1.0.0");
    assert_eq!(versions[1]["live_in"], json!([]));
    assert_eq!(versions[1]["environments"], json!(["production"]));

    // The reference of an older version, and of the live one.
    let openapi = format!("{base}/{app_id}/environments/production/openapi/api");
    let (status, old) = call(
        &h.app,
        "GET",
        &format!("{openapi}?version=1.0.0"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{old}");
    assert_eq!(old["info"]["version"], "1.0.0");
    let (status, current) = call(&h.app, "GET", &openapi, Some(&h.admin), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(current["info"]["version"], "1.1.0");
    let (status, _) = call(
        &h.app,
        "GET",
        &format!("{openapi}?version=9.9.9"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn request_metrics_add_up_in_steps() {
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
    let now = clock::now().unix_timestamp();
    let minute = now - now.rem_euclid(60) - 120;
    let mut latency = [0; LATENCY_BUCKETS];
    latency[2] = 3;
    latency[6] = 1;
    let count = |component: &str, minute: i64, errors: u64| AppRequestCount {
        tenant: h.tenant.to_string(),
        pool: opngw_control::hosting::pool_name(app_id, "production", component),
        minute,
        requests: 4,
        status: [4 - errors, 0, 0, errors],
        duration_us: 120_000,
        latency,
    };
    h.store
        .add_app_requests(&[
            count("api", minute, 1),
            count("api", minute + 60, 0),
            count("web", minute, 0),
            // Another environment is not part of production's numbers.
            AppRequestCount {
                pool: opngw_control::hosting::pool_name(app_id, "staging", "api"),
                ..count("api", minute, 0)
            },
        ])
        .await
        .unwrap();
    let (status, view) = call(
        &h.app,
        "GET",
        &format!("{base}/{app_id}/metrics?environment=production&step=5m"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{view}");
    let requests = &view["requests"];
    assert_eq!(requests["step"], 300);
    assert_eq!(requests["total"]["requests"], 12, "{requests}");
    assert_eq!(requests["total"]["status_5xx"], 1);
    assert_eq!(requests["total"]["mean_ms"], 30.0);
    let points = requests["points"].as_array().unwrap();
    let summed: u64 = points.iter().map(|p| p["requests"].as_u64().unwrap()).sum();
    assert_eq!(summed, 12);
    assert_eq!(requests["components"][0]["component"], "api");
    assert_eq!(requests["components"][0]["requests"], 8);
    assert_eq!(requests["components"][1]["requests"], 4);
    // p95 of 12 requests, 9 in 2.5–5 ms and 3 in 50–100 ms.
    let p95 = requests["total"]["p95_ms"].as_f64().unwrap();
    assert!((50.0..=100.0).contains(&p95), "{p95}");
    let (status, error) = call(
        &h.app,
        "GET",
        &format!(
            "{base}/{app_id}/metrics?environment=production&from={}&to={now}&step=60",
            now - 3 * 86_400
        ),
        Some(&h.admin),
        None,
    )
    .await;
    // Older than 2 days: hourly steps, so 72 points fit.
    assert_eq!(status, StatusCode::OK, "{error}");
    assert_eq!(error["requests"]["resolution"], 3600);
    let (status, _) = call(
        &h.app,
        "GET",
        &format!(
            "{base}/{app_id}/metrics?from={}&to={now}&step=60",
            now - 86_400 * 2 + 60
        ),
        Some(&h.admin),
        None,
    )
    .await;
    // Minutes over nearly two days: more than 1440 points.
    assert_eq!(status, StatusCode::BAD_REQUEST);
}
