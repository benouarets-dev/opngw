//! Realtime database changes, the control plane's part (ADR-0170 §6, §7): opt-in per
//! environment, the runner capability `query-claims` as a preflight of deployments and of the
//! explicit apply, the stream's `realtime` state and the reported capabilities in the node list.

use opngw_control::store::{
    AppDeployment, ContainerState, DeploymentStatus, HostingStore as _, RunnerStore as _,
};

use super::*;

mod checks;
mod slots;

/// A PostgreSQL resource opngw runs, with or without realtime changes, and an API whose
/// `VERSION` tells manifests apart.
fn manifest(realtime: bool, version: u32) -> String {
    let digest = format!("@sha256:{}", "a".repeat(64));
    let realtime = if realtime {
        "      realtime:\n        tables: [todos, notes]\n        deletes: { notes: keys }\n"
    } else {
        ""
    };
    format!(
        "version: 1\nname: shop\nresources:\n  db:\n    kind: postgres\n    changes:\n      tables: [todos, notes, audit]\n{realtime}components:\n  api:\n    kind: worker\n    image: ghcr.io/acme/api{digest}\n    depends_on: [db]\n    env:\n      VERSION: \"{version}\"\n"
    )
}

#[tokio::test]
async fn realtime_changes_are_opt_in_and_need_a_runner_that_checks_claims() {
    let h = harness_bindings("database:9100".into()).await;
    let tenant = format!("/api/v1/tenants/{}", h.tenant);
    let (status, app) = call(
        &h.app,
        "POST",
        &format!("{tenant}/applications"),
        Some(&h.admin),
        // VERSION 2 is in opngw.yaml but not deployed.
        Some(json!({ "manifest": manifest(true, 2) })),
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

    // The live deployment enables realtime; its instance has not restarted with it yet.
    let now = clock::now();
    let running = AppDeployment {
        id: Uuid::now_v7(),
        tenant_id: h.tenant,
        application_id: app_id,
        environment: "production".into(),
        manifest: manifest(true, 1),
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
        .create_app_deployment(&running, &[], AuditEntry::new(None, "test", "t"))
        .await
        .unwrap();
    h.store
        .set_app_deployment_status(running.id, DeploymentStatus::Succeeded, None)
        .await
        .unwrap();
    let env = format!("{tenant}/applications/{app_id}/environments/production");
    let (status, streams) = call(
        &h.app,
        "GET",
        &format!("{env}/changes"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{streams}");
    assert_eq!(streams["streams"][0]["resource"], "db");
    let realtime = &streams["streams"][0]["realtime"];
    assert_eq!(
        realtime["tables"],
        json!(["public.todos", "public.notes"]),
        "{streams}"
    );
    // The instance does not run, so RLS is unknown: the private default, and the override.
    assert_eq!(
        realtime["deletes"],
        json!({ "public.todos": "none", "public.notes": "keys" })
    );
    assert_eq!(realtime["anon"], false);
    assert_eq!(realtime["status"], "starting");
    assert_eq!(realtime["connections"], 0);

    // The runner reports no capabilities: neither an explicit apply nor a deployment goes through.
    let apply = format!("{env}/realtime/changes/apply");
    let (status, error) = call(&h.app, "POST", &apply, Some(&h.admin), None).await;
    assert_eq!(status, StatusCode::CONFLICT, "{error}");
    assert_eq!(error["error"], "runner_outdated");
    let message = error["message"].as_str().unwrap();
    for part in [
        "resources.db",
        "query-claims",
        "opngw-agent 0.2.0",
        "runner-1",
    ] {
        assert!(message.contains(part), "{part}: {message}");
    }
    let deploy = format!("{tenant}/applications/{app_id}/deployments");
    let (status, error) = call(
        &h.app,
        "POST",
        &deploy,
        Some(&h.admin),
        Some(json!({ "environment": "production" })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{error}");
    assert_eq!(error["error"], "runner_outdated");
    let (_, total) = h.store.app_deployments(app_id, 0, 10).await.unwrap();
    assert_eq!(total, 1, "nothing was deployed");

    // The capabilities of the runner's report are stored and listed with the node.
    let capabilities = |nodes: &Value| {
        nodes
            .as_array()
            .unwrap()
            .iter()
            .find(|n| n["id"] == node.to_string().as_str())
            .map(|n| n["capabilities"].clone())
            .unwrap()
    };
    let (_, nodes) = call(&h.app, "GET", "/api/v1/nodes", Some(&h.admin), None).await;
    assert_eq!(capabilities(&nodes), json!([]), "{nodes}");
    for _ in 0..2 {
        h.store
            .report_capabilities(node, &["query-claims".to_owned()])
            .await
            .unwrap();
    }
    assert_eq!(
        h.store.runner_capabilities().await.unwrap(),
        vec![(node, vec!["query-claims".to_owned()])]
    );
    let (_, nodes) = call(&h.app, "GET", "/api/v1/nodes", Some(&h.admin), None).await;
    assert_eq!(capabilities(&nodes), json!(["query-claims"]), "{nodes}");

    // Applied at once: the live deployment again restarts the instance briefly, and it is
    // audited; the change of opngw.yaml that is not deployed stays so.
    let (status, applied) = call(&h.app, "POST", &apply, Some(&h.admin), None).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{applied}");
    assert_eq!(applied["restart"], "short");
    assert_eq!(applied["resources"], json!(["db"]));
    assert!(
        applied["message"]
            .as_str()
            .unwrap()
            .starts_with("short restart"),
        "{applied}"
    );
    let deployment = Uuid::parse_str(applied["deployment"].as_str().unwrap()).unwrap();
    let stored = h
        .store
        .app_deployment(app_id, deployment)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.manifest, manifest(true, 1));
    assert_eq!(stored.environment, "production");
    let (_, app) = call(
        &h.app,
        "GET",
        &format!("{tenant}/applications/{app_id}"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(app["manifest"], manifest(true, 2).as_str(), "{app}");
    let (_, records) = call(
        &h.app,
        "GET",
        &format!("{tenant}/audit?limit=500"),
        Some(&h.admin),
        None,
    )
    .await;
    let entry = records
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["action"] == "application.realtime.apply")
        .unwrap_or_else(|| panic!("{records}"));
    assert_eq!(entry["subject"], format!("application:{app_id}").as_str());

    // Once that deployment is live and its instance runs it, applying again restarts nothing.
    h.store
        .set_app_deployment_status(deployment, DeploymentStatus::Succeeded, None)
        .await
        .unwrap();
    let db = stored
        .services
        .iter()
        .find(|w| w.component == "db")
        .unwrap_or_else(|| panic!("{:?}", stored.services));
    let running = ContainerState {
        node_id: node,
        workload_id: db.id.clone(),
        replica: 0,
        state: "running".into(),
        fingerprint: db.fingerprint(),
        address: None,
        exit_code: None,
        message: None,
        restart: None,
        isolate_host: None,
        heap: None,
        updated_at: clock::now(),
    };
    // The hosting loop assigns the deployment to the runner, which reports its container.
    let version = h
        .store
        .assign(node, h.tenant, app_id, "production", &stored.services)
        .await
        .unwrap();
    h.store
        .report_containers(node, version, None, &[running])
        .await
        .unwrap();
    let (status, applied) = call(&h.app, "POST", &apply, Some(&h.admin), None).await;
    assert_eq!(status, StatusCode::OK, "{applied}");
    assert_eq!(applied["restart"], "none");
    assert_eq!(applied["deployment"], Value::Null);
}

/// Realtime only in opngw.yaml, not in the live deployment: nothing to apply, deploy first.
#[tokio::test]
async fn applying_needs_realtime_in_the_manifest() {
    let h = harness_bindings("database:9100".into()).await;
    let tenant = format!("/api/v1/tenants/{}", h.tenant);
    let (status, app) = call(
        &h.app,
        "POST",
        &format!("{tenant}/applications"),
        Some(&h.admin),
        Some(json!({ "manifest": manifest(true, 2) })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{app}");
    let app_id = Uuid::parse_str(app["id"].as_str().unwrap()).unwrap();
    let apply =
        format!("{tenant}/applications/{app_id}/environments/production/realtime/changes/apply");
    // No deployment yet.
    let (status, _) = call(&h.app, "POST", &apply, Some(&h.admin), None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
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
    let now = clock::now();
    let running = AppDeployment {
        id: Uuid::now_v7(),
        tenant_id: h.tenant,
        application_id: app_id,
        environment: "production".into(),
        manifest: manifest(false, 1),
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
        .create_app_deployment(&running, &[], AuditEntry::new(None, "test", "t"))
        .await
        .unwrap();
    h.store
        .set_app_deployment_status(running.id, DeploymentStatus::Succeeded, None)
        .await
        .unwrap();
    let (status, error) = call(&h.app, "POST", &apply, Some(&h.admin), None).await;
    assert_eq!(status, StatusCode::CONFLICT, "{error}");
    assert_eq!(error["error"], "realtime_not_enabled");
    assert!(
        error["message"]
            .as_str()
            .unwrap()
            .contains("deploy the environment first"),
        "{error}"
    );
    let (_, total) = h.store.app_deployments(app_id, 0, 10).await.unwrap();
    assert_eq!(total, 1, "nothing was deployed");
    let (_, streams) = call(
        &h.app,
        "GET",
        &format!("{tenant}/applications/{app_id}/environments/production/changes"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(streams["streams"][0]["realtime"], Value::Null, "{streams}");
}

/// An `api` component's OpenAPI document as deployed from one commit, told apart by `path`.
fn openapi(version: &str, path: &str) -> String {
    json!({
        "openapi": "3.1.0",
        "info": { "title": "shop", "version": version },
        "paths": { path: { "get": { "responses": { "200": { "description": "ok" } } } } },
    })
    .to_string()
}

/// Realtime on PostgreSQL and an `api` component whose document is `openapi.yaml` of the
/// repository; `VERSION` tells manifests apart.
fn api_manifest(version: u32) -> String {
    let digest = format!("@sha256:{}", "a".repeat(64));
    format!(
        "version: 1\nname: shop\nresources:\n  db:\n    kind: postgres\n    changes:\n      tables: [todos]\n      realtime:\n        tables: [todos]\ncomponents:\n  api:\n    kind: api\n    image: ghcr.io/acme/api{digest}\n    port: 8080\n    openapi: {{ path: openapi.yaml }}\n    depends_on: [db]\n    env:\n      VERSION: \"{version}\"\n"
    )
}

/// Applying realtime changes deploys the live deployment as it was deployed from its commit: its
/// manifest and the OpenAPI documents stored with it, not those of the branch's head the
/// repository has moved on to (ADR-0170 §6).
#[tokio::test]
async fn applying_keeps_the_deployed_commits_manifest_and_documents() {
    use axum::extract::{Path as AxumPath, Query};

    // The repository: commit A is deployed, the branch `main` has moved on to commit B with
    // another document. Every reference read is recorded.
    let reads: Arc<Mutex<Vec<String>>> = Arc::default();
    let github = {
        let reads = reads.clone();
        Router::new().route(
            "/repos/{owner}/{repo}/contents/{file}",
            axum::routing::get(
                move |AxumPath((_, _, file)): AxumPath<(String, String, String)>,
                      Query(query): Query<std::collections::HashMap<String, String>>| {
                    let reference = query.get("ref").cloned().unwrap_or_default();
                    reads.lock().unwrap().push(reference.clone());
                    async move {
                        match (file.as_str(), reference.as_str()) {
                            ("openapi.yaml", "main") => (StatusCode::OK, openapi("2.0.0", "/b")),
                            ("openapi.yaml", _) => (StatusCode::OK, openapi("1.0.0", "/a")),
                            _ => (StatusCode::NOT_FOUND, String::new()),
                        }
                    }
                },
            ),
        )
    };
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, github).await.unwrap() });
    let bindings = opngw_control::config::BindingsConfig {
        address: "gateway:7443".into(),
        storage: "storage:9000".into(),
        database: "database:9100".into(),
        control: Some("control:8447".into()),
        control_listen: None,
    };
    let h = harness_inner(true, Some(&url), None, None, None, Some(bindings), false).await;
    let tenant = format!("/api/v1/tenants/{}", h.tenant);
    // opngw.yaml of commit B.
    let (status, app) = call(
        &h.app,
        "POST",
        &format!("{tenant}/applications"),
        Some(&h.admin),
        Some(json!({ "manifest": api_manifest(2) })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{app}");
    let app_id = Uuid::parse_str(app["id"].as_str().unwrap()).unwrap();
    h.store
        .set_app_source(
            &opngw_control::store::AppSource {
                application_id: app_id,
                repository: "https://github.com/acme/shop".into(),
                branch: "main".into(),
                path: String::new(),
                sealed_token: None,
                installation_id: None,
                auto_deploy: false,
                updated_at: clock::now(),
            },
            AuditEntry::new(None, "test", "t"),
        )
        .await
        .unwrap();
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
    h.store
        .report_capabilities(node, &["query-claims".to_owned()])
        .await
        .unwrap();

    // Live: commit A's manifest and document.
    let now = clock::now();
    let live = AppDeployment {
        id: Uuid::now_v7(),
        tenant_id: h.tenant,
        application_id: app_id,
        environment: "production".into(),
        manifest: api_manifest(1),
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
        .create_app_deployment(&live, &[], AuditEntry::new(None, "test", "t"))
        .await
        .unwrap();
    let deployed = std::collections::BTreeMap::from([("api".to_owned(), openapi("1.0.0", "/a"))]);
    h.store
        .set_deployment_openapi(live.id, &deployed)
        .await
        .unwrap();
    h.store
        .set_app_deployment_status(live.id, DeploymentStatus::Succeeded, None)
        .await
        .unwrap();

    let apply =
        format!("{tenant}/applications/{app_id}/environments/production/realtime/changes/apply");
    let (status, applied) = call(&h.app, "POST", &apply, Some(&h.admin), None).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{applied}");
    let deployment = Uuid::parse_str(applied["deployment"].as_str().unwrap()).unwrap();
    let stored = h
        .store
        .app_deployment(app_id, deployment)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.manifest, api_manifest(1), "commit A's manifest");
    assert_eq!(
        h.store.deployment_openapi(deployment).await.unwrap(),
        deployed,
        "commit A's document"
    );
    let reads = reads.lock().unwrap().clone();
    assert!(
        !reads.iter().any(|r| r == "main"),
        "nothing is read from the branch's head: {reads:?}"
    );
}

/// A tenant with realtime changes on moves with its environment's public key (browsers embed it)
/// but without the tail's runtime state, which the new installation recreates (ADR-0170 §6,
/// ADR-0164 tenant transfer).
#[tokio::test]
async fn realtime_change_keys_move_with_the_tenant_and_tails_do_not() {
    let source = harness(true).await;
    let base = format!("/api/v1/tenants/{}", source.tenant);
    let (status, app) = call(
        &source.app,
        "POST",
        &format!("{base}/applications"),
        Some(&source.admin),
        Some(json!({ "manifest": manifest(true, 1) })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{app}");
    let app_id = app["id"].as_str().unwrap().to_owned();
    let tenant = source.tenant.to_string();
    let now = "2026-12-08T08:00:00.000Z";
    // No API writes them before the realtime listener (S3): the rows go in directly, with
    // literal values so the statement is the same on SQLite and PostgreSQL.
    for statement in [
        format!(
            "INSERT INTO realtime_change_keys (tenant_id, application_id, environment, public_key, \
             token_version, created_at) VALUES ('{tenant}', '{app_id}', 'production', \
             'pk_rt_moved', 3, '{now}')"
        ),
        format!(
            "INSERT INTO database_realtime_tails (tenant_id, application_id, environment, \
             resource, holder, lease_until, cursor, status, updated_at) VALUES ('{tenant}', \
             '{app_id}', 'production', 'db', 'control-a', '{now}', '0/16B3748', 'active', \
             '{now}')"
        ),
    ] {
        sqlx::query(sqlx::AssertSqlSafe(statement))
            .execute(source.store.db().any())
            .await
            .unwrap();
    }

    let request = Request::builder()
        .method("POST")
        .uri(format!("{base}/export"))
        .header(header::COOKIE, format!("{SESSION_COOKIE}={}", source.admin))
        .header(header::ORIGIN, ORIGIN)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({ "passphrase": "correct horse battery" }).to_string(),
        ))
        .unwrap();
    let response = source.app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let archive = response.into_body().collect().await.unwrap().to_bytes();

    let target = harness(true).await;
    let request = Request::builder()
        .method("POST")
        .uri(format!(
            "/api/v1/organizations/{}/tenants/import?slug=moved&name=Moved",
            target.org
        ))
        .header(header::COOKIE, format!("{SESSION_COOKIE}={}", target.admin))
        .header(header::ORIGIN, ORIGIN)
        .header("x-transfer-passphrase", "correct horse battery")
        .body(Body::from(archive))
        .unwrap();
    let response = target.app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let body = response.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(
        status,
        StatusCode::CREATED,
        "{}",
        String::from_utf8_lossy(&body)
    );

    let keys: Vec<(String, String, String, i64)> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT application_id, environment, public_key, token_version \
         FROM realtime_change_keys WHERE tenant_id = '{tenant}'"
    )))
    .fetch_all(target.store.db().any())
    .await
    .unwrap();
    assert_eq!(
        keys,
        vec![(app_id, "production".into(), "pk_rt_moved".into(), 3)],
        "the public key and its token version move, so issued tokens and embedded keys stay valid"
    );
    let tails: Vec<(String,)> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT resource FROM database_realtime_tails WHERE tenant_id = '{tenant}'"
    )))
    .fetch_all(target.store.db().any())
    .await
    .unwrap();
    assert_eq!(
        tails,
        Vec::<(String,)>::new(),
        "tails are runtime state of the source"
    );
}
