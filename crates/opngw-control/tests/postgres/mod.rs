//! Managed PostgreSQL instances on the Databases page, their exports and imports (ADR-0080): the
//! tenant API against a storage node, the runner's side through the store.

use opngw_control::store::{
    AppDeployment, DeploymentStatus, HostingStore as _, PostgresJobStore as _, RunnerStore as _,
};
use opngw_database::backup::ObjectStore as _;

use super::*;

async fn raw(
    h: &Harness,
    method: &str,
    uri: &str,
    body: Vec<u8>,
) -> (StatusCode, axum::http::HeaderMap, Vec<u8>) {
    let request = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::COOKIE, format!("{SESSION_COOKIE}={}", h.admin))
        .header(header::ORIGIN, ORIGIN)
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .body(Body::from(body))
        .unwrap();
    let response = h.app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let body = response.into_body().collect().await.unwrap().to_bytes();
    (status, headers, body.to_vec())
}

#[tokio::test]
#[allow(clippy::too_many_lines)] // one scenario
async fn instances_are_exported_and_imported() {
    use opngw_control::storage::BackupBucket;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    let h = harness_full(true, None, Some(endpoint.clone())).await;
    storage_node(h.store.clone(), listener).await;
    let base = format!("/api/v1/tenants/{}", h.tenant);
    let manifest = format!(
        "version: 1\nname: shop\nresources:\n  db: {{ kind: postgres, version: \"17\" }}\n  \
         old: {{ kind: postgres, provider: external }}\ncomponents:\n  api:\n    kind: worker\n    \
         image: ghcr.io/acme/api@sha256:{}\n    depends_on: [db]\n",
        "a".repeat(64)
    );
    let (status, app) = call(
        &h.app,
        "POST",
        &format!("{base}/applications"),
        Some(&h.admin),
        Some(json!({ "manifest": manifest })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{app}");
    let app_id = Uuid::parse_str(app["id"].as_str().unwrap()).unwrap();
    let hex = app_id.simple().to_string();
    let workload = format!("{}-production-db", &hex[hex.len() - 12..]);
    let bucket = backup_bucket(&h, &endpoint, BackupBucket::Postgres).await;
    let base_key =
        format!("postgres/{workload}/base/1796151272227-000000010000000000000002.tar.gz");
    eventually(|| bucket.put(&base_key, b"pg".to_vec())).await;

    // Only PostgreSQL run by opngw is listed; external resources are not.
    let (status, page) = call(
        &h.app,
        "GET",
        &format!("{base}/postgres"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{page}");
    let instance = page["instances"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["environment"] == "production")
        .unwrap_or_else(|| panic!("{page}"))
        .clone();
    assert!(
        page["instances"]
            .as_array()
            .unwrap()
            .iter()
            .all(|i| i["resource"] == "db")
    );
    assert_eq!(instance["id"], workload.as_str());
    assert_eq!(instance["application"]["name"], "shop");
    assert_eq!(instance["version"], "17");
    assert_eq!(instance["owner_user"], "shop_owner");
    assert_eq!(instance["user"], "shop_app");
    assert_eq!(instance["deployed"], false);
    assert_eq!(
        instance["backups"]["latest_base_backup_at"],
        "2026-12-01T18:54:32.227Z"
    );
    let (_, filtered) = call(
        &h.app,
        "GET",
        &format!("{base}/postgres?q=nothing"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(filtered["total"], 0, "{filtered}");
    let one = format!("{base}/postgres/{workload}");
    let (status, read) = call(&h.app, "GET", &one, Some(&h.admin), None).await;
    assert_eq!(status, StatusCode::OK, "{read}");
    assert_eq!(read["resource"], "db");
    let (status, _) = call(
        &h.app,
        "GET",
        &format!("{base}/postgres/nope"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Without a live deployment nothing runs the database.
    let (status, error) = call(
        &h.app,
        "POST",
        &format!("{one}/exports"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{error}");
    assert_eq!(error["error"], "not_deployed", "{error}");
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
    let deployment = AppDeployment {
        id: Uuid::new_v4(),
        tenant_id: h.tenant,
        application_id: app_id,
        environment: "production".into(),
        manifest: manifest.clone(),
        commit_sha: None,
        images: std::collections::BTreeMap::new(),
        releases: Vec::new(),
        services: Vec::new(),
        node_id: node,
        status: DeploymentStatus::Succeeded,
        message: None,
        created_by: None,
        created_at: now,
        updated_at: now,
    };
    h.store
        .create_app_deployment(&deployment, &[], AuditEntry::new(None, "test", "t"))
        .await
        .unwrap();
    let workload_spec = opngw_core::workload::Workload {
        id: workload.clone(),
        postgres_backup: true,
        ..opngw_core::workload::Workload::default()
    };
    h.store
        .assign(node, h.tenant, app_id, "production", &[workload_spec])
        .await
        .unwrap();

    // An export: queued, one at a time, handed to the instance's runner only.
    let (status, export) = call(
        &h.app,
        "POST",
        &format!("{one}/exports"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{export}");
    assert_eq!(export["status"], "pending");
    assert_eq!(export["kind"], "export");
    let (status, _) = call(
        &h.app,
        "POST",
        &format!("{one}/exports"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    let other = h
        .store
        .claim_postgres_jobs(Uuid::new_v4(), true)
        .await
        .unwrap();
    assert_eq!(other.len(), 0);
    let claimed = h.store.claim_postgres_jobs(node, false).await.unwrap();
    assert_eq!(claimed.len(), 1);
    assert!(
        claimed[0]
            .script
            .contains("pg_dump -U postgres -d shop -Fc")
    );
    assert_eq!(
        claimed[0].key(),
        format!("postgres/{workload}/exports/{}.dump", claimed[0].id)
    );
    // Taken once; again only after the runner restarted.
    assert_eq!(
        h.store
            .claim_postgres_jobs(node, false)
            .await
            .unwrap()
            .len(),
        0
    );
    assert_eq!(
        h.store.claim_postgres_jobs(node, true).await.unwrap().len(),
        1
    );
    let job = claimed[0].id;
    let (_, running) = call(
        &h.app,
        "GET",
        &format!("{one}/jobs/{job}"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(running["status"], "running", "{running}");
    assert_eq!(running["downloadable"], false);
    bucket
        .put(&claimed[0].key(), b"PGDMP-dump".to_vec())
        .await
        .unwrap();
    assert!(
        h.store
            .finish_postgres_job(node, job, None, Some(10))
            .await
            .unwrap()
    );
    assert!(
        !h.store
            .finish_postgres_job(node, job, None, Some(10))
            .await
            .unwrap()
    );
    let (_, done) = call(
        &h.app,
        "GET",
        &format!("{one}/jobs/{job}"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(done["status"], "succeeded", "{done}");
    assert_eq!(done["bytes"], 10);
    assert_eq!(done["downloadable"], true);
    assert!(done["expires_at"].is_string());
    let (status, headers, body) = raw(
        &h,
        "GET",
        &format!("{one}/exports/{job}/download"),
        Vec::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, b"PGDMP-dump");
    let disposition = headers[header::CONTENT_DISPOSITION].to_str().unwrap();
    assert!(
        disposition.starts_with("attachment; filename=\"shop-production-db-")
            && disposition.ends_with(".dump\""),
        "{disposition}"
    );

    // An import needs the resource name as confirmation; the upload is stored before it is queued.
    let (status, _, body) = raw(
        &h,
        "POST",
        &format!("{one}/imports?confirm=wrong"),
        b"SELECT 1;".to_vec(),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "{}",
        String::from_utf8_lossy(&body)
    );
    let (status, _, body) = raw(
        &h,
        "POST",
        &format!("{one}/imports?confirm=db&file_name=backup.sql"),
        b"CREATE TABLE t (x int);\n".to_vec(),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::CREATED,
        "{}",
        String::from_utf8_lossy(&body)
    );
    let import: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(import["format"], "sql");
    assert_eq!(import["bytes"], 24);
    assert_eq!(import["file_name"], "backup.sql");
    let id = import["id"].as_str().unwrap();
    let key = format!("postgres/{workload}/imports/{id}");
    assert_eq!(
        bucket.get(&key).await.unwrap().as_deref(),
        Some(&b"CREATE TABLE t (x int);\n"[..])
    );
    let (status, _, _) = raw(
        &h,
        "POST",
        &format!("{one}/imports?confirm=db"),
        b"PGDMP".to_vec(),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    let claimed = h.store.claim_postgres_jobs(node, false).await.unwrap();
    assert!(
        claimed[0]
            .script
            .contains("psql -X -q -v ON_ERROR_STOP=1 -U shop_owner -d opngw_import")
    );
    h.store
        .finish_postgres_job(node, claimed[0].id, Some("syntax error"), Some(0))
        .await
        .unwrap();

    // History, newest first; the instance shows its last export and import.
    let (_, jobs) = call(
        &h.app,
        "GET",
        &format!("{one}/jobs?limit=1"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(jobs["total"], 2, "{jobs}");
    assert_eq!(jobs["jobs"][0]["kind"], "import");
    assert_eq!(jobs["jobs"][0]["status"], "failed");
    assert_eq!(jobs["jobs"][0]["message"], "syntax error");
    let (_, read) = call(&h.app, "GET", &one, Some(&h.admin), None).await;
    assert_eq!(read["deployed"], true, "{read}");
    assert_eq!(read["last_export"]["status"], "succeeded", "{read}");
    assert_eq!(read["last_import"]["status"], "failed", "{read}");

    // Finished imports' files can go at once, exports' after seven days.
    let removable = h
        .store
        .removable_postgres_files(clock::now())
        .await
        .unwrap();
    assert_eq!(removable.len(), 1);
    assert_eq!(removable[0].kind, "import");
    let later = clock::now() + time::Duration::days(8);
    assert_eq!(
        h.store.removable_postgres_files(later).await.unwrap().len(),
        2
    );
    h.store
        .postgres_file_removed(removable[0].id)
        .await
        .unwrap();
    assert_eq!(
        h.store.removable_postgres_files(later).await.unwrap().len(),
        1
    );
    // Unclaimed and silent jobs fail.
    let (status, _) = call(
        &h.app,
        "POST",
        &format!("{one}/exports"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(
        h.store
            .fail_stale_postgres_jobs(later, later)
            .await
            .unwrap(),
        1
    );
    let (_, audit) = call(
        &h.app,
        "GET",
        &format!("{base}/audit"),
        Some(&h.admin),
        None,
    )
    .await;
    let text = audit.to_string();
    for action in [
        "application.postgres.export",
        "application.postgres.export.download",
        "application.postgres.import",
    ] {
        assert!(text.contains(&format!("\"{action}\"")), "{action}: {text}");
    }
}

#[tokio::test]
#[allow(clippy::too_many_lines)] // one scenario
async fn standalone_databases_are_created_reached_and_removed() {
    use opngw_control::store::{
        ContainerState, PostgresInstanceStore as _, Restart, RunnerStore as _,
    };

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    let h = harness_full(true, None, Some(endpoint.clone())).await;
    storage_node(h.store.clone(), listener).await;
    let base = format!("/api/v1/tenants/{}/postgres", h.tenant);

    // A runner is needed to place it.
    let (status, error) = call(
        &h.app,
        "POST",
        &base,
        Some(&h.admin),
        Some(json!({ "name": "shop" })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{error}");
    assert_eq!(error["error"], "no_runner");
    let (_, runner) = call(
        &h.app,
        "POST",
        "/api/v1/nodes",
        Some(&h.admin),
        Some(json!({ "name": "runner-1", "role": "runner" })),
    )
    .await;
    let node = Uuid::parse_str(runner["node"]["id"].as_str().unwrap()).unwrap();
    h.store
        .approve_node(node, AuditEntry::new(None, "test", "t"))
        .await
        .unwrap();

    for (input, code) in [
        (json!({ "name": "Shop" }), "invalid"),
        (json!({ "name": "postgres" }), "invalid"),
        (json!({ "name": "shop", "version": "15" }), "invalid"),
        (json!({ "name": "shop", "version": "17" }), "not_configured"),
    ] {
        let (_, error) = call(&h.app, "POST", &base, Some(&h.admin), Some(input.clone())).await;
        assert_eq!(error["error"], code, "{input}: {error}");
    }
    let (status, created) = call(
        &h.app,
        "POST",
        &base,
        Some(&h.admin),
        Some(json!({ "name": "shop", "owner": "bypass-rls" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    assert_eq!(created["kind"], "standalone");
    assert_eq!(created["application"], Value::Null);
    assert_eq!(created["environment"], Value::Null);
    assert_eq!(created["resource"], "shop");
    assert_eq!(created["version"], "18");
    assert_eq!(created["database"], "shop");
    assert_eq!(created["owner_user"], "shop_owner");
    assert_eq!(created["deployed"], true);
    // No public endpoint (ADR-0083); nothing binds it yet.
    assert_eq!(created["endpoint"], Value::Null, "{created}");
    assert_eq!(created["bindings"], json!([]));
    assert!(created["created_at"].is_string());
    let id = created["id"].as_str().unwrap().to_owned();
    assert!(id.starts_with("pg-"), "{id}");
    let (status, _) = call(
        &h.app,
        "POST",
        &base,
        Some(&h.admin),
        Some(json!({ "name": "shop" })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);

    // The runner gets the generated component as a workload of its own.
    let (_, workloads) = h.store.assignment(node).await.unwrap();
    let workload = workloads.iter().find(|w| w.id == id).unwrap();
    assert!(workload.postgres_backup && workload.publish);
    // Runners check every workload and refuse the whole assignment for one they cannot run.
    assert_eq!(workload.environment, "standalone");
    workload.check().unwrap();
    assert_eq!(workload.port, Some(5432));
    assert!(workload.image.ends_with(&"e".repeat(64)));
    assert!(workload.command[2].contains("CREATE ROLE shop_owner"));
    assert!(workload.command[2].contains("ALTER ROLE shop_owner BYPASSRLS"));
    assert_eq!(
        workload.secrets.keys().collect::<Vec<_>>(),
        ["PG_APP_PASSWORD", "PG_OWNER_PASSWORD", "POSTGRES_PASSWORD"]
    );

    let (version, _) = h.store.assignment(node).await.unwrap();
    h.store
        .report_containers(
            node,
            version,
            None,
            &[ContainerState {
                node_id: node,
                workload_id: id.clone(),
                replica: 0,
                state: "running".into(),
                fingerprint: workload.fingerprint(),
                address: Some("10.1.2.3:40000".into()),
                exit_code: None,
                message: None,
                restart: Some(Restart {
                    at: time::OffsetDateTime::from_unix_timestamp(1_796_700_000).unwrap(),
                    reason: "crashed".into(),
                    count: 2,
                    exit_code: Some(137),
                }),
                isolate_host: Some("t1~512".into()),
                heap: Some(opngw_control::store::Heap {
                    used_peak_bytes: 18 << 20,
                    limit_bytes: 20 << 20,
                }),
                updated_at: clock::now(),
            }],
        )
        .await
        .unwrap();
    // A restart the runner reported is kept with the container (ADR-0086 addendum 2026-12-08).
    let kept = h.store.standalone_containers(h.tenant).await.unwrap();
    let restart = kept[0].restart.as_ref().unwrap();
    assert_eq!(
        (
            restart.at.unix_timestamp(),
            restart.reason.as_str(),
            restart.count,
            restart.exit_code
        ),
        (1_796_700_000, "crashed", 2, Some(137))
    );
    assert_eq!(kept[0].isolate_host.as_deref(), Some("t1~512"));
    assert_eq!(kept[0].heap.map(|h| h.used_peak_bytes), Some(18 << 20));
    // A new restart is an event under the tenant, once: the same report again adds none.
    let restarted = || async {
        h.store
            .audit_records(
                opngw_control::store::AuditScope::Tenant(h.tenant),
                0,
                100,
                &opngw_control::store::AuditFilter {
                    action: Some("application.container.restarted".into()),
                    ..opngw_control::store::AuditFilter::default()
                },
            )
            .await
            .unwrap()
    };
    let events = restarted().await;
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].after.as_ref().unwrap()["exit_code"], 137);
    h.store
        .report_containers(node, version, None, &kept)
        .await
        .unwrap();
    assert_eq!(restarted().await.len(), 1);
    let one = format!("{base}/{id}");
    let (_, read) = call(&h.app, "GET", &one, Some(&h.admin), None).await;
    assert_eq!(read["state"], "running", "{read}");
    let (_, listed) = call(&h.app, "GET", &base, Some(&h.admin), None).await;
    assert_eq!(listed["instances"][0]["id"], id.as_str(), "{listed}");

    // Connection details with the passwords, audited.
    let (status, connection) = call(
        &h.app,
        "POST",
        &format!("{one}/connection"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{connection}");
    assert_eq!(connection["user"], "shop_app");
    assert_eq!(connection["password"].as_str().unwrap().len(), 32);
    assert_ne!(connection["password"], connection["owner_password"]);
    assert_eq!(connection["database"], "shop");
    assert_eq!(connection["host"], Value::Null);
    assert_eq!(connection["url"], Value::Null);

    // Exports work as for application databases.
    let (status, export) = call(
        &h.app,
        "POST",
        &format!("{one}/exports"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{export}");
    let claimed = h.store.claim_postgres_jobs(node, false).await.unwrap();
    assert_eq!(claimed.len(), 1);
    assert!(
        claimed[0]
            .script
            .contains("pg_dump -U postgres -d shop -Fc")
    );

    // No allow list anymore; restore.
    let (status, _) = call(
        &h.app,
        "PATCH",
        &one,
        Some(&h.admin),
        Some(json!({ "allow": [] })),
    )
    .await;
    assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED);
    let at = clock::format(clock::now() - time::Duration::minutes(5));
    let (status, _) = call(
        &h.app,
        "POST",
        &format!("{one}/restore"),
        Some(&h.admin),
        Some(json!({ "at": at })),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    let (_, workloads) = h.store.assignment(node).await.unwrap();
    assert!(
        workloads
            .iter()
            .any(|w| w.id == id && w.postgres_restore.is_some())
    );

    // An environment that binds it (ADR-0083): listed, routed by the gateways to the running
    // container, and the database cannot be removed meanwhile.
    {
        use opngw_control::store::{BindingStore as _, EnvironmentBinding};
        let manifest = format!(
            "version: 1\nname: web\nresources:\n  db: {{ kind: postgres, database: shop }}\n\
             components:\n  api:\n    kind: worker\n    image: ghcr.io/acme/api@sha256:{}\n",
            "a".repeat(64)
        );
        let (status, app) = call(
            &h.app,
            "POST",
            &format!("/api/v1/tenants/{}/applications", h.tenant),
            Some(&h.admin),
            Some(json!({ "manifest": manifest })),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{app}");
        let app_id = Uuid::parse_str(app["id"].as_str().unwrap()).unwrap();
        let instance_id = h
            .store
            .postgres_instance_by_workload(&id)
            .await
            .unwrap()
            .unwrap()
            .id;
        h.store
            .set_environment_bindings(
                (h.tenant, app_id, "production"),
                &[EnvironmentBinding {
                    name: "db".into(),
                    kind: "postgres".into(),
                    target: instance_id.to_string(),
                    address: None,
                    workload: None,
                }],
            )
            .await
            .unwrap();
        // Nothing of the environment runs yet: not bound, not routed.
        assert_eq!(h.store.binding_routes().await.unwrap(), Vec::new());
        let api = opngw_core::workload::Workload {
            id: "api-1".into(),
            ..opngw_core::workload::Workload::default()
        };
        h.store
            .assign(node, h.tenant, app_id, "production", &[api])
            .await
            .unwrap();
        let routes = h.store.binding_routes().await.unwrap();
        assert_eq!(routes.len(), 1, "{routes:?}");
        assert_eq!(routes[0].application, app_id);
        assert_eq!(routes[0].name, "db");
        assert_eq!(routes[0].targets, ["10.1.2.3:40000"]);
        // The runner's bindings proxy gets the environment with its identity and the database's
        // roles (ADR-0083).
        let (status, pki) = call(&h.app, "POST", "/api/v1/pki/setup", Some(&h.admin), None).await;
        assert!(status.is_success(), "{pki}");
        let bindings = opngw_control::runner::Bindings::new(
            "gateway:7443".into(),
            h.store.clone(),
            std::sync::Arc::new(opngw_pki::vault::Vault::from_key(&[9; 32]).unwrap()),
        );
        let set = bindings.set_for(h.store.as_ref(), node).await.unwrap();
        assert_eq!(set.gateway, "gateway:7443");
        assert!(set.ca_pem.contains("BEGIN CERTIFICATE"));
        assert_eq!(set.environments.len(), 1);
        let env = &set.environments[0];
        assert_eq!(env.environment, "production");
        assert!(env.key_pem.contains("PRIVATE KEY"));
        let (_, cert) = x509_parser::pem::parse_x509_pem(env.cert_pem.as_bytes()).unwrap();
        let cert = cert.parse_x509().unwrap();
        let san = format!(
            "{:?}",
            cert.subject_alternative_name().unwrap().unwrap().value
        );
        assert!(
            san.contains(&format!("spiffe://opngw/environment/{app_id}/production")),
            "{san}"
        );
        assert_eq!(env.bindings[0].name, "db");
        assert_eq!(env.bindings[0].database, "shop");
        assert_eq!(env.bindings[0].user, "shop_app");
        assert_eq!(
            env.bindings[0].password,
            connection["password"].as_str().unwrap()
        );
        // The identity is reused while it is fresh.
        let again = bindings.set_for(h.store.as_ref(), node).await.unwrap();
        assert_eq!(again.environments[0].cert_pem, env.cert_pem);
        let (_, read) = call(&h.app, "GET", &one, Some(&h.admin), None).await;
        assert_eq!(read["bindings"][0]["environment"], "production", "{read}");
        assert_eq!(read["bindings"][0]["resource"], "db");
        assert_eq!(read["bindings"][0]["application"]["name"], "web");
        let (status, error) = call(
            &h.app,
            "DELETE",
            &one,
            Some(&h.admin),
            Some(json!({ "confirm": "shop" })),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT, "{error}");
        assert_eq!(error["error"], "in_use");
        // SQLite bindings carry the database id and the environment's token for the SDK endpoint.
        let vault = opngw_pki::vault::Vault::from_key(&[9; 32]).unwrap();
        let sealed = opngw_control::hosting::seal_secret(
            &vault,
            app_id,
            "production",
            "cache-token",
            b"tok",
        )
        .unwrap();
        opngw_control::store::HostingStore::set_app_secret(
            h.store.as_ref(),
            app_id,
            "production",
            "cache-token",
            &sealed,
            opngw_control::audit::AuditEntry::new(None, "application.secret.generate", "test"),
        )
        .await
        .unwrap();
        let database = Uuid::now_v7().to_string();
        h.store
            .set_environment_bindings(
                (h.tenant, app_id, "production"),
                &[EnvironmentBinding {
                    name: "cache".into(),
                    kind: "sqlite".into(),
                    target: database.clone(),
                    address: Some("database:9100".into()),
                    workload: None,
                }],
            )
            .await
            .unwrap();
        let without = bindings.set_for(h.store.as_ref(), node).await.unwrap();
        assert_eq!(without.environments[0].bindings[0].token, "");
        let bindings = bindings.with_secrets(h.store.clone(), h.store.clone());
        let set = bindings.set_for(h.store.as_ref(), node).await.unwrap();
        let cache = &set.environments[0].bindings[0];
        assert_eq!(
            (cache.name.as_str(), cache.kind.as_str()),
            ("cache", "sqlite")
        );
        assert_eq!(cache.database_id, database);
        assert_eq!(cache.token, "tok");
        h.store
            .set_environment_bindings((h.tenant, app_id, "production"), &[])
            .await
            .unwrap();
    }

    // Removal needs the name.
    let (status, _) = call(
        &h.app,
        "DELETE",
        &one,
        Some(&h.admin),
        Some(json!({ "confirm": "nope" })),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    let (status, _) = call(
        &h.app,
        "DELETE",
        &one,
        Some(&h.admin),
        Some(json!({ "confirm": "shop" })),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (_, workloads) = h.store.assignment(node).await.unwrap();
    assert!(workloads.iter().all(|w| w.id != id));
    let (status, _) = call(&h.app, "GET", &one, Some(&h.admin), None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let (_, audit) = call(
        &h.app,
        "GET",
        &format!("/api/v1/tenants/{}/audit", h.tenant),
        Some(&h.admin),
        None,
    )
    .await;
    let text = audit.to_string();
    for action in [
        "postgres.create",
        "postgres.connection.reveal",
        "postgres.export",
        "postgres.restore",
        "postgres.delete",
    ] {
        assert!(text.contains(&format!("\"{action}\"")), "{action}: {text}");
    }
}

/// Reports replica 0 of a standalone database's container as the runner would.
async fn report(h: &Harness, node: Uuid, workload: &str, state: &str, fingerprint: &str) {
    use opngw_control::store::ContainerState;
    let (version, _) = h.store.assignment(node).await.unwrap();
    h.store
        .report_containers(
            node,
            version,
            None,
            &[ContainerState {
                node_id: node,
                workload_id: workload.to_owned(),
                replica: 0,
                state: state.into(),
                fingerprint: fingerprint.into(),
                address: Some("10.1.2.3:40000".into()),
                exit_code: None,
                message: (state == "failed").then(|| "the server crashed".to_owned()),
                restart: None,
                isolate_host: None,
                heap: None,
                updated_at: clock::now(),
            }],
        )
        .await
        .unwrap();
}

/// Moves an upgrade's switch back in time, as if the new container had run for a while.
async fn age_switch(h: &Harness, workload: &str) {
    use opngw_control::store::PostgresUpgradeStore as _;
    let mut upgrade = h
        .store
        .active_postgres_upgrades()
        .await
        .unwrap()
        .pop()
        .unwrap();
    assert_eq!(upgrade.workload_id, workload);
    upgrade.switched_at = Some(clock::now() - time::Duration::minutes(1));
    assert!(
        h.store
            .advance_postgres_upgrade(&upgrade, "switching", None)
            .await
            .unwrap()
    );
}

#[tokio::test]
#[allow(clippy::too_many_lines)] // one scenario
async fn standalone_databases_get_planned_minor_upgrades() {
    use opngw_control::store::PostgresInstanceStore as _;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    let h = harness_full(true, None, Some(endpoint)).await;
    storage_node(h.store.clone(), listener).await;
    let base = format!("/api/v1/tenants/{}/postgres", h.tenant);
    let (_, runner) = call(
        &h.app,
        "POST",
        "/api/v1/nodes",
        Some(&h.admin),
        Some(json!({ "name": "runner-1", "role": "runner" })),
    )
    .await;
    let node = Uuid::parse_str(runner["node"]["id"].as_str().unwrap()).unwrap();
    h.store
        .approve_node(node, AuditEntry::new(None, "test", "t"))
        .await
        .unwrap();
    let (status, created) = call(
        &h.app,
        "POST",
        &base,
        Some(&h.admin),
        Some(json!({ "name": "shop" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let id = created["id"].as_str().unwrap().to_owned();
    let upgrades = format!("{base}/{id}/upgrades");

    // Created with the configured image: nothing to upgrade.
    let (status, view) = call(&h.app, "GET", &upgrades, Some(&h.admin), None).await;
    assert_eq!(status, StatusCode::OK, "{view}");
    assert_eq!(view["upgrade_available"], false, "{view}");
    let configured = view["configured_image"].as_str().unwrap().to_owned();
    let (status, error) = call(
        &h.app,
        "POST",
        &upgrades,
        Some(&h.admin),
        Some(json!({ "confirm": "shop" })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(error["error"], "current");

    // The installation was updated since: the database runs an older image.
    let old = format!(
        "docker.io/library/postgres:18-alpine@sha256:{}",
        "0".repeat(64)
    );
    let mut instance = h
        .store
        .postgres_instance_by_workload(&id)
        .await
        .unwrap()
        .unwrap();
    instance.spec.image.clone_from(&old);
    h.store
        .update_postgres_instance(&instance, AuditEntry::new(None, "test", "t"))
        .await
        .unwrap();
    let old_fingerprint = instance.spec.fingerprint();
    report(&h, node, &id, "running", &old_fingerprint).await;
    let (_, view) = call(&h.app, "GET", &upgrades, Some(&h.admin), None).await;
    assert_eq!(view["current_image"], old.as_str());
    assert_eq!(view["upgrade_available"], true);

    for (input, status) in [
        (
            json!({ "confirm": "other" }),
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (
            json!({ "confirm": "shop", "at": "2099-01-01T00:00:00Z" }),
            StatusCode::BAD_REQUEST,
        ),
    ] {
        let (got, body) = call(&h.app, "POST", &upgrades, Some(&h.admin), Some(input)).await;
        assert_eq!(got, status, "{body}");
    }
    let (status, planned) = call(
        &h.app,
        "POST",
        &upgrades,
        Some(&h.admin),
        Some(json!({ "confirm": "shop" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{planned}");
    assert_eq!(planned["status"], "scheduled");
    assert_eq!(planned["to_image"], configured.as_str());
    let (status, _) = call(
        &h.app,
        "POST",
        &upgrades,
        Some(&h.admin),
        Some(json!({ "confirm": "shop" })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);

    // First an export; the image does not change before it succeeded.
    opngw_control::postgres_upgrade::advance(&h.state).await;
    let (_, view) = call(&h.app, "GET", &upgrades, Some(&h.admin), None).await;
    assert_eq!(view["upgrades"][0]["status"], "backing_up", "{view}");
    let job = Uuid::parse_str(view["upgrades"][0]["backup_job"].as_str().unwrap()).unwrap();
    let claimed = h.store.claim_postgres_jobs(node, false).await.unwrap();
    assert_eq!(claimed[0].id, job);
    assert_eq!(claimed[0].kind, "export");
    opngw_control::postgres_upgrade::advance(&h.state).await;
    let (_, workloads) = h.store.assignment(node).await.unwrap();
    assert_eq!(workloads.iter().find(|w| w.id == id).unwrap().image, old);
    h.store
        .finish_postgres_job(node, job, None, Some(10))
        .await
        .unwrap();

    // Then the new image on the same volume; it runs, so the upgrade succeeded.
    opngw_control::postgres_upgrade::advance(&h.state).await;
    let (_, workloads) = h.store.assignment(node).await.unwrap();
    let new = workloads.iter().find(|w| w.id == id).unwrap().clone();
    assert_eq!(new.image, configured);
    assert_eq!(new.volumes, instance.spec.volumes);
    report(&h, node, &id, "running", &new.fingerprint()).await;
    opngw_control::postgres_upgrade::advance(&h.state).await;
    let (_, view) = call(&h.app, "GET", &upgrades, Some(&h.admin), None).await;
    assert_eq!(
        view["upgrades"][0]["status"], "switching",
        "settles first: {view}"
    );
    age_switch(&h, &id).await;
    opngw_control::postgres_upgrade::advance(&h.state).await;
    let (_, view) = call(&h.app, "GET", &upgrades, Some(&h.admin), None).await;
    assert_eq!(view["upgrades"][0]["status"], "succeeded", "{view}");
    assert_eq!(view["current_image"], configured.as_str());
    assert_eq!(view["upgrade_available"], false);

    // A new image that does not start is rolled back.
    let mut instance = h
        .store
        .postgres_instance_by_workload(&id)
        .await
        .unwrap()
        .unwrap();
    instance.spec.image.clone_from(&old);
    h.store
        .update_postgres_instance(&instance, AuditEntry::new(None, "test", "t"))
        .await
        .unwrap();
    report(&h, node, &id, "running", &instance.spec.fingerprint()).await;
    let (status, _) = call(
        &h.app,
        "POST",
        &upgrades,
        Some(&h.admin),
        Some(json!({ "confirm": "shop" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    opngw_control::postgres_upgrade::advance(&h.state).await;
    let job = h.store.claim_postgres_jobs(node, false).await.unwrap()[0].id;
    h.store
        .finish_postgres_job(node, job, None, Some(10))
        .await
        .unwrap();
    opngw_control::postgres_upgrade::advance(&h.state).await;
    let (_, workloads) = h.store.assignment(node).await.unwrap();
    let new = workloads.iter().find(|w| w.id == id).unwrap().clone();
    report(&h, node, &id, "failed", &new.fingerprint()).await;
    opngw_control::postgres_upgrade::advance(&h.state).await;
    let (_, view) = call(&h.app, "GET", &upgrades, Some(&h.admin), None).await;
    assert_eq!(view["upgrades"][0]["status"], "rolled_back", "{view}");
    assert!(
        view["upgrades"][0]["message"]
            .as_str()
            .unwrap()
            .contains("the server crashed"),
        "{view}"
    );
    let (_, workloads) = h.store.assignment(node).await.unwrap();
    assert_eq!(workloads.iter().find(|w| w.id == id).unwrap().image, old);

    // A planned upgrade can be cancelled before it starts.
    let (_, planned) = call(
        &h.app,
        "POST",
        &upgrades,
        Some(&h.admin),
        Some(json!({ "confirm": "shop", "at": crate_time_in_a_day() })),
    )
    .await;
    let cancel = format!("{upgrades}/{}", planned["id"].as_str().unwrap());
    let (status, _) = call(&h.app, "DELETE", &cancel, Some(&h.admin), None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (_, view) = call(&h.app, "GET", &upgrades, Some(&h.admin), None).await;
    assert_eq!(view["upgrades"][0]["status"], "cancelled");
}

fn crate_time_in_a_day() -> String {
    clock::format(clock::now() + time::Duration::days(1))
}

/// Waits up to 30 s (the hosting loop steps every 2 s) for `attempt` to succeed.
async fn until<T, F, Fut>(mut attempt: F) -> T
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<T, String>>,
{
    let mut last = String::new();
    for _ in 0..300 {
        match attempt().await {
            Ok(value) => return value,
            Err(error) => last = error,
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    panic!("{last}");
}

/// Reports these containers of a runner (every one it runs), healthy or running.
async fn report_all(h: &Harness, node: Uuid, containers: &[(&str, &str, &str)]) {
    use opngw_control::store::ContainerState;
    let (version, _) = h.store.assignment(node).await.unwrap();
    let containers: Vec<ContainerState> = containers
        .iter()
        .map(|(workload, state, fingerprint)| ContainerState {
            node_id: node,
            workload_id: (*workload).to_owned(),
            replica: 0,
            state: (*state).to_owned(),
            fingerprint: (*fingerprint).to_owned(),
            address: None,
            exit_code: None,
            message: None,
            restart: None,
            isolate_host: None,
            heap: None,
            updated_at: clock::now(),
        })
        .collect();
    h.store
        .report_containers(node, version, None, &containers)
        .await
        .unwrap();
}

/// ADR-0120: a preview's PostgreSQL instance starts alone, gets the base's schema through an
/// export of the base and an import into the branch, and only then is the preview rolled out;
/// removing the preview drops the branch first, then the environment and its backups go.
#[tokio::test]
#[allow(clippy::too_many_lines)] // one scenario
async fn previews_branch_their_postgres_instances() {
    const RETIRED: &str = "the preview is removed; its instance's backups are deleted next";
    use opngw_control::storage::BackupBucket;
    use opngw_control::store::{BranchStore as _, DatabaseStore as _, RetiredVolumeStore as _};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    let h = harness_full(true, None, Some(endpoint.clone())).await;
    storage_node(h.store.clone(), listener).await;
    let bucket = backup_bucket(&h, &endpoint, BackupBucket::Postgres).await;
    let base = format!("/api/v1/tenants/{}", h.tenant);
    let manifest = format!(
        "version: 1\nname: shop\nenvironments:\n  production: {{}}\n  preview:\n    \
         pull_requests: true\nresources:\n  db: {{ kind: postgres }}\ncomponents:\n  api:\n    \
         kind: worker\n    image: ghcr.io/acme/api@sha256:{}\n    depends_on: [db]\n",
        "a".repeat(64)
    );
    let (status, app) = call(
        &h.app,
        "POST",
        &format!("{base}/applications"),
        Some(&h.admin),
        Some(json!({ "manifest": manifest })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{app}");
    let app_id = Uuid::parse_str(app["id"].as_str().unwrap()).unwrap();
    let hex = app_id.simple().to_string();
    let workload = |env: &str| format!("{}-{env}-db", &hex[hex.len() - 12..]);
    let (production, preview) = (workload("production"), workload("preview-pr-3"));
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
    // Production runs its instance.
    let instance = opngw_core::workload::Workload {
        id: production.clone(),
        component: "db".into(),
        postgres_backup: true,
        ..opngw_core::workload::Workload::default()
    };
    let now = clock::now();
    h.store
        .create_app_deployment(
            &AppDeployment {
                id: Uuid::new_v4(),
                tenant_id: h.tenant,
                application_id: app_id,
                environment: "production".into(),
                manifest: manifest.clone(),
                commit_sha: None,
                images: std::collections::BTreeMap::new(),
                releases: Vec::new(),
                services: vec![instance.clone()],
                node_id: node,
                status: DeploymentStatus::Succeeded,
                message: None,
                created_by: None,
                created_at: now,
                updated_at: now,
            },
            &[],
            AuditEntry::new(None, "test", "t"),
        )
        .await
        .unwrap();
    h.store
        .assign(
            node,
            h.tenant,
            app_id,
            "production",
            std::slice::from_ref(&instance),
        )
        .await
        .unwrap();
    let production_print = instance.fingerprint();
    report_all(&h, node, &[(&production, "healthy", &production_print)]).await;
    let (_stop, stop) = tokio::sync::watch::channel(false);
    tokio::spawn(opngw_control::hosting::run(Arc::clone(&h.state), stop));

    // The preview: its instance starts alone.
    let previews = format!("{base}/applications/{app_id}/previews/3");
    let (status, deployment) = call(
        &h.app,
        "PUT",
        &previews,
        Some(&h.admin),
        Some(json!({ "branch": "feature" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{deployment}");
    let deployment_path = format!(
        "{base}/applications/{app_id}/deployments/{}",
        deployment["id"].as_str().unwrap()
    );
    let started = until(|| async {
        let (_, assigned) = h.store.assignment(node).await.map_err(|e| e.to_string())?;
        let ids: Vec<&str> = assigned.iter().map(|w| w.id.as_str()).collect();
        match assigned.iter().find(|w| w.id == preview) {
            Some(w) if assigned.len() == 2 => Ok(w.clone()),
            _ => Err(format!("assigned: {ids:?}")),
        }
    })
    .await;
    let preview_print = started.fingerprint();
    report_all(
        &h,
        node,
        &[
            (&production, "healthy", &production_print),
            (&preview, "healthy", &preview_print),
        ],
    )
    .await;

    // The base is exported (the schema and the migration history only, by default) ...
    let export = until(|| async {
        let jobs = h
            .store
            .claim_postgres_jobs(node, false)
            .await
            .map_err(|e| e.to_string())?;
        jobs.into_iter()
            .next()
            .ok_or_else(|| "no export yet".to_owned())
    })
    .await;
    assert_eq!(export.workload_id, production);
    assert_eq!(export.kind, "export");
    assert!(
        export.script.contains("--exclude-table-data=$table")
            && export.script.contains("'_prisma_migrations'"),
        "{}",
        export.script
    );
    let (_, waiting) = call(&h.app, "GET", &deployment_path, Some(&h.admin), None).await;
    assert_eq!(waiting["status"], "pending", "{waiting}");
    bucket
        .put(&export.key(), b"PGDMP-branch".to_vec())
        .await
        .unwrap();
    assert!(
        h.store
            .finish_postgres_job(node, export.id, None, Some(12))
            .await
            .unwrap()
    );
    // ... and imported into the branch; the export's file goes.
    let import = until(|| async {
        let jobs = h
            .store
            .claim_postgres_jobs(node, false)
            .await
            .map_err(|e| e.to_string())?;
        jobs.into_iter()
            .next()
            .ok_or_else(|| "no import yet".to_owned())
    })
    .await;
    assert_eq!(import.workload_id, preview);
    assert_eq!(import.kind, "import");
    assert!(
        import
            .script
            .contains("pg_restore -U shop_owner -d opngw_import")
    );
    assert_eq!(
        bucket.get(&import.key()).await.unwrap().as_deref(),
        Some(&b"PGDMP-branch"[..])
    );
    assert_eq!(bucket.get(&export.key()).await.unwrap(), None);
    assert!(
        h.store
            .finish_postgres_job(node, import.id, None, None)
            .await
            .unwrap()
    );

    // Then the preview rolls out on its branch.
    let services = until(|| async {
        let (_, assigned) = h.store.assignment(node).await.map_err(|e| e.to_string())?;
        if assigned.iter().any(|w| w.component == "api") {
            Ok(assigned)
        } else {
            Err("not rolled out yet".to_owned())
        }
    })
    .await;
    let prints: Vec<(String, String)> = services
        .iter()
        .map(|w| (w.id.clone(), w.fingerprint()))
        .collect();
    let mut reported: Vec<(&str, &str, &str)> = prints
        .iter()
        .map(|(id, print)| {
            (
                id.as_str(),
                if id == &preview || id == &production {
                    "healthy"
                } else {
                    "running"
                },
                print.as_str(),
            )
        })
        .collect();
    if !reported.iter().any(|(id, _, _)| *id == production) {
        reported.push((&production, "healthy", &production_print));
    }
    report_all(&h, node, &reported).await;
    until(|| async {
        let (_, d) = call(&h.app, "GET", &deployment_path, Some(&h.admin), None).await;
        (d["status"] == "succeeded")
            .then_some(())
            .ok_or_else(|| format!("{d}"))
    })
    .await;
    let environments = format!("{base}/applications/{app_id}/environments");
    let (_, listed) = call(&h.app, "GET", &environments, Some(&h.admin), None).await;
    let view = listed
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["name"] == "preview-pr-3")
        .unwrap()
        .clone();
    let branch = &view["databases"][0];
    assert_eq!(branch["resource"], "db", "{view}");
    assert_eq!(branch["kind"], "postgres");
    assert_eq!(branch["mode"], "schema");
    assert_eq!(branch["status"], "ready");
    assert_eq!(branch["source_environment"], "production");
    assert_eq!(branch["bytes"], 12);
    assert!(branch["branched_at"].is_string(), "{view}");
    // The branch is listed with the instances (editor, exports) while the preview is open.
    let (_, page) = call(
        &h.app,
        "GET",
        &format!("{base}/postgres"),
        Some(&h.admin),
        None,
    )
    .await;
    assert!(
        page["instances"]
            .as_array()
            .unwrap()
            .iter()
            .any(|i| i["id"] == preview.as_str() && i["environment"] == "preview-pr-3"),
        "{page}"
    );

    // Removal: the branch is dropped before the environment goes, then its backups.
    let backup_key =
        format!("postgres/{preview}/base/1796151272227-000000010000000000000002.tar.gz");
    bucket.put(&backup_key, b"rows".to_vec()).await.unwrap();
    let production_key =
        format!("postgres/{production}/base/1796151272227-000000010000000000000002.tar.gz");
    bucket.put(&production_key, b"base".to_vec()).await.unwrap();
    let (status, _) = call(&h.app, "DELETE", &previews, Some(&h.admin), None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (_, listed) = call(&h.app, "GET", &environments, Some(&h.admin), None).await;
    let view = listed
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["name"] == "preview-pr-3")
        .unwrap_or_else(|| panic!("the preview waits for its drop: {listed}"))
        .clone();
    assert_eq!(view["databases"][0]["status"], "removing", "{view}");
    let drop = until(|| async {
        let jobs = h
            .store
            .claim_postgres_jobs(node, false)
            .await
            .map_err(|e| e.to_string())?;
        jobs.into_iter()
            .next()
            .ok_or_else(|| "no drop yet".to_owned())
    })
    .await;
    assert_eq!(drop.workload_id, preview);
    assert_eq!(drop.kind, "drop");
    assert!(
        drop.script
            .contains("DROP DATABASE IF EXISTS shop WITH (FORCE)")
    );
    assert!(
        h.store
            .finish_postgres_job(node, drop.id, None, None)
            .await
            .unwrap()
    );
    until(|| async {
        let (_, listed) = call(&h.app, "GET", &environments, Some(&h.admin), None).await;
        let gone = !listed
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["name"] == "preview-pr-3");
        let (_, assigned) = h.store.assignment(node).await.map_err(|e| e.to_string())?;
        // The hosting loop may still be inside `retire`, which marks the branch records last
        // (with `branches::RETIRED`, private): only then does the grace period of their
        // backups start.
        let branches = h
            .store
            .app_branches(app_id)
            .await
            .map_err(|e| e.to_string())?;
        let preview_branches: Vec<_> = branches
            .iter()
            .filter(|b| b.environment == "preview-pr-3")
            .collect();
        let retired = !preview_branches.is_empty()
            && preview_branches
                .iter()
                .all(|b| b.message.as_deref() == Some(RETIRED));
        (gone && retired && !assigned.iter().any(|w| w.id == preview))
            .then_some(())
            .ok_or_else(|| format!("{listed} {branches:?}"))
    })
    .await;
    // The instance's volume is retired but held while its backups exist (ADR-0120 addendum).
    let retired = h.store.retired_of(app_id, "preview-pr-3").await.unwrap();
    assert!(
        retired.iter().any(|r| r.kind == "volume"
            && r.name.contains("-preview-pr-3-")
            && r.released_at.is_none()),
        "{retired:?}"
    );
    let (held, _) = h.store.retired_on(node).await.unwrap();
    assert!(held.is_empty(), "{held:?}");
    // The branch instance's backups go after a grace period; production's stay.
    opngw_control::branches::maintain_at(&h.state, clock::now() + time::Duration::minutes(3))
        .await
        .unwrap();
    assert_eq!(bucket.get(&backup_key).await.unwrap(), None);
    assert!(bucket.get(&production_key).await.unwrap().is_some());
    assert_eq!(h.store.app_branches(app_id).await.unwrap().len(), 0);
    assert!(h.store.database_state().await.unwrap().branches.is_empty());
    // Then the runner may remove the volume; production's is never retired.
    let (released, _) = h.store.retired_on(node).await.unwrap();
    assert!(
        !released.is_empty() && released.iter().all(|v| v.contains("-preview-pr-3-")),
        "{released:?}"
    );
    assert_eq!(
        h.store
            .retired_of(app_id, "production")
            .await
            .unwrap()
            .len(),
        0
    );
    // A preview opened again with the same number keeps its volumes while it runs.
    h.store
        .assign(
            node,
            h.tenant,
            app_id,
            "preview-pr-3",
            std::slice::from_ref(&started),
        )
        .await
        .unwrap();
    assert_eq!(
        h.store
            .retired_of(app_id, "preview-pr-3")
            .await
            .unwrap()
            .len(),
        0
    );
}

/// ADR-0120 addendum: a preview gets its own buckets (one copied server side from the base, one
/// empty) with its own keys, and its own empty user directory with a client for its hosts; writes
/// in the preview leave the base alone, and removing the preview deletes the buckets, their
/// objects' bucket records, the keys and the directory, never the base's.
#[tokio::test]
#[allow(clippy::too_many_lines)] // one scenario
async fn previews_get_their_own_buckets_and_sign_in() {
    use opngw_control::store::{BranchStore as _, StorageStore as _};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    let h = harness_storage(endpoint.clone()).await;
    let held = storage_node_held(h.store.clone(), listener).await;
    let base = format!("/api/v1/tenants/{}", h.tenant);
    let manifest = format!(
        "version: 1\nname: shop\nenvironments:\n  production: {{}}\n  preview:\n    \
         pull_requests: true\nresources:\n  files: {{ kind: bucket, branch: copy }}\n  \
         uploads: {{ kind: bucket }}\n  auth: {{ kind: oidc, directory: Shop, domain: \
         id.shop.example }}\ncomponents:\n  web:\n    kind: application\n    image: \
         ghcr.io/acme/web@sha256:{}\n    port: 3000\n    routes:\n      - {{ host: \
         shop.example, access: {{ public: true }} }}\n",
        "a".repeat(64)
    );
    let (status, runner) = call(
        &h.app,
        "POST",
        "/api/v1/nodes",
        Some(&h.admin),
        Some(json!({ "name": "runner-1", "role": "runner" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{runner}");
    // Buckets need a storage node (ADR-0166 §4).
    let (status, _) = call(
        &h.app,
        "POST",
        "/api/v1/nodes",
        Some(&h.admin),
        Some(json!({ "name": "storage-1", "role": "storage" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, app) = call(
        &h.app,
        "POST",
        &format!("{base}/applications"),
        Some(&h.admin),
        Some(json!({ "manifest": manifest })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{app}");
    let app_id = Uuid::parse_str(app["id"].as_str().unwrap()).unwrap();
    let (status, deployed) = call(
        &h.app,
        "POST",
        &format!("{base}/applications/{app_id}/deployments"),
        Some(&h.admin),
        Some(json!({ "environment": "production" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{deployed}");
    let bucket_of = |env: &'static str, resource: &'static str| {
        let store = Arc::clone(&h.store);
        async move {
            store
                .app_bucket(app_id, env, resource)
                .await
                .unwrap()
                .unwrap()
        }
    };
    let production_files = bucket_of("production", "files").await;
    let objects = |bucket: String| {
        let base = base.clone();
        let h = &h;
        async move {
            let (_, page) = call(
                &h.app,
                "GET",
                &format!("{base}/storage/buckets/{bucket}/objects?prefix=docs/"),
                Some(&h.admin),
                None,
            )
            .await;
            let mut keys: Vec<String> = page["objects"]
                .as_array()
                .cloned()
                .unwrap_or_default()
                .iter()
                .map(|o| o["key"].as_str().unwrap_or_default().to_owned())
                .collect();
            keys.sort();
            keys
        }
    };
    for key in ["docs/a.txt", "docs/b.txt", "docs/c.txt"] {
        let (status, _, body) = eventually(|| async {
            let answer = raw(
                &h,
                "PUT",
                &format!(
                    "{base}/storage/buckets/{}/object?key={key}",
                    production_files.bucket
                ),
                format!("content of {key}").into_bytes(),
            )
            .await;
            if answer.0 == StatusCode::CREATED {
                Ok(answer)
            } else {
                Err(format!(
                    "{}: {}",
                    answer.0,
                    String::from_utf8_lossy(&answer.2)
                ))
            }
        })
        .await;
        assert_eq!(
            status,
            StatusCode::CREATED,
            "{}",
            String::from_utf8_lossy(&body)
        );
    }
    let (_stop, stop) = tokio::sync::watch::channel(false);
    tokio::spawn(opngw_control::hosting::run(Arc::clone(&h.state), stop));
    // The storage node lags behind: it has not received the preview's buckets when the copy
    // would start. The branch waits for them instead of failing on NoSuchBucket.
    held.store(true, std::sync::atomic::Ordering::SeqCst);

    // The preview: its buckets and its directory are its own.
    let previews = format!("{base}/applications/{app_id}/previews/5");
    let (status, deployment) = call(
        &h.app,
        "PUT",
        &previews,
        Some(&h.admin),
        Some(json!({ "branch": "feature" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{deployment}");
    let environments = format!("{base}/applications/{app_id}/environments");
    let waiting = until(|| async {
        let (_, listed) = call(&h.app, "GET", &environments, Some(&h.admin), None).await;
        let files = listed
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["name"] == "preview-pr-5")
            .and_then(|e| e["resources"].as_array())
            .and_then(|r| r.iter().find(|r| r["resource"] == "files"))
            .cloned()
            .ok_or_else(|| format!("{listed}"))?;
        (files["message"] == opngw_control::branches::WAITING_FOR_STORAGE_NODE)
            .then_some(files.clone())
            .ok_or_else(|| format!("{files}"))
    })
    .await;
    assert_ne!(waiting["status"], "failed", "{waiting}");
    held.store(false, std::sync::atomic::Ordering::SeqCst);
    let view = until(|| async {
        let (_, listed) = call(&h.app, "GET", &environments, Some(&h.admin), None).await;
        let view = listed
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["name"] == "preview-pr-5")
            .cloned()
            .ok_or_else(|| format!("{listed}"))?;
        let ready = view["resources"]
            .as_array()
            .is_some_and(|r| r.len() == 3 && r.iter().all(|b| b["status"] == "ready"));
        ready
            .then_some(view.clone())
            .ok_or_else(|| format!("{view}"))
    })
    .await;
    assert!(view["databases"].as_array().unwrap().is_empty(), "{view}");
    let resource = |name: &str| {
        view["resources"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["resource"] == name)
            .unwrap()
            .clone()
    };
    let (files, uploads, auth) = (resource("files"), resource("uploads"), resource("auth"));
    assert_eq!(files["kind"], "bucket");
    assert_eq!(files["mode"], "copy");
    assert_eq!(files["bytes"], 3 * "content of docs/a.txt".len());
    assert!(files["branched_at"].is_string(), "{files}");
    assert_eq!(uploads["mode"], "empty");
    assert_eq!(auth["kind"], "oidc");
    assert_eq!(auth["mode"], "empty");
    let preview_files = bucket_of("preview-pr-5", "files").await;
    let preview_uploads = bucket_of("preview-pr-5", "uploads").await;
    assert_eq!(files["target"], preview_files.bucket.as_str());
    assert_ne!(preview_files.bucket, production_files.bucket);
    assert_ne!(preview_files.key_id, production_files.key_id);
    assert_eq!(
        objects(preview_files.bucket.clone()).await,
        objects(production_files.bucket.clone()).await
    );
    assert_eq!(objects(preview_files.bucket.clone()).await.len(), 3);
    assert_eq!(objects(preview_uploads.bucket.clone()).await.len(), 0);
    // Writes in the preview leave the base alone.
    let (status, ..) = raw(
        &h,
        "PUT",
        &format!(
            "{base}/storage/buckets/{}/object?key=docs/preview.txt",
            preview_files.bucket
        ),
        b"preview only".to_vec(),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(objects(production_files.bucket.clone()).await.len(), 3);

    // Sign-in: an own directory next to the base's, a client for the preview's hosts.
    let realms = format!("{base}/realms");
    let (_, list) = call(&h.app, "GET", &realms, Some(&h.admin), None).await;
    let list = list.as_array().unwrap().clone();
    assert_eq!(list.len(), 2, "{list:?}");
    let base_directory = list.iter().find(|r| r["name"] == "Shop").unwrap();
    let own = list.iter().find(|r| r["name"] == "Shop-shop-pr-5").unwrap();
    assert_eq!(own["domain"], "pr-5-shop-id.shop.example");
    assert_eq!(auth["target"], own["id"]);
    let clients = |realm: &serde_json::Value| {
        let realms = realms.clone();
        let id = realm["id"].as_str().unwrap().to_owned();
        let h = &h;
        async move {
            call(
                &h.app,
                "GET",
                &format!("{realms}/{id}/clients"),
                Some(&h.admin),
                None,
            )
            .await
            .1
        }
    };
    let preview_clients = clients(own).await;
    assert_eq!(
        preview_clients[0]["redirect_uris"],
        json!(["https://pr-5-shop.example/auth/callback"]),
        "{preview_clients}"
    );
    assert_eq!(preview_clients[0]["name"], "shop #5");
    let base_clients = clients(base_directory).await;
    assert_eq!(base_clients.as_array().unwrap().len(), 1);
    assert_eq!(
        base_clients[0]["redirect_uris"],
        json!(["https://shop.example/auth/callback"])
    );

    // Removal: the preview's buckets, keys and directory go; the base's stay.
    let (status, _) = call(&h.app, "DELETE", &previews, Some(&h.admin), None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (_, listed) = call(&h.app, "GET", &environments, Some(&h.admin), None).await;
    assert!(
        !listed
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["name"] == "preview-pr-5"),
        "{listed}"
    );
    let state = h.store.storage_state().await.unwrap();
    let names: Vec<&str> = state.buckets.iter().map(|b| b.name.as_str()).collect();
    assert!(!names.contains(&preview_files.bucket.as_str()), "{names:?}");
    assert!(
        !names.contains(&preview_uploads.bucket.as_str()),
        "{names:?}"
    );
    assert!(
        names.contains(&production_files.bucket.as_str()),
        "{names:?}"
    );
    let keys: Vec<&str> = state.keys.iter().map(|k| k.id.as_str()).collect();
    assert!(
        !keys.contains(&preview_files.key_id.as_deref().unwrap()),
        "{keys:?}"
    );
    assert!(
        keys.contains(&production_files.key_id.as_deref().unwrap()),
        "{keys:?}"
    );
    let (_, list) = call(&h.app, "GET", &realms, Some(&h.admin), None).await;
    assert_eq!(list.as_array().unwrap().len(), 1, "{list}");
    assert_eq!(list[0]["name"], "Shop");
    assert_eq!(clients(base_directory).await.as_array().unwrap().len(), 1);
    assert_eq!(h.store.app_branches(app_id).await.unwrap().len(), 0);
    // The storage node lets go of the bucket: its objects are gone with it.
    eventually(|| async {
        let (status, ..) = raw(
            &h,
            "GET",
            &format!("{base}/storage/buckets/{}/objects", preview_files.bucket),
            Vec::new(),
        )
        .await;
        (status == StatusCode::NOT_FOUND)
            .then_some(())
            .ok_or_else(|| format!("{status}"))
    })
    .await;
}

/// ADR-0120 addendum 2026-12-06: a manual branch of an application's PostgreSQL instance is a
/// standalone database named after it, filled by an export of the base and an import that keeps
/// the base's roles for its policies; removing it removes that database.
#[tokio::test]
#[allow(clippy::too_many_lines)] // one scenario
async fn postgres_instances_get_manual_branches() {
    use opngw_control::storage::BackupBucket;
    use opngw_control::store::BranchStore as _;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    let h = harness_full(true, None, Some(endpoint.clone())).await;
    storage_node(h.store.clone(), listener).await;
    let bucket = backup_bucket(&h, &endpoint, BackupBucket::Postgres).await;
    let base = format!("/api/v1/tenants/{}", h.tenant);
    let manifest = format!(
        "version: 1\nname: shop\nenvironments:\n  production: {{}}\nresources:\n  db: {{ kind: postgres }}\n\
         components:\n  api:\n    kind: worker\n    image: ghcr.io/acme/api@sha256:{}\n    depends_on: [db]\n",
        "a".repeat(64)
    );
    let (status, app) = call(
        &h.app,
        "POST",
        &format!("{base}/applications"),
        Some(&h.admin),
        Some(json!({ "manifest": manifest })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{app}");
    let app_id = Uuid::parse_str(app["id"].as_str().unwrap()).unwrap();
    let hex = app_id.simple().to_string();
    let production = format!("{}-production-db", &hex[hex.len() - 12..]);
    let (_, runner) = call(
        &h.app,
        "POST",
        "/api/v1/nodes",
        Some(&h.admin),
        Some(json!({ "name": "runner-1", "role": "runner" })),
    )
    .await;
    let node = Uuid::parse_str(runner["node"]["id"].as_str().unwrap()).unwrap();
    h.store
        .approve_node(node, AuditEntry::new(None, "test", "t"))
        .await
        .unwrap();
    let instance = opngw_core::workload::Workload {
        id: production.clone(),
        component: "db".into(),
        postgres_backup: true,
        ..opngw_core::workload::Workload::default()
    };
    let now = clock::now();
    h.store
        .create_app_deployment(
            &AppDeployment {
                id: Uuid::new_v4(),
                tenant_id: h.tenant,
                application_id: app_id,
                environment: "production".into(),
                manifest: manifest.clone(),
                commit_sha: None,
                images: std::collections::BTreeMap::new(),
                releases: Vec::new(),
                services: vec![instance.clone()],
                node_id: node,
                status: DeploymentStatus::Succeeded,
                message: None,
                created_by: None,
                created_at: now,
                updated_at: now,
            },
            &[],
            AuditEntry::new(None, "test", "t"),
        )
        .await
        .unwrap();
    h.store
        .assign(
            node,
            h.tenant,
            app_id,
            "production",
            std::slice::from_ref(&instance),
        )
        .await
        .unwrap();
    let production_print = instance.fingerprint();
    report_all(&h, node, &[(&production, "healthy", &production_print)]).await;

    let branches = format!("{base}/postgres/{production}/branches");
    let (status, listed) = call(&h.app, "GET", &branches, Some(&h.admin), None).await;
    assert_eq!(status, StatusCode::OK, "{listed}");
    assert_eq!(listed["branches"], json!([]));
    let (status, made) = call(
        &h.app,
        "POST",
        &branches,
        Some(&h.admin),
        Some(json!({ "name": "feature", "mode": "copy" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{made}");
    assert_eq!(made["kind"], "postgres");
    assert_eq!(made["mode"], "copy");
    assert_eq!(made["status"], "pending");
    assert_eq!(made["source"], production.as_str());
    assert_eq!(made["postgres_database"], "feature");
    assert_eq!(made["database_id"], Value::Null);
    let branch = made["postgres_instance"].as_str().unwrap().to_owned();
    assert!(branch.starts_with("pg-"), "{made}");
    // The name is taken in the application and as a standalone database.
    let (status, _) = call(
        &h.app,
        "POST",
        &branches,
        Some(&h.admin),
        Some(json!({ "name": "feature" })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);

    // Its standalone database runs on the runner; then the base is exported ...
    let (_, assigned) = h.store.assignment(node).await.unwrap();
    let workload = assigned.iter().find(|w| w.id == branch).unwrap().clone();
    assert_eq!(workload.environment, "standalone");
    opngw_control::branches::manual::step(&h.state, clock::now()).await;
    let (_, waiting) = call(&h.app, "GET", &branches, Some(&h.admin), None).await;
    assert_eq!(
        waiting["branches"][0]["message"], "starting the branch's database",
        "{waiting}"
    );
    report_all(
        &h,
        node,
        &[
            (&production, "healthy", &production_print),
            (&branch, "healthy", &workload.fingerprint()),
        ],
    )
    .await;
    opngw_control::branches::manual::step(&h.state, clock::now()).await;
    let export = h
        .store
        .claim_postgres_jobs(node, false)
        .await
        .unwrap()
        .pop()
        .expect("an export of the base");
    assert_eq!(export.workload_id, production);
    assert_eq!(export.kind, "export");
    assert!(
        export.script.contains("pg_database_size"),
        "{}",
        export.script
    );
    bucket
        .put(&export.key(), b"PGDMP-manual".to_vec())
        .await
        .unwrap();
    assert!(
        h.store
            .finish_postgres_job(node, export.id, None, Some(12))
            .await
            .unwrap()
    );
    // ... and imported into the branch with the base's roles.
    opngw_control::branches::manual::step(&h.state, clock::now()).await;
    let import = h
        .store
        .claim_postgres_jobs(node, false)
        .await
        .unwrap()
        .pop()
        .expect("an import into the branch");
    assert_eq!(import.workload_id, branch);
    assert_eq!(import.kind, "import");
    for part in [
        "CREATE ROLE \"shop_app\" NOLOGIN",
        "GRANT \"shop_owner\" TO \"feature_owner\"",
        "GRANT \"shop_app\" TO \"feature_app\"",
        "pg_restore -U feature_owner -d opngw_import",
    ] {
        assert!(import.script.contains(part), "{part}: {}", import.script);
    }
    assert_eq!(
        bucket.get(&import.key()).await.unwrap().as_deref(),
        Some(&b"PGDMP-manual"[..])
    );
    assert_eq!(bucket.get(&export.key()).await.unwrap(), None);
    assert!(
        h.store
            .finish_postgres_job(node, import.id, None, None)
            .await
            .unwrap()
    );
    opngw_control::branches::manual::step(&h.state, clock::now()).await;
    let (_, listed) = call(&h.app, "GET", &branches, Some(&h.admin), None).await;
    let view = &listed["branches"][0];
    assert_eq!(view["status"], "ready", "{listed}");
    assert_eq!(view["bytes"], 12);
    assert!(view["branched_at"].is_string());
    // The branch is a standalone database of the tenant (editor, connection); no instance of the
    // branch's environment is made up.
    let (_, page) = call(
        &h.app,
        "GET",
        &format!("{base}/postgres"),
        Some(&h.admin),
        None,
    )
    .await;
    let ids: Vec<&str> = page["instances"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["id"].as_str().unwrap())
        .collect();
    assert!(ids.contains(&branch.as_str()), "{page}");
    assert!(!ids.iter().any(|i| i.contains("branch-feature")), "{page}");
    let (status, _) = call(
        &h.app,
        "GET",
        &format!("{base}/postgres/{branch}/branches"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Removed with its standalone database.
    let (status, _) = call(
        &h.app,
        "DELETE",
        &format!("{branches}/feature"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (_, page) = call(
        &h.app,
        "GET",
        &format!("{base}/postgres"),
        Some(&h.admin),
        None,
    )
    .await;
    assert!(
        !page["instances"]
            .as_array()
            .unwrap()
            .iter()
            .any(|i| i["id"] == branch.as_str()),
        "{page}"
    );
    assert_eq!(h.store.app_branches(app_id).await.unwrap().len(), 0);
    let (_, listed) = call(&h.app, "GET", &branches, Some(&h.admin), None).await;
    assert_eq!(listed["branches"], json!([]));
}
