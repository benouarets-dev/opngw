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
    use opngw_control::store::{ContainerState, PostgresInstanceStore as _, RunnerStore as _};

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
                updated_at: clock::now(),
            }],
        )
        .await
        .unwrap();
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
