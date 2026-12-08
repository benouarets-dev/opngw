//! Realtime tables every subscriber sees every row of (ADR-0170 §2): PostgreSQL tables without
//! row-level security, as the checks read them of the instance (with the runner double, when
//! `OPNGW_TEST_POSTGRES_URL` is set), and SQLite tables whose rule is `all` are reported in the
//! stream's `realtime.warnings` and in the environment's warnings.

use super::*;

/// An application with `manifest` and a live deployment of it in `production`; its id.
async fn live(h: &Harness, manifest: &str) -> Uuid {
    let tenant = format!("/api/v1/tenants/{}", h.tenant);
    let (status, app) = call(
        &h.app,
        "POST",
        &format!("{tenant}/applications"),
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
    let now = clock::now();
    let running = AppDeployment {
        id: Uuid::now_v7(),
        tenant_id: h.tenant,
        application_id: app_id,
        environment: "production".into(),
        manifest: manifest.to_owned(),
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
    app_id
}

/// The stream's `realtime.warnings` and the `realtime_no_row_security` warnings of the
/// environment `production`.
async fn warnings(h: &Harness, app_id: Uuid) -> (Value, Vec<Value>) {
    let base = format!("/api/v1/tenants/{}/applications/{app_id}", h.tenant);
    let (status, streams) = call(
        &h.app,
        "GET",
        &format!("{base}/environments/production/changes"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{streams}");
    let (status, environments) = call(
        &h.app,
        "GET",
        &format!("{base}/environments"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{environments}");
    let production = environments
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["name"] == "production")
        .unwrap();
    let realtime = production["warnings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|w| w["code"] == "realtime_no_row_security")
        .cloned()
        .collect();
    (
        streams["streams"][0]["realtime"]["warnings"].clone(),
        realtime,
    )
}

/// ADR-0170 §2: a PostgreSQL realtime table without RLS is reported once the checks read it of
/// the instance; one with RLS is not; before any check nothing is known and nothing reported.
#[tokio::test]
async fn realtime_tables_without_row_security_are_reported() {
    let Some(mut t) = TestDb::new().await else {
        return;
    };
    t.sql(
        "CREATE TABLE todos (id bigint PRIMARY KEY, owner_id text, title text); \
         ALTER TABLE todos ENABLE ROW LEVEL SECURITY; \
         CREATE POLICY own ON todos FOR SELECT TO {app} USING (owner_id = auth.uid()); \
         GRANT SELECT ON todos TO {app}; \
         CREATE TABLE notes (id bigint PRIMARY KEY, body text); GRANT SELECT ON notes TO {app}",
    )
    .await;
    let h = harness_bindings("database:9100".into()).await;
    let app_id = live(&h, &manifest(true, 1)).await;
    let (stream, environment) = warnings(&h, app_id).await;
    assert_eq!(stream, json!([]), "nothing checked yet: not known");
    assert!(environment.is_empty(), "{environment:?}");

    let hub = &h.state.realtime.changes;
    let key: StreamKey = (app_id, "production".into(), "db".into());
    let _alice = hub.subscribe(key.clone(), user("alice"), binding("todos", None), None);
    let events = [
        insert(
            1,
            "todos",
            1,
            json!({ "id": "1", "owner_id": "alice", "title": "milk" }),
        ),
        insert(2, "notes", 1, json!({ "id": "1", "body": "hi" })),
    ];
    let out = fan_out(
        hub,
        &key,
        &spec(&[]),
        t.checker(),
        &events,
        Limits::default(),
    )
    .await;
    assert!(out.complete && out.error.is_none(), "{out:?}");

    let (stream, environment) = warnings(&h, app_id).await;
    assert_eq!(
        stream,
        json!([{
            "table": "public.notes",
            "code": "no_row_security",
            "message": "every subscriber sees every row of public.notes",
        }]),
        "the table with RLS is not reported"
    );
    assert_eq!(environment.len(), 1, "{environment:?}");
    assert_eq!(environment[0]["reason"], "no_row_security");
    assert_eq!(
        environment[0]["entries"],
        json!(["database:db", "table:public.notes"])
    );
    assert_eq!(
        environment[0]["message"],
        "every subscriber sees every row of public.notes"
    );
    t.drop().await;
}

/// ADR-0170 §2: a SQLite realtime table whose rule is `all` is reported; `owner` and `scope`
/// are not.
#[tokio::test]
async fn sqlite_tables_with_rule_all_are_reported() {
    let digest = format!("@sha256:{}", "a".repeat(64));
    let manifest = format!(
        "version: 1\nname: shop\nresources:\n  db:\n    kind: sqlite\n    changes:\n      tables: [posts, notes, tags]\n      realtime:\n        tables: [posts, notes, tags]\n        rules:\n          posts: all\n          notes: {{ owner: user_id }}\n          tags: {{ scope: \"tags:read\" }}\ncomponents:\n  api:\n    kind: worker\n    image: ghcr.io/acme/api{digest}\n"
    );
    let h = harness_bindings("database:9100".into()).await;
    let app_id = live(&h, &manifest).await;
    let (stream, environment) = warnings(&h, app_id).await;
    assert_eq!(
        stream,
        json!([{
            "table": "posts",
            "code": "no_row_security",
            "message": "every subscriber sees every row of posts",
        }]),
        "owner and scope rules are not reported"
    );
    assert_eq!(environment.len(), 1, "{environment:?}");
    assert_eq!(environment[0]["reason"], "rule_all");
    assert_eq!(
        environment[0]["entries"],
        json!(["database:db", "table:posts"])
    );
    assert_eq!(
        environment[0]["message"],
        "every subscriber sees every row of posts"
    );
}
