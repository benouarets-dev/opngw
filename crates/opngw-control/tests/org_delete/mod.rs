//! Deleting organizations (ADR-0164): owners and platform admins only, confirmed with the slug;
//! resources refuse it until the request cascades; users and audit records stay.

use opngw_control::store::{AuditFilter, AuditScope};

use super::*;

async fn org_audit(h: &Harness, action: &str) -> Vec<opngw_control::audit::AuditRecord> {
    h.store
        .audit_records(
            AuditScope::Org(h.org),
            0,
            1000,
            &AuditFilter {
                action: Some(action.into()),
                ..AuditFilter::default()
            },
        )
        .await
        .unwrap()
}

/// A platform admin's deletion of `path` answered 428; the app of `user` approves the step-up.
/// Returns the challenge to send with the request again.
async fn approved_step_up(h: &Harness, user: Uuid, path: &str, body: Value) -> String {
    let console = tenant_session(&h.store, user).await;
    let app = super::deletions::enrolled_app(h, &console).await;
    let (status, err) = call(&h.app, "DELETE", path, Some(&h.admin), Some(body)).await;
    assert_eq!(status, StatusCode::PRECONDITION_REQUIRED, "{err}");
    let step = &err["diagnostics"]["step_up"];
    let challenge = step["challenge"].as_str().unwrap().to_owned();
    let (status, answer) = bearer(
        &h.tenant_app,
        "POST",
        &format!("/api/v1/app/mfa/challenges/{challenge}/approve"),
        &app,
        Some(json!({ "number": step["number"] })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    challenge
}

#[tokio::test]
async fn owners_delete_empty_organizations_and_others_are_refused() {
    let h = harness(true).await;
    let owner_id = h
        .store
        .user_by_email("admin@example.com")
        .await
        .unwrap()
        .unwrap()
        .id;
    let owner = tenant_session(&h.store, owner_id).await;
    let (member_id, _) = member(&h, "dev@example.com").await;
    let (admin_id, _) = member(&h, "ops@example.com").await;
    let (status, _) = call(
        &h.app,
        "PUT",
        &format!("/api/v1/organizations/{}/members/{admin_id}", h.org),
        Some(&h.admin),
        Some(json!({ "role": "admin" })),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, _) = call(
        &h.app,
        "POST",
        &format!("/api/v1/organizations/{}/invitations", h.org),
        Some(&h.admin),
        Some(json!({ "email": "new@example.com", "org_role": "member" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    let path = format!("/api/v1/organizations/{}", h.org);
    let confirm = json!({ "confirm": "acme" });
    // Members and admins of the organization may not delete it.
    for user in [member_id, admin_id] {
        let s = tenant_session(&h.store, user).await;
        let (status, _) = call(
            &h.tenant_app,
            "GET",
            &format!("{path}/deletion"),
            Some(&s),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        let (status, _) = call(
            &h.tenant_app,
            "DELETE",
            &path,
            Some(&s),
            Some(confirm.clone()),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }
    // The slug confirms it.
    let (status, body) = call(
        &h.tenant_app,
        "DELETE",
        &path,
        Some(&owner),
        Some(json!({ "confirm": "Acme Inc" })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"], "confirmation_mismatch");

    let (status, view) = call(
        &h.tenant_app,
        "GET",
        &format!("{path}/deletion"),
        Some(&owner),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{view}");
    assert_eq!(view["slug"], "acme");
    assert_eq!(view["blockers"], json!([]));
    let (status, body) = call(&h.tenant_app, "DELETE", &path, Some(&owner), Some(confirm)).await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");

    // Gone with its tenants, memberships and invitations; the people stay.
    let (status, _) = call(&h.tenant_app, "GET", &path, Some(&owner), None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert!(h.store.organization(h.org).await.unwrap().is_none());
    assert!(h.store.tenant(h.tenant).await.unwrap().is_none());
    assert!(
        h.store
            .user_by_email("dev@example.com")
            .await
            .unwrap()
            .is_some()
    );
    let (_, me) = call(&h.tenant_app, "GET", "/api/v1/me", Some(&owner), None).await;
    assert_eq!(me["organizations"], json!([]), "{me}");

    // The audit entry stays, and the chain still verifies.
    let records = org_audit(&h, "organization.delete").await;
    assert_eq!(records.len(), 1);
    let record = &records[0];
    assert_eq!(record.actor_user_id, Some(owner_id));
    assert_eq!(record.before.as_ref().unwrap()["slug"], "acme");
    assert_eq!(record.before.as_ref().unwrap()["name"], "Acme");
    assert_eq!(record.after.as_ref().unwrap()["cascade"], false);
    let (_, verify) = call(&h.app, "GET", "/api/v1/audit/verify", Some(&h.admin), None).await;
    assert_eq!(verify["ok"], true, "{verify}");
}

#[tokio::test]
async fn resources_block_until_a_platform_admin_cascades() {
    let h = harness(true).await;
    let base = format!("/api/v1/tenants/{}", h.tenant);
    let manifest = format!(
        "version: 1\nname: shop\ncomponents:\n  api:\n    kind: worker\n    image: ghcr.io/acme/api@sha256:{}\n",
        "a".repeat(64)
    );
    for (path, body) in [
        ("applications", json!({ "manifest": manifest })),
        ("databases", json!({ "name": "shop" })),
        ("storage/buckets", json!({ "name": "shop-media" })),
    ] {
        let (status, created) = call(
            &h.app,
            "POST",
            &format!("{base}/{path}"),
            Some(&h.admin),
            Some(body),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{path}: {created}");
    }

    // A platform admin who is no member of the organization acts on the platform surface.
    let (operator, _) = member(&h, "operator@example.com").await;
    let (status, _) = call(
        &h.app,
        "DELETE",
        &format!("/api/v1/organizations/{}/members/{operator}", h.org),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, body) = call(
        &h.app,
        "POST",
        "/api/v1/platform/admins",
        Some(&h.admin),
        Some(json!({ "email": "operator@example.com" })),
    )
    .await;
    assert!(status.is_success(), "{status} {body}");
    let operator_id = operator;
    let operator = session(&h.store, operator).await;

    let path = format!("/api/v1/organizations/{}", h.org);
    let (status, view) = call(
        &h.app,
        "GET",
        &format!("{path}/deletion"),
        Some(&operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{view}");
    let expected = json!([
        { "kind": "applications", "count": 1 },
        { "kind": "databases", "count": 1 },
        { "kind": "buckets", "count": 1 },
    ]);
    assert_eq!(view["blockers"], expected);
    let (status, body) = call(
        &h.app,
        "DELETE",
        &path,
        Some(&operator),
        Some(json!({ "confirm": "acme" })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["error"], "organization_not_empty");
    assert_eq!(body["diagnostics"]["blockers"], expected);
    assert!(h.store.organization(h.org).await.unwrap().is_some());

    // On the platform surface it needs a fresh confirmation in the app (ADR-0164 addendum).
    let (status, err) = call(
        &h.app,
        "DELETE",
        &path,
        Some(&operator),
        Some(json!({ "confirm": "acme", "cascade": true })),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{err}");
    assert_eq!(err["error"], "mfa_enrollment_required");
    let console = tenant_session(&h.store, operator_id).await;
    let app = super::deletions::enrolled_app(&h, &console).await;
    let (status, err) = call(
        &h.app,
        "DELETE",
        &path,
        Some(&operator),
        Some(json!({ "confirm": "acme", "cascade": true })),
    )
    .await;
    assert_eq!(status, StatusCode::PRECONDITION_REQUIRED, "{err}");
    let step = &err["diagnostics"]["step_up"];
    let challenge = step["challenge"].as_str().unwrap().to_owned();
    let (status, answer) = bearer(
        &h.tenant_app,
        "POST",
        &format!("/api/v1/app/mfa/challenges/{challenge}/approve"),
        &app,
        Some(json!({ "number": step["number"] })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let (status, body) = call(
        &h.app,
        "DELETE",
        &path,
        Some(&operator),
        Some(json!({ "confirm": "acme", "cascade": true, "mfa_challenge": challenge })),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    assert!(h.store.organization(h.org).await.unwrap().is_none());
    let (status, _) = call(
        &h.app,
        "GET",
        &format!("{base}/databases"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Each resource went through its own path; the organization's entry counts them.
    for action in [
        "application.delete",
        "database.delete",
        "storage.bucket.delete",
    ] {
        assert_eq!(org_audit(&h, action).await.len(), 1, "{action}");
    }
    let records = org_audit(&h, "organization.delete").await;
    assert_eq!(records.len(), 1);
    let after = records[0].after.clone().unwrap();
    assert_eq!(after["cascade"], true);
    assert_eq!(
        after["counts"],
        json!({ "applications": 1, "buckets": 1, "databases": 1 })
    );
    // Deleted is deleted.
    let (status, _) = call(
        &h.app,
        "DELETE",
        &path,
        Some(&operator),
        Some(json!({ "confirm": "acme", "cascade": true })),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

/// Pipelines, their sinks and streams, a bucket's Iceberg catalog and access keys keep an
/// organization like its other resources; a cascade removes each through its own path (with the
/// audit entry its API writes) before the bucket.
#[tokio::test]
#[allow(clippy::too_many_lines)] // one scenario
async fn pipelines_catalogs_and_keys_block_and_cascade() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    let h = harness_full(true, None, Some(endpoint)).await;
    storage_node(h.store.clone(), listener).await;
    let t = h.tenant;
    let post = |path: String, body: Value| {
        let h = &h;
        async move {
            let (status, out) = call(&h.app, "POST", &path, Some(&h.admin), Some(body)).await;
            assert!(status.is_success(), "{path}: {status} {out}");
            out
        }
    };
    post(
        format!("/api/v1/tenants/{t}/storage/buckets"),
        json!({ "name": "lake" }),
    )
    .await;
    post(
        format!("/api/v1/tenants/{t}/r2-catalog/lake/enable"),
        json!({}),
    )
    .await;
    post(
        format!("/api/v1/tenants/{t}/storage/keys"),
        json!({ "name": "reader", "write": false, "buckets": ["lake"] }),
    )
    .await;
    let base = format!("/api/v1/tenants/{t}/pipelines/v1");
    post(
        format!("{base}/streams"),
        json!({ "name": "events", "schema": { "fields": [
            { "name": "id", "type": "int64", "required": true }
        ] } }),
    )
    .await;
    post(
        format!("{base}/sinks"),
        json!({ "name": "lake_sink", "type": "r2", "config": { "bucket": "lake", "path": "events" } }),
    )
    .await;
    post(
        format!("{base}/pipelines"),
        json!({ "name": "to_lake", "sql": "INSERT INTO lake_sink SELECT id FROM events" }),
    )
    .await;

    let path = format!("/api/v1/organizations/{}", h.org);
    let (status, view) = call(
        &h.app,
        "GET",
        &format!("{path}/deletion"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{view}");
    // The catalog's own key and the reader key.
    assert_eq!(
        view["blockers"],
        json!([
            { "kind": "buckets", "count": 1 },
            { "kind": "pipelines", "count": 1 },
            { "kind": "pipeline_sinks", "count": 1 },
            { "kind": "pipeline_streams", "count": 1 },
            { "kind": "iceberg_catalogs", "count": 1 },
            { "kind": "storage_keys", "count": 2 },
        ])
    );
    let (status, body) = call(
        &h.app,
        "DELETE",
        &path,
        Some(&h.admin),
        Some(json!({ "confirm": "acme" })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");

    let admin = h
        .store
        .user_by_email("admin@example.com")
        .await
        .unwrap()
        .unwrap()
        .id;
    let challenge = approved_step_up(
        &h,
        admin,
        &path,
        json!({ "confirm": "acme", "cascade": true }),
    )
    .await;
    let (status, body) = call(
        &h.app,
        "DELETE",
        &path,
        Some(&h.admin),
        Some(json!({ "confirm": "acme", "cascade": true, "mfa_challenge": challenge })),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    assert!(h.store.organization(h.org).await.unwrap().is_none());
    for (action, count) in [
        ("pipelines.pipeline.delete", 1),
        ("pipelines.sink.delete", 1),
        ("pipelines.stream.delete", 1),
        ("pipelines.catalog.disable", 1),
        ("storage.key.delete", 2),
        ("storage.bucket.delete", 1),
    ] {
        assert_eq!(org_audit(&h, action).await.len(), count, "{action}");
    }
}
