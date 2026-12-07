//! Deleting tenants and organizations from the platform console, now or on a date (ADR-0164
//! addendum): schedule, suspension, cancel, reminders, the due run, a run resumed after a crash,
//! and an immediate deletion confirmed in the app.

use opngw_control::api::deletions;
use opngw_control::store::{AuditFilter, AuditScope};
use time::format_description::well_known::Rfc3339;

use super::*;

async fn audit(h: &Harness, action: &str) -> usize {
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
        .len()
}

/// Mail kinds sent to the owner so far.
async fn mail_kinds(h: &Harness) -> Vec<&'static str> {
    tokio::time::sleep(std::time::Duration::from_millis(150)).await;
    h.mails
        .take()
        .into_iter()
        .filter(|m| m.to == "admin@example.com")
        .map(|m| m.kind)
        .collect()
}

fn at(offset: time::Duration) -> String {
    (clock::now() + offset).format(&Rfc3339).unwrap()
}

/// Pairs an app for `session`'s person and registers it for sign-in requests.
pub(super) async fn enrolled_app(h: &Harness, session: &str) -> String {
    let token = super::apps::paired(h, session, "app").await;
    let (status, body) = bearer(
        &h.tenant_app,
        "PUT",
        "/api/v1/app/push",
        &token,
        Some(
            json!({ "provider": "relay", "token": "sealed", "environment": "production",
                     "bundle_id": "com.opngw.app", "events": ["mfa_challenge"] }),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    token
}

async fn second_tenant(h: &Harness) -> Uuid {
    let (status, body) = call(
        &h.app,
        "POST",
        &format!("/api/v1/organizations/{}/tenants", h.org),
        Some(&h.admin),
        Some(json!({ "name": "Prod", "slug": "prod" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    body["id"].as_str().unwrap().parse().unwrap()
}

async fn schedule(h: &Harness, body: Value) -> (StatusCode, Value) {
    call(
        &h.app,
        "POST",
        "/api/v1/platform/deletions",
        Some(&h.admin),
        Some(body),
    )
    .await
}

#[tokio::test]
async fn a_scheduled_deletion_suspends_and_can_be_cancelled() {
    let h = harness(true).await;
    let other = second_tenant(&h).await;
    let owner = h
        .store
        .user_by_email("admin@example.com")
        .await
        .unwrap()
        .unwrap()
        .id;
    let console = tenant_session(&h.store, owner).await;
    h.mails.take();

    // Too soon, no date, both targets: refused.
    for (body, code) in [
        (
            json!({ "tenant_id": h.tenant, "at": at(time::Duration::minutes(30)) }),
            "deletion_too_soon",
        ),
        (json!({ "tenant_id": h.tenant }), "bad_request"),
        (
            json!({ "tenant_id": h.tenant, "organization_id": h.org, "at": at(time::Duration::days(2)) }),
            "bad_request",
        ),
    ] {
        let (status, err) = schedule(&h, body).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{err}");
        assert_eq!(err["error"], code);
    }
    // The preview says whether the organization stays.
    let (status, preview) = call(
        &h.app,
        "GET",
        &format!("/api/v1/platform/deletions/preview?tenant_id={}", h.tenant),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{preview}");
    assert_eq!(preview["last_tenant"], false);
    assert_eq!(preview["confirm"], "Default");

    let (status, created) = schedule(
        &h,
        json!({ "tenant_id": h.tenant, "at": at(time::Duration::days(3)) }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let view = &created["scheduled"];
    assert_eq!(view["suspend"], true, "suspension is on by default");
    assert_eq!(view["state"], "scheduled");
    assert!(view["seconds_left"].as_i64().unwrap() > 2 * 86_400);
    assert_eq!(audit(&h, "tenant.delete.schedule").await, 1);
    assert_eq!(mail_kinds(&h).await, ["deletion.scheduled"]);
    // A second one for the same tenant is a conflict.
    let (status, _) = schedule(
        &h,
        json!({ "tenant_id": h.tenant, "at": at(time::Duration::days(4)) }),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);

    // Members see the countdown; the suspended tenant refuses everything else (423) while the
    // other tenant works.
    let base = format!("/api/v1/tenants/{}", h.tenant);
    let (status, shown) = call(
        &h.tenant_app,
        "GET",
        &format!("{base}/deletion"),
        Some(&console),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{shown}");
    assert_eq!(shown["id"], view["id"]);
    let (status, err) = call(
        &h.tenant_app,
        "GET",
        &format!("{base}/databases"),
        Some(&console),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::LOCKED, "{err}");
    assert_eq!(err["error"], "scheduled_for_deletion");
    let (status, _) = call(
        &h.tenant_app,
        "GET",
        &format!("/api/v1/tenants/{other}/databases"),
        Some(&console),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = call(
        &h.tenant_app,
        "GET",
        &format!("/api/v1/tenants/{other}/deletion"),
        Some(&console),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // The platform lists it; cancelling ends the suspension.
    let (status, list) = call(
        &h.app,
        "GET",
        "/api/v1/platform/deletions",
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(list.as_array().unwrap().len(), 1);
    assert_eq!(list[0]["tenant_name"], "Default");
    let id = view["id"].as_str().unwrap();
    let (status, _) = call(
        &h.app,
        "DELETE",
        &format!("/api/v1/platform/deletions/{id}"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert_eq!(audit(&h, "tenant.delete.cancel").await, 1);
    assert_eq!(mail_kinds(&h).await, ["deletion.cancelled"]);
    let (status, _) = call(
        &h.tenant_app,
        "GET",
        &format!("{base}/databases"),
        Some(&console),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = call(
        &h.app,
        "DELETE",
        &format!("/api/v1/platform/deletions/{id}"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Members of the organization who are not platform admins cannot schedule.
    let (status, _) = call(
        &h.tenant_app,
        "POST",
        "/api/v1/platform/deletions",
        Some(&console),
        Some(json!({ "tenant_id": h.tenant, "at": at(time::Duration::days(3)) })),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn the_due_run_deletes_once_and_resumes_after_a_crash() {
    let h = harness(true).await;
    let other = second_tenant(&h).await;
    let base = format!("/api/v1/tenants/{}", h.tenant);
    for (path, body) in [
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
    h.mails.take();
    let (status, created) = schedule(
        &h,
        json!({ "tenant_id": h.tenant, "at": at(time::Duration::days(2)), "suspend": false }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    assert_eq!(created["scheduled"]["suspend"], false);
    let id: Uuid = created["scheduled"]["id"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    assert_eq!(mail_kinds(&h).await, ["deletion.scheduled"]);
    // Not suspended: the tenant keeps working.
    let (status, _) = call(
        &h.app,
        "GET",
        &format!("{base}/databases"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Nothing happens before; the reminder goes out once a day before.
    let now = clock::now();
    deletions::pass(&h.state, "a", now).await.unwrap();
    assert_eq!(mail_kinds(&h).await, Vec::<&str>::new());
    let day_before = now + time::Duration::hours(25);
    deletions::pass(&h.state, "a", day_before).await.unwrap();
    deletions::pass(&h.state, "b", day_before).await.unwrap();
    assert_eq!(mail_kinds(&h).await, ["deletion.reminder"]);
    assert!(h.store.tenant(h.tenant).await.unwrap().is_some());

    // An instance claims the due run and dies before doing anything.
    let due = now + time::Duration::days(2) + time::Duration::minutes(1);
    assert!(
        h.store
            .claim_deletion(id, "dead", due, due + deletions::LEASE)
            .await
            .unwrap()
    );
    // Cancelling a running deletion is refused.
    let (status, err) = call(
        &h.app,
        "DELETE",
        &format!("/api/v1/platform/deletions/{id}"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{err}");
    // Another instance leaves it alone while the lease holds, then takes it over.
    deletions::pass(&h.state, "b", due + time::Duration::minutes(1))
        .await
        .unwrap();
    assert!(h.store.tenant(h.tenant).await.unwrap().is_some());
    deletions::pass(
        &h.state,
        "b",
        due + deletions::LEASE + time::Duration::minutes(1),
    )
    .await
    .unwrap();
    assert!(h.store.tenant(h.tenant).await.unwrap().is_none());
    assert!(h.store.deletion_schedule(id).await.unwrap().is_none());
    // The organization and its other tenant stay; the resources went through their own paths.
    assert!(h.store.organization(h.org).await.unwrap().is_some());
    assert!(h.store.tenant(other).await.unwrap().is_some());
    assert_eq!(audit(&h, "database.delete").await, 1);
    assert_eq!(audit(&h, "storage.bucket.delete").await, 1);
    assert_eq!(audit(&h, "tenant.delete").await, 1);
    // Once is once.
    deletions::pass(&h.state, "a", due + time::Duration::hours(2))
        .await
        .unwrap();
    assert_eq!(audit(&h, "tenant.delete").await, 1);
}

#[tokio::test]
async fn a_scheduled_organization_deletion_takes_everything() {
    let h = harness(true).await;
    let (status, created) = schedule(
        &h,
        json!({ "organization_id": h.org, "at": at(time::Duration::hours(2)) }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let id: Uuid = created["scheduled"]["id"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    // Less than a day ahead: no separate reminder.
    deletions::pass(&h.state, "a", clock::now()).await.unwrap();
    assert_eq!(mail_kinds(&h).await, ["deletion.scheduled"]);
    // Its tenants are covered.
    let (status, _) = schedule(
        &h,
        json!({ "tenant_id": h.tenant, "at": at(time::Duration::days(1)) }),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    deletions::pass(&h.state, "a", clock::now() + time::Duration::hours(3))
        .await
        .unwrap();
    assert!(h.store.organization(h.org).await.unwrap().is_none());
    assert!(h.store.deletion_schedule(id).await.unwrap().is_none());
}

#[tokio::test]
async fn deleting_now_needs_the_name_and_the_app() {
    let h = harness(true).await;
    let owner = h
        .store
        .user_by_email("admin@example.com")
        .await
        .unwrap()
        .unwrap()
        .id;
    // The last tenant: the preview says the organization stays.
    let (_, preview) = call(
        &h.app,
        "GET",
        &format!("/api/v1/platform/deletions/preview?tenant_id={}", h.tenant),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(preview["last_tenant"], true);
    assert!(
        preview["organization_after"]
            .as_str()
            .unwrap()
            .contains("the organization stays")
    );

    let wrong = json!({ "tenant_id": h.tenant, "now": true, "confirm": "default" });
    let (status, err) = schedule(&h, wrong).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{err}");
    assert_eq!(err["error"], "confirmation_mismatch");
    // Without an app the admin has to connect one first.
    let now = json!({ "tenant_id": h.tenant, "now": true, "confirm": "Default" });
    let (status, err) = schedule(&h, now.clone()).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{err}");
    assert_eq!(err["error"], "mfa_enrollment_required");

    let console = tenant_session(&h.store, owner).await;
    let app = enrolled_app(&h, &console).await;
    let (status, err) = schedule(&h, now.clone()).await;
    assert_eq!(status, StatusCode::PRECONDITION_REQUIRED, "{err}");
    assert_eq!(err["error"], "mfa_confirmation_required");
    let step = &err["diagnostics"]["step_up"];
    let challenge = step["challenge"].as_str().unwrap().to_owned();
    // Not approved yet: asked again.
    let mut pending = now.clone();
    pending["mfa_challenge"] = json!(challenge);
    let (status, again) = schedule(&h, pending.clone()).await;
    assert_eq!(status, StatusCode::PRECONDITION_REQUIRED);
    assert_eq!(
        again["diagnostics"]["step_up"]["challenge"],
        json!(challenge)
    );
    assert!(h.store.tenant(h.tenant).await.unwrap().is_some());

    let (status, answer) = bearer(
        &h.tenant_app,
        "POST",
        &format!("/api/v1/app/mfa/challenges/{challenge}/approve"),
        &app,
        Some(json!({ "number": step["number"] })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(answer["status"], "approved");
    let (status, done) = schedule(&h, pending.clone()).await;
    assert_eq!(status, StatusCode::OK, "{done}");
    assert_eq!(done["scheduled"], Value::Null);
    assert!(h.store.tenant(h.tenant).await.unwrap().is_none());
    assert!(h.store.organization(h.org).await.unwrap().is_some());
    assert_eq!(audit(&h, "tenant.delete").await, 1);
}
