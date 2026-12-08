//! `opngw login --platform` (ADR-0089 addendum): the device login on the platform surface,
//! approved with the code typed and a confirmation in the app; short-lived `opngw_pt_…` tokens
//! that only the platform surface takes, kept as hashes only; ending them.

use std::io::Write as _;
use std::sync::{Arc, Mutex};

use opngw_control::auth::hash_token;
use opngw_control::store::PlatformLogin;

use super::*;

const DEVICE_GRANT: &str = "urn:ietf:params:oauth:grant-type:device_code";

async fn send(
    app: &Router,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: Option<(&str, String)>,
) -> (StatusCode, Value) {
    let mut request = Request::builder().method(method).uri(path);
    for (k, v) in headers {
        request = request.header(*k, *v);
    }
    let request = match body {
        Some((kind, b)) => request
            .header(header::CONTENT_TYPE, kind)
            .body(Body::from(b)),
        None => request.body(Body::empty()),
    }
    .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

async fn form(app: &Router, path: &str, ip: &str, pairs: &[(&str, &str)]) -> (StatusCode, Value) {
    let body = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(pairs)
        .finish();
    send(
        app,
        "POST",
        path,
        &[("x-forwarded-for", ip)],
        Some(("application/x-www-form-urlencoded", body)),
    )
    .await
}

async fn bearer_call(
    app: &Router,
    method: &str,
    path: &str,
    token: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let auth = format!("Bearer {token}");
    send(
        app,
        method,
        path,
        &[("authorization", auth.as_str())],
        body.map(|b| ("application/json", b.to_string())),
    )
    .await
}

async fn admin_id(h: &Harness) -> Uuid {
    h.store
        .user_by_email("admin@example.com")
        .await
        .unwrap()
        .unwrap()
        .id
}

/// Approves a step-up challenge from a 428 answer with the app.
async fn approve_in_app(h: &Harness, app: &str, err: &Value) -> String {
    let step = &err["diagnostics"]["step_up"];
    let challenge = step["challenge"].as_str().unwrap().to_owned();
    let (status, answer) = bearer(
        &h.tenant_app,
        "POST",
        &format!("/api/v1/app/mfa/challenges/{challenge}/approve"),
        app,
        Some(json!({ "number": step["number"] })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    challenge
}

/// A whole `opngw login --platform`: returns the token and the app of the admin.
async fn platform_login(h: &Harness) -> (String, String) {
    let (status, start) = form(
        &h.app,
        "/api/v1/cli/device",
        "203.0.113.9",
        &[("client_id", "opngw cli"), ("device_name", "build-laptop")],
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{start}");
    // Typed, not followed: no link with the code filled in.
    assert!(start.get("verification_uri_complete").is_none(), "{start}");
    assert!(
        start["verification_uri"]
            .as_str()
            .unwrap()
            .ends_with("/device")
    );
    let code = start["user_code"].as_str().unwrap().to_owned();
    let device_code = start["device_code"].as_str().unwrap().to_owned();

    // The tenant surface knows nothing of it.
    let (status, _) = call(
        &h.tenant_app,
        "GET",
        &format!("/api/v1/device/{code}"),
        None,
        None,
    )
    .await;
    assert!(status == StatusCode::NOT_FOUND || status == StatusCode::UNAUTHORIZED);
    let (status, err) = form(
        &h.tenant_app,
        "/api/v1/cli/token",
        "203.0.113.9",
        &[("grant_type", DEVICE_GRANT), ("device_code", &device_code)],
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(err["error"], "expired_token");

    // The platform console shows the asking device.
    let (status, view) = call(
        &h.app,
        "GET",
        &format!("/api/v1/device/{code}"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{view}");
    assert_eq!(view["host"], "build-laptop");
    assert_eq!(view["ip"], "203.0.113.9");
    assert_eq!(view["access"], "platform");

    let approve = format!("/api/v1/device/{code}/approve");
    let console = tenant_session(&h.store, admin_id(h).await).await;
    let app = super::deletions::enrolled_app(h, &console).await;
    let (status, err) = call(&h.app, "POST", &approve, Some(&h.admin), None).await;
    assert_eq!(status, StatusCode::PRECONDITION_REQUIRED, "{err}");
    let challenge = approve_in_app(h, &app, &err).await;
    let (status, body) = call(
        &h.app,
        "POST",
        &approve,
        Some(&h.admin),
        Some(json!({ "mfa_challenge": challenge })),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");

    let (status, token) = form(
        &h.app,
        "/api/v1/cli/token",
        "203.0.113.9",
        &[("grant_type", DEVICE_GRANT), ("device_code", &device_code)],
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{token}");
    assert_eq!(token["expires_in"], 3600);
    let secret = token["access_token"].as_str().unwrap().to_owned();
    assert!(secret.starts_with("opngw_pt_"));
    // Collected once.
    let (_, again) = form(
        &h.app,
        "/api/v1/cli/token",
        "203.0.113.9",
        &[("grant_type", DEVICE_GRANT), ("device_code", &device_code)],
    )
    .await;
    assert_eq!(again["error"], "expired_token");
    (secret, app)
}

/// Log lines written while the future runs on this thread.
#[derive(Clone, Default)]
struct Captured(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Captured {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[tokio::test]
async fn a_platform_login_is_approved_in_the_app_and_reaches_only_the_platform() {
    let h = harness(true).await;
    let logs = Captured::default();
    let writer = logs.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_writer(move || writer.clone())
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);

    let (token, app) = platform_login(&h).await;
    let (status, list) =
        bearer_call(&h.app, "GET", "/api/v1/platform/deletions", &token, None).await;
    assert_eq!(status, StatusCode::OK, "{list}");
    // Not on the tenant surface; not for the admins or the account's credentials.
    let (status, _) = bearer_call(&h.tenant_app, "GET", "/api/v1/me", &token, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, err) = bearer_call(&h.app, "GET", "/api/v1/platform/admins", &token, None).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{err}");
    assert_eq!(err["error"], "cli_scope");

    // Deleting a tenant now from the command line: the tool polls with the same challenge.
    let body = json!({ "tenant_id": h.tenant, "now": true, "confirm": "Default" });
    let (status, err) = bearer_call(
        &h.app,
        "POST",
        "/api/v1/platform/deletions",
        &token,
        Some(body.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::PRECONDITION_REQUIRED, "{err}");
    let challenge = err["diagnostics"]["step_up"]["challenge"].clone();
    let mut polled = body.clone();
    polled["mfa_challenge"] = challenge.clone();
    let (status, again) = bearer_call(
        &h.app,
        "POST",
        "/api/v1/platform/deletions",
        &token,
        Some(polled.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::PRECONDITION_REQUIRED);
    assert_eq!(again["diagnostics"]["step_up"]["challenge"], challenge);
    approve_in_app(&h, &app, &err).await;
    let (status, done) = bearer_call(
        &h.app,
        "POST",
        "/api/v1/platform/deletions",
        &token,
        Some(polled),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{done}");
    assert!(h.store.tenant(h.tenant).await.unwrap().is_none());

    // The token is stored and recorded only as a hash.
    let admin = admin_id(&h).await;
    let logins = h.store.platform_logins(admin).await.unwrap();
    assert_eq!(logins.len(), 1);
    assert_eq!(logins[0].token_hash, hash_token(&token));
    assert_eq!(logins[0].device_host.as_deref(), Some("build-laptop"));
    let records = h.store.audit_export(None).await.unwrap();
    let approve = records
        .iter()
        .find(|r| r.action == "platform_login.approve")
        .expect("approve recorded");
    assert_eq!(approve.actor_user_id, Some(admin.to_string()));
    let after: serde_json::Value = serde_json::from_str(approve.after.as_deref().unwrap()).unwrap();
    assert_eq!(after["host"], "build-laptop");
    assert_eq!(after["ip"], "203.0.113.9");
    let audit = serde_json::to_string(
        &records
            .iter()
            .map(|r| (&r.action, &r.before, &r.after))
            .collect::<Vec<_>>(),
    )
    .unwrap();
    assert!(!audit.contains("opngw_pt_"), "a token in the audit log");

    // Logout ends it.
    let (status, _) = form(
        &h.app,
        "/api/v1/cli/revoke",
        "203.0.113.9",
        &[("token", &token)],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(h.store.platform_logins(admin).await.unwrap().len(), 0);
    let (status, _) = bearer_call(&h.app, "GET", "/api/v1/platform/deletions", &token, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let records = h.store.audit_export(None).await.unwrap();
    assert!(records.iter().any(|r| r.action == "platform_login.revoke"));

    let mut written = Vec::new();
    written.write_all(&logs.0.lock().unwrap()).unwrap();
    let written = String::from_utf8_lossy(&written);
    assert!(!written.contains("opngw_pt_"), "a token in the log");
}

#[tokio::test]
async fn platform_logins_end_after_an_hour_idle_eight_hours_at_most_and_with_the_role() {
    let h = harness(true).await;
    let admin = admin_id(&h).await;
    let now = clock::now();
    // Crafted logins: idle past the hour, and past the eight hours although recently used.
    let mut secrets = Vec::new();
    for (expires, max) in [
        (
            now - time::Duration::minutes(1),
            now + time::Duration::hours(7),
        ),
        (
            now + time::Duration::minutes(30),
            now - time::Duration::minutes(1),
        ),
    ] {
        let secret = format!("opngw_pt_{}", Uuid::now_v7().simple());
        let login = PlatformLogin {
            id: Uuid::now_v7(),
            token_hash: hash_token(&secret),
            user_id: admin,
            client: "opngw cli".into(),
            device_host: Some("old-laptop".into()),
            device_ip: None,
            created_at: now - time::Duration::hours(8),
            last_used_at: None,
            expires_at: expires,
            max_expires_at: max,
        };
        h.store
            .create_platform_login(
                &login,
                AuditEntry::new(Some(admin), "platform_login.approve", "test"),
            )
            .await
            .unwrap();
        secrets.push(secret);
    }
    for secret in &secrets {
        let (status, err) =
            bearer_call(&h.app, "GET", "/api/v1/platform/deletions", secret, None).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{err}");
        assert_eq!(err["error"], "platform_login_expired");
    }
    let records = h.store.audit_export(None).await.unwrap();
    assert_eq!(
        records
            .iter()
            .filter(|r| r.action == "platform_login.expire")
            .count(),
        2
    );
    assert_eq!(h.store.platform_logins(admin).await.unwrap().len(), 0);

    // An operator who loses the platform admin role loses their platform logins at once.
    let (operator, _) = member(&h, "operator@example.com").await;
    let (status, body) = call(
        &h.app,
        "POST",
        "/api/v1/platform/admins",
        Some(&h.admin),
        Some(json!({ "email": "operator@example.com" })),
    )
    .await;
    assert!(status.is_success(), "{status} {body}");
    let secret = format!("opngw_pt_{}", Uuid::now_v7().simple());
    let login = PlatformLogin {
        id: Uuid::now_v7(),
        token_hash: hash_token(&secret),
        user_id: operator,
        client: "opngw cli".into(),
        device_host: Some("ops".into()),
        device_ip: Some("198.51.100.4".into()),
        created_at: now,
        last_used_at: None,
        expires_at: now + time::Duration::hours(1),
        max_expires_at: now + time::Duration::hours(8),
    };
    h.store
        .create_platform_login(
            &login,
            AuditEntry::new(Some(operator), "platform_login.approve", "test"),
        )
        .await
        .unwrap();
    let (status, _) = bearer_call(&h.app, "GET", "/api/v1/platform/deletions", &secret, None).await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = call(
        &h.app,
        "DELETE",
        &format!("/api/v1/platform/admins/{operator}"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert_eq!(h.store.platform_logins(operator).await.unwrap().len(), 0);
    let records = h.store.audit_export(None).await.unwrap();
    let revoked = records
        .iter()
        .find(|r| r.action == "platform_login.revoke")
        .expect("revocation recorded");
    assert_eq!(revoked.actor_user_id, Some(admin.to_string()));
    let before: serde_json::Value =
        serde_json::from_str(revoked.before.as_deref().unwrap()).unwrap();
    assert_eq!(before["host"], "ops");
    let (status, _) = bearer_call(&h.app, "GET", "/api/v1/platform/deletions", &secret, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn the_admin_lists_and_revokes_platform_logins_and_denials_end_attempts() {
    let h = harness(true).await;
    let (token, app) = platform_login(&h).await;
    let (status, list) = call(
        &h.app,
        "GET",
        "/api/v1/platform/cli-logins",
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{list}");
    assert_eq!(list.as_array().unwrap().len(), 1);
    assert_eq!(list[0]["host"], "build-laptop");
    // Not from the command line itself.
    let (status, _) = bearer_call(&h.app, "GET", "/api/v1/platform/cli-logins", &token, None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // A denied confirmation ends the attempt instead of asking again.
    let body = json!({ "tenant_id": h.tenant, "now": true, "confirm": "Default" });
    let (_, err) = bearer_call(
        &h.app,
        "POST",
        "/api/v1/platform/deletions",
        &token,
        Some(body.clone()),
    )
    .await;
    let challenge = err["diagnostics"]["step_up"]["challenge"]
        .as_str()
        .unwrap()
        .to_owned();
    let (status, _) = bearer(
        &h.tenant_app,
        "POST",
        &format!("/api/v1/app/mfa/challenges/{challenge}/deny"),
        &app,
        None,
    )
    .await;
    assert!(status.is_success(), "{status}");
    let mut polled = body;
    polled["mfa_challenge"] = json!(challenge);
    let (status, err) = bearer_call(
        &h.app,
        "POST",
        "/api/v1/platform/deletions",
        &token,
        Some(polled),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{err}");
    assert_eq!(err["error"], "mfa_denied");
    assert!(h.store.tenant(h.tenant).await.unwrap().is_some());

    let id = list[0]["id"].as_str().unwrap();
    let (status, _) = call(
        &h.app,
        "DELETE",
        &format!("/api/v1/platform/cli-logins/{id}"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, _) = bearer_call(&h.app, "GET", "/api/v1/platform/deletions", &token, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn device_logins_are_rate_limited_per_address() {
    let h = harness(true).await;
    for _ in 0..10 {
        let (status, body) = form(&h.app, "/api/v1/cli/device", "192.0.2.77", &[]).await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }
    let (status, err) = form(&h.app, "/api/v1/cli/device", "192.0.2.77", &[]).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{err}");
    // Another address is not affected.
    let (status, _) = form(&h.app, "/api/v1/cli/device", "192.0.2.78", &[]).await;
    assert_eq!(status, StatusCode::OK);
    // Platform logins are no tenant logins: without the app nothing is approved.
    let (_, start) = form(&h.app, "/api/v1/cli/device", "192.0.2.79", &[]).await;
    let code = start["user_code"].as_str().unwrap();
    let (status, err) = call(
        &h.app,
        "POST",
        &format!("/api/v1/device/{code}/approve"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{err}");
    assert_eq!(err["error"], "mfa_enrollment_required");
}
