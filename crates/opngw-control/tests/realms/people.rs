//! People of user directories for applications (management tokens) and for themselves: export and
//! deletion (ADR-0051).

use super::*;

#[tokio::test]
async fn custom_profile_schema_enforces_types_and_exports_values() {
    let s = setup().await;
    let mut browser = join(&s, "ada@example.com").await;
    let me = browser.get("/login/v1/me").await;
    let user = me.body["user"]["id"].as_str().unwrap();
    let definitions = format!("{}/attributes", s.base);
    let values = format!("{}/users/{user}/attributes", s.base);
    let admin = Some(s.h.admin.as_str());
    let (status, _) = call(
        &s.h.app,
        "PUT",
        &format!("{definitions}/staff"),
        admin,
        Some(json!({"kind":"boolean","label":"Full-time"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = call(
        &s.h.app,
        "PUT",
        &values,
        admin,
        Some(json!({"staff":false})),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, _) = call(
        &s.h.app,
        "PUT",
        &values,
        admin,
        Some(json!({"staff":"false"})),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    let other = realm(&s.h, "Other", "id.other.example").await;
    let path = format!(
        "/api/v1/tenants/{}/realms/{other}/users/{user}/attributes",
        s.h.tenant
    );
    assert_eq!(
        call(&s.h.app, "GET", &path, admin, None).await.0,
        StatusCode::NOT_FOUND
    );
    let export = browser.get("/login/v1/me/export").await;
    assert_eq!(export.body["attributes"], json!({"staff":false}));
    let (status, _) = call(
        &s.h.app,
        "DELETE",
        &format!("{definitions}/staff"),
        admin,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (_, body) = call(&s.h.app, "GET", &values, admin, None).await;
    assert_eq!(body, json!({}));
}

async fn token(s: &Setup, scopes: &[&str]) -> String {
    let body = json!({ "name": "backend", "tenant_id": s.h.tenant, "scopes": scopes,
        "expires_in_days": 30 });
    let created = create(&s.h, "/api/v1/me/tokens", body).await;
    created["secret"].as_str().unwrap().to_owned()
}

async fn bearer(
    s: &Setup,
    token: &str,
    method: &str,
    path: &str,
    body: Option<Value>,
) -> StatusCode {
    let mut request = Request::builder()
        .method(method)
        .uri(path)
        .header("authorization", format!("Bearer {token}"));
    if body.is_some() {
        request = request.header("content-type", "application/json");
    }
    let body = body.map_or_else(Body::empty, |b| Body::from(b.to_string()));
    s.h.tenant_app
        .clone()
        .oneshot(request.body(body).unwrap())
        .await
        .unwrap()
        .status()
}

#[tokio::test]
async fn realms_people_with_scoped_tokens() {
    let s = setup().await;
    join(&s, "ada@example.com").await;
    let (_, page) = call(
        &s.h.app,
        "GET",
        &format!("{}/users", s.base),
        Some(&s.h.admin),
        None,
    )
    .await;
    let user = page["users"][0]["id"].as_str().unwrap().to_owned();
    let read = token(&s, &["people:read"]).await;
    let manage = token(&s, &["people:manage"]).await;
    let config = token(&s, &["config:read", "config:write"]).await;
    let person = format!("{}/users/{user}", s.base);
    let (ok, no) = (StatusCode::OK, StatusCode::FORBIDDEN);
    let invite = json!({ "email": "bob@example.com" });
    let organization = json!({ "name": "Acme" });
    let role = json!({ "name": "clerk", "kind": "organization" });
    let recovery = json!({ "show": true });
    let update = json!({ "display_name": "Ada", "disabled": false });
    for (method, path, body, expected) in [
        ("GET", format!("{}/users", s.base), None, [ok, ok, no]),
        (
            "GET",
            format!("{}/organizations", s.base),
            None,
            [ok, ok, no],
        ),
        ("GET", format!("{}/roles", s.base), None, [ok, ok, ok]),
        ("GET", format!("{person}/export"), None, [no, ok, no]),
        ("PUT", person.clone(), Some(update), [no, ok, no]),
        (
            "POST",
            format!("{}/invitations", s.base),
            Some(invite),
            [no, StatusCode::CREATED, no],
        ),
        (
            "POST",
            format!("{}/organizations", s.base),
            Some(organization),
            [no, StatusCode::CREATED, no],
        ),
        // What takes over accounts, defines rights or deletes everything is for people only.
        (
            "POST",
            format!("{}/roles", s.base),
            Some(role),
            [no, no, no],
        ),
        (
            "POST",
            format!("{person}/recovery"),
            Some(recovery),
            [no, no, no],
        ),
        ("DELETE", format!("{person}/totp"), None, [no, no, no]),
        ("DELETE", s.base.clone(), None, [no, no, no]),
        ("POST", format!("{}/rotate-key", s.base), None, [no, no, ok]),
    ] {
        for (token, expected) in [&read, &manage, &config].into_iter().zip(expected) {
            let status = bearer(&s, token, method, &path, body.clone()).await;
            let fits = status == expected || (expected == ok && status.is_success());
            assert!(fits, "{method} {path}: {status} instead of {expected}");
        }
    }
    // Nothing else of the tenant.
    let path = format!("/api/v1/tenants/{}/routes", s.h.tenant);
    assert!(
        bearer(&s, &manage, "GET", &path, None)
            .await
            .is_client_error()
    );
    assert_eq!(
        bearer(&s, &manage, "DELETE", &person, None).await,
        StatusCode::NO_CONTENT
    );
}

#[tokio::test]
async fn realms_people_export_and_delete_themselves() {
    let s = setup().await;
    let mut ada = join(&s, "ada@example.com").await;
    let mut bob = join(&s, "bob@example.com").await;
    let role = create(
        &s.h,
        &format!("{}/roles", s.base),
        json!({ "name": "admin", "kind": "organization", "manage_members": true }),
    )
    .await;
    let org = create(
        &s.h,
        &format!("{}/organizations", s.base),
        json!({ "name": "Acme" }),
    )
    .await;
    let me = ada.get("/login/v1/me").await;
    let (_, page) = call(
        &s.h.app,
        "GET",
        &format!("{}/users", s.base),
        Some(&s.h.admin),
        None,
    )
    .await;
    for user in page["users"].as_array().unwrap() {
        let roles = if user["id"] == me.body["user"]["id"] {
            json!([role["id"]])
        } else {
            json!([])
        };
        let path = format!(
            "{}/organizations/{}/members/{}",
            s.base,
            org["id"].as_str().unwrap(),
            user["id"].as_str().unwrap()
        );
        let body = Some(json!({ "roles": roles }));
        let (status, _) = call(&s.h.app, "PUT", &path, Some(&s.h.admin), body).await;
        assert_eq!(status, StatusCode::NO_CONTENT);
    }
    let export = ada.get("/login/v1/me/export").await;
    assert_eq!(export.body["user"]["email"], "ada@example.com");
    assert_eq!(
        export.body["organizations"],
        json!([{ "name": "Acme", "roles": ["admin"] }])
    );
    let text = export.body.to_string();
    assert!(!text.contains("argon2") && !text.contains("hash"), "{text}");

    let erase = |email: &str| Some(("application/json", json!({ "email": email }).to_string()));
    // Not by mistake, not leaving others without anybody who manages, not from another session.
    let wrong = bob
        .send("DELETE", "/login/v1/me", &[], erase("ada@example.com"))
        .await;
    assert_eq!(wrong.body["error"], "wrong_email");
    let last = ada
        .send("DELETE", "/login/v1/me", &[], erase("ada@example.com"))
        .await;
    assert_eq!(last.body["error"], "last_manager");
    let mut nobody = Browser::new(&s.h.login, "id.example.com");
    let out = nobody
        .send("DELETE", "/login/v1/me", &[], erase("ada@example.com"))
        .await;
    assert_eq!(out.status, StatusCode::UNAUTHORIZED);
    let gone = bob
        .send("DELETE", "/login/v1/me", &[], erase("Bob@example.com"))
        .await;
    assert_eq!(gone.status, StatusCode::NO_CONTENT, "{}", gone.body);
    assert_eq!(
        bob.get("/login/v1/me").await.status,
        StatusCode::UNAUTHORIZED
    );
    // Alone, the organization may be left behind.
    let gone = ada
        .send("DELETE", "/login/v1/me", &[], erase("ada@example.com"))
        .await;
    assert_eq!(gone.status, StatusCode::NO_CONTENT, "{}", gone.body);
    // The audit log knows that, but no address.
    let (_, audit) = call(
        &s.h.app,
        "GET",
        &format!("/api/v1/tenants/{}/audit?limit=500", s.h.tenant),
        Some(&s.h.admin),
        None,
    )
    .await;
    let text = audit.to_string();
    assert!(text.contains("realm.user_erased"));
    assert!(!text.contains("ada@example.com") && text.contains("a…@example.com"));
}
