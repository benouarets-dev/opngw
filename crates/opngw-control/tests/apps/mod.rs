//! Sign-in and notifications of the mobile app (ADR-0078): the console approves a sign-in, the app
//! redeems the code with its PKCE verifier and uses the app session as a bearer token.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ring::digest::{SHA256, digest};

use super::*;

const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";

fn challenge(verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(digest(&SHA256, verifier.as_bytes()))
}

/// `POST /api/v1/app/token` as the app sends it: no cookie, no `Origin`.
async fn redeem(h: &Harness, code: &str, verifier: &str) -> (StatusCode, Value) {
    redeem_at(&h.tenant_app, code, verifier).await
}

async fn redeem_at(app: &Router, code: &str, verifier: &str) -> (StatusCode, Value) {
    let request = Request::post("/api/v1/app/token")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({ "code": code, "code_verifier": verifier }).to_string(),
        ))
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

async fn approve(h: &Harness, session: &str) -> String {
    approve_at(&h.tenant_app, session).await
}

async fn approve_at(app: &Router, session: &str) -> String {
    let (status, body) = call(
        app,
        "POST",
        "/api/v1/me/app-logins/authorize",
        Some(session),
        Some(json!({ "code_challenge": challenge(VERIFIER), "name": "Anna's iPhone" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    body["code"].as_str().unwrap().to_owned()
}

async fn admin(h: &Harness) -> Uuid {
    h.store
        .user_by_email("admin@example.com")
        .await
        .unwrap()
        .unwrap()
        .id
}

#[tokio::test]
async fn the_app_signs_in_with_a_code_and_its_verifier() {
    let h = harness(true).await;
    let session = tenant_session(&h.store, admin(&h).await).await;

    // A wrong verifier uses the code up.
    let code = approve(&h, &session).await;
    let (status, body) = redeem(&h, &code, "wrong-verifier").await;
    assert_eq!(
        (status, body["error"].as_str()),
        (StatusCode::BAD_REQUEST, Some("invalid_grant"))
    );
    let (status, _) = redeem(&h, &code, VERIFIER).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let code = approve(&h, &session).await;
    let (status, body) = redeem(&h, &code, VERIFIER).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let token = body["token"].as_str().unwrap().to_owned();
    assert!(token.starts_with("opngw_app_"));
    // A code works once.
    let (status, _) = redeem(&h, &code, VERIFIER).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // The app acts as the person, also with the explicit api-version the app sends.
    let (status, me) = bearer(
        &h.tenant_app,
        "GET",
        "/api/v1/me?api-version=1",
        &token,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{me}");
    assert_eq!(me["user"]["email"], "admin@example.com");
    let path = format!("/api/v1/tenants/{}/applications", h.tenant);
    let (status, _) = bearer(&h.tenant_app, "GET", &path, &token, None).await;
    assert_eq!(status, StatusCode::OK);

    // The account's credentials stay with browser sessions.
    for (method, path) in [
        ("GET", "/api/v1/me/tokens"),
        ("GET", "/api/v1/me/passkeys"),
        ("GET", "/api/v1/account/sessions"),
        ("DELETE", "/api/v1/me"),
    ] {
        let (status, body) = bearer(&h.tenant_app, method, path, &token, None).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{method} {path}: {body}");
    }
    let (status, _) = bearer(
        &h.tenant_app,
        "POST",
        "/api/v1/me/app-logins/authorize",
        &token,
        Some(json!({ "code_challenge": challenge(VERIFIER), "name": "x" })),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    // App sessions belong to the tenant surface.
    let (status, _) = bearer(&h.app, "GET", "/api/v1/me", &token, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // The console lists the sign-in.
    let (status, logins) = call(
        &h.tenant_app,
        "GET",
        "/api/v1/me/app-logins",
        Some(&session),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(logins[0]["label"], "Anna's iPhone");
    assert_eq!(logins[0]["push"], false);

    // Signing out in the app ends the session.
    let (status, _) = bearer(&h.tenant_app, "DELETE", "/api/v1/app/session", &token, None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, _) = bearer(&h.tenant_app, "GET", "/api/v1/me", &token, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn the_platform_console_signs_the_app_in_for_updates_only() {
    let h = harness(true).await;

    // A code of the platform console is not redeemable at the tenant API (and is used up).
    let code = approve_at(&h.app, &h.admin).await;
    let (status, body) = redeem_at(&h.tenant_app, &code, VERIFIER).await;
    assert_eq!(
        (status, body["error"].as_str()),
        (StatusCode::BAD_REQUEST, Some("invalid_grant"))
    );
    let (status, _) = redeem_at(&h.app, &code, VERIFIER).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    // Nor the other way round.
    let tenant = tenant_session(&h.store, admin(&h).await).await;
    let code = approve(&h, &tenant).await;
    let (status, _) = redeem_at(&h.app, &code, VERIFIER).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let code = approve_at(&h.app, &h.admin).await;
    let (status, body) = redeem_at(&h.app, &code, VERIFIER).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let token = body["token"].as_str().unwrap().to_owned();

    // The platform app session acts as the platform admin, for the updates only.
    let (status, me) = bearer(&h.app, "GET", "/api/v1/me", &token, None).await;
    assert_eq!(status, StatusCode::OK, "{me}");
    let (status, body) = bearer(&h.app, "GET", "/api/v1/platform/updates", &token, None).await;
    assert!(
        status != StatusCode::UNAUTHORIZED && status != StatusCode::FORBIDDEN,
        "{status} {body}"
    );
    for (method, path) in [
        ("GET", "/api/v1/platform/admins"),
        ("GET", "/api/v1/platform/secrets"),
        ("GET", "/api/v1/organizations"),
        ("GET", "/api/v1/me/app-logins"),
        ("PUT", "/api/v1/app/push"),
        ("DELETE", "/api/v1/me"),
    ] {
        let (status, body) = bearer(&h.app, method, path, &token, None).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{method} {path}: {body}");
    }
    // It is valid only on the platform surface.
    let (status, _) = bearer(&h.tenant_app, "GET", "/api/v1/me", &token, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Each console lists the sign-ins it approved.
    let (_, logins) = call(&h.app, "GET", "/api/v1/me/app-logins", Some(&h.admin), None).await;
    assert_eq!(logins.as_array().unwrap().len(), 1, "{logins}");
    let (_, logins) = call(
        &h.tenant_app,
        "GET",
        "/api/v1/me/app-logins",
        Some(&tenant),
        None,
    )
    .await;
    assert_eq!(logins.as_array().unwrap().len(), 0, "{logins}");

    let (status, _) = bearer(&h.app, "DELETE", "/api/v1/app/session", &token, None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, _) = bearer(&h.app, "GET", "/api/v1/me", &token, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn the_console_ends_an_app_session() {
    let h = harness(true).await;
    let session = tenant_session(&h.store, admin(&h).await).await;
    let code = approve(&h, &session).await;
    let (_, body) = redeem(&h, &code, VERIFIER).await;
    let token = body["token"].as_str().unwrap().to_owned();
    let id = body["id"].as_str().unwrap().to_owned();
    let (status, _) = call(
        &h.tenant_app,
        "DELETE",
        &format!("/api/v1/me/app-logins/{id}"),
        Some(&session),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, _) = bearer(&h.tenant_app, "GET", "/api/v1/me", &token, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

/// A stand-in for the Expo push service: records messages, forgets one device.
async fn push_service(seen: Arc<Mutex<Vec<Value>>>) -> String {
    let app = Router::new().route(
        "/send",
        axum::routing::post(move |axum::Json(body): axum::Json<Value>| {
            let seen = Arc::clone(&seen);
            async move {
                let tickets: Vec<Value> = body
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|m| {
                        seen.lock().unwrap().push(m.clone());
                        if m["to"] == "ExponentPushToken[gone]" {
                            json!({ "status": "error", "message": "gone",
                                    "details": { "error": "DeviceNotRegistered" } })
                        } else {
                            json!({ "status": "ok", "id": "x" })
                        }
                    })
                    .collect();
                axum::Json(json!({ "data": tickets }))
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    format!("http://{address}/send")
}

#[tokio::test]
async fn notifications_reach_the_devices_that_asked_for_them() {
    let h = harness(true).await;
    let session = tenant_session(&h.store, admin(&h).await).await;
    let mut tokens = Vec::new();
    for _ in 0..3 {
        let code = approve(&h, &session).await;
        let (_, body) = redeem(&h, &code, VERIFIER).await;
        tokens.push(body["token"].as_str().unwrap().to_owned());
    }
    // Only the app session itself sets its push token.
    let (status, _) = call(
        &h.tenant_app,
        "PUT",
        "/api/v1/app/push",
        Some(&session),
        Some(json!({ "token": "ExponentPushToken[a]", "events": ["deployment_failed"] })),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = bearer(
        &h.tenant_app,
        "PUT",
        "/api/v1/app/push",
        &tokens[0],
        Some(json!({ "token": "ExponentPushToken[a]", "events": ["unknown"] })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    for (token, device, events) in [
        (
            &tokens[0],
            "ExponentPushToken[a]",
            json!(["deployment_failed"]),
        ),
        (
            &tokens[1],
            "ExponentPushToken[gone]",
            json!(["deployment_failed", "security_event"]),
        ),
        (
            &tokens[2],
            "ExponentPushToken[c]",
            json!(["security_event"]),
        ),
    ] {
        let (status, body) = bearer(
            &h.tenant_app,
            "PUT",
            "/api/v1/app/push",
            token,
            Some(json!({ "token": device, "events": events })),
        )
        .await;
        assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    }

    let seen = Arc::new(Mutex::new(Vec::new()));
    let endpoint = push_service(Arc::clone(&seen)).await;
    let push = opngw_control::apps::Push::new(
        &opngw_control::config::PushConfig {
            endpoint: Url::parse(&endpoint).unwrap(),
            ..Default::default()
        },
        h.store.clone(),
    )
    .unwrap();
    let message = opngw_control::apps::Message {
        title: "api: deployment failed".into(),
        body: "The deployment to production failed.".into(),
        data: std::collections::BTreeMap::from([("tenant", h.tenant.to_string())]),
    };
    push.send(h.tenant, "deployment_failed", &message)
        .await
        .unwrap();
    let mut to: Vec<String> = seen
        .lock()
        .unwrap()
        .iter()
        .map(|m| m["to"].as_str().unwrap().to_owned())
        .collect();
    to.sort();
    assert_eq!(to, ["ExponentPushToken[a]", "ExponentPushToken[gone]"]);
    assert_eq!(
        seen.lock().unwrap()[0]["data"]["tenant"],
        h.tenant.to_string()
    );

    // The device the service no longer knows is forgotten.
    let (_, logins) = call(
        &h.tenant_app,
        "GET",
        "/api/v1/me/app-logins",
        Some(&session),
        None,
    )
    .await;
    let with_push = logins
        .as_array()
        .unwrap()
        .iter()
        .filter(|l| l["push"] == true)
        .count();
    assert_eq!(with_push, 2);

    // Turning notifications off in the app.
    let (status, _) = bearer(
        &h.tenant_app,
        "DELETE",
        "/api/v1/app/push",
        &tokens[0],
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    seen.lock().unwrap().clear();
    push.send(h.tenant, "deployment_failed", &message)
        .await
        .unwrap();
    assert!(seen.lock().unwrap().is_empty());
}

/// `POST` as an app sends it: no cookie, no `Origin`.
async fn post_plain(app: &Router, path: &str, body: Value) -> (StatusCode, Value) {
    let request = Request::post(path)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body.to_string()))
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

#[tokio::test]
async fn the_discovery_document_names_the_installation_parts() {
    let h = harness(true).await;
    for app in [&h.tenant_app, &h.app] {
        let (status, body) = call(app, "GET", "/.well-known/opngw-configuration", None, None).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["version"], 1);
        assert_eq!(body["console"], ORIGIN);
        assert_eq!(body["api"], ORIGIN);
        assert!(body.get("registry").is_some());
        // The harness switches push off.
        assert_eq!(body["push"]["provider"], "none");
        assert_eq!(body["push"]["relay_url"], Value::Null);
    }
}

#[tokio::test]
async fn a_pairing_code_connects_its_app_once() {
    let h = harness(true).await;
    let session = tenant_session(&h.store, admin(&h).await).await;
    let (status, pairing) = call(
        &h.tenant_app,
        "POST",
        "/api/v1/me/app-pairings",
        Some(&session),
        Some(json!({ "client": "authenticator" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{pairing}");
    let code = pairing["code"].as_str().unwrap().to_owned();
    assert_eq!(
        pairing["url"],
        format!("{ORIGIN}/authenticator/connect?code={code}")
    );

    // The wrong app gets 409 and the code stays valid.
    let connect =
        |client: &str| json!({ "code": code, "device_name": "Anna's iPhone", "client": client });
    let (status, _) = post_plain(&h.tenant_app, "/api/v1/app/connect", connect("app")).await;
    assert_eq!(status, StatusCode::CONFLICT);
    // Not on the platform API.
    let (status, _) = post_plain(&h.app, "/api/v1/app/connect", connect("authenticator")).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, body) = post_plain(
        &h.tenant_app,
        "/api/v1/app/connect",
        connect("authenticator"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let token = body["token"].as_str().unwrap().to_owned();
    assert!(token.starts_with("opngw_app_"));
    let (status, body) = post_plain(
        &h.tenant_app,
        "/api/v1/app/connect",
        connect("authenticator"),
    )
    .await;
    assert_eq!(
        (status, body["error"].as_str()),
        (StatusCode::BAD_REQUEST, Some("invalid_grant")),
        "single use"
    );

    // Authenticator reaches only /app/* and reading /me.
    let (status, me) = bearer(&h.tenant_app, "GET", "/api/v1/me", &token, None).await;
    assert_eq!(status, StatusCode::OK, "{me}");
    let path = format!("/api/v1/tenants/{}/applications", h.tenant);
    let (status, _) = bearer(&h.tenant_app, "GET", &path, &token, None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (_, logins) = call(
        &h.tenant_app,
        "GET",
        "/api/v1/me/app-logins",
        Some(&session),
        None,
    )
    .await;
    assert_eq!(logins[0]["client"], "authenticator");
    assert_eq!(logins[0]["label"], "Anna's iPhone");

    // Only browser sessions make codes; a new code replaces the previous one.
    let (status, _) = bearer(
        &h.tenant_app,
        "POST",
        "/api/v1/me/app-pairings",
        &token,
        Some(json!({ "client": "app" })),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let mut codes = Vec::new();
    for _ in 0..2 {
        let (_, pairing) = call(
            &h.app,
            "POST",
            "/api/v1/me/app-pairings",
            Some(&h.admin),
            Some(json!({ "client": "app" })),
        )
        .await;
        // The platform console's QR code points at the console too.
        assert!(
            pairing["url"]
                .as_str()
                .unwrap()
                .starts_with(&format!("{ORIGIN}/app/connect?code="))
        );
        codes.push(pairing["code"].as_str().unwrap().to_owned());
    }
    let body = |code: &str| json!({ "code": code, "device_name": "", "client": "app" });
    let (status, _) = post_plain(&h.tenant_app, "/api/v1/app/connect", body(&codes[0])).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, answer) = post_plain(&h.tenant_app, "/api/v1/app/connect", body(&codes[1])).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let (status, _) = bearer(
        &h.tenant_app,
        "GET",
        &path,
        answer["token"].as_str().unwrap(),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "the opngw app keeps its reach");
}
