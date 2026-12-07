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
    // The push is content-free; the app fetches the content.
    let sent = seen.lock().unwrap()[0].clone();
    assert_eq!(
        (sent["title"].as_str(), sent["body"].as_str()),
        (Some("opngw"), Some("New activity"))
    );
    assert_eq!(sent["data"], json!({}));
    let (status, pending) = bearer(
        &h.tenant_app,
        "GET",
        "/api/v1/app/notifications",
        &tokens[0],
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{pending}");
    let list = pending["notifications"].as_array().unwrap();
    assert_eq!(list.len(), 1, "{pending}");
    assert_eq!(list[0]["title"], "api: deployment failed");
    assert_eq!(list[0]["category"], "deployment_failed");
    assert_eq!(list[0]["data"]["tenant"], h.tenant.to_string());
    // Session 2 did not ask for failed deployments.
    let (_, other) = bearer(
        &h.tenant_app,
        "GET",
        "/api/v1/app/notifications",
        &tokens[2],
        None,
    )
    .await;
    assert_eq!(other["notifications"], json!([]));
    // Acknowledged notifications are gone.
    let (status, _) = bearer(
        &h.tenant_app,
        "POST",
        "/api/v1/app/notifications/ack",
        &tokens[0],
        Some(json!({ "ids": [list[0]["id"]] })),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (_, pending) = bearer(
        &h.tenant_app,
        "GET",
        "/api/v1/app/notifications",
        &tokens[0],
        None,
    )
    .await;
    assert_eq!(pending["notifications"], json!([]));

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

/// Connects `client` with a pairing code and confirms it with the console's number: an active
/// app session.
pub(super) async fn paired(h: &Harness, session: &str, client: &str) -> String {
    let (status, pairing) = call(
        &h.tenant_app,
        "POST",
        "/api/v1/me/app-pairings",
        Some(session),
        Some(json!({ "client": client })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{pairing}");
    let (status, body) = post_plain(
        &h.tenant_app,
        "/api/v1/app/connect",
        json!({ "code": pairing["code"], "device_name": "Phone", "client": client }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let token = body["token"].as_str().unwrap().to_owned();
    let (_, view) = call(
        &h.tenant_app,
        "GET",
        &format!(
            "/api/v1/me/app-pairings/{}",
            pairing["id"].as_str().unwrap()
        ),
        Some(session),
        None,
    )
    .await;
    let (status, answer) = bearer(
        &h.tenant_app,
        "POST",
        "/api/v1/app/pairing/confirm",
        &token,
        Some(json!({ "number": view["number"] })),
    )
    .await;
    assert_eq!(
        (status, answer["status"].as_str()),
        (StatusCode::OK, Some("active"))
    );
    token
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

    // Pending until confirmed with the console's number: only /me and the pairing.
    let (status, me) = bearer(&h.tenant_app, "GET", "/api/v1/me", &token, None).await;
    assert_eq!(status, StatusCode::OK, "{me}");
    let (status, body) = bearer(
        &h.tenant_app,
        "GET",
        "/api/v1/app/push/config",
        &token,
        None,
    )
    .await;
    assert_eq!(
        (status, body["error"].as_str()),
        (StatusCode::FORBIDDEN, Some("pairing_pending"))
    );
    let (status, state) = bearer(&h.tenant_app, "GET", "/api/v1/app/pairing", &token, None).await;
    assert_eq!(status, StatusCode::OK, "{state}");
    assert_eq!(state["status"], "pending");
    assert_eq!(state["client"], "authenticator");
    assert_eq!(state["surface"], "console");
    let numbers: Vec<i64> = serde_json::from_value(state["numbers"].clone()).unwrap();
    assert_eq!(numbers.len(), 3);
    let follow = format!(
        "/api/v1/me/app-pairings/{}",
        pairing["id"].as_str().unwrap()
    );
    let (status, view) = call(&h.tenant_app, "GET", &follow, Some(&session), None).await;
    assert_eq!(status, StatusCode::OK, "{view}");
    assert_eq!(view["status"], "scanned");
    assert_eq!(view["device_name"], "Anna's iPhone");
    let number = view["number"].as_i64().unwrap();
    assert!(numbers.contains(&number));
    let (status, answer) = bearer(
        &h.tenant_app,
        "POST",
        "/api/v1/app/pairing/confirm",
        &token,
        Some(json!({ "number": number })),
    )
    .await;
    assert_eq!(
        (status, answer["status"].as_str()),
        (StatusCode::OK, Some("active"))
    );
    let (_, view) = call(&h.tenant_app, "GET", &follow, Some(&session), None).await;
    assert_eq!(
        (view["status"].as_str(), view["number"].as_i64()),
        (Some("active"), None)
    );
    // Confirming again keeps it active.
    let (_, answer) = bearer(
        &h.tenant_app,
        "POST",
        "/api/v1/app/pairing/confirm",
        &token,
        Some(json!({ "number": number + 1 })),
    )
    .await;
    assert_eq!(answer["status"], "active");
    let (_, state) = bearer(&h.tenant_app, "GET", "/api/v1/app/pairing", &token, None).await;
    assert_eq!(
        (
            state["status"].as_str(),
            state["numbers"].as_array().map(Vec::len)
        ),
        (Some("active"), Some(0))
    );

    // Authenticator reaches only /app/* and reading /me.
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
    let app = answer["token"].as_str().unwrap().to_owned();
    let (_, state) = bearer(&h.tenant_app, "GET", "/api/v1/app/pairing", &app, None).await;
    assert_eq!(state["surface"], "platform");
    let (_, view) = call(
        &h.app,
        "GET",
        &format!("/api/v1/me/app-pairings/{}", state["id"].as_str().unwrap()),
        Some(&h.admin),
        None,
    )
    .await;
    bearer(
        &h.tenant_app,
        "POST",
        "/api/v1/app/pairing/confirm",
        &app,
        Some(json!({ "number": view["number"] })),
    )
    .await;
    let (status, _) = bearer(&h.tenant_app, "GET", &path, &app, None).await;
    assert_eq!(status, StatusCode::OK, "the opngw app keeps its reach");
}

/// A P-256 key in a `.p8` file like Apple's, and its public key.
fn apns_key(dir: &std::path::Path) -> (std::path::PathBuf, Vec<u8>) {
    use base64::engine::general_purpose::STANDARD;
    use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
    let rng = ring::rand::SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
    let key =
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &rng).unwrap();
    let pem = format!(
        "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
        STANDARD.encode(pkcs8.as_ref())
    );
    let path = dir.join("AuthKey.p8");
    std::fs::write(&path, pem).unwrap();
    (path, key.public_key().as_ref().to_vec())
}

/// A fake APNs (HTTP/2 without TLS): records requests, `410` for the device `dead`.
async fn fake_apns(seen: Arc<Mutex<Vec<(String, axum::http::HeaderMap, String)>>>) -> String {
    let app = Router::new().route(
        "/3/device/{device}",
        axum::routing::post(
            move |axum::extract::Path(device): axum::extract::Path<String>,
                  headers: axum::http::HeaderMap,
                  body: String| {
                let seen = Arc::clone(&seen);
                async move {
                    seen.lock().unwrap().push((device.clone(), headers, body));
                    if device == "dead" {
                        (
                            StatusCode::GONE,
                            axum::Json(json!({ "reason": "Unregistered" })),
                        )
                    } else {
                        (StatusCode::OK, axum::Json(json!({})))
                    }
                }
            },
        ),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    format!("http://{address}")
}

fn temp_dir() -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("opngw-push-{}", Uuid::now_v7()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[tokio::test]
async fn apns_wakes_devices_with_the_content_free_payload() {
    use opngw_control::store::AppLoginStore;
    let h = harness(true).await;
    let session = tenant_session(&h.store, admin(&h).await).await;
    let dir = temp_dir();
    let (key_file, public_key) = apns_key(&dir);
    let seen = Arc::new(Mutex::new(Vec::new()));
    let endpoint = fake_apns(Arc::clone(&seen)).await;
    let config = opngw_control::config::PushConfig {
        provider: Some(opngw_control::config::PushProvider::Apns),
        apns: Some(opngw_control::config::ApnsConfig {
            key_file,
            key_id: "6DC997Z8Q5".into(),
            team_id: "4RBG3Z66U3".into(),
            topics: vec!["com.opngw.app".into(), "com.opngw.authenticator".into()],
            endpoint: Some(Url::parse(&endpoint).unwrap()),
        }),
        ..Default::default()
    };
    let push = Arc::new(opngw_control::apps::Push::new(&config, h.store.clone()).unwrap());

    let mut tokens = Vec::new();
    for _ in 0..2 {
        let code = approve(&h, &session).await;
        let (_, body) = redeem(&h, &code, VERIFIER).await;
        tokens.push(body["token"].as_str().unwrap().to_owned());
    }
    // The harness's API has no [push.apns]: registrations need it.
    let register = |token: &str| {
        json!({ "provider": "apns", "token": token, "environment": "sandbox",
                "bundle_id": "com.opngw.app", "events": ["deployment_failed"] })
    };
    let (status, _) = bearer(
        &h.tenant_app,
        "PUT",
        "/api/v1/app/push",
        &tokens[0],
        Some(register("ab12")),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    // So the devices are registered through the store, as the API stores them.
    let logins = h.store.app_logins(admin(&h).await).await.unwrap();
    for (login, device) in logins.iter().zip(["ab12cd", "dead"]) {
        h.store
            .set_app_push(
                login.id,
                Some(&opngw_control::store::PushRegistration {
                    provider: "apns".into(),
                    token: device.into(),
                    environment: Some("sandbox".into()),
                    bundle_id: Some("com.opngw.app".into()),
                }),
                &["deployment_failed".to_owned()],
            )
            .await
            .unwrap();
    }
    let message = opngw_control::apps::Message {
        title: "api: deployment failed".into(),
        body: "The deployment to production failed.".into(),
        data: std::collections::BTreeMap::from([("tenant", h.tenant.to_string())]),
    };
    push.send(h.tenant, "deployment_failed", &message)
        .await
        .unwrap();
    let requests = seen.lock().unwrap().clone();
    assert_eq!(requests.len(), 2);
    for (_, headers, body) in &requests {
        assert_eq!(body, opngw_control::push::PAYLOAD);
        assert_eq!(headers["apns-topic"], "com.opngw.app");
        assert_eq!(headers["apns-push-type"], "alert");
        assert_eq!(headers["apns-priority"], "10");
        // The provider token is an ES256 JWT of the key.
        let jwt = headers["authorization"]
            .to_str()
            .unwrap()
            .strip_prefix("bearer ")
            .unwrap();
        let (input, signature) = jwt.rsplit_once('.').unwrap();
        ring::signature::UnparsedPublicKey::new(
            &ring::signature::ECDSA_P256_SHA256_FIXED,
            &public_key,
        )
        .verify(
            input.as_bytes(),
            &URL_SAFE_NO_PAD.decode(signature).unwrap(),
        )
        .unwrap();
        let header: Value = serde_json::from_slice(
            &URL_SAFE_NO_PAD
                .decode(input.split('.').next().unwrap())
                .unwrap(),
        )
        .unwrap();
        assert_eq!(header, json!({ "alg": "ES256", "kid": "6DC997Z8Q5" }));
    }
    // The gone device is forgotten, the other keeps its registration.
    let with_push: Vec<_> = h
        .store
        .app_logins(admin(&h).await)
        .await
        .unwrap()
        .into_iter()
        .filter_map(|l| l.push.map(|p| p.token))
        .collect();
    assert_eq!(with_push, ["ab12cd"]);
    std::fs::remove_dir_all(dir).unwrap();
}

/// A stub of the relay: registers installations and checks the signature of each push.
#[derive(Default)]
struct RelayStub {
    keys: Mutex<Vec<(String, Vec<u8>)>>,
    pushes: Mutex<Vec<String>>,
    nonces: Mutex<std::collections::HashSet<String>>,
    /// Live Activity bodies (they carry a `kind`).
    live: Mutex<Vec<Value>>,
}

async fn relay_stub(stub: Arc<RelayStub>) -> String {
    use axum::routing::post;
    let installations = Arc::clone(&stub);
    let app = Router::new()
        .route(
            "/v1/installations",
            post(move |axum::Json(body): axum::Json<Value>| {
                let stub = Arc::clone(&installations);
                async move {
                    let key = URL_SAFE_NO_PAD
                        .decode(body["public_key"].as_str().unwrap())
                        .unwrap();
                    assert_eq!(key.len(), 32);
                    let id = format!("inst-{}", stub.keys.lock().unwrap().len() + 1);
                    stub.keys.lock().unwrap().push((id.clone(), key));
                    (
                        StatusCode::CREATED,
                        axum::Json(json!({ "installation_id": id })),
                    )
                }
            }),
        )
        .route(
            "/v1/push",
            post(
                move |headers: axum::http::HeaderMap, body: axum::body::Bytes| {
                    let stub = Arc::clone(&stub);
                    async move {
                        let header = |name: &str| headers[name].to_str().unwrap().to_owned();
                        let digest = header("content-digest");
                        assert_eq!(digest, opngw_control::push::relay::content_digest(&body));
                        let auth = header("authorization");
                        let installation = auth.split('"').nth(1).unwrap().to_owned();
                        let signature = auth.split('"').nth(3).unwrap();
                        let key = stub
                            .keys
                            .lock()
                            .unwrap()
                            .iter()
                            .find(|(id, _)| *id == installation)
                            .map(|(_, key)| key.clone());
                        let Some(key) = key else {
                            return (
                                StatusCode::UNAUTHORIZED,
                                axum::Json(json!({ "error": "unknown_installation" })),
                            );
                        };
                        let nonce = header("x-opngw-nonce");
                        assert_eq!(URL_SAFE_NO_PAD.decode(&nonce).unwrap().len(), 16);
                        assert!(stub.nonces.lock().unwrap().insert(nonce.clone()), "fresh");
                        let signed = opngw_control::push::relay::signing_string(
                            "POST",
                            "/v1/push",
                            &header("date"),
                            &digest,
                            &nonce,
                        );
                        ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, &key)
                            .verify(
                                signed.as_bytes(),
                                &URL_SAFE_NO_PAD.decode(signature).unwrap(),
                            )
                            .unwrap();
                        let body: Value = serde_json::from_slice(&body).unwrap();
                        if body.get("kind").is_some() {
                            stub.live.lock().unwrap().push(body);
                            return (StatusCode::ACCEPTED, axum::Json(json!({})));
                        }
                        assert_eq!(body.as_object().unwrap().len(), 1, "the relay token only");
                        let token = body["relay_token"].as_str().unwrap().to_owned();
                        stub.pushes.lock().unwrap().push(token.clone());
                        if token == "gone" {
                            (
                                StatusCode::GONE,
                                axum::Json(json!({ "error": "unregistered" })),
                            )
                        } else {
                            (StatusCode::ACCEPTED, axum::Json(json!({})))
                        }
                    }
                },
            ),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    format!("http://{address}")
}

#[tokio::test]
async fn the_relay_gets_signed_pushes_of_relay_tokens_only() {
    let h = harness(true).await;
    let session = tenant_session(&h.store, admin(&h).await).await;
    let stub = Arc::new(RelayStub::default());
    let url = relay_stub(Arc::clone(&stub)).await;
    let dir = temp_dir();
    let key_file = dir.join("push-relay.key");
    let config = opngw_control::config::PushConfig {
        provider: Some(opngw_control::config::PushProvider::Relay),
        relay: opngw_control::config::RelayConfig {
            url: Url::parse(&url).unwrap(),
            installation_key_file: Some(key_file.clone()),
        },
        ..Default::default()
    };
    let push = opngw_control::apps::Push::new(&config, h.store.clone()).unwrap();

    let mut tokens = Vec::new();
    for _ in 0..2 {
        let code = approve(&h, &session).await;
        let (_, body) = redeem(&h, &code, VERIFIER).await;
        tokens.push(body["token"].as_str().unwrap().to_owned());
    }
    for (token, relay_token) in tokens.iter().zip(["sealed.relay-token_1", "gone"]) {
        let (status, body) = bearer(
            &h.tenant_app,
            "PUT",
            "/api/v1/app/push",
            token,
            Some(
                json!({ "provider": "relay", "token": relay_token, "environment": "production",
                         "bundle_id": "com.opngw.app", "events": ["security_event"] }),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    }
    let message = opngw_control::apps::Message {
        title: "Security events".into(),
        body: "3 new security event(s) on the firewall".into(),
        data: std::collections::BTreeMap::from([("tenant", h.tenant.to_string())]),
    };
    push.send(h.tenant, "security_event", &message)
        .await
        .unwrap();
    let mut pushed = stub.pushes.lock().unwrap().clone();
    pushed.sort();
    assert_eq!(pushed, ["gone", "sealed.relay-token_1"]);
    // The key was created (private) and the installation registered once.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&key_file).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    assert_eq!(stub.keys.lock().unwrap().len(), 1);
    let id = std::fs::read_to_string(dir.join("push-relay.key.installation")).unwrap();
    assert_eq!(id, "inst-1");

    // The relay forgot the installation: the control plane registers again once.
    stub.keys.lock().unwrap().clear();
    push.send(h.tenant, "security_event", &message)
        .await
        .unwrap();
    assert_eq!(stub.keys.lock().unwrap()[0].0, "inst-1");
    assert_eq!(
        stub.pushes.lock().unwrap().len(),
        3,
        "the gone device was forgotten"
    );

    // The apps learn the installation id from the push config, to bind their relay tokens to it.
    PUSH.with(|p| *p.borrow_mut() = Some(config.clone()));
    let h = harness(true).await;
    let session = tenant_session(&h.store, admin(&h).await).await;
    let token = paired(&h, &session, "app").await;
    let (status, answer) = bearer(
        &h.tenant_app,
        "GET",
        "/api/v1/app/push/config",
        &token,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(answer["provider"], "relay");
    assert_eq!(answer["installation"], "inst-1");
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn the_push_config_names_the_bundle_of_the_calling_app() {
    let h = harness(true).await;
    let session = tenant_session(&h.store, admin(&h).await).await;
    let mut tokens = Vec::new();
    for client in ["app", "authenticator"] {
        tokens.push(paired(&h, &session, client).await);
    }
    // The harness switches push off.
    let (status, config) = bearer(
        &h.tenant_app,
        "GET",
        "/api/v1/app/push/config",
        &tokens[0],
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{config}");
    assert_eq!(config["provider"], "none");
    assert_eq!(config["bundle_id"], Value::Null);
    assert!(
        config["events"]
            .as_array()
            .unwrap()
            .contains(&json!("mfa_challenge"))
    );
    // Authenticator registers with the relay token like the app.
    let (status, body) = bearer(
        &h.tenant_app,
        "PUT",
        "/api/v1/app/push",
        &tokens[1],
        Some(
            json!({ "provider": "relay", "token": "t", "environment": "sandbox",
                     "bundle_id": "com.opngw.authenticator", "events": ["mfa_challenge"] }),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    for bad in [
        json!({ "provider": "fcm", "token": "t", "events": [] }),
        json!({ "provider": "relay", "token": "t", "environment": "dev", "events": [] }),
        json!({ "token": "abc", "events": [] }),
        json!({ "provider": "relay", "token": "a b", "events": [] }),
    ] {
        let (status, _) = bearer(
            &h.tenant_app,
            "PUT",
            "/api/v1/app/push",
            &tokens[1],
            Some(bad),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }
}

#[tokio::test]
async fn each_app_registers_with_its_own_bundle_id() {
    for (provider, relay_url) in [
        (opngw_control::config::PushProvider::Apns, Value::Null),
        (
            opngw_control::config::PushProvider::Relay,
            json!("https://apn.opngw.com"),
        ),
    ] {
        PUSH.with(|p| {
            *p.borrow_mut() = Some(opngw_control::config::PushConfig {
                provider: Some(provider),
                apns: Some(opngw_control::config::ApnsConfig {
                    key_file: "/nonexistent/AuthKey.p8".into(),
                    key_id: "6DC997Z8Q5".into(),
                    team_id: "4RBG3Z66U3".into(),
                    topics: vec!["com.opngw.app".into(), "com.opngw.authenticator".into()],
                    endpoint: None,
                }),
                ..Default::default()
            });
        });
        let h = harness(true).await;
        let session = tenant_session(&h.store, admin(&h).await).await;
        for (client, bundle) in [
            ("app", "com.opngw.app"),
            ("authenticator", "com.opngw.authenticator"),
        ] {
            let token = paired(&h, &session, client).await;
            let (status, config) = bearer(
                &h.tenant_app,
                "GET",
                "/api/v1/app/push/config",
                &token,
                None,
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{config}");
            assert_eq!(config["provider"], provider.as_str());
            assert_eq!(config["relay_url"], relay_url);
            assert_eq!(config["bundle_id"], bundle, "{provider:?} {client}");
            // APNs registrations need a configured topic and an environment.
            let register = |bundle_id: &str, environment: Option<&str>| {
                json!({ "provider": "apns", "token": "ab12", "environment": environment,
                        "bundle_id": bundle_id, "events": ["mfa_challenge"] })
            };
            let (status, _) = bearer(
                &h.tenant_app,
                "PUT",
                "/api/v1/app/push",
                &token,
                Some(register("com.example.other", Some("sandbox"))),
            )
            .await;
            assert_eq!(status, StatusCode::BAD_REQUEST);
            let (status, _) = bearer(
                &h.tenant_app,
                "PUT",
                "/api/v1/app/push",
                &token,
                Some(register(bundle, None)),
            )
            .await;
            assert_eq!(status, StatusCode::BAD_REQUEST);
            let (status, body) = bearer(
                &h.tenant_app,
                "PUT",
                "/api/v1/app/push",
                &token,
                Some(register(bundle, Some("sandbox"))),
            )
            .await;
            assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
        }
        let (_, discovery) = call(
            &h.tenant_app,
            "GET",
            "/.well-known/opngw-configuration",
            None,
            None,
        )
        .await;
        assert_eq!(discovery["push"]["provider"], provider.as_str());
        assert_eq!(discovery["push"]["relay_url"], relay_url);
    }
}

/// Scans a new pairing code: the pending token and the pairing's id.
async fn scanned(h: &Harness, session: &str, client: &str) -> (String, String) {
    let (_, pairing) = call(
        &h.tenant_app,
        "POST",
        "/api/v1/me/app-pairings",
        Some(session),
        Some(json!({ "client": client })),
    )
    .await;
    let (status, body) = post_plain(
        &h.tenant_app,
        "/api/v1/app/connect",
        json!({ "code": pairing["code"], "device_name": "Tablet", "client": client }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    (
        body["token"].as_str().unwrap().to_owned(),
        pairing["id"].as_str().unwrap().to_owned(),
    )
}

#[tokio::test]
async fn a_wrong_number_or_cancel_ends_the_pairing_and_devices_are_listed() {
    let h = harness(true).await;
    let user = admin(&h).await;
    let session = tenant_session(&h.store, user).await;
    let follow = |id: &str| format!("/api/v1/me/app-pairings/{id}");

    // A wrong number rejects the pairing and ends the session.
    let (token, id) = scanned(&h, &session, "app").await;
    let (_, view) = call(&h.tenant_app, "GET", &follow(&id), Some(&session), None).await;
    let wrong = if view["number"] == 99 {
        10
    } else {
        view["number"].as_i64().unwrap() + 1
    };
    let (status, answer) = bearer(
        &h.tenant_app,
        "POST",
        "/api/v1/app/pairing/confirm",
        &token,
        Some(json!({ "number": wrong })),
    )
    .await;
    assert_eq!(
        (status, answer["status"].as_str()),
        (StatusCode::OK, Some("rejected"))
    );
    let (status, _) = bearer(&h.tenant_app, "GET", "/api/v1/app/pairing", &token, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (_, view) = call(&h.tenant_app, "GET", &follow(&id), Some(&session), None).await;
    assert_eq!(
        (view["status"].as_str(), view["number"].as_i64()),
        (Some("rejected"), None)
    );

    // Cancel in the app: rejected as well; an active session cannot cancel.
    let (token, id) = scanned(&h, &session, "authenticator").await;
    let (status, _) = bearer(&h.tenant_app, "DELETE", "/api/v1/app/pairing", &token, None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, _) = bearer(&h.tenant_app, "GET", "/api/v1/me", &token, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (_, view) = call(&h.tenant_app, "GET", &follow(&id), Some(&session), None).await;
    assert_eq!(view["status"], "rejected");
    let active = paired(&h, &session, "app").await;
    let (status, body) = bearer(
        &h.tenant_app,
        "DELETE",
        "/api/v1/app/pairing",
        &active,
        None,
    )
    .await;
    assert_eq!(
        (status, body["error"].as_str()),
        (StatusCode::CONFLICT, Some("pairing_active"))
    );

    // Someone else's pairing is not found.
    let (status, _) = call(
        &h.tenant_app,
        "GET",
        &follow(&Uuid::now_v7().to_string()),
        Some(&session),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Devices: the active one and a pending one, newest first, paged.
    let (pending, _) = scanned(&h, &session, "authenticator").await;
    let (status, page) = call(
        &h.tenant_app,
        "GET",
        "/api/v1/me/app-devices?per_page=1",
        Some(&session),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{page}");
    assert_eq!(
        (page["total"].as_i64(), page["per_page"].as_i64()),
        (Some(2), Some(1))
    );
    let newest = &page["devices"][0];
    assert_eq!(newest["status"], "pending");
    assert_eq!(newest["client"], "authenticator");
    assert_eq!(newest["name"], "Tablet");
    assert_eq!(newest["push"], false);
    let (_, page) = call(
        &h.tenant_app,
        "GET",
        "/api/v1/me/app-devices?page=2&per_page=1",
        Some(&session),
        None,
    )
    .await;
    let device = page["devices"][0]["id"].as_str().unwrap().to_owned();
    assert_eq!(page["devices"][0]["status"], "active");
    // App sessions do not see or remove devices.
    let (status, _) = bearer(
        &h.tenant_app,
        "GET",
        "/api/v1/me/app-devices",
        &active,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    // Platform administrators read a person's devices.
    let (status, page) = call(
        &h.app,
        "GET",
        "/api/v1/platform/users/admin@example.com/app-devices",
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{page}");
    assert_eq!(page["total"], 2);
    // Removing a device ends its session.
    let (status, _) = call(
        &h.tenant_app,
        "DELETE",
        &format!("/api/v1/me/app-devices/{device}"),
        Some(&session),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, _) = bearer(&h.tenant_app, "GET", "/api/v1/me", &active, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let _ = pending;
    let actions: Vec<String> = h
        .store
        .audit_export(None)
        .await
        .unwrap()
        .into_iter()
        .map(|r| r.action)
        .collect();
    for action in [
        "app.pairing.scanned",
        "app.pairing.confirm",
        "app.pairing.reject",
        "app.pairing.cancel",
        "app.device.remove",
    ] {
        assert!(actions.iter().any(|a| a == action), "{action}");
    }
}

#[tokio::test]
async fn an_unconfirmed_pairing_past_its_time_counts_nowhere() {
    use opngw_control::store::{AppClient, AppLogin, AppLoginStore, PairingScan, PushRegistration};
    let h = harness(true).await;
    let user = admin(&h).await;
    let session = tenant_session(&h.store, user).await;
    let (_, pairing) = call(
        &h.tenant_app,
        "POST",
        "/api/v1/me/app-pairings",
        Some(&session),
        Some(json!({ "client": "app" })),
    )
    .await;
    // Scanned with a deadline already past, and nobody asks afterwards.
    let now = clock::now();
    let login = AppLogin {
        id: Uuid::now_v7(),
        token_hash: opngw_control::auth::hash_token("opngw_app_late"),
        user_id: Uuid::nil(),
        surface: Surface::Tenant,
        label: "Late".into(),
        created_at: now,
        last_used_at: None,
        expires_at: now + clock::hours(1),
        push: None,
        push_events: Vec::new(),
        client: AppClient::App,
        pending: true,
        paired_at: None,
    };
    let scan = h
        .store
        .scan_pairing(
            &opngw_control::auth::hash_token(pairing["code"].as_str().unwrap()),
            AppClient::App,
            &login,
            42,
            &[42, 17, 88],
            now - time::Duration::minutes(1),
            AuditEntry::new(None, "app.pairing.scanned", "test"),
        )
        .await
        .unwrap();
    assert_eq!(scan, PairingScan::Scanned(user));
    h.store
        .set_app_push(
            login.id,
            Some(&PushRegistration {
                provider: "relay".into(),
                token: "t".into(),
                environment: None,
                bundle_id: None,
            }),
            &["mfa_challenge".to_owned()],
        )
        .await
        .unwrap();
    let (_, page) = call(
        &h.tenant_app,
        "GET",
        "/api/v1/me/app-devices",
        Some(&session),
        None,
    )
    .await;
    assert_eq!(page["total"], 0, "{page}");
    let (_, logins) = call(
        &h.tenant_app,
        "GET",
        "/api/v1/me/app-logins",
        Some(&session),
        None,
    )
    .await;
    assert_eq!(logins, json!([]));
    assert!(h.store.user_push_targets(user).await.unwrap().is_empty());
    assert!(h.store.push_targets(h.tenant).await.unwrap().is_empty());
    // The console sees it expired; the session is gone.
    let (_, view) = call(
        &h.tenant_app,
        "GET",
        &format!(
            "/api/v1/me/app-pairings/{}",
            pairing["id"].as_str().unwrap()
        ),
        Some(&session),
        None,
    )
    .await;
    assert_eq!(view["status"], "expired");
    assert!(
        h.store
            .app_login(&login.token_hash)
            .await
            .unwrap()
            .is_none()
    );
}
mod mfa;

#[tokio::test]
async fn the_push_registration_takes_a_live_activity_token() {
    let h = harness(true).await;
    let session = tenant_session(&h.store, admin(&h).await).await;
    let app = paired(&h, &session, "app").await;
    let push = |extra: Value| {
        let mut body = json!({ "provider": "relay", "token": "sealed.relay-token_1",
                               "environment": "production", "bundle_id": "com.opngw.app",
                               "events": ["mfa_challenge"] });
        for (key, value) in extra.as_object().unwrap() {
            body[key] = value.clone();
        }
        body
    };
    for (extra, expected) in [
        (json!({}), StatusCode::NO_CONTENT),
        (
            json!({ "live_activity_token": "sealed.live-start_1" }),
            StatusCode::NO_CONTENT,
        ),
        (
            json!({ "live_activity_token": "not a token" }),
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (
            json!({ "live_activity_token": "x".repeat(5000) }),
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        // Unknown fields are still refused.
        (
            json!({ "live_activity": "abc" }),
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
    ] {
        let (status, body) = bearer(
            &h.tenant_app,
            "PUT",
            "/api/v1/app/push",
            &app,
            Some(push(extra.clone())),
        )
        .await;
        assert_eq!(status, expected, "{extra} {body}");
        if status == StatusCode::UNPROCESSABLE_ENTITY && extra.get("live_activity_token").is_some()
        {
            assert_eq!(body["error"], "invalid_live_activity_token");
        }
    }
    // An APNs token is hex, at most 512 characters (checked without an APNs key: the rule only).
    assert!(opngw_control::api::live_activity_token_is_valid(
        "apns",
        &"ab".repeat(256)
    ));
    assert!(!opngw_control::api::live_activity_token_is_valid(
        "apns",
        &"ab".repeat(257)
    ));
    assert!(!opngw_control::api::live_activity_token_is_valid(
        "apns", "xyz"
    ));
}
