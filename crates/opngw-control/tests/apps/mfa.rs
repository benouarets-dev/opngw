//! Operator MFA through the mobile apps (ADR-0163 §4-5): the browser waits, the app answers.

use opngw_control::store::{AppClient, AppLoginStore, MfaStore, SessionMfa};

use super::*;

/// A session of the tenant console in an MFA state, as a sign-in creates it.
async fn waiting_session(h: &Harness, user: Uuid, mfa: Option<SessionMfa>) -> String {
    let token = Token::generate();
    let now = clock::now();
    h.store
        .create_session(
            &Session {
                token_hash: token.hash,
                user_id: user,
                expires_at: now + clock::hours(1),
                last_seen_at: now,
                created_at: now,
                persistent: false,
                surface: Surface::Tenant,
                mfa,
            },
            AuditEntry::new(Some(user), "session.create", "test"),
        )
        .await
        .unwrap();
    token.secret
}

/// Connects the opngw app through a pairing code and registers it for sign-in requests.
async fn enrolled_app(h: &Harness, session: &str) -> String {
    let token = super::paired(h, session, "app").await;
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

async fn mfa_state(h: &Harness, session: &str) -> Value {
    let (status, body) = call(
        &h.tenant_app,
        "GET",
        "/api/v1/auth/mfa",
        Some(session),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    body
}

async fn ask(h: &Harness, session: &str) -> (StatusCode, Value) {
    call(
        &h.tenant_app,
        "POST",
        "/api/v1/auth/mfa/challenge",
        Some(session),
        None,
    )
    .await
}

#[tokio::test]
async fn the_app_approves_a_sign_in_with_the_browsers_number() {
    let h = harness(true).await;
    let user = admin(&h).await;
    let complete = tenant_session(&h.store, user).await;
    let app = enrolled_app(&h, &complete).await;

    // A browser session waits for the app; it reaches nothing else.
    let browser = waiting_session(&h, user, Some(SessionMfa::Challenge)).await;
    let (status, body) = call(&h.tenant_app, "GET", "/api/v1/me", Some(&browser), None).await;
    assert_eq!(
        (status, body["error"].as_str()),
        (StatusCode::FORBIDDEN, Some("mfa_required"))
    );
    let (status, _) = call(
        &h.tenant_app,
        "POST",
        "/api/v1/me/app-pairings",
        Some(&browser),
        Some(json!({ "client": "app" })),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, body) = ask(&h, &browser).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["state"], "challenge");
    assert_eq!(body["enrolled"], true);
    let number = body["challenge"]["number"].as_i64().unwrap();
    let id = body["challenge"]["id"].as_str().unwrap().to_owned();
    assert!((10..=99).contains(&number));
    // A pending challenge is not replaced.
    let (status, _) = ask(&h, &browser).await;
    assert_eq!(status, StatusCode::CONFLICT);

    // The app reads the notification (stored by a background task) and the challenge.
    let mut pending = Value::Null;
    for _ in 0..100 {
        (_, pending) = bearer(
            &h.tenant_app,
            "GET",
            "/api/v1/app/notifications",
            &app,
            None,
        )
        .await;
        if pending["notifications"][0].is_object() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    let note = &pending["notifications"][0];
    assert_eq!(note["title"], "Sign-in request");
    assert_eq!(note["category"], "mfa_challenge");
    assert_eq!(
        note["body"],
        "Approve the sign-in of admin@example.com to localhost?"
    );
    assert_eq!(note["data"]["challenge"], id.as_str());
    let (status, list) = bearer(
        &h.tenant_app,
        "GET",
        "/api/v1/app/mfa/challenges",
        &app,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{list}");
    let challenge = &list["challenges"][0];
    assert_eq!(challenge["id"], id.as_str());
    assert_eq!(challenge["status"], "pending");
    assert_eq!(challenge["surface"], "console");
    assert_eq!(challenge["account"], "admin@example.com");
    assert_eq!(challenge["client"]["location"], Value::Null);
    let numbers: Vec<i64> = serde_json::from_value(challenge["numbers"].clone()).unwrap();
    assert_eq!(numbers.len(), 3);
    assert!(numbers.contains(&number));
    // Browser sessions cannot answer.
    let path = format!("/api/v1/app/mfa/challenges/{id}");
    let (status, _) = call(&h.tenant_app, "GET", &path, Some(&complete), None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    for bad in ["nope", "a/b", &"x".repeat(129)] {
        let (status, _) = bearer(
            &h.tenant_app,
            "GET",
            &format!("/api/v1/app/mfa/challenges/{bad}"),
            &app,
            None,
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{bad}");
    }

    let approve = format!("{path}/approve");
    let (status, answer) = bearer(
        &h.tenant_app,
        "POST",
        &approve,
        &app,
        Some(json!({ "number": number })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(answer["status"], "approved");
    // Answered once: a later wrong number does not change it.
    let (_, answer) = bearer(
        &h.tenant_app,
        "POST",
        &approve,
        &app,
        Some(json!({ "number": number + 1 })),
    )
    .await;
    assert_eq!(answer["status"], "approved");
    // The browser's session is complete.
    assert_eq!(mfa_state(&h, &browser).await["state"], "none");
    let (status, _) = call(&h.tenant_app, "GET", "/api/v1/me", Some(&browser), None).await;
    assert_eq!(status, StatusCode::OK);

    let actions: Vec<String> = h
        .store
        .audit_export(None)
        .await
        .unwrap()
        .into_iter()
        .map(|r| r.action)
        .collect();
    assert!(actions.contains(&"mfa.challenge".to_owned()));
    assert!(actions.contains(&"mfa.approve".to_owned()));
}

#[tokio::test]
async fn a_wrong_number_or_a_report_denies_the_sign_in() {
    let h = harness(true).await;
    let user = admin(&h).await;
    let complete = tenant_session(&h.store, user).await;
    let app = enrolled_app(&h, &complete).await;

    let browser = waiting_session(&h, user, Some(SessionMfa::Challenge)).await;
    let (_, body) = ask(&h, &browser).await;
    let number = body["challenge"]["number"].as_i64().unwrap();
    let id = body["challenge"]["id"].as_str().unwrap().to_owned();
    let wrong = if number == 99 { 10 } else { number + 1 };
    let (status, answer) = bearer(
        &h.tenant_app,
        "POST",
        &format!("/api/v1/app/mfa/challenges/{id}/approve"),
        &app,
        Some(json!({ "number": wrong })),
    )
    .await;
    assert_eq!(
        (status, answer["status"].as_str()),
        (StatusCode::OK, Some("denied"))
    );
    let state = mfa_state(&h, &browser).await;
    assert_eq!(state["state"], "denied");
    assert_eq!(state["challenge"]["status"], "denied");
    // A denied session cannot ask again; it only signs out.
    let (status, _) = ask(&h, &browser).await;
    assert_eq!(status, StatusCode::CONFLICT);
    let (status, _) = call(&h.tenant_app, "GET", "/api/v1/me", Some(&browser), None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // "This was not me": denied and reported.
    let browser = waiting_session(&h, user, Some(SessionMfa::Challenge)).await;
    let (_, body) = ask(&h, &browser).await;
    let id = body["challenge"]["id"].as_str().unwrap().to_owned();
    let (status, _) = bearer(
        &h.tenant_app,
        "POST",
        &format!("/api/v1/app/mfa/challenges/{id}/deny"),
        &app,
        Some(json!({ "report": true })),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert_eq!(mfa_state(&h, &browser).await["state"], "denied");
    let records = h.store.audit_export(None).await.unwrap();
    assert!(records.iter().any(|r| r.action == "mfa.report"));
    assert!(records.iter().any(|r| r.action == "mfa.deny"));

    // An unknown challenge (or someone else's) is not found.
    let (status, _) = bearer(
        &h.tenant_app,
        "GET",
        &format!("/api/v1/app/mfa/challenges/{}", Uuid::now_v7()),
        &app,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn sign_in_requests_are_rate_limited_per_account() {
    let h = harness(true).await;
    let user = admin(&h).await;
    let complete = tenant_session(&h.store, user).await;
    enrolled_app(&h, &complete).await;
    let mut statuses = Vec::new();
    for _ in 0..6 {
        let browser = waiting_session(&h, user, Some(SessionMfa::Challenge)).await;
        statuses.push(ask(&h, &browser).await.0);
    }
    assert_eq!(statuses[..5], [StatusCode::OK; 5]);
    assert_eq!(statuses[5], StatusCode::TOO_MANY_REQUESTS);

    // The answer says when the oldest request leaves the ten-minute window, and so does the
    // state the browser reads (no "no request yet" with an active button).
    let browser = waiting_session(&h, user, Some(SessionMfa::Challenge)).await;
    let request = Request::post("/api/v1/auth/mfa/challenge")
        .header(header::COOKIE, format!("{SESSION_COOKIE}={browser}"))
        .header(header::ORIGIN, ORIGIN)
        .body(Body::empty())
        .unwrap();
    let response = h.tenant_app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
    let after: i64 = response.headers()[header::RETRY_AFTER]
        .to_str()
        .unwrap()
        .parse()
        .unwrap();
    assert!((590..=600).contains(&after), "{after}");
    let state = mfa_state(&h, &browser).await;
    let left = state["retry_after"].as_i64().unwrap();
    assert!((590..=600).contains(&left), "{state}");
    assert!(state["challenge"].is_null());
    // Below the limit there is nothing to wait for.
    let other = waiting_session(&h, admin_two(&h).await, Some(SessionMfa::Challenge)).await;
    assert!(mfa_state(&h, &other).await["retry_after"].is_null());
}

/// A second account (organization member) for per-account checks.
async fn admin_two(h: &Harness) -> Uuid {
    member(h, "two@example.com").await.0
}

#[tokio::test]
async fn a_required_admin_without_an_app_enrolls_first() {
    let h = harness(true).await;
    let user = admin(&h).await;
    // A recovery code signs the super admin in; without an app the session may only enroll.
    let (status, set) = call(
        &h.tenant_app,
        "POST",
        "/api/v1/me/recovery-codes",
        Some(&tenant_session(&h.store, user).await),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{set}");
    let code = set["codes"][0].as_str().unwrap().to_owned();
    let request = Request::post("/api/v1/auth/recovery")
        .header(header::ORIGIN, ORIGIN)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({ "email": "admin@example.com", "code": code }).to_string(),
        ))
        .unwrap();
    let response = h.tenant_app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let cookie = response.headers()[header::SET_COOKIE]
        .to_str()
        .unwrap()
        .to_owned();
    let browser = cookie
        .split(';')
        .next()
        .unwrap()
        .split_once('=')
        .unwrap()
        .1
        .to_owned();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let me: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(me["mfa"], "enroll");
    assert_eq!(me["user"]["email"], "admin@example.com");

    let state = mfa_state(&h, &browser).await;
    assert_eq!(
        (state["state"].as_str(), state["enrolled"].as_bool()),
        (Some("enroll"), Some(false))
    );
    let (status, _) = call(&h.tenant_app, "GET", "/api/v1/me", Some(&browser), None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    // Nothing to approve with yet.
    let (status, _) = ask(&h, &browser).await;
    assert_eq!(status, StatusCode::CONFLICT);
    // Connecting the app works from the enrollment state.
    let app = enrolled_app(&h, &browser).await;
    assert_eq!(mfa_state(&h, &browser).await["enrolled"], true);
    let (status, body) = ask(&h, &browser).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["state"], "challenge");
    let id = body["challenge"]["id"].as_str().unwrap();
    let number = body["challenge"]["number"].as_i64().unwrap();
    let (_, answer) = bearer(
        &h.tenant_app,
        "POST",
        &format!("/api/v1/app/mfa/challenges/{id}/approve"),
        &app,
        Some(json!({ "number": number })),
    )
    .await;
    assert_eq!(answer["status"], "approved");
    let (status, _) = call(&h.tenant_app, "GET", "/api/v1/me", Some(&browser), None).await;
    assert_eq!(status, StatusCode::OK);

    // Enrolled now: a recovery code bypasses the challenge (audited).
    let request = Request::post("/api/v1/auth/recovery")
        .header(header::ORIGIN, ORIGIN)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({ "email": "admin@example.com", "code": set["codes"][1] }).to_string(),
        ))
        .unwrap();
    let response = h.tenant_app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let me: Value = serde_json::from_slice(&bytes).unwrap();
    assert!(me.get("mfa").is_none(), "{me}");
    let records = h.store.audit_export(None).await.unwrap();
    assert!(records.iter().any(|r| r.action == "mfa.bypass"));
}

/// The first device of a person (`GET /me/app-devices`).
async fn first_device(h: &Harness, session: &str) -> String {
    let (status, page) = call(
        &h.tenant_app,
        "GET",
        "/api/v1/me/app-devices",
        Some(session),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{page}");
    page["devices"][0]["id"].as_str().unwrap().to_owned()
}

/// Signs in with a recovery code; the browser's session token.
async fn recovery_sign_in(h: &Harness, code: &Value) -> (String, Value) {
    let request = Request::post("/api/v1/auth/recovery")
        .header(header::ORIGIN, ORIGIN)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({ "email": "admin@example.com", "code": code }).to_string(),
        ))
        .unwrap();
    let response = h.tenant_app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let cookie = response.headers()[header::SET_COOKIE]
        .to_str()
        .unwrap()
        .to_owned();
    let token = cookie
        .split(';')
        .next()
        .unwrap()
        .split_once('=')
        .unwrap()
        .1
        .to_owned();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    (token, serde_json::from_slice(&bytes).unwrap())
}

#[tokio::test]
async fn an_enrolled_admin_who_lost_the_phone_gets_back_in() {
    let h = harness(true).await;
    let user = admin(&h).await;
    let session = tenant_session(&h.store, user).await;
    let (status, set) = call(
        &h.tenant_app,
        "POST",
        "/api/v1/me/recovery-codes",
        Some(&session),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{set}");
    let lost = enrolled_app(&h, &session).await;
    let device = first_device(&h, &session).await;

    // 1. A recovery code skips the approval: the session is complete, removes the lost phone and
    //    connects a new one.
    let (browser, me) = recovery_sign_in(&h, &set["codes"][0]).await;
    assert!(me.get("mfa").is_none(), "{me}");
    let (status, _) = call(
        &h.tenant_app,
        "DELETE",
        &format!("/api/v1/me/app-devices/{device}"),
        Some(&browser),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, _) = bearer(&h.tenant_app, "GET", "/api/v1/me", &lost, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(mfa_state(&h, &browser).await["enrolled"], false);
    let phone = enrolled_app(&h, &browser).await;
    assert_eq!(mfa_state(&h, &browser).await["enrolled"], true);

    // 2. Without recovery codes: platform administrators cannot drop their OWN approval…
    let own = first_device(&h, &browser).await;
    let (status, body) = call(
        &h.app,
        "DELETE",
        &format!("/api/v1/platform/users/admin@example.com/app-devices/{own}"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["error"], "own_device");
    // …but remove another person's device (audited).
    let (ops, _) = member(&h, "ops@example.com").await;
    let other = tenant_session(&h.store, ops).await;
    let other_app = super::paired(&h, &other, "app").await;
    let other_device = first_device(&h, &other).await;
    let (status, body) = call(
        &h.app,
        "DELETE",
        &format!("/api/v1/platform/users/ops@example.com/app-devices/{other_device}"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    let (status, _) = bearer(&h.tenant_app, "GET", "/api/v1/me", &other_app, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // 3. The host's break-glass for a sole admin: every app session and waiting sign-in ends.
    let waiting = waiting_session(&h, user, Some(SessionMfa::Challenge)).await;
    let reset = opngw_control::mfa::reset(&*h.store, " Admin@Example.com ")
        .await
        .unwrap();
    assert_eq!(reset, Some((user, 1)));
    let (status, _) = bearer(&h.tenant_app, "GET", "/api/v1/me", &phone, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _) = call(
        &h.tenant_app,
        "GET",
        "/api/v1/auth/mfa",
        Some(&waiting),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(mfa_state(&h, &browser).await["enrolled"], false);
    assert_eq!(
        opngw_control::mfa::reset(&*h.store, "nobody@example.com")
            .await
            .unwrap(),
        None
    );

    let records = h.store.audit_export(None).await.unwrap();
    let removed = records
        .iter()
        .filter(|r| r.action == "app.device.remove")
        .count();
    assert_eq!(removed, 2, "own removal and the administrator's");
    let reset = records.iter().find(|r| r.action == "mfa.reset").unwrap();
    assert_eq!(reset.actor_user_id, None);
    assert!(records.iter().any(|r| r.action == "mfa.bypass"));
}

/// The Live Activity bodies the relay got so far, once `n` arrived (the server sends them in the
/// background).
async fn live_bodies(stub: &RelayStub, n: usize) -> Vec<Value> {
    for _ in 0..200 {
        if stub.live.lock().unwrap().len() >= n {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    let bodies = stub.live.lock().unwrap().clone();
    assert_eq!(bodies.len(), n, "{bodies:?}");
    bodies
}

#[tokio::test]
async fn live_activities_start_per_request_and_end_when_none_is_open() {
    let stub = Arc::new(RelayStub::default());
    let url = relay_stub(Arc::clone(&stub)).await;
    let dir = temp_dir();
    let config = opngw_control::config::PushConfig {
        provider: Some(opngw_control::config::PushProvider::Relay),
        relay: opngw_control::config::RelayConfig {
            url: Url::parse(&url).unwrap(),
            installation_key_file: Some(dir.join("push-relay.key")),
        },
        ..Default::default()
    };
    PUSH.with(|p| *p.borrow_mut() = Some(config.clone()));
    let h = harness(true).await;
    let user = admin(&h).await;
    let session = tenant_session(&h.store, user).await;
    let app = super::paired(&h, &session, "app").await;
    let (status, body) = bearer(
        &h.tenant_app,
        "PUT",
        "/api/v1/app/push",
        &app,
        Some(
            json!({ "provider": "relay", "token": "sealed.alert", "events": ["mfa_challenge"],
                     "live_activity_token": "sealed.start" }),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");

    // Two overlapping requests: each starts one activity with the push-to-start token.
    let first = waiting_session(&h, user, Some(SessionMfa::Challenge)).await;
    let second = waiting_session(&h, user, Some(SessionMfa::Challenge)).await;
    let mut ids = Vec::new();
    for browser in [&first, &second] {
        let (status, body) = ask(&h, browser).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        ids.push((
            body["challenge"]["id"].as_str().unwrap().to_owned(),
            body["challenge"]["number"].as_i64().unwrap(),
        ));
    }
    let starts = live_bodies(&stub, 2).await;
    for start in &starts {
        assert_eq!(start["relay_token"], "sealed.start");
        assert_eq!(start["kind"], "liveactivity_start");
        assert_eq!(start["event"], "start");
        assert!(start["expires_at"].is_i64());
        let mut keys: Vec<&str> = start
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        keys.sort_unstable();
        assert_eq!(
            keys,
            ["event", "expires_at", "kind", "relay_token"],
            "no origin, no account"
        );
    }
    // A request starts its activity once.
    let push = opngw_control::apps::Push::new(&config, h.store.clone()).unwrap();
    let first_id: Uuid = ids[0].0.parse().unwrap();
    opngw_control::mfa::start_live_activities(
        &*h.store,
        &push,
        user,
        first_id,
        "console",
        "localhost",
        clock::now(),
    )
    .await;
    assert_eq!(stub.live.lock().unwrap().len(), 2);

    // The app registers the activity tokens.
    for ((id, _), token) in ids.iter().zip(["sealed.act-1", "sealed.act-2"]) {
        let (status, body) = bearer(
            &h.tenant_app,
            "PUT",
            &format!("/api/v1/app/mfa/challenges/{id}/activity"),
            &app,
            Some(json!({ "token": token })),
        )
        .await;
        assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    }
    let (status, _) = bearer(
        &h.tenant_app,
        "PUT",
        &format!("/api/v1/app/mfa/challenges/{}/activity", ids[0].0),
        &app,
        Some(json!({ "token": "has spaces" })),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);

    // Approving the first while the second waits ends nothing.
    let (_, answer) = bearer(
        &h.tenant_app,
        "POST",
        &format!("/api/v1/app/mfa/challenges/{}/approve", ids[0].0),
        &app,
        Some(json!({ "number": ids[0].1 })),
    )
    .await;
    assert_eq!(answer["status"], "approved");
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    assert_eq!(stub.live.lock().unwrap().len(), 2);
    // Denying the second (the last open one) ends both, with the update kind.
    let (status, _) = bearer(
        &h.tenant_app,
        "POST",
        &format!("/api/v1/app/mfa/challenges/{}/deny", ids[1].0),
        &app,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let bodies = live_bodies(&stub, 4).await;
    let mut ended: Vec<&str> = bodies[2..]
        .iter()
        .map(|b| {
            assert_eq!(b["kind"], "liveactivity_update");
            assert_eq!(b["event"], "end");
            assert_eq!(b["status"], "denied");
            b["relay_token"].as_str().unwrap()
        })
        .collect();
    ended.sort_unstable();
    assert_eq!(ended, ["sealed.act-1", "sealed.act-2"]);

    // An unanswered request ends as expired by the sweep (once).
    let now = clock::now();
    let expired = opngw_control::store::MfaChallenge {
        id: Uuid::now_v7(),
        user_id: user,
        session_hash: vec![7; 32],
        surface: Surface::Tenant,
        number: 42,
        numbers: vec![42, 17, 88],
        status: "pending".into(),
        browser: None,
        os: None,
        ip: None,
        location: None,
        created_at: now - time::Duration::minutes(3),
        expires_at: now - time::Duration::minutes(1),
    };
    let entry = AuditEntry::new(Some(user), "mfa.challenge", "test");
    assert!(
        h.store
            .create_mfa_challenge(&expired, 100, now - clock::hours(1), entry)
            .await
            .unwrap()
    );
    let login = h.store.app_logins(user).await.unwrap()[0].id;
    assert!(
        h.store
            .set_challenge_activity(expired.id, user, login, "sealed.act-3")
            .await
            .unwrap()
    );
    opngw_control::mfa::sweep_live_activities(&*h.store, &push).await;
    opngw_control::mfa::sweep_live_activities(&*h.store, &push).await;
    let bodies = live_bodies(&stub, 5).await;
    assert_eq!(bodies[4]["relay_token"], "sealed.act-3");
    assert_eq!(bodies[4]["status"], "expired");
    std::fs::remove_dir_all(dir).unwrap();
}

/// A request from the address `ip` (the console proxy appends the peer to `X-Forwarded-For`),
/// with a browser session cookie or an app bearer token.
async fn from_ip(
    h: &Harness,
    path: &str,
    auth: (&str, &str),
    ip: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut request = Request::post(path);
    request = match auth {
        ("cookie", session) => request
            .header(header::COOKIE, format!("{SESSION_COOKIE}={session}"))
            .header(header::ORIGIN, ORIGIN),
        (_, token) => request.header(header::AUTHORIZATION, format!("Bearer {token}")),
    };
    if let Some(ip) = ip {
        request = request.header("x-forwarded-for", format!("10.9.9.9, {ip}"));
    }
    let request = match body {
        Some(b) => request
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(b.to_string())),
        None => request.body(Body::empty()),
    }
    .unwrap();
    let response = h.tenant_app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

const BROWSER_IP: &str = "203.0.113.7";

/// A waiting browser on `BROWSER_IP` with a pending challenge: (session, challenge id).
async fn waiting_challenge(h: &Harness, user: Uuid) -> (String, String) {
    let browser = waiting_session(h, user, Some(SessionMfa::Challenge)).await;
    let (status, body) = from_ip(
        h,
        "/api/v1/auth/mfa/challenge",
        ("cookie", &browser),
        Some(BROWSER_IP),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let id = body["challenge"]["id"].as_str().unwrap().to_owned();
    (browser, id)
}

#[tokio::test]
async fn the_app_on_the_same_device_approves_through_a_handoff_link() {
    let h = harness(true).await;
    let user = admin(&h).await;
    let complete = tenant_session(&h.store, user).await;
    let app = enrolled_app(&h, &complete).await;
    let (browser, id) = waiting_challenge(&h, user).await;
    let handoff_path = format!("/api/v1/auth/mfa/challenges/{id}/handoff");

    // Only the waiting browser session gets a link; other sessions and the app do not.
    let other = waiting_session(&h, user, Some(SessionMfa::Challenge)).await;
    for session in [&other, &complete] {
        let (status, _) = from_ip(&h, &handoff_path, ("cookie", session), None, None).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }
    let (status, _) = from_ip(&h, &handoff_path, ("bearer", &app), None, None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let (status, link) = from_ip(&h, &handoff_path, ("cookie", &browser), None, None).await;
    assert_eq!(status, StatusCode::OK, "{link}");
    let url = Url::parse(link["url"].as_str().unwrap()).unwrap();
    assert_eq!(
        (url.scheme(), url.host_str()),
        ("opngw-auth", Some("approve"))
    );
    let query: std::collections::BTreeMap<String, String> =
        url.query_pairs().into_owned().collect();
    assert_eq!(query["challenge"], id);
    assert!(query["origin"].starts_with("http"), "{query:?}");
    let code = query["handoff"].clone();
    assert!(
        link["app_url"]
            .as_str()
            .unwrap()
            .starts_with("opngw://approve?")
    );

    // The code is never part of what the app reads about a challenge.
    let challenge_path = format!("/api/v1/app/mfa/challenges/{id}");
    for path in ["/api/v1/app/mfa/challenges", challenge_path.as_str()] {
        let (status, body) = bearer(&h.tenant_app, "GET", path, &app, None).await;
        assert_eq!(status, StatusCode::OK);
        assert!(!body.to_string().contains(&code), "{path}");
    }
    assert!(!mfa_state(&h, &browser).await.to_string().contains(&code));

    // From another network (or without an address) the app falls back to the number.
    let approve = format!("{challenge_path}/approve");
    for ip in [Some("198.51.100.9"), None] {
        let (status, body) = from_ip(
            &h,
            &approve,
            ("bearer", &app),
            ip,
            Some(json!({ "handoff": code })),
        )
        .await;
        assert_eq!(
            (status, body["error"].as_str()),
            (StatusCode::CONFLICT, Some("handoff_not_same_device"))
        );
    }
    assert_eq!(
        mfa_state(&h, &browser).await["challenge"]["status"],
        "pending"
    );
    let (status, _) = from_ip(
        &h,
        &approve,
        ("bearer", &app),
        Some(BROWSER_IP),
        Some(json!({ "handoff": code, "number": 10 })),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);

    let (status, answer) = from_ip(
        &h,
        &approve,
        ("bearer", &app),
        Some(BROWSER_IP),
        Some(json!({ "handoff": code })),
    )
    .await;
    assert_eq!(
        (status, answer["status"].as_str()),
        (StatusCode::OK, Some("approved"))
    );
    assert_eq!(mfa_state(&h, &browser).await["state"], "none");
    let methods: Vec<String> = h
        .store
        .audit_export(None)
        .await
        .unwrap()
        .into_iter()
        .filter(|r| r.action == "mfa.approve")
        .filter_map(|r| r.after)
        .collect();
    assert!(
        methods.iter().any(|a| a.contains(r#""method":"handoff""#)),
        "{methods:?}"
    );
    // A used code is gone; the answered challenge gets no new one.
    let id = Uuid::parse_str(&id).unwrap();
    let hash = opngw_control::auth::hash_token(&code);
    assert!(
        !h.store
            .take_mfa_handoff(id, &hash, clock::now())
            .await
            .unwrap()
    );
    let (status, _) = from_ip(&h, &handoff_path, ("cookie", &browser), None, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn a_reused_replaced_or_expired_handoff_denies_the_sign_in() {
    let h = harness(true).await;
    let user = admin(&h).await;
    let complete = tenant_session(&h.store, user).await;
    let app = enrolled_app(&h, &complete).await;

    // A new link replaces the previous code: the old one denies.
    let (browser, id) = waiting_challenge(&h, user).await;
    let handoff_path = format!("/api/v1/auth/mfa/challenges/{id}/handoff");
    let code = |link: &Value| {
        let url = Url::parse(link["url"].as_str().unwrap()).unwrap();
        url.query_pairs()
            .find(|(k, _)| k == "handoff")
            .unwrap()
            .1
            .into_owned()
    };
    let (_, first) = from_ip(&h, &handoff_path, ("cookie", &browser), None, None).await;
    let (_, second) = from_ip(&h, &handoff_path, ("cookie", &browser), None, None).await;
    assert_ne!(code(&first), code(&second));
    let approve = format!("/api/v1/app/mfa/challenges/{id}/approve");
    let (_, answer) = from_ip(
        &h,
        &approve,
        ("bearer", &app),
        Some(BROWSER_IP),
        Some(json!({ "handoff": code(&first) })),
    )
    .await;
    assert_eq!(answer["status"], "denied");
    assert_eq!(mfa_state(&h, &browser).await["state"], "denied");

    // An expired code denies.
    let (browser, id) = waiting_challenge(&h, user).await;
    let challenge = Uuid::parse_str(&id).unwrap();
    let expired = Token::generate();
    let session = opngw_control::auth::hash_token(&browser);
    assert!(
        h.store
            .set_mfa_handoff(
                challenge,
                &session,
                &expired.hash,
                clock::now() - time::Duration::seconds(1)
            )
            .await
            .unwrap()
    );
    let (_, answer) = from_ip(
        &h,
        &format!("/api/v1/app/mfa/challenges/{id}/approve"),
        ("bearer", &app),
        Some(BROWSER_IP),
        Some(json!({ "handoff": expired.secret })),
    )
    .await;
    assert_eq!(answer["status"], "denied");

    // A link belongs to the waiting session of its challenge only.
    let (_, id) = waiting_challenge(&h, user).await;
    let challenge = Uuid::parse_str(&id).unwrap();
    let fresh = Token::generate();
    let other = waiting_session(&h, user, Some(SessionMfa::Challenge)).await;
    assert!(
        !h.store
            .set_mfa_handoff(
                challenge,
                &opngw_control::auth::hash_token(&other),
                &fresh.hash,
                clock::now() + time::Duration::minutes(2)
            )
            .await
            .unwrap()
    );
    let records = h.store.audit_export(None).await.unwrap();
    assert!(records.iter().any(|r| {
        r.action == "mfa.deny"
            && r.after
                .as_deref()
                .is_some_and(|a| a.contains("wrong_handoff"))
    }));
}

#[tokio::test]
async fn the_browser_learns_which_apps_approve_the_most_recent_first() {
    let h = harness(true).await;
    let user = admin(&h).await;
    let complete = tenant_session(&h.store, user).await;
    let browser = waiting_session(&h, user, Some(SessionMfa::Challenge)).await;
    assert_eq!(mfa_state(&h, &browser).await["apps"], json!([]));

    enrolled_app(&h, &complete).await;
    let authenticator = super::paired(&h, &complete, "authenticator").await;
    let (status, body) = bearer(
        &h.tenant_app,
        "PUT",
        "/api/v1/app/push",
        &authenticator,
        Some(
            json!({ "provider": "relay", "token": "sealed", "environment": "production",
                     "bundle_id": "com.opngw.authenticator", "events": ["mfa_challenge"] }),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");

    // Order by last use, set explicitly (requests within one second may tie).
    let logins = h.store.app_logins(user).await.unwrap();
    let login = |kind: AppClient| logins.iter().find(|l| l.client == kind).unwrap().clone();
    let (app, auth) = (login(AppClient::App), login(AppClient::Authenticator));
    let now = clock::now();
    let touch = |id, minutes_ago: i64, expires| {
        let store = h.store.clone();
        async move {
            store
                .touch_app_login(id, now - time::Duration::minutes(minutes_ago), expires)
                .await
                .unwrap();
        }
    };
    touch(app.id, 5, app.expires_at).await;
    touch(auth.id, 1, auth.expires_at).await;
    let state = mfa_state(&h, &browser).await;
    assert_eq!(state["apps"], json!(["authenticator", "app"]));
    touch(app.id, 0, app.expires_at).await;
    let state = mfa_state(&h, &browser).await;
    assert_eq!(state["apps"], json!(["app", "authenticator"]));
    // Client kinds only: no device names, ids or push details.
    let text = state.to_string();
    for detail in [
        app.id.to_string(),
        auth.id.to_string(),
        app.label,
        auth.label,
    ] {
        assert!(detail.is_empty() || !text.contains(&detail), "{detail}");
    }
    assert!(!text.contains("sealed"));
}
