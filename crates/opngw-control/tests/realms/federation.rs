use super::*;

const HOST: &str = "localhost:3002";

async fn upstream(
    browser: &mut Browser<'_>,
    provider: &str,
    request: Option<&String>,
) -> HashMap<String, String> {
    let start = browser
        .post(
            "/login/v1/federation/start",
            json!({ "provider": provider, "request": request }),
        )
        .await;
    assert_eq!(start.status, StatusCode::OK, "{}", start.body);
    Url::parse(start.body["redirect"].as_str().unwrap())
        .unwrap()
        .query_pairs()
        .into_owned()
        .collect()
}

fn callback(query: &HashMap<String, String>) -> String {
    format!(
        "/login/v1/federation/callback?state={}&code=test-code",
        query["state"]
    )
}

#[tokio::test]
async fn federation_preserves_application_context_and_does_not_link_by_address() {
    let s = setup_domain(HOST).await;
    let (issuer, idp) = mock_idp().await;
    let admin = Some(s.h.admin.as_str());
    let config = json!({
        "name":"Work account","issuer":issuer,"client_id":"console","client_secret":"s3cret","sign_up":true
    });
    let provider = create(&s.h, &format!("{}/providers", s.base), config).await;
    assert!(provider.get("client_secret").is_none());
    let id = provider["id"].as_str().unwrap();
    let (status, _) = call(
        &s.h.app,
        "PUT",
        &s.base,
        admin,
        Some(json!({"name":"Customers","sign_up":true,"passwords":true})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let mut browser = Browser::new(&s.h.login, HOST);
    let (_, pending) = browser.authorize(&s.web, &[]).await.location();
    let context = browser
        .get(&format!("/login/v1/context?request={}", pending["request"]))
        .await;
    assert_eq!(
        context.body["providers"],
        json!([{"name":"Work account","id":id,"sign_up":true}])
    );
    let query = upstream(&mut browser, id, pending.get("request")).await;
    assert_eq!(
        query["redirect_uri"],
        format!("http://{HOST}/federation/callback")
    );
    assert_eq!(query["code_challenge_method"], "S256");
    let path = callback(&query);
    let rejected = Browser::new(&s.h.login, HOST).get(&path).await;
    assert_eq!(rejected.body["redirect"], "/sign-in?federation=failed");
    idp_answers(
        &idp,
        &issuer,
        &query,
        json!({
            "sub":"person-123","email":"ada@example.com","email_verified":true,"name":"Ada"
        }),
    );
    let answer = browser.get(&path).await;
    let returned: HashMap<_, _> = Url::parse(answer.body["redirect"].as_str().unwrap())
        .unwrap()
        .query_pairs()
        .into_owned()
        .collect();
    let app_tokens = browser
        .exchange(Some(&s.basic), &returned["code"], &[])
        .await;
    assert_eq!(app_tokens.status, StatusCode::OK, "{}", app_tokens.body);
    let person = claims(&app_tokens.body["id_token"])["sub"]
        .as_str()
        .unwrap()
        .to_owned();
    let me = browser.get("/login/v1/me/export").await;
    assert_eq!(
        me.body["external_identities"],
        json!([{"provider":id,"subject":"person-123"}])
    );
    assert_eq!(
        browser.get(&path).await.body["redirect"],
        "/sign-in?federation=failed"
    );

    let mut other = Browser::new(&s.h.login, HOST);
    let query = upstream(&mut other, id, None).await;
    idp_answers(
        &idp,
        &issuer,
        &query,
        json!({"sub":"other","email":"ada@example.com","email_verified":true}),
    );
    assert_eq!(
        other.get(&callback(&query)).await.body["redirect"],
        "/sign-in?federation=failed"
    );
    let query = upstream(&mut other, id, None).await;
    idp_answers(
        &idp,
        &issuer,
        &query,
        json!({"sub":"unverified","email":"unverified@example.com"}),
    );
    assert_eq!(
        other.get(&callback(&query)).await.body["redirect"],
        "/sign-in?federation=failed"
    );

    let (status, _) = call(
        &s.h.app,
        "PUT",
        &format!("{}/users/{person}/providers/{id}", s.base),
        admin,
        Some(json!({"subject":"person-123"})),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "same binding is idempotent");
    check_organization_invitation(&s, &issuer, &idp, id).await;
    let (status, _) = call(
        &s.h.app,
        "PUT",
        &s.base,
        admin,
        Some(json!({"name":"Customers","sign_up":false,"require_mfa":true,"passwords":true})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (_, pending) = other.authorize(&s.web, &[]).await.location();
    let query = upstream(&mut other, id, pending.get("request")).await;
    idp_answers(&idp, &issuer, &query, json!({"sub":"person-123"}));
    let answer = other.get(&callback(&query)).await;
    assert_eq!(
        answer.body["redirect"],
        format!("/account?request={}", pending["request"])
    );
    let (status, _) = call(
        &s.h.app,
        "DELETE",
        &format!("{}/users/{person}/providers/{id}", s.base),
        admin,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert_eq!(
        other.get("/login/v1/me").await.status,
        StatusCode::UNAUTHORIZED
    );
    let renewal = browser
        .form(
            "/oauth2/token",
            Some(&s.basic),
            &[
                ("grant_type", "refresh_token"),
                (
                    "refresh_token",
                    app_tokens.body["refresh_token"].as_str().unwrap(),
                ),
            ],
        )
        .await;
    assert_eq!(renewal.body["error"], "invalid_grant");
}

async fn check_organization_invitation(s: &Setup, issuer: &str, idp: &MockIdp, provider: &str) {
    let org = create(
        &s.h,
        &format!("{}/organizations", s.base),
        json!({"name":"New organization"}),
    )
    .await;
    let invite = create(
        &s.h,
        &format!("{}/invitations", s.base),
        json!({
            "organization_id":org["id"],"email":"ada@example.com","client_id":s.web,
        }),
    )
    .await;
    let link = Url::parse(invite["link"].as_str().unwrap()).unwrap();
    let token = link
        .query_pairs()
        .find(|(key, _)| key == "token")
        .unwrap()
        .1
        .into_owned();
    let mut browser = Browser::new(&s.h.login, HOST);
    let start = browser
        .post(
            "/login/v1/federation/start",
            json!({"provider":provider,"invitation":token}),
        )
        .await;
    assert_eq!(start.status, StatusCode::OK, "{}", start.body);
    let query = Url::parse(start.body["redirect"].as_str().unwrap())
        .unwrap()
        .query_pairs()
        .into_owned()
        .collect();
    idp_answers(idp, issuer, &query, json!({"sub":"person-123"}));
    assert_eq!(
        browser.get(&callback(&query)).await.body["redirect"],
        format!("/invitation?token={token}")
    );
    assert_eq!(
        browser
            .post("/login/v1/invitation/accept", json!({"token":token}))
            .await
            .status,
        StatusCode::OK
    );
}
