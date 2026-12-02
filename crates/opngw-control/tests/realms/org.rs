//! Organizations, roles and permissions (ADR-0050).

use super::*;

#[tokio::test]
async fn realm_groups_are_scoped_to_the_directory_and_the_application() {
    let s = setup().await;
    let mut ada = join(&s, "ada@example.com").await;
    let me = ada.get("/login/v1/me").await;
    let person = me.body["user"]["id"].as_str().unwrap();
    let groups = format!("{}/groups", s.base);
    let assigned = format!("{}/users/{person}/groups", s.base);
    let admin = Some(s.h.admin.as_str());
    create(&s.h, &groups, json!({ "name": "contractors" })).await;
    create(&s.h, &groups, json!({ "name": "staff" })).await;
    let (status, _) = call(
        &s.h.app,
        "PUT",
        &assigned,
        admin,
        Some(json!({ "groups": ["staff", "contractors", "staff"] })),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    // The other directory's group does not exist here, and an invalid replacement is atomic.
    let other = realm(&s.h, "Other", "id.other.example").await;
    create(
        &s.h,
        &format!("/api/v1/tenants/{}/realms/{other}/groups", s.h.tenant),
        json!({ "name": "external" }),
    )
    .await;
    let (status, _) = call(
        &s.h.app,
        "PUT",
        &assigned,
        admin,
        Some(json!({ "groups": ["external"] })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (_, list) = call(&s.h.app, "GET", &assigned, admin, None).await;
    assert_eq!(list, json!(["contractors", "staff"]));
    let export = ada.get("/login/v1/me/export").await;
    assert_eq!(export.body["groups"], list);

    let scopes = [("scope", "openid groups offline_access")];
    let (_, rejected) = ada.authorize(&s.web, &scopes).await.location();
    let tokens = ada.exchange(Some(&s.basic), &rejected["code"], &[]).await;
    assert!(claims(&tokens.body["id_token"]).get("groups").is_none());

    let app = create(
        &s.h,
        &format!("{}/clients", s.base),
        json!({
            "name": "Groups app", "kind": "web", "redirect_uris": ["https://app.example/cb"],
            "scopes": ["groups"]
        }),
    )
    .await;
    let id = app["client"]["id"].as_str().unwrap();
    let auth = basic(id, app["secret"].as_str().unwrap());
    let (_, approved) = ada.authorize(id, &scopes).await.location();
    let tokens = ada.exchange(Some(&auth), &approved["code"], &[]).await;
    assert_eq!(claims(&tokens.body["id_token"])["groups"], list);
    assert_eq!(claims(&tokens.body["access_token"])["groups"], list);
    let bearer = format!("Bearer {}", tokens.body["access_token"].as_str().unwrap());
    let info = ada
        .send(
            "GET",
            "/oauth2/userinfo",
            &[("authorization", &bearer)],
            None,
        )
        .await;
    assert_eq!(info.body["groups"], list);

    let (status, _) = call(&s.h.app, "DELETE", &format!("{groups}/staff"), admin, None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let renewed = ada
        .form(
            "/oauth2/token",
            Some(&auth),
            &[
                ("grant_type", "refresh_token"),
                (
                    "refresh_token",
                    tokens.body["refresh_token"].as_str().unwrap(),
                ),
            ],
        )
        .await;
    assert_eq!(
        claims(&renewed.body["id_token"])["groups"],
        json!(["contractors"])
    );
}

struct Orgs {
    s: Setup,
    /// Role that manages members.
    admin: String,
    clerk: String,
    acme: String,
    beta: String,
}

#[tokio::test]
async fn optional_clients_can_request_no_organization() {
    let o = orgs().await;
    let s = &o.s;
    let _ = join(s, "ada@example.com").await;
    member(s, &o.acme, "ada@example.com", &[&o.clerk]).await;
    mode(s, "optional").await;

    // Carry the opt-out even when the person must sign in before getting a code.
    let mut browser = Browser::new(&s.h.login, "id.example.com");
    let (page, pending) = browser
        .authorize(&s.web, &[("organization", "none")])
        .await
        .location();
    assert_eq!(page, "/sign-in");
    let done = browser
        .post(
            "/login/v1/password",
            json!({
                "email": "ada@example.com", "password": PASSWORD, "request": pending["request"],
            }),
        )
        .await;
    let callback = Url::parse(done.body["redirect"].as_str().unwrap()).unwrap();
    let query = callback.query_pairs().into_owned().collect();
    let issued = tokens(s, &mut browser, &query).await;
    assert!(claims(&issued["access_token"]).get("org_id").is_none());
    assert!(claims(&issued["id_token"]).get("org_id").is_none());

    mode(s, "required").await;
    let (_, refused) = browser
        .authorize(&s.web, &[("organization", "none")])
        .await
        .location();
    assert_eq!(refused["error"], "invalid_request");
}

async fn role(s: &Setup, body: Value) -> String {
    let role = create(&s.h, &format!("{}/roles", s.base), body).await;
    role["id"].as_str().unwrap().to_owned()
}

async fn organization(s: &Setup, name: &str) -> String {
    let org = create(
        &s.h,
        &format!("{}/organizations", s.base),
        json!({ "name": name }),
    )
    .await;
    org["id"].as_str().unwrap().to_owned()
}

async fn mode(s: &Setup, organizations: &str) {
    let (status, body) = call(
        &s.h.app,
        "PUT",
        &format!("{}/clients/{}", s.base, s.web),
        Some(&s.h.admin),
        Some(json!({ "name": "Shop", "kind": "web",
            "redirect_uris": ["https://app.example/cb"], "scopes": ["orders:read"],
            "home_url": "https://app.example/", "organizations": organizations })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

async fn orgs() -> Orgs {
    let s = setup().await;
    let admin = role(
        &s,
        json!({ "name": "admin", "kind": "organization", "manage_members": true,
            "permissions": ["invoices:read", "invoices:write"] }),
    )
    .await;
    let clerk = role(
        &s,
        json!({ "name": "clerk", "kind": "organization", "permissions": ["invoices:read"] }),
    )
    .await;
    let acme = organization(&s, "Acme").await;
    let beta = organization(&s, "Beta").await;
    Orgs {
        s,
        admin,
        clerk,
        acme,
        beta,
    }
}

async fn user_id(s: &Setup, email: &str) -> String {
    let (_, page) = call(
        &s.h.app,
        "GET",
        &format!("{}/users?q={email}", s.base),
        Some(&s.h.admin),
        None,
    )
    .await;
    page["users"][0]["id"].as_str().unwrap().to_owned()
}

async fn member(s: &Setup, org: &str, email: &str, roles: &[&str]) {
    let user = user_id(s, email).await;
    let (status, body) = call(
        &s.h.app,
        "PUT",
        &format!("{}/organizations/{org}/members/{user}", s.base),
        Some(&s.h.admin),
        Some(json!({ "roles": roles })),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
}

fn claims(token: &Value) -> Value {
    let part = token.as_str().unwrap().split('.').nth(1).unwrap();
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(part).unwrap()).unwrap()
}

async fn tokens(s: &Setup, browser: &mut Browser<'_>, location: &HashMap<String, String>) -> Value {
    let answer = browser
        .exchange(Some(&s.basic), &location["code"], &[])
        .await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    answer.body
}

#[tokio::test]
async fn realms_tokens_for_an_organization() {
    let o = orgs().await;
    let s = &o.s;
    let mut ada = join(s, "ada@example.com").await;
    member(s, &o.acme, "ada@example.com", &[&o.clerk]).await;

    // An application without organizations: nothing about them.
    let (_, place) = ada.authorize(&s.web, &[]).await.location();
    let access = claims(&tokens(s, &mut ada, &place).await["access_token"]);
    assert!(access.get("org_id").is_none() && access.get("permissions").is_none());
    let wrong = ada
        .authorize(&s.web, &[("organization", o.acme.as_str())])
        .await
        .location()
        .1;
    assert_eq!(wrong["error"], "invalid_request");

    // The only one is taken without asking.
    mode(s, "required").await;
    let (_, place) = ada.authorize(&s.web, &[]).await.location();
    let got = tokens(s, &mut ada, &place).await;
    let access = claims(&got["access_token"]);
    assert_eq!(access["org_id"], o.acme.as_str());
    assert_eq!(access["roles"], json!(["clerk"]));
    assert_eq!(access["permissions"], json!(["invoices:read"]));
    let id = claims(&got["id_token"]);
    assert_eq!(
        (&id["org_id"], &id["org_name"]),
        (&json!(o.acme), &json!("Acme"))
    );

    // Roles count from the next token on, and so does the end of the membership.
    member(s, &o.acme, "ada@example.com", &[&o.admin]).await;
    let refresh = |token: &Value| {
        vec![
            ("grant_type".to_owned(), "refresh_token".to_owned()),
            (
                "refresh_token".to_owned(),
                token.as_str().unwrap().to_owned(),
            ),
        ]
    };
    let form = refresh(&got["refresh_token"]);
    let fields: Vec<(&str, &str)> = form.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
    let next = ada.form("/oauth2/token", Some(&s.basic), &fields).await;
    let access = claims(&next.body["access_token"]);
    assert_eq!(access["roles"], json!(["admin"]));
    let user = user_id(s, "ada@example.com").await;
    let path = format!("{}/organizations/{}/members/{user}", s.base, o.acme);
    let (status, _) = call(&s.h.app, "DELETE", &path, Some(&s.h.admin), None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let form = refresh(&next.body["refresh_token"]);
    let fields: Vec<(&str, &str)> = form.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
    let ended = ada.form("/oauth2/token", Some(&s.basic), &fields).await;
    assert_eq!(ended.body["error"], "invalid_grant");
    let refused = ada.authorize(&s.web, &[]).await.location().1;
    assert_eq!(refused["error"], "access_denied");

    // Several: the person chooses, the application can ask for one.
    member(s, &o.acme, "ada@example.com", &[]).await;
    member(s, &o.beta, "ada@example.com", &[&o.clerk]).await;
    let none = ada
        .authorize(&s.web, &[("prompt", "none")])
        .await
        .location()
        .1;
    assert_eq!(none["error"], "interaction_required");
    let (page, query) = ada.authorize(&s.web, &[]).await.location();
    assert_eq!(page, "/organization");
    let own = ada.get("/login/v1/me/organizations").await;
    assert_eq!(own.body[1]["name"], "Beta");
    let choose = |org: &str| json!({ "request": query["request"], "organization": org });
    let chosen = ada.post("/login/v1/organization", choose(&o.beta)).await;
    let place: HashMap<String, String> = Url::parse(chosen.body["redirect"].as_str().unwrap())
        .unwrap()
        .query_pairs()
        .into_owned()
        .collect();
    let access = claims(&tokens(s, &mut ada, &place).await["access_token"]);
    assert_eq!(access["org_id"], o.beta.as_str());
    let again = ada.post("/login/v1/organization", choose(&o.beta)).await;
    assert_eq!(again.status, StatusCode::NOT_FOUND);
    let (_, place) = ada
        .authorize(&s.web, &[("organization", o.acme.as_str())])
        .await
        .location();
    let access = claims(&tokens(s, &mut ada, &place).await["access_token"]);
    assert_eq!(access["org_id"], o.acme.as_str());
    assert!(access.get("permissions").is_none());

    // A disabled organization is as if it were not there; foreign ones too.
    let (status, _) = call(
        &s.h.app,
        "PUT",
        &format!("{}/organizations/{}", s.base, o.acme),
        Some(&s.h.admin),
        Some(json!({ "name": "Acme", "disabled": true })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let foreign = Uuid::now_v7().to_string();
    for org in [o.acme.as_str(), foreign.as_str()] {
        let refused = ada
            .authorize(&s.web, &[("organization", org)])
            .await
            .location()
            .1;
        assert_eq!(refused["error"], "access_denied");
    }

    // Roles of the directory count everywhere, also without an organization.
    let support = role(
        s,
        json!({ "name": "support", "kind": "directory", "permissions": ["tickets:read"] }),
    )
    .await;
    let path = format!("{}/users/{user}/roles", s.base);
    let wrong = json!({ "roles": [o.clerk] });
    let (status, _) = call(&s.h.app, "PUT", &path, Some(&s.h.admin), Some(wrong)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let right = json!({ "roles": [support] });
    let (status, _) = call(&s.h.app, "PUT", &path, Some(&s.h.admin), Some(right)).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (_, place) = ada.authorize(&s.web, &[]).await.location();
    let access = claims(&tokens(s, &mut ada, &place).await["access_token"]);
    assert_eq!(
        access["permissions"],
        json!(["invoices:read", "tickets:read"])
    );
}

#[tokio::test]
async fn realms_members_invite_and_manage() {
    let o = orgs().await;
    let s = &o.s;
    let mut mia = join(s, "mia@example.com").await;
    let mut eve = join(s, "eve@example.com").await;
    member(s, &o.acme, "mia@example.com", &[&o.admin]).await;
    member(s, &o.acme, "eve@example.com", &[&o.clerk]).await;
    tokio::time::sleep(std::time::Duration::from_millis(150)).await;
    s.h.mails.take();

    // Only those who manage an organization, and only their own.
    let acme = format!("/login/v1/organizations/{}", o.acme);
    let beta = format!("/login/v1/organizations/{}", o.beta);
    let invite = |email: &str| json!({ "email": email, "roles": [o.clerk] });
    for (browser, org) in [(&mut eve, &acme), (&mut mia, &beta)] {
        let answer = browser.get(org).await;
        assert_eq!(answer.status, StatusCode::NOT_FOUND);
        let answer = browser
            .post(&format!("{org}/invitations"), invite("x@example.com"))
            .await;
        assert_eq!(answer.status, StatusCode::NOT_FOUND);
    }
    let view = mia.get(&acme).await;
    assert_eq!(view.body["total"], 2);
    assert_eq!(view.body["roles"][0]["name"], "admin");

    // "Herr Muster invites Herr Otto": a new person …
    let path = format!("{acme}/invitations");
    let sent = mia.post(&path, invite("otto@example.com")).await;
    assert_eq!(
        (sent.status, &sent.body["link"]),
        (StatusCode::OK, &Value::Null)
    );
    let again = mia.post(&path, invite("otto@example.com")).await;
    assert_eq!(again.status, StatusCode::TOO_MANY_REQUESTS);
    let mail = mail::mail(&s.h, "otto@example.com").await;
    assert_eq!(mail.subject, "Invitation to Acme on Customers");
    assert!(mail.text.starts_with("Ada Lovelace invites you to Acme"));
    let token = mail::token(&mail, "/invitation");
    let mut otto = Browser::new(&s.h.login, "id.example.com");
    let view = otto
        .get(&format!("/login/v1/invitation?token={token}"))
        .await;
    assert_eq!(view.body["organization"], "Acme");
    assert_eq!(view.body["exists"], false);
    let joined = otto
        .post(
            "/login/v1/invitation/password",
            json!({ "token": token, "name": "Otto", "password": PASSWORD }),
        )
        .await;
    assert_eq!(joined.status, StatusCode::OK);
    let own = otto.get("/login/v1/me/organizations").await;
    assert_eq!(own.body[0]["name"], "Acme");
    assert_eq!(own.body[0]["roles"], json!(["clerk"]));

    // … and one with an account, who accepts signed in; nobody else can.
    let mut bob = join(s, "bob@example.com").await;
    mail::mail(&s.h, "bob@example.com").await;
    let body = json!({ "email": "bob@example.com", "organization_id": o.beta, "roles": [o.clerk] });
    let invited = create(&s.h, &format!("{}/invitations", s.base), body).await;
    let token = Url::parse(invited["link"].as_str().unwrap()).unwrap();
    let token = token.query_pairs().next().unwrap().1.into_owned();
    let view = bob
        .get(&format!("/login/v1/invitation?token={token}"))
        .await;
    assert_eq!(
        (&view.body["exists"], &view.body["signed_in"]),
        (&json!(true), &json!(true))
    );
    let body = json!({ "token": token });
    for browser in [&mut eve, &mut Browser::new(&s.h.login, "id.example.com")] {
        let answer = browser
            .post("/login/v1/invitation/accept", body.clone())
            .await;
        assert!(answer.status.is_client_error());
    }
    let accepted = bob.post("/login/v1/invitation/accept", body.clone()).await;
    assert_eq!(accepted.body["redirect"], "/account");
    let twice = bob.post("/login/v1/invitation/accept", body).await;
    assert_eq!(twice.status, StatusCode::NOT_FOUND);
    let own = bob.get("/login/v1/me/organizations").await;
    assert_eq!(own.body[0]["name"], "Beta");

    // Roles: changed by those who manage, only roles of organizations, and somebody must remain.
    let (mia_id, eve_id) = (
        user_id(s, "mia@example.com").await,
        user_id(s, "eve@example.com").await,
    );
    let roles = |ids: &[&str]| Some(("application/json", json!({ "roles": ids }).to_string()));
    let support = role(s, json!({ "name": "support", "kind": "directory" })).await;
    for (who, ids, expected) in [
        (&eve_id, vec![support.as_str()], StatusCode::BAD_REQUEST),
        (
            &mia_id,
            vec![o.clerk.as_str()],
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (&eve_id, vec![o.admin.as_str()], StatusCode::NO_CONTENT),
        (&mia_id, vec![o.clerk.as_str()], StatusCode::NO_CONTENT),
    ] {
        let answer = mia
            .send("PUT", &format!("{acme}/members/{who}"), &[], roles(&ids))
            .await;
        assert_eq!(answer.status, expected, "{ids:?} {}", answer.body);
    }
    // Mia does not manage any more, Eve does; the last one cannot leave, others can.
    let answer = mia.get(&acme).await;
    assert_eq!(answer.status, StatusCode::NOT_FOUND);
    let last = eve
        .send("DELETE", &format!("{acme}/members/{eve_id}"), &[], None)
        .await;
    assert_eq!(last.status, StatusCode::UNPROCESSABLE_ENTITY);
    let other = mia
        .send("DELETE", &format!("{acme}/members/{eve_id}"), &[], None)
        .await;
    assert_eq!(other.status, StatusCode::NOT_FOUND);
    let left = mia
        .send("DELETE", &format!("{acme}/members/{mia_id}"), &[], None)
        .await;
    assert_eq!(left.status, StatusCode::NO_CONTENT);

    // Organizations, roles and members of another tenant are out of reach.
    let (_, other_tenant) = call(
        &s.h.app,
        "POST",
        &format!("/api/v1/organizations/{}/tenants", s.h.org),
        Some(&s.h.admin),
        Some(json!({ "name": "Other", "slug": "other" })),
    )
    .await;
    let foreign = s.base.replace(
        &s.h.tenant.to_string(),
        other_tenant["id"].as_str().unwrap(),
    );
    for path in [
        "roles",
        "organizations",
        &format!("organizations/{}", o.acme),
    ] {
        let (status, _) = call(
            &s.h.app,
            "GET",
            &format!("{foreign}/{path}"),
            Some(&s.h.admin),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{path}");
    }
}
