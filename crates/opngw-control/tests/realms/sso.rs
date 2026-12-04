//! Enterprise SSO of directory organizations (ADR-0109): SAML and OIDC against fakes, home realm
//! discovery, linking and just-in-time accounts, mapping, enforcement, test sign-in, setup links
//! and SCIM.

use super::*;

const HOST: &str = "id.example.com";

/// A directory with an organization and two organization roles.
async fn organization(s: &Setup, name: &str) -> (String, String) {
    for role in ["member", "admin"] {
        create(
            &s.h,
            &format!("{}/roles", s.base),
            json!({ "name": role, "kind": "organization" }),
        )
        .await;
    }
    let org = create(
        &s.h,
        &format!("{}/organizations", s.base),
        json!({ "name": name }),
    )
    .await;
    let id = org["id"].as_str().unwrap().to_owned();
    let sso = format!("{}/organizations/{id}/sso", s.base);
    (id, sso)
}

async fn admin(s: &Setup, method: &str, path: &str, body: Option<Value>) -> (StatusCode, Value) {
    call(&s.h.app, method, path, Some(&s.h.admin), body).await
}

/// Claims and verifies a domain for an organization.
async fn verify(s: &Setup, sso: &str, domain: &str) {
    let (status, claimed) = admin(
        s,
        "POST",
        &format!("{sso}/domains"),
        Some(json!({ "domain": domain })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{claimed}");
    let (status, early) = admin(s, "POST", &format!("{sso}/domains/{domain}/verify"), None).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{early}");
    s.h.dns.set(
        claimed["record_name"].as_str().unwrap(),
        &[claimed["record_value"].as_str().unwrap()],
    );
    let (status, verified) =
        admin(s, "POST", &format!("{sso}/domains/{domain}/verify"), None).await;
    assert_eq!(status, StatusCode::OK, "{verified}");
    assert!(verified["verified_at"].is_string());
}

fn query_of(url: &str) -> HashMap<String, String> {
    Url::parse(url)
        .unwrap()
        .query_pairs()
        .into_owned()
        .collect()
}

/// Path and query of an address on the directory's domain.
fn local(link: &str) -> String {
    let url = Url::parse(link).unwrap();
    format!("{}?{}", url.path(), url.query().unwrap_or_default())
}

/// Posts a SAML answer like a browser coming from the provider (no cookies), then continues in
/// `browser`.
async fn saml_answer(
    browser: &mut Browser<'_>,
    query: &HashMap<String, String>,
    response: String,
) -> Answer {
    let mut provider = Browser::new(browser.app, HOST);
    let acs = provider
        .post(
            "/login/v1/sso/saml/acs",
            json!({ "saml_response": response, "relay_state": query["RelayState"] }),
        )
        .await;
    let next = acs.body["redirect"].as_str().unwrap().to_owned();
    if !next.starts_with("/sso/continue") {
        return acs;
    }
    let path = next.replacen("/sso/continue", "/login/v1/sso/continue", 1);
    // Another browser cannot continue it.
    let stranger = Browser::new(browser.app, HOST).get(&path).await;
    assert_eq!(stranger.body["redirect"], "/sign-in?sso=failed");
    browser.get(&path).await
}

#[tokio::test]
async fn organizations_sign_in_with_saml_after_discovery() {
    let s = setup().await;
    let idp = SamlIdp::new();
    let (org, sso) = organization(&s, "Contoso").await;

    // The service provider settings are known before anything is saved.
    let (status, view) = admin(&s, "GET", &sso, None).await;
    assert_eq!(status, StatusCode::OK, "{view}");
    let entity = format!("https://{HOST}/sso/saml/{org}");
    assert_eq!(view["service"]["entity_id"], entity);
    assert_eq!(
        view["service"]["acs_url"],
        format!("https://{HOST}/sso/saml/acs")
    );
    assert!(view["connection"].is_null());

    let connection = json!({
        "name": "Contoso AD FS", "config": { "protocol": "saml" }, "saml_metadata": idp.metadata(),
        "enabled": true, "jit": true, "default_roles": ["member"],
        "group_roles": [{ "group": "admins", "roles": ["admin"] }],
    });
    let (status, wrong) = admin(
        &s,
        "PUT",
        &sso,
        Some(json!({
            "name": "x", "config": { "protocol": "saml" }, "saml_metadata": idp.metadata(),
            "default_roles": ["nobody"],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "unknown roles: {wrong}");
    let (status, view) = admin(&s, "PUT", &sso, Some(connection)).await;
    assert_eq!(status, StatusCode::OK, "{view}");
    assert_eq!(
        view["connection"]["config"]["entity_id"],
        "https://idp.example"
    );
    assert_eq!(
        view["certificates"][0]["fingerprint"]
            .as_str()
            .unwrap()
            .len(),
        64
    );
    assert!(view["certificates_expire_at"].is_string());

    // Discovery needs a verified domain.
    let ada = "ada@contoso.example";
    let mut browser = Browser::new(&s.h.login, HOST);
    let found = browser
        .post("/login/v1/sso/discover", json!({ "email": ada }))
        .await;
    assert_eq!(found.status, StatusCode::NO_CONTENT);
    verify(&s, &sso, "contoso.example").await;
    let (status, _) = admin(
        &s,
        "POST",
        &format!("{}/organizations", s.base),
        Some(json!({ "name": "Other" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    // An application's sign-in goes to the provider and comes back with a code.
    let (_, pending) = browser.authorize(&s.web, &[]).await.location();
    let found = browser
        .post(
            "/login/v1/sso/discover",
            json!({ "email": "Ada@Contoso.example", "request": pending["request"] }),
        )
        .await;
    assert_eq!(found.status, StatusCode::OK, "{}", found.body);
    assert_eq!(found.body["enforced"], false);
    let query = query_of(found.body["redirect"].as_str().unwrap());
    assert_eq!(query["x"], "1", "the query of the sign-on address stays");
    let attributes = [("email", ada), ("displayName", "Ada"), ("groups", "admins")];
    let response = idp.answer(&query, &entity, "s-ada", &attributes);
    let mut replay = Browser::new(&s.h.login, HOST);
    let done = saml_answer(&mut browser, &query, response.clone()).await;
    let redirect = done.body["redirect"].as_str().unwrap_or_default();
    assert!(
        redirect.starts_with("https://app.example/cb?"),
        "{}",
        done.body
    );
    let returned = query_of(redirect);
    let tokens = browser
        .exchange(Some(&s.basic), &returned["code"], &[])
        .await;
    assert_eq!(tokens.status, StatusCode::OK, "{}", tokens.body);
    let person = claims(&tokens.body["id_token"]);
    assert_eq!(person["email"], ada);
    let again = replay
        .post(
            "/login/v1/sso/saml/acs",
            json!({ "saml_response": response, "relay_state": query["RelayState"] }),
        )
        .await;
    assert_eq!(again.body["redirect"], "/sign-in?sso=failed", "single use");

    // Just in time: a member with the default role and the role of the group.
    let (_, members) = admin(
        &s,
        "GET",
        &format!("{}/organizations/{org}/members", s.base),
        None,
    )
    .await;
    assert_eq!(members["total"], 1, "{members}");
    assert_eq!(members["members"][0]["email"], ada);
    assert_eq!(members["members"][0]["display_name"], "Ada");
    assert_eq!(members["members"][0]["roles"].as_array().unwrap().len(), 2);

    // A response for another audience is refused.
    let found = browser
        .post("/login/v1/sso/discover", json!({ "email": ada }))
        .await;
    let query = query_of(found.body["redirect"].as_str().unwrap());
    let response = idp.answer(&query, "https://other.example", "s-ada", &attributes);
    let refused = saml_answer(&mut browser, &query, response).await;
    assert_eq!(refused.body["redirect"], "/sign-in?sso=failed");

    // Enforcement: people of the domain sign in by SSO only.
    let mut enforced = json!({ "name": "Contoso AD FS", "config": view["connection"]["config"].clone(),
        "enforcement": "sso_only" });
    let (status, _) = admin(&s, "PUT", &sso, Some(enforced.clone())).await;
    assert_eq!(status, StatusCode::OK);
    let refused = Browser::new(&s.h.login, HOST)
        .post(
            "/login/v1/password",
            json!({ "email": "bob@contoso.example", "password": PASSWORD }),
        )
        .await;
    assert_eq!(
        (refused.status, &refused.body["error"]),
        (StatusCode::FORBIDDEN, &json!("sso_required"))
    );
    let found = browser
        .post("/login/v1/sso/discover", json!({ "email": ada }))
        .await;
    assert_eq!(found.body["enforced"], true);

    // Test sign-in: no session, the outcome is kept.
    let (status, started) = admin(&s, "POST", &format!("{sso}/test"), None).await;
    assert_eq!(status, StatusCode::OK, "{started}");
    let mut tester = Browser::new(&s.h.login, HOST);
    let opened = tester
        .get(&local(started["link"].as_str().unwrap()).replacen(
            "/sso/test",
            "/login/v1/sso/test",
            1,
        ))
        .await;
    assert_eq!(opened.status, StatusCode::OK, "{}", opened.body);
    let query = query_of(opened.body["redirect"].as_str().unwrap());
    let response = idp.answer(
        &query,
        &entity,
        "s-test",
        &[("email", "test@contoso.example")],
    );
    let outcome = saml_answer(&mut tester, &query, response).await;
    assert_eq!(outcome.body["redirect"], "/sign-in?sso=tested");
    assert_eq!(
        tester.get("/login/v1/me").await.status,
        StatusCode::UNAUTHORIZED
    );
    let (_, view) = admin(&s, "GET", &sso, None).await;
    assert_eq!(view["connection"]["last_test"]["ok"], true, "{view}");
    assert_eq!(view["connection"]["last_test"]["subject"], "s-test");

    // Switched off, the connection takes no part in discovery.
    enforced["enabled"] = false.into();
    admin(&s, "PUT", &sso, Some(enforced)).await;
    let found = browser
        .post("/login/v1/sso/discover", json!({ "email": ada }))
        .await;
    assert_eq!(found.status, StatusCode::NO_CONTENT);

    // The audit trail of the organization.
    let (status, records) = admin(&s, "GET", &format!("{sso}/audit"), None).await;
    assert_eq!(status, StatusCode::OK);
    let actions: Vec<&str> = records
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["action"].as_str().unwrap())
        .collect();
    for action in [
        "realm_sso.save",
        "realm_sso.domain_verify",
        "realm_sso.sign_in",
        "realm_sso.jit",
        "realm_sso.refused",
        "realm_sso.tested",
    ] {
        assert!(actions.contains(&action), "{action} in {actions:?}");
    }
    let (_, page) = admin(&s, "GET", &format!("{}/sso", s.base), None).await;
    assert_eq!(page["total"], 1);
    assert!(page["connections"][0]["certificates_expire_at"].is_string());
}

#[tokio::test]
async fn organizations_sign_in_with_oidc_and_existing_accounts_are_linked() {
    let s = setup().await;
    let (issuer, idp) = mock_idp().await;
    let mut grace = join(&s, "grace@contoso.example").await;
    let (org, sso) = organization(&s, "Contoso").await;
    let (status, _) = admin(
        &s,
        "PUT",
        &format!("{}/attributes/department", s.base),
        Some(json!({ "label": "Department", "kind": "text" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, view) = admin(&s, "PUT", &sso, Some(json!({
        "name": "Contoso Entra ID", "config": { "protocol": "oidc", "issuer": issuer, "client_id": "console" },
        "client_secret": "s3cret", "enabled": true, "attributes": { "department": "dept" },
    })))
    .await;
    assert_eq!(status, StatusCode::OK, "{view}");
    assert_eq!(view["connection"]["has_secret"], true);
    assert!(view["connection"].get("client_secret").is_none());
    verify(&s, &sso, "contoso.example").await;

    // The existing account of the verified domain is linked and joins the organization.
    let mut browser = Browser::new(&s.h.login, HOST);
    let found = browser
        .post(
            "/login/v1/sso/discover",
            json!({ "email": "grace@contoso.example" }),
        )
        .await;
    let query = query_of(found.body["redirect"].as_str().unwrap());
    assert_eq!(query["login_hint"], "grace@contoso.example");
    assert_eq!(
        query["redirect_uri"],
        format!("https://{HOST}/sso/callback")
    );
    idp_answers(
        &idp,
        &issuer,
        &query,
        json!({
            "sub": "g-1", "email": "grace@contoso.example", "name": "Grace", "dept": "Research",
        }),
    );
    let callback = format!("/login/v1/sso/callback?state={}&code=c", query["state"]);
    let stranger = Browser::new(&s.h.login, HOST).get(&callback).await;
    assert_eq!(
        stranger.body["redirect"], "/sign-in?sso=failed",
        "bound to the browser"
    );
    let done = browser.get(&callback).await;
    assert_eq!(done.body["redirect"], "/account", "{}", done.body);
    let me = browser.get("/login/v1/me").await;
    assert_eq!(me.status, StatusCode::OK);
    let user = me.body["id"].as_str().unwrap_or_default().to_owned();
    let (_, members) = admin(
        &s,
        "GET",
        &format!("{}/organizations/{org}/members", s.base),
        None,
    )
    .await;
    assert_eq!(
        members["members"][0]["email"], "grace@contoso.example",
        "{members}"
    );
    let user = if user.is_empty() {
        members["members"][0]["user_id"]
            .as_str()
            .unwrap()
            .to_owned()
    } else {
        user
    };
    let (_, values) = admin(
        &s,
        "GET",
        &format!("{}/users/{user}/attributes", s.base),
        None,
    )
    .await;
    assert_eq!(values["department"], "Research", "{values}");
    assert_eq!(
        browser.get(&callback).await.body["redirect"],
        "/sign-in?sso=failed"
    );

    // Without just-in-time provisioning unknown people are refused.
    let found = browser
        .post(
            "/login/v1/sso/discover",
            json!({ "email": "nobody@contoso.example" }),
        )
        .await;
    let query = query_of(found.body["redirect"].as_str().unwrap());
    idp_answers(
        &idp,
        &issuer,
        &query,
        json!({ "sub": "n-1", "email": "nobody@contoso.example" }),
    );
    let refused = browser
        .get(&format!(
            "/login/v1/sso/callback?state={}&code=c",
            query["state"]
        ))
        .await;
    assert_eq!(refused.body["redirect"], "/sign-in?sso=failed");

    // Federation and passwords are refused for the domain once SSO is enforced.
    let (status, _) = admin(&s, "PUT", &sso, Some(json!({
        "name": "Contoso Entra ID", "config": { "protocol": "oidc", "issuer": issuer, "client_id": "console" },
        "enforcement": "sso_only",
    })))
    .await;
    assert_eq!(status, StatusCode::OK);
    let password = grace
        .post(
            "/login/v1/password",
            json!({ "email": "grace@contoso.example", "password": PASSWORD }),
        )
        .await;
    assert_eq!(password.body["error"], "sso_required");

    // The customer's IT works with a setup link.
    let (status, link) = admin(
        &s,
        "POST",
        &format!("{sso}/setup-links"),
        Some(json!({ "hours": 2 })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{link}");
    let token = query_of(link["link"].as_str().unwrap())["token"].clone();
    assert!(token.starts_with("opngw_ssosetup_"));
    let auth = format!("Bearer {token}");
    let mut it = Browser::new(&s.h.login, HOST);
    let viewed = setup_call(&mut it, "GET", "/login/v1/sso-setup", None, auth.clone()).await;
    assert_eq!(viewed.status, StatusCode::OK, "{}", viewed.body);
    assert_eq!(viewed.body["organization"], "Contoso");
    assert!(viewed.body.get("setup_links").is_none());
    let wrong = setup_call(
        &mut it,
        "GET",
        "/login/v1/sso-setup",
        None,
        "Bearer opngw_ssosetup_x".into(),
    )
    .await;
    assert_eq!(wrong.status, StatusCode::UNAUTHORIZED);
    let config = json!({ "protocol": "oidc", "issuer": issuer, "client_id": "console" });
    let forbidden = setup_call(
        &mut it,
        "PUT",
        "/login/v1/sso-setup/connection",
        Some(json!({ "name": "IT", "config": config, "jit": true })),
        auth.clone(),
    )
    .await;
    assert_eq!(forbidden.status, StatusCode::FORBIDDEN);
    let saved = setup_call(
        &mut it,
        "PUT",
        "/login/v1/sso-setup/connection",
        Some(json!({ "name": "Contoso by IT", "config": config })),
        auth.clone(),
    )
    .await;
    assert_eq!(saved.status, StatusCode::OK, "{}", saved.body);
    assert_eq!(saved.body["connection"]["enforcement"], "sso_only", "kept");
    let created = setup_call(
        &mut it,
        "POST",
        "/login/v1/sso-setup/scim-tokens",
        Some(json!({ "name": "Entra provisioning" })),
        auth.clone(),
    )
    .await;
    assert_eq!(created.status, StatusCode::CREATED);
    assert!(
        created.body["token"]
            .as_str()
            .unwrap()
            .starts_with("opngw_dscim_")
    );
    let id = link["id"].as_str().unwrap();
    admin(&s, "DELETE", &format!("{sso}/setup-links/{id}"), None).await;
    let revoked = setup_call(&mut it, "GET", "/login/v1/sso-setup", None, auth).await;
    assert_eq!(revoked.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn scim_provisions_and_deprovisions_organization_members() {
    let s = setup().await;
    let mut eve = join(&s, "eve@contoso.example").await;
    let refresh = {
        let (_, pending) = eve.authorize(&s.web, &[]).await.location();
        let tokens = eve.exchange(Some(&s.basic), &pending["code"], &[]).await;
        tokens.body["refresh_token"].as_str().unwrap().to_owned()
    };
    let (org, sso) = organization(&s, "Contoso").await;
    let (_, other_sso) = {
        let other = create(
            &s.h,
            &format!("{}/organizations", s.base),
            json!({ "name": "Fabrikam" }),
        )
        .await;
        let id = other["id"].as_str().unwrap().to_owned();
        (id.clone(), format!("{}/organizations/{id}/sso", s.base))
    };
    admin(&s, "PUT", &sso, Some(json!({
        "name": "Okta", "config": { "protocol": "saml" }, "saml_metadata": SamlIdp::new().metadata(),
        "default_roles": ["member"], "group_roles": [{ "group": "admins", "roles": ["admin"] }],
    })))
    .await;
    verify(&s, &sso, "contoso.example").await;
    let (status, created) = admin(
        &s,
        "POST",
        &format!("{sso}/scim-tokens"),
        Some(json!({ "name": "Okta", "days": 30 })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let secret = created["token"].as_str().unwrap().to_owned();
    assert_eq!(
        created["scim_url"],
        format!("https://control.example/scim/v2/directory/{org}")
    );
    let (_, other) = admin(
        &s,
        "POST",
        &format!("{other_sso}/scim-tokens"),
        Some(json!({ "name": "Other" })),
    )
    .await;
    let root = format!("/scim/v2/directory/{org}");
    let scim = |method: &'static str, path: String, body: Option<Value>| {
        let (app, secret, root) = (&s.h.tenant_app, secret.as_str(), root.as_str());
        async move { bearer(app, method, &format!("{root}{path}"), secret, body).await }
    };
    for token in [
        "opngw_dscim_wrong",
        other["token"].as_str().unwrap(),
        "opngw_scim_x",
    ] {
        let (status, _) = bearer(
            &s.h.tenant_app,
            "GET",
            &format!("{root}/Users"),
            token,
            None,
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
    let (_, config) = scim("GET", "/ServiceProviderConfig".into(), None).await;
    assert_eq!(config["patch"]["supported"], true);

    let person = |email: &str| {
        json!({
            "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"], "userName": email,
            "name": { "givenName": "Eve", "familyName": "Example" },
            "emails": [{ "value": email, "primary": true }], "externalId": "ext-1", "active": true,
        })
    };
    let (status, _) = scim(
        "POST",
        "/Users".into(),
        Some(person("eve@elsewhere.example")),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "only verified domains");
    let (status, user) = scim("POST", "/Users".into(), Some(person("eve@contoso.example"))).await;
    assert_eq!(status, StatusCode::CREATED, "{user}");
    let id = user["id"].as_str().unwrap().to_owned();
    let (status, _) = scim("POST", "/Users".into(), Some(person("eve@contoso.example"))).await;
    assert_eq!(status, StatusCode::CONFLICT);
    let (_, found) = scim(
        "GET",
        "/Users?filter=userName%20eq%20%22eve@contoso.example%22".into(),
        None,
    )
    .await;
    assert_eq!(found["totalResults"], 1, "{found}");
    assert_eq!(found["Resources"][0]["id"], id);

    // Groups give roles through the connection's mapping.
    let members_path = format!("{}/organizations/{org}/members", s.base);
    let roles = |members: &Value| members["members"][0]["roles"].as_array().unwrap().len();
    let (_, members) = admin(&s, "GET", &members_path, None).await;
    assert_eq!(roles(&members), 1, "default role: {members}");
    let (status, group) = scim(
        "POST",
        "/Groups".into(),
        Some(json!({
            "displayName": "admins", "members": [{ "value": id }],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{group}");
    let (_, members) = admin(&s, "GET", &members_path, None).await;
    assert_eq!(roles(&members), 2, "{members}");
    let group_id = group["id"].as_str().unwrap();
    let (status, _) = scim(
        "PATCH",
        format!("/Groups/{group_id}"),
        Some(json!({
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
            "Operations": [{ "op": "remove", "path": format!("members[value eq \"{id}\"]") }],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (_, members) = admin(&s, "GET", &members_path, None).await;
    assert_eq!(roles(&members), 1);

    // Deactivation ends sessions and refresh tokens at once.
    assert_eq!(eve.get("/login/v1/me").await.status, StatusCode::OK);
    let (status, patched) = scim(
        "PATCH",
        format!("/Users/{id}"),
        Some(json!({
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
            "Operations": [{ "op": "replace", "value": { "active": false } }],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{patched}");
    assert_eq!(patched["active"], false);
    assert_eq!(
        eve.get("/login/v1/me").await.status,
        StatusCode::UNAUTHORIZED
    );
    let renewal = eve
        .form(
            "/oauth2/token",
            Some(&s.basic),
            &[("grant_type", "refresh_token"), ("refresh_token", &refresh)],
        )
        .await;
    assert_eq!(renewal.body["error"], "invalid_grant");
    let password = Browser::new(&s.h.login, HOST)
        .post(
            "/login/v1/password",
            json!({ "email": "eve@contoso.example", "password": PASSWORD }),
        )
        .await;
    assert_eq!(password.status, StatusCode::UNAUTHORIZED);

    // Activated again, the account signs in again; deleted, it is gone from the server.
    let (status, _) = scim(
        "PATCH",
        format!("/Users/{id}"),
        Some(json!({
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
            "Operations": [{ "op": "replace", "path": "active", "value": true }],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let password = Browser::new(&s.h.login, HOST)
        .post(
            "/login/v1/password",
            json!({ "email": "eve@contoso.example", "password": PASSWORD }),
        )
        .await;
    assert_eq!(password.status, StatusCode::OK, "{}", password.body);
    let (status, _) = scim("DELETE", format!("/Users/{id}"), None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, _) = scim("GET", format!("/Users/{id}"), None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (_, members) = admin(&s, "GET", &members_path, None).await;
    assert_eq!(members["total"], 0);
    let (_, records) = admin(&s, "GET", &format!("{sso}/audit"), None).await;
    let actions: Vec<&str> = records
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["action"].as_str().unwrap())
        .collect();
    for action in [
        "realm_scim.user_create",
        "realm_scim.user_deactivate",
        "realm_scim.group_create",
        "realm_scim.user_delete",
    ] {
        assert!(actions.contains(&action), "{action} in {actions:?}");
    }
}

/// A request of the setup link's page.
async fn setup_call(
    it: &mut Browser<'_>,
    method: &str,
    path: &str,
    body: Option<Value>,
    auth: String,
) -> Answer {
    let body = body.map(|b| ("application/json", b.to_string()));
    it.send(method, path, &[("authorization", auth.as_str())], body)
        .await
}
