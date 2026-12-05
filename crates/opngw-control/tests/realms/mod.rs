//! User directories (ADR-0048): the OpenID provider end to end, and what must not work. Passkeys need
//! a real authenticator and are covered by the browser walkthrough.

use std::collections::HashMap;

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use opngw_control::sso::oidc::challenge;
use opngw_identity::jwt;

use super::*;

mod federation;
mod mail;
mod org;
mod people;
mod sso;

const VERIFIER: &str = "a-verifier-of-more-than-forty-three-characters-0123456789";
const PASSWORD: &str = "correct horse battery";

/// A refused exchange: what is wrong, client credentials, changed parameters.
type Case<'a> = (&'a str, &'a str, &'a [(&'a str, &'a str)]);

/// A browser on the sign-in pages of one host.
struct Browser<'a> {
    app: &'a Router,
    host: &'static str,
    cookies: HashMap<String, String>,
}

struct Answer {
    status: StatusCode,
    headers: axum::http::HeaderMap,
    body: Value,
}

impl Answer {
    /// Where a redirect goes: path (or address) and parameters.
    fn location(&self) -> (String, HashMap<String, String>) {
        let location = self.headers[header::LOCATION].to_str().unwrap();
        let url = Url::parse("https://base").unwrap().join(location).unwrap();
        let place = if location.starts_with('/') {
            url.path().to_owned()
        } else {
            format!("{}{}", url.origin().ascii_serialization(), url.path())
        };
        (place, url.query_pairs().into_owned().collect())
    }
}

impl<'a> Browser<'a> {
    fn new(app: &'a Router, host: &'static str) -> Self {
        Self {
            app,
            host,
            cookies: HashMap::new(),
        }
    }

    async fn send(
        &mut self,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: Option<(&str, String)>,
    ) -> Answer {
        let mut request = Request::builder()
            .method(method)
            .uri(path)
            .header("x-forwarded-host", self.host);
        if !self.cookies.is_empty() {
            let cookies: Vec<String> = self
                .cookies
                .iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect();
            request = request.header(header::COOKIE, cookies.join("; "));
        }
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        let body = match body {
            Some((kind, text)) => {
                request = request.header(header::CONTENT_TYPE, kind);
                Body::from(text)
            }
            None => Body::empty(),
        };
        let response = self
            .app
            .clone()
            .oneshot(request.body(body).unwrap())
            .await
            .unwrap();
        let (status, headers) = (response.status(), response.headers().clone());
        for cookie in headers.get_all(header::SET_COOKIE) {
            let cookie = cookie.to_str().unwrap();
            let secure = !self.host.starts_with("localhost");
            assert!(cookie.contains("; HttpOnly; SameSite=Lax"), "{cookie}");
            assert_eq!(cookie.contains("; Secure"), secure, "{cookie}");
            assert_eq!(cookie.starts_with("__Host-"), secure, "{cookie}");
            let (name, value) = cookie.split(';').next().unwrap().split_once('=').unwrap();
            if cookie.contains("Max-Age=0") {
                self.cookies.remove(name);
            } else {
                self.cookies.insert(name.to_owned(), value.to_owned());
            }
        }
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        Answer {
            status,
            headers,
            body: serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        }
    }

    async fn get(&mut self, path: &str) -> Answer {
        self.send("GET", path, &[], None).await
    }

    async fn post(&mut self, path: &str, body: Value) -> Answer {
        self.send(
            "POST",
            path,
            &[],
            Some(("application/json", body.to_string())),
        )
        .await
    }

    async fn form(&mut self, path: &str, auth: Option<&str>, fields: &[(&str, &str)]) -> Answer {
        let body = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs(fields)
            .finish();
        let headers: Vec<(&str, &str)> = auth.map(|a| ("authorization", a)).into_iter().collect();
        self.send(
            "POST",
            path,
            &headers,
            Some(("application/x-www-form-urlencoded", body)),
        )
        .await
    }

    async fn authorize(&mut self, client: &str, extra: &[(&str, &str)]) -> Answer {
        let challenge = challenge(VERIFIER);
        let mut fields = vec![
            ("response_type", "code"),
            ("client_id", client),
            ("redirect_uri", "https://app.example/cb"),
            (
                "scope",
                "openid email profile offline_access orders:read admin",
            ),
            ("state", "s1"),
            ("nonce", "n1"),
            ("code_challenge", challenge.as_str()),
            ("code_challenge_method", "S256"),
        ];
        fields.retain(|(name, _)| !extra.iter().any(|(n, _)| n == name));
        fields.extend(extra.iter().filter(|(_, v)| !v.is_empty()));
        let query = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs(&fields)
            .finish();
        self.get(&format!("/oauth2/authorize?{query}")).await
    }

    async fn exchange(&mut self, auth: Option<&str>, code: &str, extra: &[(&str, &str)]) -> Answer {
        let mut fields = vec![
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", "https://app.example/cb"),
            ("code_verifier", VERIFIER),
        ];
        fields.retain(|(name, _)| !extra.iter().any(|(n, _)| n == name));
        fields.extend(extra.iter().filter(|(_, v)| !v.is_empty()));
        self.form("/oauth2/token", auth, &fields).await
    }
}

struct Setup {
    h: Harness,
    base: String,
    realm: String,
    web: String,
    basic: String,
}

async fn create(h: &Harness, path: &str, body: Value) -> Value {
    let (status, created) = call(&h.app, "POST", path, Some(&h.admin), Some(body)).await;
    assert_eq!(status, StatusCode::CREATED, "{path}: {created}");
    created
}

async fn realm(h: &Harness, name: &str, domain: &str) -> String {
    let base = format!("/api/v1/tenants/{}/realms", h.tenant);
    let realm = create(h, &base, json!({ "name": name, "domain": domain })).await;
    let id = realm["id"].as_str().unwrap();
    if domain.starts_with("localhost:") {
        assert!(realm["domain_verified_at"].is_string());
        return id.to_owned();
    }
    h.dns.set(
        realm["record_name"].as_str().unwrap(),
        &[realm["record_value"].as_str().unwrap()],
    );
    let (status, verified) = call(
        &h.app,
        "POST",
        &format!("{base}/{id}/verify-domain"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{verified}");
    id.to_owned()
}

fn basic(client: &str, secret: &str) -> String {
    format!("Basic {}", STANDARD.encode(format!("{client}:{secret}")))
}

async fn setup() -> Setup {
    setup_domain("id.example.com").await
}

async fn setup_domain(domain: &str) -> Setup {
    let h = harness(true).await;
    let realm = realm(&h, "Customers", domain).await;
    let base = format!("/api/v1/tenants/{}/realms/{realm}", h.tenant);
    let web = create(
        &h,
        &format!("{base}/clients"),
        json!({ "name": "Shop", "kind": "web", "redirect_uris": ["https://app.example/cb"],
            "logout_uris": ["https://app.example/bye"], "scopes": ["orders:read"],
            "home_url": "https://app.example/" }),
    )
    .await;
    let id = web["client"]["id"].as_str().unwrap().to_owned();
    let basic = basic(&id, web["secret"].as_str().unwrap());
    Setup {
        h,
        base,
        realm,
        web: id,
        basic,
    }
}

/// Invites and creates an account with a password; returns the browser with its session.
async fn join<'a>(s: &'a Setup, email: &str) -> Browser<'a> {
    let invite = create(
        &s.h,
        &format!("{}/invitations", s.base),
        json!({ "email": email, "client_id": s.web }),
    )
    .await;
    let link = Url::parse(invite["link"].as_str().unwrap()).unwrap();
    assert_eq!(link.host_str(), Some("id.example.com"));
    let token = link.query_pairs().next().unwrap().1.into_owned();
    let mut browser = Browser::new(&s.h.login, "id.example.com");
    let view = browser
        .get(&format!("/login/v1/invitation?token={token}"))
        .await;
    assert_eq!(view.body["client"], "Shop", "{}", view.body);
    let join =
        |password: &str| json!({ "token": token, "name": "Ada Lovelace", "password": password });
    let weak = browser
        .post("/login/v1/invitation/password", join("short"))
        .await;
    assert_eq!(
        (weak.status, &weak.body["error"]),
        (StatusCode::UNPROCESSABLE_ENTITY, &json!("too_short"))
    );
    let done = browser
        .post("/login/v1/invitation/password", join(PASSWORD))
        .await;
    assert_eq!(
        (done.status, &done.body["redirect"]),
        (StatusCode::OK, &json!("https://app.example/"))
    );
    let again = browser
        .post("/login/v1/invitation/password", join(PASSWORD))
        .await;
    assert_eq!(again.status, StatusCode::NOT_FOUND, "single use");
    browser
}

fn claims(token: &Value) -> Value {
    let part = token.as_str().unwrap().split('.').nth(1).unwrap();
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(part).unwrap()).unwrap()
}

#[tokio::test]
async fn only_proven_sign_in_domains_count_as_verified() {
    use opngw_control::store::RealmStore;
    let s = setup().await;
    let pending = create(
        &s.h,
        &format!("/api/v1/tenants/{}/realms", s.h.tenant),
        json!({ "name": "Staff", "domain": "staff.example.com" }),
    )
    .await;
    assert!(pending["domain_verified_at"].is_null());
    let verified = s.h.store.verified_realms().await.unwrap();
    let domains: Vec<&str> = verified.iter().map(|r| r.domain.as_str()).collect();
    assert_eq!(domains, ["id.example.com"]);
    assert_eq!(verified[0].id.to_string(), s.realm);
}

#[tokio::test]
async fn realms_sign_people_in_with_openid_connect() {
    let s = setup().await;
    let mut ada = join(&s, "Ada@example.com").await;

    // Discovery and keys.
    let discovery = ada.get("/.well-known/openid-configuration").await;
    assert_eq!(discovery.body["issuer"], "https://id.example.com");
    let jwks = ada.get("/oauth2/jwks").await;
    let keys: jwt::JwkSet = serde_json::from_value(jwks.body).unwrap();

    // With a session the code comes at once, with the issuer (RFC 9207).
    let answer = ada.authorize(&s.web, &[]).await;
    let (place, p) = answer.location();
    assert_eq!(place, "https://app.example/cb");
    assert_eq!(
        (p["state"].as_str(), p["iss"].as_str()),
        ("s1", "https://id.example.com")
    );
    let tokens = ada.exchange(Some(&s.basic), &p["code"], &[]).await;
    assert_eq!(tokens.status, StatusCode::OK, "{}", tokens.body);
    assert_eq!(
        tokens.body["scope"], "openid email profile offline_access orders:read",
        "unknown scopes are left out"
    );
    for (name, audience) in [
        ("id_token", s.web.clone()),
        ("access_token", format!("urn:opngw:realm:{}", s.realm)),
    ] {
        let text = tokens.body[name].as_str().unwrap();
        let token = jwt::decode(text).unwrap();
        let key = jwt::select_key(&keys, token.kid.as_deref()).unwrap();
        jwt::verify_signature(&token, key).unwrap();
        let now = u64::try_from(clock::now().unix_timestamp()).unwrap();
        jwt::validate_claims(&token, "https://id.example.com", &[audience], now).unwrap();
    }
    let id_token = claims(&tokens.body["id_token"]);
    assert_eq!(id_token["nonce"], "n1");
    assert_eq!(id_token["email"], "ada@example.com");
    assert_eq!(id_token["email_verified"], true);
    assert_eq!(id_token["name"], "Ada Lovelace");
    assert_eq!(id_token["amr"], json!(["pwd"]));
    let access = claims(&tokens.body["access_token"]);
    assert_eq!(access["client_id"], json!(s.web));
    assert!(
        access.get("email").is_none(),
        "no personal data in access tokens"
    );

    // User info takes access tokens only.
    let bearer = |t: &Value| format!("Bearer {}", t.as_str().unwrap());
    let auth = bearer(&tokens.body["access_token"]);
    let info = ada
        .send("GET", "/oauth2/userinfo", &[("authorization", &auth)], None)
        .await;
    assert_eq!(info.body["sub"], access["sub"]);
    assert_eq!(info.body["email"], "ada@example.com");
    for wrong in [bearer(&tokens.body["id_token"]), "Bearer x.y.z".to_owned()] {
        let info = ada
            .send(
                "GET",
                "/oauth2/userinfo",
                &[("authorization", &wrong)],
                None,
            )
            .await;
        assert_eq!(info.status, StatusCode::UNAUTHORIZED);
    }

    // Refresh tokens rotate. Servers may renew in parallel: an old one works for some seconds.
    let refresh = |token: &Value| {
        let token = token.as_str().unwrap().to_owned();
        let (app, basic) = (&s.h.login, s.basic.clone());
        async move {
            Browser::new(app, "id.example.com")
                .form(
                    "/oauth2/token",
                    Some(&basic),
                    &[("grant_type", "refresh_token"), ("refresh_token", &token)],
                )
                .await
        }
    };
    let second = refresh(&tokens.body["refresh_token"]).await;
    assert_eq!(second.status, StatusCode::OK, "{}", second.body);
    assert!(claims(&second.body["id_token"]).get("nonce").is_none());
    let parallel = refresh(&tokens.body["refresh_token"]).await;
    assert_eq!(parallel.status, StatusCode::OK);
    for token in [&second, &parallel] {
        let next = refresh(&token.body["refresh_token"]).await;
        assert_eq!(next.status, StatusCode::OK);
    }

    // Keys rotate without breaking tokens that are out.
    let (status, _) = call(
        &s.h.app,
        "POST",
        &format!("{}/rotate-key", s.base),
        Some(&s.h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert_eq!(
        ada.get("/oauth2/jwks").await.body["keys"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    let info = ada
        .send("GET", "/oauth2/userinfo", &[("authorization", &auth)], None)
        .await;
    assert_eq!(info.status, StatusCode::OK);

    // Sign-out: at once with the ID token of the session, otherwise people confirm it.
    let (place, p) = ada
        .get("/oauth2/logout?post_logout_redirect_uri=https://app.example/bye")
        .await
        .location();
    assert_eq!((place.as_str(), p.len()), ("/sign-out", 0));
    let query = format!(
        "/oauth2/logout?id_token_hint={}&post_logout_redirect_uri=https://app.example/bye&state=z",
        tokens.body["id_token"].as_str().unwrap()
    );
    let (place, p) = ada.get(&query).await.location();
    assert_eq!(
        (place.as_str(), p["state"].as_str()),
        ("https://app.example/bye", "z")
    );
    assert!(!ada.cookies.contains_key("__Host-opngw_sso"));
    let none = ada.authorize(&s.web, &[("prompt", "none")]).await;
    assert_eq!(none.location().1["error"], "login_required");
    // Evil addresses are never followed.
    let query = query.replace("https://app.example/bye", "https://evil.example/");
    assert_eq!(ada.get(&query).await.location().0, "/signed-out");
    let out = ada
        .post(
            "/login/v1/sign-out",
            json!({ "client_id": s.web, "uri": "https://evil.example/" }),
        )
        .await;
    assert_eq!(out.body["redirect"], "/signed-out");

    // The audit log names what administrators did.
    let (_, records) = call(
        &s.h.app,
        "GET",
        &format!("/api/v1/organizations/{}/audit", s.h.org),
        Some(&s.h.admin),
        None,
    )
    .await;
    for action in [
        "realm.create",
        "realm.verify_domain",
        "realm.client_create",
        "realm.client_secret",
        "realm.invite",
        "realm.rotate_key",
    ] {
        assert!(
            records
                .as_array()
                .unwrap()
                .iter()
                .any(|r| r["action"] == action),
            "{action}"
        );
    }
}

#[tokio::test]
async fn realms_refuse_what_does_not_fit() {
    let s = setup().await;
    let mut ada = join(&s, "ada@example.com").await;

    // Until client and address are known to belong together nothing is redirected.
    for (extra, code) in [
        ([("client_id", "x")], "unknown_client"),
        (
            [("redirect_uri", "https://evil.example/cb")],
            "redirect_uri",
        ),
        (
            [("redirect_uri", "https://app.example/cb?x=1")],
            "redirect_uri",
        ),
        ([("redirect_uri", "")], "redirect_uri"),
    ] {
        let (place, p) = ada.authorize(&s.web, &extra).await.location();
        assert_eq!((place.as_str(), p["code"].as_str()), ("/error", code));
    }
    let twice = ada
        .get(&format!(
            "/oauth2/authorize?client_id={0}&client_id={0}",
            s.web
        ))
        .await;
    assert_eq!(twice.location().1["code"], "invalid_request");
    for (extra, error) in [
        (
            vec![("response_type", "token")],
            "unsupported_response_type",
        ),
        (vec![("code_challenge", "")], "invalid_request"),
        (vec![("code_challenge_method", "plain")], "invalid_request"),
        (vec![("scope", "orders:read")], "invalid_scope"),
        (vec![("response_mode", "fragment")], "invalid_request"),
        (vec![("request", "x")], "request_not_supported"),
    ] {
        let (place, p) = ada.authorize(&s.web, &extra).await.location();
        assert_eq!(
            (place.as_str(), p["error"].as_str()),
            ("https://app.example/cb", error),
            "{extra:?}"
        );
        assert_eq!(p["state"], "s1");
    }

    // Codes: bound to application, address and verifier; used once.
    let other = create(
        &s.h,
        &format!("{}/clients", s.base),
        json!({ "name": "Other", "kind": "web", "redirect_uris": ["https://app.example/cb"] }),
    )
    .await;
    let other_auth = basic(
        other["client"]["id"].as_str().unwrap(),
        other["secret"].as_str().unwrap(),
    );
    let cases: [Case; 4] = [
        ("other application", &other_auth, &[]),
        (
            "verifier",
            &s.basic,
            &[(
                "code_verifier",
                "another-verifier-of-more-than-forty-three-characters",
            )],
        ),
        ("no verifier", &s.basic, &[("code_verifier", "")]),
        (
            "address",
            &s.basic,
            &[("redirect_uri", "https://app.example/other")],
        ),
    ];
    for (what, auth, extra) in cases {
        let code = ada.authorize(&s.web, &[]).await.location().1["code"].clone();
        let answer = ada.exchange(Some(auth), &code, extra).await;
        assert_eq!(answer.body["error"], "invalid_grant", "{what}");
        let answer = ada.exchange(Some(&s.basic), &code, &[]).await;
        assert_eq!(
            answer.body["error"], "invalid_grant",
            "{what}: the code is used up"
        );
    }
    let code = ada.authorize(&s.web, &[]).await.location().1["code"].clone();
    let tokens = ada.exchange(Some(&s.basic), &code, &[]).await;
    assert_eq!(
        ada.exchange(Some(&s.basic), &code, &[]).await.body["error"],
        "invalid_grant"
    );
    let refresh = [
        ("grant_type", "refresh_token"),
        (
            "refresh_token",
            tokens.body["refresh_token"].as_str().unwrap(),
        ),
    ];
    let answer = ada.form("/oauth2/token", Some(&s.basic), &refresh).await;
    assert_eq!(
        answer.body["error"], "invalid_grant",
        "a code used twice ends its tokens"
    );

    // Application secrets.
    for auth in [None, Some(basic(&s.web, "wrong")), Some(basic(&s.web, ""))] {
        let answer = ada
            .form(
                "/oauth2/token",
                auth.as_deref(),
                &[("grant_type", "authorization_code"), ("client_id", &s.web)],
            )
            .await;
        assert_eq!(
            (answer.status, &answer.body["error"]),
            (StatusCode::UNAUTHORIZED, &json!("invalid_client"))
        );
    }
    // Services act for themselves only.
    let service = create(
        &s.h,
        &format!("{}/clients", s.base),
        json!({ "name": "Worker", "kind": "service", "scopes": ["jobs:run"] }),
    )
    .await;
    let service_id = service["client"]["id"].as_str().unwrap();
    let service_auth = basic(service_id, service["secret"].as_str().unwrap());
    let grant = ("grant_type", "client_credentials");
    let token = ada
        .form("/oauth2/token", Some(&service_auth), &[grant])
        .await;
    let service_claims = claims(&token.body["access_token"]);
    assert_eq!(
        (&service_claims["sub"], &service_claims["scope"]),
        (&json!(service_id), &json!("jobs:run"))
    );
    assert_eq!(
        ada.form(
            "/oauth2/token",
            Some(&service_auth),
            &[grant, ("scope", "orders:read")]
        )
        .await
        .body["error"],
        "invalid_scope"
    );
    assert_eq!(
        ada.form("/oauth2/token", Some(&s.basic), &[grant])
            .await
            .body["error"],
        "unauthorized_client"
    );
    let (place, _) = ada.authorize(service_id, &[]).await.location();
    assert_eq!(place, "/error");
    let auth = format!("Bearer {}", token.body["access_token"].as_str().unwrap());
    let info = ada
        .send("GET", "/oauth2/userinfo", &[("authorization", &auth)], None)
        .await;
    assert_eq!(
        info.status,
        StatusCode::UNAUTHORIZED,
        "services are no people"
    );

    // A pending request belongs to the browser it started in.
    let mut victim = Browser::new(&s.h.login, "id.example.com");
    let mut attacker = Browser::new(&s.h.login, "id.example.com");
    let (place, p) = attacker
        .authorize(&s.web, &[("login_hint", "Ada@Example.com")])
        .await
        .location();
    assert_eq!(place, "/sign-in");
    let request = p["request"].clone();
    let context = attacker
        .get(&format!("/login/v1/context?request={request}"))
        .await;
    assert_eq!(
        (&context.body["client"], &context.body["login_hint"]),
        (&json!("Shop"), &json!("ada@example.com"))
    );
    let context = victim
        .get(&format!("/login/v1/context?request={request}"))
        .await;
    assert_eq!(context.body["client"], Value::Null);
    let login = json!({ "request": request, "email": "ada@example.com", "password": PASSWORD });
    let signed_in = victim.post("/login/v1/password", login).await;
    assert_eq!(
        signed_in.body["redirect"], "/account",
        "no code for a request of another browser"
    );

    // Signing in again is enforced when an application asks for it.
    assert_eq!(
        victim.authorize(&s.web, &[]).await.location().0,
        "https://app.example/cb"
    );
    assert_eq!(
        victim
            .authorize(&s.web, &[("prompt", "login")])
            .await
            .location()
            .0,
        "/sign-in"
    );
    let (place, p) = victim
        .authorize(&s.web, &[("max_age", "0")])
        .await
        .location();
    assert_eq!(place, "/sign-in");
    let resumed = victim
        .post("/login/v1/continue", json!({ "request": p["request"] }))
        .await;
    assert_eq!(resumed.status, StatusCode::UNAUTHORIZED);

    // Wrong passwords: the same answer for everyone, and a pause after ten.
    let mut guest = Browser::new(&s.h.login, "id.example.com");
    let attempt = |email: &str, password: &str| json!({ "email": email, "password": password });
    let unknown = guest
        .post("/login/v1/password", attempt("nobody@example.com", "x"))
        .await;
    for _ in 0..10 {
        let wrong = guest
            .post("/login/v1/password", attempt("ada@example.com", "wrong"))
            .await;
        assert_eq!(
            (wrong.status, &wrong.body),
            (StatusCode::UNAUTHORIZED, &unknown.body)
        );
    }
    let locked = guest
        .post("/login/v1/password", attempt("ada@example.com", PASSWORD))
        .await;
    assert_eq!(
        (locked.status, &locked.body),
        (StatusCode::UNAUTHORIZED, &unknown.body)
    );

    // Another realm: nothing of this one works there.
    let second = realm(&s.h, "Partners", "login.partner.example").await;
    let mut stranger = Browser::new(&s.h.login, "login.partner.example");
    stranger.cookies = ada.cookies.clone();
    assert_eq!(
        stranger.get("/login/v1/me").await.status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(stranger.authorize(&s.web, &[]).await.location().0, "/error");
    assert_eq!(
        stranger.exchange(Some(&s.basic), "x", &[]).await.body["error"],
        "invalid_client"
    );
    let other_realm = format!(
        "/api/v1/tenants/{}/realms/{second}/clients/{}",
        s.h.tenant, s.web
    );
    let (status, _) = call(&s.h.app, "GET", &other_realm, Some(&s.h.admin), None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let mut nowhere = Browser::new(&s.h.login, "evil.example");
    assert_eq!(
        nowhere
            .get("/.well-known/openid-configuration")
            .await
            .status,
        StatusCode::NOT_FOUND
    );
    let (status, _) = call(
        &s.h.app,
        "POST",
        &format!("/api/v1/tenants/{}/realms", s.h.tenant),
        Some(&s.h.admin),
        Some(json!({ "name": "Customers", "domain": "x.example.com" })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "names are unique");

    // Disabling ends everything at once.
    let code = ada.authorize(&s.web, &[]).await.location().1["code"].clone();
    let tokens = ada.exchange(Some(&s.basic), &code, &[]).await;
    let sub = claims(&tokens.body["access_token"])["sub"]
        .as_str()
        .unwrap()
        .to_owned();
    let (_, page) = call(
        &s.h.app,
        "GET",
        &format!("{}/users?q=ADA&limit=1", s.base),
        Some(&s.h.admin),
        None,
    )
    .await;
    assert_eq!(
        (&page["total"], &page["users"][0]["id"]),
        (&json!(1), &json!(sub))
    );
    let (_, page) = call(
        &s.h.app,
        "GET",
        &format!("{}/users?q=a%25a", s.base),
        Some(&s.h.admin),
        None,
    )
    .await;
    assert_eq!(page["total"], 0, "wildcards are text");
    let (status, _) = call(
        &s.h.app,
        "PUT",
        &format!("{}/users/{sub}", s.base),
        Some(&s.h.admin),
        Some(json!({ "display_name": "Ada", "disabled": true })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        ada.get("/login/v1/me").await.status,
        StatusCode::UNAUTHORIZED
    );
    let refresh = [
        ("grant_type", "refresh_token"),
        (
            "refresh_token",
            tokens.body["refresh_token"].as_str().unwrap(),
        ),
    ];
    assert_eq!(
        ada.form("/oauth2/token", Some(&s.basic), &refresh)
            .await
            .body["error"],
        "invalid_grant"
    );
    let auth = format!("Bearer {}", tokens.body["access_token"].as_str().unwrap());
    let info = ada
        .send("GET", "/oauth2/userinfo", &[("authorization", &auth)], None)
        .await;
    assert_eq!(info.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn realms_accounts_browser_applications_and_look() {
    let s = setup().await;
    let mut ada = join(&s, "ada@example.com").await;

    // Own account: name, recovery codes, password, sessions.
    let me = ada.get("/login/v1/me").await;
    assert_eq!(
        (&me.body["user"]["email"], &me.body["recent"]),
        (&json!("ada@example.com"), &json!(true))
    );
    assert_eq!(me.body["sessions"].as_array().unwrap().len(), 1);
    let codes = ada.post("/login/v1/me/recovery-codes", json!({})).await;
    let code = codes.body["codes"][0].as_str().unwrap().to_lowercase();
    let mut lost = Browser::new(&s.h.login, "id.example.com");
    let body = json!({ "email": "ada@example.com", "code": code });
    assert_eq!(
        lost.post("/login/v1/recovery", body.clone()).await.status,
        StatusCode::OK
    );
    assert_eq!(
        lost.post("/login/v1/recovery", body).await.status,
        StatusCode::UNAUTHORIZED,
        "single use"
    );
    let changed = lost
        .post(
            "/login/v1/me/password",
            json!({ "password": "a new long secret phrase" }),
        )
        .await;
    assert_eq!(changed.status, StatusCode::NO_CONTENT);
    assert_eq!(
        ada.get("/login/v1/me").await.status,
        StatusCode::UNAUTHORIZED,
        "other sessions end"
    );
    assert_eq!(lost.get("/login/v1/me").await.status, StatusCode::OK);
    let login = |password: &str| json!({ "email": "ada@example.com", "password": password, "remember": true });
    assert_eq!(
        ada.post("/login/v1/password", login(PASSWORD)).await.status,
        StatusCode::UNAUTHORIZED
    );
    let again = ada
        .post("/login/v1/password", login("a new long secret phrase"))
        .await;
    assert_eq!(again.status, StatusCode::OK);
    assert!(
        again.headers[header::SET_COOKIE]
            .to_str()
            .unwrap()
            .contains("Max-Age=2592000")
    );

    // Browser applications: no secret, CORS for their own origin.
    let spa = create(
        &s.h,
        &format!("{}/clients", s.base),
        json!({ "name": "SPA", "kind": "spa", "redirect_uris": ["https://app.example/cb"] }),
    )
    .await;
    assert_eq!(spa["secret"], Value::Null);
    let id = spa["client"]["id"].as_str().unwrap();
    let code = ada.authorize(id, &[]).await.location().1["code"].clone();
    let fields = [
        ("grant_type", "authorization_code"),
        ("code", code.as_str()),
        ("client_id", id),
        ("redirect_uri", "https://app.example/cb"),
        ("code_verifier", VERIFIER),
    ];
    let body = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(fields)
        .finish();
    let form = Some(("application/x-www-form-urlencoded", body));
    let tokens = ada
        .send(
            "POST",
            "/oauth2/token",
            &[("origin", "https://app.example")],
            form,
        )
        .await;
    assert_eq!(tokens.status, StatusCode::OK, "{}", tokens.body);
    assert_eq!(
        tokens.headers[header::ACCESS_CONTROL_ALLOW_ORIGIN],
        "https://app.example"
    );
    for (origin, allowed) in [
        ("https://app.example", true),
        ("https://evil.example", false),
    ] {
        let preflight = ada
            .send("OPTIONS", "/oauth2/token", &[("origin", origin)], None)
            .await;
        assert_eq!(
            preflight
                .headers
                .contains_key(header::ACCESS_CONTROL_ALLOW_ORIGIN),
            allowed,
            "{origin}"
        );
    }
    let refresh = tokens.body["refresh_token"].as_str().unwrap();
    let revoke = ada
        .form(
            "/oauth2/revoke",
            None,
            &[("client_id", id), ("token", refresh)],
        )
        .await;
    assert_eq!(revoke.status, StatusCode::OK);
    let fields = [
        ("grant_type", "refresh_token"),
        ("refresh_token", refresh),
        ("client_id", id),
    ];
    assert_eq!(
        ada.form("/oauth2/token", None, &fields).await.body["error"],
        "invalid_grant"
    );

    // Without a secret, a refresh token used twice ends the whole family at once.
    let code = ada.authorize(id, &[]).await.location().1["code"].clone();
    let first = ada.exchange(None, &code, &[("client_id", id)]).await.body["refresh_token"]
        .as_str()
        .unwrap()
        .to_owned();
    let fields = |token: &str| {
        vec![
            ("grant_type".to_owned(), "refresh_token".to_owned()),
            ("client_id".to_owned(), id.to_owned()),
            ("refresh_token".to_owned(), token.to_owned()),
        ]
    };
    let mut second = String::new();
    for (token, ok) in [(0, true), (0, false), (1, false)] {
        let form = fields(if token == 0 { &first } else { &second });
        let form: Vec<(&str, &str)> = form.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
        let answer = ada.form("/oauth2/token", None, &form).await;
        assert_eq!(answer.status == StatusCode::OK, ok, "{}", answer.body);
        if ok {
            answer.body["refresh_token"]
                .as_str()
                .unwrap()
                .clone_into(&mut second);
        }
    }

    // Look: settings and pictures, for the realm and per application.
    let put = |path: String, body: Value| {
        let h = &s.h;
        async move {
            call(&h.app, "PUT", &path, Some(&h.admin), Some(body))
                .await
                .0
        }
    };
    let look = json!({ "title": "Example ID", "primary": "#1A73E8", "links": { "privacy": "https://example.com/p" } });
    assert_eq!(
        put(format!("{}/branding", s.base), look).await,
        StatusCode::OK
    );
    assert_eq!(
        put(format!("{}/branding", s.base), json!({ "primary": "red" })).await,
        StatusCode::BAD_REQUEST
    );
    let own = json!({ "primary": "#000000" });
    assert_eq!(
        put(format!("{}/clients/{}/branding", s.base, s.web), own).await,
        StatusCode::OK
    );
    let upload = |bytes: &'static [u8]| {
        let request = Request::builder()
            .method("PUT")
            .uri(format!("{}/assets/{}/logo", s.base, s.realm))
            .header(header::COOKIE, format!("{SESSION_COOKIE}={}", s.h.admin))
            .header(header::ORIGIN, ORIGIN)
            .body(Body::from(bytes))
            .unwrap();
        let app = s.h.app.clone();
        async move { app.oneshot(request).await.unwrap().status() }
    };
    assert_eq!(
        upload(b"<svg onload='alert(1)'/>").await,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        upload(b"\x89PNG\r\n\x1a\nimage").await,
        StatusCode::NO_CONTENT
    );
    let mut guest = Browser::new(&s.h.login, "id.example.com");
    let (_, p) = guest.authorize(&s.web, &[]).await.location();
    let context = guest
        .get(&format!("/login/v1/context?request={}", p["request"]))
        .await
        .body;
    assert_eq!(
        (
            &context["branding"]["title"],
            &context["branding"]["primary"]
        ),
        (&json!("Example ID"), &json!("#000000"))
    );
    let logo = context["assets"]["logo"].as_str().unwrap();
    let logo = guest
        .get(&format!("/login/v1{}", logo.split('?').next().unwrap()))
        .await;
    assert_eq!(
        (
            logo.status,
            logo.headers[header::CONTENT_TYPE].to_str().unwrap()
        ),
        (StatusCode::OK, "image/png")
    );
    assert!(
        logo.headers[header::CACHE_CONTROL]
            .to_str()
            .unwrap()
            .contains("immutable")
    );

    // Only people who manage members see the people of a directory; members without write rights
    let (status, _) = call(
        &s.h.tenant_app,
        "GET",
        &format!("{}/users", s.base),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}
