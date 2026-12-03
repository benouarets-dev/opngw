//! The organizations' registry (ADR-0077) against a fake internal registry: name rewriting,
//! scoped tokens, logins and device approval, the console's reads and the command line login.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;

use super::*;

const HOST: &str = "registry.example.com";
const UPSTREAM_PASSWORD: &str = "upstream-secret";

/// A request the internal registry received.
#[derive(Debug, Clone)]
struct Seen {
    method: String,
    path: String,
    query: String,
    authorization: Option<String>,
    body: usize,
}

/// A small stand-in for `registry:2`: records requests and answers like it.
#[derive(Clone, Default)]
struct Upstream {
    seen: Arc<Mutex<Vec<Seen>>>,
    repositories: Arc<Mutex<Vec<String>>>,
}

impl Upstream {
    fn seen(&self) -> Vec<Seen> {
        self.seen.lock().unwrap().clone()
    }

    fn last(&self, method: &str) -> Seen {
        self.seen()
            .into_iter()
            .rev()
            .find(|s| s.method == method)
            .unwrap()
    }
}

const CONFIG_DIGEST: &str =
    "sha256:1111111111111111111111111111111111111111111111111111111111111111";
const MANIFEST_DIGEST: &str =
    "sha256:2222222222222222222222222222222222222222222222222222222222222222";

async fn upstream_answer(
    axum::extract::State(upstream): axum::extract::State<Upstream>,
    request: Request<Body>,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    let (parts, body) = request.into_parts();
    let body = body.collect().await.unwrap().to_bytes();
    let path = parts.uri.path().to_owned();
    let query = parts.uri.query().unwrap_or_default().to_owned();
    let method = parts.method.to_string();
    upstream.seen.lock().unwrap().push(Seen {
        method: method.clone(),
        path: path.clone(),
        query: query.clone(),
        authorization: parts
            .headers
            .get(header::AUTHORIZATION)
            .map(|v| v.to_str().unwrap().to_owned()),
        body: body.len(),
    });
    let basic = format!(
        "Basic {}",
        STANDARD.encode(format!("opngw:{UPSTREAM_PASSWORD}"))
    );
    if parts
        .headers
        .get(header::AUTHORIZATION)
        .map(|v| v.to_str().unwrap())
        != Some(&basic)
    {
        return (
            StatusCode::UNAUTHORIZED,
            [(header::WWW_AUTHENTICATE, "Basic realm=\"opngw\"")],
        )
            .into_response();
    }
    let rest = path.strip_prefix("/v2/").unwrap_or_default();
    if rest == "_catalog" {
        let last = url::form_urlencoded::parse(query.as_bytes())
            .find(|(k, _)| k == "last")
            .map_or_else(String::new, |(_, v)| v.into_owned());
        let mut names: Vec<String> = upstream.repositories.lock().unwrap().clone();
        names.sort();
        let after: Vec<String> = names.into_iter().filter(|n| *n > last).take(2).collect();
        return axum::Json(json!({ "repositories": after })).into_response();
    }
    if let Some(name) = rest.strip_suffix("/tags/list") {
        if !upstream
            .repositories
            .lock()
            .unwrap()
            .iter()
            .any(|r| r == name)
        {
            return (
                StatusCode::NOT_FOUND,
                axum::Json(json!({ "errors": [{ "code": "NAME_UNKNOWN",
                    "message": "repository name not known to registry",
                    "detail": { "name": name } }] })),
            )
                .into_response();
        }
        return (
            [(
                header::LINK,
                format!("</v2/{name}/tags/list?last=v2&n=2>; rel=\"next\""),
            )],
            axum::Json(json!({ "name": name, "tags": ["v2", "latest"] })),
        )
            .into_response();
    }
    if let Some((name, _)) = rest.rsplit_once("/blobs/uploads") {
        return (
            StatusCode::ACCEPTED,
            [
                (
                    header::LOCATION,
                    format!("https://registry:5000/v2/{name}/blobs/uploads/u1?_state=abc"),
                ),
                (
                    header::HeaderName::from_static("docker-upload-uuid"),
                    "u1".into(),
                ),
            ],
        )
            .into_response();
    }
    if let Some((name, reference)) = rest.rsplit_once("/manifests/") {
        return match method.as_str() {
            "PUT" => (
                StatusCode::CREATED,
                [
                    (
                        header::LOCATION,
                        format!("/v2/{name}/manifests/{MANIFEST_DIGEST}"),
                    ),
                    (
                        header::HeaderName::from_static("docker-content-digest"),
                        MANIFEST_DIGEST.into(),
                    ),
                ],
            )
                .into_response(),
            "DELETE" => StatusCode::ACCEPTED.into_response(),
            _ if reference == "missing" => (
                StatusCode::NOT_FOUND,
                axum::Json(json!({ "errors": [{ "code": "MANIFEST_UNKNOWN",
                    "message": "manifest unknown", "detail": { "name": name } }] })),
            )
                .into_response(),
            _ => (
                [
                    (
                        header::CONTENT_TYPE,
                        "application/vnd.oci.image.manifest.v1+json".to_owned(),
                    ),
                    (
                        header::HeaderName::from_static("docker-content-digest"),
                        MANIFEST_DIGEST.into(),
                    ),
                ],
                json!({ "schemaVersion": 2,
                    "mediaType": "application/vnd.oci.image.manifest.v1+json",
                    "config": { "digest": CONFIG_DIGEST, "size": 100 },
                    "layers": [{ "digest": "sha256:33", "size": 1000 },
                               { "digest": "sha256:44", "size": 2000 }] })
                .to_string(),
            )
                .into_response(),
        };
    }
    if rest.ends_with(&format!("/blobs/{CONFIG_DIGEST}")) {
        return axum::Json(json!({ "created": "2026-12-01T10:00:00Z", "os": "linux" }))
            .into_response();
    }
    StatusCode::NOT_FOUND.into_response()
}

/// Starts the fake internal registry and a harness whose registry forwards to it.
async fn registry_harness() -> (Harness, Upstream) {
    let upstream = Upstream::default();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let app = Router::new()
        .fallback(upstream_answer)
        .with_state(upstream.clone());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let password = std::env::temp_dir().join(format!("opngw-registry-{}", Uuid::now_v7()));
    std::fs::write(&password, format!("{UPSTREAM_PASSWORD}\n")).unwrap();
    let config: opngw_control::config::RegistryConfig = toml::from_str(&format!(
        "address = \"127.0.0.1:0\"\npublic_host = \"{HOST}\"\nupstream = \"http://{address}\"\nupstream_password_file = \"{}\"\n",
        password.display()
    ))
    .unwrap();
    let h = harness_registry(true, None, None, Some(config)).await;
    (h, upstream)
}

/// A management token of `user` for the harness tenant.
async fn token(h: &Harness, session: &str, scopes: Value) -> (StatusCode, Value) {
    call(
        &h.tenant_app,
        "POST",
        "/api/v1/me/tokens",
        Some(session),
        Some(
            json!({ "name": "registry", "tenant_id": h.tenant, "scopes": scopes,
            "expires_in_days": 30 }),
        ),
    )
    .await
}

struct Answer {
    status: StatusCode,
    headers: axum::http::HeaderMap,
    body: Value,
}

async fn send(app: &Router, request: Request<Body>) -> Answer {
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    Answer {
        status,
        headers,
        body: serde_json::from_slice(&bytes)
            .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into_owned())),
    }
}

/// `GET /token` with basic auth (as `docker login` and pulls do).
async fn token_get(h: &Harness, password: &str, scopes: &[&str]) -> Answer {
    let mut query = url::form_urlencoded::Serializer::new(String::new());
    query.append_pair("service", HOST);
    for scope in scopes {
        query.append_pair("scope", scope);
    }
    let basic = STANDARD.encode(format!("someone@example.com:{password}"));
    send(
        &h.registry,
        Request::get(format!("/token?{}", query.finish()))
            .header(header::AUTHORIZATION, format!("Basic {basic}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await
}

/// `POST` of a form to the registry listener.
async fn form(h: &Harness, path: &str, pairs: &[(&str, &str)]) -> Answer {
    let body = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(pairs)
        .finish();
    send(
        &h.registry,
        Request::post(path)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(body))
            .unwrap(),
    )
    .await
}

/// A registry request with an access token.
async fn v2(h: &Harness, method: &str, path: &str, token: Option<&str>, body: &str) -> Answer {
    let mut request = Request::builder().method(method).uri(path);
    if let Some(token) = token {
        request = request.header(header::AUTHORIZATION, format!("Bearer {token}"));
    }
    send(
        &h.registry,
        request.body(Body::from(body.to_owned())).unwrap(),
    )
    .await
}

fn access_token(answer: &Answer) -> String {
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    assert_eq!(answer.body["token"], answer.body["access_token"]);
    answer.body["token"].as_str().unwrap().to_owned()
}

/// Creates the organization `other` (the platform admin becomes its owner).
async fn other_org(h: &Harness) -> Uuid {
    let (status, org) = call(
        &h.app,
        "POST",
        "/api/v1/organizations",
        Some(&h.admin),
        Some(json!({ "name": "Other", "slug": "other" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{org}");
    org["id"].as_str().unwrap().parse().unwrap()
}

async fn admin_id(h: &Harness) -> Uuid {
    h.store
        .user_by_email("admin@example.com")
        .await
        .unwrap()
        .unwrap()
        .id
}

#[tokio::test]
async fn registry_forwards_with_organization_names_and_scoped_tokens() {
    let (h, upstream) = registry_harness().await;
    let owner = tenant_session(&h.store, admin_id(&h).await).await;
    let (status, created) = token(&h, &owner, json!(["registry:push"])).await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let pat = created["secret"].as_str().unwrap();
    let internal = format!("orgs/{}/shop/api", h.org);

    // The first request of the docker CLI is sent to the token endpoint.
    let answer = v2(&h, "GET", "/v2/", None, "").await;
    assert_eq!(answer.status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        answer.headers[header::WWW_AUTHENTICATE],
        format!("Bearer realm=\"https://{HOST}/token\",service=\"{HOST}\"")
    );
    let answer = v2(&h, "GET", "/v2/acme/shop/api/tags/list", None, "").await;
    assert!(
        answer.headers[header::WWW_AUTHENTICATE]
            .to_str()
            .unwrap()
            .ends_with(",scope=\"repository:acme/shop/api:pull\""),
        "{:?}",
        answer.headers
    );
    assert_eq!(
        token_get(&h, "opngw_pat_wrong", &[]).await.status,
        StatusCode::UNAUTHORIZED
    );

    let push = access_token(&token_get(&h, pat, &["repository:acme/shop/api:pull,push"]).await);
    assert_eq!(
        v2(&h, "GET", "/v2/", Some(&push), "").await.status,
        StatusCode::OK
    );

    // An upload goes to the internal name; the answer points back to the public one.
    let answer = v2(
        &h,
        "POST",
        "/v2/acme/shop/api/blobs/uploads/?mount=sha256%3A55&from=acme%2Fbase",
        Some(&push),
        "",
    )
    .await;
    assert_eq!(answer.status, StatusCode::ACCEPTED, "{}", answer.body);
    assert_eq!(
        answer.headers[header::LOCATION],
        format!("https://{HOST}/v2/acme/shop/api/blobs/uploads/u1?_state=abc")
    );
    let seen = upstream.last("POST");
    assert_eq!(seen.path, format!("/v2/{internal}/blobs/uploads/"));
    // The token does not cover the mount's source: a plain upload instead.
    assert_eq!(seen.query, "");
    let basic = format!(
        "Basic {}",
        STANDARD.encode(format!("opngw:{UPSTREAM_PASSWORD}"))
    );
    assert_eq!(seen.authorization.as_deref(), Some(basic.as_str()));
    let both = access_token(
        &token_get(
            &h,
            pat,
            &[
                "repository:acme/shop/api:pull,push",
                "repository:acme/base:pull",
            ],
        )
        .await,
    );
    v2(
        &h,
        "POST",
        "/v2/acme/shop/api/blobs/uploads/?mount=sha256%3A55&from=acme%2Fbase",
        Some(&both),
        "",
    )
    .await;
    assert_eq!(
        upstream.last("POST").query,
        format!("mount=sha256%3A55&from=orgs%2F{}%2Fbase", h.org)
    );

    // Bodies stream through unchanged.
    let layer = "x".repeat(200_000);
    let answer = v2(
        &h,
        "PATCH",
        "/v2/acme/shop/api/blobs/uploads/u1?_state=abc",
        Some(&push),
        &layer,
    )
    .await;
    assert_eq!(answer.status, StatusCode::ACCEPTED);
    let seen = upstream.last("PATCH");
    assert_eq!(seen.body, layer.len());
    assert_eq!(seen.query, "_state=abc");
    assert_eq!(seen.path, format!("/v2/{internal}/blobs/uploads/u1"));

    // A pushed tag is recorded in the organization's audit log.
    let answer = v2(
        &h,
        "PUT",
        "/v2/acme/shop/api/manifests/v1",
        Some(&push),
        "{}",
    )
    .await;
    assert_eq!(answer.status, StatusCode::CREATED);
    assert_eq!(
        answer.headers[header::LOCATION],
        format!("https://{HOST}/v2/acme/shop/api/manifests/{MANIFEST_DIGEST}")
    );
    let (_, audit) = call(
        &h.app,
        "GET",
        &format!("/api/v1/organizations/{}/audit", h.org),
        Some(&h.admin),
        None,
    )
    .await;
    let pushed = audit
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["action"] == "registry.push")
        .unwrap();
    assert_eq!(pushed["subject"], "registry:acme/shop/api:v1");
    assert_eq!(pushed["after"]["digest"], MANIFEST_DIGEST);

    // Tag lists and errors name the public repository.
    upstream.repositories.lock().unwrap().push(internal.clone());
    let answer = v2(&h, "GET", "/v2/acme/shop/api/tags/list", Some(&push), "").await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    assert_eq!(answer.body["name"], "acme/shop/api");
    assert_eq!(
        answer.headers[header::LINK],
        format!("<https://{HOST}/v2/acme/shop/api/tags/list?last=v2&n=2>; rel=\"next\"")
    );
    let answer = v2(
        &h,
        "GET",
        "/v2/acme/shop/api/manifests/missing",
        Some(&push),
        "",
    )
    .await;
    assert_eq!(answer.status, StatusCode::NOT_FOUND);
    assert_eq!(answer.body["errors"][0]["detail"]["name"], "acme/shop/api");
    assert!(
        !answer.body.to_string().contains("orgs/"),
        "{}",
        answer.body
    );

    // The catalog would show every organization.
    let answer = v2(&h, "GET", "/v2/_catalog", Some(&push), "").await;
    assert_eq!(answer.status, StatusCode::NOT_FOUND);

    // A token is bound to its repositories and actions; deleting needs its own grant.
    let answer = v2(&h, "GET", "/v2/acme/other/manifests/v1", Some(&push), "").await;
    assert_eq!(answer.status, StatusCode::UNAUTHORIZED);
    assert!(
        answer.headers[header::WWW_AUTHENTICATE]
            .to_str()
            .unwrap()
            .contains("error=\"insufficient_scope\"")
    );
    let answer = v2(
        &h,
        "DELETE",
        &format!("/v2/acme/shop/api/manifests/{MANIFEST_DIGEST}"),
        Some(&push),
        "",
    )
    .await;
    assert_eq!(answer.status, StatusCode::UNAUTHORIZED);
    let delete = access_token(&token_get(&h, pat, &["repository:acme/shop/api:delete"]).await);
    let answer = v2(
        &h,
        "DELETE",
        &format!("/v2/acme/shop/api/manifests/{MANIFEST_DIGEST}"),
        Some(&delete),
        "",
    )
    .await;
    assert_eq!(answer.status, StatusCode::ACCEPTED);
    assert_eq!(
        upstream.last("DELETE").path,
        format!("/v2/{internal}/manifests/{MANIFEST_DIGEST}")
    );
}

#[tokio::test]
async fn registry_rights_follow_organizations_roles_and_token_scopes() {
    let (h, upstream) = registry_harness().await;
    let other = other_org(&h).await;
    let (_, member_session) = member(&h, "dev@example.com").await;
    let member = tenant_session(
        &h.store,
        h.store
            .user_by_email("dev@example.com")
            .await
            .unwrap()
            .unwrap()
            .id,
    )
    .await;
    drop(member_session);

    // A member of the organization pulls but cannot push, and cannot hand out push rights.
    let (status, _) = token(&h, &member, json!(["registry:push"])).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, created) = token(&h, &member, json!(["registry:pull"])).await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let pull = created["secret"].as_str().unwrap();
    let answer = token_get(
        &h,
        pull,
        &[
            "repository:acme/api:pull,push",
            "repository:other/api:pull",
            "repository:nope/api:pull",
            "repository:Bad/Name:pull",
        ],
    )
    .await;
    let member_token = access_token(&answer);
    let answer = v2(
        &h,
        "GET",
        "/v2/acme/api/manifests/v1",
        Some(&member_token),
        "",
    )
    .await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    let answer = v2(
        &h,
        "PUT",
        "/v2/acme/api/manifests/v1",
        Some(&member_token),
        "{}",
    )
    .await;
    assert_eq!(
        answer.status,
        StatusCode::UNAUTHORIZED,
        "pull-only cannot push"
    );
    let before = upstream.seen().len();
    for path in ["/v2/other/api/manifests/v1", "/v2/nope/api/manifests/v1"] {
        let answer = v2(&h, "GET", path, Some(&member_token), "").await;
        assert_eq!(answer.status, StatusCode::UNAUTHORIZED, "{path}");
    }
    assert_eq!(
        upstream.seen().len(),
        before,
        "denied requests never reach the registry"
    );

    // The owner of both organizations: a token stays within its tenant's organization.
    let owner = tenant_session(&h.store, admin_id(&h).await).await;
    let (_, created) = token(&h, &owner, json!(["registry:push"])).await;
    let pat = created["secret"].as_str().unwrap();
    let answer = token_get(&h, pat, &["repository:other/api:pull,push"]).await;
    let owner_token = access_token(&answer);
    let answer = v2(
        &h,
        "GET",
        "/v2/other/api/manifests/v1",
        Some(&owner_token),
        "",
    )
    .await;
    assert_eq!(answer.status, StatusCode::UNAUTHORIZED);
    // A token without a registry scope cannot sign in at all.
    let (_, created) = token(&h, &owner, json!(["config:read"])).await;
    let config = created["secret"].as_str().unwrap();
    let answer = token_get(&h, config, &["repository:acme/api:pull"]).await;
    assert_eq!(answer.status, StatusCode::UNAUTHORIZED);

    // The console lists only the organization's repositories, for those who see it.
    upstream.repositories.lock().unwrap().extend([
        "0123456789ab/shop/web".to_owned(),
        format!("orgs/{}/shop/api", h.org),
        format!("orgs/{}/base", h.org),
        format!("orgs/{}/zeta/x", h.org),
        format!("orgs/{other}/secret"),
        "zzz/last".to_owned(),
    ]);
    let repositories = format!("/api/v1/organizations/{}/registry/repositories", h.org);
    let (status, page) = call(&h.tenant_app, "GET", &repositories, Some(&member), None).await;
    assert_eq!(status, StatusCode::OK, "{page}");
    assert_eq!(page["total"], 3);
    let names: Vec<&str> = page["repositories"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["acme/base", "acme/shop/api", "acme/zeta/x"]);
    assert_eq!(
        page["repositories"][1]["image"],
        format!("{HOST}/acme/shop/api")
    );
    assert_eq!(page["repositories"][1]["path"], "shop/api");
    assert_eq!(page["can_push"], false);
    assert_eq!(page["can_delete"], false);
    let (_, page) = call(
        &h.tenant_app,
        "GET",
        &format!("{repositories}?q=shop&limit=1"),
        Some(&member),
        None,
    )
    .await;
    assert_eq!(page["total"], 1);
    let (status, _) = call(
        &h.tenant_app,
        "GET",
        &format!("/api/v1/organizations/{other}/registry/repositories"),
        Some(&member),
        None,
    )
    .await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "another organization is hidden"
    );

    let tags = format!(
        "/api/v1/organizations/{}/registry/tags?repository=shop/api",
        h.org
    );
    let (status, page) = call(&h.tenant_app, "GET", &tags, Some(&member), None).await;
    assert_eq!(status, StatusCode::OK, "{page}");
    assert_eq!(page["total"], 2);
    assert_eq!(page["tags"][0]["tag"], "latest");
    assert_eq!(page["tags"][0]["digest"], MANIFEST_DIGEST);
    assert_eq!(page["tags"][0]["created"], "2026-12-01T10:00:00Z");
    assert!(page["tags"][0]["size"].as_u64().unwrap() > 3100);
    let (status, _) = call(
        &h.tenant_app,
        "GET",
        &format!(
            "/api/v1/organizations/{}/registry/tags?repository=unknown",
            h.org
        ),
        Some(&member),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Only owners and admins delete.
    let delete = format!(
        "/api/v1/organizations/{}/registry/manifests?repository=shop/api&digest={MANIFEST_DIGEST}",
        h.org
    );
    let (status, _) = call(&h.tenant_app, "DELETE", &delete, Some(&member), None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, body) = call(&h.tenant_app, "DELETE", &delete, Some(&owner), None).await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    assert_eq!(
        upstream.last("DELETE").path,
        format!("/v2/orgs/{}/shop/api/manifests/{MANIFEST_DIGEST}", h.org)
    );
    let (_, info) = call(
        &h.tenant_app,
        "GET",
        "/api/v1/registry",
        Some(&member),
        None,
    )
    .await;
    assert_eq!(info, json!({ "host": HOST }));
}

/// `docker login` with a management token: the refresh token of the new login.
async fn offline_login(h: &Harness, pat: &str) -> String {
    let answer = form(
        h,
        "/token",
        &[
            ("grant_type", "password"),
            ("password", pat),
            ("access_type", "offline"),
        ],
    )
    .await;
    answer.body["refresh_token"].as_str().unwrap().to_owned()
}

/// One poll of a device login.
async fn poll_device(h: &Harness, device_code: &str) -> Answer {
    form(
        h,
        "/token",
        &[
            ("grant_type", "urn:ietf:params:oauth:grant-type:device_code"),
            ("device_code", device_code),
            ("client_id", "opngw cli"),
        ],
    )
    .await
}

#[tokio::test]
async fn registry_logins_refresh_and_end() {
    let (h, _upstream) = registry_harness().await;
    let owner = tenant_session(&h.store, admin_id(&h).await).await;
    let (_, created) = token(&h, &owner, json!(["registry:pull"])).await;
    let pat = created["secret"].as_str().unwrap().to_owned();
    let pat_id = created["token"]["id"].as_str().unwrap().to_owned();

    // `docker login` (OAuth2 password grant, offline): only the refresh token is kept.
    let answer = form(
        &h,
        "/token",
        &[
            ("grant_type", "password"),
            ("username", "admin@example.com"),
            ("password", &pat),
            ("access_type", "offline"),
            ("client_id", "docker"),
            ("service", HOST),
        ],
    )
    .await;
    access_token(&answer);
    let refresh = answer.body["refresh_token"].as_str().unwrap().to_owned();
    assert!(refresh.starts_with("opngw_rt_"));
    let answer = form(
        &h,
        "/token",
        &[("grant_type", "password"), ("password", &pat)],
    )
    .await;
    assert!(answer.body.get("refresh_token").is_none(), "online only");

    let refreshed = form(
        &h,
        "/token",
        &[
            ("grant_type", "refresh_token"),
            ("refresh_token", &refresh),
            (
                "scope",
                "repository:acme/api:pull,push repository:acme/b:pull",
            ),
        ],
    )
    .await;
    let access = access_token(&refreshed);
    // The login keeps the management token's limits: pull only.
    let answer = v2(&h, "GET", "/v2/acme/b/manifests/v1", Some(&access), "").await;
    assert_eq!(answer.status, StatusCode::OK);
    let answer = v2(&h, "PUT", "/v2/acme/api/manifests/v1", Some(&access), "{}").await;
    assert_eq!(answer.status, StatusCode::UNAUTHORIZED);
    // Pulls with the identity token use basic auth on `GET /token`.
    access_token(&token_get(&h, &refresh, &["repository:acme/api:pull"]).await);

    let (status, logins) = call(
        &h.tenant_app,
        "GET",
        "/api/v1/me/registry-logins",
        Some(&owner),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{logins}");
    assert_eq!(logins.as_array().unwrap().len(), 1);
    assert_eq!(logins[0]["label"], "docker");
    assert_eq!(logins[0]["management_token_id"], pat_id);
    assert!(logins[0]["last_used_at"].is_string());
    let id = logins[0]["id"].as_str().unwrap();
    let (status, _) = call(
        &h.tenant_app,
        "DELETE",
        &format!("/api/v1/me/registry-logins/{id}"),
        Some(&owner),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let answer = form(
        &h,
        "/token",
        &[("grant_type", "refresh_token"), ("refresh_token", &refresh)],
    )
    .await;
    assert_eq!(answer.status, StatusCode::BAD_REQUEST);
    assert_eq!(answer.body["error"], "invalid_grant");

    // Revocation (RFC 7009), and revoking the management token ends its logins.
    let refresh = offline_login(&h, &pat).await;
    assert_eq!(
        form(&h, "/revoke", &[("token", &refresh)]).await.status,
        StatusCode::OK
    );
    assert_eq!(
        token_get(&h, &refresh, &[]).await.status,
        StatusCode::UNAUTHORIZED
    );
    let refresh = offline_login(&h, &pat).await;
    let (status, _) = call(
        &h.tenant_app,
        "DELETE",
        &format!("/api/v1/me/tokens/{pat_id}"),
        Some(&owner),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert_eq!(
        token_get(&h, &refresh, &[]).await.status,
        StatusCode::UNAUTHORIZED
    );
    let answer = form(&h, "/token", &[("grant_type", "client_credentials")]).await;
    assert_eq!(answer.body["error"], "unsupported_grant_type");

    // Device login (RFC 8628): approved in the console.
    let answer = form(&h, "/device", &[("client_id", "opngw cli")]).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    let device_code = answer.body["device_code"].as_str().unwrap().to_owned();
    let user_code = answer.body["user_code"].as_str().unwrap().to_owned();
    assert_eq!(answer.body["verification_uri"], format!("{ORIGIN}/device"));
    assert_eq!(
        answer.body["verification_uri_complete"],
        format!("{ORIGIN}/device?code={user_code}")
    );
    assert_eq!(answer.body["expires_in"], 600);
    assert_eq!(answer.body["interval"], 5);
    assert_eq!(
        poll_device(&h, &device_code).await.body["error"],
        "authorization_pending"
    );
    assert_eq!(
        poll_device(&h, &device_code).await.body["error"],
        "slow_down"
    );
    let device = format!("/api/v1/registry/device/{}", user_code.to_lowercase());
    let (status, view) = call(&h.tenant_app, "GET", &device, Some(&owner), None).await;
    assert_eq!(status, StatusCode::OK, "{view}");
    assert_eq!(view["user_code"], user_code);
    assert_eq!(view["client"], "opngw cli");
    assert_eq!(view["access"], "registry");
    assert_eq!(view["status"], "pending");
    // A management token cannot approve logins.
    let (_, created) = token(&h, &owner, json!(["config:read"])).await;
    let (status, _) = bearer(
        &h.tenant_app,
        "POST",
        &format!("{device}/approve"),
        created["secret"].as_str().unwrap(),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = call(
        &h.tenant_app,
        "POST",
        &format!("{device}/approve"),
        Some(&owner),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, _) = call(
        &h.tenant_app,
        "POST",
        &format!("{device}/deny"),
        Some(&owner),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "decided once");
    let answer = poll_device(&h, &device_code).await;
    access_token(&answer);
    let device_refresh = answer.body["refresh_token"].as_str().unwrap().to_owned();
    assert_eq!(
        poll_device(&h, &device_code).await.body["error"],
        "expired_token",
        "collected once"
    );
    // A device login acts with the person's rights: the owner pushes.
    let answer = form(
        &h,
        "/token",
        &[
            ("grant_type", "refresh_token"),
            ("refresh_token", &device_refresh),
            ("scope", "repository:acme/api:pull,push"),
        ],
    )
    .await;
    let access = access_token(&answer);
    let answer = v2(&h, "PUT", "/v2/acme/api/manifests/v1", Some(&access), "{}").await;
    assert_eq!(answer.status, StatusCode::CREATED);
    let (_, logins) = call(
        &h.tenant_app,
        "GET",
        "/api/v1/me/registry-logins",
        Some(&owner),
        None,
    )
    .await;
    assert_eq!(logins[0]["label"], "opngw cli");
    assert_eq!(logins[0]["management_token_id"], Value::Null);

    // Denied.
    let answer = form(&h, "/device", &[]).await;
    let device_code = answer.body["device_code"].as_str().unwrap().to_owned();
    let user_code = answer.body["user_code"].as_str().unwrap().to_owned();
    let (status, _) = call(
        &h.tenant_app,
        "POST",
        &format!("/api/v1/registry/device/{user_code}/deny"),
        Some(&owner),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let answer = form(
        &h,
        "/token",
        &[
            ("grant_type", "urn:ietf:params:oauth:grant-type:device_code"),
            ("device_code", &device_code),
        ],
    )
    .await;
    assert_eq!(answer.body["error"], "access_denied");
    let (status, _) = call(
        &h.tenant_app,
        "GET",
        "/api/v1/registry/device/ABCD-EFGH",
        Some(&owner),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn deployments_refuse_other_organizations_images() {
    let (h, _upstream) = registry_harness().await;
    other_org(&h).await;
    let base = format!("/api/v1/tenants/{}/applications", h.tenant);
    let digest = format!("@sha256:{}", "a".repeat(64));
    let manifest = format!(
        "version: 1\nname: shop\ncomponents:\n  api:\n    kind: api\n    image: {HOST}/other/api{digest}\n    port: 8080\n"
    );
    let (status, app) = call(
        &h.app,
        "POST",
        &base,
        Some(&h.admin),
        Some(json!({ "manifest": manifest })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{app}");
    let (status, error) = call(
        &h.app,
        "POST",
        &format!("{base}/{}/deployments", app["id"].as_str().unwrap()),
        Some(&h.admin),
        Some(json!({ "environment": "production" })),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{error}");
    assert!(
        error["message"]
            .as_str()
            .unwrap()
            .contains("belongs to another organization's registry"),
        "{error}"
    );
}

/// Output of the command line tool that the test reads while it runs.
#[derive(Clone, Default)]
struct Shared(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Shared {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[tokio::test]
async fn command_line_login_keeps_a_revocable_identity_token() {
    let (h, _upstream) = registry_harness().await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(axum::serve(listener, h.registry.clone()).into_future());
    let owner = tenant_session(&h.store, admin_id(&h).await).await;
    let docker = std::env::temp_dir().join(format!("opngw-docker-{}", Uuid::now_v7()));
    std::fs::create_dir_all(&docker).unwrap();
    std::fs::write(
        docker.join("config.json"),
        r#"{"auths":{"ghcr.io":{"auth":"eDp5"}}}"#,
    )
    .unwrap();
    let url = format!("http://{address}");
    let dir = docker.to_str().unwrap().to_owned();

    let output = Shared::default();
    let mut writer = output.clone();
    let login = opngw_cli::run(
        [
            "opngw",
            "registry",
            "login",
            url.as_str(),
            "--no-browser",
            "--docker-config",
            dir.as_str(),
        ],
        &mut writer,
    );
    let approve = async {
        let code = loop {
            let text = String::from_utf8(output.0.lock().unwrap().clone()).unwrap();
            if let Some(code) = text
                .split("confirm the code ")
                .nth(1)
                .and_then(|rest| rest.split_whitespace().next())
            {
                break code.to_owned();
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        };
        let (status, _) = call(
            &h.tenant_app,
            "POST",
            &format!("/api/v1/registry/device/{code}/approve"),
            Some(&owner),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::NO_CONTENT);
    };
    let (result, ()) = tokio::join!(login, approve);
    result.unwrap();
    let text = String::from_utf8(output.0.lock().unwrap().clone()).unwrap();
    assert!(text.contains(&format!("Logged in to {address}")), "{text}");
    let config: Value =
        serde_json::from_str(&std::fs::read_to_string(docker.join("config.json")).unwrap())
            .unwrap();
    assert_eq!(config["auths"]["ghcr.io"]["auth"], "eDp5");
    let refresh = config["auths"][address.to_string()]["identitytoken"]
        .as_str()
        .unwrap()
        .to_owned();
    access_token(&token_get(&h, &refresh, &[]).await);

    let mut out = Vec::new();
    opngw_cli::run(
        [
            "opngw",
            "registry",
            "logout",
            url.as_str(),
            "--docker-config",
            dir.as_str(),
        ],
        &mut out,
    )
    .await
    .unwrap();
    let config: Value =
        serde_json::from_str(&std::fs::read_to_string(docker.join("config.json")).unwrap())
            .unwrap();
    assert!(
        config["auths"].get(address.to_string()).is_none(),
        "{config}"
    );
    assert_eq!(
        token_get(&h, &refresh, &[]).await.status,
        StatusCode::UNAUTHORIZED
    );
    std::fs::remove_dir_all(&docker).unwrap();
}
