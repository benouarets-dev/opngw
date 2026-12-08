//! Browser login of the command line tool (ADR-0089): the device flow at `/api/v1/cli/*`, approval
//! in the console, the login token as a bearer with the person's rights (but not the account's
//! credentials), revocation and audit, and `opngw login|whoami|switch|logout` end to end against a
//! real listener.

// Test helpers abort on setup errors; end-to-end scenarios read best as one sequence.
#![allow(clippy::unwrap_used, clippy::too_many_lines)]

use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use http_body_util::BodyExt;
use opngw_control::api::{self, AppState};
use opngw_control::audit::AuditEntry;
use opngw_control::auth::{SESSION_COOKIE, Token};
use opngw_control::cli_login::LoginAccess;
use opngw_control::clock;
use opngw_control::config::ControlConfig;
use opngw_control::domain::{Organization, Surface, Tenant, User};
use opngw_control::store::{Bootstrap, Session, StoredPasskey};
use serde_json::{Value, json};
use tower::ServiceExt;
use uuid::Uuid;

#[path = "cli/mod.rs"]
mod cli;

const ORIGIN: &str = "http://localhost:3000";

struct Harness {
    tenant: Arc<AppState>,
    platform: Arc<AppState>,
    session: String,
    org: Uuid,
    tenant_id: Uuid,
    dir: std::path::PathBuf,
}

async fn harness(name: &str) -> Harness {
    let dir = std::env::temp_dir().join(format!("opngw-cli-login-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let config = ControlConfig::from_toml(&format!(
        "public_origin = \"{ORIGIN}\"\nsigning_key = \"{}\"\n[listener]\naddress = \
         \"127.0.0.1:0\"\n[database]\nurl = \"sqlite::memory:\"\n",
        dir.join("signing.pk8").display()
    ))
    .unwrap();
    let states = opngw_control::server::state(&config).await.unwrap();
    let now = clock::now();
    let admin = User {
        id: Uuid::now_v7(),
        email: "anna@example.com".into(),
        display_name: "Anna".into(),
        super_admin: true,
        platform_admin: true,
        sso_idp_id: None,
        created_at: now,
    };
    let org = Organization {
        id: Uuid::now_v7(),
        name: "Acme".into(),
        slug: "acme".into(),
        created_at: now,
    };
    let tenant = Tenant {
        id: Uuid::now_v7(),
        organization_id: org.id,
        name: "Default".into(),
        slug: "default".into(),
        region: None,
        created_at: now,
    };
    let (org_id, tenant_id) = (org.id, tenant.id);
    let store = &states.tenant.store;
    store
        .bootstrap(&Bootstrap {
            passkey: StoredPasskey {
                id: Uuid::now_v7(),
                user_id: admin.id,
                name: "test".into(),
                credential_id: Uuid::now_v7().to_string(),
                credential: "{}".into(),
                created_at: now,
                last_used_at: None,
            },
            user: admin.clone(),
            organization: org,
            tenant,
        })
        .await
        .unwrap();
    let token = Token::generate();
    store
        .create_session(
            &Session {
                token_hash: token.hash,
                user_id: admin.id,
                expires_at: now + clock::hours(1),
                last_seen_at: now,
                created_at: now,
                persistent: false,
                surface: Surface::Tenant,
                mfa: None,
            },
            AuditEntry::new(Some(admin.id), "session.create", "test"),
        )
        .await
        .unwrap();
    Harness {
        tenant: states.tenant,
        platform: states.platform,
        session: token.secret,
        org: org_id,
        tenant_id,
        dir,
    }
}

/// How a request authenticates.
enum Auth<'a> {
    None,
    Session(&'a str),
    Bearer(&'a str),
}

async fn call(
    app: &Router,
    method: &str,
    path: &str,
    auth: Auth<'_>,
    body: Option<Body>,
    form: bool,
) -> (StatusCode, Value) {
    let mut request = Request::builder().method(method).uri(path);
    match auth {
        Auth::None => {}
        Auth::Session(s) => {
            request = request
                .header(header::COOKIE, format!("{SESSION_COOKIE}={s}"))
                .header(header::ORIGIN, ORIGIN);
        }
        Auth::Bearer(t) => request = request.header(header::AUTHORIZATION, format!("Bearer {t}")),
    }
    request = request.header(
        header::CONTENT_TYPE,
        if form {
            "application/x-www-form-urlencoded"
        } else {
            "application/json"
        },
    );
    let response = app
        .clone()
        .oneshot(request.body(body.unwrap_or_else(Body::empty)).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, value)
}

async fn form(app: &Router, path: &str, pairs: &[(&str, &str)]) -> (StatusCode, Value) {
    let body = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(pairs)
        .finish();
    call(app, "POST", path, Auth::None, Some(Body::from(body)), true).await
}

const DEVICE_GRANT: &str = "urn:ietf:params:oauth:grant-type:device_code";

async fn actions(h: &Harness) -> Vec<String> {
    h.tenant
        .store
        .audit_export(None)
        .await
        .unwrap()
        .into_iter()
        .map(|r| r.action)
        .collect()
}

/// `GET /api/v1/cli/install`: the tool's install script with this console filled in, without a
/// credential, on the tenant surface only.
#[tokio::test]
async fn the_install_script_names_this_console() {
    let h = harness("install").await;
    let get = |app: Router| async move {
        app.oneshot(
            Request::builder()
                .uri("/api/v1/cli/install")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap()
    };
    let response = get(api::router(Arc::clone(&h.tenant))).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.headers()[header::CONTENT_TYPE],
        "text/x-shellscript; charset=utf-8"
    );
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-cache");
    let body = response.into_body().collect().await.unwrap().to_bytes();
    let script = String::from_utf8(body.to_vec()).unwrap();
    assert!(script.starts_with("#!/bin/sh\n"));
    assert!(script.contains(&format!("\nDEFAULT_SERVER='{ORIGIN}'\n")));
    assert!(!script.contains("\nDEFAULT_SERVER=''\n"));

    let response = get(api::router(Arc::clone(&h.platform))).await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn device_logins_reach_the_api_as_the_person() {
    let h = harness("api").await;
    let app = api::router(Arc::clone(&h.tenant));

    let (status, device) = form(&app, "/api/v1/cli/device", &[("client_id", "opngw cli")]).await;
    assert_eq!(status, StatusCode::OK, "{device}");
    let code = device["device_code"].as_str().unwrap().to_owned();
    let user_code = device["user_code"].as_str().unwrap().to_owned();
    assert_eq!(device["verification_uri"], format!("{ORIGIN}/device"));
    let poll = [("grant_type", DEVICE_GRANT), ("device_code", code.as_str())];
    let (status, error) = form(&app, "/api/v1/cli/token", &poll).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(error["error"], "authorization_pending");

    // The console shows who asks and what the login will reach.
    let path = format!("/api/v1/device/{user_code}");
    let (status, view) = call(&app, "GET", &path, Auth::Session(&h.session), None, false).await;
    assert_eq!(status, StatusCode::OK, "{view}");
    assert_eq!(view["client"], "opngw cli");
    assert_eq!(view["access"], "account");
    let approve = format!("{path}/approve");
    let (status, _) = call(
        &app,
        "POST",
        &approve,
        Auth::Session(&h.session),
        None,
        false,
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, answer) = form(&app, "/api/v1/cli/token", &poll).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(answer["token_type"], "Bearer");
    let token = answer["access_token"].as_str().unwrap().to_owned();
    assert!(token.starts_with("opngw_rt_"));
    let (status, _) = form(&app, "/api/v1/cli/token", &poll).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "collected once");

    // The person's rights on the tenant surface…
    let (status, me) = call(&app, "GET", "/api/v1/me", Auth::Bearer(&token), None, false).await;
    assert_eq!(status, StatusCode::OK, "{me}");
    assert_eq!(me["user"]["email"], "anna@example.com");
    let config = format!("/api/v1/tenants/{}/config", h.tenant_id);
    let (status, _) = call(&app, "GET", &config, Auth::Bearer(&token), None, false).await;
    assert_eq!(status, StatusCode::OK);
    // …but not the account's credentials, nor approving other logins.
    for path in [
        "/api/v1/me/tokens",
        "/api/v1/me/registry-logins",
        "/api/v1/account/sessions",
    ] {
        let (status, body) = call(&app, "GET", path, Auth::Bearer(&token), None, false).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{path}");
        assert_eq!(body["error"], "cli_scope");
    }
    let (_, device) = form(&app, "/api/v1/cli/device", &[]).await;
    let other = device["user_code"].as_str().unwrap();
    let (status, _) = call(
        &app,
        "POST",
        &format!("/api/v1/device/{other}/approve"),
        Auth::Bearer(&token),
        None,
        false,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    // `opngw app connect`: the person's login makes pairing codes of the console (ADR-0163
    // addendum), recorded with surface cli.
    let pairing = |client: &str| Some(Body::from(json!({ "client": client }).to_string()));
    let (status, code) = call(
        &app,
        "POST",
        "/api/v1/me/app-pairings",
        Auth::Bearer(&token),
        pairing("authenticator"),
        false,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{code}");
    assert!(
        code["url"]
            .as_str()
            .unwrap()
            .starts_with(&format!("{ORIGIN}/authenticator/connect?code="))
    );
    let records = h.tenant.store.audit_export(None).await.unwrap();
    let entry = records.iter().find(|r| r.action == "app.pairing").unwrap();
    let after: Value = serde_json::from_str(entry.after.as_ref().unwrap()).unwrap();
    assert_eq!(after["surface"], "cli");
    // A management token is refused.
    let (status, created) = call(
        &app,
        "POST",
        "/api/v1/me/tokens",
        Auth::Session(&h.session),
        Some(Body::from(
            json!({ "name": "ci", "tenant_id": h.tenant_id, "scopes": ["config:read"],
                "expires_in_days": 1 })
            .to_string(),
        )),
        false,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let (status, _) = call(
        &app,
        "POST",
        "/api/v1/me/app-pairings",
        Auth::Bearer(created["secret"].as_str().unwrap()),
        pairing("app"),
        false,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Not on the platform surface.
    let platform = api::router(Arc::clone(&h.platform));
    let (status, _) = call(
        &platform,
        "GET",
        "/api/v1/me",
        Auth::Bearer(&token),
        None,
        false,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // A registry login (docker credential helper) does not reach the API.
    let devices = &h.tenant.apps.devices;
    let (registry_code, device) = devices
        .start("docker".into(), LoginAccess::Registry, None, None)
        .unwrap();
    let (_, me_view) = call(
        &app,
        "GET",
        "/api/v1/me",
        Auth::Session(&h.session),
        None,
        false,
    )
    .await;
    let admin: Uuid = me_view["user"]["id"].as_str().unwrap().parse().unwrap();
    assert!(devices.decide(&device.user_code, admin, true, false));
    let (status, answer) = form(
        &app,
        "/api/v1/cli/token",
        &[
            ("grant_type", DEVICE_GRANT),
            ("device_code", &registry_code),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let registry_token = answer["access_token"].as_str().unwrap().to_owned();
    let (status, _) = call(
        &app,
        "GET",
        "/api/v1/me",
        Auth::Bearer(&registry_token),
        None,
        false,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // The account lists both; ending one in the console ends it everywhere.
    let (status, logins) = call(
        &app,
        "GET",
        "/api/v1/me/registry-logins",
        Auth::Session(&h.session),
        None,
        false,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let logins = logins.as_array().unwrap();
    assert_eq!(logins.len(), 2);
    let cli = logins.iter().find(|l| l["label"] == "opngw cli").unwrap();
    assert_eq!(cli["access"], "account");
    let docker = logins.iter().find(|l| l["label"] == "docker").unwrap();
    assert_eq!(docker["access"], "registry");
    let (status, _) = call(
        &app,
        "DELETE",
        &format!(
            "/api/v1/me/registry-logins/{}",
            docker["id"].as_str().unwrap()
        ),
        Auth::Session(&h.session),
        None,
        false,
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    // `opngw logout`: revocation with the token itself (no other credential).
    let (status, _) = form(&app, "/api/v1/cli/revoke", &[("token", &token)]).await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = call(&app, "GET", "/api/v1/me", Auth::Bearer(&token), None, false).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _) = form(&app, "/api/v1/cli/revoke", &[("token", "opngw_rt_unknown")]).await;
    assert_eq!(status, StatusCode::OK, "unknown tokens are no error");

    let actions = actions(&h).await;
    for action in [
        "cli.login",
        "cli.logout",
        "registry.login",
        "registry.logout",
    ] {
        assert!(actions.iter().any(|a| a == action), "{action}: {actions:?}");
    }
    std::fs::remove_dir_all(&h.dir).unwrap();
}

/// Runs the command line tool (`OPNGW_CLI`).
async fn opngw(bin: &std::path::Path, args: &[&str]) -> cli::Output {
    cli::run(bin, args).await
}

#[tokio::test]
async fn the_command_line_tool_logs_in_switches_and_logs_out() {
    let Some(bin) = cli::binary() else {
        return;
    };
    let bin = bin.as_path();
    let h = harness("e2e").await;
    let app = api::router(Arc::clone(&h.tenant));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server = format!("http://{}", listener.local_addr().unwrap());
    let router = app.clone();
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    let config_dir = h.dir.join("opngw");
    let config_dir = config_dir.to_str().unwrap().to_owned();
    let base = ["--config-dir", config_dir.as_str()];

    // Not logged in yet.
    let error = opngw(bin, &[base[0], base[1], "whoami"]).await.unwrap_err();
    assert!(error.contains("opngw login"), "{error}");

    // `opngw login` prints a code; the person approves it in the console.
    let login = cli::spawn(
        bin,
        &[
            "--config-dir",
            &config_dir,
            "login",
            "--server",
            &server,
            "--no-browser",
        ],
    );
    let approve = async {
        let code = loop {
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            let text = login.text();
            if let Some(rest) = text.split("confirm the code ").nth(1)
                && rest.len() >= 9
            {
                break rest[..9].to_owned();
            }
        };
        let (status, view) = call(
            &app,
            "GET",
            &format!("/api/v1/device/{code}"),
            Auth::Session(&h.session),
            None,
            false,
        )
        .await;
        assert_eq!(view["client"], "opngw cli");
        assert_eq!(status, StatusCode::OK);
        let (status, _) = call(
            &app,
            "POST",
            &format!("/api/v1/device/{code}/approve"),
            Auth::Session(&h.session),
            None,
            false,
        )
        .await;
        assert_eq!(status, StatusCode::NO_CONTENT);
    };
    approve.await;
    let text = login.finish().await.unwrap();
    assert!(
        text.contains(&format!("Logged in to {server} as anna@example.com")),
        "{text}"
    );
    assert!(text.contains("Tenant: acme/default"), "{text}");
    let stored: Value =
        serde_json::from_str(&std::fs::read_to_string(h.dir.join("opngw/config.json")).unwrap())
            .unwrap();
    assert_eq!(stored["server"], server);
    assert_eq!(stored["tenant"]["slug"], "default");
    let token = stored["token"].as_str().unwrap().to_owned();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(h.dir.join("opngw/config.json"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    let text = opngw(bin, &[base[0], base[1], "whoami"]).await.unwrap();
    assert!(text.contains("Anna <anna@example.com>"), "{text}");
    assert!(text.contains("Tenant: Default (default)"), "{text}");

    // Existing commands work with the login.
    let text = opngw(bin, &[base[0], base[1], "config", "export"])
        .await
        .unwrap();
    assert!(text.contains("format"), "{text}");

    // `opngw switch --tenant` chooses another tenant.
    let staging = Tenant {
        id: Uuid::now_v7(),
        organization_id: h.org,
        name: "Staging".into(),
        slug: "staging".into(),
        region: None,
        created_at: clock::now(),
    };
    h.tenant
        .store
        .create_tenant(&staging, AuditEntry::new(None, "tenant.create", "test"))
        .await
        .unwrap();
    let text = opngw(
        bin,
        &[base[0], base[1], "switch", "--tenant", "acme/staging"],
    )
    .await
    .unwrap();
    assert!(text.contains("Tenant: acme/staging"), "{text}");
    let text = opngw(bin, &[base[0], base[1], "whoami"]).await.unwrap();
    assert!(text.contains("Tenant: Staging (staging)"), "{text}");
    let error = opngw(bin, &[base[0], base[1], "switch", "--tenant", "nope"])
        .await
        .unwrap_err();
    assert!(error.contains("no tenant"), "{error}");

    // A management token (pipelines) wins over the login; the stored server is used.
    let (status, created) = call(
        &app,
        "POST",
        "/api/v1/me/tokens",
        Auth::Session(&h.session),
        Some(Body::from(
            json!({ "name": "ci", "tenant_id": h.tenant_id, "scopes": ["config:read"],
                "expires_in_days": 1 })
            .to_string(),
        )),
        false,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let secret = created["secret"].as_str().unwrap();
    let text = opngw(bin, &[base[0], base[1], "--token", secret, "whoami"])
        .await
        .unwrap();
    assert!(text.contains("Management token \"ci\""), "{text}");
    assert!(text.contains(&h.tenant_id.to_string()), "{text}");

    // `opngw logout` ends the login at the server.
    let text = opngw(bin, &[base[0], base[1], "logout"]).await.unwrap();
    assert!(text.contains("Logged out"), "{text}");
    let (status, _) = call(&app, "GET", "/api/v1/me", Auth::Bearer(&token), None, false).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let stored: Value =
        serde_json::from_str(&std::fs::read_to_string(h.dir.join("opngw/config.json")).unwrap())
            .unwrap();
    assert!(stored.get("token").is_none());
    assert_eq!(stored["server"], server, "the server is remembered");
    std::fs::remove_dir_all(&h.dir).unwrap();
}
