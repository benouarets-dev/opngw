//! Reserved domains (ADR-0113): the installation's own domains are refused wherever a tenant
//! claims a host, unless its organization is a platform organization; hosts claimed before the
//! suffix was reserved are reported, not deleted.

use std::collections::BTreeSet;

use super::*;

const SHOP: &str = "version: 1\nname: shop\ncomponents:\n  api:\n    kind: api\n    preset: fastapi\n    routes:\n      - host: shop.opngw.example\n        prefix: /api\n        access: { public: true }\n";

async fn reserve(h: &Harness, suffixes: Value) -> Value {
    let (status, view) = call(
        &h.app,
        "PUT",
        "/api/v1/platform/reserved-domains",
        Some(&h.admin),
        Some(json!({ "suffixes": suffixes })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{view}");
    view
}

fn refused(status: StatusCode, body: &Value, host: &str) {
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["error"], "reserved_domain", "{body}");
    let message = body["message"].as_str().unwrap();
    assert!(
        message.starts_with(&format!("{host} is reserved: opngw.example belongs")),
        "{message}"
    );
}

#[tokio::test]
async fn reserved_domains_are_refused_everywhere_but_for_platform_organizations() {
    let h = harness(true).await;
    let base = format!("/api/v1/tenants/{}", h.tenant);

    // Development installations reserve nothing by default (localhost consoles).
    let (status, view) = call(
        &h.app,
        "GET",
        "/api/v1/platform/reserved-domains",
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{view}");
    assert_eq!(view["suffixes"], json!([]));
    assert_eq!(view["customized"], false);

    // An application stored before the suffix was reserved stays, and is reported.
    let (status, app) = call(
        &h.app,
        "POST",
        &format!("{base}/applications"),
        Some(&h.admin),
        Some(json!({ "manifest": SHOP })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{app}");

    let (status, _) = call(
        &h.app,
        "PUT",
        "/api/v1/platform/reserved-domains",
        Some(&h.admin),
        Some(json!({ "suffixes": ["not a domain"] })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let view = reserve(&h, json!(["OPNGW.example.", "opngw.example"])).await;
    assert_eq!(view["suffixes"], json!(["opngw.example"]));
    assert_eq!(view["customized"], true);
    let violations = view["violations"].as_array().unwrap();
    assert_eq!(violations.len(), 1, "{view}");
    assert_eq!(violations[0]["kind"], "application");
    assert_eq!(violations[0]["host"], "shop.opngw.example");
    assert_eq!(violations[0]["id"], app["id"]);

    // Routes: tenant API and declarative configuration (also as a dry run).
    let (status, api) = call(
        &h.app,
        "POST",
        &format!("{base}/apis"),
        Some(&h.admin),
        Some(json!({ "name": "shop" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let (_, pool) = call(
        &h.app,
        "POST",
        &format!("{base}/pools"),
        Some(&h.admin),
        Some(json!({ "name": "shop", "targets": ["127.0.0.1:9001"] })),
    )
    .await;
    let route = |host: &str| {
        json!({ "api_id": api["id"], "host": host, "prefix": "/", "pool_id": pool["id"],
                "access": { "public": true } })
    };
    let (status, body) = call(
        &h.app,
        "POST",
        &format!("{base}/routes"),
        Some(&h.admin),
        Some(route("www.opngw.example")),
    )
    .await;
    refused(status, &body, "www.opngw.example");
    let (status, body) = call(
        &h.app,
        "POST",
        &format!("{base}/routes"),
        Some(&h.admin),
        Some(route("*.example")),
    )
    .await;
    refused(status, &body, "*.example");
    let (status, ok) = call(
        &h.app,
        "POST",
        &format!("{base}/routes"),
        Some(&h.admin),
        Some(route("shop.customer.example")),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{ok}");
    let (status, body) = call(
        &h.app,
        "PUT",
        &format!("{base}/routes/{}", ok["id"].as_str().unwrap()),
        Some(&h.admin),
        Some(route("api.opngw.example")),
    )
    .await;
    refused(status, &body, "api.opngw.example");
    let document = json!({
        "format": 1,
        "pools": [{ "name": "web", "targets": ["127.0.0.1:9"] }],
        "apis": [{ "name": "Web" }],
        "routes": [{ "api": "Web", "host": "opngw.example", "prefix": "/", "pool": "web",
                     "access": { "public": true } }],
    });
    for path in ["config", "config?dry_run=true"] {
        let (status, body) = call(
            &h.app,
            "PUT",
            &format!("{base}/{path}"),
            Some(&h.admin),
            Some(document.clone()),
        )
        .await;
        refused(status, &body, "opngw.example");
    }

    // Applications: create, update and every deployment start.
    let (status, body) = call(
        &h.app,
        "POST",
        &format!("{base}/applications"),
        Some(&h.admin),
        Some(json!({ "manifest": SHOP.replace("name: shop", "name: other") })),
    )
    .await;
    refused(status, &body, "shop.opngw.example");
    let app_path = format!("{base}/applications/{}", app["id"].as_str().unwrap());
    let (status, body) = call(
        &h.app,
        "PUT",
        &app_path,
        Some(&h.admin),
        Some(json!({ "manifest": SHOP.replace("shop.opngw", "pay.opngw") })),
    )
    .await;
    refused(status, &body, "pay.opngw.example");
    let (status, body) = call(
        &h.app,
        "POST",
        &format!("{app_path}/deployments"),
        Some(&h.admin),
        Some(json!({ "environment": "production" })),
    )
    .await;
    refused(status, &body, "shop.opngw.example");

    // User directories, CA certificates, DNS zones, verified organization domains.
    let (status, body) = call(
        &h.app,
        "POST",
        &format!("{base}/realms"),
        Some(&h.admin),
        Some(json!({ "name": "Staff", "domain": "id.opngw.example" })),
    )
    .await;
    refused(status, &body, "id.opngw.example");
    let (status, body) = call(
        &h.app,
        "POST",
        &format!("{base}/certificates"),
        Some(&h.admin),
        Some(json!({ "profile": "server", "common_name": "t",
                     "names": ["10.0.0.1", "mail.opngw.example"] })),
    )
    .await;
    refused(status, &body, "mail.opngw.example");
    let (status, body) = call(
        &h.app,
        "POST",
        &format!("{base}/dns/zones"),
        Some(&h.admin),
        Some(json!({ "name": "opngw.example" })),
    )
    .await;
    refused(status, &body, "opngw.example");
    let (status, body) = call(
        &h.app,
        "POST",
        &format!("/api/v1/organizations/{}/domains", h.org),
        Some(&h.admin),
        Some(json!({ "domain": "opngw.example" })),
    )
    .await;
    refused(status, &body, "opngw.example");

    // A platform organization may use them; the mark is audited and leaves the report.
    let (status, _) = call(
        &h.app,
        "PUT",
        &format!("/api/v1/platform/organizations/{}/platform", Uuid::now_v7()),
        Some(&h.admin),
        Some(json!({ "platform": true })),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = call(
        &h.app,
        "PUT",
        &format!("/api/v1/platform/organizations/{}/platform", h.org),
        Some(&h.admin),
        Some(json!({ "platform": true })),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, view) = call(
        &h.app,
        "GET",
        "/api/v1/platform/reserved-domains",
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(view["violations"], json!([]));
    assert_eq!(
        view["platform_organizations"][0]["organization_id"],
        json!(h.org)
    );
    let (status, body) = call(
        &h.app,
        "POST",
        &format!("{base}/routes"),
        Some(&h.admin),
        Some(route("www.opngw.example")),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let (status, body) = call(
        &h.app,
        "POST",
        &format!("/api/v1/organizations/{}/domains", h.org),
        Some(&h.admin),
        Some(json!({ "domain": "opngw.example" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let (_, audit) = call(
        &h.app,
        "GET",
        &format!("/api/v1/organizations/{}/audit", h.org),
        Some(&h.admin),
        None,
    )
    .await;
    assert!(
        audit.to_string().contains("organization.platform.set"),
        "{audit}"
    );

    // Unmarked again, the organization's hosts are violations; back to the defaults (none here).
    let (status, _) = call(
        &h.app,
        "PUT",
        &format!("/api/v1/platform/organizations/{}/platform", h.org),
        Some(&h.admin),
        Some(json!({ "platform": false })),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (_, view) = call(
        &h.app,
        "GET",
        "/api/v1/platform/reserved-domains",
        Some(&h.admin),
        None,
    )
    .await;
    let kinds: BTreeSet<&str> = view["violations"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v["kind"].as_str().unwrap())
        .collect();
    assert_eq!(
        kinds,
        BTreeSet::from(["application", "route", "org_domain"]),
        "{view}"
    );
    let view = reserve(&h, Value::Null).await;
    assert_eq!(view["customized"], false);
    assert_eq!(view["violations"], json!([]));

    // Only platform admins see and change the setting; the tenant surface has no such route.
    let (status, _) = call(
        &h.tenant_app,
        "GET",
        "/api/v1/platform/reserved-domains",
        Some(&h.admin),
        None,
    )
    .await;
    assert!(status.is_client_error());
}
