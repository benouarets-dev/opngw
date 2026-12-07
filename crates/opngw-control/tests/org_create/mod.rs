//! Creating organizations (ADR-0165): platform admins on the platform surface always; on the
//! tenant surface people signed in themselves when `[organizations] self_service` is on, up to
//! `max_per_user`; management tokens never.

use opngw_control::config::OrganizationsConfig;
use opngw_control::store::{AuditFilter, AuditScope};

use super::*;

async fn harness_with_organizations(config: OrganizationsConfig) -> Harness {
    ORGANIZATIONS.with(|c| c.set(config));
    let h = harness(true).await;
    ORGANIZATIONS.with(|c| c.set(OrganizationsConfig::default()));
    h
}

fn org(slug: &str) -> Value {
    json!({ "name": format!("{slug} GmbH"), "slug": slug })
}

#[tokio::test]
async fn without_self_service_only_platform_admins_create() {
    let h = harness(true).await;
    let (member_id, platform_member) = member(&h, "dev@example.com").await;
    let person = tenant_session(&h.store, member_id).await;
    let (status, body) = call(
        &h.tenant_app,
        "POST",
        "/api/v1/organizations",
        Some(&person),
        Some(org("beta")),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["error"], "self_service_disabled");
    // The platform surface: platform admins always, others never.
    let (status, _) = call(
        &h.app,
        "POST",
        "/api/v1/organizations",
        Some(&platform_member),
        Some(org("beta")),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, body) = call(
        &h.app,
        "POST",
        "/api/v1/organizations",
        Some(&h.admin),
        Some(org("beta")),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
}

#[tokio::test]
async fn people_create_organizations_with_self_service() {
    let h = harness_with_organizations(OrganizationsConfig {
        self_service: true,
        max_per_user: Some(1),
    })
    .await;
    let (member_id, _) = member(&h, "dev@example.com").await;
    let person = tenant_session(&h.store, member_id).await;
    let create = |session: String, body: Value| {
        let app = h.tenant_app.clone();
        async move {
            call(
                &app,
                "POST",
                "/api/v1/organizations",
                Some(&session),
                Some(body),
            )
            .await
        }
    };

    // Slugs are unique and validated as everywhere.
    let (status, body) = create(person.clone(), org("acme")).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    let (status, _) = create(person.clone(), org("Not A Slug")).await;
    assert!(status.is_client_error(), "{status}");

    let (status, created) = create(person.clone(), org("beta")).await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let id = created["id"].as_str().unwrap().to_owned();
    assert_eq!(created["slug"], "beta");
    // The creator owns it.
    let (status, members) = call(
        &h.tenant_app,
        "GET",
        &format!("/api/v1/organizations/{id}/members"),
        Some(&person),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{members}");
    assert_eq!(members[0]["role"], "owner", "{members}");
    assert_eq!(members[0]["user"]["id"], json!(member_id));
    let records = h
        .store
        .audit_records(
            AuditScope::Org(Uuid::parse_str(&id).unwrap()),
            0,
            100,
            &AuditFilter {
                action: Some("organization.create".into()),
                ..AuditFilter::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].actor_user_id, Some(member_id));

    // One organization per person here.
    let (status, body) = create(person.clone(), org("gamma")).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["error"], "organization_limit");

    // Management tokens never create organizations.
    let (status, token) = call(
        &h.tenant_app,
        "POST",
        "/api/v1/me/tokens",
        Some(
            &tenant_session(
                &h.store,
                h.store
                    .user_by_email("admin@example.com")
                    .await
                    .unwrap()
                    .unwrap()
                    .id,
            )
            .await,
        ),
        Some(
            json!({ "name": "pipeline", "tenant_id": h.tenant, "scopes": ["config:read"],
            "expires_in_days": 30 }),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{token}");
    let (status, _) = bearer(
        &h.tenant_app,
        "POST",
        "/api/v1/organizations",
        token["secret"].as_str().unwrap(),
        Some(org("delta")),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}
