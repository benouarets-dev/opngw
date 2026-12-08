//! External container registries of a tenant (ADR-0167): the password is write-only, changes
//! are audited without it.

use opngw_control::store::{AuditFilter, AuditScope, ContainerRegistryStore};

use super::*;

const PASSWORD: &str = "ghp_registry_password_1";
const REPLACED: &str = "ghp_registry_password_2";

#[tokio::test]
async fn registry_passwords_are_write_only_and_changes_are_audited() {
    let h = harness(true).await;
    let base = format!("/api/v1/tenants/{}/container-registries", h.tenant);
    let (status, created) = call(
        &h.app,
        "POST",
        &base,
        Some(&h.admin),
        Some(json!({ "name": "ghcr", "host": "ghcr.io", "username": "acme-bot", "password": PASSWORD })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    assert_eq!(created["host"], "ghcr.io");
    assert_eq!(created["username"], "acme-bot");
    assert!(created.get("password").is_none(), "{created}");
    let id = created["id"].as_str().unwrap().to_owned();

    // The same name or host again, and invalid input, are refused.
    for (body, expected) in [
        (
            json!({ "name": "ghcr", "host": "quay.io", "username": "u", "password": "p" }),
            StatusCode::CONFLICT,
        ),
        (
            json!({ "name": "other", "host": "ghcr.io", "username": "u", "password": "p" }),
            StatusCode::CONFLICT,
        ),
        (
            json!({ "name": "x", "host": "https://ghcr.io", "username": "u", "password": "p" }),
            StatusCode::BAD_REQUEST,
        ),
        (
            json!({ "name": "x", "host": "quay.io", "username": "u", "password": "" }),
            StatusCode::BAD_REQUEST,
        ),
        (
            json!({ "name": "Bad", "host": "quay.io", "username": "u", "password": "p" }),
            StatusCode::BAD_REQUEST,
        ),
    ] {
        let (status, answer) = call(&h.app, "POST", &base, Some(&h.admin), Some(body)).await;
        assert_eq!(status, expected, "{answer}");
    }

    // Listing never shows the password.
    let (status, list) = call(&h.app, "GET", &base, Some(&h.admin), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(list.as_array().unwrap().len(), 1);
    assert!(!list.to_string().contains(PASSWORD), "{list}");
    assert!(list[0].get("password").is_none());

    // Replacing seals the new password; it is not returned either.
    let (status, updated) = call(
        &h.app,
        "PUT",
        &format!("{base}/{id}"),
        Some(&h.admin),
        Some(json!({ "host": "ghcr.io", "username": "acme-bot2", "password": REPLACED })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{updated}");
    assert_eq!(updated["username"], "acme-bot2");
    assert!(!updated.to_string().contains(REPLACED));
    let stored = h
        .store
        .container_registry(h.tenant, id.parse().unwrap())
        .await
        .unwrap()
        .unwrap();
    assert!(!String::from_utf8_lossy(&stored.sealed_password).contains(REPLACED));
    let vault = opngw_pki::vault::Vault::from_key(&[9; 32]).unwrap();
    assert_eq!(
        opngw_control::hosting::open_registry_password(&vault, stored.id, &stored.sealed_password)
            .unwrap(),
        REPLACED
    );

    let (status, _) = call(
        &h.app,
        "DELETE",
        &format!("{base}/{id}"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, _) = call(
        &h.app,
        "DELETE",
        &format!("{base}/{id}"),
        Some(&h.admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Every change is audited, never with the password.
    for action in ["registry.create", "registry.update", "registry.delete"] {
        let records = h
            .store
            .audit_records(
                AuditScope::Org(h.org),
                0,
                100,
                &AuditFilter {
                    action: Some(action.into()),
                    ..AuditFilter::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(records.len(), 1, "{action}");
        let text = serde_json::to_string(&records[0]).unwrap();
        assert!(text.contains("ghcr.io"), "{text}");
        assert!(
            !text.contains(PASSWORD) && !text.contains(REPLACED),
            "{text}"
        );
    }
}

#[tokio::test]
async fn members_without_config_write_cannot_change_registries() {
    let h = harness(true).await;
    let base = format!("/api/v1/tenants/{}/container-registries", h.tenant);
    let (member_id, session) = member(&h, "dev@example.com").await;
    // A viewer of the tenant reaches the permission check (an outsider gets 404 earlier).
    let (status, _) = call(
        &h.app,
        "PUT",
        &format!("/api/v1/tenants/{}/members/{member_id}", h.tenant),
        Some(&h.admin),
        Some(json!({ "role": "viewer" })),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, answer) = call(
        &h.app,
        "POST",
        &base,
        Some(&session),
        Some(json!({ "name": "ghcr", "host": "ghcr.io", "username": "u", "password": PASSWORD })),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{answer}");
    assert!(!answer.to_string().contains(PASSWORD), "{answer}");
}
