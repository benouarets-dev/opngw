//! The Technitium adapter (ADR-0116) against a real Technitium DNS Server: route records,
//! automatic email DNS and DNS-01 records. Runs only with `scripts/technitium-test.sh`, which
//! starts a throwaway container, creates the zone `tech.test` and a user with a token limited to
//! it; skipped otherwise.
#![allow(clippy::unwrap_used, clippy::too_many_lines)]

use opngw_control::dns::{Client, ExternalRecord, ManagedMutationError, Provider, Settings};
use opngw_control::email::autodns::{self, ChangeAction, ProviderRecords, RecordApi};
use opngw_control::email::plan::{PlannedRecord, Purpose, RecordStatus};
use uuid::Uuid;

fn server() -> Option<(String, String)> {
    let url = std::env::var("OPNGW_TECHNITIUM_URL").ok()?;
    let token = std::env::var("OPNGW_TECHNITIUM_TOKEN").ok()?;
    Some((url.trim_end_matches('/').to_owned(), token))
}

fn provider(url: &str, token: &str) -> Provider {
    Provider::new(
        "technitium",
        &Settings {
            url: Some(url.to_owned()),
            propagation_seconds: 0,
        },
        token.to_owned(),
        "",
        &[format!("{url}/")],
    )
    .unwrap()
}

/// A unique name below the test zone, so reruns against the same container do not collide.
fn name(label: &str) -> String {
    format!(
        "{label}-{}.tech.test",
        &Uuid::now_v7().simple().to_string()[20..]
    )
}

#[tokio::test]
async fn route_records_are_owned_by_marker_and_identity() {
    let Some((url, token)) = server() else {
        eprintln!("skipped: OPNGW_TECHNITIUM_URL/OPNGW_TECHNITIUM_TOKEN not set");
        return;
    };
    let p = provider(&url, &token);
    let client = Client::default();
    assert_eq!(
        p.zone_for_name(&client, "a.b.tech.test").await.unwrap(),
        "tech.test"
    );
    assert!(
        p.zone_for_name(&client, "outside.example").await.is_err(),
        "zones the token cannot see are not found"
    );

    // A, AAAA and CNAME as tenant route records; a retried create finds its own record.
    let host = name("web");
    let op = Uuid::now_v7();
    let (zone, id) = p
        .ensure_managed_record(&client, &host, "A", "192.0.2.10", op)
        .await
        .unwrap();
    assert_eq!(zone, "tech.test");
    assert_eq!(
        p.ensure_managed_record(&client, &host, "A", "192.0.2.10", op)
            .await
            .unwrap(),
        (zone.clone(), id.clone())
    );
    let op6 = Uuid::now_v7();
    let (_, id6) = p
        .ensure_managed_record(&client, &host, "AAAA", "2001:db8::10", op6)
        .await
        .unwrap();
    let alias = name("alias");
    let opc = Uuid::now_v7();
    let (_, idc) = p
        .ensure_managed_record(&client, &alias, "CNAME", "target.example.com", opc)
        .await
        .unwrap();
    let records = p.records_at(&client, &host).await.unwrap();
    assert_eq!(records.len(), 2);
    assert!(records.iter().all(|r| r.id.is_some()));

    // A second A record at the same name is a conflict, never an overwrite.
    assert!(
        p.ensure_managed_record(&client, &host, "A", "192.0.2.11", Uuid::now_v7())
            .await
            .is_err()
    );

    // Updates through the recorded identity; a CNAME follows its new target.
    p.mutate_managed_record(
        &client,
        &host,
        "A",
        "192.0.2.10",
        Some("192.0.2.20"),
        op,
        &zone,
        &id,
    )
    .await
    .unwrap();
    p.mutate_managed_record(
        &client,
        &alias,
        "CNAME",
        "target.example.com",
        Some("other.example.com"),
        opc,
        &zone,
        &idc,
    )
    .await
    .unwrap();
    let alias_records = p.records_at(&client, &alias).await.unwrap();
    assert_eq!(alias_records[0].content, "other.example.com");

    // The wrong old value or another marker: conflict, nothing deleted.
    assert!(matches!(
        p.mutate_managed_record(&client, &host, "A", "192.0.2.99", None, op, &zone, &id)
            .await,
        Err(ManagedMutationError::Conflict)
    ));
    assert!(matches!(
        p.mutate_managed_record(
            &client,
            &host,
            "A",
            "192.0.2.20",
            None,
            Uuid::now_v7(),
            &zone,
            &id
        )
        .await,
        Err(ManagedMutationError::Conflict)
    ));
    // Delete exactly the owned values; a retried delete is a no-op.
    for (kind, value, operation, record) in [
        ("A", "192.0.2.20", op, &id),
        ("AAAA", "2001:db8::10", op6, &id6),
    ] {
        p.mutate_managed_record(&client, &host, kind, value, None, operation, &zone, record)
            .await
            .unwrap();
        p.mutate_managed_record(&client, &host, kind, value, None, operation, &zone, record)
            .await
            .unwrap();
    }
    p.mutate_managed_record(
        &client,
        &alias,
        "CNAME",
        "other.example.com",
        None,
        opc,
        &zone,
        &idc,
    )
    .await
    .unwrap();
    assert_eq!(
        p.records_at(&client, &host).await.unwrap(),
        Vec::<ExternalRecord>::new()
    );
    assert_eq!(
        p.records_at(&client, &alias).await.unwrap(),
        Vec::<ExternalRecord>::new()
    );
}

#[tokio::test]
async fn automatic_email_dns_runs_on_the_contract_alone() {
    let Some((url, token)) = server() else {
        eprintln!("skipped: OPNGW_TECHNITIUM_URL/OPNGW_TECHNITIUM_TOKEN not set");
        return;
    };
    let api = ProviderRecords {
        provider: provider(&url, &token),
        client: Client::default(),
    };
    let domain = name("mail");
    let record = |purpose, kind: &str, name: String, value: &str, priority| PlannedRecord {
        purpose,
        kind: kind.into(),
        name,
        value: value.into(),
        priority,
        required: true,
        status: RecordStatus::Unchecked,
        detail: None,
        managed_id: None,
    };
    let dkim_key = format!("v=DKIM1; k=rsa; p={}", "A".repeat(400));
    let mut plan = vec![
        record(
            Purpose::Dkim,
            "TXT",
            format!("opngw._domainkey.{domain}"),
            &dkim_key,
            None,
        ),
        record(
            Purpose::ReturnPathSpf,
            "TXT",
            format!("bounce.{domain}"),
            "v=spf1 include:spf.opngw.test -all",
            None,
        ),
        record(
            Purpose::ReturnPathMx,
            "MX",
            format!("bounce.{domain}"),
            "feedback.opngw.test",
            Some(10),
        ),
        record(
            Purpose::Dmarc,
            "TXT",
            format!("_dmarc.{domain}"),
            "v=DMARC1; p=none",
            None,
        ),
    ];
    // A DMARC record this plan does not track (another operation's) stays untouched and is
    // reported.
    let foreign = Uuid::now_v7();
    api.create(
        &autodns::Desired {
            name: format!("_dmarc.{domain}"),
            kind: "TXT".into(),
            content: "v=DMARC1; p=reject".into(),
            priority: None,
        },
        foreign,
    )
    .await
    .unwrap();

    let changes = autodns::preview(&api, &plan, &[]).await.unwrap();
    let actions: Vec<ChangeAction> = changes.iter().map(|c| c.action).collect();
    assert_eq!(
        actions,
        [
            ChangeAction::Create,
            ChangeAction::Create,
            ChangeAction::Create,
            ChangeAction::Conflict
        ]
    );
    let mut tracked = autodns::plan_creates(&changes, &plan, &[]);
    assert_eq!(
        autodns::create_pending(&api, &mut tracked).await,
        Vec::<(String, String)>::new()
    );
    assert_eq!(tracked.len(), 3);
    autodns::mark_managed(&mut plan, &tracked);
    let changes = autodns::preview(&api, &plan, &tracked).await.unwrap();
    assert_eq!(changes[0].action, ChangeAction::Managed);
    // The long DKIM key reads back as one value.
    let dkim = api
        .records_at(&format!("opngw._domainkey.{domain}"))
        .await
        .unwrap();
    assert_eq!(dkim[0].content, dkim_key);

    // The relay's SPF changes: updated in place through the tracked identity.
    plan[1].value = "v=spf1 include:spf2.opngw.test -all".into();
    assert_eq!(
        autodns::update_changed(&api, &plan, &mut tracked).await,
        Vec::<(String, String)>::new()
    );
    let spf = api.records_at(&format!("bounce.{domain}")).await.unwrap();
    assert!(
        spf.iter()
            .any(|r| r.kind == "TXT" && r.content == plan[1].value)
    );
    assert!(
        spf.iter()
            .any(|r| r.kind == "MX" && r.content == "feedback.opngw.test")
    );

    // Rollback removes exactly what opngw created; the foreign DMARC stays.
    let (kept, errors) = autodns::rollback(&api, tracked).await;
    assert!(kept.is_empty() && errors.is_empty(), "{errors:?}");
    assert_eq!(
        api.records_at(&format!("bounce.{domain}")).await.unwrap(),
        Vec::<ExternalRecord>::new()
    );
    assert_eq!(
        api.records_at(&format!("opngw._domainkey.{domain}"))
            .await
            .unwrap(),
        Vec::<ExternalRecord>::new()
    );
    let dmarc = api.records_at(&format!("_dmarc.{domain}")).await.unwrap();
    assert_eq!(dmarc.len(), 1);
    assert_eq!(dmarc[0].content, "v=DMARC1; p=reject");
}

#[tokio::test]
async fn dns01_records_for_a_wildcard_and_its_base_name() {
    let Some((url, token)) = server() else {
        eprintln!("skipped: OPNGW_TECHNITIUM_URL/OPNGW_TECHNITIUM_TOKEN not set");
        return;
    };
    let p = provider(&url, &token);
    let client = Client::default();
    let fqdn = format!("_acme-challenge.{}.", name("app"));
    let first = p
        .present(&client, &fqdn, "token-for-wildcard")
        .await
        .unwrap();
    let second = p.present(&client, &fqdn, "token-for-base").await.unwrap();
    assert_ne!(first, second);
    let at = fqdn.trim_end_matches('.');
    assert_eq!(p.records_at(&client, at).await.unwrap().len(), 2);
    p.cleanup(&client, &fqdn, "token-for-wildcard", &first)
        .await
        .unwrap();
    p.cleanup(&client, &fqdn, "token-for-base", &second)
        .await
        .unwrap();
    assert_eq!(
        p.records_at(&client, at).await.unwrap(),
        Vec::<ExternalRecord>::new()
    );
}

#[tokio::test]
async fn a_wrong_token_is_reported_without_the_token() {
    let Some((url, _)) = server() else {
        eprintln!("skipped: OPNGW_TECHNITIUM_URL/OPNGW_TECHNITIUM_TOKEN not set");
        return;
    };
    let p = provider(&url, "definitely-not-the-token");
    let error = p
        .records_at(&Client::default(), "x.tech.test")
        .await
        .unwrap_err();
    assert!(error.contains("invalid or expired"), "{error}");
    assert!(!error.contains("definitely-not-the-token"));
}

#[tokio::test]
async fn every_managed_record_type_round_trips() {
    use opngw_control::dns::rdata;
    let Some((url, token)) = server() else {
        eprintln!("skipped: OPNGW_TECHNITIUM_URL/OPNGW_TECHNITIUM_TOKEN not set");
        return;
    };
    let p = provider(&url, &token);
    let client = Client::default();
    let base = name("types");
    // ADR-0115: every type, created, read back in canonical form, updated and deleted.
    let cases = [
        (
            base.clone(),
            "TXT",
            "opngw-verification=abc",
            "opngw-verification=def",
            "x=1",
        ),
        (
            base.clone(),
            "MX",
            "10 mail.example.net",
            "20 mx2.example.net",
            "30 mx3.example.net",
        ),
        (
            format!("_sip._tcp.{base}"),
            "SRV",
            "10 5 5060 sip.example.net",
            "20 5 5061 sip.example.net",
            "30 1 5062 sip3.example.net",
        ),
        (
            base.clone(),
            "CAA",
            "0 issue \"letsencrypt.org\"",
            "0 issuewild \"letsencrypt.org\"",
            "0 iodef \"mailto:sec@example.net\"",
        ),
        (
            format!("sub.{base}"),
            "NS",
            "ns1.example.net",
            "ns2.example.net",
            "ns3.example.net",
        ),
    ];
    for (at, kind, first, second, third) in cases {
        let value = rdata::parse(kind, first).unwrap();
        let op = Uuid::now_v7();
        let (zone, id) = p.ensure_record(&client, &at, &value, op).await.unwrap();
        // A retry finds its own record.
        assert_eq!(
            p.ensure_record(&client, &at, &value, op).await.unwrap(),
            (zone.clone(), id.clone())
        );
        let live = p.records_at(&client, &at).await.unwrap();
        let mine = live.iter().find(|r| r.id.as_deref() == Some(&id)).unwrap();
        assert_eq!(
            opngw_control::dns::comparable(mine),
            value.canonical(),
            "{kind}"
        );
        // A second value of a record-set type sits next to the first.
        let other = rdata::parse(kind, second).unwrap();
        let (_, other_id) = p
            .ensure_record(&client, &at, &other, Uuid::now_v7())
            .await
            .unwrap();
        assert_ne!(other_id, id);
        // An update onto a value that exists is a conflict; onto a free one it changes the record.
        p.mutate_managed_record(
            &client,
            &at,
            kind,
            &value.canonical(),
            Some(second),
            op,
            &zone,
            &id,
        )
        .await
        .unwrap_err();
        let third = rdata::parse(kind, third).unwrap().canonical();
        p.mutate_managed_record(
            &client,
            &at,
            kind,
            &value.canonical(),
            Some(&third),
            op,
            &zone,
            &id,
        )
        .await
        .unwrap();
        let live = p.records_at(&client, &at).await.unwrap();
        let mine = live.iter().find(|r| r.id.as_deref() == Some(&id)).unwrap();
        assert_eq!(
            opngw_control::dns::comparable(mine),
            third,
            "{kind} updated"
        );
        p.mutate_managed_record(&client, &at, kind, &third, None, op, &zone, &id)
            .await
            .unwrap();
        let live = p.records_at(&client, &at).await.unwrap();
        assert!(
            live.iter().all(|r| r.id.as_deref() != Some(&id)),
            "{kind} deleted"
        );
        assert!(
            live.iter().any(|r| r.id.as_deref() == Some(&other_id)),
            "{kind} other kept"
        );
    }
}
