//! opngw's own MTA (ADR-0123) against an in-process MX: retries after temporary failures,
//! permanent failures per recipient, MTA-STS enforcement with STARTTLS, null and implicit MX.

// Test helpers abort on setup errors.
#![allow(clippy::unwrap_used)]

#[path = "support/fake_mx.rs"]
mod fake_mx;

use std::net::IpAddr;
use std::sync::Arc;

use fake_mx::FakeMx;
use opngw_control::email::mta::dns::{Mx, StaticResolve};
use opngw_control::email::mta::sts::StaticFetch;
use opngw_control::email::mta::{DeliveryConfig, Mta};
use opngw_control::mail::RecipientResult;
use uuid::Uuid;

const LOCAL: &str = "127.0.0.1";

fn new_mta(port: u16, extra: &str, dns: Arc<StaticResolve>, sts: Arc<StaticFetch>) -> Mta {
    let config: DeliveryConfig = toml::from_str(&format!("port = {port}\n{extra}")).unwrap();
    config.check().unwrap();
    Mta::new(config, "mta.opngw.test", dns, sts).unwrap()
}

fn mx_at(dns: &StaticResolve, domain: &str, host: &str) {
    dns.set_mx(domain, Mx::Hosts(vec![(10, host.to_owned())]));
    dns.set_addresses(host, &[LOCAL.parse::<IpAddr>().unwrap()]);
}

fn outcome(results: &[RecipientResult], recipient: &str) -> Result<String, (bool, String)> {
    let found = results.iter().find(|r| r.recipient == recipient).unwrap();
    found.result.clone().map_err(|e| (e.permanent, e.message))
}

const MESSAGE: &[u8] =
    b"From: a@sender.test\r\nTo: b@customer.test\r\nSubject: hi\r\n\r\nhello\r\n";

#[tokio::test]
async fn temporary_failures_are_retried_and_connections_reused() {
    let mx = FakeMx::start(None).await;
    let dns = Arc::new(StaticResolve::default());
    mx_at(&dns, "customer.test", "mx.customer.test");
    let mta = new_mta(mx.address.port(), "", dns, Arc::default());
    mx.answer(
        "slow@customer.test",
        &["451 4.2.0 greylisted, come back later"],
    );
    mx.answer("gone@customer.test", &["550 5.1.1 no such user"]);
    let to = vec![
        "slow@customer.test".to_owned(),
        "ok@customer.test".to_owned(),
        "gone@customer.test".to_owned(),
    ];
    let tenant = Some(Uuid::now_v7());
    let first = mta
        .deliver_all(tenant, "bounce-1@opngw-bounce.sender.test", &to, MESSAGE)
        .await;
    assert_eq!(first.len(), 3);
    let (permanent, error) = outcome(&first, "slow@customer.test").unwrap_err();
    assert!(!permanent && error.starts_with("451 4.2.0"), "{error}");
    let accepted = outcome(&first, "ok@customer.test").unwrap();
    assert!(accepted.starts_with("250 "), "{accepted}");
    let (permanent, error) = outcome(&first, "gone@customer.test").unwrap_err();
    assert!(permanent && error.contains("5.1.1"), "{error}");
    let received = mx.take();
    assert_eq!(received.len(), 1);
    assert_eq!(received[0].to, ["ok@customer.test"]);
    assert_eq!(received[0].from, "bounce-1@opngw-bounce.sender.test");
    assert!(received[0].data.contains("Subject: hi"));
    assert!(!received[0].tls, "no STARTTLS offered: plain text");

    // The retry goes over the idle connection.
    let second = mta
        .deliver_all(
            tenant,
            "bounce-1@opngw-bounce.sender.test",
            &to[..1],
            MESSAGE,
        )
        .await;
    assert!(outcome(&second, "slow@customer.test").is_ok());
    assert_eq!(mx.take()[0].to, ["slow@customer.test"]);
    assert_eq!(mx.connections(), 1, "the connection was reused");
    let stats = mta.stats();
    assert_eq!((stats.delivered, stats.deferred, stats.bounced), (2, 1, 1));
    assert_eq!(stats.reused, 1);
    mta.close_idle().await;
}

#[tokio::test]
async fn opportunistic_tls_without_a_policy_and_mta_sts_enforcement() {
    let (ca, tls) = fake_mx::tls_for("mx.sts.test");
    let secure = FakeMx::start(Some(tls)).await;
    let dns = Arc::new(StaticResolve::default());
    mx_at(&dns, "sts.test", "mx.sts.test");
    let sts = Arc::new(StaticFetch::default());
    let dir = std::env::temp_dir().join(format!("opngw-mta-{}", Uuid::now_v7()));
    std::fs::create_dir_all(&dir).unwrap();
    let ca_file = dir.join("ca.pem");
    std::fs::write(&ca_file, ca).unwrap();
    let mta = new_mta(
        secure.address.port(),
        &format!("ca = {:?}", ca_file.display().to_string()),
        Arc::clone(&dns),
        Arc::clone(&sts),
    );
    let to = vec!["b@sts.test".to_owned()];

    // No policy: STARTTLS because it is offered.
    let results = mta.deliver_all(None, "a@sender.test", &to, MESSAGE).await;
    assert!(outcome(&results, "b@sts.test").is_ok());
    assert!(secure.take()[0].tls);

    // An enforced policy that does not list the MX: held back, temporarily.
    dns.set_txt("_mta-sts.sts.test", &["v=STSv1; id=one"]);
    sts.set(
        "sts.test",
        "version: STSv1\nmode: enforce\nmx: other.sts.test\nmax_age: 86400\n",
    );
    let results = mta.deliver_all(None, "a@sender.test", &to, MESSAGE).await;
    let (permanent, error) = outcome(&results, "b@sts.test").unwrap_err();
    assert!(!permanent && error.contains("4.7.5"), "{error}");
    assert!(secure.take().is_empty());

    // A new policy id: refetched; the MX matches and its certificate is valid for its name.
    dns.set_txt("_mta-sts.sts.test", &["v=STSv1; id=two"]);
    sts.set(
        "sts.test",
        "version: STSv1\nmode: enforce\nmx: *.sts.test\nmax_age: 86400\n",
    );
    mta.close_idle().await;
    let results = mta.deliver_all(None, "a@sender.test", &to, MESSAGE).await;
    assert!(outcome(&results, "b@sts.test").is_ok(), "{results:?}");
    assert!(secure.take()[0].tls);

    // The same policy for an MX without STARTTLS: never in plain text.
    let plain = FakeMx::start(None).await;
    let plain_mta = new_mta(plain.address.port(), "", Arc::clone(&dns), Arc::clone(&sts));
    let results = plain_mta
        .deliver_all(None, "a@sender.test", &to, MESSAGE)
        .await;
    let (permanent, error) = outcome(&results, "b@sts.test").unwrap_err();
    assert!(
        !permanent && error.contains("4.4.1") && error.contains("STARTTLS"),
        "{error}"
    );
    assert!(plain.take().is_empty());
    assert!(plain_mta.stats().mta_sts_failures >= 1);

    // A certificate that is not valid for the MX name fails under the policy, too.
    let (_, wrong) = fake_mx::tls_for("elsewhere.test");
    let impostor = FakeMx::start(Some(wrong)).await;
    let impostor_mta = new_mta(
        impostor.address.port(),
        &format!("ca = {:?}", ca_file.display().to_string()),
        Arc::clone(&dns),
        Arc::clone(&sts),
    );
    let results = impostor_mta
        .deliver_all(None, "a@sender.test", &to, MESSAGE)
        .await;
    assert!(outcome(&results, "b@sts.test").is_err());
    assert!(impostor.take().is_empty());
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn required_tls_refuses_plain_servers() {
    let plain = FakeMx::start(None).await;
    let dns = Arc::new(StaticResolve::default());
    mx_at(&dns, "customer.test", "mx.customer.test");
    let mta = new_mta(
        plain.address.port(),
        "tls = \"required\"",
        dns,
        Arc::default(),
    );
    let results = mta
        .deliver_all(
            None,
            "a@sender.test",
            &["b@customer.test".to_owned()],
            MESSAGE,
        )
        .await;
    let (permanent, error) = outcome(&results, "b@customer.test").unwrap_err();
    assert!(!permanent && error.contains("STARTTLS"), "{error}");
}

#[tokio::test]
async fn null_mx_missing_domains_and_the_implicit_mx() {
    let mx = FakeMx::start(None).await;
    let dns = Arc::new(StaticResolve::default());
    dns.set_mx("nomail.test", Mx::Null);
    // No MX record, but an address: the domain itself is the MX (RFC 5321 §5.1).
    dns.set_addresses("bare.test", &[LOCAL.parse::<IpAddr>().unwrap()]);
    let mta = new_mta(mx.address.port(), "", dns, Arc::default());
    let to = vec![
        "a@nomail.test".to_owned(),
        "b@missing.test".to_owned(),
        "c@bare.test".to_owned(),
        "not-an-address".to_owned(),
    ];
    let results = mta.deliver_all(None, "a@sender.test", &to, MESSAGE).await;
    let (permanent, error) = outcome(&results, "a@nomail.test").unwrap_err();
    assert!(permanent && error.starts_with("556 5.1.10"), "{error}");
    let (permanent, error) = outcome(&results, "b@missing.test").unwrap_err();
    assert!(permanent && error.starts_with("550 5.1.2"), "{error}");
    assert!(outcome(&results, "c@bare.test").is_ok());
    assert!(outcome(&results, "not-an-address").unwrap_err().0);
    let received = mx.take();
    assert_eq!(received.len(), 1, "only the implicit MX was contacted");
    assert_eq!(received[0].to, ["c@bare.test"]);
    assert_eq!(
        results
            .iter()
            .map(|r| r.recipient.as_str())
            .collect::<Vec<_>>(),
        to.iter().map(String::as_str).collect::<Vec<_>>(),
        "in the order of the recipients"
    );
}
