//! SMTP sessions against a stand-in control plane, and SPF/DKIM/DMARC with fixed DNS answers.

use std::net::IpAddr;
use std::sync::{Arc, Mutex, PoisonError};

use base64::Engine as _;
use mail_auth::headers::HeaderWriter as _;
use opngw_core::config::SmtpConfig;
use opngw_proto::mail::{
    DeliverResponse, InboundMessage, RecipientOutcome, RecipientRequest, Verdict,
};
use ring::signature::KeyPair as _;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::sync::watch;

use super::auth::Checker;
use super::{BoxFuture, Inbound, SmtpServer, verdict};

const HOST: &str = "mx.test.example";

/// Accepts `*@example.com` except `nobody@`; `reject@` is rejected after `DATA`.
#[derive(Debug, Default)]
struct Fake {
    messages: Mutex<Vec<InboundMessage>>,
    asked: Mutex<Vec<String>>,
}

impl Inbound for Fake {
    fn recipient(&self, request: RecipientRequest) -> BoxFuture<'_, Result<Verdict, String>> {
        Box::pin(async move {
            self.asked
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(request.recipient.clone());
            Ok(
                if request.recipient.ends_with("@example.com")
                    && !request.recipient.starts_with("nobody@")
                {
                    verdict(250, "2.1.5", "OK")
                } else if request.recipient.ends_with("@example.com") {
                    verdict(550, "5.1.1", "No such user here")
                } else {
                    verdict(550, "5.7.1", "Relaying denied")
                },
            )
        })
    }

    fn deliver(&self, message: InboundMessage) -> BoxFuture<'_, Result<DeliverResponse, String>> {
        Box::pin(async move {
            let recipients = message
                .recipients
                .iter()
                .map(|r| RecipientOutcome {
                    recipient: r.clone(),
                    verdict: Some(if r.starts_with("reject@") {
                        verdict(550, "5.7.1", "Not wanted")
                    } else {
                        verdict(250, "2.0.0", "OK")
                    }),
                })
                .collect();
            self.messages
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(message);
            Ok(DeliverResponse { recipients })
        })
    }
}

fn config(max: usize, require_tls: bool) -> SmtpConfig {
    SmtpConfig {
        address: "127.0.0.1:0".into(),
        hostname: HOST.into(),
        max_message_bytes: max,
        max_recipients: 2,
        messages_per_minute_per_ip: 3,
        max_connections: 16,
        max_connections_per_ip: 8,
        require_tls,
        dnsbl: Vec::new(),
    }
}

/// A CA and a server configuration with a certificate for [`HOST`] signed by it.
fn tls() -> (rustls::ServerConfig, rustls::RootCertStore) {
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca = ca_params.self_signed(&ca_key).unwrap();
    let issuer = rcgen::Issuer::new(ca_params, ca_key);
    let leaf_key = rcgen::KeyPair::generate().unwrap();
    let leaf = rcgen::CertificateParams::new(vec![HOST.to_owned()])
        .unwrap()
        .signed_by(&leaf_key, &issuer)
        .unwrap();
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let server = rustls::ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![leaf.der().clone()],
            rustls_pki_types::PrivateKeyDer::Pkcs8(leaf_key.serialize_der().into()),
        )
        .unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(ca.der().clone()).unwrap();
    (server, roots)
}

async fn start(config: SmtpConfig) -> (std::net::SocketAddr, Arc<Fake>, rustls::RootCertStore) {
    let fake = Arc::new(Fake::default());
    let (server, roots) = tls();
    let checker = Arc::new(Checker::offline(HOST).unwrap());
    let smtp = SmtpServer::bind(&config, &server, fake.clone(), checker)
        .await
        .unwrap();
    let address = smtp.local_addr().unwrap();
    let (stop, stopped) = watch::channel(false);
    tokio::spawn(async move {
        smtp.serve(stopped).await;
        drop(stop);
    });
    (address, fake, roots)
}

/// A line-based SMTP client over any stream.
struct Client<S> {
    stream: BufReader<S>,
}

impl<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin> Client<S> {
    /// The complete reply (all lines) as one string.
    async fn reply(&mut self) -> String {
        let mut all = String::new();
        loop {
            let mut line = String::new();
            self.stream.read_line(&mut line).await.unwrap();
            assert!(!line.is_empty(), "connection closed after {all:?}");
            all.push_str(&line);
            if line.as_bytes().get(3) != Some(&b'-') {
                return all;
            }
        }
    }

    async fn send(&mut self, text: &str) {
        self.stream
            .get_mut()
            .write_all(text.as_bytes())
            .await
            .unwrap();
    }

    async fn call(&mut self, line: &str) -> String {
        self.send(&format!("{line}\r\n")).await;
        self.reply().await
    }
}

async fn connect(address: std::net::SocketAddr) -> Client<TcpStream> {
    let mut client = Client {
        stream: BufReader::new(TcpStream::connect(address).await.unwrap()),
    };
    assert!(client.reply().await.starts_with("220 mx.test.example "));
    client
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn sessions_accept_reject_and_limit() {
    let (address, fake, _) = start(config(2048, false)).await;
    let mut c = connect(address).await;
    assert!(
        c.call("MAIL FROM:<a@sender.example>")
            .await
            .starts_with("503 "),
        "EHLO first"
    );
    let ehlo = c.call("EHLO client.example").await;
    assert!(ehlo.starts_with("250-mx.test.example\r\n"), "{ehlo}");
    for feature in [
        "PIPELINING",
        "SIZE 2048",
        "8BITMIME",
        "ENHANCEDSTATUSCODES",
        "STARTTLS",
    ] {
        assert!(ehlo.contains(feature), "{feature}: {ehlo}");
    }
    assert!(
        c.call("MAIL FROM:<a@sender.example> SIZE=999999")
            .await
            .starts_with("552 5.3.4")
    );
    assert!(
        c.call("RCPT TO:<info@example.com>")
            .await
            .starts_with("503 ")
    );
    assert!(
        c.call("MAIL FROM:<a@sender.example> BODY=8BITMIME")
            .await
            .starts_with("250 ")
    );
    assert!(
        c.call("MAIL FROM:<b@sender.example>")
            .await
            .starts_with("503 "),
        "nested"
    );
    assert!(
        c.call("RCPT TO:<nobody@example.com>")
            .await
            .starts_with("550 5.1.1")
    );
    assert!(
        c.call("RCPT TO:<a@elsewhere.example>")
            .await
            .starts_with("550 5.7.1")
    );
    assert!(
        c.call("RCPT TO:<Info@Example.com>")
            .await
            .starts_with("250 ")
    );
    assert!(
        c.call("RCPT TO:<reject@example.com>")
            .await
            .starts_with("250 ")
    );
    assert!(
        c.call("RCPT TO:<third@example.com>")
            .await
            .starts_with("452 4.5.3")
    );
    assert!(c.call("VRFY info").await.starts_with("252 "));
    assert!(c.call("DATA").await.starts_with("354 "));
    c.send("From: A <a@sender.example>\r\nSubject: hi\r\n\r\nline one\r\n..dotted\r\n.\r\n")
        .await;
    let answer = c.reply().await;
    assert!(answer.starts_with("250 2.0.0 OK id="), "{answer}");
    {
        let messages = fake.messages.lock().unwrap();
        let m = &messages[0];
        assert_eq!(m.mail_from, "a@sender.example");
        assert_eq!(m.recipients, vec!["info@example.com", "reject@example.com"]);
        assert_eq!(m.helo, "client.example");
        assert!(!m.tls);
        assert_eq!(m.client_ip, "127.0.0.1");
        let raw = String::from_utf8(m.raw.clone()).unwrap();
        assert!(raw.starts_with("Received: from client.example ([127.0.0.1])\r\n\tby mx.test.example (opngw) with ESMTP id "), "{raw}");
        assert!(
            raw.contains("Authentication-Results: mx.test.example;"),
            "{raw}"
        );
        assert!(
            raw.ends_with("Subject: hi\r\n\r\nline one\r\n.dotted\r\n"),
            "{raw}"
        );
        // No SPF record in the (empty) fixed DNS, no signature.
        let auth = m.auth.clone().unwrap();
        assert_eq!(auth.spf, "none");
        assert_eq!(auth.dkim, "none");
    }
    // The control plane rejects every recipient: the first reason.
    assert!(
        c.call("MAIL FROM:<>").await.starts_with("250 "),
        "null sender"
    );
    assert!(
        c.call("RCPT TO:<reject@example.com>")
            .await
            .starts_with("250 ")
    );
    assert!(c.call("DATA").await.starts_with("354 "));
    c.send("Subject: x\r\n\r\nx\r\n.\r\n").await;
    assert_eq!(c.reply().await, "550 5.7.1 Not wanted\r\n");
    // Too large: refused after the data.
    assert!(
        c.call("MAIL FROM:<a@sender.example>")
            .await
            .starts_with("250 ")
    );
    assert!(
        c.call("RCPT TO:<info@example.com>")
            .await
            .starts_with("250 ")
    );
    assert!(c.call("DATA").await.starts_with("354 "));
    c.send(&format!(
        "Subject: big\r\n\r\n{}\r\n.\r\n",
        "x".repeat(3000)
    ))
    .await;
    assert!(c.reply().await.starts_with("552 5.3.4"));
    assert_eq!(
        fake.messages.lock().unwrap().len(),
        2,
        "the large one never left the edge"
    );
    // Three messages a minute per client address: the fourth MAIL ends the session.
    assert!(
        c.call("MAIL FROM:<a@sender.example>")
            .await
            .starts_with("421 4.7.0")
    );
    let mut rest = String::new();
    let _ = c.stream.read_line(&mut rest).await;
    assert!(rest.is_empty(), "closed");
    // Recipient answers are reused for a while.
    let asked = fake.asked.lock().unwrap().clone();
    assert_eq!(
        asked.iter().filter(|r| *r == "reject@example.com").count(),
        1
    );
}

#[tokio::test]
async fn sessions_end_after_too_many_errors_and_long_lines() {
    let (address, _, _) = start(config(4096, false)).await;
    let mut c = connect(address).await;
    assert!(
        c.call(&"X".repeat(1200))
            .await
            .starts_with("500 5.5.2 Line too long")
    );
    assert!(c.call("EHLO client.example").await.starts_with("250"));
    for _ in 0..8 {
        assert!(c.call("BOGUS").await.starts_with("500 "));
    }
    // The tenth error ends the session.
    assert!(c.call("BOGUS").await.starts_with("500 "));
    assert!(c.reply().await.starts_with("421 4.7.0"));
}

#[tokio::test]
async fn starttls_starts_over_and_drops_pipelined_commands() {
    let (address, fake, roots) = start(config(4096, true)).await;
    let mut c = connect(address).await;
    assert!(c.call("EHLO client.example").await.contains("STARTTLS"));
    assert!(
        c.call("MAIL FROM:<a@sender.example>")
            .await
            .starts_with("530 5.7.0"),
        "require_tls"
    );
    // A command pipelined behind STARTTLS must not survive the upgrade.
    c.send("STARTTLS\r\nRSET\r\n").await;
    assert!(c.reply().await.starts_with("220 2.0.0"));
    let tcp = c.stream.into_inner();
    let client = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(client));
    let tls = connector
        .connect(HOST.try_into().unwrap(), tcp)
        .await
        .unwrap();
    let mut c = Client {
        stream: BufReader::new(tls),
    };
    assert!(
        c.call("MAIL FROM:<a@sender.example>")
            .await
            .starts_with("503 "),
        "starts over: EHLO first"
    );
    let ehlo = c.call("EHLO client.example").await;
    assert!(!ehlo.contains("STARTTLS"), "{ehlo}");
    assert!(
        c.call("MAIL FROM:<a@sender.example>")
            .await
            .starts_with("250 ")
    );
    assert!(
        c.call("RCPT TO:<info@example.com>")
            .await
            .starts_with("250 ")
    );
    assert!(c.call("DATA").await.starts_with("354 "));
    c.send("Subject: secret\r\n\r\nhello\r\n.\r\n").await;
    assert!(c.reply().await.starts_with("250 "));
    assert!(c.call("STARTTLS").await.starts_with("503 "));
    assert!(c.call("QUIT").await.starts_with("221 "));
    let messages = fake.messages.lock().unwrap();
    assert!(messages[0].tls);
    let raw = String::from_utf8(messages[0].raw.clone()).unwrap();
    assert!(raw.contains("with ESMTPS id"), "{raw}");
}

/// A fixed Ed25519 key (RFC 8463) for `sel._domainkey.sender.example`.
fn signed(body: &str) -> (Vec<u8>, String) {
    let seed = [7u8; 32];
    let pair = ring::signature::Ed25519KeyPair::from_seed_unchecked(&seed).unwrap();
    let public = pair.public_key().as_ref().to_vec();
    let key = mail_auth::crypto::Ed25519Key::from_seed_and_public_key(&seed, &public).unwrap();
    let message = format!(
        "From: Alice <alice@sender.example>\r\nTo: info@example.com\r\nSubject: Order\r\n\r\n{body}\r\n"
    );
    let signature = mail_auth::dkim::DkimSigner::from_key(key)
        .domain("sender.example")
        .selector("sel")
        .headers(["From", "To", "Subject"])
        .sign(message.as_bytes())
        .unwrap();
    let record = format!(
        "v=DKIM1; k=ed25519; p={}",
        base64::engine::general_purpose::STANDARD.encode(public)
    );
    (
        format!("{}{message}", signature.to_header()).into_bytes(),
        record,
    )
}

#[tokio::test]
async fn spf_dkim_and_dmarc_with_fixed_answers() {
    let checker = Checker::offline(HOST).unwrap();
    let (message, record) = signed("Thanks for the order.");
    checker
        .add_txt("sender.example", "v=spf1 ip4:192.0.2.10 -all")
        .unwrap();
    checker
        .add_txt("sel._domainkey.sender.example", &record)
        .unwrap();
    checker
        .add_txt("_dmarc.sender.example", "v=DMARC1; p=reject")
        .unwrap();
    let good: IpAddr = "192.0.2.10".parse().unwrap();
    let bad: IpAddr = "198.51.100.1".parse().unwrap();

    let all = checker
        .check(
            good,
            "mail.sender.example",
            "alice@sender.example",
            &message,
        )
        .await;
    assert_eq!(all.results.spf, "pass");
    assert_eq!(all.results.dkim, "pass");
    assert_eq!(all.results.dkim_domains, vec!["sender.example"]);
    assert_eq!(all.results.dmarc, "pass");
    assert_eq!(all.results.dmarc_policy, "reject");
    assert_eq!(all.results.from_domain, "sender.example");
    assert!(
        all.header
            .starts_with("Authentication-Results: mx.test.example;")
    );
    for part in ["dkim=pass", "spf=pass", "dmarc=pass"] {
        assert!(all.header.contains(part), "{part}: {}", all.header);
    }

    // From another address, DKIM alone carries DMARC.
    let dkim_only = checker
        .check(bad, "mail.sender.example", "alice@sender.example", &message)
        .await;
    assert_eq!(dkim_only.results.spf, "fail");
    assert_eq!(dkim_only.results.dkim, "pass");
    assert_eq!(dkim_only.results.dmarc, "pass");

    // A changed body breaks the signature: nothing aligned passes under p=reject.
    let tampered = String::from_utf8(message.clone())
        .unwrap()
        .replace("Thanks for the order.", "Pay to another account.");
    let forged = checker
        .check(
            bad,
            "mail.sender.example",
            "alice@sender.example",
            tampered.as_bytes(),
        )
        .await;
    assert_eq!(forged.results.spf, "fail");
    // A body hash mismatch is `neutral` in mail-auth; it never passes.
    assert_eq!(forged.results.dkim, "neutral");
    assert_eq!(forged.results.dkim_domains, Vec::<String>::new());
    assert_eq!(forged.results.dmarc, "fail");
    assert_eq!(forged.results.dmarc_policy, "reject");
    assert!(forged.header.contains("dmarc=fail"), "{}", forged.header);
}

#[test]
fn dnsbl_names_and_public_addresses() {
    use super::auth::{public, reversed};
    assert_eq!(reversed("192.0.2.99".parse().unwrap()), "99.2.0.192");
    assert_eq!(
        reversed("2001:db8::1".parse().unwrap()),
        "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2"
    );
    for private in [
        "127.0.0.1",
        "10.1.2.3",
        "172.16.0.1",
        "192.168.1.1",
        "100.64.0.1",
        "169.254.1.1",
        "192.0.2.1",
        "::1",
        "fd00::1",
        "fe80::1",
        "2001:db8::1",
        "::ffff:10.0.0.1",
    ] {
        assert!(!public(private.parse().unwrap()), "{private}");
    }
    for open in ["203.0.114.1", "8.8.8.8", "2a00:1450::1", "::ffff:8.8.8.8"] {
        assert!(public(open.parse().unwrap()), "{open}");
    }
}

#[tokio::test]
async fn dnsbl_answers_with_fixed_records() {
    let checker = Arc::new(Checker::offline(HOST).unwrap());
    let zones = vec![
        "refused.dnsbl.example".to_owned(),
        "zen.dnsbl.example".to_owned(),
        "other.dnsbl.example".to_owned(),
    ];
    let ip: IpAddr = "198.51.100.7".parse().unwrap();
    // Nothing listed: no records anywhere (offline answers NXDOMAIN).
    assert_eq!(checker.dnsbl(ip, &zones).await, None);
    // "Query refused" codes are not a listing.
    checker.add_a(
        "7.100.51.198.refused.dnsbl.example",
        &["127.255.255.254".parse().unwrap()],
    );
    assert_eq!(checker.dnsbl(ip, &zones).await, None);
    // Listed in two zones: the first configured one is named.
    checker.add_a(
        "7.100.51.198.other.dnsbl.example",
        &["127.0.0.4".parse().unwrap()],
    );
    checker.add_a(
        "7.100.51.198.zen.dnsbl.example.",
        &["127.0.0.2".parse().unwrap()],
    );
    assert_eq!(
        checker.dnsbl(ip, &zones).await.as_deref(),
        Some("zen.dnsbl.example")
    );
    // Another address stays clean.
    assert_eq!(
        checker.dnsbl("198.51.100.8".parse().unwrap(), &zones).await,
        None
    );
}

#[tokio::test]
async fn dnsbl_never_queries_private_clients() {
    // The session runs over loopback: even a listing of 127.0.0.1 does not refuse it.
    let mut cfg = config(2048, false);
    cfg.dnsbl = vec!["zen.dnsbl.example".to_owned()];
    let fake = Arc::new(Fake::default());
    let (server, _) = tls();
    let checker = Arc::new(Checker::offline(HOST).unwrap());
    checker.add_a(
        "1.0.0.127.zen.dnsbl.example",
        &["127.0.0.2".parse().unwrap()],
    );
    let smtp = SmtpServer::bind(&cfg, &server, fake, checker)
        .await
        .unwrap();
    let address = smtp.local_addr().unwrap();
    let (_stop, stopped) = watch::channel(false);
    tokio::spawn(smtp.serve(stopped));
    let mut c = connect(address).await;
    assert!(c.call("EHLO client.example").await.starts_with("250"));
}
