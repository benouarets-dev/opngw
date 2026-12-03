use super::*;

use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};

const HOST: &str = "shop.acme.example.test";

/// Listener certificates with a self-signed default for [`HOST`], and its DER for clients.
fn certs() -> (Arc<ListenerCerts>, CertificateDer<'static>) {
    let key = rcgen::KeyPair::generate().unwrap_or_else(|e| panic!("{e}"));
    let cert = rcgen::CertificateParams::new(vec![HOST.to_owned()])
        .and_then(|p| p.self_signed(&key))
        .unwrap_or_else(|e| panic!("{e}"));
    let der = cert.der().clone();
    let private = PrivateKeyDer::try_from(key.serialize_der()).unwrap_or_else(|e| panic!("{e}"));
    let certified = rustls::sign::CertifiedKey::from_der(
        vec![der.clone()],
        private,
        &rustls::crypto::ring::default_provider(),
    )
    .unwrap_or_else(|e| panic!("{e}"));
    let certs = Arc::new(ListenerCerts::default());
    certs.set_default(Arc::new(certified));
    (certs, der)
}

/// An upstream that answers every chunk with `echo:` and the chunk.
async fn echo() -> String {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    let address = listener
        .local_addr()
        .unwrap_or_else(|e| panic!("{e}"))
        .to_string();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buffer = [0u8; 1024];
                while let Ok(n) = stream.read(&mut buffer).await {
                    if n == 0 {
                        break;
                    }
                    let mut out = b"echo:".to_vec();
                    out.extend_from_slice(&buffer[..n]);
                    if stream.write_all(&out).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    address
}

async fn listener(
    routes: &[PostgresRoute],
) -> (SocketAddr, CertificateDer<'static>, watch::Sender<bool>) {
    let (certs, der) = certs();
    let table = Arc::new(Routes::default());
    table.set(routes);
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    let address = listener.local_addr().unwrap_or_else(|e| panic!("{e}"));
    let (stop, stop_rx) = watch::channel(false);
    tokio::spawn(run(listener, table, certs, stop_rx));
    (address, der, stop)
}

fn client(der: &CertificateDer<'static>, alpn: bool) -> tokio_rustls::TlsConnector {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(der.clone()).unwrap_or_else(|e| panic!("{e}"));
    let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap_or_else(|e| panic!("{e}"))
    .with_root_certificates(roots)
    .with_no_client_auth();
    if alpn {
        config.alpn_protocols = vec![ALPN.to_vec()];
    }
    tokio_rustls::TlsConnector::from(Arc::new(config))
}

/// Connects (classic: `SSLRequest` first), sends `ping` and returns the answer.
async fn talk(
    address: SocketAddr,
    der: &CertificateDer<'static>,
    host: &str,
    classic: bool,
    alpn: bool,
) -> Result<Vec<u8>, String> {
    let mut stream = TcpStream::connect(address)
        .await
        .map_err(|e| e.to_string())?;
    if classic {
        let mut request = 8u32.to_be_bytes().to_vec();
        request.extend_from_slice(&SSL_REQUEST.to_be_bytes());
        stream
            .write_all(&request)
            .await
            .map_err(|e| e.to_string())?;
        let mut answer = [0u8; 1];
        stream
            .read_exact(&mut answer)
            .await
            .map_err(|e| e.to_string())?;
        if answer != *b"S" {
            return Err(format!("answer {answer:?}"));
        }
    }
    let name = ServerName::try_from(host.to_owned()).map_err(|e| e.to_string())?;
    let mut tls = client(der, alpn)
        .connect(name, stream)
        .await
        .map_err(|e| e.to_string())?;
    tls.write_all(b"ping").await.map_err(|e| e.to_string())?;
    let mut buffer = [0u8; 64];
    let n = tls.read(&mut buffer).await.map_err(|e| e.to_string())?;
    Ok(buffer[..n].to_vec())
}

#[tokio::test]
async fn connections_are_routed_by_sni_in_both_negotiations() {
    let upstream = echo().await;
    let (address, der, _stop) = listener(&[PostgresRoute {
        host: HOST.to_owned(),
        targets: vec!["127.0.0.1:1".to_owned(), upstream],
        allow: Vec::new(),
    }])
    .await;
    // Classic with and without ALPN (libpq before 17 sends none), direct with ALPN.
    assert_eq!(
        talk(address, &der, HOST, true, true).await.as_deref(),
        Ok(&b"echo:ping"[..])
    );
    assert_eq!(
        talk(address, &der, HOST, true, false).await.as_deref(),
        Ok(&b"echo:ping"[..])
    );
    assert_eq!(
        talk(address, &der, HOST, false, true).await.as_deref(),
        Ok(&b"echo:ping"[..])
    );
    // Direct TLS needs ALPN postgresql; an unknown host gets nothing.
    assert!(talk(address, &der, HOST, false, false).await.is_err());
    assert!(
        talk(address, &der, "other.example.test", true, true)
            .await
            .is_err()
    );
}

#[tokio::test]
async fn plaintext_and_gssapi_are_declined() {
    let (address, _der, _stop) = listener(&[]).await;
    // GSSENCRequest: `N`, then a plaintext startup is refused with an error message.
    let mut stream = TcpStream::connect(address)
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    let mut request = 8u32.to_be_bytes().to_vec();
    request.extend_from_slice(&GSSENC_REQUEST.to_be_bytes());
    stream
        .write_all(&request)
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    let mut answer = [0u8; 1];
    stream
        .read_exact(&mut answer)
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(&answer, b"N");
    let mut startup = 16u32.to_be_bytes().to_vec();
    startup.extend_from_slice(&196_608u32.to_be_bytes());
    startup.extend_from_slice(b"user\0x\0\0");
    stream
        .write_all(&startup)
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    let mut reply = Vec::new();
    let _ = stream.read_to_end(&mut reply).await;
    assert_eq!(reply.first(), Some(&b'E'));
    assert!(String::from_utf8_lossy(&reply).contains("TLS connections only"));
}

#[tokio::test]
async fn allow_lists_are_checked() {
    let upstream = echo().await;
    let (address, der, _stop) = listener(&[PostgresRoute {
        host: HOST.to_owned(),
        targets: vec![upstream],
        allow: vec!["10.0.0.0/8".parse().unwrap_or_else(|e| panic!("{e:?}"))],
    }])
    .await;
    assert!(talk(address, &der, HOST, true, true).await.is_err());
}

/// Against a real PostgreSQL (`OPNGW_TEST_DOCKER=1` and `psql` on the path, skipped otherwise):
/// `psql` connects through the listener with `sslmode=verify-full` in both negotiations.
#[tokio::test]
async fn psql_connects_in_both_negotiations() {
    if std::env::var("OPNGW_TEST_DOCKER").as_deref() != Ok("1") {
        return;
    }
    let name = "opngw-pg-listener-test";
    let docker = |args: &[&str]| {
        std::process::Command::new("docker")
            .args(args)
            .output()
            .unwrap_or_else(|e| panic!("{e}"))
    };
    let _ = docker(&["rm", "-f", name]);
    let run = docker(&[
        "run",
        "-d",
        "--name",
        name,
        "-e",
        "POSTGRES_PASSWORD=secret",
        "-p",
        "127.0.0.1::5432",
        "postgres:18-alpine",
    ]);
    assert!(
        run.status.success(),
        "{}",
        String::from_utf8_lossy(&run.stderr)
    );
    let port = String::from_utf8_lossy(&docker(&["port", name, "5432/tcp"]).stdout)
        .trim()
        .rsplit(':')
        .next()
        .unwrap_or_default()
        .to_owned();
    let (address, der, _stop) = listener(&[PostgresRoute {
        host: HOST.to_owned(),
        targets: vec![format!("127.0.0.1:{port}")],
        allow: Vec::new(),
    }])
    .await;
    let dir = std::env::temp_dir().join(format!("opngw-pg-listener-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("{e}"));
    let root = dir.join("root.crt");
    let pem = format!(
        "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
        base64::Engine::encode(&base64::engine::general_purpose::STANDARD, der.as_ref())
    );
    std::fs::write(&root, pem).unwrap_or_else(|e| panic!("{e}"));
    for negotiation in ["postgres", "direct"] {
        let url = format!(
            "postgresql://postgres:secret@{HOST}:{}/postgres?sslmode=verify-full&sslrootcert={}\
             &sslnegotiation={negotiation}&hostaddr=127.0.0.1",
            address.port(),
            root.display()
        );
        let mut answer = String::new();
        for _ in 0..60 {
            let url = url.clone();
            let out = tokio::task::spawn_blocking(move || {
                std::process::Command::new("psql")
                    .args([url.as_str(), "-Atc", "SELECT 42"])
                    .output()
            })
            .await
            .unwrap_or_else(|e| panic!("{e}"))
            .unwrap_or_else(|e| panic!("{e}"));
            answer = format!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            if out.status.success() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
        assert!(answer.contains("42"), "{negotiation}: {answer}");
    }
    // Without TLS: refused with a message.
    let plain = format!(
        "postgresql://postgres:secret@127.0.0.1:{}/postgres?sslmode=disable",
        address.port()
    );
    let out = tokio::task::spawn_blocking(move || {
        std::process::Command::new("psql")
            .args([plain.as_str(), "-c", "SELECT 1"])
            .output()
    })
    .await
    .unwrap_or_else(|e| panic!("{e}"))
    .unwrap_or_else(|e| panic!("{e}"));
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("TLS connections only"));
    let _ = std::fs::remove_dir_all(dir);
    let _ = docker(&["rm", "-f", name]);
}
