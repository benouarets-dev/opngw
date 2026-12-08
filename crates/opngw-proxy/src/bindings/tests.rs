use super::*;

use opngw_core::snapshot::NodeTrust;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const ENVIRONMENT: &str = "0190aaaa-bbbb-7ccc-8ddd-eeeeeeeeeeee/production";

struct Pki {
    ca: rcgen::Issuer<'static, rcgen::KeyPair>,
    ca_pem: String,
}

impl Pki {
    fn new() -> Self {
        let key = rcgen::KeyPair::generate().unwrap_or_else(|e| panic!("{e}"));
        let mut params =
            rcgen::CertificateParams::new(Vec::<String>::new()).unwrap_or_else(|e| panic!("{e}"));
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "opngw infrastructure");
        let cert = params.self_signed(&key).unwrap_or_else(|e| panic!("{e}"));
        Self {
            ca_pem: cert.pem(),
            ca: rcgen::Issuer::new(params, key),
        }
    }

    /// A leaf with one URI SAN.
    fn leaf(&self, uri: &str) -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
        let key = rcgen::KeyPair::generate().unwrap_or_else(|e| panic!("{e}"));
        let mut params =
            rcgen::CertificateParams::new(Vec::<String>::new()).unwrap_or_else(|e| panic!("{e}"));
        params.subject_alt_names = vec![rcgen::SanType::URI(
            uri.try_into().unwrap_or_else(|e| panic!("{e:?}")),
        )];
        let cert = params
            .signed_by(&key, &self.ca)
            .unwrap_or_else(|e| panic!("{e}"));
        let private =
            PrivateKeyDer::try_from(key.serialize_der()).unwrap_or_else(|e| panic!("{e}"));
        (cert.der().clone(), private)
    }
}

impl Pki {
    /// A leaf with DNS names, as PEM certificate and key.
    fn named(&self, names: &[&str]) -> (String, String) {
        let key = rcgen::KeyPair::generate().unwrap_or_else(|e| panic!("{e}"));
        let params = rcgen::CertificateParams::new(
            names.iter().map(|n| (*n).to_owned()).collect::<Vec<_>>(),
        )
        .unwrap_or_else(|e| panic!("{e}"));
        let cert = params
            .signed_by(&key, &self.ca)
            .unwrap_or_else(|e| panic!("{e}"));
        (cert.pem(), key.serialize_pem())
    }

    /// A leaf with one URI SAN, as PEM certificate and key.
    fn leaf_pem(&self, uri: &str) -> (String, String) {
        let key = rcgen::KeyPair::generate().unwrap_or_else(|e| panic!("{e}"));
        let mut params =
            rcgen::CertificateParams::new(Vec::<String>::new()).unwrap_or_else(|e| panic!("{e}"));
        params.subject_alt_names = vec![rcgen::SanType::URI(
            uri.try_into().unwrap_or_else(|e| panic!("{e:?}")),
        )];
        let cert = params
            .signed_by(&key, &self.ca)
            .unwrap_or_else(|e| panic!("{e}"));
        (cert.pem(), key.serialize_pem())
    }
}

/// A component with `mtls` (ADR-0162 §3): TLS 1.3 with a certificate for `api`, client
/// certificates of the CA required, then the echo of [`echo`].
async fn tls_echo(pki: &Pki) -> String {
    use rustls_pki_types::pem::PemObject;
    let (cert, key) = pki.named(&["api"]);
    let chain = CertificateDer::pem_slice_iter(cert.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .unwrap_or_else(|e| panic!("{e}"));
    let key = PrivateKeyDer::from_pem_slice(key.as_bytes()).unwrap_or_else(|e| panic!("{e}"));
    let mut roots = rustls::RootCertStore::empty();
    for cert in CertificateDer::pem_slice_iter(pki.ca_pem.as_bytes()) {
        roots
            .add(cert.unwrap_or_else(|e| panic!("{e}")))
            .unwrap_or_else(|e| panic!("{e}"));
    }
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
        Arc::new(roots),
        provider.clone(),
    )
    .build()
    .unwrap_or_else(|e| panic!("{e}"));
    let mut config = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap_or_else(|e| panic!("{e}"))
        .with_client_cert_verifier(verifier)
        .with_single_cert(chain, key)
        .unwrap_or_else(|e| panic!("{e}"));
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    let address = listener
        .local_addr()
        .unwrap_or_else(|e| panic!("{e}"))
        .to_string();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(mut stream) = acceptor.accept(stream).await else {
                    return;
                };
                // The negotiated protocol, if any, after a `+`.
                let prefix = match stream.get_ref().1.alpn_protocol() {
                    Some(protocol) => format!("tls-echo+{}:", String::from_utf8_lossy(protocol)),
                    None => "tls-echo:".to_owned(),
                };
                let mut buffer = [0u8; 1024];
                while let Ok(n) = stream.read(&mut buffer).await {
                    if n == 0 {
                        break;
                    }
                    let mut out = prefix.as_bytes().to_vec();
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

/// A service binding to a component with `mtls`: the gateway speaks TLS to it with its target
/// client certificate and checks the component's name (ADR-0162 §3).
#[tokio::test]
async fn services_with_mtls_are_reached_over_tls_by_name() {
    let pki = Pki::new();
    let target = tls_echo(&pki).await;
    let route = |name: &str, tls_name: Option<&str>| BindingRoute {
        environment: ENVIRONMENT.into(),
        name: name.into(),
        kind: "service".into(),
        targets: vec![target.clone()],
        regional: Vec::new(),
        tls_name: tls_name.map(str::to_owned),
    };
    let upstream = Arc::new(crate::upstream::Upstream::new(1));
    upstream.set_trust(std::slice::from_ref(&pki.ca_pem));
    let (cert, key) = pki.leaf_pem("spiffe://opngw/gateway/g1");
    upstream
        .set_identity(&cert, &key)
        .unwrap_or_else(|e| panic!("{e}"));
    let (address, _stop) = listener_with(
        &pki,
        &[
            route("api", Some("api")),
            route("wrong", Some("web")),
            route("plain", None),
        ],
        upstream,
    )
    .await;
    let own = format!("spiffe://opngw/environment/{ENVIRONMENT}");
    assert_eq!(
        talk(&pki, address, Some(&own), "api").await,
        Ok(b"tls-echo:ping".to_vec())
    );
    // Another name than the certificate's: the gateway refuses the target.
    assert_eq!(
        talk(&pki, address, Some(&own), "wrong").await,
        Ok(Vec::new())
    );
    // Without `tls_name` the bytes pass unchanged, and the TLS target answers with an alert.
    let plain = talk(&pki, address, Some(&own), "plain").await;
    assert!(plain.is_ok_and(|answer| !answer.starts_with(b"tls-echo")));
    // HTTP/2 (ADR-0162 §4): the client's `h2` is asked of the component as well.
    assert_eq!(
        talk_with(&pki, address, Some(&own), "api", Some(b"h2")).await,
        Ok(b"tls-echo+h2:ping".to_vec())
    );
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

async fn listener(pki: &Pki, routes: &[BindingRoute]) -> (SocketAddr, watch::Sender<bool>) {
    listener_with(pki, routes, Arc::new(crate::upstream::Upstream::new(1))).await
}

async fn listener_with(
    pki: &Pki,
    routes: &[BindingRoute],
    upstream: Arc<crate::upstream::Upstream>,
) -> (SocketAddr, watch::Sender<bool>) {
    let (cert, key) = pki.leaf("spiffe://opngw/gateway/g1");
    let identity = Arc::new(NodeIdentity::default());
    identity.set(Arc::new(
        rustls::sign::CertifiedKey::from_der(
            vec![cert],
            key,
            &rustls::crypto::ring::default_provider(),
        )
        .unwrap_or_else(|e| panic!("{e}")),
    ));
    let peers = Arc::new(Peers::default());
    peers.set(Some(&NodeTrust {
        ca_pem: pki.ca_pem.clone(),
        edges: Vec::new(),
        gateways: vec!["g1".into()],
        endpoints: Vec::new(),
    }));
    let table = Arc::new(Routes::default());
    table.set(routes, None);
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    let address = listener.local_addr().unwrap_or_else(|e| panic!("{e}"));
    let (stop, stop_rx) = watch::channel(false);
    tokio::spawn(run(listener, table, identity, peers, upstream, stop_rx));
    (address, stop)
}

/// Connects with `identity` (a URI SAN, or none), names `binding`, sends `ping` and returns the
/// answer; an empty answer means the connection was closed.
async fn talk(
    pki: &Pki,
    address: SocketAddr,
    identity: Option<&str>,
    binding: &str,
) -> Result<Vec<u8>, String> {
    talk_with(pki, address, identity, binding, None).await
}

/// [`talk`] offering the application protocol `alpn`.
async fn talk_with(
    pki: &Pki,
    address: SocketAddr,
    identity: Option<&str>,
    binding: &str,
    alpn: Option<&[u8]>,
) -> Result<Vec<u8>, String> {
    let mut roots = rustls::RootCertStore::empty();
    for cert in rustls_pki_types::pem::PemObject::pem_slice_iter(pki.ca_pem.as_bytes()) {
        roots
            .add(cert.unwrap_or_else(|e| panic!("{e}")))
            .unwrap_or_else(|e| panic!("{e}"));
    }
    let builder = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap_or_else(|e| panic!("{e}"))
    .with_root_certificates(roots);
    let mut config = match identity {
        Some(uri) => {
            let (cert, key) = pki.leaf(uri);
            builder
                .with_client_auth_cert(vec![cert], key)
                .unwrap_or_else(|e| panic!("{e}"))
        }
        None => builder.with_no_client_auth(),
    };
    if let Some(protocol) = alpn {
        config.alpn_protocols = vec![protocol.to_vec()];
    }
    let stream = TcpStream::connect(address)
        .await
        .map_err(|e| e.to_string())?;
    let name = ServerName::try_from(format!("{binding}{BINDING_SNI_SUFFIX}"))
        .map_err(|e| e.to_string())?;
    // The gateway's certificate names no host; this test trusts the CA and skips the name check
    // by connecting with the name the leaf does not have: use a verifier-free path instead.
    let connector = tokio_rustls::TlsConnector::from(Arc::new(no_name_check(config)));
    let mut tls = connector
        .connect(name, stream)
        .await
        .map_err(|e| e.to_string())?;
    tls.write_all(b"ping").await.map_err(|e| e.to_string())?;
    let mut buffer = [0u8; 64];
    let n = tls.read(&mut buffer).await.unwrap_or(0);
    Ok(buffer[..n].to_vec())
}

/// The bindings proxy checks the gateway by node identity, not host name; tests accept any
/// server certificate.
fn no_name_check(mut config: rustls::ClientConfig) -> rustls::ClientConfig {
    #[derive(Debug)]
    struct Any;
    impl rustls::client::danger::ServerCertVerifier for Any {
        fn verify_server_cert(
            &self,
            _: &CertificateDer<'_>,
            _: &[CertificateDer<'_>],
            _: &ServerName<'_>,
            _: &[u8],
            _: rustls::pki_types::UnixTime,
        ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
            Ok(rustls::client::danger::ServerCertVerified::assertion())
        }
        fn verify_tls12_signature(
            &self,
            _: &[u8],
            _: &CertificateDer<'_>,
            _: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
        }
        fn verify_tls13_signature(
            &self,
            _: &[u8],
            _: &CertificateDer<'_>,
            _: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
        }
        fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
            rustls::crypto::ring::default_provider()
                .signature_verification_algorithms
                .supported_schemes()
        }
    }
    config.dangerous().set_certificate_verifier(Arc::new(Any));
    config
}

#[tokio::test]
async fn an_environment_reaches_exactly_its_bindings() {
    let pki = Pki::new();
    let upstream = echo().await;
    let (address, _stop) = listener(
        &pki,
        &[
            BindingRoute {
                environment: ENVIRONMENT.into(),
                name: "files".into(),
                kind: "bucket".into(),
                targets: vec![upstream.clone()],
                regional: Vec::new(),
                tls_name: None,
            },
            BindingRoute {
                environment: ENVIRONMENT.into(),
                name: "db".into(),
                kind: "postgres".into(),
                targets: Vec::new(),
                regional: Vec::new(),
                tls_name: None,
            },
        ],
    )
    .await;
    let own = format!("spiffe://opngw/environment/{ENVIRONMENT}");
    assert_eq!(
        talk(&pki, address, Some(&own), "files").await,
        Ok(b"echo:ping".to_vec())
    );
    // A binding the environment does not have, one whose database does not run, another
    // environment, a node identity and no client certificate: nothing passes.
    assert_eq!(
        talk(&pki, address, Some(&own), "cache").await,
        Ok(Vec::new())
    );
    assert_eq!(talk(&pki, address, Some(&own), "db").await, Ok(Vec::new()));
    let other = "spiffe://opngw/environment/0190aaaa-bbbb-7ccc-8ddd-ffffffffffff/production";
    assert_eq!(
        talk(&pki, address, Some(other), "files").await,
        Ok(Vec::new())
    );
    assert!(
        talk(&pki, address, Some("spiffe://opngw/gateway/g1"), "files")
            .await
            .is_ok_and(|a| a.is_empty())
    );
    assert!(
        talk(&pki, address, None, "files")
            .await
            .is_ok_and(|a| a.is_empty())
    );
    // A certificate of another CA with the right identity.
    let foreign = Pki::new();
    let mut forged = foreign;
    forged.ca_pem = pki.ca_pem.clone();
    assert!(
        talk(&forged, address, Some(&own), "files")
            .await
            .is_ok_and(|a| a.is_empty())
    );
}

#[test]
fn the_gateways_region_comes_first() {
    let route = BindingRoute {
        environment: ENVIRONMENT.into(),
        name: "db".into(),
        kind: "sqlite".into(),
        targets: vec!["database:9100".into(), "db-eu-1:9100".into()],
        regional: vec![
            opngw_core::snapshot::RegionalTargets {
                region: "eu".into(),
                targets: vec!["db-eu-1:9100".into(), "db-eu-2:9100".into()],
            },
            opngw_core::snapshot::RegionalTargets {
                region: "us".into(),
                targets: vec!["db-us-1:9100".into()],
            },
        ],
        tls_name: None,
    };
    let routes = Routes::default();
    routes.set(std::slice::from_ref(&route), Some(Arc::new("eu".into())));
    assert_eq!(
        routes.targets(&route),
        ["db-eu-1:9100", "db-eu-2:9100", "database:9100"]
    );
    routes.set(std::slice::from_ref(&route), Some(Arc::new("ap".into())));
    assert_eq!(routes.targets(&route), ["database:9100", "db-eu-1:9100"]);
    routes.set(std::slice::from_ref(&route), None);
    assert_eq!(routes.targets(&route), ["database:9100", "db-eu-1:9100"]);
}
