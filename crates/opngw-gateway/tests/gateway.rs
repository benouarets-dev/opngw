//! End-to-end tests of the M1 outcome: a gateway forwards `/auth` and `/users` to different
//! targets over TLS 1.3, with health checks, limits and header sanitization.

// Test helpers abort on setup errors; that is the desired behavior in tests.
// End-to-end scenarios read best as one sequence, even when long.
#![allow(clippy::unwrap_used, clippy::too_many_lines)]

use std::convert::Infallible;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::{TokioExecutor, TokioIo};
use opngw_core::config::GatewayConfig;
use opngw_proxy::Server;
use rustls::pki_types::{CertificateDer, ServerName};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio_rustls::TlsConnector;

/// A target that answers `<name> <path>` plus selected request headers, and `/healthz` with 200
/// unless it is marked down.
struct Upstream {
    addr: SocketAddr,
    down: Arc<AtomicBool>,
}

async fn upstream(name: &'static str) -> Upstream {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let down = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&down);
    tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            let flag = Arc::clone(&flag);
            tokio::spawn(async move {
                let svc = hyper::service::service_fn(move |req: Request<Incoming>| {
                    let down = flag.load(Ordering::Relaxed);
                    async move {
                        let status = if down {
                            StatusCode::INTERNAL_SERVER_ERROR
                        } else {
                            StatusCode::OK
                        };
                        let header = |n: &str| {
                            req.headers()
                                .get(n)
                                .and_then(|v| v.to_str().ok())
                                .unwrap_or("-")
                                .to_owned()
                        };
                        let body = format!(
                            "{name} {}\nhost={} xff={} proto={} identity={} rid={} apikey={}",
                            req.uri(),
                            header("host"),
                            header("x-forwarded-for"),
                            header("x-forwarded-proto"),
                            header("x-opngw-identity"),
                            header("x-request-id"),
                            header("x-api-key"),
                        );
                        let mut response = Response::new(Full::new(Bytes::from(body)));
                        *response.status_mut() = status;
                        Ok::<_, Infallible>(response)
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });
    Upstream { addr, down }
}

/// Secret part of the test API keys `opngw_live_testkey01_<secret>` / `…weakkey01…`.
const API_KEY_SECRET: &str = "secret_part-123";

struct Gateway {
    addr: SocketAddr,
    admin: SocketAddr,
    root: CertificateDer<'static>,
    _shutdown: oneshot::Sender<()>,
}

fn temp_dir() -> PathBuf {
    let dir = std::env::temp_dir().join(format!("opngw-test-{}", uuid_like()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn uuid_like() -> String {
    use std::sync::atomic::AtomicU64;
    static N: AtomicU64 = AtomicU64::new(0);
    format!(
        "{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    )
}

async fn gateway(auth: &Upstream, users: &Upstream, extra: &str) -> Gateway {
    gateway_with(auth, users, "", extra).await
}

/// `listener` is added to `[listener]`, `extra` to `[limits]`.
async fn gateway_with(auth: &Upstream, users: &Upstream, listener: &str, extra: &str) -> Gateway {
    gateway_with_routes(auth, users, listener, extra, "").await
}

async fn gateway_with_routes(
    auth: &Upstream,
    users: &Upstream,
    listener: &str,
    extra: &str,
    routes: &str,
) -> Gateway {
    let dir = temp_dir();
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    std::fs::write(dir.join("cert.pem"), cert.cert.pem()).unwrap();
    std::fs::write(dir.join("key.pem"), cert.signing_key.serialize_pem()).unwrap();
    let toml = format!(
        r#"
        [listener]
        address = "127.0.0.1:0"
        tls = {{ cert = "{dir}/cert.pem", key = "{dir}/key.pem" }}
        {listener}

        [admin]
        address = "127.0.0.1:0"

        [limits]
        max_body_bytes = 1024
        {extra}

        [[pool]]
        name = "auth"
        targets = ["{auth}"]
        health_check = {{ interval_ms = 50, timeout_ms = 200, unhealthy_threshold = 2, healthy_threshold = 2, probation_ms = 200 }}

        [[pool]]
        name = "users"
        targets = ["{users}"]

        [[route]]
        prefix = "/auth"
        pool = "auth"
        strip_prefix = true
        access = {{ public = true }}

        [[route]]
        prefix = "/users"
        pool = "users"
        access = {{ public = true }}

        [[route]]
        prefix = "/private"
        pool = "users"
        access = {{ api_key = {{ scopes = ["users:read"] }} }}

        {routes}

        [[api_key]]
        id = "testkey01"
        sha256 = "{key_hash}"
        scopes = ["users:read"]

        [[api_key]]
        id = "weakkey01"
        sha256 = "{key_hash}"
        scopes = []
        "#,
        key_hash = opngw_proxy::auth::sha256_hex(API_KEY_SECRET.as_bytes()),
        dir = dir.display(),
        auth = auth.addr,
        users = users.addr,
    );
    let config = GatewayConfig::from_toml(&toml).unwrap();
    let server = Server::bind(&config).await.unwrap();
    let (addr, admin) = (server.local_addr().unwrap(), server.admin_addr().unwrap());
    let (tx, rx) = oneshot::channel();
    tokio::spawn(server.run(async {
        let _ = rx.await;
    }));
    Gateway {
        addr,
        admin,
        root: cert.cert.der().clone(),
        _shutdown: tx,
    }
}

#[derive(Clone, Copy)]
enum Proto {
    H1,
    H2,
}

async fn tls_connect(
    gw: &Gateway,
    proto: Proto,
    versions: &[&'static rustls::SupportedProtocolVersion],
) -> std::io::Result<tokio_rustls::client::TlsStream<TcpStream>> {
    let stream = TcpStream::connect(gw.addr).await?;
    tls_over(gw, proto, versions, stream).await
}

async fn tls_over(
    gw: &Gateway,
    proto: Proto,
    versions: &[&'static rustls::SupportedProtocolVersion],
    stream: TcpStream,
) -> std::io::Result<tokio_rustls::client::TlsStream<TcpStream>> {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(gw.root.clone()).unwrap();
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut config = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(versions)
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![match proto {
        Proto::H1 => b"http/1.1".to_vec(),
        Proto::H2 => b"h2".to_vec(),
    }];
    TlsConnector::from(Arc::new(config))
        .connect(ServerName::try_from("localhost").unwrap(), stream)
        .await
}

async fn send(gw: &Gateway, proto: Proto, request: Request<Full<Bytes>>) -> (StatusCode, String) {
    let tls = tls_connect(gw, proto, &[&rustls::version::TLS13])
        .await
        .unwrap();
    send_over(tls, proto, request).await
}

async fn send_over(
    tls: tokio_rustls::client::TlsStream<TcpStream>,
    proto: Proto,
    request: Request<Full<Bytes>>,
) -> (StatusCode, String) {
    let io = TokioIo::new(tls);
    let response = match proto {
        Proto::H1 => {
            let (mut sender, conn) = hyper::client::conn::http1::handshake(io).await.unwrap();
            tokio::spawn(conn);
            sender.send_request(request).await.unwrap()
        }
        Proto::H2 => {
            let (mut sender, conn) =
                hyper::client::conn::http2::handshake(TokioExecutor::new(), io)
                    .await
                    .unwrap();
            tokio::spawn(conn);
            sender.send_request(request).await.unwrap()
        }
    };
    let status = response.status();
    assert!(response.headers().contains_key("x-request-id"));
    let body = response.into_body().collect().await.unwrap().to_bytes();
    (status, String::from_utf8_lossy(&body).into_owned())
}

fn get(proto: Proto, path: &str) -> Request<Full<Bytes>> {
    let builder = match proto {
        Proto::H1 => Request::get(path).header("host", "localhost"),
        Proto::H2 => Request::get(format!("https://localhost{path}")),
    };
    builder.body(Full::default()).unwrap()
}

#[tokio::test]
async fn routes_auth_and_users_to_different_targets() {
    let (auth, users) = (upstream("auth").await, upstream("users").await);
    let gw = gateway(&auth, &users, "").await;
    for proto in [Proto::H1, Proto::H2] {
        let (status, body) = send(&gw, proto, get(proto, "/auth/login?next=1")).await;
        assert_eq!(status, StatusCode::OK);
        assert!(body.starts_with("auth /login?next=1"), "{body}");

        let (status, body) = send(&gw, proto, get(proto, "/users/42")).await;
        assert_eq!(status, StatusCode::OK);
        assert!(body.starts_with("users /users/42"), "{body}");
        assert!(body.contains("host=localhost"), "{body}");
    }
}

#[tokio::test]
async fn imported_crs_rules_apply_per_route() {
    let (auth, users) = (upstream("auth").await, upstream("users").await);
    let gw = gateway_with_routes(
        &auth,
        &users,
        "",
        "",
        r#"
        [[route]]
        prefix = "/block"
        pool = "users"
        access = { public = true }
        [route.crs]
        mode = "block"
        paranoia = 2
        threshold = 3
        rules = '''SecRule REQUEST_HEADERS:X-Example "@streq demo" "id:901,phase:1,severity:WARNING,tag:'paranoia-level/2'"'''

        [[route]]
        prefix = "/monitor"
        pool = "users"
        access = { public = true }
        [route.crs]
        rules = 'SecRule REQUEST_HEADERS:X-Example "@streq demo" "id:901,phase:1,severity:CRITICAL"'
        "#,
    )
    .await;
    for (path, sample_header, expected) in [
        ("/block", false, StatusCode::OK),
        ("/block", true, StatusCode::FORBIDDEN),
        ("/monitor", true, StatusCode::OK),
        ("/users", true, StatusCode::OK),
    ] {
        let mut request = get(Proto::H1, path);
        if sample_header {
            request
                .headers_mut()
                .insert("x-example", hyper::header::HeaderValue::from_static("demo"));
        }
        assert_eq!(send(&gw, Proto::H1, request).await.0, expected, "{path}");
    }
}

#[tokio::test]
async fn sanitizes_forwarding_headers() {
    let (auth, users) = (upstream("auth").await, upstream("users").await);
    let gw = gateway(&auth, &users, "").await;
    let request = Request::get("/users/1")
        .header("host", "localhost")
        .header("x-opngw-identity", "forged")
        .header("x-forwarded-for", "6.6.6.6")
        .header("x-request-id", "client-chosen")
        .body(Full::default())
        .unwrap();
    let (_, body) = send(&gw, Proto::H1, request).await;
    assert!(body.contains("identity=-"), "{body}");
    assert!(body.contains("xff=127.0.0.1"), "{body}");
    assert!(body.contains("proto=https"), "{body}");
    assert!(!body.contains("rid=client-chosen"), "{body}");
}

#[tokio::test]
async fn rejects_unknown_routes_unsafe_paths_and_large_bodies() {
    let (auth, users) = (upstream("auth").await, upstream("users").await);
    let gw = gateway(&auth, &users, "").await;

    let (status, body) = send(&gw, Proto::H1, get(Proto::H1, "/orders")).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert!(body.contains(r#""error":"no_route""#), "{body}");

    let (status, _) = send(&gw, Proto::H1, get(Proto::H1, "/users/%2e%2e/auth")).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let large = Request::post("/users")
        .header("host", "localhost")
        .body(Full::new(Bytes::from(vec![b'x'; 2048])))
        .unwrap();
    let (status, _) = send(&gw, Proto::H1, large).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
}

/// A component whose isolate host is starting again keeps its route with an empty pool: `503`
/// with `Retry-After: 2`, never `404` for a route that exists (opngw ADR-0086 addendum
/// 2026-12-08).
#[tokio::test]
async fn a_restarting_pool_answers_503_with_retry_after() {
    let (auth, users) = (upstream("auth").await, upstream("users").await);
    let routes = r#"
        [[pool]]
        name = "web"
        targets = []
        restarting = true

        [[route]]
        prefix = "/web"
        pool = "web"
        access = { public = true }
    "#;
    let gw = gateway_with_routes(&auth, &users, "", "", routes).await;
    let (status, headers) = send_headers(&gw, get(Proto::H1, "/web/")).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(headers[hyper::header::RETRY_AFTER], "2");
    let (status, body) = send(&gw, Proto::H1, get(Proto::H1, "/web/")).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(body.contains(r#""error":"no_healthy_target""#), "{body}");
}

/// A target that answers 200 after `delay`, to keep requests in flight.
async fn slow_upstream(delay: Duration) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                let svc = hyper::service::service_fn(move |_req: Request<Incoming>| async move {
                    tokio::time::sleep(delay).await;
                    Ok::<_, Infallible>(Response::new(Full::new(Bytes::from_static(b"ok"))))
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });
    addr
}

/// The pools of the isolates of one isolate host share its limit of requests in flight
/// (`ISOLATE_HOST_MAX_IN_FLIGHT`): beyond it `503 isolate_host_busy` with `Retry-After: 1`, counted
/// in `opngw_isolate_host_refused_total` (opngw ADR-0086 addendum 2026-12-08).
#[tokio::test]
async fn an_isolate_host_takes_a_limited_number_of_requests_in_flight() {
    let (auth, users) = (upstream("auth").await, upstream("users").await);
    let slow = slow_upstream(Duration::from_millis(1500)).await;
    let routes = format!(
        r#"
        [[pool]]
        name = "iso-a"
        targets = ["{slow}"]
        isolate_host = "runner-1/t1"

        [[pool]]
        name = "iso-b"
        targets = ["{slow}"]
        isolate_host = "runner-1/t1"

        [[route]]
        prefix = "/iso-a"
        pool = "iso-a"
        access = {{ public = true }}

        [[route]]
        prefix = "/iso-b"
        pool = "iso-b"
        access = {{ public = true }}
    "#
    );
    let gw = gateway_with_routes(&auth, &users, "", "", &routes).await;
    let limit = opngw_core::config::ISOLATE_HOST_MAX_IN_FLIGHT as usize;
    let total = limit + 44;
    let mut tasks = Vec::new();
    for connection in 0..3 {
        let tls = tls_connect(&gw, Proto::H2, &[&rustls::version::TLS13])
            .await
            .unwrap();
        let (sender, conn) =
            hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls))
                .await
                .unwrap();
        tokio::spawn(conn);
        for i in (connection..total).step_by(3) {
            let mut sender = sender.clone();
            let path = if i % 2 == 0 { "/iso-a/" } else { "/iso-b/" };
            tasks.push(tokio::spawn(async move {
                let response = sender.send_request(get(Proto::H2, path)).await.unwrap();
                let status = response.status();
                let retry_after = response
                    .headers()
                    .get(hyper::header::RETRY_AFTER)
                    .map(|v| v.to_str().unwrap().to_owned());
                let body = response.into_body().collect().await.unwrap().to_bytes();
                (
                    status,
                    retry_after,
                    String::from_utf8_lossy(&body).into_owned(),
                )
            }));
        }
    }
    let (mut ok, mut busy) = (0, 0);
    for task in tasks {
        let (status, retry_after, body) = task.await.unwrap();
        match status {
            StatusCode::OK => ok += 1,
            StatusCode::SERVICE_UNAVAILABLE => {
                assert!(body.contains(r#""error":"isolate_host_busy""#), "{body}");
                assert_eq!(retry_after.as_deref(), Some("1"));
                busy += 1;
            }
            other => panic!("{other}: {body}"),
        }
    }
    assert_eq!((ok, busy), (limit, total - limit));

    // Done: the host takes requests again.
    let (status, _) = send(&gw, Proto::H1, get(Proto::H1, "/iso-a/")).await;
    assert_eq!(status, StatusCode::OK);

    let stream = TcpStream::connect(gw.admin).await.unwrap();
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .unwrap();
    tokio::spawn(conn);
    let request = Request::get("/metrics")
        .header("host", "admin")
        .body(Full::<Bytes>::default())
        .unwrap();
    let text = sender
        .send_request(request)
        .await
        .unwrap()
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes();
    let text = String::from_utf8_lossy(&text);
    let refused: u64 = text
        .lines()
        .filter(|l| l.starts_with("opngw_isolate_host_refused_total{"))
        .filter_map(|l| l.rsplit(' ').next()?.parse::<u64>().ok())
        .sum();
    assert_eq!(refused, 44, "{text}");
}

/// Routes without a tenant (platform routes such as the object storage) may accept larger bodies
/// than the node's limit; tenant routes never do (ADR-0062).
#[tokio::test]
async fn only_routes_without_a_tenant_exceed_the_body_limit() {
    let (auth, users) = (upstream("auth").await, upstream("users").await);
    let routes = r#"
        [[route]]
        prefix = "/uploads"
        pool = "users"
        access = { public = true }
        max_body_bytes = 4096

        [[route]]
        prefix = "/tenant-uploads"
        pool = "users"
        access = { public = true }
        tenant = "t1"
        max_body_bytes = 4096
    "#;
    let gw = gateway_with_routes(&auth, &users, "", "", routes).await;
    let post = |path: &'static str| {
        Request::post(path)
            .header("host", "localhost")
            .body(Full::new(Bytes::from(vec![b'x'; 2048])))
            .unwrap()
    };
    assert_eq!(
        send(&gw, Proto::H1, post("/uploads")).await.0,
        StatusCode::OK
    );
    assert_eq!(
        send(&gw, Proto::H1, post("/tenant-uploads")).await.0,
        StatusCode::PAYLOAD_TOO_LARGE
    );
}

/// The object storage behind a route without a tenant (as the platform route `s3.<domain>`):
/// the signed `Host` arrives unchanged and uploads may exceed the node's body limit (ADR-0062).
#[tokio::test]
async fn object_storage_works_through_the_gateway() {
    use opngw_storage::sigv4::{self, Signer};
    use opngw_storage::{AccessKey, Bucket, Storage};

    let dir = temp_dir();
    let storage = Storage::open(&dir.join("s3")).await.unwrap();
    let tenant = uuid::Uuid::from_u128(1);
    storage
        .sync(
            vec![Bucket {
                id: uuid::Uuid::from_u128(2),
                name: "media".into(),
                tenant,
                key: [3; 32],
                chunk_key: [4; 32],
                chunks: true,
            }],
            vec![AccessKey {
                id: "OGWTEST".into(),
                secret: "test-secret".into(),
                tenant,
                buckets: Vec::new(),
                write: true,
            }],
        )
        .await
        .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let s3 = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, opngw_storage::s3::router(storage))
            .await
            .unwrap();
    });
    let (auth, users) = (upstream("auth").await, upstream("users").await);
    let routes = format!(
        r#"
        [[pool]]
        name = "s3"
        targets = ["{s3}"]

        [[route]]
        prefix = "/media"
        pool = "s3"
        access = {{ public = true }}
        max_body_bytes = 65536
        "#
    );
    let gw = gateway_with_routes(&auth, &users, "", "", &routes).await;
    let signed = |method: hyper::Method, body: &[u8]| {
        let now = sigv4::format_datetime(time::OffsetDateTime::now_utc());
        let payload =
            opngw_storage::hex(ring::digest::digest(&ring::digest::SHA256, body).as_ref());
        let mut headers = hyper::HeaderMap::new();
        headers.insert("host", "localhost".parse().unwrap());
        headers.insert("x-amz-content-sha256", payload.parse().unwrap());
        headers.insert("x-amz-date", now.parse().unwrap());
        let authorization = Signer::new("test-secret", &now, "auto").authorization(
            "OGWTEST",
            &sigv4::Request {
                method: &method,
                path: "/media/photo.jpg",
                query: "",
                headers: &headers,
            },
            "host;x-amz-content-sha256;x-amz-date",
        );
        let mut request = Request::builder().method(method).uri("/media/photo.jpg");
        for (name, value) in &headers {
            request = request.header(name, value);
        }
        request
            .header("authorization", authorization)
            .body(Full::new(Bytes::copy_from_slice(body)))
            .unwrap()
    };
    // Larger than the node's limit of 1024 bytes.
    let photo = vec![7u8; 3000];
    let (status, body) = send(&gw, Proto::H1, signed(hyper::Method::PUT, &photo)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body) = send(&gw, Proto::H1, signed(hyper::Method::GET, b"")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body.as_bytes(), photo.as_slice());
    let _ = std::fs::remove_dir_all(dir);
}

/// Body without a known length, so that no `Content-Length` is sent (chunked / HTTP/2 DATA frames).
struct Chunks(Vec<Bytes>);

impl hyper::body::Body for Chunks {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<hyper::body::Frame<Bytes>, Infallible>>> {
        std::task::Poll::Ready(self.0.pop().map(|c| Ok(hyper::body::Frame::data(c))))
    }
}

#[tokio::test]
async fn limits_streamed_bodies_without_content_length() {
    let (auth, users) = (upstream("auth").await, upstream("users").await);
    let gw = gateway(&auth, &users, "").await;
    for proto in [Proto::H1, Proto::H2] {
        let tls = tls_connect(&gw, proto, &[&rustls::version::TLS13])
            .await
            .unwrap();
        let chunks = Chunks(vec![Bytes::from(vec![b'x'; 800]); 3]);
        let request = match proto {
            Proto::H1 => Request::post("/users").header("host", "localhost"),
            Proto::H2 => Request::post("https://localhost/users"),
        }
        .body(chunks)
        .unwrap();
        let io = TokioIo::new(tls);
        let status = match proto {
            Proto::H1 => {
                let (mut sender, conn) = hyper::client::conn::http1::handshake(io).await.unwrap();
                tokio::spawn(conn);
                sender.send_request(request).await.unwrap().status()
            }
            Proto::H2 => {
                let (mut sender, conn) =
                    hyper::client::conn::http2::handshake(TokioExecutor::new(), io)
                        .await
                        .unwrap();
                tokio::spawn(conn);
                sender.send_request(request).await.unwrap().status()
            }
        };
        assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    }
}

#[tokio::test]
async fn health_checks_remove_and_restore_targets() {
    let (auth, users) = (upstream("auth").await, upstream("users").await);
    let gw = gateway(&auth, &users, "").await;

    auth.down.store(true, Ordering::Relaxed);
    tokio::time::sleep(Duration::from_millis(400)).await;
    let (status, body) = send(&gw, Proto::H1, get(Proto::H1, "/auth/x")).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");

    auth.down.store(false, Ordering::Relaxed);
    // 2 successes (≈100 ms) + 200 ms probation + margin
    tokio::time::sleep(Duration::from_millis(700)).await;
    let (status, _) = send(&gw, Proto::H1, get(Proto::H1, "/auth/x")).await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn rejects_tls_12_by_default() {
    let (auth, users) = (upstream("auth").await, upstream("users").await);
    let gw = gateway(&auth, &users, "").await;
    assert!(
        tls_connect(&gw, Proto::H1, &[&rustls::version::TLS12])
            .await
            .is_err()
    );
}

#[tokio::test]
async fn exposes_metrics() {
    let (auth, users) = (upstream("auth").await, upstream("users").await);
    let gw = gateway(&auth, &users, "").await;
    send(&gw, Proto::H1, get(Proto::H1, "/users/1")).await;

    let stream = TcpStream::connect(gw.admin).await.unwrap();
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .unwrap();
    tokio::spawn(conn);
    let request = Request::get("/metrics")
        .header("host", "admin")
        .body(Full::<Bytes>::default())
        .unwrap();
    let response = sender.send_request(request).await.unwrap();
    let text = response.into_body().collect().await.unwrap().to_bytes();
    let text = String::from_utf8_lossy(&text);
    assert!(
        text.contains(r#"opngw_requests_total{route="*/users",status="200"} 1"#),
        "{text}"
    );
    assert!(text.contains("opngw_target_healthy"), "{text}");
}

fn with_key(path: &str, key: Option<&str>) -> Request<Full<Bytes>> {
    let mut builder = Request::get(path).header("host", "localhost");
    if let Some(key) = key {
        builder = builder.header("x-api-key", key);
    }
    builder.body(Full::default()).unwrap()
}

#[tokio::test]
async fn api_keys_protect_routes_and_targets_get_a_verifiable_identity() {
    let (auth, users) = (upstream("auth").await, upstream("users").await);
    let gw = gateway(&auth, &users, "").await;
    let key = format!("opngw_live_testkey01_{API_KEY_SECRET}");

    let (status, body) = send(&gw, Proto::H1, with_key("/private/x", None)).await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "default-deny without credentials: {body}"
    );
    let wrong = format!("opngw_live_testkey01_{API_KEY_SECRET}x");
    assert_eq!(
        send(&gw, Proto::H1, with_key("/private/x", Some(&wrong)))
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );
    let weak = format!("opngw_live_weakkey01_{API_KEY_SECRET}");
    assert_eq!(
        send(&gw, Proto::H1, with_key("/private/x", Some(&weak)))
            .await
            .0,
        StatusCode::FORBIDDEN
    );

    let (status, body) = send(&gw, Proto::H1, with_key("/private/x", Some(&key))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(
        body.contains("apikey=-"),
        "the key is not forwarded: {body}"
    );
    let token = body
        .split("identity=")
        .nth(1)
        .unwrap()
        .split(' ')
        .next()
        .unwrap()
        .to_owned();
    assert_ne!(token, "-", "identity header present");

    // Public routes carry no identity.
    let (_, body) = send(&gw, Proto::H1, get(Proto::H1, "/users/1")).await;
    assert!(body.contains("identity=-"), "{body}");

    // The target verifies the identity token against the gateway's JWKS.
    let (status, jwks) = send(
        &gw,
        Proto::H1,
        get(Proto::H1, "/.well-known/opngw/jwks.json"),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    // Exactly what a target does: verify with the reference verifier against the JWKS.
    let set: opngw_identity::jwt::JwkSet = serde_json::from_str(&jwks).unwrap();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let identity = opngw_identity::verify(&token, &set, "users", now).unwrap();
    assert_eq!(identity.subject, "key:testkey01");
    assert_eq!(identity.auth_method, "api_key");
    assert_eq!(identity.scopes, ["users:read"]);
    assert_eq!(
        opngw_identity::verify(&token, &set, "auth", now),
        Err(opngw_identity::VerifyError::Invalid),
        "a token for pool users is useless at pool auth"
    );
}

#[tokio::test]
async fn forged_identity_headers_are_replaced() {
    let (auth, users) = (upstream("auth").await, upstream("users").await);
    let gw = gateway(&auth, &users, "").await;
    let key = format!("opngw_live_testkey01_{API_KEY_SECRET}");
    let request = Request::get("/private/x")
        .header("host", "localhost")
        .header("x-api-key", &key)
        .header("x-opngw-identity", "forged")
        .body(Full::default())
        .unwrap();
    let (_, body) = send(&gw, Proto::H1, request).await;
    assert!(!body.contains("identity=forged"), "{body}");
}

/// Sends over HTTP/1.1 and returns status and headers.
async fn send_headers(
    gw: &Gateway,
    request: Request<Full<Bytes>>,
) -> (StatusCode, hyper::HeaderMap) {
    let tls = tls_connect(gw, Proto::H1, &[&rustls::version::TLS13])
        .await
        .unwrap();
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
        .await
        .unwrap();
    tokio::spawn(conn);
    let response = sender.send_request(request).await.unwrap();
    (response.status(), response.headers().clone())
}

#[tokio::test]
async fn rate_limits_per_address_and_per_credential() {
    let (auth, users) = (upstream("auth").await, upstream("users").await);
    let routes = r#"
        [[route]]
        prefix = "/limited"
        pool = "users"
        access = { public = true }
        rate_limits = [{ key = "ip", requests = 3, window_seconds = 60 }]

        [[route]]
        prefix = "/metered"
        pool = "users"
        access = { api_key = { scopes = [] } }
        rate_limits = [{ key = "credential", requests = 2, window_seconds = 60 }]
    "#;
    let gw = gateway(&auth, &users, routes).await;

    // Address limit: 3 per minute, remaining counts down, then 429 with Retry-After.
    for remaining in [2, 1, 0] {
        let (status, headers) = send_headers(&gw, get(Proto::H1, "/limited/x")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(headers["ratelimit-policy"], r#""ip";q=3;w=60"#);
        let state = headers["ratelimit"].to_str().unwrap();
        assert!(
            state.starts_with(&format!(r#""ip";r={remaining};t="#)),
            "{state}"
        );
    }
    let (status, headers) = send_headers(&gw, get(Proto::H1, "/limited/x")).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    let retry: u32 = headers["retry-after"].to_str().unwrap().parse().unwrap();
    assert!((1..=60).contains(&retry));
    let (_, body) = send(&gw, Proto::H1, get(Proto::H1, "/limited/x")).await;
    assert!(body.contains(r#""error":"rate_limited""#), "{body}");
    // Other routes are not affected.
    let (status, _) = send(&gw, Proto::H1, get(Proto::H1, "/users/x")).await;
    assert_eq!(status, StatusCode::OK);

    // Credential limit: each API key has its own budget.
    let (a, b) = (
        format!("opngw_live_testkey01_{API_KEY_SECRET}"),
        format!("opngw_live_weakkey01_{API_KEY_SECRET}"),
    );
    for _ in 0..2 {
        let (status, _) = send(&gw, Proto::H1, with_key("/metered/x", Some(&a))).await;
        assert_eq!(status, StatusCode::OK);
    }
    let (status, _) = send(&gw, Proto::H1, with_key("/metered/x", Some(&a))).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    let (status, _) = send(&gw, Proto::H1, with_key("/metered/x", Some(&b))).await;
    assert_eq!(status, StatusCode::OK, "another key has its own budget");

    // Rejections are counted per route and key.
    let tcp = TcpStream::connect(gw.admin).await.unwrap();
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
        .await
        .unwrap();
    tokio::spawn(conn);
    let request = Request::get("/metrics")
        .header("host", "admin")
        .body(Full::<Bytes>::default())
        .unwrap();
    let body = sender
        .send_request(request)
        .await
        .unwrap()
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes();
    let metrics = String::from_utf8_lossy(&body);
    assert!(
        metrics.contains(r#"opngw_rate_limited_total{route="*/limited",key="ip"} 2"#),
        "{metrics}"
    );
    assert!(metrics.contains(r#"opngw_rate_limited_total{route="*/metered",key="credential"} 1"#));
}

#[tokio::test]
async fn limits_concurrent_connections_per_client() {
    let (auth, users) = (upstream("auth").await, upstream("users").await);
    let gw = gateway(&auth, &users, "max_connections_per_ip = 2").await;
    let tls13 = [&rustls::version::TLS13];
    let first = tls_connect(&gw, Proto::H1, &tls13).await.unwrap();
    let _second = tls_connect(&gw, Proto::H1, &tls13).await.unwrap();
    assert!(
        tls_connect(&gw, Proto::H1, &tls13).await.is_err(),
        "third connection from the same address is closed"
    );
    // A closed connection frees its slot.
    drop(first);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while tls_connect(&gw, Proto::H1, &tls13).await.is_err() {
        assert!(std::time::Instant::now() < deadline, "slot not freed");
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
}

fn forwarded_get(xff: &str) -> Request<Full<Bytes>> {
    Request::get("/users/1")
        .header("host", "localhost")
        .header("x-forwarded-for", xff)
        .body(Full::default())
        .unwrap()
}

#[tokio::test]
async fn takes_client_addresses_from_trusted_proxies() {
    let (auth, users) = (upstream("auth").await, upstream("users").await);
    // Without trusted proxies the header of the client is replaced.
    let gw = gateway(&auth, &users, "").await;
    let (_, body) = send(&gw, Proto::H1, forwarded_get("203.0.113.7")).await;
    assert!(body.contains("xff=127.0.0.1"), "{body}");

    let gw = gateway_with(
        &auth,
        &users,
        r#"trusted_proxies = ["127.0.0.0/8"]"#,
        "max_connections_per_ip = 1",
    )
    .await;
    let (_, body) = send(&gw, Proto::H1, forwarded_get("6.6.6.6, 203.0.113.7")).await;
    assert!(body.contains("xff=203.0.113.7"), "{body}");
    // The balancer's connections do not count against one client.
    let tls13 = [&rustls::version::TLS13];
    let _first = tls_connect(&gw, Proto::H1, &tls13).await.unwrap();
    let second = tls_connect(&gw, Proto::H1, &tls13).await.unwrap();
    let (status, _) = send_over(second, Proto::H1, forwarded_get("203.0.113.8")).await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn reads_the_proxy_protocol_from_balancers() {
    use tokio::io::AsyncWriteExt;
    let (auth, users) = (upstream("auth").await, upstream("users").await);
    let gw = gateway_with(&auth, &users, r#"proxy_protocol = ["127.0.0.1"]"#, "").await;
    let tls13 = [&rustls::version::TLS13];

    let mut stream = TcpStream::connect(gw.addr).await.unwrap();
    let mut header = b"\r\n\r\n\0\r\nQUIT\n\x21\x11\x00\x0c".to_vec();
    header.extend_from_slice(&[203, 0, 113, 9, 127, 0, 0, 1, 0xc3, 0x50, 0x01, 0xbb]);
    stream.write_all(&header).await.unwrap();
    let tls = tls_over(&gw, Proto::H2, &tls13, stream).await.unwrap();
    let (status, body) = send_over(tls, Proto::H2, get(Proto::H2, "/users/1")).await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("xff=203.0.113.9"), "{body}");

    // From a balancer network the header is mandatory.
    assert!(tls_connect(&gw, Proto::H1, &tls13).await.is_err());
}
