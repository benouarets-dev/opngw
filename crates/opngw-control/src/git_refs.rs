//! Resolving a branch of any Git repository to its commit over Git's smart HTTP protocol
//! (ADR-0054 addendum 2026-12-08): `GET <url>/info/refs?service=git-upload-pack` answers with the
//! repository's references as pkt-lines. The control plane has no `git` binary; GitHub
//! repositories are resolved through the REST API instead ([`crate::github::GitHub::commit`]).

use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Bytes;
use hyper::{Method, Request, StatusCode, Uri, header};
use hyper_rustls::HttpsConnectorBuilder;
use hyper_util::client::legacy::Client as HyperClient;
use hyper_util::rt::TokioExecutor;

const TIMEOUT: Duration = Duration::from_secs(20);
/// Repositories with many tags advertise a lot; more than this is refused.
const MAX_ADVERTISEMENT: usize = 16 * 1024 * 1024;
const MAX_REDIRECTS: usize = 3;

/// Whether `text` is a full commit id: 40 (SHA-1) or 64 (SHA-256) lowercase hex digits.
#[must_use]
pub fn is_commit(text: &str) -> bool {
    matches!(text.len(), 40 | 64)
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// The commit `reference` points at in a smart HTTP reference advertisement of
/// `git-upload-pack`: the branch `refs/heads/<reference>`, else the tag `refs/tags/<reference>`
/// (an annotated tag's commit when the advertisement peels it); `None` if neither exists.
///
/// # Errors
///
/// The body is not a reference advertisement.
pub fn parse_advertisement(body: &[u8], reference: &str) -> Result<Option<String>, String> {
    let malformed = || "the repository answered without a Git reference advertisement".to_owned();
    let mut rest = body;
    let mut refs: Vec<(String, String)> = Vec::new();
    let mut announced = false;
    while !rest.is_empty() {
        let length = rest
            .get(..4)
            .and_then(|h| std::str::from_utf8(h).ok())
            .and_then(|h| usize::from_str_radix(h, 16).ok())
            .ok_or_else(malformed)?;
        // 0000 flush, 0001 delimiter, 0002 response end: no payload.
        if length < 4 {
            rest = &rest[4..];
            continue;
        }
        let line = rest.get(4..length).ok_or_else(malformed)?;
        rest = &rest[length..];
        let line = line.strip_suffix(b"\n").unwrap_or(line);
        if line.starts_with(b"# service=") {
            announced = true;
            continue;
        }
        // The first reference carries the capabilities after a NUL.
        let line = line.split(|b| *b == 0).next().unwrap_or_default();
        let line = std::str::from_utf8(line).map_err(|_| malformed())?;
        let Some((sha, name)) = line.split_once(' ') else {
            return Err(malformed());
        };
        let sha = sha.to_ascii_lowercase();
        if !is_commit(&sha) {
            return Err(malformed());
        }
        refs.push((name.to_owned(), sha));
    }
    if !announced {
        return Err(malformed());
    }
    let find = |name: &str| {
        refs.iter()
            .find(|(n, _)| n == name)
            .map(|(_, sha)| sha.clone())
    };
    let branch = format!("refs/heads/{reference}");
    let tag = format!("refs/tags/{reference}");
    Ok(find(&branch)
        .or_else(|| find(&format!("{tag}^{{}}")))
        .or_else(|| find(&tag)))
}

/// How the control plane may reach a tenant's repository host.
#[derive(Debug, Clone, Default)]
pub struct Access {
    /// Private addresses too (labs); otherwise public ones only, every hop.
    pub allow_private: bool,
    /// CA certificates (PEM) trusted for repository hosts in addition to the web PKI: an
    /// installation's own GitLab or Gitea (`[hosting] repository_ca_file`).
    pub ca_pem: Option<String>,
}

impl Access {
    /// The TLS configuration: the web PKI plus [`Self::ca_pem`].
    ///
    /// # Errors
    ///
    /// The extra certificates are not valid PEM certificates.
    fn tls(&self) -> Result<rustls::ClientConfig, String> {
        use rustls_pki_types::pem::PemObject;
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        if let Some(pem) = &self.ca_pem {
            let mut added = 0;
            for cert in rustls_pki_types::CertificateDer::pem_slice_iter(pem.as_bytes()) {
                let cert = cert.map_err(|e| format!("repository_ca_file: {e}"))?;
                roots
                    .add(cert)
                    .map_err(|e| format!("repository_ca_file: {e}"))?;
                added += 1;
            }
            if added == 0 {
                return Err("repository_ca_file holds no certificate".into());
            }
        }
        rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())
        .map(|b| b.with_root_certificates(roots).with_no_client_auth())
    }
}

/// Resolves `reference` (a branch or tag) of the repository at `url` (`https://…`, with or without
/// `.git`) to its commit; `token` is sent as HTTP basic authentication (`x-access-token`), like
/// the runners' builds do. `None` if the reference does not exist.
///
/// # Errors
///
/// Network failures, refused access and unexpected answers. Errors never contain the token.
pub async fn resolve(
    url: &str,
    reference: &str,
    token: Option<&str>,
    access: &Access,
) -> Result<Option<String>, String> {
    let allow_private = access.allow_private;
    let connector = HttpsConnectorBuilder::new()
        .with_tls_config(access.tls()?)
        .https_or_http()
        .enable_http1()
        .build();
    let http: HyperClient<_, Full<Bytes>> =
        HyperClient::builder(TokioExecutor::new()).build(connector);
    let mut target: Uri = format!(
        "{}/info/refs?service=git-upload-pack",
        url.trim_end_matches('/')
    )
    .parse()
    .map_err(|_| "the repository URL is not valid".to_owned())?;
    let origin = target.authority().cloned();
    for _ in 0..=MAX_REDIRECTS {
        // A tenant names the URL: only public addresses, every hop (unless a lab allows private
        // ones).
        crate::stream::check_url(&target.to_string(), allow_private)
            .await
            .map_err(|e| format!("the repository is not reachable: {e}"))?;
        let mut request = Request::builder()
            .method(Method::GET)
            .uri(target.clone())
            .header(header::USER_AGENT, "git/2.45.0 (opngw)")
            .header(header::ACCEPT, "*/*");
        // Credentials only to the repository's own host.
        if let Some(token) = token.filter(|t| !t.is_empty())
            && target.authority() == origin.as_ref()
        {
            let basic =
                base64::engine::general_purpose::STANDARD.encode(format!("x-access-token:{token}"));
            request = request.header(header::AUTHORIZATION, format!("Basic {basic}"));
        }
        let request = request.body(Full::default()).map_err(|e| e.to_string())?;
        let response = tokio::time::timeout(TIMEOUT, http.request(request))
            .await
            .map_err(|_| "the repository did not answer in time".to_owned())?
            .map_err(|e| format!("repository: {e}"))?;
        let status = response.status();
        if status.is_redirection() {
            let location = response
                .headers()
                .get(header::LOCATION)
                .and_then(|v| v.to_str().ok())
                .ok_or_else(|| "the repository redirected without a location".to_owned())?;
            target = redirect(&target, location)?;
            continue;
        }
        match status {
            s if s.is_success() => {}
            StatusCode::NOT_FOUND => return Ok(None),
            StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => {
                return Err("the repository refused access (check the token)".into());
            }
            s => return Err(format!("the repository answered HTTP {}", s.as_u16())),
        }
        let body = Limited::new(response.into_body(), MAX_ADVERTISEMENT)
            .collect()
            .await
            .map_err(|e| format!("repository: {e}"))?
            .to_bytes();
        return parse_advertisement(&body, reference);
    }
    Err("the repository redirected too often".into())
}

/// The target of a redirect: absolute, or a path on the same host; never from HTTPS to HTTP.
fn redirect(from: &Uri, location: &str) -> Result<Uri, String> {
    let invalid = || "the repository redirected to an invalid location".to_owned();
    let to: Uri = location.parse().map_err(|_| invalid())?;
    let to = if to.scheme().is_some() {
        to
    } else {
        let mut parts = from.clone().into_parts();
        parts.path_and_query = to.path_and_query().cloned();
        Uri::from_parts(parts).map_err(|_| invalid())?
    };
    if from.scheme_str() == Some("https") && to.scheme_str() != Some("https") {
        return Err("the repository redirected from HTTPS to HTTP".into());
    }
    Ok(to)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A lab: private addresses allowed.
    fn lab() -> Access {
        Access {
            allow_private: true,
            ca_pem: None,
        }
    }

    /// A Git host over HTTPS with a certificate of its own CA (`localhost`, on loopback), and
    /// that CA's certificate.
    async fn https_git_host(sha: &'static str) -> (String, String) {
        let ca_key = rcgen::KeyPair::generate().unwrap();
        let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        ca_params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "lab git CA");
        let ca = ca_params.self_signed(&ca_key).unwrap();
        let issuer = rcgen::Issuer::new(ca_params, ca_key);
        let key = rcgen::KeyPair::generate().unwrap();
        let leaf = rcgen::CertificateParams::new(vec!["localhost".into()])
            .unwrap()
            .signed_by(&key, &issuer)
            .unwrap();
        let config = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![leaf.der().clone()],
            rustls_pki_types::PrivateKeyDer::Pkcs8(key.serialize_der().into()),
        )
        .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let body = advertisement(&[(sha, "refs/heads/main")]);
        tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            while let Ok((stream, _)) = listener.accept().await {
                let (acceptor, body) = (acceptor.clone(), body.clone());
                tokio::spawn(async move {
                    let Ok(mut tls) = acceptor.accept(stream).await else {
                        return;
                    };
                    let mut buffer = [0u8; 4096];
                    let _ = tls.read(&mut buffer).await;
                    let head = format!(
                        "HTTP/1.1 200 OK\r\ncontent-type: application/x-git-upload-pack-advertisement\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = tls.write_all(head.as_bytes()).await;
                    let _ = tls.write_all(&body).await;
                    let _ = tls.shutdown().await;
                });
            }
        });
        (format!("https://localhost:{port}/acme/shop.git"), ca.pem())
    }

    /// An installation's own Git host (GitLab, Gitea) with its own CA: trusted only with
    /// `repository_ca_file`.
    #[tokio::test]
    async fn an_own_ca_is_trusted_only_when_configured() {
        let sha = "abcdefabcdefabcdefabcdefabcdefabcdefabcd";
        let (url, ca) = https_git_host(sha).await;
        let refused = resolve(&url, "main", None, &lab()).await.unwrap_err();
        assert!(refused.contains("repository"), "{refused}");
        let trusted = Access {
            allow_private: true,
            ca_pem: Some(ca),
        };
        assert_eq!(
            resolve(&url, "main", None, &trusted).await.unwrap(),
            Some(sha.to_owned())
        );
        let broken = Access {
            allow_private: true,
            ca_pem: Some("not a certificate".into()),
        };
        let error = resolve(&url, "main", None, &broken).await.unwrap_err();
        assert!(error.contains("repository_ca_file"), "{error}");
    }

    fn pkt(line: &str) -> String {
        format!("{:04x}{line}", line.len() + 4)
    }

    fn advertisement(refs: &[(&str, &str)]) -> Vec<u8> {
        let mut body = pkt("# service=git-upload-pack\n");
        body.push_str("0000");
        for (i, (sha, name)) in refs.iter().enumerate() {
            if i == 0 {
                body.push_str(&pkt(&format!(
                    "{sha} {name}\0multi_ack thin-pack side-band symref=HEAD:refs/heads/main\n"
                )));
            } else {
                body.push_str(&pkt(&format!("{sha} {name}\n")));
            }
        }
        body.push_str("0000");
        body.into_bytes()
    }

    #[test]
    fn commits() {
        assert!(is_commit(&"a".repeat(40)));
        assert!(is_commit(&"0123456789abcdef".repeat(4)));
        assert!(!is_commit(&"A".repeat(40)));
        assert!(!is_commit("main"));
        assert!(!is_commit(&"a".repeat(39)));
    }

    #[test]
    fn branches_and_tags_resolve() {
        let (main, feature, tag, peeled) = (
            "1".repeat(40),
            "2".repeat(40),
            "3".repeat(40),
            "4".repeat(40),
        );
        let body = advertisement(&[
            (&main, "HEAD"),
            (&main, "refs/heads/main"),
            (&feature, "refs/heads/feature/login"),
            (&tag, "refs/tags/v1"),
            (&peeled, "refs/tags/v1^{}"),
        ]);
        assert_eq!(
            parse_advertisement(&body, "main").unwrap(),
            Some(main.clone())
        );
        assert_eq!(
            parse_advertisement(&body, "feature/login").unwrap(),
            Some(feature)
        );
        // An annotated tag resolves to its commit.
        assert_eq!(parse_advertisement(&body, "v1").unwrap(), Some(peeled));
        assert_eq!(parse_advertisement(&body, "develop").unwrap(), None);
        // A branch named like the end of another does not match it.
        assert_eq!(parse_advertisement(&body, "login").unwrap(), None);
    }

    #[test]
    fn an_empty_repository_has_no_branch() {
        let mut body = pkt("# service=git-upload-pack\n");
        body.push_str("0000");
        body.push_str(&pkt(&format!(
            "{} capabilities^{{}}\0report-status\n",
            "0".repeat(40)
        )));
        body.push_str("0000");
        assert_eq!(parse_advertisement(body.as_bytes(), "main").unwrap(), None);
    }

    #[test]
    fn other_answers_are_refused() {
        // A web page, a dumb HTTP listing, a truncated line.
        assert!(parse_advertisement(b"<!doctype html><html></html>", "main").is_err());
        let dumb = format!("{}\trefs/heads/main\n", "1".repeat(40));
        assert!(parse_advertisement(dumb.as_bytes(), "main").is_err());
        let mut truncated = pkt("# service=git-upload-pack\n");
        truncated.push_str("0000003f1111");
        assert!(parse_advertisement(truncated.as_bytes(), "main").is_err());
        // Refs without the service announcement.
        let bare = pkt(&format!("{} refs/heads/main\n", "1".repeat(40)));
        assert!(parse_advertisement(bare.as_bytes(), "main").is_err());
    }

    /// A Git host answering the reference advertisement of `/acme/shop.git` for the token
    /// `secret` only; `/old/shop.git` moved there.
    async fn git_host() -> String {
        use axum::extract::Query;
        use axum::http::HeaderMap;
        let body = advertisement(&[
            (&"1".repeat(40), "HEAD"),
            (&"1".repeat(40), "refs/heads/main"),
            (&"2".repeat(40), "refs/heads/develop"),
        ]);
        let app = axum::Router::new()
            .route(
                "/acme/shop.git/info/refs",
                axum::routing::get(
                    move |Query(query): Query<std::collections::HashMap<String, String>>,
                          headers: HeaderMap| {
                        let body = body.clone();
                        async move {
                            let basic = base64::engine::general_purpose::STANDARD
                                .encode("x-access-token:secret");
                            let authorized = headers
                                .get("authorization")
                                .is_some_and(|v| *v == *format!("Basic {basic}"));
                            if !authorized {
                                return (StatusCode::UNAUTHORIZED, Vec::new());
                            }
                            if query.get("service").map(String::as_str) != Some("git-upload-pack") {
                                return (StatusCode::BAD_REQUEST, Vec::new());
                            }
                            (StatusCode::OK, body)
                        }
                    },
                ),
            )
            .route(
                "/old/shop.git/info/refs",
                axum::routing::get(|| async {
                    (
                        StatusCode::MOVED_PERMANENTLY,
                        [(
                            header::LOCATION,
                            "/acme/shop.git/info/refs?service=git-upload-pack",
                        )],
                    )
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        format!("http://{addr}")
    }

    #[tokio::test]
    async fn branches_resolve_over_smart_http() {
        let host = git_host().await;
        let shop = format!("{host}/acme/shop.git");
        assert_eq!(
            resolve(&shop, "main", Some("secret"), &lab())
                .await
                .unwrap(),
            Some("1".repeat(40))
        );
        assert_eq!(
            resolve(&format!("{shop}/"), "develop", Some("secret"), &lab())
                .await
                .unwrap(),
            Some("2".repeat(40))
        );
        assert_eq!(
            resolve(&shop, "gone", Some("secret"), &lab())
                .await
                .unwrap(),
            None
        );
        // Redirected on the same host, with the token.
        assert_eq!(
            resolve(
                &format!("{host}/old/shop.git"),
                "main",
                Some("secret"),
                &lab()
            )
            .await
            .unwrap(),
            Some("1".repeat(40))
        );
        // Without the token: refused, and the error does not carry it.
        let refused = resolve(&shop, "main", Some("wrong"), &lab())
            .await
            .unwrap_err();
        assert!(refused.contains("refused access"), "{refused}");
        assert!(!refused.contains("wrong"));
        assert!(resolve(&shop, "main", None, &lab()).await.is_err());
        // A tenant's URL on a private address is refused unless the installation allows it.
        let private = resolve(&shop, "main", Some("secret"), &Access::default())
            .await
            .unwrap_err();
        assert!(private.contains("not a public address"), "{private}");
        assert_eq!(
            resolve(&format!("{host}/missing.git"), "main", None, &lab())
                .await
                .unwrap(),
            None
        );
    }

    #[test]
    fn redirects_stay_on_https() {
        let from: Uri = "https://git.example.com/acme/shop/info/refs?service=git-upload-pack"
            .parse()
            .unwrap();
        let to = redirect(&from, "/acme/shop.git/info/refs?service=git-upload-pack").unwrap();
        assert_eq!(
            to.to_string(),
            "https://git.example.com/acme/shop.git/info/refs?service=git-upload-pack"
        );
        assert!(redirect(&from, "http://git.example.com/x").is_err());
    }
}
