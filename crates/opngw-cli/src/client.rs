//! Client of the management API, authenticated with a management token (ADR-0034) or the login
//! token of `opngw login` (ADR-0089).

use std::sync::Arc;
use std::time::Duration;

use http::{Method, Request, StatusCode, Uri, header};
use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use hyper_rustls::{HttpsConnector, HttpsConnectorBuilder};
use hyper_util::client::legacy::Client as HttpClient;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;
use rustls_pki_types::CertificateDer;
use rustls_pki_types::pem::PemObject;
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::Error;

/// Time a request may take, including the upload of a large document.
const TIMEOUT: Duration = Duration::from_secs(60);
/// Largest response accepted (an export carries the OpenAPI documents of all APIs).
const MAX_RESPONSE: usize = 32 * 1024 * 1024;

/// A connection to the management API of one installation.
pub struct Client {
    base: String,
    token: String,
    http: HttpClient<HttpsConnector<HttpConnector>, Full<Bytes>>,
}

impl std::fmt::Debug for Client {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Client")
            .field("base", &self.base)
            .finish_non_exhaustive()
    }
}

impl Client {
    /// A client for `url` (`https://…`, or `http://…` on a trusted network). The server
    /// certificate is checked against the public roots and, if given, the PEM file `ca_file`.
    ///
    /// # Errors
    ///
    /// Fails on an invalid URL or CA file.
    pub fn new(url: &str, token: &str, ca_file: Option<&str>) -> Result<Self, Error> {
        let base = url.trim_end_matches('/').to_owned();
        let uri: Uri = base
            .parse()
            .map_err(|_| Error::Usage(format!("invalid URL {url:?}")))?;
        if !matches!(uri.scheme_str(), Some("https" | "http")) || uri.host().is_none() {
            return Err(Error::Usage(format!(
                "the URL must start with https:// (or http://): {url:?}"
            )));
        }
        if !token.starts_with("opngw_pat_") && !token.starts_with("opngw_rt_") {
            return Err(Error::Usage(
                "OPNGW_TOKEN must be a management token (opngw_pat_…)".into(),
            ));
        }
        Ok(Self {
            base,
            token: token.to_owned(),
            http: http_client(ca_file)?,
        })
    }

    /// The server's address.
    #[must_use]
    pub fn base(&self) -> &str {
        &self.base
    }

    /// Sends a request to `/api/v1{path}` and decodes the JSON answer. The console passes
    /// `/api/v1/*` on to the control plane, so its address works as well as the API's.
    ///
    /// # Errors
    ///
    /// Fails when the server cannot be reached or answers with an error.
    pub async fn call<T: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        body: Option<&impl Serialize>,
    ) -> Result<T, Error> {
        let bytes = self.send(method, path, body).await?;
        let bytes = if bytes.is_empty() {
            Bytes::from_static(b"null")
        } else {
            bytes
        };
        serde_json::from_slice(&bytes)
            .map_err(|e| Error::Http(format!("unexpected answer from the server: {e}")))
    }

    /// Fetches `/api/v1{path}` as text (e.g. a JSON Lines export).
    ///
    /// # Errors
    ///
    /// Fails when the server cannot be reached, answers with an error or not with UTF-8.
    pub async fn text(&self, path: &str) -> Result<String, Error> {
        let bytes = self.send(Method::GET, path, None::<&()>).await?;
        String::from_utf8(bytes.to_vec())
            .map_err(|_| Error::Http("unexpected answer from the server: not UTF-8".into()))
    }

    /// Sends a request and returns the body of a successful answer.
    async fn send(
        &self,
        method: Method,
        path: &str,
        body: Option<&impl Serialize>,
    ) -> Result<Bytes, Error> {
        let body = match body {
            Some(b) => Bytes::from(serde_json::to_vec(b).map_err(|e| Error::Usage(e.to_string()))?),
            None => Bytes::new(),
        };
        let request = Request::builder()
            .method(method)
            .uri(format!("{}/api/v1{path}", self.base))
            .header(header::AUTHORIZATION, format!("Bearer {}", self.token))
            .header(header::ACCEPT, "application/json")
            .header(header::CONTENT_TYPE, "application/json")
            .header(
                header::USER_AGENT,
                format!("opngw-cli/{}", opngw_core::VERSION),
            )
            .body(Full::new(body))
            .map_err(|e| Error::Usage(e.to_string()))?;
        let exchange = async {
            let response = self
                .http
                .request(request)
                .await
                .map_err(|e| Error::Http(format!("{}: {e}", self.base)))?;
            let status = response.status();
            let bytes = http_body_util::Limited::new(response.into_body(), MAX_RESPONSE)
                .collect()
                .await
                .map_err(|e| Error::Http(e.to_string()))?
                .to_bytes();
            Ok::<_, Error>((status, bytes))
        };
        let (status, bytes) = tokio::time::timeout(TIMEOUT, exchange)
            .await
            .map_err(|_| Error::Http(format!("{}: no answer within 60 s", self.base)))??;
        if !status.is_success() {
            return Err(api_error(status, &bytes));
        }
        Ok(bytes)
    }
}

/// An HTTP client that trusts the public roots and, if given, the PEM file `ca_file`.
pub(crate) fn http_client(
    ca_file: Option<&str>,
) -> Result<HttpClient<HttpsConnector<HttpConnector>, Full<Bytes>>, Error> {
    let mut roots = rustls::RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };
    if let Some(path) = ca_file {
        let pem = std::fs::read(path).map_err(|e| Error::Io(path.into(), e))?;
        let mut found = false;
        for cert in CertificateDer::pem_slice_iter(&pem) {
            let cert = cert.map_err(|e| Error::Usage(format!("{path}: {e}")))?;
            roots
                .add(cert)
                .map_err(|e| Error::Usage(format!("{path}: {e}")))?;
            found = true;
        }
        if !found {
            return Err(Error::Usage(format!("{path}: no certificate")));
        }
    }
    let tls = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|e| Error::Usage(e.to_string()))?
    .with_root_certificates(roots)
    .with_no_client_auth();
    let connector = HttpsConnectorBuilder::new()
        .with_tls_config(tls)
        .https_or_http()
        .enable_http1()
        .build();
    Ok(HttpClient::builder(TokioExecutor::new()).build(connector))
}

/// The message of an error answer (`{"error": …, "message": …}`).
fn api_error(status: StatusCode, body: &[u8]) -> Error {
    #[derive(serde::Deserialize)]
    struct ErrorBody {
        message: String,
    }
    let message = serde_json::from_slice::<ErrorBody>(body).map_or_else(
        |_| String::from_utf8_lossy(body).trim().to_owned(),
        |b| b.message,
    );
    Error::Api(status, message)
}
