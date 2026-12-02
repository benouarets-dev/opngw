//! The internal registry: forwarding of docker CLI requests (streamed) and the reads of the
//! console (catalog, tags, manifests, deletion).

use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode, header};
use base64::Engine;
use http_body_util::{BodyExt, Limited};
use hyper::body::Incoming;
use hyper_rustls::{HttpsConnector, HttpsConnectorBuilder};
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;
use rustls_pki_types::CertificateDer;
use rustls_pki_types::pem::PemObject;
use serde::Deserialize;
use uuid::Uuid;

use crate::config::RegistryConfig;

/// Media types of manifests the console reads (image indexes and images, OCI and Docker).
pub(super) const MANIFEST_TYPES: &str = "application/vnd.oci.image.index.v1+json, \
     application/vnd.docker.distribution.manifest.list.v2+json, \
     application/vnd.oci.image.manifest.v1+json, \
     application/vnd.docker.distribution.manifest.v2+json";
/// Largest catalog, tag list, manifest or image configuration the console reads.
const MAX_DOCUMENT: usize = 8 * 1024 * 1024;
/// Time a read of the console may take.
const READ_TIMEOUT: Duration = Duration::from_secs(30);
/// Repositories listed per organization at most.
const MAX_REPOSITORIES: usize = 10_000;

/// Why a read of the internal registry failed.
#[derive(Debug, thiserror::Error)]
pub enum UpstreamError {
    /// The repository or manifest does not exist.
    #[error("not found")]
    NotFound,
    /// The registry cannot be reached or answered unexpectedly.
    #[error("internal registry: {0}")]
    Failed(String),
}

/// Client of the internal registry with its login.
pub(super) struct Upstream {
    base: String,
    authorization: Option<HeaderValue>,
    http: Client<HttpsConnector<HttpConnector>, Body>,
}

impl Upstream {
    pub(super) fn new(config: &RegistryConfig) -> Result<Self, String> {
        let mut roots = rustls::RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        };
        if let Some(path) = &config.upstream_ca {
            let pem = std::fs::read(path)
                .map_err(|e| format!("registry.upstream_ca {}: {e}", path.display()))?;
            for cert in CertificateDer::pem_slice_iter(&pem) {
                let cert = cert.map_err(|e| format!("registry.upstream_ca: {e}"))?;
                roots
                    .add(cert)
                    .map_err(|e| format!("registry.upstream_ca: {e}"))?;
            }
        }
        let tls = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_root_certificates(roots)
        .with_no_client_auth();
        let connector = HttpsConnectorBuilder::new()
            .with_tls_config(tls)
            .https_or_http()
            .enable_http1()
            .build();
        let authorization = config
            .upstream_password()?
            .map(|password| {
                let basic = base64::engine::general_purpose::STANDARD
                    .encode(format!("{}:{password}", config.upstream_username));
                HeaderValue::from_str(&format!("Basic {basic}"))
            })
            .transpose()
            .map_err(|e| e.to_string())?;
        Ok(Self {
            base: config.upstream.as_str().trim_end_matches('/').to_owned(),
            authorization,
            http: Client::builder(TokioExecutor::new()).build(connector),
        })
    }

    /// Sends a request to `path_and_query` (starting with `/v2/`) with the registry's login; the
    /// bodies stream in both directions.
    pub(super) async fn send(
        &self,
        method: Method,
        path_and_query: &str,
        headers: HeaderMap,
        body: Body,
    ) -> Result<Response<Incoming>, String> {
        let mut request = Request::builder()
            .method(method)
            .uri(format!("{}{path_and_query}", self.base))
            .body(body)
            .map_err(|e| e.to_string())?;
        *request.headers_mut() = headers;
        if let Some(authorization) = &self.authorization {
            request
                .headers_mut()
                .insert(header::AUTHORIZATION, authorization.clone());
        }
        self.http.request(request).await.map_err(|e| e.to_string())
    }

    /// Reads a small document (JSON) with a timeout; 404 is [`UpstreamError::NotFound`].
    async fn read(
        &self,
        method: Method,
        path_and_query: &str,
        accept: Option<&'static str>,
    ) -> Result<(HeaderMap, bytes::Bytes), UpstreamError> {
        let mut headers = HeaderMap::new();
        if let Some(accept) = accept {
            headers.insert(header::ACCEPT, HeaderValue::from_static(accept));
        }
        let exchange = async {
            let response = self
                .send(method, path_and_query, headers, Body::empty())
                .await
                .map_err(UpstreamError::Failed)?;
            let status = response.status();
            let (parts, body) = response.into_parts();
            let body = Limited::new(body, MAX_DOCUMENT)
                .collect()
                .await
                .map_err(|e| UpstreamError::Failed(e.to_string()))?
                .to_bytes();
            match status {
                s if s.is_success() => Ok((parts.headers, body)),
                StatusCode::NOT_FOUND => Err(UpstreamError::NotFound),
                s => Err(UpstreamError::Failed(format!("HTTP {}", s.as_u16()))),
            }
        };
        tokio::time::timeout(READ_TIMEOUT, exchange)
            .await
            .map_err(|_| UpstreamError::Failed("no answer within 30 s".into()))?
    }

    fn json<T: serde::de::DeserializeOwned>(body: &[u8]) -> Result<T, UpstreamError> {
        serde_json::from_slice(body).map_err(|e| UpstreamError::Failed(e.to_string()))
    }

    /// Paths of the organization's repositories, sorted. The catalog is sorted, so the listing
    /// starts right after the organization's prefix and stops behind it.
    pub(super) async fn repositories(&self, org: Uuid) -> Result<Vec<String>, UpstreamError> {
        #[derive(Deserialize)]
        struct Catalog {
            #[serde(default)]
            repositories: Vec<String>,
        }
        let prefix = super::internal_name(org, "");
        let mut last = prefix.clone();
        let mut paths = Vec::new();
        loop {
            let query = url::form_urlencoded::Serializer::new(String::new())
                .append_pair("n", "1000")
                .append_pair("last", &last)
                .finish();
            let (_, body) = self
                .read(Method::GET, &format!("/v2/_catalog?{query}"), None)
                .await?;
            let page: Catalog = Self::json(&body)?;
            let Some(next) = page.repositories.last().cloned() else {
                break;
            };
            let mut done = false;
            for name in page.repositories {
                match super::internal_path(org, &name) {
                    Some(path) => paths.push(path.to_owned()),
                    None if name.starts_with(&prefix) => {}
                    None => done = true,
                }
            }
            if done || paths.len() >= MAX_REPOSITORIES || next <= last {
                break;
            }
            last = next;
        }
        paths.truncate(MAX_REPOSITORIES);
        Ok(paths)
    }

    /// Tags of a repository, sorted.
    pub(super) async fn tags(&self, internal: &str) -> Result<Vec<String>, UpstreamError> {
        #[derive(Deserialize)]
        struct Tags {
            tags: Option<Vec<String>>,
        }
        let (_, body) = self
            .read(Method::GET, &format!("/v2/{internal}/tags/list"), None)
            .await?;
        let mut tags = Self::json::<Tags>(&body)?.tags.unwrap_or_default();
        tags.sort();
        Ok(tags)
    }

    /// The manifest a reference (tag or digest) points to, with its size and creation time.
    pub(super) async fn manifest(
        &self,
        internal: &str,
        reference: &str,
    ) -> Result<Manifest, UpstreamError> {
        #[derive(Deserialize)]
        struct Descriptor {
            #[serde(default)]
            size: u64,
            #[serde(default)]
            digest: String,
            platform: Option<Platform>,
        }
        #[derive(Deserialize)]
        struct Platform {
            os: String,
            architecture: String,
            variant: Option<String>,
        }
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct Document {
            media_type: Option<String>,
            config: Option<Descriptor>,
            #[serde(default)]
            layers: Vec<Descriptor>,
            #[serde(default)]
            manifests: Vec<Descriptor>,
        }
        #[derive(Deserialize)]
        struct Config {
            created: Option<String>,
        }
        let (headers, body) = self
            .read(
                Method::GET,
                &format!("/v2/{internal}/manifests/{reference}"),
                Some(MANIFEST_TYPES),
            )
            .await?;
        let document: Document = Self::json(&body)?;
        let media_type = document.media_type.clone().or_else(|| {
            headers
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned)
        });
        let digest = headers
            .get("docker-content-digest")
            .and_then(|v| v.to_str().ok())
            .map_or_else(|| sha256(&body), str::to_owned);
        let mut manifest = Manifest {
            digest,
            media_type,
            size: None,
            created: None,
            platforms: document
                .manifests
                .iter()
                .filter_map(|m| m.platform.as_ref())
                .filter(|p| p.os != "unknown")
                .map(|p| match &p.variant {
                    Some(v) => format!("{}/{}/{v}", p.os, p.architecture),
                    None => format!("{}/{}", p.os, p.architecture),
                })
                .collect(),
        };
        if let Some(config) = document.config {
            manifest.size = Some(
                config.size
                    + document.layers.iter().map(|l| l.size).sum::<u64>()
                    + body.len() as u64,
            );
            // The creation time is in the image configuration; an artifact may have none.
            if let Ok((_, blob)) = self
                .read(
                    Method::GET,
                    &format!("/v2/{internal}/blobs/{}", config.digest),
                    None,
                )
                .await
            {
                manifest.created = serde_json::from_slice::<Config>(&blob)
                    .ok()
                    .and_then(|c| c.created);
            }
        } else if !document.manifests.is_empty() {
            manifest.size = Some(document.manifests.iter().map(|m| m.size).sum::<u64>());
        }
        Ok(manifest)
    }

    /// Deletes a manifest by digest.
    pub(super) async fn delete(&self, internal: &str, digest: &str) -> Result<(), UpstreamError> {
        self.read(
            Method::DELETE,
            &format!("/v2/{internal}/manifests/{digest}"),
            None,
        )
        .await
        .map(|_| ())
    }
}

/// `sha256:<hex>` of a document (when the registry sends no digest header).
fn sha256(body: &[u8]) -> String {
    use std::fmt::Write as _;
    let digest = ring::digest::digest(&ring::digest::SHA256, body);
    digest
        .as_ref()
        .iter()
        .fold(String::from("sha256:"), |mut text, b| {
            let _ = write!(text, "{b:02x}");
            text
        })
}

/// A manifest of a repository.
#[derive(Debug, Clone)]
pub struct Manifest {
    /// `sha256:…`.
    pub digest: String,
    /// Media type (image, image index).
    pub media_type: Option<String>,
    /// Bytes of an image (manifest, configuration and layers), or of the manifests an index
    /// lists (without their layers).
    pub size: Option<u64>,
    /// Creation time from the image configuration.
    pub created: Option<String>,
    /// Platforms of an index, e.g. `linux/amd64`.
    pub platforms: Vec<String>,
}

impl super::Registry {
    /// Paths of the organization's repositories, sorted.
    ///
    /// # Errors
    ///
    /// Fails if the internal registry cannot be read.
    pub async fn repositories(&self, org: Uuid) -> Result<Vec<String>, UpstreamError> {
        self.upstream.repositories(org).await
    }

    /// Tags of a repository of the organization, sorted.
    ///
    /// # Errors
    ///
    /// [`UpstreamError::NotFound`] for an unknown repository.
    pub async fn tags(&self, org: Uuid, path: &str) -> Result<Vec<String>, UpstreamError> {
        self.upstream.tags(&super::internal_name(org, path)).await
    }

    /// The manifest of a tag or digest.
    ///
    /// # Errors
    ///
    /// [`UpstreamError::NotFound`] for an unknown repository or reference.
    pub async fn manifest(
        &self,
        org: Uuid,
        path: &str,
        reference: &str,
    ) -> Result<Manifest, UpstreamError> {
        self.upstream
            .manifest(&super::internal_name(org, path), reference)
            .await
    }

    /// Deletes a manifest (and with it every tag pointing to it).
    ///
    /// # Errors
    ///
    /// [`UpstreamError::NotFound`] for an unknown repository or digest.
    pub async fn delete_manifest(
        &self,
        org: Uuid,
        path: &str,
        digest: &str,
    ) -> Result<(), UpstreamError> {
        self.upstream
            .delete(&super::internal_name(org, path), digest)
            .await
    }
}
