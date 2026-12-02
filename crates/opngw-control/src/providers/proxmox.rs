//! Read-only Proxmox VE catalog for platform configuration.

use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::{Method, Request, header};
use hyper_rustls::{HttpsConnector, HttpsConnectorBuilder};
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;
use serde_json::Value;

use super::{CatalogOption, ProviderCatalog, ProviderError, ProviderKind, ProviderRecord};

type Http = Client<HttpsConnector<HttpConnector>, Full<Bytes>>;

pub struct ProxmoxCatalogClient {
    http: Http,
    origin: String,
    authorization: String,
}

impl std::fmt::Debug for ProxmoxCatalogClient {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("ProxmoxCatalogClient { authorization: [redacted] }")
    }
}

impl ProxmoxCatalogClient {
    /// Opens a Proxmox provider record using the configured Vault.
    ///
    /// # Errors
    ///
    /// Returns a redacted provider error if the record or its secret is unusable.
    pub fn from_record(
        record: &ProviderRecord,
        secret: &crate::secrets::PlatformSecret,
        vault: &opngw_pki::vault::Vault,
    ) -> Result<Self, ProviderError> {
        if record.kind != ProviderKind::Proxmox || record.credentials_secret_id != Some(secret.id) {
            return Err(ProviderError::safe(
                "Proxmox provider credentials do not match",
            ));
        }
        let endpoint = record.settings["endpoint"]
            .as_str()
            .ok_or_else(|| ProviderError::safe("Proxmox HTTPS endpoint is missing"))?;
        let url = url::Url::parse(endpoint)
            .map_err(|_| ProviderError::safe("invalid Proxmox endpoint"))?;
        if url.scheme() != "https"
            || url.host_str().is_none()
            || !url.username().is_empty()
            || url.password().is_some()
            || url.path() != "/"
            || url.query().is_some()
            || url.fragment().is_some()
        {
            return Err(ProviderError::safe(
                "Proxmox endpoint must be an HTTPS origin without path or credentials",
            ));
        }
        let origin = url.origin().ascii_serialization();
        let approved = std::env::var("OPNGW_PROXMOX_CATALOG_ORIGINS")
            .unwrap_or_default()
            .split(',')
            .filter_map(|value| url::Url::parse(value.trim()).ok())
            .any(|allowed| {
                allowed.scheme() == "https"
                    && allowed.path() == "/"
                    && allowed.query().is_none()
                    && allowed.fragment().is_none()
                    && allowed.username().is_empty()
                    && allowed.password().is_none()
                    && allowed.origin().ascii_serialization() == origin
            });
        if !approved {
            return Err(ProviderError::safe(
                "Proxmox catalog origin is not approved by the platform operator",
            ));
        }
        let raw = crate::secrets::open(vault, secret)
            .map_err(|_| ProviderError::safe("cannot open Proxmox API secret"))?;
        let credentials: Value = serde_json::from_slice(&raw)
            .map_err(|_| ProviderError::safe("invalid Proxmox API secret format"))?;
        let token_id = credentials["api_token_id"]
            .as_str()
            .filter(|value| !value.is_empty() && !value.contains(['\r', '\n', '=']))
            .ok_or_else(|| ProviderError::safe("Proxmox API token ID is missing"))?;
        let token_secret = credentials["api_token_secret"]
            .as_str()
            .filter(|value| !value.is_empty() && !value.contains(['\r', '\n']))
            .ok_or_else(|| ProviderError::safe("Proxmox API token secret is missing"))?;
        let connector = HttpsConnectorBuilder::new()
            .with_webpki_roots()
            .https_only()
            .enable_http1()
            .build();
        Ok(Self {
            http: Client::builder(TokioExecutor::new()).build(connector),
            origin,
            authorization: format!("PVEAPIToken={token_id}={token_secret}"),
        })
    }

    async fn get(&self, path: &str) -> Result<Vec<Value>, ProviderError> {
        let request = Request::builder()
            .method(Method::GET)
            .uri(format!("{}/api2/json{path}", self.origin))
            .header(header::AUTHORIZATION, &self.authorization)
            .header(header::ACCEPT, "application/json")
            .body(Full::default())
            .map_err(|_| ProviderError::safe("invalid Proxmox catalog request"))?;
        let response = tokio::time::timeout(Duration::from_secs(10), self.http.request(request))
            .await
            .map_err(|_| ProviderError::safe("Proxmox catalog request timed out"))?
            .map_err(|_| ProviderError::safe("cannot connect to Proxmox over trusted HTTPS"))?;
        if !response.status().is_success() {
            return Err(ProviderError::safe(format!(
                "Proxmox catalog returned HTTP {}",
                response.status()
            )));
        }
        let bytes = Limited::new(response.into_body(), 1024 * 1024)
            .collect()
            .await
            .map_err(|_| ProviderError::safe("Proxmox catalog response was invalid or too large"))?
            .to_bytes();
        let value: Value = serde_json::from_slice(&bytes)
            .map_err(|_| ProviderError::safe("Proxmox catalog returned invalid JSON"))?;
        value["data"]
            .as_array()
            .cloned()
            .ok_or_else(|| ProviderError::safe("Proxmox catalog returned invalid data"))
    }

    /// Reads a bounded catalog for the platform provider form.
    ///
    /// # Errors
    ///
    /// Returns a redacted provider error if a request fails or the answer is invalid.
    pub async fn catalog(&self) -> Result<ProviderCatalog, ProviderError> {
        let mut catalog = ProviderCatalog::default();
        for node in self.get("/nodes").await? {
            if let Some(name) = node["node"].as_str() {
                catalog.nodes.push(CatalogOption {
                    value: name.to_owned(),
                    label: name.to_owned(),
                });
            }
        }
        for storage in self.get("/storage").await? {
            if let Some(name) = storage["storage"].as_str()
                && storage["content"]
                    .as_str()
                    .is_some_and(|content| content.split(',').any(|part| part == "images"))
            {
                catalog.storages.push(CatalogOption {
                    value: name.to_owned(),
                    label: name.to_owned(),
                });
            }
        }
        Ok(catalog)
    }
}
