//! A small HTTPS client for the payment providers' APIs (form or JSON bodies, JSON answers).

use std::time::Duration;

use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Bytes;
use hyper::{Method, Request, header};
use hyper_rustls::{HttpsConnector, HttpsConnectorBuilder};
use hyper_util::client::legacy::Client as HyperClient;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;
use serde_json::Value;

const TIMEOUT: Duration = Duration::from_secs(20);
const MAX_RESPONSE: usize = 2 * 1024 * 1024;

/// Body of a provider call.
#[derive(Debug)]
pub enum Payload<'a> {
    None,
    /// `application/x-www-form-urlencoded` (Stripe).
    Form(&'a [(String, String)]),
    /// JSON (Mollie).
    Json(&'a Value),
}

/// HTTP(S) client shared by the providers.
#[derive(Debug, Clone)]
pub struct Client {
    http: HyperClient<HttpsConnector<HttpConnector>, Full<Bytes>>,
}

impl Default for Client {
    fn default() -> Self {
        let connector = HttpsConnectorBuilder::new()
            .with_webpki_roots()
            .https_or_http()
            .enable_http1()
            .build();
        Self {
            http: HyperClient::builder(TokioExecutor::new()).build(connector),
        }
    }
}

impl Client {
    /// Calls `url` with a bearer key; answers the JSON body of a 2xx response.
    ///
    /// # Errors
    ///
    /// Network failures, timeouts and non-2xx answers (with the provider's message).
    pub async fn call(
        &self,
        method: Method,
        url: &str,
        key: &str,
        payload: Payload<'_>,
        idempotency_key: Option<&str>,
    ) -> Result<Value, String> {
        let mut request = Request::builder()
            .method(method)
            .uri(url)
            .header(header::ACCEPT, "application/json")
            .header(header::USER_AGENT, "opngw")
            .header(header::AUTHORIZATION, format!("Bearer {key}"));
        if let Some(idempotency_key) = idempotency_key {
            request = request.header("idempotency-key", idempotency_key);
        }
        let body = match payload {
            Payload::None => Full::default(),
            Payload::Form(fields) => {
                request = request.header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
                let mut form = url::form_urlencoded::Serializer::new(String::new());
                for (name, value) in fields {
                    form.append_pair(name, value);
                }
                Full::from(form.finish())
            }
            Payload::Json(value) => {
                request = request.header(header::CONTENT_TYPE, "application/json");
                Full::from(value.to_string())
            }
        };
        let request = request.body(body).map_err(|e| e.to_string())?;
        let response = tokio::time::timeout(TIMEOUT, self.http.request(request))
            .await
            .map_err(|_| "the payment provider did not answer in time".to_owned())?
            .map_err(|e| format!("payment provider: {e}"))?;
        let status = response.status();
        let bytes = Limited::new(response.into_body(), MAX_RESPONSE)
            .collect()
            .await
            .map_err(|e| format!("payment provider: {e}"))?
            .to_bytes();
        let value: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        if status.is_success() {
            Ok(value)
        } else {
            // Stripe: {"error": {"message"}}; Mollie: {"detail"}.
            let message = value["error"]["message"]
                .as_str()
                .or_else(|| value["detail"].as_str())
                .unwrap_or("request failed");
            Err(format!(
                "payment provider answered HTTP {}: {message}",
                status.as_u16()
            ))
        }
    }
}
