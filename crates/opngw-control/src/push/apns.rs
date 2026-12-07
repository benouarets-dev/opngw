//! APNs over HTTP/2 with a token-based provider JWT (ES256, refreshed every 50 minutes).

use std::sync::Mutex;
use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::{Request, header};
use hyper_rustls::{HttpsConnector, HttpsConnectorBuilder};
use hyper_util::client::legacy::Client as HyperClient;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;
use ring::rand::SystemRandom;
use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair};
use rustls_pki_types::PrivatePkcs8KeyDer;
use rustls_pki_types::pem::PemObject;

use super::{Delivery, PAYLOAD};
use crate::config::ApnsConfig;

const PRODUCTION: &str = "https://api.push.apple.com";
const SANDBOX: &str = "https://api.sandbox.push.apple.com";
/// Apple accepts a provider token for an hour and refuses refreshing more than every 20 minutes.
const TOKEN_LIFETIME: Duration = Duration::from_mins(50);
const TIMEOUT: Duration = Duration::from_secs(15);

/// A sender to APNs.
pub struct Apns {
    config: ApnsConfig,
    rng: SystemRandom,
    token: Mutex<Option<(String, Instant)>>,
    http: HyperClient<HttpsConnector<HttpConnector>, Full<Bytes>>,
}

impl std::fmt::Debug for Apns {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never the key or the provider token.
        f.debug_struct("Apns")
            .field("key_id", &self.config.key_id)
            .field("topics", &self.config.topics)
            .finish_non_exhaustive()
    }
}

impl Apns {
    /// A sender with `[push.apns]`; the key is read when the first push goes out.
    #[must_use]
    pub fn new(config: ApnsConfig) -> Self {
        let connector = HttpsConnectorBuilder::new()
            .with_webpki_roots()
            .https_or_http()
            .enable_http2()
            .build();
        Self {
            config,
            rng: SystemRandom::new(),
            token: Mutex::new(None),
            http: HyperClient::builder(TokioExecutor::new())
                .http2_only(true)
                .build(connector),
        }
    }

    /// Whether devices may register with this bundle id.
    #[must_use]
    pub fn allows_topic(&self, topic: &str) -> bool {
        self.config.topics.iter().any(|t| t == topic)
    }

    /// The configured topics.
    #[must_use]
    pub fn topics(&self) -> &[String] {
        &self.config.topics
    }

    /// The provider token, signed anew when it is older than 50 minutes.
    fn provider_token(&self) -> Result<String, String> {
        #[allow(clippy::unwrap_used)] // a poisoned lock means a panic elsewhere already
        let mut cached = self.token.lock().unwrap();
        if let Some((token, at)) = cached.as_ref()
            && at.elapsed() < TOKEN_LIFETIME
        {
            return Ok(token.clone());
        }
        let path = &self.config.key_file;
        // The error names the file, never its content.
        let der = PrivatePkcs8KeyDer::from_pem_file(path).map_err(|_| {
            format!(
                "push.apns.key_file {}: not a PKCS#8 PEM key",
                path.display()
            )
        })?;
        let key = EcdsaKeyPair::from_pkcs8(
            &ECDSA_P256_SHA256_FIXED_SIGNING,
            der.secret_pkcs8_der(),
            &self.rng,
        )
        .map_err(|_| format!("push.apns.key_file {}: not a P-256 key", path.display()))?;
        let header = serde_json::json!({ "alg": "ES256", "kid": self.config.key_id });
        let claims = serde_json::json!({
            "iss": self.config.team_id,
            "iat": crate::clock::now().unix_timestamp(),
        });
        let input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(header.to_string()),
            URL_SAFE_NO_PAD.encode(claims.to_string())
        );
        let signature = key
            .sign(&self.rng, input.as_bytes())
            .map_err(|_| "cannot sign the APNs provider token".to_owned())?;
        let token = format!("{input}.{}", URL_SAFE_NO_PAD.encode(signature.as_ref()));
        *cached = Some((token.clone(), Instant::now()));
        Ok(token)
    }

    fn forget_token(&self) {
        #[allow(clippy::unwrap_used)]
        self.token.lock().unwrap().take();
    }

    /// Sends the content-free alert to a device.
    ///
    /// # Errors
    ///
    /// Fails if the key cannot be used or APNs refuses for another reason than a gone device.
    pub async fn send(
        &self,
        device: &str,
        environment: Option<&str>,
        topic: &str,
    ) -> Result<Delivery, String> {
        self.send_payload(
            device,
            environment,
            topic,
            "alert",
            Bytes::from_static(PAYLOAD.as_bytes()),
        )
        .await
    }

    /// Sends `payload` with `push_type` (`alert`, or `liveactivity` to the topic
    /// `<bundle>.push-type.liveactivity`).
    ///
    /// # Errors
    ///
    /// Fails if the key cannot be used or APNs refuses for another reason than a gone device.
    pub async fn send_payload(
        &self,
        device: &str,
        environment: Option<&str>,
        topic: &str,
        push_type: &str,
        payload: Bytes,
    ) -> Result<Delivery, String> {
        if device.is_empty() || !device.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Ok(Delivery::Gone);
        }
        let base = match &self.config.endpoint {
            Some(url) => url.as_str().trim_end_matches('/').to_owned(),
            None if environment == Some("sandbox") => SANDBOX.to_owned(),
            None => PRODUCTION.to_owned(),
        };
        let request = Request::post(format!("{base}/3/device/{device}"))
            .header(
                header::AUTHORIZATION,
                format!("bearer {}", self.provider_token()?),
            )
            .header("apns-topic", topic)
            .header("apns-push-type", push_type)
            .header("apns-priority", "10")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Full::new(payload))
            .map_err(|e| e.to_string())?;
        let (status, bytes) = tokio::time::timeout(TIMEOUT, async {
            let response = self
                .http
                .request(request)
                .await
                .map_err(|e| e.to_string())?;
            let status = response.status();
            let bytes = Limited::new(response.into_body(), 64 * 1024)
                .collect()
                .await
                .map_err(|e| e.to_string())?
                .to_bytes();
            Ok::<_, String>((status, bytes))
        })
        .await
        .map_err(|_| "APNs did not answer in time".to_owned())??;
        if status.is_success() {
            return Ok(Delivery::Delivered);
        }
        let reason = serde_json::from_slice::<serde_json::Value>(&bytes)
            .ok()
            .and_then(|v| v["reason"].as_str().map(str::to_owned))
            .unwrap_or_default();
        match (status.as_u16(), reason.as_str()) {
            (410, _) | (400, "BadDeviceToken") => Ok(Delivery::Gone),
            (403, "ExpiredProviderToken" | "InvalidProviderToken") => {
                self.forget_token();
                Err(format!("APNs {status}: {reason}"))
            }
            _ => Err(format!("APNs {status}: {reason}")),
        }
    }
}
