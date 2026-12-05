//! Stream's webhook (ADR-0131 §4): when a video becomes ready or fails, the tenant's
//! `notificationUrl` receives the video as JSON, signed like Cloudflare's:
//! `Webhook-Signature: time=<unix>,sig1=<hex HMAC-SHA256 of "<time>.<body>" with the secret>`.

use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;
use uuid::Uuid;

use super::Video;
use crate::api::AppState;

/// An HTTP(S) client for webhooks and uploads by URL.
pub type HttpClient = Client<hyper_rustls::HttpsConnector<HttpConnector>, Full<Bytes>>;

/// A client with the web PKI's roots, HTTP/1.1.
#[must_use]
pub fn http_client() -> HttpClient {
    let connector = hyper_rustls::HttpsConnectorBuilder::new()
        .with_webpki_roots()
        .https_or_http()
        .enable_http1()
        .build();
    Client::builder(TokioExecutor::new()).build(connector)
}

/// Context of the sealed secret.
#[must_use]
pub fn secret_context(tenant: Uuid) -> String {
    format!("stream-webhook:{tenant}")
}

/// `time=<time>,sig1=<hex>` for a body.
#[must_use]
pub fn signature(secret: &str, time: i64, body: &[u8]) -> String {
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, secret.as_bytes());
    let mut source = format!("{time}.").into_bytes();
    source.extend_from_slice(body);
    let tag = ring::hmac::sign(&key, &source);
    let hex = tag.as_ref().iter().fold(String::new(), |mut out, b| {
        use std::fmt::Write;
        let _ = write!(out, "{b:02x}");
        out
    });
    format!("time={time},sig1={hex}")
}

/// Notifies the tenant's webhook about `video` in the background (three attempts).
pub fn notify(state: std::sync::Arc<AppState>, video: Video) {
    tokio::spawn(async move {
        if let Err(e) = deliver(&state, &video).await {
            tracing::warn!(video = %video.uid, error = %e, "stream webhook not delivered");
        }
    });
}

async fn deliver(state: &AppState, video: &Video) -> Result<(), String> {
    let db = super::db(state).map_err(|e| e.to_string())?;
    let Some(hook) = db.webhook(video.tenant).await.map_err(|e| e.to_string())? else {
        return Ok(());
    };
    let vault = state.vault.as_deref().ok_or("no vault")?;
    let secret = vault
        .open(&secret_context(video.tenant), &hook.sealed_secret)
        .ok()
        .and_then(|s| String::from_utf8(s).ok())
        .ok_or("the webhook secret cannot be opened")?;
    let config = super::config(state);
    let base = config.playback_base(&state.tenant_origin);
    let watermark = super::watermark_view(&db, video).await;
    let body = Bytes::from(video.view(&base, watermark).to_string());
    let client = http_client();
    let mut last = String::new();
    for delay in [0u64, 5, 30] {
        tokio::time::sleep(Duration::from_secs(delay)).await;
        if let Err(e) = super::check_url(&hook.url, config.allow_private_addresses).await {
            last = e;
            break;
        }
        let time = time::OffsetDateTime::now_utc().unix_timestamp();
        let request = hyper::Request::post(&hook.url)
            .header(hyper::header::CONTENT_TYPE, "application/json")
            .header(hyper::header::USER_AGENT, "opngw-stream")
            .header("webhook-signature", signature(&secret, time, &body))
            .body(Full::new(body.clone()))
            .map_err(|e| e.to_string())?;
        match tokio::time::timeout(Duration::from_secs(15), client.request(request)).await {
            Ok(Ok(response)) => {
                let status = response.status();
                let _ = response.into_body().collect().await;
                if status.is_success() {
                    let _ = db
                        .webhook_outcome(video.tenant, Some(i64::from(status.as_u16())), None)
                        .await;
                    return Ok(());
                }
                last = format!("the endpoint answered {status}");
                let _ = db
                    .webhook_outcome(video.tenant, Some(i64::from(status.as_u16())), Some(&last))
                    .await;
            }
            Ok(Err(e)) => last = e.to_string(),
            Err(_) => last = "the endpoint did not answer within 15 s".into(),
        }
    }
    let _ = db.webhook_outcome(video.tenant, None, Some(&last)).await;
    Err(last)
}

#[cfg(test)]
mod tests {
    #[test]
    fn signatures_are_cloudflares() {
        // HMAC-SHA256("secret", "1.{}") in hex.
        let sig = super::signature("secret", 1, b"{}");
        assert!(sig.starts_with("time=1,sig1="));
        assert_eq!(sig.len(), "time=1,sig1=".len() + 64);
        assert_ne!(sig, super::signature("secret", 2, b"{}"));
    }
}
