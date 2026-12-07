//! The opngw push relay (`opngw-apn`, ADR-0163 §3): a pseudonymous installation with an Ed25519
//! key signs each push of an opaque relay token; the relay knows nothing else about it.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::{Request, StatusCode, header};
use hyper_rustls::{HttpsConnector, HttpsConnectorBuilder};
use hyper_util::client::legacy::Client as HyperClient;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;
use ring::digest::{SHA256, digest};
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair};
use tokio::sync::Mutex;

use super::Delivery;

const TIMEOUT: Duration = Duration::from_secs(15);

/// The installation's identity at the relay, loaded or created on first use.
struct Identity {
    key: Ed25519KeyPair,
    installation: Option<String>,
}

/// A sender through the relay.
pub struct Relay {
    url: String,
    key_file: PathBuf,
    identity: Mutex<Option<Identity>>,
    http: HyperClient<HttpsConnector<HttpConnector>, Full<Bytes>>,
}

impl std::fmt::Debug for Relay {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Relay")
            .field("url", &self.url)
            .finish_non_exhaustive()
    }
}

/// `<key file>.installation`: the installation id the relay handed out.
fn id_file(key_file: &Path) -> PathBuf {
    let mut name = key_file.as_os_str().to_owned();
    name.push(".installation");
    PathBuf::from(name)
}

/// Writes a file only the control plane's user can read.
fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)?.write_all(bytes)
}

/// IMF-fixdate (RFC 9110), e.g. `Sun, 06 Nov 1994 08:49:37 GMT`.
fn http_date(at: time::OffsetDateTime) -> String {
    const DAYS: [&str; 7] = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let at = at.to_offset(time::UtcOffset::UTC);
    format!(
        "{}, {:02} {} {} {:02}:{:02}:{:02} GMT",
        DAYS[usize::from(at.weekday().number_days_from_monday())],
        at.day(),
        MONTHS[usize::from(u8::from(at.month())) - 1],
        at.year(),
        at.hour(),
        at.minute(),
        at.second()
    )
}

/// The string the installation signs for a request (ADR-0163 §3): method, path, `Date`,
/// `Content-Digest` and the `X-Opngw-Nonce`, one per line.
#[must_use]
pub fn signing_string(
    method: &str,
    path: &str,
    date: &str,
    content_digest: &str,
    nonce: &str,
) -> String {
    format!("{method}\n{path}\n{date}\n{content_digest}\n{nonce}")
}

/// A fresh replay guard: 16 random bytes, base64url without padding (`X-Opngw-Nonce`).
///
/// # Errors
///
/// Fails if the system has no randomness.
pub fn nonce() -> Result<String, String> {
    use ring::rand::{SecureRandom, SystemRandom};
    let mut bytes = [0u8; 16];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| "no randomness for the relay nonce".to_owned())?;
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}

/// `sha-256=:<base64>:` (RFC 9530).
#[must_use]
pub fn content_digest(body: &[u8]) -> String {
    format!("sha-256=:{}:", STANDARD.encode(digest(&SHA256, body)))
}

impl Relay {
    /// A sender to the relay at `url` with the installation key at `key_file`.
    #[must_use]
    pub fn new(url: &str, key_file: PathBuf) -> Self {
        let connector = HttpsConnectorBuilder::new()
            .with_webpki_roots()
            .https_or_http()
            .enable_http1()
            .enable_http2()
            .build();
        Self {
            url: url.trim_end_matches('/').to_owned(),
            key_file,
            identity: Mutex::new(None),
            http: HyperClient::builder(TokioExecutor::new()).build(connector),
        }
    }

    fn load(&self) -> Result<Identity, String> {
        let path = &self.key_file;
        let pkcs8 = match std::fs::read(path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let generated = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new())
                    .map_err(|_| "cannot generate the relay installation key".to_owned())?;
                write_private(path, generated.as_ref()).map_err(|e| {
                    format!("push.relay.installation_key_file {}: {e}", path.display())
                })?;
                tracing::info!(file = %path.display(), "push relay installation key created");
                generated.as_ref().to_vec()
            }
            Err(e) => {
                return Err(format!(
                    "push.relay.installation_key_file {}: {e}",
                    path.display()
                ));
            }
        };
        let key = Ed25519KeyPair::from_pkcs8_maybe_unchecked(&pkcs8).map_err(|_| {
            format!(
                "push.relay.installation_key_file {}: not an Ed25519 PKCS#8 key",
                path.display()
            )
        })?;
        let installation = std::fs::read_to_string(id_file(path))
            .ok()
            .map(|id| id.trim().to_owned())
            .filter(|id| !id.is_empty());
        Ok(Identity { key, installation })
    }

    async fn post(
        &self,
        path: &str,
        body: Vec<u8>,
        headers: &[(&str, String)],
    ) -> Result<(StatusCode, Bytes), String> {
        let mut request = Request::post(format!("{}{path}", self.url))
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::ACCEPT, "application/json");
        for (name, value) in headers {
            request = request.header(*name, value);
        }
        let request = request
            .body(Full::new(Bytes::from(body)))
            .map_err(|e| e.to_string())?;
        tokio::time::timeout(TIMEOUT, async {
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
            Ok((status, bytes))
        })
        .await
        .map_err(|_| "the push relay did not answer in time".to_owned())?
    }

    async fn register(&self, identity: &mut Identity) -> Result<String, String> {
        let body = serde_json::json!({
            "public_key": URL_SAFE_NO_PAD.encode(identity.key.public_key().as_ref()),
        })
        .to_string();
        let (status, bytes) = self
            .post("/v1/installations", body.into_bytes(), &[])
            .await?;
        if !status.is_success() {
            return Err(format!("push relay registration: HTTP {status}"));
        }
        let id = serde_json::from_slice::<serde_json::Value>(&bytes)
            .ok()
            .and_then(|v| v["installation_id"].as_str().map(str::to_owned))
            .filter(|id| !id.is_empty() && id.len() <= 200)
            .ok_or_else(|| "push relay registration: no installation_id".to_owned())?;
        write_private(&id_file(&self.key_file), id.as_bytes())
            .map_err(|e| format!("push relay installation id: {e}"))?;
        identity.installation = Some(id.clone());
        tracing::info!("push relay installation registered");
        Ok(id)
    }

    /// Sends the content-free alert for a relay token.
    ///
    /// The installation id at the relay, registering the installation first if needed: the apps
    /// send it with their device registration so the relay binds the relay token to it.
    ///
    /// # Errors
    ///
    /// Fails if the key cannot be used or the relay cannot be reached.
    pub async fn installation(&self) -> Result<String, String> {
        let mut guard = self.identity.lock().await;
        if guard.is_none() {
            *guard = Some(self.load()?);
        }
        let Some(identity) = guard.as_mut() else {
            return Err("no relay identity".into());
        };
        match identity.installation.clone() {
            Some(id) => Ok(id),
            None => self.register(identity).await,
        }
    }

    /// # Errors
    ///
    /// Fails if the key cannot be used or the relay refuses for another reason than a gone device.
    pub async fn send(&self, relay_token: &str) -> Result<Delivery, String> {
        self.push(&serde_json::json!({ "relay_token": relay_token }))
            .await
    }

    /// Sends a signed `POST /v1/push` with `body` (a relay token and, for Live Activities, its
    /// kind and event; never an origin, an account or a number).
    ///
    /// # Errors
    ///
    /// Fails if the key cannot be used or the relay refuses for another reason than a gone device.
    pub async fn push(&self, body: &serde_json::Value) -> Result<Delivery, String> {
        let mut guard = self.identity.lock().await;
        if guard.is_none() {
            *guard = Some(self.load()?);
        }
        let Some(identity) = guard.as_mut() else {
            return Err("no relay identity".into());
        };
        let body = body.to_string().into_bytes();
        // One new registration if the relay forgot the installation.
        for attempt in 0..2 {
            let installation = match identity.installation.clone() {
                Some(id) => id,
                None => self.register(identity).await?,
            };
            let date = http_date(crate::clock::now());
            let digest = content_digest(&body);
            let nonce = nonce()?;
            let signature = identity
                .key
                .sign(signing_string("POST", "/v1/push", &date, &digest, &nonce).as_bytes());
            let authorization = format!(
                "Signature installation=\"{installation}\", signature=\"{}\"",
                URL_SAFE_NO_PAD.encode(signature.as_ref())
            );
            let (status, bytes) = self
                .post(
                    "/v1/push",
                    body.clone(),
                    &[
                        ("date", date),
                        ("content-digest", digest),
                        ("x-opngw-nonce", nonce),
                        ("authorization", authorization),
                    ],
                )
                .await?;
            if status.is_success() {
                return Ok(Delivery::Delivered);
            }
            if status == StatusCode::GONE {
                return Ok(Delivery::Gone);
            }
            let error = serde_json::from_slice::<serde_json::Value>(&bytes)
                .ok()
                .and_then(|v| v["error"].as_str().map(str::to_owned))
                .unwrap_or_default();
            if status == StatusCode::UNAUTHORIZED && error == "unknown_installation" && attempt == 0
            {
                identity.installation = None;
                continue;
            }
            return Err(format!("push relay: HTTP {status} {error}"));
        }
        Err("push relay: registration did not stick".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates_and_digests_have_the_wire_format() {
        let at = time::OffsetDateTime::from_unix_timestamp(784_111_777).unwrap();
        assert_eq!(http_date(at), "Sun, 06 Nov 1994 08:49:37 GMT");
        assert_eq!(
            content_digest(b"{\"hello\": \"world\"}\n"),
            "sha-256=:RK/0qy18MlBSVnWgjwz6lZEWjP/lF5HF9bvEF8FabDg=:"
        );
    }

    #[test]
    fn the_signed_string_ends_with_the_nonce() {
        assert_eq!(
            signing_string(
                "POST",
                "/v1/push",
                "Sun, 06 Nov 1994 08:49:37 GMT",
                "sha-256=:RK/0qy18MlBSVnWgjwz6lZEWjP/lF5HF9bvEF8FabDg=:",
                "AAECAwQFBgcICQoLDA0ODw",
            ),
            "POST\n/v1/push\nSun, 06 Nov 1994 08:49:37 GMT\n\
             sha-256=:RK/0qy18MlBSVnWgjwz6lZEWjP/lF5HF9bvEF8FabDg=:\nAAECAwQFBgcICQoLDA0ODw"
        );
        let nonce = nonce().unwrap();
        assert_eq!(nonce.len(), 22);
        assert_ne!(nonce, super::nonce().unwrap());
    }
}
