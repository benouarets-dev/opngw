//! The device authorization flow (RFC 8628) shared by `opngw login` (management API, ADR-0089),
//! `opngw registry login` and the docker credential helper (registry, ADR-0077): ask for a code,
//! show it with the console address, open the browser, poll until a person approves it.

use std::io::Write;
use std::process::{Command, Stdio};
use std::time::Duration;

use http::{Method, Request, StatusCode, header};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Bytes;
use serde::Deserialize;

use crate::client::http_client;
use crate::{Error, write};

/// Time one request may take.
const TIMEOUT: Duration = Duration::from_secs(30);

/// Where and as whom a device login runs.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Flow<'a> {
    /// `https://console.example.com` or `https://registry.example.com`.
    pub base: &'a str,
    /// Path of the device authorization endpoint, e.g. `/api/v1/cli/device`.
    pub device: &'a str,
    /// Path of the token endpoint.
    pub token: &'a str,
    /// Client label shown in the console, e.g. `opngw cli` or `docker`.
    pub client: &'a str,
    /// More form fields of the token request (e.g. the registry's `service`).
    pub extra: &'a [(&'a str, &'a str)],
    /// Open the browser.
    pub browser: bool,
    /// Additional CA certificates.
    pub ca_file: Option<&'a str>,
}

#[derive(Debug, Deserialize)]
struct DeviceAuthorization {
    device_code: String,
    user_code: String,
    verification_uri: String,
    verification_uri_complete: Option<String>,
    expires_in: u64,
    interval: u64,
}

/// The token answer: the API returns the login token as `access_token`, the registry as
/// `refresh_token` (next to a short-lived access token).
#[derive(Debug, Deserialize)]
pub(crate) struct Tokens {
    pub access_token: Option<String>,
    pub refresh_token: Option<String>,
}

#[derive(Debug, Deserialize)]
struct OAuthError {
    error: String,
    error_description: Option<String>,
}

/// Posts a form; returns the status and the body.
pub(crate) async fn post(
    base: &str,
    path: &str,
    form: &[(&str, &str)],
    ca_file: Option<&str>,
) -> Result<(StatusCode, Bytes), Error> {
    let http = http_client(ca_file)?;
    let body = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(form)
        .finish();
    let request = Request::builder()
        .method(Method::POST)
        .uri(format!("{base}{path}"))
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(header::ACCEPT, "application/json")
        .header(
            header::USER_AGENT,
            format!("opngw-cli/{}", opngw_core::VERSION),
        )
        .body(Full::new(Bytes::from(body)))
        .map_err(|e| Error::Usage(e.to_string()))?;
    let exchange = async {
        let response = http
            .request(request)
            .await
            .map_err(|e| Error::Http(format!("{base}: {e}")))?;
        let status = response.status();
        let bytes = Limited::new(response.into_body(), 1024 * 1024)
            .collect()
            .await
            .map_err(|e| Error::Http(e.to_string()))?
            .to_bytes();
        Ok::<_, Error>((status, bytes))
    };
    tokio::time::timeout(TIMEOUT, exchange)
        .await
        .map_err(|_| Error::Http(format!("{base}: no answer within 30 s")))?
}

pub(crate) fn json<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T, Error> {
    serde_json::from_slice(bytes)
        .map_err(|e| Error::Http(format!("unexpected answer from the server: {e}")))
}

/// The message of an `OAuth2` error answer, else the body.
pub(crate) fn oauth_message(body: &[u8]) -> String {
    serde_json::from_slice::<OAuthError>(body).map_or_else(
        |_| String::from_utf8_lossy(body).trim().to_owned(),
        |e| e.error_description.unwrap_or(e.error),
    )
}

/// Opens `url` in the default browser; failing silently (the URL is printed anyway).
pub(crate) fn open_browser(url: &str) {
    let command = if cfg!(target_os = "macos") {
        Some(("open", vec![url]))
    } else if cfg!(target_os = "windows") {
        Some(("cmd", vec!["/C", "start", "", url]))
    } else if cfg!(unix) {
        Some(("xdg-open", vec![url]))
    } else {
        None
    };
    if let Some((program, args)) = command {
        let _ = Command::new(program)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn();
    }
}

/// Runs the device login: prints the address and code to `out`, opens the browser and polls until
/// the login is approved, denied or expired.
pub(crate) async fn login(flow: Flow<'_>, out: &mut dyn Write) -> Result<Tokens, Error> {
    let (status, body) = post(
        flow.base,
        flow.device,
        &[("client_id", flow.client)],
        flow.ca_file,
    )
    .await?;
    if !status.is_success() {
        return Err(Error::Api(status, oauth_message(&body)));
    }
    let device: DeviceAuthorization = json(&body)?;
    let url = device
        .verification_uri_complete
        .clone()
        .unwrap_or_else(|| device.verification_uri.clone());
    write(
        out,
        &format!(
            "Open {url}\nand confirm the code {} (valid for {} minutes).\n",
            device.user_code,
            device.expires_in / 60
        ),
    )?;
    let _ = out.flush();
    if flow.browser {
        open_browser(&url);
    }
    let deadline = tokio::time::Instant::now() + Duration::from_secs(device.expires_in);
    let mut interval = device.interval.max(1);
    let mut form = vec![
        ("grant_type", "urn:ietf:params:oauth:grant-type:device_code"),
        ("device_code", device.device_code.as_str()),
        ("client_id", flow.client),
    ];
    form.extend_from_slice(flow.extra);
    loop {
        tokio::time::sleep(Duration::from_secs(interval)).await;
        if tokio::time::Instant::now() > deadline {
            return Err(Error::Invalid(
                "the code expired; run the login again".into(),
            ));
        }
        let (status, body) = post(flow.base, flow.token, &form, flow.ca_file).await?;
        if status.is_success() {
            return json(&body);
        }
        let error: OAuthError = json(&body)?;
        match error.error.as_str() {
            "authorization_pending" => {}
            "slow_down" => interval += 5,
            "access_denied" => return Err(Error::Invalid("the login was denied".into())),
            "expired_token" => {
                return Err(Error::Invalid(
                    "the code expired; run the login again".into(),
                ));
            }
            _ => {
                return Err(Error::Api(
                    status,
                    error.error_description.unwrap_or(error.error),
                ));
            }
        }
    }
}
