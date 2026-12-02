//! `opngw registry login|logout` (ADR-0077): signs the docker CLI in to an organization registry
//! with a device login approved in the console, and keeps only a refresh token, where the docker
//! CLI looks for it (a credential helper, else `identitytoken` in `config.json`).

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use http::{Method, Request, StatusCode, header};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Bytes;
use serde::Deserialize;
use serde_json::{Map, Value, json};

use crate::client::http_client;
use crate::{Error, write};

/// Name of this client in the list of registry logins.
const CLIENT: &str = "opngw cli";
/// Time one request may take.
const TIMEOUT: Duration = Duration::from_secs(30);
/// User name the docker credential helpers use for identity tokens.
const IDENTITY_TOKEN: &str = "<token>";

/// Where the registry is: the base URL of its endpoints and the host the docker CLI knows it by.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Target {
    base: String,
    host: String,
}

impl Target {
    /// `registry.example.com` (HTTPS) or `http://localhost:5080` (development).
    pub(crate) fn parse(text: &str) -> Result<Self, Error> {
        let text = text.trim().trim_end_matches('/');
        let (scheme, host) = match text.split_once("://") {
            Some((scheme @ ("http" | "https"), host)) => (scheme, host),
            Some(_) => return Err(Error::Usage(format!("{text:?}: use https:// or a host"))),
            None => ("https", text),
        };
        if host.is_empty() || host.contains(['/', '@', ' ']) {
            return Err(Error::Usage(format!("{text:?} is not a registry host")));
        }
        Ok(Self {
            base: format!("{scheme}://{host}"),
            host: host.to_owned(),
        })
    }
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

#[derive(Debug, Deserialize)]
struct Tokens {
    refresh_token: Option<String>,
}

#[derive(Debug, Deserialize)]
struct OAuthError {
    error: String,
    error_description: Option<String>,
}

/// Posts a form; returns the status and the body.
async fn post(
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

fn json<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T, Error> {
    serde_json::from_slice(bytes)
        .map_err(|e| Error::Http(format!("unexpected answer from the registry: {e}")))
}

/// Opens `url` in the default browser; failing silently (the URL is printed anyway).
fn open_browser(url: &str) {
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

/// Runs the device login and stores the refresh token for the docker CLI.
pub(crate) async fn login(
    target: &Target,
    browser: bool,
    docker: &Path,
    ca_file: Option<&str>,
    out: &mut dyn Write,
) -> Result<(), Error> {
    let (status, body) = post(&target.base, "/device", &[("client_id", CLIENT)], ca_file).await?;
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
    if browser {
        open_browser(&url);
    }
    let deadline = tokio::time::Instant::now() + Duration::from_secs(device.expires_in);
    let mut interval = device.interval.max(1);
    let refresh = loop {
        tokio::time::sleep(Duration::from_secs(interval)).await;
        if tokio::time::Instant::now() > deadline {
            return Err(Error::Invalid(
                "the code expired; run the login again".into(),
            ));
        }
        let (status, body) = post(
            &target.base,
            "/token",
            &[
                ("grant_type", "urn:ietf:params:oauth:grant-type:device_code"),
                ("device_code", &device.device_code),
                ("client_id", CLIENT),
                ("service", &target.host),
            ],
            ca_file,
        )
        .await?;
        if status.is_success() {
            let tokens: Tokens = json(&body)?;
            break tokens
                .refresh_token
                .ok_or_else(|| Error::Http("the registry returned no refresh token".into()))?;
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
    };
    store(docker, &target.host, &refresh)?;
    write(
        out,
        &format!(
            "Logged in to {host}. Push with: docker push {host}/<organization>/<image>:<tag>\n",
            host = target.host
        ),
    )
}

/// Ends the login (revokes the refresh token) and removes it from the docker CLI.
pub(crate) async fn logout(
    target: &Target,
    docker: &Path,
    ca_file: Option<&str>,
    out: &mut dyn Write,
) -> Result<(), Error> {
    let Some(refresh) = stored(docker, &target.host)? else {
        return write(out, &format!("Not logged in to {}.\n", target.host));
    };
    let (status, _) = post(&target.base, "/revoke", &[("token", &refresh)], ca_file).await?;
    if !status.is_success() {
        return Err(Error::Api(status, "the login could not be revoked".into()));
    }
    erase(docker, &target.host)?;
    write(out, &format!("Logged out of {}.\n", target.host))
}

fn oauth_message(body: &[u8]) -> String {
    serde_json::from_slice::<OAuthError>(body).map_or_else(
        |_| String::from_utf8_lossy(body).trim().to_owned(),
        |e| e.error_description.unwrap_or(e.error),
    )
}

// ----------------------------------------------------------------------------- docker config

/// The docker CLI's configuration directory: `--docker-config`, `$DOCKER_CONFIG` or `~/.docker`.
pub(crate) fn docker_dir(explicit: Option<PathBuf>) -> Result<PathBuf, Error> {
    if let Some(dir) = explicit {
        return Ok(dir);
    }
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(|home| PathBuf::from(home).join(".docker"))
        .ok_or_else(|| Error::Usage("set HOME or DOCKER_CONFIG".into()))
}

fn read_config(dir: &Path) -> Result<Map<String, Value>, Error> {
    let path = dir.join("config.json");
    match std::fs::read_to_string(&path) {
        Ok(text) if text.trim().is_empty() => Ok(Map::new()),
        Ok(text) => match serde_json::from_str(&text) {
            Ok(Value::Object(map)) => Ok(map),
            _ => Err(Error::Document(format!(
                "{}: not a JSON object",
                path.display()
            ))),
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Map::new()),
        Err(e) => Err(Error::Io(path.display().to_string(), e)),
    }
}

fn write_config(dir: &Path, config: &Map<String, Value>) -> Result<(), Error> {
    let path = dir.join("config.json");
    std::fs::create_dir_all(dir).map_err(|e| Error::Io(dir.display().to_string(), e))?;
    let text = serde_json::to_string_pretty(config).map_err(|e| Error::Usage(e.to_string()))?;
    // Written next to it and renamed, so an interrupted write leaves the old file.
    let temporary = dir.join(format!("config.json.{}.tmp", std::process::id()));
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(&temporary)
        .map_err(|e| Error::Io(temporary.display().to_string(), e))?;
    file.write_all(text.as_bytes())
        .and_then(|()| file.write_all(b"\n"))
        .map_err(|e| Error::Io(temporary.display().to_string(), e))?;
    std::fs::rename(&temporary, &path).map_err(|e| Error::Io(path.display().to_string(), e))
}

/// The credential helper the docker CLI uses for `host`, if any.
fn helper(config: &Map<String, Value>, host: &str) -> Option<String> {
    config
        .get("credHelpers")
        .and_then(|h| h.get(host))
        .or_else(|| config.get("credsStore"))
        .and_then(Value::as_str)
        .filter(|h| !h.is_empty())
        .map(str::to_owned)
}

/// Runs `docker-credential-<helper> <action>` with `input` on standard input.
fn run_helper(helper: &str, action: &str, input: &str) -> Result<String, Error> {
    let program = format!("docker-credential-{helper}");
    let mut child = Command::new(&program)
        .arg(action)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| Error::Io(program.clone(), e))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(input.as_bytes())
            .map_err(|e| Error::Io(program.clone(), e))?;
    }
    let output = child
        .wait_with_output()
        .map_err(|e| Error::Io(program.clone(), e))?;
    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    if output.status.success() {
        Ok(stdout)
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
        Err(Error::Invalid(format!(
            "{program} {action}: {}",
            if stderr.is_empty() { stdout } else { stderr }
        )))
    }
}

/// Keeps the refresh token where the docker CLI reads credentials for `host`.
pub(crate) fn store(dir: &Path, host: &str, refresh: &str) -> Result<(), Error> {
    let mut config = read_config(dir)?;
    if let Some(helper) = helper(&config, host) {
        let input = json!({ "ServerURL": host, "Username": IDENTITY_TOKEN, "Secret": refresh });
        run_helper(&helper, "store", &input.to_string())?;
        return Ok(());
    }
    let auths = config
        .entry("auths")
        .or_insert_with(|| Value::Object(Map::new()));
    if !auths.is_object() {
        *auths = Value::Object(Map::new());
    }
    if let Some(auths) = auths.as_object_mut() {
        // No password is kept: only the identity token, which the docker CLI exchanges.
        auths.insert(host.to_owned(), json!({ "identitytoken": refresh }));
    }
    write_config(dir, &config)
}

/// The stored refresh token for `host`.
pub(crate) fn stored(dir: &Path, host: &str) -> Result<Option<String>, Error> {
    #[derive(Deserialize)]
    struct Credentials {
        #[serde(rename = "Username")]
        username: String,
        #[serde(rename = "Secret")]
        secret: String,
    }
    let config = read_config(dir)?;
    if let Some(helper) = helper(&config, host) {
        let Ok(text) = run_helper(&helper, "get", host) else {
            return Ok(None);
        };
        let credentials: Credentials =
            serde_json::from_str(&text).map_err(|e| Error::Document(e.to_string()))?;
        return Ok((credentials.username == IDENTITY_TOKEN).then_some(credentials.secret));
    }
    Ok(config
        .get("auths")
        .and_then(|a| a.get(host))
        .and_then(|a| a.get("identitytoken"))
        .and_then(Value::as_str)
        .map(str::to_owned))
}

/// Removes the credentials for `host`.
pub(crate) fn erase(dir: &Path, host: &str) -> Result<(), Error> {
    let mut config = read_config(dir)?;
    if let Some(helper) = helper(&config, host) {
        run_helper(&helper, "erase", host)?;
        return Ok(());
    }
    if let Some(auths) = config.get_mut("auths").and_then(Value::as_object_mut) {
        auths.remove(host);
    }
    write_config(dir, &config)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hosts_and_urls() {
        assert_eq!(
            Target::parse("registry.example.com").unwrap(),
            Target {
                base: "https://registry.example.com".into(),
                host: "registry.example.com".into()
            }
        );
        assert_eq!(
            Target::parse("http://localhost:5080/").unwrap(),
            Target {
                base: "http://localhost:5080".into(),
                host: "localhost:5080".into()
            }
        );
        for bad in ["", "ftp://x", "registry.example.com/acme", "a b"] {
            assert!(Target::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn identity_tokens_go_into_config_json_and_keep_the_rest() {
        let dir = std::env::temp_dir().join(format!("opngw-cli-docker-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("config.json"),
            r#"{"auths":{"ghcr.io":{"auth":"eDp5"}},"psFormat":"table"}"#,
        )
        .unwrap();
        store(&dir, "registry.example.com", "opngw_rt_x").unwrap();
        let config = read_config(&dir).unwrap();
        assert_eq!(config["psFormat"], "table");
        assert_eq!(config["auths"]["ghcr.io"]["auth"], "eDp5");
        assert_eq!(
            config["auths"]["registry.example.com"],
            json!({ "identitytoken": "opngw_rt_x" })
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(dir.join("config.json"))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        assert_eq!(
            stored(&dir, "registry.example.com").unwrap().as_deref(),
            Some("opngw_rt_x")
        );
        erase(&dir, "registry.example.com").unwrap();
        assert_eq!(stored(&dir, "registry.example.com").unwrap(), None);
        assert_eq!(
            read_config(&dir).unwrap()["auths"]["ghcr.io"]["auth"],
            "eDp5"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn credential_helpers_are_preferred() {
        let config: Map<String, Value> = serde_json::from_str(
            r#"{"credsStore":"desktop","credHelpers":{"registry.example.com":"pass"}}"#,
        )
        .unwrap();
        assert_eq!(
            helper(&config, "registry.example.com").as_deref(),
            Some("pass")
        );
        assert_eq!(helper(&config, "ghcr.io").as_deref(), Some("desktop"));
        assert_eq!(helper(&Map::new(), "ghcr.io"), None);
    }
}
