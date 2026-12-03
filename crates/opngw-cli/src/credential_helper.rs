//! `docker-credential-opngw` (ADR-0089): the docker CLI's credential helper protocol (`get`,
//! `store`, `erase`, `list` on standard input and output). The same binary answers when it is
//! called by that name (a link `opngw registry setup` creates).
//!
//! `get` returns the registry's login token as an identity token; without one it runs the device
//! login of the registry, with its messages on the terminal (`/dev/tty`), since the docker CLI
//! reads standard output and captures standard error. Without a terminal it answers "not found",
//! so pipelines never wait for a browser.

use std::io::{Read, Write};
use std::path::Path;

use serde::Deserialize;
use serde_json::{Map, Value, json};

use crate::Error;
use crate::profile::Profile;
use crate::registry::{IDENTITY_TOKEN, Target};

/// The message the docker CLI recognizes as "no credentials".
pub const NOT_FOUND: &str = "credentials not found in native keychain";

/// Client label of the helper's logins.
const CLIENT: &str = "docker";

#[derive(Debug, Deserialize)]
struct Credentials {
    #[serde(rename = "ServerURL")]
    server_url: String,
    #[serde(rename = "Username")]
    username: String,
    #[serde(rename = "Secret")]
    secret: String,
}

/// The registry host of a server URL the docker CLI passes (`https://host/`, `host`, …).
fn host(server_url: &str) -> Result<String, Error> {
    let text = server_url.trim();
    let text = text
        .strip_prefix("https://")
        .or_else(|| text.strip_prefix("http://"))
        .unwrap_or(text);
    let host = text.split('/').next().unwrap_or_default();
    if host.is_empty() || host.contains(['@', ' ']) {
        return Err(Error::Usage(format!("{server_url:?} is not a registry")));
    }
    Ok(host.to_owned())
}

fn input(stdin: &mut dyn Read) -> Result<String, Error> {
    let mut text = String::new();
    stdin
        .read_to_string(&mut text)
        .map_err(|e| Error::Io("standard input".into(), e))?;
    Ok(text)
}

fn answer(stdout: &mut dyn Write, value: &Value) -> Result<(), Error> {
    crate::write(stdout, &value.to_string())
}

/// Runs one action of the protocol. `tty` is the terminal for an interactive login, if there is
/// one.
///
/// # Errors
///
/// Fails with [`Error::Invalid`] carrying [`NOT_FOUND`] when there are no credentials; the caller
/// prints errors on standard output, where the docker CLI reads them.
pub async fn run(
    action: &str,
    config_dir: &Path,
    ca_file: Option<&str>,
    stdin: &mut dyn Read,
    stdout: &mut dyn Write,
    tty: Option<&mut dyn Write>,
) -> Result<(), Error> {
    match action {
        "get" => {
            let host = host(&input(stdin)?)?;
            let mut profile = Profile::load(config_dir)?;
            let entry = profile.registries.get(&host);
            if let Some(token) = entry.and_then(|e| e.token.clone()) {
                return answer(
                    stdout,
                    &json!({ "ServerURL": host, "Username": IDENTITY_TOKEN, "Secret": token }),
                );
            }
            let Some(tty) = tty else {
                return Err(Error::Invalid(NOT_FOUND.into()));
            };
            let url = entry
                .map(|e| e.url.clone())
                .filter(|u| !u.is_empty())
                .unwrap_or_else(|| format!("https://{host}"));
            let target = Target::parse(&url)?;
            crate::write(tty, &format!("opngw: sign in to {host}\n"))?;
            let token = crate::registry::device_login(&target, CLIENT, true, ca_file, tty).await?;
            let entry = profile.registries.entry(host.clone()).or_default();
            entry.url.clone_from(&target.base);
            entry.token = Some(token.clone());
            profile.save(config_dir)?;
            crate::write(tty, &format!("opngw: logged in to {host}\n"))?;
            answer(
                stdout,
                &json!({ "ServerURL": host, "Username": IDENTITY_TOKEN, "Secret": token }),
            )
        }
        "store" => {
            let credentials: Credentials = serde_json::from_str(&input(stdin)?)
                .map_err(|e| Error::Document(format!("credentials: {e}")))?;
            // Only identity tokens are kept: a password never lands in opngw's configuration.
            if credentials.username != IDENTITY_TOKEN {
                return Err(Error::Invalid(
                    "opngw keeps no passwords; sign in with `docker push` (browser) or \
                     `opngw registry login`, or use a management token in pipelines"
                        .into(),
                ));
            }
            let host = host(&credentials.server_url)?;
            let mut profile = Profile::load(config_dir)?;
            let entry = profile.registries.entry(host.clone()).or_default();
            if entry.url.is_empty() {
                entry.url = Target::parse(&host)?.base;
            }
            entry.token = Some(credentials.secret);
            profile.save(config_dir)
        }
        "erase" => {
            let host = host(&input(stdin)?)?;
            let mut profile = Profile::load(config_dir)?;
            let Some(entry) = profile.registries.get_mut(&host) else {
                return Ok(());
            };
            if let Some(token) = entry.token.take() {
                // Best effort: the docker CLI's logout should end the login, not only forget it.
                if let Ok(target) = Target::parse(if entry.url.is_empty() {
                    &host
                } else {
                    &entry.url
                }) {
                    let _ =
                        crate::device::post(&target.base, "/revoke", &[("token", &token)], ca_file)
                            .await;
                }
            }
            profile.save(config_dir)
        }
        "list" => {
            let profile = Profile::load(config_dir)?;
            let list: Map<String, Value> = profile
                .registries
                .iter()
                .filter(|(_, e)| e.token.is_some())
                .map(|(host, _)| (host.clone(), Value::String(IDENTITY_TOKEN.into())))
                .collect();
            answer(stdout, &Value::Object(list))
        }
        "version" => crate::write(
            stdout,
            &format!("docker-credential-opngw {}\n", opngw_core::VERSION),
        ),
        other => Err(Error::Usage(format!(
            "unknown action {other:?}: use get, store, erase or list"
        ))),
    }
}

/// The terminal for messages of an interactive login, if the process has one.
#[must_use]
pub fn terminal() -> Option<std::fs::File> {
    let path = if cfg!(windows) { "CONOUT$" } else { "/dev/tty" };
    std::fs::OpenOptions::new().write(true).open(path).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::RegistryEntry;

    async fn call(dir: &Path, action: &str, input: &str) -> (Result<(), Error>, String) {
        let mut out = Vec::new();
        let result = run(action, dir, None, &mut input.as_bytes(), &mut out, None).await;
        (result, String::from_utf8(out).unwrap())
    }

    #[tokio::test]
    async fn speaks_the_docker_credential_helper_protocol() {
        let dir = std::env::temp_dir().join(format!("opngw-cli-helper-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);

        // Nothing stored and no terminal: "not found", so pipelines never wait.
        let (result, _) = call(&dir, "get", "registry.example.com").await;
        assert!(matches!(result, Err(Error::Invalid(ref m)) if m == NOT_FOUND));

        // `docker login` with a management token stores the identity token it got.
        let (result, _) = call(
            &dir,
            "store",
            r#"{"ServerURL":"https://registry.example.com","Username":"<token>","Secret":"opngw_rt_a"}"#,
        )
        .await;
        result.unwrap();
        let (result, out) = call(&dir, "get", "https://registry.example.com/\n").await;
        result.unwrap();
        let got: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(
            got,
            json!({"ServerURL": "registry.example.com", "Username": "<token>", "Secret": "opngw_rt_a"})
        );
        assert_eq!(
            Profile::load(&dir).unwrap().registries["registry.example.com"],
            RegistryEntry {
                url: "https://registry.example.com".into(),
                token: Some("opngw_rt_a".into())
            }
        );

        // Passwords are refused.
        let (result, _) = call(
            &dir,
            "store",
            r#"{"ServerURL":"registry.example.com","Username":"anna","Secret":"hunter2"}"#,
        )
        .await;
        assert!(matches!(result, Err(Error::Invalid(_))));

        let (result, out) = call(&dir, "list", "").await;
        result.unwrap();
        assert_eq!(
            serde_json::from_str::<Value>(&out).unwrap(),
            json!({"registry.example.com": "<token>"})
        );

        // Erasing forgets the token (the revocation fails quietly without a server) and keeps
        // the registry's address.
        let mut profile = Profile::load(&dir).unwrap();
        profile
            .registries
            .get_mut("registry.example.com")
            .unwrap()
            .url = "http://127.0.0.1:9".into();
        profile.save(&dir).unwrap();
        let (result, _) = call(&dir, "erase", "registry.example.com").await;
        result.unwrap();
        let (result, _) = call(&dir, "get", "registry.example.com").await;
        assert!(matches!(result, Err(Error::Invalid(ref m)) if m == NOT_FOUND));
        let (result, out) = call(&dir, "list", "").await;
        result.unwrap();
        assert_eq!(out, "{}");

        let (result, _) = call(&dir, "dance", "").await;
        assert!(matches!(result, Err(Error::Usage(_))));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn hosts_of_server_urls() {
        assert_eq!(
            host("registry.example.com").unwrap(),
            "registry.example.com"
        );
        assert_eq!(
            host("https://registry.example.com/").unwrap(),
            "registry.example.com"
        );
        assert_eq!(host("http://localhost:5080/v2/").unwrap(), "localhost:5080");
        assert!(host("").is_err());
    }
}
