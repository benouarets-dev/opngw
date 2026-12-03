//! `opngw app …` against the management API: store a manifest, set secrets, deploy (ADR-0054).

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::path::Path;
use std::time::Duration;

use http::Method;
use serde::Deserialize;
use serde_json::json;

use crate::{Client, Error, write};

/// How often `deploy --wait` asks for the status.
const POLL: Duration = Duration::from_secs(3);
/// Longest `deploy --wait` waits.
const WAIT: Duration = Duration::from_mins(30);

#[derive(Deserialize)]
struct Page {
    applications: Vec<Summary>,
}

#[derive(Deserialize)]
struct Summary {
    id: String,
    name: String,
}

#[derive(Deserialize)]
struct Deployment {
    id: String,
    status: String,
    message: Option<String>,
}

/// The id of the tenant's application called `name`, if any.
pub(crate) async fn find(
    client: &Client,
    tenant: &str,
    name: &str,
) -> Result<Option<String>, Error> {
    if name.is_empty()
        || name
            .bytes()
            .any(|b| !(b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'))
    {
        return Err(Error::Usage(format!("{name:?} is not an application name")));
    }
    let page: Page = client
        .call(
            Method::GET,
            &format!("/tenants/{tenant}/applications?q={name}&limit=200"),
            None::<&()>,
        )
        .await?;
    Ok(page
        .applications
        .into_iter()
        .find(|a| a.name == name)
        .map(|a| a.id))
}

async fn require(client: &Client, tenant: &str, name: &str) -> Result<String, Error> {
    find(client, tenant, name).await?.ok_or_else(|| {
        Error::Usage(format!(
            "no application {name:?}; run `opngw app push` first"
        ))
    })
}

/// Creates the application from the manifest, or replaces the manifest of the one with its name.
pub(crate) async fn push(
    client: &Client,
    tenant: &str,
    file: &Path,
    out: &mut dyn Write,
) -> Result<(), Error> {
    let text =
        std::fs::read_to_string(file).map_err(|e| Error::Io(file.display().to_string(), e))?;
    let manifest = opngw_core::manifest::parse(&text).map_err(|problems| {
        let lines: Vec<String> = problems
            .iter()
            .map(|p| format!("{}:{p}", file.display()))
            .collect();
        Error::Invalid(lines.join("\n"))
    })?;
    let body = json!({ "manifest": text });
    if let Some(id) = find(client, tenant, &manifest.name).await? {
        let _: serde_json::Value = client
            .call(
                Method::PUT,
                &format!("/tenants/{tenant}/applications/{id}"),
                Some(&body),
            )
            .await?;
        write(out, &format!("Updated application {}.\n", manifest.name))
    } else {
        let _: serde_json::Value = client
            .call(
                Method::POST,
                &format!("/tenants/{tenant}/applications"),
                Some(&body),
            )
            .await?;
        write(out, &format!("Created application {}.\n", manifest.name))
    }
}

/// Runs an `opngw app` command that needs the server.
pub(crate) async fn run(
    client: &Client,
    tenant: &str,
    command: crate::AppCommand,
    out: &mut dyn Write,
) -> Result<(), Error> {
    use crate::{AppCommand, SecretCommand};
    match command {
        AppCommand::Import {
            repository,
            branch,
            path,
            token_file,
        } => {
            import(
                client,
                tenant,
                (&repository, &branch, &path),
                token_file.as_deref(),
                out,
            )
            .await
        }
        AppCommand::Push { file } => push(client, tenant, &file, out).await,
        AppCommand::Secret(SecretCommand::Set {
            application,
            environment,
            name,
            from_file,
        }) => {
            set_secret(
                client,
                tenant,
                (&application, &environment, &name),
                from_file.as_deref(),
                out,
            )
            .await
        }
        AppCommand::Deploy {
            application,
            environment,
            images,
            wait,
        } => {
            deploy(
                client,
                tenant,
                (&application, &environment),
                &images,
                wait,
                out,
            )
            .await
        }
        AppCommand::Validate { .. } => unreachable!("validated offline"),
    }
}

/// Creates an application from a GitHub repository and connects it for builds.
pub(crate) async fn import(
    client: &Client,
    tenant: &str,
    (repository, branch, path): (&str, &str, &str),
    token_file: Option<&Path>,
    out: &mut dyn Write,
) -> Result<(), Error> {
    let token = match token_file {
        Some(file) => std::fs::read_to_string(file)
            .map_err(|e| Error::Io(file.display().to_string(), e))?
            .trim()
            .to_owned(),
        None => String::new(),
    };
    let created: serde_json::Value = client
        .call(
            Method::POST,
            &format!("/tenants/{tenant}/applications/import"),
            Some(&json!({
                "repository": repository,
                "branch": branch,
                "path": path,
                "token": token,
            })),
        )
        .await?;
    write(
        out,
        &format!(
            "Created application {} from {repository} ({branch}).\n",
            created["name"].as_str().unwrap_or("?")
        ),
    )
}

/// Sets a secret from a file or standard input (a trailing newline is dropped).
pub(crate) async fn set_secret(
    client: &Client,
    tenant: &str,
    (application, environment, name): (&str, &str, &str),
    from: Option<&Path>,
    out: &mut dyn Write,
) -> Result<(), Error> {
    let mut value = if let Some(path) = from {
        std::fs::read_to_string(path).map_err(|e| Error::Io(path.display().to_string(), e))?
    } else {
        let mut text = String::new();
        std::io::stdin()
            .read_to_string(&mut text)
            .map_err(|e| Error::Io("standard input".into(), e))?;
        text
    };
    if value.ends_with('\n') {
        value.pop();
        if value.ends_with('\r') {
            value.pop();
        }
    }
    let id = require(client, tenant, application).await?;
    let _: serde_json::Value = client
        .call(
            Method::PUT,
            &format!("/tenants/{tenant}/applications/{id}/secrets/{environment}/{name}"),
            Some(&json!({ "value": value })),
        )
        .await?;
    write(
        out,
        &format!("Set secret {name} of {application} ({environment}).\n"),
    )
}

/// Parses `component=image` pairs.
pub(crate) fn images(pairs: &[String]) -> Result<BTreeMap<String, String>, Error> {
    pairs
        .iter()
        .map(|pair| {
            pair.split_once('=')
                .map(|(c, i)| (c.trim().to_owned(), i.trim().to_owned()))
                .filter(|(c, i)| !c.is_empty() && !i.is_empty())
                .ok_or_else(|| Error::Usage(format!("--image {pair:?}: use component=image")))
        })
        .collect()
}

/// Starts a deployment and, with `wait`, follows it until it is live or failed.
pub(crate) async fn deploy(
    client: &Client,
    tenant: &str,
    (application, environment): (&str, &str),
    pairs: &[String],
    wait: bool,
    out: &mut dyn Write,
) -> Result<(), Error> {
    let images = images(pairs)?;
    let id = require(client, tenant, application).await?;
    let base = format!("/tenants/{tenant}/applications/{id}/deployments");
    let started: Deployment = client
        .call(
            Method::POST,
            &base,
            Some(&json!({ "environment": environment, "images": images })),
        )
        .await?;
    write(
        out,
        &format!(
            "Deployment {} of {application} ({environment}) started.\n",
            started.id
        ),
    )?;
    if !wait {
        return Ok(());
    }
    let deadline = tokio::time::Instant::now() + WAIT;
    let mut last = started.status;
    loop {
        tokio::time::sleep(POLL).await;
        let current: Deployment = client
            .call(Method::GET, &format!("{base}/{}", started.id), None::<&()>)
            .await?;
        if current.status != last {
            write(out, &format!("  {}\n", current.status))?;
            last.clone_from(&current.status);
        }
        match current.status.as_str() {
            "succeeded" => return write(out, "Live.\n"),
            "failed" | "superseded" => {
                return Err(Error::Invalid(format!(
                    "deployment {}: {}",
                    current.status,
                    current.message.unwrap_or_default()
                )));
            }
            _ if tokio::time::Instant::now() > deadline => {
                return Err(Error::Invalid(
                    "deployment still running after 30 minutes".into(),
                ));
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn image_pairs() {
        let parsed = images(&["api=ghcr.io/a/api@sha256:00".into(), " web = x ".into()]).unwrap();
        assert_eq!(parsed["api"], "ghcr.io/a/api@sha256:00");
        assert_eq!(parsed["web"], "x");
        assert!(images(&["api".into()]).is_err());
        assert!(images(&["=x".into()]).is_err());
    }
}
