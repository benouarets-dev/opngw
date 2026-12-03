//! `opngw deploy` (ADR-0089, step 2): pushes a changed `opngw.yaml`, starts a deployment of the
//! linked application and, with `--wait`, follows it: status, build output and containers, then
//! the addresses it serves.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::io::Write;
use std::time::Duration;

use http::{Method, StatusCode};
use serde::Deserialize;
use serde_json::json;

use crate::project::{MANIFEST, Target};
use crate::{Client, Error, write};

/// How often a deployment is asked for its status.
pub(crate) const POLL: Duration = if cfg!(test) {
    Duration::from_millis(5)
} else {
    Duration::from_secs(2)
};
/// Longest a deployment is followed.
const WAIT: Duration = Duration::from_mins(30);

/// A deployment (`DeploymentView`).
#[derive(Debug, Clone, Deserialize)]
pub(crate) struct Deployment {
    pub id: String,
    pub environment: String,
    pub status: String,
    #[serde(default)]
    pub message: Option<String>,
    #[serde(default)]
    pub builds: Option<Vec<Build>>,
    #[serde(default)]
    pub containers: Option<Vec<Container>>,
}

#[derive(Debug, Clone, Deserialize)]
pub(crate) struct Build {
    pub component: String,
    pub status: String,
    #[serde(default)]
    pub error: Option<String>,
    /// End of the build output.
    #[serde(default)]
    pub log: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub(crate) struct Container {
    pub component: String,
    pub replica: u32,
    pub state: String,
    #[serde(default)]
    pub current: bool,
    #[serde(default)]
    pub message: Option<String>,
}

#[derive(Debug, Deserialize)]
struct Route {
    application_id: String,
    environment: String,
    host: Option<String>,
    prefix: String,
}

#[derive(Debug, Deserialize)]
struct Source {
    repository: String,
    branch: String,
}

/// Whether a deployment has ended.
pub(crate) fn finished(status: &str) -> bool {
    matches!(status, "succeeded" | "failed" | "superseded")
}

/// The environment to act on: `--env`, `production` with `--prod`, else the manifest's first.
pub(crate) fn environment(
    wanted: Option<&str>,
    prod: bool,
    environments: &[String],
) -> Result<String, Error> {
    let wanted = if prod { Some("production") } else { wanted };
    match wanted {
        Some(env) if environments.iter().any(|e| e == env) => Ok(env.to_owned()),
        Some(env) => Err(Error::Usage(format!(
            "the manifest has no environment {env:?}; use one of: {}",
            environments.join(", ")
        ))),
        None => environments.first().cloned().ok_or_else(|| {
            Error::Usage(format!(
                "the manifest declares no environment; add `environments:` to {MANIFEST}"
            ))
        }),
    }
}

/// What `opngw deploy` was asked for.
#[derive(Debug, Default)]
pub(crate) struct Request<'a> {
    pub environment: Option<&'a str>,
    pub prod: bool,
    pub images: &'a [String],
    pub wait: bool,
    pub json: bool,
}

/// Stores `./opngw.yaml` when it differs from the stored manifest (not for an application built
/// from a connected repository: the deployment reads the manifest there). Whether it was stored.
async fn push_manifest(target: &mut Target, json: bool, out: &mut dyn Write) -> Result<(), Error> {
    let path = target.root.join(MANIFEST);
    let text = match std::fs::read_to_string(&path) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(Error::Io(path.display().to_string(), e)),
    };
    let manifest = opngw_core::manifest::parse(&text).map_err(|problems| {
        let lines: Vec<String> = problems
            .iter()
            .map(|p| format!("{}:{p}", path.display()))
            .collect();
        Error::Invalid(lines.join("\n"))
    })?;
    if manifest.name != target.app.name {
        return Err(Error::Usage(format!(
            "{} names application {}, but this directory deploys {}; run `opngw link` again",
            path.display(),
            manifest.name,
            target.app.name
        )));
    }
    if target.app.manifest.as_deref().map(str::trim) == Some(text.trim()) {
        return Ok(());
    }
    let base = target.base();
    match target
        .client
        .call::<Source>(Method::GET, &format!("{base}/source"), None::<&()>)
        .await
    {
        Ok(source) => {
            if !json {
                write(
                    out,
                    &format!(
                        "./{MANIFEST} differs from the stored one, but {} is built from {} \
                         ({}): the deployment reads opngw.yaml there, so push your changes \
                         first.\n",
                        target.app.name, source.repository, source.branch
                    ),
                )?;
            }
            return Ok(());
        }
        Err(Error::Api(StatusCode::NOT_FOUND, _)) => {}
        Err(e) => return Err(e),
    }
    target.app = target
        .client
        .call(Method::PUT, &base, Some(&json!({ "manifest": text })))
        .await?;
    if !json {
        write(
            out,
            &format!(
                "Stored ./{MANIFEST} as the manifest of {}.\n",
                target.app.name
            ),
        )?;
    }
    Ok(())
}

/// `opngw deploy`.
pub(crate) async fn deploy(
    mut target: Target,
    request: &Request<'_>,
    out: &mut dyn Write,
) -> Result<(), Error> {
    let images = crate::app::images(request.images)?;
    push_manifest(&mut target, request.json, out).await?;
    let environment = environment(request.environment, request.prod, &target.app.environments)?;
    let base = format!("{}/deployments", target.base());
    let started: Deployment = target
        .client
        .call(
            Method::POST,
            &base,
            Some(&json!({ "environment": environment, "images": images })),
        )
        .await?;
    if !request.wait {
        if request.json {
            return write(
                out,
                &format!(
                    "{:#}\n",
                    json!({ "deployment": started.id, "environment": environment, "status": started.status })
                ),
            );
        }
        return write(
            out,
            &format!(
                "Deploying {} to {environment} (deployment {}).\nFollow the build with `opngw \
                 logs --build --follow --env {environment}`, or pass --wait.\n",
                target.app.name, started.id
            ),
        );
    }
    if !request.json {
        write(
            out,
            &format!(
                "Deploying {} to {environment} (deployment {})…\n",
                target.app.name, started.id
            ),
        )?;
    }
    let path = format!("{base}/{}", started.id);
    let mut sink = std::io::sink();
    let progress: &mut dyn Write = if request.json { &mut sink } else { out };
    let ended = follow(&target.client, &path, progress).await?;
    let urls = if ended.status == "succeeded" {
        urls(&target, &environment).await.unwrap_or_default()
    } else {
        Vec::new()
    };
    if request.json {
        write(
            out,
            &format!(
                "{:#}\n",
                json!({
                    "deployment": ended.id,
                    "environment": ended.environment,
                    "status": ended.status,
                    "message": ended.message,
                    "urls": urls,
                })
            ),
        )?;
    } else if ended.status == "succeeded" {
        let mut text = String::from("Ready.\n");
        for url in &urls {
            let _ = writeln!(text, "  {url}");
        }
        write(out, &text)?;
    }
    if ended.status == "succeeded" {
        Ok(())
    } else {
        Err(Error::Invalid(failure(&ended)))
    }
}

/// Why a deployment did not go live.
fn failure(d: &Deployment) -> String {
    let mut text = format!("deployment {} {}", d.id, d.status);
    if let Some(message) = d.message.as_deref().filter(|m| !m.is_empty()) {
        let _ = write!(text, ": {message}");
    }
    for build in d.builds.iter().flatten() {
        if let Some(error) = &build.error {
            let _ = write!(text, "\n  build of {}: {error}", build.component);
        }
    }
    text
}

/// Public addresses of the application's live routes in `environment`.
async fn urls(target: &Target, environment: &str) -> Result<Vec<String>, Error> {
    let routes: Vec<Route> = target
        .client
        .call(
            Method::GET,
            &format!("/tenants/{}/managed-routes", target.tenant),
            None::<&()>,
        )
        .await?;
    let urls: BTreeSet<String> = routes
        .into_iter()
        .filter(|r| r.application_id == target.app.id && r.environment == environment)
        .filter_map(|r| r.host.map(|h| format!("https://{h}{}", r.prefix)))
        .collect();
    Ok(urls.into_iter().collect())
}

/// Lines of `new` that follow what `old` already showed (both the end of a growing output).
pub(crate) fn fresh<'a>(old: &str, new: &'a str) -> Vec<&'a str> {
    if let Some(rest) = new.strip_prefix(old) {
        return rest.lines().filter(|l| !l.is_empty()).collect();
    }
    let lines: Vec<&str> = new.lines().collect();
    // The output was cut at the front: continue after the last line shown before.
    if let Some(last) = old.lines().rev().find(|l| !l.trim().is_empty())
        && let Some(at) = lines.iter().rposition(|l| l == &last)
    {
        return lines[at + 1..].to_vec();
    }
    lines
}

/// Follows a deployment until it ends: status changes, new build output and container states.
pub(crate) async fn follow(
    client: &Client,
    path: &str,
    out: &mut dyn Write,
) -> Result<Deployment, Error> {
    let deadline = tokio::time::Instant::now() + WAIT;
    let mut status = String::new();
    let mut logs: BTreeMap<String, String> = BTreeMap::new();
    let mut builds: BTreeMap<String, String> = BTreeMap::new();
    let mut containers: BTreeMap<(String, u32), String> = BTreeMap::new();
    loop {
        let current: Deployment = client.call(Method::GET, path, None::<&()>).await?;
        let mut text = String::new();
        if current.status != status {
            let _ = writeln!(text, "  {}", current.status.replace('_', " "));
            status.clone_from(&current.status);
        }
        for build in current.builds.iter().flatten() {
            let log = build.log.as_deref().unwrap_or_default();
            let seen = logs.get(&build.component).map_or("", String::as_str);
            for line in fresh(seen, log) {
                let _ = writeln!(text, "  [{}] {line}", build.component);
            }
            logs.insert(build.component.clone(), log.to_owned());
            if builds.get(&build.component) != Some(&build.status) {
                if build.status != "running" {
                    let _ = writeln!(
                        text,
                        "  [{}] build {}{}",
                        build.component,
                        build.status,
                        build
                            .error
                            .as_deref()
                            .map_or_else(String::new, |e| format!(": {e}"))
                    );
                }
                builds.insert(build.component.clone(), build.status.clone());
            }
        }
        for c in current.containers.iter().flatten().filter(|c| c.current) {
            let key = (c.component.clone(), c.replica);
            if containers.get(&key) != Some(&c.state) {
                let _ = writeln!(
                    text,
                    "  [{}#{}] {}{}",
                    c.component,
                    c.replica,
                    c.state,
                    c.message
                        .as_deref()
                        .filter(|m| !m.is_empty())
                        .map_or_else(String::new, |m| format!(": {m}"))
                );
                containers.insert(key, c.state.clone());
            }
        }
        write(out, &text)?;
        let _ = out.flush();
        if finished(&current.status) {
            return Ok(current);
        }
        if tokio::time::Instant::now() > deadline {
            return Err(Error::Invalid(format!(
                "deployment {} still {} after 30 minutes",
                current.id, current.status
            )));
        }
        tokio::time::sleep(POLL).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn environments_default_to_the_first() {
        let envs = vec!["staging".to_owned(), "production".to_owned()];
        assert_eq!(environment(None, false, &envs).unwrap(), "staging");
        assert_eq!(environment(None, true, &envs).unwrap(), "production");
        assert_eq!(
            environment(Some("staging"), false, &envs).unwrap(),
            "staging"
        );
        assert!(
            matches!(environment(Some("dev"), false, &envs), Err(Error::Usage(m)) if m.contains("staging, production"))
        );
        assert!(environment(None, true, &["staging".to_owned()]).is_err());
        assert!(environment(None, false, &[]).is_err());
    }

    #[test]
    fn only_new_build_output_is_shown() {
        assert_eq!(fresh("", "a\nb\n"), ["a", "b"]);
        assert_eq!(fresh("a\nb\n", "a\nb\nc\n"), ["c"]);
        // The tail moved: continue after the last line shown.
        assert_eq!(fresh("a\nb\nc\n", "b\nc\nd\ne\n"), ["d", "e"]);
        // Nothing in common: everything is new.
        assert_eq!(fresh("x\n", "y\n"), ["y"]);
        assert_eq!(fresh("a\n", "a\n"), [] as [&str; 0]);
    }
}
