//! `opngw registry` (ADR-0077, ADR-0089): signs the docker CLI in to an organization registry with
//! a device login approved in the console and keeps only a refresh token where the docker CLI looks
//! for it (the `opngw` credential helper, another credential helper, else `identitytoken` in
//! `config.json`); `setup` makes `opngw` the docker CLI's credential helper for a registry;
//! `repos`, `tags` and `delete` use the management API like the console.

use std::fmt::Write as _;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use http::Method;
use serde::Deserialize;
use serde_json::{Map, Value, json};

use crate::profile::{Profile, RegistryEntry};
use crate::{Client, Error, device, write};

/// Name of this client in the list of registry logins.
const CLIENT: &str = "opngw cli";
/// User name the docker credential helpers use for identity tokens.
pub(crate) const IDENTITY_TOKEN: &str = "<token>";
/// The credential helper this binary is (`docker-credential-opngw`).
pub(crate) const HELPER: &str = "opngw";

/// The configuration directories of the docker CLI and of `opngw`.
#[derive(Debug, Clone)]
pub(crate) struct Dirs {
    /// `~/.docker` or `$DOCKER_CONFIG`.
    pub docker: PathBuf,
    /// `~/.config/opngw` or `$OPNGW_CONFIG_DIR`.
    pub opngw: PathBuf,
}

/// Where the registry is: the base URL of its endpoints and the host the docker CLI knows it by.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Target {
    pub(crate) base: String,
    pub(crate) host: String,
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

/// Runs the device login against the registry (a login that reaches only the registry) and
/// returns its token; instructions go to `out`.
pub(crate) async fn device_login(
    target: &Target,
    client: &str,
    browser: bool,
    ca_file: Option<&str>,
    out: &mut dyn Write,
) -> Result<String, Error> {
    let tokens = device::login(
        device::Flow {
            base: &target.base,
            device: "/device",
            token: "/token",
            client,
            extra: &[("service", &target.host)],
            browser,
            ca_file,
        },
        out,
    )
    .await?;
    tokens
        .refresh_token
        .ok_or_else(|| Error::Http("the registry returned no refresh token".into()))
}

/// Runs the device login and stores the refresh token for the docker CLI.
pub(crate) async fn login(
    target: &Target,
    browser: bool,
    dirs: &Dirs,
    ca_file: Option<&str>,
    out: &mut dyn Write,
) -> Result<(), Error> {
    let refresh = device_login(target, CLIENT, browser, ca_file, out).await?;
    store(dirs, target, &refresh)?;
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
    dirs: &Dirs,
    ca_file: Option<&str>,
    out: &mut dyn Write,
) -> Result<(), Error> {
    let Some(refresh) = stored(dirs, &target.host)? else {
        return write(out, &format!("Not logged in to {}.\n", target.host));
    };
    let (status, _) =
        device::post(&target.base, "/revoke", &[("token", &refresh)], ca_file).await?;
    if !status.is_success() {
        return Err(Error::Api(status, "the login could not be revoked".into()));
    }
    erase(dirs, &target.host)?;
    write(out, &format!("Logged out of {}.\n", target.host))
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

/// Keeps the refresh token where the docker CLI reads credentials for the registry: in `opngw`'s
/// own configuration when `opngw` is its credential helper, through another helper, else as
/// `identitytoken` in `config.json`.
pub(crate) fn store(dirs: &Dirs, target: &Target, refresh: &str) -> Result<(), Error> {
    let mut config = read_config(&dirs.docker)?;
    match helper(&config, &target.host).as_deref() {
        Some(HELPER) => {
            let mut profile = Profile::load(&dirs.opngw)?;
            let entry = profile.registries.entry(target.host.clone()).or_default();
            entry.url.clone_from(&target.base);
            entry.token = Some(refresh.to_owned());
            profile.save(&dirs.opngw)
        }
        Some(helper) => {
            let input =
                json!({ "ServerURL": target.host, "Username": IDENTITY_TOKEN, "Secret": refresh });
            run_helper(helper, "store", &input.to_string())?;
            Ok(())
        }
        None => {
            let auths = config
                .entry("auths")
                .or_insert_with(|| Value::Object(Map::new()));
            if !auths.is_object() {
                *auths = Value::Object(Map::new());
            }
            if let Some(auths) = auths.as_object_mut() {
                // No password is kept: only the identity token, which the docker CLI exchanges.
                auths.insert(target.host.clone(), json!({ "identitytoken": refresh }));
            }
            write_config(&dirs.docker, &config)
        }
    }
}

/// The stored refresh token for `host`.
pub(crate) fn stored(dirs: &Dirs, host: &str) -> Result<Option<String>, Error> {
    #[derive(Deserialize)]
    struct Credentials {
        #[serde(rename = "Username")]
        username: String,
        #[serde(rename = "Secret")]
        secret: String,
    }
    let config = read_config(&dirs.docker)?;
    match helper(&config, host).as_deref() {
        Some(HELPER) => Ok(Profile::load(&dirs.opngw)?
            .registries
            .get(host)
            .and_then(|r| r.token.clone())),
        Some(helper) => {
            let Ok(text) = run_helper(helper, "get", host) else {
                return Ok(None);
            };
            let credentials: Credentials =
                serde_json::from_str(&text).map_err(|e| Error::Document(e.to_string()))?;
            Ok((credentials.username == IDENTITY_TOKEN).then_some(credentials.secret))
        }
        None => Ok(config
            .get("auths")
            .and_then(|a| a.get(host))
            .and_then(|a| a.get("identitytoken"))
            .and_then(Value::as_str)
            .map(str::to_owned)),
    }
}

/// Removes the credentials for `host`.
pub(crate) fn erase(dirs: &Dirs, host: &str) -> Result<(), Error> {
    let mut config = read_config(&dirs.docker)?;
    match helper(&config, host).as_deref() {
        Some(HELPER) => {
            let mut profile = Profile::load(&dirs.opngw)?;
            if let Some(entry) = profile.registries.get_mut(host) {
                entry.token = None;
            }
            profile.save(&dirs.opngw)
        }
        Some(helper) => run_helper(helper, "erase", host).map(|_| ()),
        None => {
            if let Some(auths) = config.get_mut("auths").and_then(Value::as_object_mut) {
                auths.remove(host);
            }
            write_config(&dirs.docker, &config)
        }
    }
}

// ----------------------------------------------------------------------------- setup

/// File name of the credential helper.
fn helper_name() -> &'static str {
    if cfg!(windows) {
        "docker-credential-opngw.exe"
    } else {
        "docker-credential-opngw"
    }
}

/// The directories of `$PATH`.
fn path_dirs() -> Vec<PathBuf> {
    std::env::var_os("PATH").map_or_else(Vec::new, |p| std::env::split_paths(&p).collect())
}

fn same_file(a: &Path, b: &Path) -> bool {
    match (std::fs::canonicalize(a), std::fs::canonicalize(b)) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    }
}

/// Links `docker-credential-opngw` to this binary in `dir` (a copy on Windows); an older link is
/// replaced, any other file is left alone.
fn link_helper(exe: &Path, dir: &Path) -> Result<PathBuf, std::io::Error> {
    std::fs::create_dir_all(dir)?;
    let link = dir.join(helper_name());
    if let Ok(meta) = std::fs::symlink_metadata(&link) {
        if same_file(&link, exe) {
            return Ok(link);
        }
        if !meta.file_type().is_symlink() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                format!("{} exists and is not a link to opngw", link.display()),
            ));
        }
        std::fs::remove_file(&link)?;
    }
    #[cfg(unix)]
    std::os::unix::fs::symlink(exe, &link)?;
    #[cfg(not(unix))]
    std::fs::copy(exe, &link)?;
    Ok(link)
}

/// Makes `docker-credential-opngw` available: kept if one on `$PATH` already is this binary, else
/// linked in `bin_dir`, next to this binary, or in `~/.local/bin`. Returns the link and whether its
/// directory is on `$PATH`.
fn install_helper(bin_dir: Option<&Path>) -> Result<(PathBuf, bool), Error> {
    let exe = std::env::current_exe().map_err(|e| Error::Io("opngw".into(), e))?;
    let on_path = |dir: &Path| path_dirs().iter().any(|p| same_file(p, dir));
    if let Some(dir) = bin_dir {
        let link = link_helper(&exe, dir).map_err(|e| Error::Io(dir.display().to_string(), e))?;
        return Ok((link, on_path(dir)));
    }
    if let Some(found) = path_dirs()
        .into_iter()
        .map(|d| d.join(helper_name()))
        .find(|p| p.exists())
        && same_file(&found, &exe)
    {
        return Ok((found, true));
    }
    let mut candidates = Vec::new();
    if let Some(dir) = exe.parent() {
        candidates.push(dir.to_owned());
    }
    if let Some(home) = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")) {
        candidates.push(PathBuf::from(home).join(".local").join("bin"));
    }
    let mut last = None;
    for dir in candidates {
        match link_helper(&exe, &dir) {
            Ok(link) => return Ok((link, on_path(&dir))),
            Err(e) => last = Some(Error::Io(dir.display().to_string(), e)),
        }
    }
    Err(last.unwrap_or_else(|| Error::Usage("set HOME to install the credential helper".into())))
}

/// `opngw registry setup <host>`: makes `opngw` the docker CLI's credential helper for the
/// registry, so `docker push` and `docker pull` sign in through the browser on first use.
pub(crate) fn setup(
    target: &Target,
    dirs: &Dirs,
    bin_dir: Option<&Path>,
    out: &mut dyn Write,
) -> Result<(), Error> {
    let (link, on_path) = install_helper(bin_dir)?;
    let mut config = read_config(&dirs.docker)?;
    let helpers = config
        .entry("credHelpers")
        .or_insert_with(|| Value::Object(Map::new()));
    if !helpers.is_object() {
        *helpers = Value::Object(Map::new());
    }
    if let Some(helpers) = helpers.as_object_mut() {
        helpers.insert(target.host.clone(), Value::String(HELPER.into()));
    }
    write_config(&dirs.docker, &config)?;
    let mut profile = Profile::load(&dirs.opngw)?;
    let entry = profile
        .registries
        .entry(target.host.clone())
        .or_insert_with(RegistryEntry::default);
    entry.url.clone_from(&target.base);
    profile.save(&dirs.opngw)?;
    let mut text = format!(
        "Credential helper: {}\nThe docker CLI now asks opngw for {host}; the first push or pull \
         opens the browser to confirm the login.\n",
        link.display(),
        host = target.host
    );
    if !on_path {
        let dir = link.parent().unwrap_or(&link).display().to_string();
        let _ = write!(
            text,
            "Note: {dir} is not on your PATH; add it so the docker CLI finds the helper:\n  \
             export PATH=\"{dir}:$PATH\"\n"
        );
    }
    let _ = writeln!(
        text,
        "Push with: docker push {}/<organization>/<image>:<tag>",
        target.host
    );
    write(out, &text)
}

// ----------------------------------------------------------------------------- repositories

#[derive(Debug, Deserialize)]
struct RepositoryPage {
    repositories: Vec<RepositoryView>,
    total: i64,
}

#[derive(Debug, Deserialize)]
struct RepositoryView {
    path: String,
    image: String,
}

#[derive(Debug, Deserialize)]
struct TagPage {
    tags: Vec<TagView>,
    total: i64,
}

#[derive(Debug, Deserialize)]
struct TagView {
    tag: String,
    digest: Option<String>,
    size: Option<u64>,
    created: Option<String>,
}

/// Paging of a list command.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Page {
    pub offset: i64,
    pub limit: i64,
}

fn query(pairs: &[(&str, &str)]) -> String {
    url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(pairs)
        .finish()
}

fn more(out: &mut dyn Write, page: Page, shown: usize, total: i64) -> Result<(), Error> {
    let shown = i64::try_from(shown).unwrap_or(i64::MAX);
    if page.offset + shown < total {
        write(
            out,
            &format!(
                "{shown} of {total}; next page: --offset {}\n",
                page.offset + shown
            ),
        )?;
    }
    Ok(())
}

/// A repository path below the organization: `shop/api`, also accepted with the registry host and
/// the organization's slug in front.
pub(crate) fn repository_path(text: &str, org_slug: Option<&str>) -> String {
    let mut path = text.trim().trim_matches('/');
    if let Some((first, rest)) = path.split_once('/')
        && (first.contains('.') || first.contains(':') || first == "localhost")
    {
        path = rest;
    }
    if let Some(slug) = org_slug
        && let Some(rest) = path.strip_prefix(slug).and_then(|r| r.strip_prefix('/'))
    {
        path = rest;
    }
    path.to_owned()
}

/// `opngw registry repos`.
pub(crate) async fn repos(
    client: &Client,
    org: &str,
    search: &str,
    page: Page,
    out: &mut dyn Write,
) -> Result<(), Error> {
    let (offset, limit) = (page.offset.to_string(), page.limit.to_string());
    let list: RepositoryPage = client
        .call(
            Method::GET,
            &format!(
                "/organizations/{org}/registry/repositories?{}",
                query(&[("q", search), ("offset", &offset), ("limit", &limit)])
            ),
            None::<&()>,
        )
        .await?;
    if list.repositories.is_empty() {
        return write(out, "No repositories.\n");
    }
    let width = list
        .repositories
        .iter()
        .map(|r| r.path.len())
        .max()
        .unwrap_or(0)
        .max(10);
    let mut text = format!("{:<width$}  IMAGE\n", "REPOSITORY");
    for r in &list.repositories {
        let _ = writeln!(text, "{:<width$}  {}", r.path, r.image);
    }
    write(out, &text)?;
    more(out, page, list.repositories.len(), list.total)
}

async fn tag_page(
    client: &Client,
    org: &str,
    repository: &str,
    search: &str,
    page: Page,
) -> Result<TagPage, Error> {
    let (offset, limit) = (page.offset.to_string(), page.limit.to_string());
    client
        .call(
            Method::GET,
            &format!(
                "/organizations/{org}/registry/tags?{}",
                query(&[
                    ("repository", repository),
                    ("q", search),
                    ("offset", &offset),
                    ("limit", &limit)
                ])
            ),
            None::<&()>,
        )
        .await
}

fn size(bytes: Option<u64>) -> String {
    #[allow(clippy::cast_precision_loss)] // shown with one decimal
    match bytes {
        None => "-".into(),
        Some(b) if b < 1024 * 1024 => format!("{:.1} KB", b as f64 / 1024.0),
        Some(b) if b < 1024 * 1024 * 1024 => format!("{:.1} MB", b as f64 / 1024.0 / 1024.0),
        Some(b) => format!("{:.1} GB", b as f64 / 1024.0 / 1024.0 / 1024.0),
    }
}

/// `opngw registry tags <repo>`.
pub(crate) async fn tags(
    client: &Client,
    org: &str,
    repository: &str,
    page: Page,
    out: &mut dyn Write,
) -> Result<(), Error> {
    let list = tag_page(client, org, repository, "", page).await?;
    if list.tags.is_empty() {
        return write(out, "No tags.\n");
    }
    let width = list
        .tags
        .iter()
        .map(|t| t.tag.len())
        .max()
        .unwrap_or(0)
        .max(3);
    let mut text = format!(
        "{:<width$}  {:<71}  {:>9}  CREATED\n",
        "TAG", "DIGEST", "SIZE"
    );
    for t in &list.tags {
        let _ = writeln!(
            text,
            "{:<width$}  {:<71}  {:>9}  {}",
            t.tag,
            t.digest.as_deref().unwrap_or("-"),
            size(t.size),
            t.created.as_deref().unwrap_or("-")
        );
    }
    write(out, &text)?;
    more(out, page, list.tags.len(), list.total)
}

/// Splits `<repo>@<digest|tag>` (also `<repo>:<tag>`).
pub(crate) fn split_reference(text: &str) -> Result<(&str, &str), Error> {
    let split = text
        .rsplit_once('@')
        .or_else(|| text.rsplit_once(':').filter(|(_, tag)| !tag.contains('/')));
    match split {
        Some((repo, reference)) if !repo.is_empty() && !reference.is_empty() => {
            Ok((repo, reference))
        }
        _ => Err(Error::Usage(format!(
            "{text:?}: use <repository>@<digest> or <repository>@<tag>"
        ))),
    }
}

/// The digest `reference` stands for: itself, or the manifest a tag points to.
pub(crate) async fn resolve(
    client: &Client,
    org: &str,
    repository: &str,
    reference: &str,
) -> Result<String, Error> {
    if reference.starts_with("sha256:") {
        return Ok(reference.to_owned());
    }
    let page = Page {
        offset: 0,
        limit: 100,
    };
    tag_page(client, org, repository, reference, page)
        .await?
        .tags
        .into_iter()
        .find(|t| t.tag == reference)
        .and_then(|t| t.digest)
        .ok_or_else(|| Error::Invalid(format!("{repository}: no tag {reference}")))
}

/// `opngw registry delete <repo>@<digest|tag>`: deletes the manifest and every tag pointing to it.
pub(crate) async fn delete(
    client: &Client,
    org: &str,
    repository: &str,
    digest: &str,
    out: &mut dyn Write,
) -> Result<(), Error> {
    client
        .call::<()>(
            Method::DELETE,
            &format!(
                "/organizations/{org}/registry/manifests?{}",
                query(&[("repository", repository), ("digest", digest)])
            ),
            None::<&()>,
        )
        .await?;
    write(
        out,
        &format!(
            "Deleted {repository}@{digest} and every tag pointing to it; the space is freed by the \
             registry's garbage collection.\n"
        ),
    )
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
        let dirs = Dirs {
            docker: dir.clone(),
            opngw: dir.join("opngw"),
        };
        let target = Target::parse("registry.example.com").unwrap();
        store(&dirs, &target, "opngw_rt_x").unwrap();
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
            stored(&dirs, "registry.example.com").unwrap().as_deref(),
            Some("opngw_rt_x")
        );
        erase(&dirs, "registry.example.com").unwrap();
        assert_eq!(stored(&dirs, "registry.example.com").unwrap(), None);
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

    #[test]
    fn setup_makes_opngw_the_helper_and_logins_go_to_its_configuration() {
        let dir = std::env::temp_dir().join(format!("opngw-cli-setup-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("docker")).unwrap();
        std::fs::write(
            dir.join("docker/config.json"),
            r#"{"credsStore":"desktop","credHelpers":{"gcr.io":"gcloud"}}"#,
        )
        .unwrap();
        let dirs = Dirs {
            docker: dir.join("docker"),
            opngw: dir.join("opngw"),
        };
        let target = Target::parse("http://localhost:5080").unwrap();
        let mut out = Vec::new();
        setup(&target, &dirs, Some(&dir.join("bin")), &mut out).unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("is not on your PATH"), "{text}");
        let link = dir.join("bin").join(helper_name());
        assert!(same_file(&link, &std::env::current_exe().unwrap()));
        let config = read_config(&dirs.docker).unwrap();
        assert_eq!(config["credsStore"], "desktop");
        assert_eq!(config["credHelpers"]["gcr.io"], "gcloud");
        assert_eq!(config["credHelpers"]["localhost:5080"], "opngw");
        // Running it again keeps the link.
        setup(&target, &dirs, Some(&dir.join("bin")), &mut Vec::new()).unwrap();

        store(&dirs, &target, "opngw_rt_z").unwrap();
        let profile = Profile::load(&dirs.opngw).unwrap();
        assert_eq!(
            profile.registries["localhost:5080"],
            RegistryEntry {
                url: "http://localhost:5080".into(),
                token: Some("opngw_rt_z".into())
            }
        );
        assert_eq!(
            stored(&dirs, "localhost:5080").unwrap().as_deref(),
            Some("opngw_rt_z")
        );
        erase(&dirs, "localhost:5080").unwrap();
        assert_eq!(stored(&dirs, "localhost:5080").unwrap(), None);
        // A foreign file is not replaced.
        std::fs::remove_file(&link).unwrap();
        std::fs::write(&link, "other").unwrap();
        assert!(setup(&target, &dirs, Some(&dir.join("bin")), &mut Vec::new()).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn references_and_paths() {
        assert_eq!(
            split_reference("shop/api@sha256:abc").unwrap(),
            ("shop/api", "sha256:abc")
        );
        assert_eq!(
            split_reference("shop/api@1.0").unwrap(),
            ("shop/api", "1.0")
        );
        assert_eq!(
            split_reference("shop/api:1.0").unwrap(),
            ("shop/api", "1.0")
        );
        assert!(split_reference("shop/api").is_err());
        assert_eq!(repository_path("shop/api", Some("acme")), "shop/api");
        assert_eq!(repository_path("acme/shop/api", Some("acme")), "shop/api");
        assert_eq!(
            repository_path("registry.example.com/acme/shop/api", Some("acme")),
            "shop/api"
        );
        assert_eq!(repository_path("localhost:5080/acme/web", None), "acme/web");
    }
}
